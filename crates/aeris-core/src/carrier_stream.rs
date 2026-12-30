//! 12-40 C23c — каскад `dialer-proxy` для vless-носителя: мостовые
//! ОЧЕРЕДИ несущего как асинхронный стрим.
//!
//! # Shape
//!
//! Каскад «нода X через несущее Y» (паритет mihomo
//! `adapter/outbound/base.go:212-215`: `DialerProxy != ""` ⇒ нижний
//! `net.Conn` берётся из `proxydialer.NewByName`, протокольный стек
//! X — TLS + апгрейд + VLESS-заголовок — ложится ПОВЕРХ сессии Y):
//! сессия несущего уже живёт в мостовых парах [`tun_bridge`]
//! (очереди + задачи пампа). [`BridgeCarrierStream`] — асинхронная
//! поверхность ЭТИХ ОЧЕРЕДЕЙ: `AsyncRead` = приём из нисходящей
//! очереди, `AsyncWrite` = отправка во взходящую. Новых потоков нет
//! (задачи моста уже живут в рантайме); [`CarrierStreamKind`]
//! объединяет оба носителя несущего (vless-мост / WG-нога —
//! [`WgLegCarrierStream`](crate::wg_leg::WgLegCarrierStream),
//! модуль wg_leg).
//!
//! # Семантика очередей (асинхронная версия решения 3)
//!
//! - `poll_read`: `Empty` очереди — НЕ «сейчас пусто», а `Pending`
//!   (асинхронный контракт: вызывающий ждёт пробуждения); `Disconnected`
//!   (задача нисходящего пути завершилась) — EOF (`Ok(0)`): хендшейк
//!   поверх мёртвого несущего падает честно, данные — закрытие сессии.
//!   Сообщение больше буфера — хвост в `carry` (частичный приём без
//!   потерь: буфер пайплайна 64 KiB парен с мостовым — но каскадный
//!   стрим не привязан к буферу пайплайна, поэтому carry честен).
//! - `poll_write`: `Full` — `Pending` (асинхронный бэкпрешинг —
//!   вызывающий спит до места в очереди); `Closed` — `BrokenPipe`
//!   (задача взходящего пути завершилась).
//! - Drop: broadcast-выключение мостовых задач (семантика
//!   [`BridgeHandles`](tun_bridge) — сессия несущего гасится вместе
//!   с каскадом, хвостов не остаётся).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{
    broadcast,
    mpsc::{Receiver, Sender},
};

/// Отложенная запись в очередь несущего: результат `poll_write`
/// (число записанных байт или ошибка канала).
type WriteResult = io::Result<usize>;

/// Асинхронная поверхность мостовых очередей vless-несущего
/// (конструктор — `spawn_tcp_carrier` (tun_bridge): тот же путь
/// спавна задач моста, что и `spawn_tcp_bridge`, но владение
/// очередей — здесь; поля — владение моста: очереди + broadcast).
pub struct BridgeCarrierStream {
    pub(crate) uplink_tx: Option<Sender<Vec<u8>>>,
    pub(crate) downlink_rx: Receiver<Vec<u8>>,
    pub(crate) shutdown_tx: broadcast::Sender<()>,
    /// Хвост сообщения сверх буфера приёма (частичный `poll_read`).
    carry: Vec<u8>,
    /// Незавершённая запись: `send()`-future (см. [`poll_write`] —
    /// у `mpsc::Sender` нет `poll_send`, а будущее `send()` не
    /// `Unpin`, поэтому оно хранится в поле и поллится повторно).
    send_fut: Option<Pin<Box<dyn Future<Output = WriteResult> + Send>>>,
}

impl BridgeCarrierStream {
    /// Собрать из частей мостового хендла (tun_bridge — владение
    /// очередей переезжает сюда; Drop-семантика — здесь же).
    pub(crate) fn new(
        uplink_tx: Sender<Vec<u8>>,
        downlink_rx: Receiver<Vec<u8>>,
        shutdown_tx: broadcast::Sender<()>,
    ) -> Self {
        Self {
            uplink_tx: Some(uplink_tx),
            downlink_rx,
            shutdown_tx,
            carry: Vec::new(),
            send_fut: None,
        }
    }
}

impl Drop for BridgeCarrierStream {
    fn drop(&mut self) {
        // Семантика BridgeHandles::Drop: разбудить обе задачи моста
        // (нисходящий read отменяется — сессия гасится, данные не
        // теряются: каскад умирает вместе с несущим).
        let _ = self.shutdown_tx.send(());
    }
}

impl AsyncRead for BridgeCarrierStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 1. Хвост прошлого сообщения (частичный приём).
        if !this.carry.is_empty() {
            let n = this.carry.len().min(buf.remaining());
            buf.put_slice(&this.carry[..n]);
            this.carry.drain(..n);
            return Poll::Ready(Ok(()));
        }
        // 2. Нисходящая очередь: сообщение → в буфер (хвост — в carry).
        match this.downlink_rx.poll_recv(cx) {
            Poll::Ready(Some(msg)) => {
                let n = msg.len().min(buf.remaining());
                buf.put_slice(&msg[..n]);
                if n < msg.len() {
                    this.carry.extend_from_slice(&msg[n..]);
                }
                Poll::Ready(Ok(()))
            }
            // Задача нисходящего пути завершилась (очередь drained):
            // EOF — честный конец стрима (хендшейк/данные падают).
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for BridgeCarrierStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 1. Незавершённая прошлая запись: вызывающий проснулся (в
        //    очереди появилось место) — поллим ТО ЖЕ будущее (его
        //    waker зарегистрирован рантье; пересоздание потеряло бы
        //    пробуждение).
        if let Some(fut) = this.send_fut.as_mut() {
            return match fut.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    this.send_fut = None;
                    Poll::Ready(result)
                }
                Poll::Pending => Poll::Pending,
            };
        }
        let Some(uplink_tx) = this.uplink_tx.as_mut() else {
            // Shutdown (poll_shutdown): стрим гасится — запись невозможна.
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "carrier stream: write side shut down",
            )));
        };
        // 2. Новая запись: `send()`-future не `Unpin` (внутреннее
        //    состояние асинхронного тела), а `mpsc::Sender` не даёт
        //    `poll_send` — будущее боксится (клон хендла + данные
        //    уезжают в будущее; хендл клонируется дёшево).
        //    Отменяемость: drop до завершения — место НЕ занимает,
        //    значение НЕ теряется (буфер жив у вызывающего —
        //    контракт AsyncWrite обязывает повторить запись).
        let len = buf.len();
        let data = buf.to_vec();
        let tx = uplink_tx.clone();
        let mut fut = Box::pin(async move {
            tx.send(data).await.map(|_| len).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "carrier stream: bridge task gone",
                )
            })
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            // Полная очередь: храним будущее — пробуждение придёт
            // от опустошившего очередь взходящего пути.
            Poll::Pending => {
                this.send_fut = Some(fut);
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Очередь немаршрутизирована (сообщение — атомарная запись
        // взходящей задачей): flush-фаза пуста.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Отправка гасится: взходящая задача увидит закрытие канала и
        // завершится (broadcast-выключение — в Drop стрима).
        // Отложенная запись отменяется: drop незавершённого
        // `send()`-future не теряет данные (очередь не занята).
        let this = self.get_mut();
        this.uplink_tx = None;
        this.send_fut = None;
        Poll::Ready(Ok(()))
    }
}

/// Носитель каскадного стрима несущего (enum — делегирование
/// `AsyncRead`/`AsyncWrite`): vless-мост / WG-нога.
pub enum CarrierStreamKind {
    /// vless-несущее: мостовые очереди [`BridgeCarrierStream`].
    Bridge(BridgeCarrierStream),
    /// WG-несущее: команды/очереди WG-ноги
    /// ([`WgLegCarrierStream`](crate::wg_leg::WgLegCarrierStream)).
    Wg(crate::wg_leg::WgLegCarrierStream),
}

impl AsyncRead for CarrierStreamKind {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Bridge(s) => Pin::new(s).poll_read(cx, buf),
            Self::Wg(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for CarrierStreamKind {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Bridge(s) => Pin::new(s).poll_write(cx, buf),
            Self::Wg(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Bridge(s) => Pin::new(s).poll_flush(cx),
            Self::Wg(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Bridge(s) => Pin::new(s).poll_shutdown(cx),
            Self::Wg(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Тестовые очереди + стрим (без мостовых задач — детерминизм:
    /// очереди управляются тестом напрямую).
    struct Queues {
        uplink_rx: Receiver<Vec<u8>>,
        downlink_tx: Sender<Vec<u8>>,
        stream: BridgeCarrierStream,
    }

    fn queues() -> Queues {
        let (uplink_tx, uplink_rx) = tokio::sync::mpsc::channel(4);
        let (downlink_tx, downlink_rx) = tokio::sync::mpsc::channel(4);
        let (shutdown_tx, _) = broadcast::channel(1);
        Queues {
            uplink_rx,
            downlink_tx,
            stream: BridgeCarrierStream::new(uplink_tx, downlink_rx, shutdown_tx),
        }
    }

    /// Round-trip: запись → взходящая очередь; чтение ← нисходящая.
    #[test]
    fn roundtrip_through_queues() {
        let rt = tokio::runtime::Runtime::new().expect("рантайм");
        let mut q = queues();
        rt.block_on(async {
            q.stream.write_all(b"hello").await.expect("запись");
            assert_eq!(q.uplink_rx.recv().await.as_deref(), Some(&b"hello"[..]));
            q.downlink_tx
                .send(b"world".to_vec())
                .await
                .expect("посылка");
            let mut buf = [0u8; 16];
            let n = q.stream.read(&mut buf).await.expect("чтение");
            assert_eq!(&buf[..n], b"world");
        });
    }

    /// Частичный приём: сообщение больше буфера — хвост в `carry`,
    /// следующее чтение добирает хвост (без потерь).
    #[test]
    fn partial_read_carries_tail() {
        let rt = tokio::runtime::Runtime::new().expect("рантайм");
        let mut q = queues();
        rt.block_on(async {
            q.downlink_tx
                .send(b"0123456789".to_vec())
                .await
                .expect("посылка");
            let mut small = [0u8; 4];
            let n = q.stream.read(&mut small).await.expect("чтение");
            assert_eq!(&small[..n], b"0123");
            // Хвост — следующее чтение (тот же вызов read, carry).
            let mut rest = [0u8; 16];
            let n = q.stream.read(&mut rest).await.expect("хвост");
            assert_eq!(&rest[..n], b"456789");
        });
    }

    /// EOF: нисходящая задача завершилась (отправитель упал) —
    /// `read` = `Ok(0)` (честный конец стрима, не вечный Pending).
    #[test]
    fn closed_downlink_is_eof() {
        let rt = tokio::runtime::Runtime::new().expect("рантайм");
        let mut q = queues();
        rt.block_on(async {
            drop(q.downlink_tx);
            let mut buf = [0u8; 16];
            assert_eq!(q.stream.read(&mut buf).await.expect("EOF"), 0);
        });
    }

    /// Write после `poll_shutdown` — честный `BrokenPipe` (стрим
    /// гасится; отложенная запись отменена без потери данных).
    #[test]
    fn write_after_shutdown_is_broken_pipe() {
        let rt = tokio::runtime::Runtime::new().expect("рантайм");
        let mut q = queues();
        rt.block_on(async {
            q.stream.shutdown().await.expect("выключение");
            let err = q
                .stream
                .write_all(b"x")
                .await
                .expect_err("запись отклонена");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        });
    }

    /// Drop стрима гасит мостовые задачи (broadcast-выключение).
    #[test]
    fn drop_signals_shutdown() {
        let (uplink_tx, _uplink_rx) = tokio::sync::mpsc::channel(4);
        let (_downlink_tx, downlink_rx) = tokio::sync::mpsc::channel(4);
        let (shutdown_tx, mut shutdown_rx) = broadcast::channel(1);
        let stream = BridgeCarrierStream::new(uplink_tx, downlink_rx, shutdown_tx);
        drop(stream);
        // try_recv: синхронная проверка (тест — без рантайма).
        assert!(
            shutdown_rx.try_recv().is_ok(),
            "Drop стрима будит мостовые задачи"
        );
    }
}
