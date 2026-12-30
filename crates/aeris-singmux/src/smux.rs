//! Протокол `smux` v1 (clean-room порт).
//!
//! # Parity target
//!
//! `metacubex/smux@v0.0.0-20260105030934-d0c8756d3141` + профиль
//! эталона `sing-mux@v0.3.12/session.go:127-131`
//! (`DefaultConfig` + `KeepAliveDisabled=true`):
//! - GRAMMATICS (`frame.go:30-59, 77-96`): заголовок 8 байт —
//!   `version(1B)=1 | cmd(1B) | length u16 LE | streamID u32 LE`;
//!   команды `SYN=0`, `FIN=1`, `PSH=2`, `NOP=3` (`UPD=4` — только
//!   v2; профиль эталона — v1: `mux.go:63` `Version: 1`);
//!   хендшейка НЕТ (`session.go:111-131`): стороны начинают слать
//!   кадры немедленно; версия кадра ≠ 1 → сессия убита
//!   (`session.go:417-421`);
//! - ID (`session.go:148-186`): клиент `nextStreamID=1` (первый
//!   SYN: 3), сервер — 0 (первый: 2); шаг +2; переполнение u32 →
//!   ошибка открытия («start a new connection»);
//! - FLOW CONTROL v1 (`mux.go:66`, сессионный бакет без per-stream
//!   окон): `MaxReceiveBuffer = 4 MiB` — recv-луп не доставляет
//!   новые PSH-данные, пока бакет исчерпан; токены возвращаются
//!   чтением приложения и закрытием стрима;
//! - CLOSE (`stream.go:548-568, 683-687`): FIN симметричный —
//!   получивший FIN стрим досчитывает буфер и получает EOF;
//!   `MaxFrameSize = 32768` (`mux.go:64`) — нарезка записи;
//! - BACKLOG (`session.go:40`): очередь принимаемых стримов 1024
//!   (клиентская сессия её не использует);
//! - KEEPALIVE ОТКЛЮЧЁН (`session.go:157-159`): NOP-кадров на
//!   проводе нет.
//!
//! # Отличия от эталона (задокументировано)
//!
//! 1. OShaper эталона — планировщик очереди записи (класс CTRL
//!    приоритетнее DATA, round-robin по стримам, `shaper.go:39-51,
//!    102-158`); здесь — FIFO-очередь кадров (wire-формат
//!    идентичен; различается только интерливинг честной полосы).
//! 2. `Session::close` шлёт FIN-кадры и закрывает writer, но не
//!    обрывает underlying-соединение принудительно (эталон
//!    закрывает conn сразу): in-flight данные досчитываются
//!    пиром. Стримы получают EOF при выходе dispatch-лупа.
//! 3. Бакет захватывается В DISPATH-лупе до доставки (эталон
//!    вычитает при доставке); арифметика токенов эквивалентна,
//!    тайминг внутреннего учёта не wire-наблюдаем.
//! 4. Очередь кадров записи — UNBOUNDED (эталон блокирует
//!    запись при переполнении буфера/медленном conn): у
//!    `tokio::sync::mpsc` нет `poll_send`, а bounded-очередь
//!    без waker-регистрации дедлокнула бы стрим. Memory-риск
//!    ограничен скоростью записи приложения; для приёма
//!    действует сессионный бакет v1 (4 MiB).

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};

use crate::session::{BoxStreamFuture, Session, Stream};

/// Version-байт профиля эталона (`mux.go:63` — `Version: 1`).
const VERSION: u8 = 1;
/// SYN (`frame.go:30`).
const CMD_SYN: u8 = 0;
/// FIN (`frame.go:31`).
const CMD_FIN: u8 = 1;
/// PSH (`frame.go:32`).
const CMD_PSH: u8 = 2;
/// NOP (`frame.go:33`; keepalive отключён — не отправляется).
const CMD_NOP: u8 = 3;

/// `MaxReceiveBuffer` — сессионный бакет v1 (`mux.go:66`: 4 MiB).
const MAX_RECEIVE_BUFFER: usize = 4 * 1024 * 1024;
/// `MaxFrameSize` — нарезка записи (`mux.go:64`: 32768).
const MAX_FRAME_SIZE: usize = 32768;
/// `defaultAcceptBacklog` (`session.go:40`: 1024) — очередь
/// принимаемых стримов серверной стороны.
const ACCEPT_BACKLOG: usize = 1024;
/// Ёмкость очереди входящих сообщений стрима (внутренняя;
/// эталон — канал на стрим без явной ёмкости).
const STREAM_INBOX: usize = 64;

/// Кадр сессии (очередь writer-таска).
struct Frame {
    sid: u32,
    cmd: u8,
    payload: Vec<u8>,
}

/// Сообщение входящего стрима.
enum Msg {
    /// Данные PSH-кадра.
    Data(Vec<u8>),
    /// FIN (удалённое закрытие).
    Fin,
}

/// Общее состояние стрима (реестр сессии → хендл).
struct StreamShared {
    /// ID стрима (для кадров от хендла).
    id: u32,
    tx: mpsc::Sender<Msg>,
    /// Receiver живёт здесь до attach (входящий SYN — серверная
    /// сторона); затем переезжает в хендл.
    rx: Mutex<Option<mpsc::Receiver<Msg>>>,
    /// Сколько байт буфера стрима удерживает сессия (освобождение —
    /// чтением приложения / закрытием стрима; паритет
    /// `stream.go:640-651`).
    held: AtomicUsize,
}

/// Общее состояние сессии.
struct Inner {
    /// Очередь записи (writer-таск; unbounded — отличие 4).
    frame_tx: mpsc::UnboundedSender<Frame>,
    /// Реестр стримов (критические секции коротки — await внутри
    /// нет, поэтому std::sync::Mutex).
    streams: Mutex<HashMap<u32, Arc<StreamShared>>>,
    /// Aktивные стримы (счётчик для `num_streams` без блокировок).
    count: AtomicUsize,
    /// Сессионный бакет v1.
    bucket: Semaphore,
    /// Последний использованный ID (клиент: 1 — первый SYN 3;
    /// сервер: 0 — паритет `session.go:148-152`).
    next_id: AtomicU32,
    /// Флаг закрытия.
    closed: AtomicBool,
    /// Очередь приёма (серверная сторона; клиентская сессия
    /// входящих SYN не получает — паритет безхендшейкового v1).
    /// AsyncMutex: guard перехватывает `await` в `accept`.
    accept_tx: Option<mpsc::Sender<Arc<StreamShared>>>,
    accept_rx: AsyncMutex<Option<mpsc::Receiver<Arc<StreamShared>>>>,
}

/// Сессия smux v1 над одним underlying-соединением.
pub struct SmuxSession {
    inner: Arc<Inner>,
}

impl SmuxSession {
    /// Клиент-сессия (нечётные ID: первый SYN = 3 — паритет
    /// `session.go:148-152`).
    #[must_use]
    pub fn client<S>(conn: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(conn, 1)
    }

    /// Сервер-сессия (чётные ID: первый = 2 — паритет эталона;
    /// используется интероп-фейком тестов).
    #[must_use]
    pub fn server<S>(conn: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(conn, 0)
    }

    fn spawn<S>(conn: S, first_id: u32) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<Frame>();
        let (accept_tx, accept_rx) = mpsc::channel::<Arc<StreamShared>>(ACCEPT_BACKLOG);
        let inner = Arc::new(Inner {
            frame_tx,
            streams: Mutex::new(HashMap::new()),
            count: AtomicUsize::new(0),
            bucket: Semaphore::new(MAX_RECEIVE_BUFFER),
            next_id: AtomicU32::new(first_id),
            closed: AtomicBool::new(false),
            accept_tx: Some(accept_tx),
            accept_rx: AsyncMutex::new(Some(accept_rx)),
        });
        // Writer-таск: заголовок 8B LE + payload (паритет слитной
        // записи `session.go:628-636` — две записи того же байт-
        // потока wire-эквивалентны). Останов — флаг закрытия
        // сессии (отличие 2 док-модуля: conn не обрывается
        // принудительно).
        let (mut reader, mut writer) = tokio::io::split(conn);
        let writer_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            while let Some(frame) = frame_rx.recv().await {
                let len = frame.payload.len();
                let mut header = [0u8; 8];
                header[0] = VERSION;
                header[1] = frame.cmd;
                header[2..4].copy_from_slice(&(len as u16).to_le_bytes());
                header[4..8].copy_from_slice(&frame.sid.to_le_bytes());
                if writer.write_all(&header).await.is_err() {
                    break;
                }
                if len > 0 && writer.write_all(&frame.payload).await.is_err() {
                    break;
                }
                if writer_inner.closed.load(Ordering::Relaxed) {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });
        // Reader-таск: кадры → диспетчер.
        let dispatcher = Arc::clone(&inner);
        tokio::spawn(async move {
            dispatch_loop(&mut reader, dispatcher).await;
        });
        SmuxSession { inner }
    }
}

/// Disпетчер-луп: заголовок → payload → маршрутизация.
async fn dispatch_loop<R>(reader: &mut R, inner: Arc<Inner>)
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 8];
    loop {
        // Версия кадра: несовпадение → сессия мертва
        // (паритет session.go:417-421).
        if reader.read_exact(&mut header).await.is_err() {
            break;
        }
        if header[0] != VERSION {
            break;
        }
        let cmd = header[1];
        let len = u16::from_le_bytes([header[2], header[3]]) as usize;
        let sid = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let mut payload = vec![0u8; len];
        if cmd == CMD_PSH && len > 0 && reader.read_exact(&mut payload).await.is_err() {
            break;
        }
        match cmd {
            CMD_SYN => {
                // SYN: создать стрим (дубликат — игнор, паритет
                // session.go:427-435); в очередь приёма
                // (серверная сторона).
                let created = {
                    let mut streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    match streams.entry(sid) {
                        Entry::Occupied(_) => None,
                        Entry::Vacant(slot) => {
                            let (tx, rx) = mpsc::channel::<Msg>(STREAM_INBOX);
                            let shared = Arc::new(StreamShared {
                                id: sid,
                                tx,
                                rx: Mutex::new(Some(rx)),
                                held: AtomicUsize::new(0),
                            });
                            slot.insert(Arc::clone(&shared));
                            inner.count.fetch_add(1, Ordering::Relaxed);
                            Some(shared)
                        }
                    }
                };
                if let (Some(shared), Some(accept_tx)) = (created, inner.accept_tx.as_ref()) {
                    // Переполнение блокирует луп (паритет
                    // session.go:437-442).
                    if accept_tx.send(shared).await.is_err() {
                        break;
                    }
                }
            }
            CMD_PSH => {
                if len == 0 {
                    continue; // пустой PSH — пропуск (паритет).
                }
                // Бакет v1: захват до доставки (отличие 3).
                let _permit = inner.bucket.acquire_many(len as u32).await;
                let shared = {
                    let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    streams.get(&sid).cloned()
                };
                match shared {
                    Some(shared) => {
                        shared.held.fetch_add(len, Ordering::Relaxed);
                        if shared.tx.send(Msg::Data(payload)).await.is_err() {
                            // Стрим мёртв — токены обратно
                            // (данные не доставлены).
                            shared.held.fetch_sub(len, Ordering::Relaxed);
                            inner.bucket.add_permits(len);
                        }
                    }
                    None => {
                        // Неизвестный sid — молча выбросить
                        // (паритет session.go:474-477): данные не
                        // доставлены; permit освобождён drop'ом.
                    }
                }
            }
            CMD_FIN => {
                let shared = {
                    let mut streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    streams.remove(&sid)
                };
                // FIN: EOF чтения (паритет stream.go:548-568);
                // токены вернёт Drop стрима (отличие 3).
                if let Some(shared) = shared {
                    inner.count.fetch_sub(1, Ordering::Relaxed);
                    let _ = shared.tx.send(Msg::Fin).await;
                }
            }
            CMD_NOP => {}
            _ => break, // неизвестная команда — сессия мертва.
        }
    }
    // Сессия мертва: закрыть все стримы (EOF) + writer.
    inner.closed.store(true, Ordering::Relaxed);
    let victims: Vec<Arc<StreamShared>> = {
        let mut streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
        let list: Vec<Arc<StreamShared>> = streams.drain().map(|(_, v)| v).collect();
        list
    };
    inner.count.store(0, Ordering::Relaxed);
    for shared in victims {
        let _ = shared.tx.send(Msg::Fin).await;
    }
}

impl Session for SmuxSession {
    fn open(&self) -> BoxStreamFuture<'_> {
        Box::pin(async move {
            let stream = self.open_stream().await?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    }

    fn num_streams(&self) -> usize {
        self.inner.count.load(Ordering::Relaxed)
    }

    fn close(&self) {
        if self.inner.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        // FIN-кадры всем стримам + writer (отличие 2 — conn не
        // обрывается принудительно).
        let frames: Vec<Frame> = {
            let streams = self.inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams
                .keys()
                .map(|&sid| Frame {
                    sid,
                    cmd: CMD_FIN,
                    payload: Vec::new(),
                })
                .collect()
        };
        for frame in frames {
            // Writer может быть уже остановлен — не фатально.
            let _ = self.inner.frame_tx.send(frame);
        }
    }

    fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }
}

impl SmuxSession {
    /// Входящий стрим (только серверная сторона; паритет
    /// `AcceptStream`).
    pub async fn accept(&self) -> io::Result<SmuxStream> {
        let shared = {
            let mut guard = self.inner.accept_rx.lock().await;
            let rx = guard
                .as_mut()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the session closed"))?;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the session closed"))?
        };
        Ok(SmuxStream::attach(Arc::clone(&self.inner), shared))
    }

    /// Открыть стрим (SYN; переполнение ID — честная ошибка
    /// «новая сессия», паритет session.go:169-186).
    async fn open_stream(&self) -> io::Result<SmuxStream> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the smux session is closed",
            ));
        }
        // Паритет инкремента (`session.go:177-185`): сначала
        // `+= 2`, затем sid = результат.
        let raw = self.inner.next_id.fetch_add(2, Ordering::Relaxed);
        let sid = raw.wrapping_add(2);
        if raw > u32::MAX - 4 {
            return Err(io::Error::other(
                "stream id overflows, should start a new connection",
            ));
        }
        let (tx, rx) = mpsc::channel::<Msg>(STREAM_INBOX);
        let shared = Arc::new(StreamShared {
            id: sid,
            tx,
            rx: Mutex::new(Some(rx)),
            held: AtomicUsize::new(0),
        });
        {
            let mut streams = self.inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams.insert(sid, Arc::clone(&shared));
        }
        self.inner.count.fetch_add(1, Ordering::Relaxed);
        let _ = self.inner.frame_tx.send(Frame {
            sid,
            cmd: CMD_SYN,
            payload: Vec::new(),
        });
        Ok(SmuxStream::attach(Arc::clone(&self.inner), shared))
    }
}

/// Хендл стрима smux (AsyncRead+AsyncWrite; ID закреплён).
pub struct SmuxStream {
    inner: Arc<Inner>,
    shared: Arc<StreamShared>,
    sid: u32,
    inbox: mpsc::Receiver<Msg>,
    /// Буфер чтения (позиция `read_pos`, опорожнение — swap/remove).
    read_buf: Vec<u8>,
    read_pos: usize,
    remote_fin: bool,
    fin_sent: bool,
}

impl SmuxStream {
    /// Собрать хендл: receiver забирается из `StreamShared`.
    fn attach(inner: Arc<Inner>, shared: Arc<StreamShared>) -> SmuxStream {
        let inbox = shared
            .rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("стрим регистрируется с живым receiver'ом");
        SmuxStream {
            sid: shared.id,
            inner,
            shared,
            inbox,
            read_buf: Vec::new(),
            read_pos: 0,
            remote_fin: false,
            fin_sent: false,
        }
    }

    /// Вернуть токены бакета за прочитанные байты.
    fn release(&self, consumed: usize) {
        if consumed == 0 {
            return;
        }
        self.shared.held.fetch_sub(consumed, Ordering::Relaxed);
        self.inner.bucket.add_permits(consumed);
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // 1. Готовые данные.
            if self.read_pos < self.read_buf.len() {
                let available = self.read_buf.len() - self.read_pos;
                let take = available.min(buf.remaining());
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                self.release(take);
                return Poll::Ready(Ok(()));
            }
            // 2. Удалённый FIN: EOF после досчёта буфера
            //    (паритет stream.go:548-568).
            if self.remote_fin {
                return Poll::Ready(Ok(()));
            }
            // 3.Incoming-сообщение.
            match self.inbox.poll_recv(cx) {
                Poll::Ready(Some(Msg::Data(payload))) => {
                    self.read_buf.extend(payload);
                }
                Poll::Ready(Some(Msg::Fin)) => {
                    self.remote_fin = true;
                }
                Poll::Ready(None) => {
                    // Kanal закрыт без FIN — сессия мертва.
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "the smux stream ended",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the smux session is closed",
            )));
        }
        if self.fin_sent || self.remote_fin {
            // Запись после чужого FIN — ошибка («passive
            // closing», паритет stream.go:392-394).
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the stream is closed",
            )));
        }
        // Stateless-обход `buf`: контракт AsyncWrite — вызывающая
        // сторона повторит `poll_write` с остатком (так делает
        // `write_all`); внутренняя копия хвоста дублировала бы
        // байты при ретраях.
        // Очередь unbounded (отличие 4): Full невозможен.
        let mut offset = 0usize;
        while offset < buf.len() {
            let chunk_len = (buf.len() - offset).min(MAX_FRAME_SIZE);
            let frame = Frame {
                sid: self.sid,
                cmd: CMD_PSH,
                payload: buf[offset..offset + chunk_len].to_vec(),
            };
            match self.inner.frame_tx.send(frame) {
                Ok(()) => offset += chunk_len,
                Err(_) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "the smux session writer is closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(offset))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Очередь кадров — внутренняя; flush сессии не требуется.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // smux v1 без half-close: закрытие = FIN-кадр
        // (паритет stream.Close: FIN симметричный).
        if self.fin_sent || self.inner.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let frame = Frame {
            sid: self.sid,
            cmd: CMD_FIN,
            payload: Vec::new(),
        };
        match self.inner.frame_tx.send(frame) {
            Ok(()) => {
                self.fin_sent = true;
                Poll::Ready(Ok(()))
            }
            // Сессия мертва — стрим уже закрыт.
            Err(_) => Poll::Ready(Ok(())),
        }
    }
}

impl Drop for SmuxStream {
    fn drop(&mut self) {
        // Закрытие стрима возвращает удержанные токены бакета
        // (паритет stream.Close — отличие 3 док-модуля).
        let held = self.shared.held.swap(0, Ordering::Relaxed);
        if held > 0 {
            self.inner.bucket.add_permits(held);
        }
    }
}
