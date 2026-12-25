//! TCP-туннельная сессия над «голым» QUIC bidirectional-стримом (SPEC
//! §TCP relaying).
//!
//! Lifecycle (дословно по SPEC):
//!
//! 1. [`TcpSession::open`] открывает fresh bi-стрим и пишет Connect-кадр
//!    (`0x05 0x01` + адрес). Сервер НИКОГДА не отвечает (SPEC: «server will
//!    never respond, actually») — релей начинается сразу после заголовка,
//!    ждать нечего.
//! 2. [`TcpSession::read`] / [`TcpSession::write`] — прикладной релей.
//!
//! SPEC §Error Handling: стандартного ответа на ошибки НЕТ — поведение
//! implementation-defined (сервер может закрыть стрим/соединение или
//! проигнорировать команду). Отказ диала на стороне сервера surface'ится
//! закрытием стрима ДО передачи данных: [`TcpSession::read`] вернёт `Ok(0)`
//! (чистый finish) или [`ErrorKind::Closed`] (reset) — явного сообщения
//! ошибки, как в Hysteria2 (`DialFailed`), у TUIC нет.
//!
//! Cancel safety: чтение — через [`quinn::RecvStream::read`] (контракт
//! cancel-safe quinn).

use std::time::Duration;

use quinn::{RecvStream, SendStream, VarInt};

use crate::errmap::{map_conn_error, map_read_error, map_write_error};
use crate::wire::{self, Address};
use crate::{Error, ErrorKind, Result};

/// Код закрытия стрима сессии (TUIC не использует прикладные коды ошибок
/// стримов; 0 = no error).
const STREAM_CLOSE_CODE: VarInt = VarInt::from_u32(0);

/// TUIC TCP-сессия: один QUIC bi-стрим после Connect-заголовка.
#[derive(Debug)]
pub struct TcpSession {
    send: SendStream,
    recv: RecvStream,
}

impl TcpSession {
    /// Открыть сессию: bi-стрим + Connect-кадр (адрес).
    pub(crate) async fn open(
        conn: &quinn::Connection,
        addr: &Address,
        timeout: Duration,
    ) -> Result<Self> {
        let (mut send, recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "open stream timed out"))?
            .map_err(map_conn_error)?;

        // Connect-кадр: заголовок + адрес (единая запись — quinn без
        // userspace-буферизации).
        let mut header = Vec::with_capacity(2 + wire::MAX_ADDRESS_LEN);
        wire::encode_connect(addr, &mut header)?;
        tokio::time::timeout(timeout, send.write_all(&header))
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "write connect header timed out"))?
            .map_err(map_write_error)?;

        // SPEC: сервер не отвечает — релей начинается немедленно.
        Ok(Self { send, recv })
    }

    /// Прочитать данные туннеля в `buf`.
    ///
    /// `Ok(0)` — чистый finish сервера (EOF; в том числе сценарий отказа
    /// диала: сервер закрыл стрим до данных — SPEC §Error Handling).
    /// Cancel-safe.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self.recv.read(buf).await {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Ok(0),
            Err(e) => Err(map_read_error(e)),
        }
    }

    /// Записать данные туннеля (flow-control aware).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        self.send.write_all(data).await.map_err(map_write_error)
    }

    /// Плавно закрыть сессию: FIN на отправке, stop на приёме.
    /// Идемпотентна; drop сессии также закрывает стримы (семантика quinn).
    pub fn close(&mut self) {
        let _ = self.send.finish();
        let _ = self.recv.stop(STREAM_CLOSE_CODE);
    }
}

// ---------------------------------------------------------------------------
// Unit-тесты: заголовок Connect на стриме (байты)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::harness;
    use crate::wire::{self, Address, CommandTag};
    use crate::{ErrorKind, TuicConnection};
    use quinn::{TransportConfig, VarInt};
    use std::time::Duration;

    /// HARNESS-фикстура: QUIC-пара + аутентифицированное TUIC-соединение.
    async fn harness_connection() -> (harness::TestServer, TuicConnection) {
        let server = harness::test_server(None, |_| Box::pin(async {}));
        let tc = crate::connect::connect(server.addr, harness::client_tls(), &harness::test_opts())
            .await
            .expect("harness connect");
        (server, tc)
    }

    #[test]
    fn connect_frame_prefix() {
        let addr = Address::domain("echo.local", 61105).unwrap();
        let mut out = Vec::new();
        wire::encode_connect(&addr, &mut out).unwrap();
        assert_eq!(out[0], wire::VERSION);
        assert_eq!(CommandTag::from_u8(out[1]).unwrap(), CommandTag::Connect);
        // Домен: тег 0x00 + длина + имя + порт BE.
        assert_eq!(out[2], 0x00);
        assert_eq!(out[3], b"echo.local".len() as u8);
        assert_eq!(&out[4..4 + 10], b"echo.local");
        let p = 4 + 10;
        assert_eq!(u16::from_be_bytes([out[p], out[p + 1]]), 61105);
    }

    /// Релей: write → эхо сервера → чистый FIN (Ok(0)) → идемпотентный
    /// close. Покрыты все ветки read (Some/None) + write + close.
    #[tokio::test]
    async fn tcp_session_relay_data_clean_finish_and_close() {
        let server = harness::test_server(None, |conn| {
            Box::pin(async move {
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(x) => x,
                    Err(_) => return,
                };
                // Заголовок Connect: IPv4-адрес — ровно 9 байт. Буфер мог
                // объединить заголовок с первыми байтами релея — остаток
                // учитываем как payload.
                let mut acc = Vec::new();
                let mut buf = [0u8; 64];
                while acc.len() < 9 {
                    match recv.read(&mut buf).await {
                        Ok(Some(n)) => acc.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let payload: Vec<u8> = if acc.len() > 9 {
                    acc[9..].to_vec()
                } else {
                    match recv.read(&mut buf).await {
                        Ok(Some(n)) => buf[..n].to_vec(),
                        _ => Vec::new(),
                    }
                };
                if !payload.is_empty() {
                    let _ = send.write_all(&payload).await;
                }
                // Чистый FIN (SPEC: сервер не отвечает на Connect; релей —
                // в обе стороны по одному стриму). Соединение удержит
                // харнес (см. `harness::test_server`).
                let _ = send.finish();
            })
        });
        let tc = crate::connect::connect(server.addr, harness::client_tls(), &harness::test_opts())
            .await
            .expect("connect");

        let mut session = tc
            .dial_tcp(&Address::ipv4([192, 0, 2, 1], 443))
            .await
            .expect("dial_tcp");
        session.write(b"ping").await.expect("session write");
        let mut buf = [0u8; 16];
        let n = session.read(&mut buf).await.expect("read echo");
        assert_eq!(&buf[..n], b"ping");
        // Сервер завершил отправку: чистый EOF — так же surfacing'ится
        // отказ диала сервера (SPEC §Error Handling: явного кода нет).
        let n2 = session.read(&mut buf).await.expect("read after finish");
        assert_eq!(n2, 0);
        // close идемпотентен (FIN + stop; повтор — без паники).
        session.close();
        session.close();
        drop(session);
        drop(tc);
    }

    /// Reset стрима пиром → типизированная ошибка чтения (ветка Err read).
    #[tokio::test]
    async fn tcp_session_read_after_peer_reset_is_typed_error() {
        let server = harness::test_server(None, |conn| {
            Box::pin(async move {
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(x) => x,
                    Err(_) => return,
                };
                // Дожидаемся заголовка Connect (иначе reset опередит запись
                // клиента и dial_tcp упал бы на записи, а не на чтении).
                let mut acc = Vec::new();
                let mut buf = [0u8; 32];
                while acc.len() < 9 {
                    match recv.read(&mut buf).await {
                        Ok(Some(n)) => acc.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                // Reset стрима; соединение удержит харнес (иначе
                // CONNECTION_CLOSE заменил бы stream-reset — клиент
                // увидел бы другой класс ошибки).
                let _ = send.reset(0u32.into());
            })
        });
        let tc = crate::connect::connect(server.addr, harness::client_tls(), &harness::test_opts())
            .await
            .expect("connect");
        let mut session = tc
            .dial_tcp(&Address::ipv4([10, 0, 0, 1], 80))
            .await
            .expect("dial_tcp");
        let mut buf = [0u8; 16];
        let e = session.read(&mut buf).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "stream reset by peer");
        drop(session);
        drop(tc);
    }

    /// Открытие сессии на закрытом локально соединении — типизированная
    /// ошибка (ветки map open_bi), без паники.
    #[tokio::test]
    async fn tcp_open_on_closed_connection_fails() {
        let (_server, tc) = harness_connection().await;
        tc.conn().close(0u32.into(), b"");
        let e = tc
            .dial_tcp(&Address::ipv4([10, 0, 0, 1], 80))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Closed);
        drop(tc);
    }

    /// open_bi при нулевом бюджете би-стримов пира: сервер анонсирует
    /// max_concurrent_bidi_streams = 0. Handshake не зависит от этого
    /// бюджета (CRYPTO-стримы — отдельный путь quinn, вне реестра
    /// прикладных стримов), поэтому соединение устанавливается, а
    /// open_bi диала виснет (кредит не приходит) → типизированный
    /// таймаут, не паника и не зависание.
    #[tokio::test]
    async fn dial_tcp_open_bi_starved_by_zero_bidi_budget_times_out() {
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
        let server =
            harness::test_server(Some(transport), |_| Box::pin(std::future::pending::<()>()));
        let mut opts = harness::test_opts();
        opts.dial_timeout = Duration::from_millis(200);
        let tc = crate::connect::connect(server.addr, harness::client_tls(), &opts)
            .await
            .expect("connect: handshake не зависит от бюджета прикладных стримов");
        let e = tc
            .dial_tcp(&Address::ipv4([192, 0, 2, 1], 443))
            .await
            .expect_err("open_bi не может получить ID стрима при бюджете 0");
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "open stream timed out");
        drop(tc);
    }

    /// Запись Connect-заголовка при исчерпанном connection-level окне:
    /// сервер анонсирует receive_window (initial_max_data) = 54 байта.
    /// CRYPTO-фреймы handshake/connection-бюджет не расходуют (отдельный
    /// путь quinn), auth-кадр ровно 50 байт (2+UUID 16+TOKEN 32) —
    /// влезает; на запись 9-байтового заголовка остаётся 4 байта
    /// бюджета, сервер не читает → MAX_DATA не приходит → write_all
    /// виснет → типизированный таймаут.
    #[tokio::test]
    async fn dial_tcp_header_write_stalls_on_exhausted_connection_window() {
        let mut transport = TransportConfig::default();
        // 54 = auth(50) + 4: заголовок (9) уже не влезает.
        transport.receive_window(VarInt::from_u32(54));
        let server =
            harness::test_server(Some(transport), |_| Box::pin(std::future::pending::<()>()));
        let mut opts = harness::test_opts();
        opts.dial_timeout = Duration::from_millis(300);
        let tc = crate::connect::connect(server.addr, harness::client_tls(), &opts)
            .await
            .expect("connect: CRYPTO не расходует connection-бюджет");
        let e = tc
            .dial_tcp(&Address::ipv4([192, 0, 2, 1], 443))
            .await
            .expect_err("запись заголовка блокируется исчерпанным бюджетом");
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "write connect header timed out");
        drop(tc);
    }
}
