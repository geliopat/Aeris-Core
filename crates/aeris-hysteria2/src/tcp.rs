//! TCP tunnel session over a raw QUIC bidirectional stream (reference
//! `core/client/client.go` TCP path).
//!
//! Lifecycle (mirrors the reference exactly):
//!
//! 1. [`TcpSession::handshake`] opens a fresh bi stream, writes the TCP
//!    request frame (`0x401` + addr + padding) and reads the response.
//!    On `status=1` the stream is closed and [`ErrorKind::DialFailed`] is
//!    returned with the server's message in [`Error::context`] (reference
//!    `DialError{Message}`).
//! 2. After a successful response the stream becomes a plain byte tunnel:
//!    [`TcpSession::read`] / [`TcpSession::write`] move application data.
//!
//! Cancel safety: every read goes through [`quinn::RecvStream::read`], which
//! quinn documents as cancel-safe (data buffered internally is never lost on
//! future cancellation) — the ss2022 spare-capacity chunk discipline is NOT
//! needed here.
//!
//! FastOpen (reference `config.FastOpen`: return before the response, read
//! it lazily on first `Read`) is intentionally NOT implemented in phase 1 —
//! the reference default path waits for the response, and FastOpen is an
//! opt-in client setting outside this slice's scope.

use std::time::Duration;

use quinn::{RecvStream, SendStream, VarInt};

use crate::errmap::{map_conn_error, map_read_error, map_write_error};
use crate::frame::{self, MAX_MESSAGE_LENGTH, MAX_PADDING_LENGTH};
use crate::padding::TCP_REQUEST_PADDING;
use crate::varint;
use crate::{Error, ErrorKind, Result, Rng};

/// Error code used when gracefully closing a session stream (reference
/// stream close carries no application error; 0 = no error).
const STREAM_CLOSE_CODE: VarInt = VarInt::from_u32(0);

/// A Hysteria2 TCP tunnel session: one raw QUIC bi stream after the request/
/// response handshake.
#[derive(Debug)]
pub struct TcpSession {
    send: SendStream,
    recv: RecvStream,
}

impl TcpSession {
    /// Open a session: bi stream + request frame + response handshake.
    ///
    /// `addr` is the destination "host:port" string (opaque on the wire —
    /// the server hands it to its dialer). `rng` sources the request
    /// padding ([`TCP_REQUEST_PADDING`]).
    pub(crate) async fn handshake(
        conn: &quinn::Connection,
        addr: &str,
        rng: &mut dyn Rng,
        timeout: Duration,
    ) -> Result<Self> {
        let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "open stream timed out"))?
            .map_err(map_conn_error)?;

        // Request frame: 0x401 + addr + padding (reference WriteTCPRequest —
        // a single Write, no flush: quinn has no userspace write buffering).
        let padding = TCP_REQUEST_PADDING.generate(rng)?;
        let request = frame::encode_tcp_request(addr, &padding)?;
        tokio::time::timeout(timeout, send.write_all(request.as_slice()))
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "write request timed out"))?
            .map_err(map_write_error)?;

        // Response handshake (reference: wait unless FastOpen).
        let (ok, msg) = tokio::time::timeout(timeout, read_tcp_response(&mut recv))
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "read response timed out"))??;
        if !ok {
            // Reference: close the stream, DialError{Message: msg}.
            let _ = send.finish();
            let _ = recv.stop(STREAM_CLOSE_CODE);
            return Err(Error::with_context(
                ErrorKind::DialFailed,
                "server refused dial",
                msg,
            ));
        }

        Ok(Self { send, recv })
    }

    /// Read tunnel data into `buf`.
    ///
    /// Returns `Ok(0)` at a clean peer finish (EOF — reference `io.EOF`).
    /// Cancel-safe (quinn [`quinn::RecvStream::read`] contract).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self.recv.read(buf).await {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Ok(0),
            Err(e) => Err(map_read_error(e)),
        }
    }

    /// Write tunnel data (flow-control aware: waits for send-window space).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        self.send.write_all(data).await.map_err(map_write_error)
    }

    /// Gracefully close the session (reference `tcpConn.Close()`): FIN on
    /// the send side, stop on the receive side. Idempotent; dropping the
    /// session also closes it (quinn stream drop semantics).
    pub fn close(&mut self) {
        let _ = self.send.finish();
        let _ = self.recv.stop(STREAM_CLOSE_CODE);
    }
}

// ---------------------------------------------------------------------------
// Streaming response parsing (reference ReadTCPResponse, stream variant)
// ---------------------------------------------------------------------------

/// Read the TCP response from the stream: status byte + varint msg + msg +
/// varint padLen + padding (discarded). Mirrors [`frame::decode_tcp_response`]
/// bounds, but parses incrementally from a stream.
async fn read_tcp_response(recv: &mut RecvStream) -> Result<(bool, String)> {
    let mut status = [0u8; 1];
    read_exact(recv, &mut status).await?;

    let msg_len = read_varint(recv).await?;
    if msg_len > MAX_MESSAGE_LENGTH as u64 {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "message length out of range",
        ));
    }
    let mut msg_buf = vec![0u8; msg_len as usize];
    read_exact(recv, &mut msg_buf).await?;
    let msg = String::from_utf8(msg_buf)
        .map_err(|_| Error::new(ErrorKind::InvalidFrame, "message is not valid UTF-8"))?;

    let pad_len = read_varint(recv).await?;
    if pad_len > MAX_PADDING_LENGTH as u64 {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "padding length out of range",
        ));
    }
    discard_exact(recv, pad_len as usize).await?;

    Ok((status[0] == 0, msg))
}

/// Fill `buf` completely from the stream (cancel-safe reads).
async fn read_exact(recv: &mut RecvStream, buf: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match recv.read(&mut buf[filled..]).await {
            Ok(Some(0)) | Ok(None) => {
                return Err(Error::new(ErrorKind::Truncated, "stream ended mid-field"));
            }
            Ok(Some(n)) => filled += n,
            Err(e) => return Err(map_read_error(e)),
        }
    }
    Ok(())
}

/// Read one QUIC varint from the stream (width derived from the first byte's
/// prefix, RFC 9000 §16 — same encoding as [`varint`]).
async fn read_varint(recv: &mut RecvStream) -> Result<u64> {
    let mut buf = [0u8; 8];
    read_exact(recv, &mut buf[..1]).await?;
    let width = 1usize << (buf[0] >> 6); // prefix 00/01/10/11 → 1/2/4/8
    if width > 1 {
        read_exact(recv, &mut buf[1..width]).await?;
    }
    let (value, _) = varint::parse(&buf[..width])?;
    Ok(value)
}

/// Discard exactly `len` bytes from the stream in scratch-sized chunks
/// (padding is never inspected — reference `io.CopyN(io.Discard, ...)`).
async fn discard_exact(recv: &mut RecvStream, len: usize) -> Result<()> {
    const SCRATCH: usize = 1024;
    let mut scratch = [0u8; SCRATCH];
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(SCRATCH);
        match recv.read(&mut scratch[..take]).await {
            Ok(Some(0)) | Ok(None) => {
                return Err(Error::new(ErrorKind::Truncated, "stream ended mid-padding"));
            }
            Ok(Some(n)) => remaining -= n,
            Err(e) => return Err(map_read_error(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_harness::{self, LcgRng};

    /// Server side: parse the inbound request frame (0x401 + addr + padding),
    /// returning the address. Mirrors the reference `ReadTCPRequest` bounds by
    /// reusing [`frame::decode_tcp_request`]; reads until the frame is complete.
    async fn read_request(recv: &mut RecvStream) -> Result<String> {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            if buf.len() >= 2 {
                // Первый варинт — тип кадра (0x401); тело — после него.
                // `parse` возвращает (значение, ширина в байтах).
                let (_, fw) = varint::parse(&buf)?;
                match frame::decode_tcp_request(&buf[fw..]) {
                    Ok((addr, _consumed)) => return Ok(addr),
                    Err(e) if e.kind() == ErrorKind::Truncated => {} // нужно больше
                    Err(e) => return Err(e),
                }
            }
            match recv.read(&mut chunk).await {
                Ok(Some(0)) | Ok(None) => {
                    return Err(Error::new(ErrorKind::Truncated, "stream ended mid-request"));
                }
                Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(map_read_error(e)),
            }
        }
    }

    /// Handshake против сервера, пишущего сырой ответ `response` (для тестов
    /// разбора/отказов). Возвращает результат handshake (сессия не
    /// используется вызывающим — endpoint'ы умирают с концом функции).
    async fn handshake_with_raw_response(response: Vec<u8>, timeout: Duration) -> Result<()> {
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            // accept_bi() → (SendStream, RecvStream): пишем ответ в send.
            if let Ok((mut send, _recv)) = server_conn.accept_bi().await {
                let _ = send.write_all(&response).await;
                let _ = send.finish();
            }
        });
        let mut rng = LcgRng(13);
        let result = TcpSession::handshake(&pair.client, "127.0.0.1:9", &mut rng, timeout)
            .await
            .map(|_| ());
        handle.abort();
        result
    }

    #[tokio::test]
    async fn handshake_success_then_tunnel_echo_and_close() {
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            // accept_bi() → (SendStream, RecvStream).
            let (mut send, mut recv) = server_conn.accept_bi().await.expect("accept_bi");
            let addr = read_request(&mut recv).await.expect("request");
            assert_eq!(addr, "127.0.0.1:9", "адрес запроса на wire");
            // Успешный ответ + паддинг (проверяется, что он сбрасывается).
            let resp = frame::encode_tcp_response(true, "", b"pad").unwrap();
            send.write_all(&resp).await.expect("write resp");
            // Эхо-петля до EOF от клиента.
            let mut buf = [0u8; 256];
            loop {
                match recv.read(&mut buf).await {
                    Ok(Some(0)) | Ok(None) => break,
                    Ok(Some(n)) => {
                        send.write_all(&buf[..n]).await.expect("echo");
                    }
                    Err(_) => break,
                }
            }
            let _ = send.finish();
        });

        let mut rng = LcgRng(2);
        let mut session = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_secs(10),
        )
        .await
        .expect("handshake");

        // Туннель: пишем "ping", читаем эхо.
        session.write(b"ping").await.expect("write");
        let mut got = Vec::new();
        while got.len() < 4 {
            let mut tmp = [0u8; 8];
            let n = session.read(&mut tmp).await.expect("read");
            assert!(n > 0, "преждевременный EOF эха");
            got.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(got, b"ping");

        // Graceful close: клиент шлёт FIN; эхо-петля сервера получает EOF.
        session.close();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("сервер не завершился после close")
            .expect("паника сервера");
        // pair (endpoint'ы) жив до конца теста; сессия закрыта выше.
        drop(pair);
    }

    #[tokio::test]
    async fn handshake_status_1_returns_dial_failed_with_context() {
        // Сервер отказывает: status=1 + сообщение → DialFailed + context.
        let resp = frame::encode_tcp_response(false, "go away", b"").unwrap();
        let err = handshake_with_raw_response(resp, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DialFailed);
        assert_eq!(err.detail(), "server refused dial");
        assert_eq!(
            err.context(),
            Some("go away"),
            "сообщение сервера в контексте"
        );
    }

    #[tokio::test]
    async fn handshake_msg_len_out_of_range() {
        // msgLen > MAX_MESSAGE_LENGTH через 8-байтный варинт (значение
        // 2049 > 2048) → InvalidFrame до чтения сообщения.
        let mut resp = vec![0x00]; // status ok
        varint::append(&mut resp, MAX_MESSAGE_LENGTH as u64 + 1).unwrap();
        let err = handshake_with_raw_response(resp, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
        assert_eq!(err.detail(), "message length out of range");
    }

    #[tokio::test]
    async fn handshake_pad_len_out_of_range() {
        // status ok, msgLen=0, padLen > MAX_PADDING_LENGTH → InvalidFrame.
        let mut resp = vec![0x00];
        varint::append(&mut resp, 0).unwrap(); // пустое сообщение
        varint::append(&mut resp, MAX_PADDING_LENGTH as u64 + 1).unwrap();
        let err = handshake_with_raw_response(resp, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
        assert_eq!(err.detail(), "padding length out of range");
    }

    #[tokio::test]
    async fn handshake_msg_not_utf8() {
        // msgLen=2, байты не-UTF-8 → InvalidFrame.
        let mut resp = vec![0x00];
        varint::append(&mut resp, 2).unwrap();
        resp.extend_from_slice(&[0xff, 0xfe]);
        let err = handshake_with_raw_response(resp, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
        assert_eq!(err.detail(), "message is not valid UTF-8");
    }

    #[tokio::test]
    async fn handshake_truncated_msg_field() {
        // msgLen=10, но прислано 5 байт и FIN → Truncated "mid-field".
        let mut resp = vec![0x00];
        varint::append(&mut resp, 10).unwrap();
        resp.extend_from_slice(b"short");
        let err = handshake_with_raw_response(resp, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Truncated);
        assert_eq!(err.detail(), "stream ended mid-field");
    }

    #[tokio::test]
    async fn handshake_truncated_padding() {
        // msgLen=0, padLen=100, но 3 байта и FIN → Truncated "mid-padding".
        let mut resp = vec![0x00];
        varint::append(&mut resp, 0).unwrap();
        varint::append(&mut resp, 100).unwrap();
        resp.extend_from_slice(&[1, 2, 3]);
        let err = handshake_with_raw_response(resp, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Truncated);
        assert_eq!(err.detail(), "stream ended mid-padding");
    }

    #[tokio::test]
    async fn handshake_empty_stream_truncated_status() {
        // Сервер шлёт 0 байт и FIN → нет даже status-байта → Truncated.
        let err = handshake_with_raw_response(vec![], Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Truncated);
        assert_eq!(err.detail(), "stream ended mid-field");
    }

    #[tokio::test]
    async fn handshake_no_response_times_out() {
        // Сервер принимает стрим, читает запрос, но НЕ отвечает → таймаут.
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            // accept_bi() → (SendStream, RecvStream): читаем запрос, держим
            // стрим открытым без ответа.
            if let Ok((_send, mut recv)) = server_conn.accept_bi().await {
                let _ = read_request(&mut recv).await;
                // Держим стрим открытым без ответа.
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let mut rng = LcgRng(3);
        let err = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "read response timed out");
        handle.abort();
        drop(pair);
    }

    #[tokio::test]
    async fn handshake_rng_failure_propagates() {
        // Сбойный Rng на паддинге запроса → CsprngFailure ДО записи.
        let pair = test_harness::quinn_pair().await;
        let mut rng = crate::test_harness::FailRng;
        let err = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CsprngFailure);
        drop(pair);
    }

    /// read_varint: ширины 4 и 8 байт (ветка `width > 1`) + сброс большого
    /// паддинга (> SCRATCH=1024, цикл discard_exact).
    #[tokio::test]
    async fn read_varint_widths_and_large_padding() {
        // 4-байтный варинт msgLen (=5) + сообщение "hello" + пустой паддинг.
        let mut resp4 = vec![0x00];
        resp4.extend_from_slice(&[0x80, 0x00, 0x00, 0x05]); // 5 как 4-байтный
        resp4.extend_from_slice(b"hello");
        resp4.push(0x00); // padLen = 0
        assert!(
            handshake_with_raw_response(resp4, Duration::from_secs(10))
                .await
                .is_ok()
        );

        // 8-байтный варинт msgLen (=7) + сообщение + пустой паддинг.
        let mut resp8 = vec![0x00];
        resp8.extend_from_slice(&[0xc0, 0, 0, 0, 0, 0, 0, 7]); // 7 как 8-байтный
        resp8.extend_from_slice(b"1234567");
        resp8.push(0x00);
        assert!(
            handshake_with_raw_response(resp8, Duration::from_secs(10))
                .await
                .is_ok()
        );

        // Паддинг 2000 байт (> SCRATCH 1024) → цикл discard_exact.
        let mut resp = vec![0x00];
        varint::append(&mut resp, 0).unwrap(); // пустое сообщение
        varint::append(&mut resp, 2000).unwrap();
        resp.extend_from_slice(&[0x61u8; 2000]);
        assert!(
            handshake_with_raw_response(resp, Duration::from_secs(10))
                .await
                .is_ok()
        );
    }

    // --- Транспортные таймауты рукопожатия (open_bi / write_all) ------------

    /// tcp.rs:60: сервер анонсирует лимит bidi-стримов = 0 → `open_bi`
    /// клиента паркуется (квота пира исчерпана) → "open stream timed out".
    #[tokio::test]
    async fn handshake_open_stream_timeout() {
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
        let pair =
            test_harness::quinn_pair_with_both(quinn::TransportConfig::default(), server_transport)
                .await;
        let mut rng = LcgRng(41);
        let err = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_millis(500),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "open stream timed out");
        drop(pair);
    }

    /// tcp.rs:69: приёмное окно стрима сервера = 1 байт → `write_all`
    /// запроса клиента встаёт на flow control после первого байта →
    /// "write request timed out".
    #[tokio::test]
    async fn handshake_write_request_timeout() {
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.stream_receive_window(VarInt::from_u32(1));
        let pair =
            test_harness::quinn_pair_with_both(quinn::TransportConfig::default(), server_transport)
                .await;
        let mut rng = LcgRng(42);
        let err = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_millis(500),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "write request timed out");
        drop(pair);
    }

    // --- TcpSession::read: EOF и ошибка сброса -----------------------------

    /// tcp.rs:97: пир штатно завершил стрим (FIN) → `read` возвращает
    /// `Ok(0)` (EOF, не ошибка).
    #[tokio::test]
    async fn read_returns_zero_on_peer_finish() {
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            if let Ok((mut send, mut recv)) = server_conn.accept_bi().await {
                let _ = read_request(&mut recv).await;
                let resp = frame::encode_tcp_response(true, "", b"").unwrap();
                let _ = send.write_all(&resp).await;
                let _ = send.finish(); // чистый FIN → EOF у клиента.
            }
        });
        let mut rng = LcgRng(43);
        let mut session = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_secs(10),
        )
        .await
        .expect("handshake");
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(10), session.read(&mut buf))
            .await
            .expect("timeout")
            .expect("чтение после FIN — не ошибка");
        assert_eq!(n, 0, "EOF → Ok(0)");
        handle.abort();
        drop(pair);
    }

    /// tcp.rs:98: пир сбросил стрим (RESET_STREAM) → `read` мапит ошибку
    /// (map_read_error: Closed / "stream reset by peer").
    /// Порядок детерминирован: сервер делает reset только ПОСЛЕ сигнала,
    /// что клиент уже разобрал ответ (хендшейк завершён), — иначе
    /// reset «съел» бы ответ до разбора хендшейка (гонка).
    #[tokio::test]
    async fn read_maps_stream_reset_error() {
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            if let Ok((mut send, mut recv)) = server_conn.accept_bi().await {
                let _ = read_request(&mut recv).await;
                let resp = frame::encode_tcp_response(true, "", b"").unwrap();
                let _ = send.write_all(&resp).await;
                // Ждём сигнал: клиент разобрал ответ (хендшейк завершён).
                let _ = rx.await;
                let _ = send.reset(VarInt::from_u32(1));
            }
        });
        let mut rng = LcgRng(44);
        let mut session = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_secs(10),
        )
        .await
        .expect("handshake");
        // Хендшейк завершён → ответ потреблён; разрешаем reset.
        tx.send(()).expect("серверный таск жив");
        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(10), session.read(&mut buf))
            .await
            .expect("timeout")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "stream reset by peer");
        handle.abort();
        drop(pair);
    }

    /// tcp.rs:160: сервер сбросил стрим после получения запроса (без
    /// ответа) → `read_exact` разбора ответа мапит ошибку сброса.
    #[tokio::test]
    async fn handshake_read_exact_maps_reset_error() {
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            if let Ok((mut send, mut recv)) = server_conn.accept_bi().await {
                let _ = read_request(&mut recv).await;
                // Запрос прочитан (запись клиента успела) → RESET без ответа.
                let _ = send.reset(VarInt::from_u32(1));
            }
        });
        let mut rng = LcgRng(45);
        let err = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "stream reset by peer");
        handle.abort();
        drop(pair);
    }

    /// End-to-end: сервер прислал заголовок ответа с padLen>0, но сбросил
    /// стрим до выдачи паддинга → хендшейк мапит ошибку сброса стрима.
    /// Линия 192 (ама ошибки в `discard_exact`) этой гонкой детерминированно
    /// НЕ достигается: quinn чистит буфер приёма на RESET_STREAM (quinn-proto
    /// `recv.rs::reset` - "Nuke buffers so that future reads fail
    /// immediately"), поэтому «header + немедленный reset» фактически
    /// выигрывается чтением заголовка (путь строки 160). Линию 192
    /// покрывает `discard_exact_maps_reset_deterministically` ниже.
    #[tokio::test]
    async fn handshake_discard_exact_maps_reset_error() {
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            if let Ok((mut send, mut recv)) = server_conn.accept_bi().await {
                let _ = read_request(&mut recv).await;
                // Заголовок: status=0, msgLen=0, padLen=50 — без паддинга.
                let mut header = vec![0x00];
                varint::append(&mut header, 0).unwrap();
                varint::append(&mut header, 50).unwrap();
                let _ = send.write_all(&header).await;
                let _ = send.reset(VarInt::from_u32(1));
            }
        });
        let mut rng = LcgRng(46);
        let err = TcpSession::handshake(
            &pair.client,
            "127.0.0.1:9",
            &mut rng,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        // Любой порядок гонок (сброс раньше заголовка или на паддинге)
        // маппится в одну и ту же ошибку сброса стрима.
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "stream reset by peer");
        handle.abort();
        drop(pair);
    }

    /// tcp.rs:192: ДЕТЕРМИНИРОВАННЫЙ триггер амы ошибки сброса в
    /// `discard_exact`. Вызов напрямую на стриме, где пир сделал reset,
    /// НЕ прислав данных: `read` не имеет буферизованных байт, поэтому
    /// `Err(Reset)` — единственный возможный исход (Pending → приходит
    /// reset → Err). Хендшейк-тест выше эту строку детерминированно не
    /// покрывает: quinn чистит буфер приёма на RESET_STREAM, поэтому
    /// «заголовок + немедленный reset» проигрывает гонку чтению заголовка
    /// (путь строки 160).
    ///
    /// Клиент шлёт 1 байт: в QUIC стрим становится видимому пиру только
    /// с первым фреймом — чисто `open_bi`-стрим серверу не виден,
    /// `accept_bi` висел бы вечно, и соединение ушло бы в idle-таймаут
    /// (эмпирика: 30s → ConnectionLost → Io). Байт — на стороне отправки
    /// клиента, на его `recv` не влияет: reset сервера даёт `Err(Reset)`
    /// детерминированно.
    #[tokio::test]
    async fn discard_exact_maps_reset_deterministically() {
        let pair = test_harness::quinn_pair().await;
        let server_conn = pair.server.clone();
        let handle = tokio::spawn(async move {
            if let Ok((mut send, _recv)) = server_conn.accept_bi().await {
                // Reset без отправки паддинга: клиентскому чтению нечего
                // получать — исход детерминирован.
                let _ = send.reset(VarInt::from_u32(1));
            }
        });
        let (mut client_send, mut client_recv) = pair.client.open_bi().await.unwrap();
        // 1 байт, чтобы accept_bi сервера увидел стрим (QUIC: стрим
        // инициируется первым фреймом).
        client_send.write_all(&[0x00]).await.unwrap();
        let err = discard_exact(&mut client_recv, 50).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "stream reset by peer");
        handle.abort();
        drop(pair);
    }
}
