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

    /// Split the session into INDEPENDENT read/write halves (M-16д —
    /// паритет сплита `aeris-anytls`/`aeris-trojan`/`aeris-vmess`:
    /// TUN-мост требует ДВЕ независимые владеющие половины
    /// конкурентных направлений). [`TcpSession`] НЕ реализует `Drop` —
    /// сплит есть ПРОСТАЯ полевая разборка (без `mem::replace`).
    ///
    /// Drop-семантика полов (контракт quinn 0.11 — проверено по
    /// исходникам `SendStream::drop`/`RecvStream::drop`):
    /// * Drop [`TcpWriteHalf`] — quinn `SendStream` сам шлёт FIN
    ///   (`Drop` вызывает `finish()`) — best-effort graceful close
    ///   (семантика [`TcpSession::close`]);
    /// * Drop [`TcpReadHalf`] — приём прекращается (очистка
    ///   quinn `RecvStream`).
    pub fn split(self) -> (TcpReadHalf, TcpWriteHalf) {
        let TcpSession { send, recv } = self;
        (TcpReadHalf { recv }, TcpWriteHalf { send })
    }

    /// Read tunnel data into `buf`.
    ///
    /// Returns `Ok(0)` at a clean peer finish (EOF — reference `io.EOF`).
    /// Cancel-safe (quinn [`quinn::RecvStream::read`] contract).
    ///
    /// M-16д: тело — [`tcp_body_read`] (единое; [`TcpReadHalf`]
    /// делегирует в него же — AGENTS §3).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_body_read(&mut self.recv, buf).await
    }

    /// Write tunnel data (flow-control aware: waits for send-window space).
    ///
    /// M-16д: тело — [`tcp_body_write`] (единое; [`TcpWriteHalf`]
    /// делегирует в него же — AGENTS §3).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        tcp_body_write(&mut self.send, data).await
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
// Split halves (M-16д — паритет-программа отложенных протоколов)
// ---------------------------------------------------------------------------

/// TCP-приёмная половина сплита (M-16д): доставляет байты туннеля
/// пира. Drop — приём прекращается (контракт quinn `RecvStream`).
pub struct TcpReadHalf {
    recv: RecvStream,
}

impl TcpReadHalf {
    /// Read tunnel data into `buf` (единое тело [`tcp_body_read`]).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_body_read(&mut self.recv, buf).await
    }
}

impl std::fmt::Debug for TcpReadHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpReadHalf").finish_non_exhaustive()
    }
}

/// TCP-записьная половина сплита (M-16д): пишет байты туннеля.
/// Drop — best-effort FIN (контракт quinn `SendStream`: `Drop`
/// вызывает `finish()`).
pub struct TcpWriteHalf {
    send: SendStream,
}

impl TcpWriteHalf {
    /// Write tunnel data (единое тело [`tcp_body_write`]).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        tcp_body_write(&mut self.send, data).await
    }
}

impl std::fmt::Debug for TcpWriteHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpWriteHalf").finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Единые тела (M-16д — `TcpSession` и половины делегируют, логика НЕ
// дублируется (AGENTS §3); прецедент `aeris-anytls::stream_body_*`)
// ---------------------------------------------------------------------------

/// TCP-тело: приём (единое для [`TcpSession::read`] и
/// [`TcpReadHalf::read`]).
async fn tcp_body_read(recv: &mut RecvStream, buf: &mut [u8]) -> Result<usize> {
    match recv.read(buf).await {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Ok(0),
        Err(e) => Err(map_read_error(e)),
    }
}

/// TCP-тело: запись (единое для [`TcpSession::write`] и
/// [`TcpWriteHalf::write`]).
async fn tcp_body_write(send: &mut SendStream, data: &[u8]) -> Result<()> {
    send.write_all(data).await.map_err(map_write_error)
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
