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
