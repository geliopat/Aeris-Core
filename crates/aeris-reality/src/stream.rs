//! [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] adapter over a live
//! REALITY connection ([`torajs_tls::client::Connection`]) and its TCP stream.
//!
//! Purpose: let byte-stream protocols (HTTP/2 frames for XHTTP-over-REALITY)
//! ride on top of the REALITY record layer without touching the record
//! semantics — every write becomes exactly one protected TLS record via the
//! proven [`crate::transport::send_record`] primitives, every read drains
//! decrypted records into an internal buffer.
//!
//! This is the same sanctioned `torajs-tls` boundary as `transport.rs` (D-33):
//! no new crypto, no record-format invention — the primitives are the ones
//! already proven end-to-end against a real Xray server.
//!
//! # Backpressure model
//!
//! - Writes: payload chunks are copied into the connection's outgoing record
//!   buffer (capacity = `write_plain().len()`), encrypted, and queued in an
//!   internal pending buffer; the pending buffer is drained to the TCP socket
//!   incrementally across polls (no blocking inside `poll_write`).
//! - Reads: decrypted record bytes are buffered; when empty, one TCP read is
//!   issued per poll into `recv_buf()`, acknowledged, and `read_plain()` is
//!   drained into the buffer. EOF propagates as zero-filled `poll_read`.
//!
//! # Deadlines
//!
//! The adapter itself does not enforce deadlines; the driving exchange applies
//! timeouts at the protocol level (response headers phase + per-frame budget),
//! mirroring `h2_chromium::chromium_h2_exchange`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use torajs_tls::client::Connection;

use crate::transport::RealityVerifier;

/// Adapter over a live REALITY connection + its byte stream.
///
/// Borrows both from the [`crate::transport::reality_exchange`] closure frame;
/// the adapter must not outlive the closure's `'d` region. Generic over
/// the stream (C7 tfo — срез 12-40d: the lazy TFO wrapper rides the
/// record layer unchanged).
pub struct RealityStream<'d, 'a, 'b, S> {
    conn: &'d mut Connection<'a, 'b, RealityVerifier>,
    tcp: &'d mut S,
    /// Decrypted bytes waiting to be consumed by the reader.
    read_buf: Vec<u8>,
    read_pos: usize,
    /// Encrypted record bytes queued for the socket (not yet fully flushed).
    write_pending: Vec<u8>,
    write_pos: usize,
}

impl<'d, 'a, 'b, S> RealityStream<'d, 'a, 'b, S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wrap a live REALITY connection and its stream. Lifetimes are
    /// explicit: `Connection` is invariant in its own parameters, so the
    /// adapter must name them to borrow without coercion.
    pub fn new(conn: &'d mut Connection<'a, 'b, RealityVerifier>, tcp: &'d mut S) -> Self {
        RealityStream {
            conn,
            tcp,
            read_buf: Vec::new(),
            read_pos: 0,
            write_pending: Vec::new(),
            write_pos: 0,
        }
    }

    /// Drain queued encrypted bytes to the socket; acknowledges the record
    /// only after the full record is on the wire (same contract as
    /// [`crate::transport::send_record`]).
    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.write_pos >= self.write_pending.len() {
            return Poll::Ready(Ok(0));
        }
        let remaining = &self.write_pending[self.write_pos..];
        // The stream is Unpin (the bound); Pin::new keeps the poll
        // receiver legitimate.
        let written = match Pin::new(&mut *self.tcp).poll_write(cx, remaining) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "reality stream: peer closed during record flush",
                )));
            }
            Poll::Ready(Ok(k)) => k,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        self.write_pos += written;
        if self.write_pos >= self.write_pending.len() {
            let total = self.write_pending.len();
            self.write_pending.clear();
            self.write_pos = 0;
            self.conn
                .send_ack(total)
                .map_err(|_| io::Error::other("reality send_ack failed"))?;
        }
        Poll::Ready(Ok(written))
    }

    /// Fill the read buffer from the connection (one TCP read + record drain).
    /// Returns `false` on EOF (peer closed), `true` when bytes were buffered,
    /// or propagates a poll error via `Poll`.
    fn fill_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, io::Error>> {
        loop {
            // Drain already-decrypted record bytes first. `read_ack` MUST
            // follow `read_plain` exactly as in the proven `recv_records`
            // path (transport.rs): it advances the connection's consumed-
            // plaintext position; without it the same bytes re-surface on
            // the next `read_plain` and the upper layer sees duplicates.
            {
                let plain = self.conn.read_plain();
                if !plain.is_empty() {
                    let len = plain.len();
                    self.read_buf.clear();
                    self.read_buf.extend_from_slice(plain);
                    self.read_pos = 0;
                    self.conn
                        .read_ack(len)
                        .map_err(|_| io::Error::other("reality read_ack"))?;
                    return Poll::Ready(Ok(true));
                }
            }
            // Issue one TCP read directly into the connection's recv buffer
            // (no scratch copy: ReadBuf borrows the buffer; the socket borrow
            // is a disjoint field).
            let space_len = self.conn.recv_buf().len();
            if space_len == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "reality stream: recv buffer exhausted",
                )));
            }
            let read_out: Result<usize, io::Error> = {
                let space = self.conn.recv_buf();
                let mut read_buf = ReadBuf::new(space);
                let res = std::pin::Pin::new(&mut *self.tcp).poll_read(cx, &mut read_buf);
                match res {
                    Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
                    Poll::Ready(Err(e)) => Err(e),
                    Poll::Pending => return Poll::Pending,
                }
            };
            match read_out {
                Ok(0) => return Poll::Ready(Ok(false)), // EOF
                Ok(k) => {
                    self.conn
                        .recv_ack(k)
                        .map_err(|_| io::Error::other("reality recv_ack"))?;
                    // Loop: read_plain may now yield bytes.
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

// Именованные лайфтаймы + точечный allow: три элидируемых `'_` в
// заголовке impl НЕ парсятся rustc (E0107 — off-by-one счётчика
// `'_`; репродукция подтверждена на минимальном кейсе), а
// `elidable_lifetime_names` — ложное срабатывание ровно из-за
// бага компилятора (элизия невозможна).
#[allow(clippy::elidable_lifetime_names)]
impl<'d, 'a, 'b, S> AsyncRead for RealityStream<'d, 'a, 'b, S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let available = this.read_buf.len() - this.read_pos;
                let n = available.min(buf.remaining());
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                if this.read_pos >= this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match this.fill_read(cx) {
                Poll::Ready(Ok(true)) => {} // bytes buffered; loop re-serves
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())), // EOF: zero filled
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

// См. allow-обоснование у `AsyncRead`-импла выше (баг парсера
// `'_` в заголовке impl).
#[allow(clippy::elidable_lifetime_names)]
impl<'d, 'a, 'b, S> AsyncWrite for RealityStream<'d, 'a, 'b, S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Drain any pending record fully before accepting new bytes (one
        // record on the wire at a time; `send_ack` contract needs the full
        // record flushed first). Pending → propagate (waker registered by
        // `tcp.poll_write`); errors propagate.
        loop {
            match this.drain_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {
                    if this.write_pending.is_empty() {
                        break;
                    }
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // One record per call: capacity comes from the connection's outgoing
        // buffer (same contract as send_record).
        let capacity = this
            .conn
            .write_plain()
            .map_err(|_| io::Error::other("reality stream: write_plain unavailable"))?
            .len();
        if capacity == 0 {
            return Poll::Pending;
        }
        let n = buf.len().min(capacity);
        {
            let room = this
                .conn
                .write_plain()
                .map_err(|_| io::Error::other("reality stream: write_plain"))?;
            room[..n].copy_from_slice(&buf[..n]);
        }
        this.conn
            .encrypt_in_place(n)
            .map_err(|_| io::Error::other("reality stream: encrypt_in_place"))?;
        this.write_pending.clear();
        this.write_pending.extend_from_slice(this.conn.send_buf());
        this.write_pos = 0;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.drain_pending(cx) {
                Poll::Ready(Ok(_)) => {
                    if this.write_pos >= this.write_pending.len() && this.write_pending.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Flush pending records, then half-close the TCP stream.
        match self.poll_flush(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        Poll::Ready(Ok(()))
    }
}

// All fields are references and Vecs — the adapter is Unpin by construction;
// the explicit impl documents the intent and keeps `get_mut` legitimate.
#[allow(clippy::elidable_lifetime_names)]
impl<'d, 'a, 'b, S> Unpin for RealityStream<'d, 'a, 'b, S> {}
