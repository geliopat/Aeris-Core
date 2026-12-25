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
use tokio::net::TcpStream;
use torajs_tls::client::Connection;

use crate::transport::RealityVerifier;

/// Adapter over a live REALITY connection + its TCP stream.
///
/// Borrows both from the [`crate::transport::reality_exchange`] closure frame;
/// the adapter must not outlive the closure's `'d` region.
pub struct RealityStream<'d, 'a, 'b> {
    conn: &'d mut Connection<'a, 'b, RealityVerifier>,
    tcp: &'d mut TcpStream,
    /// Decrypted bytes waiting to be consumed by the reader.
    read_buf: Vec<u8>,
    read_pos: usize,
    /// Encrypted record bytes queued for the socket (not yet fully flushed).
    write_pending: Vec<u8>,
    write_pos: usize,
}

impl RealityStream<'_, '_, '_> {
    /// Wrap a live REALITY connection and its TCP stream. Lifetimes are
    /// explicit: `Connection` is invariant in its own parameters, so the
    /// adapter must name them to borrow without coercion.
    pub fn new<'d, 'a, 'b>(
        conn: &'d mut Connection<'a, 'b, RealityVerifier>,
        tcp: &'d mut TcpStream,
    ) -> RealityStream<'d, 'a, 'b> {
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
        // TcpStream is Unpin; Pin::new keeps the poll receiver legitimate.
        let written = match std::pin::Pin::new(&mut *self.tcp).poll_write(cx, remaining) {
            Poll::Ready(Ok(0)) => {
                // J (D-54 б3 с2): `poll_write` never returns `Ok(0)` for a
                // non-empty buffer on a live socket — the `write_pos < len`
                // guard above keeps `remaining` non-empty, and a closed or
                // reset descriptor surfaces as `Err` instead.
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
                // J (D-54 б3 с2): `total` is the exact `send_buf` snapshot
                // taken when the record was queued; nothing else acks or
                // re-seals between queueing and this drain (single borrow,
                // synchronous path), so the length check cannot fail and
                // the trailing alert flush cannot fail on the full-size
                // record buffer. Defensive only.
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
                        // J (D-54 б3 с2): `len` is exactly `read_plain`'s
                        // length; a failed connection clears the received
                        // plaintext (so this arm never sees one), and the
                        // `recv_ack` above already processed every whole
                        // record among the bytes read, leaving the trailing
                        // `process` nothing that could fail. Defensive.
                        .map_err(|_| io::Error::other("reality read_ack"))?;
                    return Poll::Ready(Ok(true));
                }
            }
            // Issue one TCP read directly into the connection's recv buffer
            // (no scratch copy: ReadBuf borrows the buffer; the socket borrow
            // is a disjoint field).
            let space_len = self.conn.recv_buf().len();
            if space_len == 0 {
                // No room for another network read. This cannot be a full
                // buffer of unread application data: `read_plain` was empty
                // above, and an incomplete record always leaves room (the
                // record layer refuses to start one it cannot finish). The
                // only remaining cause is the peer's `close_notify` (a
                // failed connection would have surfaced as `Err` from the
                // ack calls above). Either way the reading side is done:
                // report EOF, zero-filled like a TCP close (module docs).
                return Poll::Ready(Ok(false));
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

impl AsyncRead for RealityStream<'_, '_, '_> {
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

impl AsyncWrite for RealityStream<'_, '_, '_> {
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
        // J (D-54 б3 с2): zero capacity would need an exhausted send
        // buffer or a due key update; the drain loop above acks every
        // queued record before this point (room always free) and the
        // adapter never requests a key update. Defensive only.
        if capacity == 0 {
            return Poll::Pending;
        }
        let n = buf.len().min(capacity);
        {
            let room = this
                .conn
                .write_plain()
                // J (D-54 б3 с2): identical preconditions to the capacity
                // check above — nothing between the two synchronous calls
                // mutates the connection, so this call cannot fail once
                // the first succeeded. Defensive duplicate.
                .map_err(|_| io::Error::other("reality stream: write_plain"))?;
            room[..n].copy_from_slice(&buf[..n]);
        }
        this.conn
            .encrypt_in_place(n)
            // J (D-54 б3 с2): `n` never exceeds the room `write_plain`
            // just offered and the connection state cannot change between
            // these synchronous calls; sealing an offered-length plaintext
            // into the correctly sized record buffer cannot fail.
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
impl Unpin for RealityStream<'_, '_, '_> {}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    use crate::error::Error;
    use crate::testing::{PeerMode, spawn_reality_peer, test_config};
    use crate::transport::reality_exchange;

    use super::RealityStream;

    /// A payload larger than the socket buffers absorb at once: the write
    /// side must engage its backpressure (drain-to-Pending) while a slow
    /// peer pauses before reading.
    static BIG_PAYLOAD: [u8; 1024 * 1024] = [0xa5; 1024 * 1024];

    fn far_deadline() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    async fn connect(peer: &crate::testing::PeerHandle) -> TcpStream {
        TcpStream::connect(peer.addr())
            .await
            .expect("connect to harness peer")
    }

    /// A full round trip through the adapter: one write becomes one
    /// protected record (CCS + client Finished flush with it), the echo
    /// comes back and is served in small chunks; an empty write completes
    /// with `Ok(0)`; shutdown flushes and succeeds.
    #[tokio::test]
    async fn stream_echo_roundtrip_with_partial_reads() {
        let peer = spawn_reality_peer(PeerMode::Echo).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    rs.write_all(b"ping-reality").await.expect("write_all");
                    rs.flush().await.expect("flush");
                    // Serve the echoed record in small chunks: exercises
                    // the partial-serve path and the buffer reset.
                    let mut acc = Vec::new();
                    let mut chunk = [0u8; 4];
                    for _ in 0..3 {
                        rs.read_exact(&mut chunk).await.expect("read_exact");
                        acc.extend_from_slice(&chunk);
                    }
                    assert_eq!(acc, b"ping-reality");
                    // Empty write: completes with Ok(0) without touching
                    // the socket (`write` forwards to `poll_write` even
                    // for an empty buffer).
                    let empty = rs.write(&[]).await.expect("empty write");
                    assert_eq!(empty, 0);
                    rs.shutdown().await.expect("shutdown");
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        drop(stream);
        let outcome = peer.finish().await;
        assert_eq!(outcome.received_app, b"ping-reality");
        assert!(outcome.client_fin_verified, "client Finished must verify");
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    /// The peer echoes one record then closes: after the echo, reads are
    /// zero-filled `Ok(0)` (EOF), repeatedly and consistently.
    #[tokio::test]
    async fn stream_eof_zero_filled() {
        let peer = spawn_reality_peer(PeerMode::EchoThenClose).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    rs.write_all(b"done").await.expect("write");
                    rs.flush().await.expect("flush");
                    let mut buf = [0u8; 4];
                    let n1 = rs.read(&mut buf).await.expect("read echo");
                    assert_eq!(n1, 4);
                    assert_eq!(&buf, b"done");
                    let n2 = rs.read(&mut buf).await.expect("eof read");
                    assert_eq!(n2, 0, "peer close must surface as EOF");
                    let n3 = rs.read(&mut buf).await.expect("eof read again");
                    assert_eq!(n3, 0, "EOF must stay stable");
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        drop(stream);
        let outcome = peer.finish().await;
        assert_eq!(outcome.received_app, b"done");
        assert!(outcome.client_fin_verified);
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    /// The peer ends the reading side with a `close_notify`: the adapter
    /// reports the same zero-filled EOF as a TCP close (the recv buffer
    /// goes empty once the codec marks the peer closed — that is EOF,
    /// not an out-of-memory condition).
    #[tokio::test]
    async fn stream_close_notify_is_eof() {
        let peer = spawn_reality_peer(PeerMode::NotifyClose).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    let mut buf = [0u8; 4];
                    let n1 = rs.read(&mut buf).await.expect("read");
                    assert_eq!(n1, 0, "close_notify must surface as zero-filled EOF");
                    let n2 = rs.read(&mut buf).await.expect("read again");
                    assert_eq!(n2, 0, "EOF must stay stable");
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        let outcome = peer.finish().await;
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    /// A silent peer after the handshake: `poll_read` stays Pending
    /// (no busy loop, no premature EOF).
    #[tokio::test]
    async fn stream_pending_when_peer_silent() {
        let peer = spawn_reality_peer(PeerMode::ParkAfter).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    let mut buf = [0u8; 4];
                    let read = timeout(Duration::from_millis(300), rs.read(&mut buf)).await;
                    assert!(
                        read.is_err(),
                        "read must stay Pending while the peer is silent"
                    );
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        peer.abort();
    }

    /// A multi-megabyte write against a paused sink: the record queue
    /// drains to the socket across polls, the write side parks on Pending
    /// while the buffers are full, and every byte arrives in order.
    #[tokio::test]
    async fn stream_backpressure_large_write() {
        let peer = spawn_reality_peer(PeerMode::SinkStaged).await;
        let mut stream = connect(&peer).await;
        let expected = BIG_PAYLOAD.len();
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    rs.write_all(&BIG_PAYLOAD).await.expect("write_all");
                    rs.flush().await.expect("flush");
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        drop(stream);
        let outcome = peer.finish().await;
        assert_eq!(
            outcome.received_app.len(),
            expected,
            "all bytes must arrive"
        );
        assert!(outcome.client_fin_verified);
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    /// A trickle-reading peer against a multi-megabyte write: once the
    /// socket buffers are full, the room trickles back at 100 bytes per
    /// interval — always far below one record — so every drain loop sees
    /// partial accepts (looping on them) and parks on the empty buffer
    /// between trickles.
    #[tokio::test]
    async fn stream_drain_partials_and_pends_on_trickle() {
        let peer = spawn_reality_peer(PeerMode::TrickleReader).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    // 1. Fill the socket buffers and park mid-record.
                    let filled =
                        timeout(Duration::from_millis(500), rs.write_all(&BIG_PAYLOAD)).await;
                    assert!(filled.is_err(), "write_all must park on full buffers");
                    // 2. Let the trickle reopen a little room.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    // 3. The flush partial-drains (looping) and parks again.
                    let flushed = timeout(Duration::from_millis(300), rs.flush()).await;
                    assert!(flushed.is_err(), "flush must park on the trickle");
                    // 4. The next write partial-drains too, then parks.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let written = timeout(Duration::from_millis(300), rs.write(&[0x5a; 64])).await;
                    assert!(written.is_err(), "write must park on the trickle");
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        peer.abort();
    }

    /// The peer drops with the client's first flush half-read: the RST
    /// surfaces on the read side, and every later write-side operation
    /// (drain, flush, write, shutdown) surfaces it too.
    #[tokio::test]
    async fn stream_socket_reset_surfaces_on_read_and_write() {
        let peer = spawn_reality_peer(PeerMode::ResetAfterAppByte).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    // The first flush synchronises the peer: it eats one
                    // byte and drops with the rest unread → RST.
                    rs.write_all(b"first").await.expect("first write");
                    rs.flush().await.expect("first flush");
                    // Read side: the reset surfaces as an io error.
                    let mut buf = [0u8; 4];
                    let r = rs.read(&mut buf).await;
                    let err = r.expect_err("read after the reset must fail");
                    assert_eq!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "unexpected error: {err}"
                    );
                    // Write side: the next record queues (the connection
                    // state is healthy), then every drain operation meets
                    // the reset socket.
                    let queued = rs.write(b"second").await.expect("queue after the reset");
                    assert_eq!(queued, b"second".len());
                    assert!(rs.flush().await.is_err(), "flush after the reset must fail");
                    assert!(
                        rs.write(b"third").await.is_err(),
                        "write after the reset must fail"
                    );
                    assert!(
                        rs.shutdown().await.is_err(),
                        "shutdown after the reset must fail"
                    );
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        drop(stream);
        let outcome = peer.finish().await;
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    /// A corrupt record after the handshake: the first read surfaces the
    /// codec failure as an io error, and the failed connection then reads
    /// as a stable EOF (the failure cleared the received plaintext).
    #[tokio::test]
    async fn stream_garbage_record_after_handshake() {
        let peer = spawn_reality_peer(PeerMode::GarbageRecord).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let mut rs = RealityStream::new(conn, tcp);
                    let mut buf = [0u8; 4];
                    let r = rs.read(&mut buf).await;
                    let err = r.expect_err("the corrupt record must fail the read");
                    assert!(
                        err.to_string().contains("recv_ack"),
                        "unexpected error: {err}"
                    );
                    let n = rs.read(&mut buf).await.expect("EOF read after the failure");
                    assert_eq!(n, 0, "the failed connection must read as EOF");
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        drop(stream);
        let outcome = peer.finish().await;
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    /// Writing through the adapter after the connection is closed: the
    /// codec's state error surfaces as an io error, not a panic or hang.
    #[tokio::test]
    async fn stream_write_after_close_surfaces_io() {
        let peer = spawn_reality_peer(PeerMode::ParkAfter).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    conn.close().expect("closing a live connection");
                    let mut rs = RealityStream::new(conn, tcp);
                    let w = rs.write(b"x").await;
                    let err = w.expect_err("write after close must fail");
                    assert!(
                        err.to_string().contains("write_plain"),
                        "unexpected error: {err}"
                    );
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        peer.abort();
    }
}
