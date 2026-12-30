//! Owned duplex tunnel over a live REALITY connection (A1 compositions).
//!
//! # Problem
//!
//! [`crate::stream::RealityStream`] is a BORROW adapter: it lives only
//! inside the [`crate::transport::reality_exchange`] closure frame,
//! because [`torajs_tls::client::Connection`] borrows its receive/send
//! buffers and handshake flight ("the connection lives where the caller
//! puts it, without an allocator"). Long-lived protocol sessions
//! (VMess/Trojan/Shadowsocks-2022 riding the REALITY record layer —
//! the A1 compositions) must OUTLIVE that closure, and a
//! self-referential owned struct is not expressible without `unsafe`
//! (forbidden crate-wide) or a new dependency (AGENTS §2/§4).
//!
//! # Solution: pump pattern (task + channels)
//!
//! [`reality_dial`] spawns a pump task that owns the byte stream (the
//! caller's dial result — a plain socket or the lazy TFO wrapper), the
//! connection and its buffers in ONE stack frame (the task's own): it
//! drives the handshake through [`crate::transport::reality_exchange`],
//! then copies bytes between the [`crate::stream::RealityStream`]
//! adapter and the caller. The bridge:
//!
//! - **write side** (caller → pump): a [`tokio::io::DuplexStream`]
//!   pipe with a byte-buffered capacity ([`WRITE_BUFFER_BYTES`]);
//!   `poll_write` registers a waker and stalls when full — real
//!   backpressure with correct wakeups (an `mpsc::Sender` has no
//!   poll-based send).
//! - **read side** (pump → caller): a bounded `mpsc` chunk queue
//!   ([`READ_QUEUE_CAPACITY`] chunks; `poll_recv` registers wakers).
//!
//! The caller receives [`RealityTunnel`] — an owned
//! `AsyncRead + AsyncWrite + Unpin + Send` handle. No `unsafe`, no new
//! dependencies, no fork changes: the record-layer primitives are the
//! proven ones, and the copy loop is the same drain/fill discipline
//! `RealityStream` already implements.
//!
//! # Semantics
//!
//! - **Handshake**: the exchange closure runs only after the handshake
//!   completes; it signals success on a oneshot, which `reality_dial`
//!   awaits before returning the tunnel. A handshake failure drops the
//!   sender with the closure → the dial side recovers the real error
//!   from the finished task (no diagnostic loss).
//! - **Deadline**: applies to the handshake only (as in
//!   [`crate::transport::reality_exchange`]); the tunnel then lives as
//!   long as the caller keeps the handle.
//! - **Backpressure**: a full write buffer stalls the caller's writes;
//!   a full read queue stalls the pump's read side; a stalled peer
//!   stalls the pump's write side (single-task copy loop — the
//!   standard tunnel discipline, AGENTS §4 bounded queues). Chunk
//!   boundaries are NOT preserved across the pipe (byte-stream
//!   semantics); the read side delivers chunks of up to [`READ_CHUNK`]
//!   bytes.
//! - **EOF / drop**: peer EOF closes the read side (the caller's reads
//!   return zero, the `RealityStream` convention); [`AsyncWriteExt::shutdown`]
//!   half-closes the pipe (the pump sees EOF and tears down after
//!   draining); dropping the tunnel drops both handles → the pump
//!   exits → the TCP stream drops (tunnel dead — TLS record tunnels
//!   have no useful half-close).
//! - **Cost**: one pipe hop per direction (a buffer copy + wake). No
//!   performance numbers are claimed here (AGENTS §5) — measure at the
//!   bridge layer if needed.
//!
//! This is the same sanctioned `torajs-tls` boundary as
//! [`crate::transport`] / [`crate::stream`] (D-33): no new crypto, no
//! record-format invention.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::config::RealityConfig;
use crate::error::Error;
use crate::stream::RealityStream;
use crate::transport::reality_exchange;

/// Write-side pipe capacity (bytes, caller → pump). One tunnel holds
/// this much un-flushed write budget; larger writes stall (backpressure).
const WRITE_BUFFER_BYTES: usize = 64 * 1024;

/// Read-side bounded queue capacity (chunks, pump → caller).
const READ_QUEUE_CAPACITY: usize = 32;

/// Upper bound of bytes the pump reads from the connection per cycle
/// (one decrypted record drain; mirrors the ss2022 `RAW_READ_CHUNK`
/// precedent).
const READ_CHUNK: usize = 16 * 1024;

/// An owned, long-lived duplex tunnel over a REALITY connection.
///
/// Produced by [`reality_dial`]; implements [`AsyncRead`] +
/// [`AsyncWrite`] so any stream-generic protocol session (`VMess`,
/// Trojan, Shadowsocks-2022, …) rides on top without knowing about
/// the record layer. Drop the handle to tear the tunnel down.
pub struct RealityTunnel {
    /// Caller → pump pipe. `write_closed` after shutdown (further
    /// writes fail broken-pipe deterministically, independent of the
    /// pipe's internal state).
    to_peer: DuplexStream,
    write_closed: bool,
    /// Pump → caller chunk queue. Closed when the pump ends
    /// (peer EOF, tunnel drop, or error).
    from_peer: mpsc::Receiver<Vec<u8>>,
    /// Partially consumed chunk awaiting the reader.
    pending: Vec<u8>,
    pending_pos: usize,
}

impl RealityTunnel {
    /// Test-only constructor over raw handles (the pump side is
    /// supplied by the test; production paths go through
    /// [`reality_dial`]).
    #[cfg(test)]
    fn for_test(to_peer: DuplexStream, from_peer: mpsc::Receiver<Vec<u8>>) -> RealityTunnel {
        RealityTunnel {
            to_peer,
            write_closed: false,
            from_peer,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }
}

impl AsyncRead for RealityTunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Serve the buffered chunk first (a chunk may be larger
            // than the caller's buffer; the remainder stays pending).
            if this.pending_pos < this.pending.len() {
                let available = this.pending.len() - this.pending_pos;
                let n = available.min(buf.remaining());
                buf.put_slice(&this.pending[this.pending_pos..this.pending_pos + n]);
                this.pending_pos += n;
                if this.pending_pos >= this.pending.len() {
                    this.pending.clear();
                    this.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match this.from_peer.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    this.pending = chunk;
                    this.pending_pos = 0;
                    // Loop: serve the fresh chunk.
                }
                // Peer gone / pump ended: EOF. Same convention as
                // `RealityStream` — `Ok(())` with the buffer left
                // unfilled (zero-filled), so `read()` surfaces 0.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for RealityTunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "reality tunnel: write side closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // One pipe write per call; the pipe's byte buffer gives
        // backpressure with proper waker registration. A pipe error
        // means the pump is gone (peer gone or tunnel dead).
        match Pin::new(&mut this.to_peer).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "reality tunnel: pump closed (peer gone or tunnel dead)",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // One-way pipe semantics: `poll_write` accepted the bytes into
        // the pipe buffer (FIFO towards the pump); there is no ack path
        // from the pump's socket writes back through the pipe. Read-
        // side ordering makes flush-before-response correct anyway: the
        // peer cannot answer before the pump put the bytes on the wire.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Half-close the pipe: the pump's read side surfaces EOF, it
        // drains and exits, dropping the TCP stream (full close — TLS
        // record tunnels have no useful half-close; the read side
        // surfaces EOF once the pump ends). The flag makes further
        // writes fail deterministically.
        let this = self.get_mut();
        this.write_closed = true;
        match Pin::new(&mut this.to_peer).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "reality tunnel: write side already closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

// All fields are owned pipes/queues/vectors — Unpin by construction;
// the explicit impl documents the intent and mirrors `RealityStream`.
impl Unpin for RealityTunnel {}

/// Copy bytes between the protocol stream and the tunnel handles until
/// either side ends. Errors on either direction end the tunnel (the
/// stream is dropped by the pump on return, closing the socket).
///
/// Generic over the stream so the copy discipline is unit-testable over
/// [`tokio::io::duplex`] without a REALITY server (A2 duplex precedent).
async fn pump_copy<S>(mut stream: S, mut pipe: DuplexStream, from_peer: mpsc::Sender<Vec<u8>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut pipe_buf = vec![0u8; READ_CHUNK];
    let mut read_buf = vec![0u8; READ_CHUNK];
    loop {
        tokio::select! {
            n = pipe.read(&mut pipe_buf) => {
                match n {
                    // Tunnel dropped / shut down / pipe error: tear down.
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        // `write_all` splits the chunk into records (one
                        // record per `RealityStream::poll_write`); the
                        // explicit flush pushes the tail out.
                        let write = async {
                            stream.write_all(&pipe_buf[..n]).await?;
                            stream.flush().await
                        };
                        if write.await.is_err() {
                            break; // peer gone / socket dead
                        }
                    }
                }
            }
            read = stream.read(&mut read_buf) => {
                match read {
                    // Peer EOF / read error: close the read side; the
                    // caller's reads surface zero (RealityStream
                    // convention).
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if from_peer.send(read_buf[..n].to_vec()).await.is_err() {
                            break; // caller stopped reading (tunnel dropped)
                        }
                    }
                }
            }
        }
    }
}

/// Dial a REALITY tunnel: the TCP connect happened in the caller; this
/// drives the handshake on `tcp` and returns the owned duplex handle
/// once the connection is live.
///
/// Generic over the byte stream (C7 tfo — срез 12-40d: the lazy TFO
/// wrapper rides the pump task unchanged — the pump owns whatever the
/// caller dialed).
///
/// The handshake runs on a spawned pump task (it owns the stream and
/// its buffers — see the module docs). `config` is moved in (the task
/// frame must be `'static`); `deadline` bounds the handshake only.
///
/// # Errors
///
/// The handshake failures of [`crate::transport::reality_exchange`]
/// (config/seal errors, socket errors, timeouts, server alerts,
/// certificate-HMAC mismatches). A pump-task panic surfaces as
/// [`Error::Handshake`] (defensive; the copy loop has no unwraps).
pub async fn reality_dial<S>(
    mut tcp: S,
    config: RealityConfig,
    deadline: Instant,
) -> Result<RealityTunnel, Error>
where
    // The pump task owns the stream: Send + 'static for the spawn;
    // the I/O surface for the exchange drive.
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (to_peer, pump_pipe) = tokio::io::duplex(WRITE_BUFFER_BYTES);
    let (from_peer_tx, from_peer_rx) = mpsc::channel(READ_QUEUE_CAPACITY);
    let (hs_tx, hs_rx) = oneshot::channel::<Result<(), Error>>();

    // Pump task: owns tcp/config/handles for the tunnel's lifetime. The
    // closure runs only after the handshake completed; it signals
    // success, then copies until either side ends. On a handshake
    // failure the closure never runs — `hs_tx` drops with it — and the
    // task's own result carries the real error for the dial side.
    let pump = tokio::spawn(async move {
        reality_exchange(&mut tcp, &config, deadline, move |conn, tcp| {
            Box::pin(async move {
                let _ = hs_tx.send(Ok(()));
                let adapter = RealityStream::new(conn, tcp);
                pump_copy(adapter, pump_pipe, from_peer_tx).await;
                Ok(())
            })
        })
        .await
    });

    match hs_rx.await {
        // Handshake completed: the tunnel is live; the pump keeps
        // running detached (it ends when the handles close).
        Ok(Ok(())) => Ok(RealityTunnel {
            to_peer,
            write_closed: false,
            from_peer: from_peer_rx,
            pending: Vec::new(),
            pending_pos: 0,
        }),
        // Sender dropped without a value = the closure never ran =
        // the handshake failed. Recover the real error from the task.
        Ok(Err(_)) | Err(_) => match pump.await {
            // The task finished with the handshake error — surface it.
            Ok(Err(err)) => Err(err),
            // Defensive: no send and no error (task ended cleanly —
            // unreachable given the closure sends before copying), or a
            // pump-task panic (the copy loop has no unwraps; JoinError
            // carries no typed value to map).
            Ok(Ok(())) | Err(_) => Err(Error::Handshake),
        },
    }
}

// ---------------------------------------------------------------------------
// Tests (pump discipline; no network, no REALITY server)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// `io::Error` has no `PartialEq`: compare the poll outcome by match.
    fn expect_write(poll: Poll<io::Result<usize>>, expected: usize) {
        match poll {
            Poll::Ready(Ok(n)) => assert_eq!(n, expected),
            other => panic!("expected Ready(Ok({expected})), got {other:?}"),
        }
    }

    /// Byte-exact echo through the pump in both directions, across
    /// chunk sizes (the pipe merges/splits freely — byte-stream
    /// semantics; the test drives both peer sides manually).
    #[tokio::test]
    async fn pump_copy_echo() {
        let (mut tunnel_side, pump_pipe) = tokio::io::duplex(64);
        let (stream_side, mut peer_side) = tokio::io::duplex(64);
        let (from_peer_tx, mut from_peer_rx) = mpsc::channel(4);
        let pump = tokio::spawn(pump_copy(stream_side, pump_pipe, from_peer_tx));

        // Caller → pump → stream side.
        tunnel_side.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 16];
        let n = peer_side.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");

        // Stream side → pump → caller.
        peer_side.write_all(b"world").await.unwrap();
        assert_eq!(from_peer_rx.recv().await.unwrap(), b"world");

        // A big chunk both ways (pipe capacity forces drain loops).
        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let fwd = async { tunnel_side.write_all(&big).await.unwrap() };
        let recv_fwd = async {
            let mut got = Vec::new();
            let mut chunk = [0u8; 512];
            while got.len() < big.len() {
                let n = peer_side.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                got.extend_from_slice(&chunk[..n]);
            }
            got
        };
        let ((), got) = tokio::join!(fwd, recv_fwd);
        assert_eq!(got, big);

        let rev = async { peer_side.write_all(&big).await.unwrap() };
        let recv_rev = async {
            let mut got = Vec::new();
            while got.len() < big.len() {
                let chunk = from_peer_rx.recv().await.unwrap();
                got.extend_from_slice(&chunk);
            }
            got
        };
        let ((), got) = tokio::join!(rev, recv_rev);
        assert_eq!(got, big);

        // Caller drop → the pump exits; the read side closes.
        drop(tunnel_side);
        pump.await.unwrap();
        assert!(from_peer_rx.recv().await.is_none());
    }

    /// Peer EOF ends the pump and closes both sides.
    #[tokio::test]
    async fn pump_copy_peer_eof() {
        let (mut tunnel_side, pump_pipe) = tokio::io::duplex(64);
        let (stream_side, peer_side) = tokio::io::duplex(64);
        drop(peer_side); // stream-side peer gone: the pump's read sees EOF
        let (from_peer_tx, mut from_peer_rx) = mpsc::channel(4);
        let pump = tokio::spawn(pump_copy(stream_side, pump_pipe, from_peer_tx));

        pump.await.unwrap();
        assert!(from_peer_rx.recv().await.is_none());
        // The pump dropped the pipe: caller writes fail.
        assert!(tunnel_side.write_all(b"x").await.is_err());
    }

    /// Tunnel write side: chunk passthrough + pipe backpressure
    /// (manual polls, no pump involved).
    #[tokio::test]
    async fn tunnel_write_passthrough_and_backpressure() {
        let (to_peer, mut pump_pipe) = tokio::io::duplex(4);
        let (from_peer_tx, from_peer_rx) = mpsc::channel(2);
        let mut tunnel = RealityTunnel::for_test(to_peer, from_peer_rx);
        let _keep = from_peer_tx; // keep the peer side of the read queue alive
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // The 4-byte pipe buffer takes exactly two chunks.
        expect_write(Pin::new(&mut tunnel).poll_write(&mut cx, b"aa"), 2);
        expect_write(Pin::new(&mut tunnel).poll_write(&mut cx, b"bb"), 2);
        // Buffer full: the third write is Pending (backpressure).
        assert!(
            Pin::new(&mut tunnel)
                .poll_write(&mut cx, b"cc")
                .is_pending()
        );
        // Drain two bytes → room for the pending write.
        let mut tmp = [0u8; 2];
        assert_eq!(pump_pipe.read(&mut tmp).await.unwrap(), 2);
        assert_eq!(&tmp, b"aa");
        expect_write(Pin::new(&mut tunnel).poll_write(&mut cx, b"cc"), 2);

        // Empty write: zero, no pipe traffic.
        expect_write(Pin::new(&mut tunnel).poll_write(&mut cx, b""), 0);

        // Shutdown half-closes the pipe: further writes fail broken-pipe.
        assert!(Pin::new(&mut tunnel).poll_shutdown(&mut cx).is_ready());
        match Pin::new(&mut tunnel).poll_write(&mut cx, b"dd") {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("expected BrokenPipe, got {other:?}"),
        }
    }

    /// Tunnel read side: partial-buffer remainder + EOF convention.
    #[tokio::test]
    async fn tunnel_read_partial_and_eof() {
        let (to_peer, _to_peer_pipe) = tokio::io::duplex(8);
        let (from_peer_tx, from_peer_rx) = mpsc::channel(4);
        let mut tunnel = RealityTunnel::for_test(to_peer, from_peer_rx);

        from_peer_tx.send(vec![7u8; 10]).await.unwrap();
        // Read 4 of 10: the remainder stays buffered.
        let mut buf = [0u8; 4];
        assert_eq!(tunnel.read(&mut buf).await.unwrap(), 4);
        assert_eq!(buf, [7; 4]);
        // The buffered 6 bytes surface next (no queue round-trip).
        let mut buf2 = [0u8; 6];
        assert_eq!(tunnel.read(&mut buf2).await.unwrap(), 6);
        assert_eq!(buf2, [7; 6]);

        // Pump gone → EOF: reads surface zero (RealityStream convention).
        drop(from_peer_tx);
        let mut buf3 = [0u8; 3];
        assert_eq!(tunnel.read(&mut buf3).await.unwrap(), 0);
    }
}
