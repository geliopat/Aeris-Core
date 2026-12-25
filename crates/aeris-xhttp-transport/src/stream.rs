//! Streaming request/response bodies for the XHTTP stream modes
//! (stream-up / stream-one, D-32 stage 5, sub-item 4).
//!
//! The packet-up mode buffers each upload as a complete `Bytes` body; the
//! stream modes carry a live byte stream in the HTTP request body and read the
//! VLESS session back incrementally from the response body. This module
//! supplies the hyper body adapters that make that possible without copying
//! reference code (clean room, D-26/D-29):
//!
//! - [`BytesBody`]: fixed in-memory body with a uniform `std::io::Error` type
//!   so every request body boxes into the same client type.
//! - [`StreamBody`]: streaming body fed from a channel or an `AsyncRead`
//!   source; frames are emitted lazily as bytes arrive and the stream ends on
//!   source EOF (mirrors Xray `OpenStream` streaming the body through
//!   `http.NewRequest`).
//! - [`StreamUpSessionH2`]: bundles the Chromium h2 downlink stream with a
//!   guard that cancels the background uplink task when the session drops
//!   (mirrors Xray `WaitReadCloser.cancel`).
//!
//! Reference semantics: Xray `splithttp/client.go` `OpenStream`/`PostPacket`
//! and `dialer.go` mode dispatch (`stream-one` = single full-duplex request;
//! `stream-up` = separate uplink POST + downlink GET sharing a session id).

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};

/// Type-erased request body accepted by [`crate::client::HttpClient`].
///
/// A single client type serves all XHTTP modes by boxing every body into this
/// alias; it avoids depending on `http_body_util`'s boxing helpers (whose
/// feature surface varies by version) while keeping the body object-safe and
/// `Send` for the tokio executor.
pub type BoxedBody = Pin<Box<dyn Body<Data = Bytes, Error = std::io::Error> + Send>>;

/// Box any stream-compatible body into a [`BoxedBody`].
pub fn box_body<B>(body: B) -> BoxedBody
where
    B: Body<Data = Bytes, Error = std::io::Error> + Send + 'static,
{
    Box::pin(body)
}

/// Fixed in-memory request body with a uniform `std::io::Error` type.
///
/// Emits the whole buffer as a single data frame, then ends. Used for
/// packet-up uploads, the stream-up downlink GET (no body) and stream-one
/// when the caller buffers the payload.
#[derive(Debug)]
pub struct BytesBody {
    data: Bytes,
    sent: bool,
}

impl BytesBody {
    /// Wrap an owned byte buffer.
    pub fn new(data: Bytes) -> Self {
        Self { data, sent: false }
    }

    /// An empty body (GET downlink, stream-one without upload).
    pub fn empty() -> Self {
        Self {
            data: Bytes::new(),
            sent: false,
        }
    }
}

impl Body for BytesBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn is_end_stream(&self) -> bool {
        self.sent || self.data.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        if self.is_end_stream() {
            SizeHint::with_exact(0)
        } else {
            SizeHint::with_exact(self.data.len() as u64)
        }
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.is_end_stream() {
            return Poll::Ready(None);
        }
        this.sent = true;
        Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut this.data)))))
    }
}

/// Streaming request body driven by a channel of byte chunks.
///
/// The producer sends `Ok(Bytes)` chunks and closes the sender to signal end
/// of stream; sending `Err` propagates the failure to hyper (fail-closed).
/// [`StreamBody::from_reader`] bridges an `AsyncRead` source onto this via a
/// relay task.
pub struct StreamBody {
    rx: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    current: Option<Bytes>,
    offset: usize,
}

impl StreamBody {
    /// Build from a receiver of byte chunks (caller owns the sender).
    pub fn from_receiver(rx: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>) -> Self {
        Self {
            rx,
            current: None,
            offset: 0,
        }
    }

    /// Bridge an async reader into a [`StreamBody`] via a bounded relay task.
    ///
    /// The task ends on reader EOF or error; if the body receiver is dropped
    /// first, the relay's send fails and it exits on the next chunk. Callers
    /// that abort a session should close/shutdown the reader source so the
    /// relay does not linger on a blocked read.
    pub fn from_reader<R>(mut reader: R) -> Self
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
    {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                use tokio::io::AsyncReadExt as _;
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx
                            .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });
        Self::from_receiver(rx)
    }
}

impl Body for StreamBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn is_end_stream(&self) -> bool {
        false // unknown length; poll_frame drives the stream to EOF
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            // Drain the current chunk first (zero-copy slices).
            if let Some(chunk) = this.current.as_mut() {
                if this.offset < chunk.len() {
                    let rest = chunk.slice(this.offset..);
                    this.offset = chunk.len();
                    return Poll::Ready(Some(Ok(Frame::data(rest))));
                }
                this.current = None;
                this.offset = 0;
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    this.current = Some(chunk);
                    this.offset = 0;
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Guard that cancels a background uplink request when the stream session is
/// dropped (mirrors Xray `WaitReadCloser.cancel` / `OpenStream` reqCtx).
pub struct UplinkGuard(tokio::task::JoinHandle<()>);

impl UplinkGuard {
    /// Wrap a spawned uplink task; aborts it when this guard is dropped.
    pub fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(handle)
    }
}

impl Drop for UplinkGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Stream-up session over the Chromium h2 path (D-35 slice 2c): the downlink
/// is an [`crate::h2_chromium::H2Downlink`] (h2 receive stream) and the uplink
/// task is abortable via the guard.
pub struct StreamUpSessionH2 {
    /// Downlink response body (VLESS session bytes, read incrementally).
    pub downlink: crate::h2_chromium::H2Downlink,
    _uplink: UplinkGuard,
}

impl StreamUpSessionH2 {
    /// Assemble a Chromium stream-up session.
    pub fn new(downlink: crate::h2_chromium::H2Downlink, uplink: UplinkGuard) -> Self {
        Self {
            downlink,
            _uplink: uplink,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn bytes_body_roundtrip() {
        let body = BytesBody::new(Bytes::from_static(b"abc"));
        let collected = body.collect().await.expect("collect").to_bytes();
        assert_eq!(&collected[..], b"abc");
    }

    #[tokio::test]
    async fn bytes_body_empty() {
        let body = BytesBody::empty();
        let collected = body.collect().await.expect("collect").to_bytes();
        assert!(collected.is_empty());
    }

    /// [`box_body`] type-erases any `Body<Data=Bytes, Error=io::Error>` into
    /// the uniform [`BoxedBody`] alias the client consumes.
    #[tokio::test]
    async fn box_body_wraps_into_uniform_alias() {
        let boxed: BoxedBody = box_body(BytesBody::new(Bytes::from_static(b"boxed")));
        let collected = boxed.collect().await.expect("collect").to_bytes();
        assert_eq!(&collected[..], b"boxed");
    }

    /// Size-hint boundaries: unsent non-empty body advertises its exact
    /// length; empty and fully-sent bodies collapse to exact 0.
    #[test]
    fn bytes_body_size_hint_boundaries() {
        let empty = BytesBody::empty();
        assert!(empty.is_end_stream(), "empty body ends immediately");
        assert_eq!(empty.size_hint().exact(), Some(0));

        let body = BytesBody::new(Bytes::from_static(b"12345"));
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(5));

        // Poll once through a noop waker: the single frame emits, then the
        // body reports ended with a collapsed hint.
        let mut pinned = std::pin::pin!(body);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            pinned.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(pinned.is_end_stream());
        assert_eq!(pinned.size_hint().exact(), Some(0));
        assert!(matches!(
            pinned.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }

    /// StreamBody never reports end-of-stream up front — the length is
    /// unknown and [`Body::poll_frame`] drives the stream to EOF.
    #[test]
    fn stream_body_is_end_stream_always_false() {
        let (_tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(1);
        let body = StreamBody::from_receiver(rx);
        assert!(!body.is_end_stream());
    }

    #[tokio::test]
    async fn stream_body_roundtrip() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(Bytes::from_static(b"hello ")))
            .await
            .expect("send");
        tx.send(Ok(Bytes::from_static(b"world")))
            .await
            .expect("send");
        drop(tx); // EOF
        let collected = StreamBody::from_receiver(rx)
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(&collected[..], b"hello world");
    }

    #[tokio::test]
    async fn stream_body_error_propagates() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(Bytes::from_static(b"partial")))
            .await
            .expect("send");
        tx.send(Err(std::io::Error::other("boom")))
            .await
            .expect("send");
        drop(tx);
        let err = StreamBody::from_receiver(rx).collect().await.unwrap_err();
        assert_eq!(err.to_string(), "boom");
    }

    #[tokio::test]
    async fn stream_body_from_reader_reaches_eof() {
        let (mut a, b) = tokio::io::duplex(64);
        a.write_all(b"ping").await.expect("write");
        a.shutdown().await.expect("shutdown");
        let collected = StreamBody::from_reader(b)
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(&collected[..], b"ping");
    }

    /// Reader error is relayed into the body as the terminal frame error
    /// (fail-closed): the consumer sees the exact I/O failure.
    struct FailingReader;

    impl tokio::io::AsyncRead for FailingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("read-boom")))
        }
    }

    #[tokio::test]
    async fn stream_body_reader_error_propagates() {
        let err = StreamBody::from_reader(FailingReader)
            .collect()
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "read-boom");
    }

    /// Structural test for the relay-exit path: dropping the body drops the
    /// relay's receiver, so the next chunk send fails and the task breaks out
    /// (the `is_err() → break` arm). The exit is silent by design (no handle
    /// escapes `from_reader`), so the assertion is that the runtime completes
    /// the path without hang/panic while bytes keep flowing into the void.
    #[tokio::test]
    async fn stream_body_reader_relay_exits_when_receiver_dropped() {
        let (mut a, b) = tokio::io::duplex(256);
        let body = StreamBody::from_reader(b);
        drop(body); // receiver gone → relay must exit on the next chunk
        a.write_all(b"payload-after-drop").await.expect("write");
        a.shutdown().await.expect("shutdown");
        // Yield repeatedly so the relay task observes the dropped receiver.
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    /// [`UplinkGuard`] aborts the background uplink task on drop (observable:
    /// the task's increment counter freezes).
    #[tokio::test]
    async fn uplink_guard_aborts_task_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        let handle = tokio::spawn(async move {
            loop {
                c.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        // Wait for the task to start ticking (bounded).
        for _ in 0..200 {
            if counter.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(counter.load(Ordering::SeqCst) > 0, "task started");

        let guard = UplinkGuard::new(handle);
        drop(guard); // abort()

        let first = counter.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            first,
            counter.load(Ordering::SeqCst),
            "aborted task must stop incrementing"
        );
    }

    /// [`StreamUpSessionH2`] assembly over a real local h2 stream: the
    /// downlink is readable through `recv_mut` and dropping the session
    /// aborts the background uplink task via the guard.
    #[tokio::test]
    async fn stream_up_session_h2_assembles_and_guard_drops() {
        // Local h2 pair over a duplex stream (no TLS, no real network):
        // server side answers one GET with a small body.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io)
                .await
                .expect("server handshake");
            if let Some(Ok((_req, mut respond))) = connection.accept().await {
                let resp = hyper::http::Response::new(());
                let mut send = respond.send_response(resp, false).expect("send_response");
                let _ = send.send_data(Bytes::from_static(b"downlink-data"), false);
                // Drive the connection until the client closes it.
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while let Some(_r) = connection.accept().await {}
                })
                .await;
            }
        });

        let request = hyper::http::Request::builder()
            .method("GET")
            .uri("https://example.invalid/xhttp/SESS")
            .body(())
            .expect("request");
        let (status, mut downlink, uplink_guard) = crate::h2_chromium::h2_open_with_profile(
            client_io,
            request,
            None, // no body channel → end-of-stream GET
            Duration::from_secs(5),
            None,
        )
        .await
        .expect("h2 open over duplex");
        assert_eq!(status, 200);
        assert!(uplink_guard.is_none(), "no body channel → no pump task");

        // Downlink frame readable through the borrow accessor. Fork h2
        // `data()` output is `Option<Result<Bytes, h2::Error>>`.
        let frame = tokio::time::timeout(Duration::from_secs(5), downlink.recv_mut().data())
            .await
            .expect("frame within budget")
            .expect("frame present")
            .expect("frame ok");
        assert_eq!(&frame[..], b"downlink-data");

        // Assemble the session with a ticking background task; dropping the
        // session must abort it through the guard.
        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        let handle = tokio::spawn(async move {
            loop {
                c.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        for _ in 0..200 {
            if counter.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        let session = StreamUpSessionH2::new(downlink, UplinkGuard::new(handle));
        drop(session);

        let first = counter.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            first,
            counter.load(Ordering::SeqCst),
            "session drop must abort the uplink task"
        );
        // Detach the server task: its accept loop only ends when the client
        // connection closes, which happens at runtime shutdown after this
        // test returns (the task is cancelled then).
        drop(server);
    }
}
