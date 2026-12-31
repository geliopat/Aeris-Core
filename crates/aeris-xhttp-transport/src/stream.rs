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

    /// Split the session into its downlink body and the uplink guard
    /// (XHTTP-2: the persistent-session layer pumps the downlink and
    /// holds the guard itself, so the guard's drop-cancels semantics
    /// stay owned by the session struct rather than this wrapper).
    pub fn into_parts(self) -> (crate::h2_chromium::H2Downlink, UplinkGuard) {
        (self.downlink, self._uplink)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;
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
}
