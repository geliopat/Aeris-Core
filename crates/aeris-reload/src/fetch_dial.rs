//! Named-proxy fetch dial seam (срез 12-46 P12, D-54).
//!
//! # Reference parity
//!
//! The reference routes a provider fetch through a named proxy with
//! `HttpRequest(...WithSpecialProxy(name))` (component/resource/vehicle.go:139):
//! the transport's `DialContext` hands the connection to the inner tunnel
//! (`inner.HandleTcp`, component/http/http.go:77-85), the tunnel resolves
//! the name against the proxy map (`resolveMetadata`, tunnel/tunnel.go:324-
//! 331 — unknown name → error → the connection fails → the fetch fails) and
//! pipes the raw TCP connection (listener/inner/tcp.go:21-42). TLS sits
//! ABOVE the dial connection (the Go transport applies `TLSClientConfig` per
//! scheme: https wrapped, http bare).
//!
//! Aeris mirrors the split with a seam: this crate owns the vehicle-side
//! contract ([`FetchDialer`] + the hyper [`SeamConnector`]); the composing
//! layer (aeris-core) owns the production implementation that resolves the
//! name against its node composition and carries the connection over the
//! node protocol. The crate stays free of node/connection concerns (the
//! R4 rule: schemas over injected values, never the reverse).
//!
//! # Contract
//!
//! - [`FetchDialer::dial`] receives the proxy NAME plus the bare target
//!   coordinates (host without IPv6 brackets, port with the scheme default
//!   already applied by [`SeamConnector`]) and returns one duplex stream:
//!   bytes written by the vehicle flow to the target, bytes read from the
//!   target flow back (the reference pipe semantics).
//! - Name resolution happens INSIDE the seam implementation: an unknown
//!   name fails the dial with an I/O error (parity `resolveMetadata`); the
//!   vehicle never sees the name inventory.
//! - The seam is async and box-dyn'd (no `async_trait` dependency): the
//!   owner thread runs a current-thread runtime, so the implementation must
//!   stay awaitable in place — never `block_on` inside.
//!
//! # Divergences (documented)
//!
//! - The reference's infrastructure failures (tunnel not initialized,
//!   address errors) fall back to a DIRECT dial (http.go:80-85). Aeris has
//!   no hidden fallback (AGENTS §2): a named proxy without a wired seam
//!   fails the read typed ([`crate::vehicle::VehicleError::FetchDialUnavailable`]).
//! - An EMPTY `proxy` keeps the vehicle's direct dial; the reference routes
//!   those connections through the inner tunnel's rule chain (tunnel.go:333+)
//!   — fetch-connection routing is a separate track.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use tokio::io::DuplexStream;
use tower_service::Service;

/// The stream half the seam hands back (C.7d4b pump precedent: a duplex
/// the caller drives both directions; the implementation bridges the node
/// session onto the two halves).
pub type FetchStream = DuplexStream;

/// The named-proxy fetch dial seam (D-54). One object per composition
/// generation; `Send + Sync` because the vehicle reads ride the owner
/// runtime while the seam stays immutable.
pub trait FetchDialer: Send + Sync + 'static {
    /// Dial `host:port` THROUGH the named proxy. Coordinates arrive bare
    /// (no IPv6 brackets, scheme-default port applied). Errors are plain
    /// I/O errors: the unknown-name outcome (parity `resolveMetadata`,
    /// tunnel.go:329) and transport failures share the channel — the
    /// vehicle wraps them into [`crate::vehicle::VehicleError::Io`].
    fn dial(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<FetchStream>> + Send>>;
}

// ---------------------------------------------------------------------------
// the vehicle-side hyper adapter
// ---------------------------------------------------------------------------

/// Newtype over the seam stream so the hyper `Connection` impl can ride
/// (orphan rule: neither [`DuplexStream`] nor [`Connection`] is local).
/// The tokio traits delegate to the inner duplex; the hyper adapter wraps
/// this type in [`TokioIo`].
pub(crate) struct SeamStream(FetchStream);

impl std::fmt::Debug for SeamStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SeamStream").finish()
    }
}

impl tokio::io::AsyncRead for SeamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for SeamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Connection for SeamStream {
    fn connected(&self) -> Connected {
        // The seam carries no transport metadata of its own (the node
        // protocol owns ALPN/proxy facts — none of them observable at the
        // vehicle level; parity: the reference pipe is metadata-free too).
        Connected::new()
    }
}

/// The hyper connector over the seam: extracts the bare coordinates from
/// the request URI and dials through the seam. Wrapped by the rustls HTTPS
/// connector at the vehicle (https targets get TLS above the seam dial —
/// parity the Go transport's scheme gate; http targets pass through bare).
/// Crate-private: the seam contract for compositions is [`FetchDialer`];
/// the adapter is [`HttpVehicle`](crate::http_vehicle::HttpVehicle) plumbing.
#[derive(Clone)]
pub(crate) struct SeamConnector {
    dialer: Arc<dyn FetchDialer>,
    proxy: String,
}

impl SeamConnector {
    /// Build the connector: every dial carries `proxy` (the name the seam
    /// resolves; empty never reaches here — the vehicle dispatches direct
    /// when the config names no proxy).
    pub fn new(dialer: Arc<dyn FetchDialer>, proxy: impl Into<String>) -> Self {
        Self {
            dialer,
            proxy: proxy.into(),
        }
    }
}

impl Service<Uri> for SeamConnector {
    type Response = TokioIo<SeamStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // The seam owns its own backpressure (the composition dials
        // per-request, parity the reference pipe per connection).
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let dialer = Arc::clone(&self.dialer);
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let Some(raw_host) = dst.host() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fetch dial: target URI carries no host",
                ));
            };
            // IPv6 authority brackets are stripped: the seam takes a bare
            // address (parity: the reference dials the metadata host — the
            // bracket forms never reach `net.Dial`).
            let host = raw_host.trim_start_matches('[').trim_end_matches(']');
            // Scheme-default port (parity: Go's transport fills the
            // default per scheme before dialing).
            let default_port = match dst.scheme() {
                Some(scheme) if scheme == &http::uri::Scheme::HTTPS => 443,
                _ => 80,
            };
            let port = dst.port_u16().unwrap_or(default_port);
            let stream = dialer.dial(&proxy, host, port).await?;
            Ok(TokioIo::new(SeamStream(stream)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recording dialer that fails after recording: the unit tests assert
    /// the coordinate extraction only (the end-to-end pipe rides the
    /// http_vehicle integration tests).
    #[derive(Default)]
    struct RecordingDialer {
        calls: std::sync::Mutex<Vec<(String, String, u16)>>,
    }

    impl FetchDialer for RecordingDialer {
        fn dial(
            &self,
            proxy: &str,
            host: &str,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = io::Result<FetchStream>> + Send>> {
            self.calls
                .lock()
                .unwrap()
                .push((proxy.to_string(), host.to_string(), port));
            Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "recording-only dialer",
                ))
            })
        }
    }

    async fn dial_once(conn: &mut SeamConnector, uri: &str) -> io::Error {
        let parsed: Uri = uri.parse().unwrap();
        conn.call(parsed).await.expect_err("recording dialer fails")
    }

    #[tokio::test]
    async fn seam_coordinates_per_scheme_and_port() {
        let dialer = Arc::new(RecordingDialer::default());
        let mut conn = SeamConnector::new(Arc::clone(&dialer) as Arc<dyn FetchDialer>, "node-1");

        // https: default port 443.
        let _ = dial_once(&mut conn, "https://example.com/a/b").await;
        // http: default port 80.
        let _ = dial_once(&mut conn, "http://example.com/x").await;
        // explicit port wins.
        let _ = dial_once(&mut conn, "http://127.0.0.1:8080/r").await;
        // IPv6 authority: brackets stripped, port kept.
        let _ = dial_once(&mut conn, "https://[::1]:8443/x").await;
        // host without port: scheme default.
        let _ = dial_once(&mut conn, "http://provider.example/p").await;

        let calls = dialer.calls.lock().unwrap();
        let expected = vec![
            ("node-1".to_string(), "example.com".to_string(), 443u16),
            ("node-1".to_string(), "example.com".to_string(), 80),
            ("node-1".to_string(), "127.0.0.1".to_string(), 8080),
            ("node-1".to_string(), "::1".to_string(), 8443),
            ("node-1".to_string(), "provider.example".to_string(), 80),
        ];
        assert_eq!(*calls, expected);
    }

    #[tokio::test]
    async fn seam_rejects_hostless_uri() {
        let dialer = Arc::new(RecordingDialer::default());
        let mut conn = SeamConnector::new(Arc::clone(&dialer) as Arc<dyn FetchDialer>, "node-1");
        // No authority at all → invalid-input error, no dial recorded.
        let err = dial_once(&mut conn, "/relative/path").await;
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(dialer.calls.lock().unwrap().is_empty());
    }
}
