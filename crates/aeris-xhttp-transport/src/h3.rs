//! HTTP/3 (QUIC) client transport for XHTTP (D-32 stage 5, sub-item 3).
//!
//! Mirrors Xray `splithttp/dialer.go` case `"h3"`: the client dials over
//! QUIC with ALPN `h3` to an Xray XHTTP/3 listener. Server-side detection
//! (`splithttp/hub.go` `ListenXH`): `isH3 = len(tlsConfig.NextProtos) == 1
//! && NextProtos[0] == "h3"` — i.e. the Xray config must carry
//! `tlsSettings.alpn: ["h3"]`; then Xray serves QUIC on UDP instead of TCP.
//!
//! Wire format is identical to h1/h2 (the same `PreparedRequest` is reused);
//! only the transport differs. Request body is sent via QUIC stream data
//! frames with END_STREAM (`finish()`), the response is read incrementally
//! because the packet-up downlink stream is bidirectional and never ends
//! on its own (VLESS session semantics).
//!
//! Clean room (D-26/D-29): semantics re-derived from Xray server sources;
//! no code copied. Interop is proven against a real Xray server
//! (`tests/xhttp_h3_server.rs`, env-gated).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aeris_xhttp::{BodyKind, Error, PreparedRequest, RequestTarget};
use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint};

use crate::client::build_http_request;

/// HTTP/3 client configuration.
#[derive(Debug, Clone)]
pub struct H3ClientConfig {
    /// Request timeout in seconds (None = no timeout).
    pub timeout_secs: Option<u64>,
    /// Server name for TLS SNI override (None = derive from target host).
    pub server_name: Option<String>,
}

impl Default for H3ClientConfig {
    fn default() -> Self {
        Self {
            timeout_secs: Some(30),
            server_name: None,
        }
    }
}

/// HTTP/3 client that executes prepared XHTTP requests over QUIC.
///
/// Each `execute*` call dials a fresh QUIC connection (QUIC connection
/// setup is cheap; Xray's h3 listener is per-inbound). Reuse/pooling for
/// h3 is deferred — the XMUX pool operates at the TCP layer and does not
/// apply to QUIC connection tokens.
pub struct H3Client {
    config: H3ClientConfig,
    tls: rustls::ClientConfig,
}

impl H3Client {
    /// Create with the system TLS config (`aeris-tls`, fail-closed).
    pub fn new(config: H3ClientConfig) -> Result<Self, Error> {
        let tls = aeris_tls::system_client_config().map_err(|_| Error::TlsHandshake)?;
        Self::with_tls_config(config, tls)
    }

    /// Create with a custom TLS config (interop tests with self-signed
    /// certificates). ALPN is forced to `["h3"]` — QUIC negotiation
    /// requires it and Xray's h3 detection requires exactly this value.
    pub fn with_tls_config(
        config: H3ClientConfig,
        mut tls: rustls::ClientConfig,
    ) -> Result<Self, Error> {
        tls.alpn_protocols = vec![b"h3".to_vec()];
        Ok(Self { config, tls })
    }

    /// Execute a prepared request and aggregate the response body until
    /// the stream ends. Fails with [`Error::Transport`] on timeout.
    pub async fn execute(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
    ) -> Result<Vec<u8>, Error> {
        self.execute_inner(prepared, target, 0).await
    }

    /// Execute a prepared request, stopping early once at least
    /// `min_bytes` response body bytes are collected. Needed for the
    /// packet-up downlink GET, whose stream stays open (bidirectional
    /// VLESS session) and never terminates on its own.
    pub async fn execute_until_bytes(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        min_bytes: usize,
    ) -> Result<Vec<u8>, Error> {
        self.execute_inner(prepared, target, min_bytes).await
    }

    async fn execute_inner(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        min_bytes: usize,
    ) -> Result<Vec<u8>, Error> {
        // 1. Build the HTTP request (reuse the pure h1/h2 builder).
        let http_req = build_http_request(prepared, target)?;
        let body = match &prepared.body {
            BodyKind::Empty => None,
            BodyKind::Bytes(b) => Some(Bytes::from(b.clone())),
            BodyKind::Stream => return Err(Error::StreamNotSupported),
        };
        // h3 takes headers/URI via send_request and the body separately.
        // `hyper::Request` is a re-export of `http::Request`.
        let req = http_req.map(|_| ());

        // 2. Resolve dial address and SNI.
        let addr = target
            .host
            .parse::<SocketAddr>()
            .map_err(|_| Error::InvalidUrl)?;
        let sni = self
            .config
            .server_name
            .clone()
            .unwrap_or_else(|| host_only(&target.host));

        // 3. QUIC dial (timeout-bound).
        let timeout = Duration::from_secs(self.config.timeout_secs.unwrap_or(30));
        let conn = tokio::time::timeout(timeout, self.dial(addr, &sni))
            .await
            .map_err(|_| Error::Transport)??;

        // 4. h3 client handshake (timeout-bound).
        let quic_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) =
            tokio::time::timeout(timeout, h3::client::new(quic_conn))
                .await
                .map_err(|_| Error::Transport)?
                .map_err(|_| Error::Transport)?;

        // 5. Drive the connection concurrently with the request exchange.
        let drive = tokio::spawn(std::future::poll_fn(move |cx| driver.poll_close(cx)));

        let result = tokio::time::timeout(timeout, async {
            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|_| Error::Transport)?;

            // Body: send then END_STREAM (Xray reads until EOF when
            // Content-Length is absent — h3 requests carry none).
            if let Some(data) = body {
                stream.send_data(data).await.map_err(|_| Error::Transport)?;
            }
            stream.finish().await.map_err(|_| Error::Transport)?;

            // Response status.
            let resp = stream.recv_response().await.map_err(|_| Error::Transport)?;
            let status = resp.status().as_u16();
            if status != 200 {
                return Err(Error::UnexpectedStatus(status));
            }

            // Response body aggregation.
            let mut out = Vec::new();
            loop {
                if min_bytes > 0 && out.len() >= min_bytes {
                    break;
                }
                match stream.recv_data().await.map_err(|_| Error::Transport)? {
                    Some(mut chunk) => {
                        // Aggregate all Buf chunks (h3 frames may split).
                        while chunk.has_remaining() {
                            out.extend_from_slice(chunk.chunk());
                            chunk.advance(chunk.remaining());
                        }
                    }
                    None => break, // stream ended
                }
            }
            Ok(out)
        })
        .await
        .map_err(|_| Error::Transport)?;

        drive.abort();
        result
    }

    async fn dial(&self, addr: SocketAddr, sni: &str) -> Result<quinn::Connection, Error> {
        // Bind a local UDP socket matching the target address family.
        let bind: SocketAddr = match addr.ip() {
            IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static valid addr"),
            IpAddr::V6(_) => "[::]:0".parse().expect("static valid addr"),
        };
        let mut endpoint = Endpoint::client(bind).map_err(|_| Error::Transport)?;

        let quic_crypto =
            QuicClientConfig::try_from(self.tls.clone()).map_err(|_| Error::TlsHandshake)?;
        endpoint.set_default_client_config(ClientConfig::new(Arc::new(quic_crypto)));

        endpoint
            .connect(addr, sni)
            .map_err(|_| Error::Transport)?
            .await
            .map_err(|_| Error::Transport)
    }
}

/// Strip the port from `host:port` for SNI use (handles `[v6]:port`).
/// A bare colon-containing host without brackets is treated as a raw IPv6
/// literal and left as-is (no port to strip).
fn host_only(host: &str) -> String {
    if let Some(rest) = host.strip_prefix('[') {
        // IPv6 literal: [addr]:port or bare [addr].
        if let Some((addr, _)) = rest.split_once(']') {
            return format!("[{addr}]");
        }
        return host.to_string();
    }
    match host.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            h.to_string()
        }
        _ => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_only_strips_port() {
        assert_eq!(host_only("127.0.0.1:443"), "127.0.0.1");
        assert_eq!(host_only("example.com"), "example.com");
        assert_eq!(host_only("[::1]:443"), "[::1]");
        assert_eq!(host_only("[::1]"), "[::1]");
        // Non-numeric tail (e.g. IPv6 without brackets in odd forms) — leave as-is.
        assert_eq!(host_only("::1"), "::1");
    }

    #[test]
    fn with_tls_config_sets_h3_alpn() {
        let client = H3Client::with_tls_config(H3ClientConfig::default(), tls_with_empty_roots())
            .expect("client build");
        assert_eq!(client.tls.alpn_protocols, vec![b"h3".to_vec()]);
    }

    /// A complete rustls client config with an empty root store (no
    /// network contact; construction-only test fixture).
    fn tls_with_empty_roots() -> rustls::ClientConfig {
        let roots = rustls::RootCertStore::empty();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe default versions available")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
}
