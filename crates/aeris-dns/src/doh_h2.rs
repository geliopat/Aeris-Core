//! DoH over HTTP/2 (DNS-01 full slice, stage 7): POST application/dns-
//! message with ALPN `h2` only — no HTTP/1.1 fallback, matching the
//! reference client behaviour for named resolvers. Blocking facade over
//! a current-thread tokio runtime (the slice is blocking-IO based; the
//! async join arrives with the tunnel stages). Endpoint address is
//! PRE-RESOLVED by the bootstrap layer (owner decision 23.12).

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::TokioExecutor;

use crate::transports::{DnsTransport, DnsTransportError};

/// DoH H2 transport over a pre-resolved address.
pub struct DohH2Transport {
    /// Pre-resolved endpoint address (bootstrap layer).
    pub addr: std::net::SocketAddr,
    /// Path prefix, e.g. `/dns-query`.
    pub path: String,
    /// SNI + Host header name.
    pub server_name: String,
    /// TLS client config (system roots in prod).
    pub config: Arc<rustls::ClientConfig>,
}

impl DnsTransport for DohH2Transport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DnsTransportError::Io(format!("h2 runtime: {e}")))?;
        rt.block_on(self.query_async(wire))
    }

    fn describe(&self) -> String {
        format!("h2://{}{}", self.addr, self.path)
    }
}

impl DohH2Transport {
    async fn query_async(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        use hyper::Request;

        // hyper-rustls rewrites ALPN from enabled schemes; a pre-set list
        // would panic in the builder (asserted empty). enable_http2() below
        // guarantees ALPN h2 only.
        let tls = (*self.config).clone();
        let server_name = rustls::pki_types::ServerName::try_from(self.server_name.clone())
            .map_err(|e| DnsTransportError::Tls(e.to_string()))?;
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(server_name))
            .enable_http2()
            .build();
        let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .build::<_, Full<Bytes>>(connector);

        let uri = format!("https://{}{}", self.addr, self.path);
        let req = Request::post(&uri)
            .header(hyper::header::HOST, self.server_name.clone())
            .header(hyper::header::ACCEPT, "application/dns-message")
            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(wire)))
            .map_err(|e| DnsTransportError::Io(format!("h2 request build: {e}")))?;

        let resp = client
            .request(req)
            .await
            .map_err(|e| DnsTransportError::Io(format!("h2 request: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(DnsTransportError::Io(format!(
                "h2 status {}",
                status.as_u16()
            )));
        }
        // Aggregate body via BodyExt (hyper 1.x Incoming implements http_body::Body).
        let out = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .map_err(|e| DnsTransportError::Io(format!("h2 body: {e}")))?
            .to_bytes()
            .to_vec();
        if out.is_empty() {
            return Err(DnsTransportError::Io("h2 empty body".into()));
        }
        Ok(out)
    }
}
