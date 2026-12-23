//! DoH over HTTP/3 (DNS-01 full slice, stage 7): QUIC transport with
//! ALPN `h3`, POST application/dns-message. Built on h3 0.0.9 +
//! h3-quinn 0.0.12 + quinn 0.11.12 — the exact pinned versions already
//! audited in the tree via aeris-xhttp-transport (no new upstream).
//! Blocking facade over a current-thread tokio runtime. Endpoint address
//! is PRE-RESOLVED by the bootstrap layer (owner decision 23.12).
//!
//! Live note: UDP 443 reachability on the owner path is unproven (UDP
//! 853 is cut by the ISP; 443/udp is probed in the live matrix as an
//! informational cell).

use std::sync::Arc;

use bytes::{Buf, Bytes};
use quinn::{ClientConfig, Endpoint};

use crate::transports::{DnsTransport, DnsTransportError};

/// DoH H3 transport over a pre-resolved address.
pub struct DohH3Transport {
    /// Pre-resolved endpoint address (bootstrap layer).
    pub addr: std::net::SocketAddr,
    /// Path prefix, e.g. `/dns-query`.
    pub path: String,
    /// SNI + :authority name.
    pub server_name: String,
    /// TLS client config (system roots in prod).
    pub config: Arc<rustls::ClientConfig>,
}

impl DnsTransport for DohH3Transport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DnsTransportError::Io(format!("h3 runtime: {e}")))?;
        rt.block_on(self.query_async(wire))
    }

    fn describe(&self) -> String {
        format!("h3://{}{}", self.addr, self.path)
    }
}

impl DohH3Transport {
    async fn query_async(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let deadline = std::time::Duration::from_secs(8);

        // QUIC client config with ALPN h3 only.
        let mut tls = (*self.config).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| DnsTransportError::Tls(e.to_string()))?;
        let bind: std::net::SocketAddr = match self.addr.ip() {
            std::net::IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static"),
            std::net::IpAddr::V6(_) => "[::]:0".parse().expect("static"),
        };
        let mut endpoint = Endpoint::client(bind)
            .map_err(|e| DnsTransportError::Io(format!("h3 endpoint: {e}")))?;
        endpoint.set_default_client_config(ClientConfig::new(Arc::new(quic_crypto)));

        let conn = tokio::time::timeout(
            deadline,
            endpoint
                .connect(self.addr, self.server_name.as_str())
                .map_err(|e| DnsTransportError::Io(format!("h3 connect: {e}")))?,
        )
        .await
        .map_err(|_| DnsTransportError::Timeout)?
        .map_err(|e| DnsTransportError::Io(format!("h3 handshake: {e}")))?;

        let quic_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) =
            tokio::time::timeout(deadline, h3::client::new(quic_conn))
                .await
                .map_err(|_| DnsTransportError::Timeout)?
                .map_err(|e| DnsTransportError::Io(format!("h3 client: {e}")))?;
        // Drive the connection in the background of this runtime.
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(move |cx| driver.poll_close(cx)).await;
        });

        // h3 0.0.9: headers/URI via send_request, body separately
        // (same pattern as aeris-xhttp-transport h3.rs).
        // HTTP/3 requires :scheme/:authority pseudo-headers; h3 derives
        // them from a FULL URI (a bare path fails header building —
        // caught by the live matrix 23.12). The connection itself goes
        // to the pre-resolved addr; :authority carries the SNI name.
        let uri = format!("https://{}{}", self.server_name, self.path);
        let request = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(uri)
            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
            .body(())
            .map_err(|e| DnsTransportError::Io(format!("h3 request: {e}")))?;

        let mut stream = tokio::time::timeout(deadline, send_request.send_request(request))
            .await
            .map_err(|_| DnsTransportError::Timeout)?
            .map_err(|e| DnsTransportError::Io(format!("h3 send: {e}")))?;
        stream
            .send_data(Bytes::copy_from_slice(wire))
            .await
            .map_err(|e| DnsTransportError::Io(format!("h3 data send: {e}")))?;
        stream
            .finish()
            .await
            .map_err(|e| DnsTransportError::Io(format!("h3 finish: {e}")))?;

        let response = tokio::time::timeout(deadline, stream.recv_response())
            .await
            .map_err(|_| DnsTransportError::Timeout)?
            .map_err(|e| DnsTransportError::Io(format!("h3 response: {e}")))?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(DnsTransportError::Io(format!("h3 status {status}")));
        }

        let mut out = Vec::new();
        loop {
            let frame = tokio::time::timeout(deadline, stream.recv_data())
                .await
                .map_err(|_| DnsTransportError::Timeout)?
                .map_err(|e| DnsTransportError::Io(format!("h3 data: {e}")))?;
            match frame {
                Some(mut buf) => {
                    while buf.has_remaining() {
                        out.extend_from_slice(buf.chunk());
                        buf.advance(buf.remaining());
                    }
                }
                None => break,
            }
        }
        let _ = driver_task.await;
        if out.is_empty() {
            return Err(DnsTransportError::Io("h3 empty body".into()));
        }
        Ok(out)
    }
}
