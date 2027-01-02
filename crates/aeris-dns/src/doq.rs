//! DNS-over-QUIC transport (RFC 9250, DNS-01 full slice, stage 7): QUIC
//! connection with ALPN `doq`, one DNS exchange per bidirectional stream
//! (2-byte big-endian length prefix + DNS message). Blocking facade over
//! a current-thread tokio runtime. Endpoint address is PRE-RESOLVED by
//! the bootstrap layer (owner decision 23.12).
//!
//! Live note (owner path, 23.12 probe): UDP 853 is cut by the ISP path
//! (os error 10060 on every target) — the live matrix cell for DoQ is
//! expected to FAIL locally and PASS in CI; the transport is shipped
//! complete per owner decision 23.12 (scope expansion).

use std::sync::Arc;

use crate::transports::{DnsTransport, DnsTransportError};

/// DoQ transport over a pre-resolved address (RFC 9250).
pub struct DoqTransport {
    /// Pre-resolved endpoint address (bootstrap layer).
    pub addr: std::net::SocketAddr,
    /// SNI name for the TLS handshake.
    pub server_name: String,
    /// TLS client config (system roots in prod).
    pub config: Arc<rustls::ClientConfig>,
}

/// RFC 9250 §4: prefix a DNS message with its 2-byte BE length.
/// AUD-T2-12: фрейминг ID-независим — дисциплина DNS message id
/// (RFC 9250 §4.2.1 / mihomo `dns/doq.go:94-106`: на DoQ- проводе
/// MUST нулевой) применяется при построении запроса
/// (orchestrator `wire_id_for`), а исходный id восстанавливается
/// в разобранном ответе (`restore_transaction_id`).
pub fn doq_frame(wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(wire.len() + 2);
    out.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    out.extend_from_slice(wire);
    out
}

/// RFC 9250 §4: strip the 2-byte length prefix; fail-closed on short
/// frames or length mismatch.
pub fn doq_unframe(data: &[u8]) -> Result<&[u8], DnsTransportError> {
    if data.len() < 2 {
        return Err(DnsTransportError::Io("doq: short frame".into()));
    }
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() - 2 != len {
        return Err(DnsTransportError::Io(format!(
            "doq: length mismatch (declared {len}, actual {})",
            data.len() - 2
        )));
    }
    Ok(&data[2..])
}

impl DnsTransport for DoqTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DnsTransportError::Io(format!("doq runtime: {e}")))?;
        rt.block_on(self.query_async(wire))
    }

    fn describe(&self) -> String {
        format!("doq://{}", self.addr)
    }
}

impl DoqTransport {
    async fn query_async(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut tls = (*self.config).clone();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls)
                .map_err(|e| DnsTransportError::Tls(e.to_string()))?,
        ));
        // AUD-T2-17 fix: family-aware quinn bind (a V4 wildcard cannot
        // reach a V6 DoQ address; precedent doh_h3.rs / `udp_bind_for`).
        let bind = crate::transports::udp_bind_for(&self.addr);
        let mut endpoint = quinn::Endpoint::client(bind)
            .map_err(|e| DnsTransportError::Io(format!("doq endpoint: {e}")))?;
        endpoint.set_default_client_config(client_config);

        let connecting = endpoint
            .connect(self.addr, self.server_name.as_str())
            .map_err(|e| DnsTransportError::Io(format!("doq connect: {e}")))?;
        let conn = tokio::time::timeout(std::time::Duration::from_secs(8), connecting)
            .await
            .map_err(|_| DnsTransportError::Timeout)?
            .map_err(|e| DnsTransportError::Io(format!("doq handshake: {e}")))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| DnsTransportError::Io(format!("doq stream: {e}")))?;
        send.write_all(&doq_frame(wire))
            .await
            .map_err(|e| DnsTransportError::Io(format!("doq send: {e}")))?;
        send.finish()
            .map_err(|e| DnsTransportError::Io(format!("doq finish: {e}")))?;

        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut buf)
            .await
            .map_err(|e| DnsTransportError::Io(format!("doq recv: {e}")))?;
        conn.close(0u32.into(), b""); // graceful close; errors non-fatal
        endpoint.close(0u32.into(), b"");
        let body = doq_unframe(&buf)?;
        Ok(body.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let wire = b"\x12\x34hello-dns";
        let framed = doq_frame(wire);
        assert_eq!(doq_unframe(&framed).expect("unframe"), wire);
    }

    #[test]
    fn unframe_short_fail_closed() {
        assert!(doq_unframe(&[1]).is_err());
        assert!(doq_unframe(&[]).is_err());
    }

    #[test]
    fn unframe_length_mismatch_fail_closed() {
        // Declared 10, actual 3.
        let bad = [0x00, 0x0A, 0x01, 0x02, 0x03];
        assert!(doq_unframe(&bad).is_err());
    }
}
