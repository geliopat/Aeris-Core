//! Bootstrap DNS resolver (DNS-01/02): resolves named DoH/DoT endpoint
//! hostnames through PLAIN DNS (UDP/TCP 53 to `default-nameserver` IPs
//! from the config), per the three-layer model — the bootstrap layer must
//! never depend on the encrypted resolvers it resolves (no cycle), and
//! must not use the system resolver (policy: explicit config only).

use std::net::SocketAddr;
use std::sync::Arc;

use crate::transports::{DnsTransport, TcpTransport, UdpTransport};
use crate::wire::{Qtype, parse_response};

/// Bootstrap resolution outcome.
#[derive(Clone, Debug)]
pub struct BootstrapAddress {
    /// Resolved socket address of the endpoint.
    pub addr: SocketAddr,
    /// Which transport produced the answer (diagnostics).
    pub via: String,
}

/// Plain-DNS bootstrap resolver over an ordered chain of UDP/TCP 53
/// servers (config `default-nameserver`). Fail-closed: no answer from
/// any server is an error; the caller never falls back to the system
/// resolver (D-36: explicit config only). Clone lets the DNSSEC
/// off-path fetcher own an independent chain (the underlying transports
/// are `Arc`-shared).
#[derive(Clone)]
pub struct BootstrapResolver {
    servers: Vec<Arc<dyn DnsTransport>>,
}

impl BootstrapResolver {
    /// Build from plain DNS server addresses (UDP/TCP pairs).
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        let mut chain: Vec<Arc<dyn DnsTransport>> = Vec::new();
        for addr in servers {
            chain.push(Arc::new(UdpTransport { addr }));
            chain.push(Arc::new(TcpTransport { addr }));
        }
        Self { servers: chain }
    }

    /// Resolve `host` to a socket address on `port` via plain DNS.
    pub fn resolve(&self, host: &str, port: u16) -> Result<BootstrapAddress, BootstrapError> {
        // IP literal: no resolution needed.
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(BootstrapAddress {
                addr: SocketAddr::new(ip, port),
                via: "literal".into(),
            });
        }
        let query = crate::wire::encode_query(0x3344, host, Qtype::A)
            .map_err(|e| BootstrapError::Wire(e.to_string()))?;
        let mut last = String::new();
        for server in &self.servers {
            match server.query(&query) {
                Ok(raw) => {
                    if let Ok(resp) = parse_response(&raw)
                        && resp.rcode == 0
                        && let Some(ip) = crate::wire::first_a(&resp)
                    {
                        return Ok(BootstrapAddress {
                            addr: SocketAddr::new(ip.into(), port),
                            via: server.describe(),
                        });
                    }
                    // NODATA/refused: try the next server.
                }
                Err(e) => last = e.to_string(),
            }
        }
        // Last resort per config-only policy: none. System resolver is
        // deliberately NOT used (D-36).
        Err(BootstrapError::NoAnswer(last))
    }
}

/// Bootstrap failures (typed, no secrets).
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    /// Wire-level defect in the bootstrap exchange.
    #[error("bootstrap wire: {0}")]
    Wire(String),
    /// No bootstrap server answered with an A record.
    #[error("bootstrap: no answer from any configured nameserver ({0})")]
    NoAnswer(String),
}

/// Convenience: resolve a `host:port` string via the bootstrap chain.
pub fn resolve_endpoint(
    resolver: &BootstrapResolver,
    endpoint: &str,
    default_port: u16,
) -> Result<BootstrapAddress, BootstrapError> {
    let (host, port) = match endpoint.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .map_err(|e| BootstrapError::Wire(e.to_string()))?,
        ),
        None => (endpoint, default_port),
    };
    resolver.resolve(host, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_literal_short_circuits() {
        let r = BootstrapResolver::new(vec![]);
        let got = r.resolve("93.184.216.34", 443).expect("literal");
        assert_eq!(got.addr.port(), 443);
        assert_eq!(got.via, "literal");
    }

    #[test]
    fn empty_chain_fails_closed() {
        let r = BootstrapResolver::new(vec![]);
        let err = r.resolve("example.com", 443).expect_err("must fail closed");
        assert!(matches!(err, BootstrapError::NoAnswer(_)));
    }

    #[test]
    fn endpoint_split() {
        let r = BootstrapResolver::new(vec![]);
        // Literal endpoint with explicit port parses without resolution.
        let got = resolve_endpoint(&r, "1.1.1.1:853", 443).expect("literal endpoint");
        assert_eq!(got.addr.port(), 853);
    }
}
