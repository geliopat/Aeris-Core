//! DNS client (DNS-01/02/04 first cut): cache-first resolve across an
//! ordered transport chain with fallback on any failure, fail-closed wire
//! validation, negative caching. Policy routing (nameserver-policy etc.)
//! and Fake-IP arrive with DNS-02/03 slices; this layer gives the typed
//! plumbing they will ride on.

use std::sync::Arc;

use crate::cache::DnsCache;
use crate::transports::DnsTransport;
use crate::wire::{self, DnsResponse, Qtype};
use thiserror::Error;

/// Client-level errors (typed, no secrets).
#[derive(Debug, Error)]
pub enum DnsResolveError {
    /// Every transport in the chain failed.
    #[error("dns: all transports failed: {0}")]
    AllTransportsFailed(String),
    /// A response arrived but failed wire validation (fail-closed).
    #[error("dns: wire validation failed: {0}")]
    Wire(wire::DnsWireError),
    /// Transaction id mismatch (anti-spoofing).
    #[error("dns: response id mismatch")]
    IdMismatch,
}

/// Ordered transport chain + cache. Resolve walks the chain in order; the
/// first well-formed response wins. Per-transport errors never abort the
/// chain (resilience against partial ISP blocking, observed 23.12: UDP 853
/// dead, TCP paths alive).
pub struct DnsClient {
    transports: Vec<Arc<dyn DnsTransport>>,
    cache: DnsCache,
}

impl DnsClient {
    /// Build a client from a transport chain and a cache.
    pub fn new(transports: Vec<Arc<dyn DnsTransport>>, cache: DnsCache) -> Self {
        Self { transports, cache }
    }

    /// Transport chain descriptors for diagnostics (no secrets).
    pub fn describe(&self) -> Vec<String> {
        self.transports.iter().map(|t| t.describe()).collect()
    }

    /// Resolve `name` to one response of `qtype`, cache-first, then chain.
    pub fn resolve(&mut self, name: &str, qtype: Qtype) -> Result<DnsResponse, DnsResolveError> {
        if let Some(hit) = self.cache.get(name, qtype) {
            return Ok(hit);
        }
        let wire = wire::encode_query(rand_id(), name, qtype).expect("valid query encode");
        let mut errors = Vec::new();
        for transport in &self.transports {
            match transport.query(&wire) {
                Ok(raw) => match wire::parse_response(&raw) {
                    Ok(resp) => {
                        if resp.id != wire_id(&wire) {
                            errors.push("id mismatch".to_string());
                            continue;
                        }
                        self.cache.put(name, qtype, resp.clone());
                        return Ok(resp);
                    }
                    Err(e) => errors.push(format!("{}: wire {e}", transport.describe())),
                },
                Err(e) => errors.push(format!("{}: {e}", transport.describe())),
            }
        }
        Err(DnsResolveError::AllTransportsFailed(errors.join("; ")))
    }
}

fn rand_id() -> u16 {
    // Cheap non-crypto id: time + pointer entropy mix. Anti-spoofing here
    // is best-effort (stage 7); DNSSEC arrives with DNS-01 full slice.
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (t ^ (t >> 17)) as u16 ^ 0x5A5A
}

fn wire_id(wire: &[u8]) -> u16 {
    u16::from_be_bytes([wire[0], wire[1]])
}

/// Convenience constructor from a transport descriptor list.
pub fn build_client(transports: Vec<Arc<dyn DnsTransport>>) -> DnsClient {
    DnsClient::new(transports, DnsCache::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transports::TcpTransport;
    use std::net::SocketAddr;

    /// Transport that always fails (chain must fall through).
    struct DeadTransport;
    impl DnsTransport for DeadTransport {
        fn query(&self, _wire: &[u8]) -> Result<Vec<u8>, crate::transports::DnsTransportError> {
            Err(crate::transports::DnsTransportError::Timeout)
        }
        fn describe(&self) -> String {
            "dead://test".into()
        }
    }

    #[test]
    fn all_transports_fail_typed_error() {
        let mut client = build_client(vec![Arc::new(DeadTransport)]);
        let err = client
            .resolve("example.com", Qtype::A)
            .expect_err("chain must fail");
        assert!(matches!(err, DnsResolveError::AllTransportsFailed(_)));
        assert!(err.to_string().contains("dead://test"));
    }

    #[test]
    fn cache_short_circuits_second_resolve() {
        // Seed the cache directly, then resolve without transports.
        let mut client = build_client(vec![]);
        client.cache.put(
            "cached.example",
            Qtype::A,
            crate::wire::DnsResponse {
                id: 1,
                rcode: 0,
                answers: vec![],
            },
        );
        // Empty chain: cached entry must satisfy without transport errors.
        let resp = client
            .resolve("cached.example", Qtype::A)
            .expect("cache hit");
        assert_eq!(resp.rcode, 0);
    }

    #[test]
    fn describe_lists_chain() {
        let client = build_client(vec![Arc::new(TcpTransport {
            addr: SocketAddr::from(([127, 0, 0, 1], 53)),
        })]);
        assert_eq!(client.describe(), vec!["tcp://127.0.0.1:53"]);
    }
}
