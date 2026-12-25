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

    /// DNS-06 racing: query ALL transports concurrently, first
    /// well-formed id-matching response wins. Blocking transports cannot
    /// be cancelled mid-flight (documented limitation); losers simply
    /// finish and are discarded. Same validation as sequential `resolve`
    /// (id check + cache).
    pub fn resolve_racing(
        &mut self,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, DnsResolveError> {
        if let Some(hit) = self.cache.get(name, qtype) {
            return Ok(hit);
        }
        if self.transports.is_empty() {
            return Err(DnsResolveError::AllTransportsFailed(
                "empty transport chain".into(),
            ));
        }
        let wire = wire::encode_query(rand_id(), name, qtype).expect("valid query encode");
        let expect_id = wire_id(&wire);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut winner: Option<DnsResponse> = None;
        std::thread::scope(|s| {
            for t in &self.transports {
                let tx = tx.clone();
                let wire = wire.clone();
                s.spawn(move || {
                    if let Ok(raw) = t.query(&wire) {
                        let _ = tx.send(raw);
                    }
                });
            }
            drop(tx);
            for raw in rx {
                if let Ok(resp) = wire::parse_response(&raw)
                    && resp.id == expect_id
                {
                    winner = Some(resp);
                    break;
                }
            }
        });
        match winner {
            Some(resp) => {
                self.cache.put(name, qtype, resp.clone());
                Ok(resp)
            }
            None => Err(DnsResolveError::AllTransportsFailed(
                "racing: no valid response".into(),
            )),
        }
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

    /// Transport that returns garbage immediately (fails wire validation).
    struct GarbageTransport;
    impl DnsTransport for GarbageTransport {
        fn query(&self, _wire: &[u8]) -> Result<Vec<u8>, crate::transports::DnsTransportError> {
            Ok(vec![0xDE, 0xAD, 0xBE, 0xEF])
        }
        fn describe(&self) -> String {
            "garbage://test".into()
        }
    }

    /// Transport that echoes a well-formed response for the incoming query
    /// after a delay (racing winner candidate).
    struct EchoTransport(std::time::Duration);
    impl DnsTransport for EchoTransport {
        fn query(&self, wire: &[u8]) -> Result<Vec<u8>, crate::transports::DnsTransportError> {
            std::thread::sleep(self.0);
            let mut out = wire[..12].to_vec();
            out[2..4].copy_from_slice(&[0x81, 0x80]); // QR + RA
            out[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
            // Copy question section verbatim (labels + 0x00 + qtype + qclass).
            let mut pos = 12;
            while pos < wire.len() && wire[pos] != 0 {
                pos += 1 + wire[pos] as usize;
            }
            pos += 5; // 0x00 + qtype(2) + qclass(2) → конец секции вопроса
            out.extend_from_slice(&wire[12..pos.min(wire.len())]);
            // Answer: pointer to question name, A, IN, ttl 60, 127.0.0.1.
            out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[127, 0, 0, 1]);
            Ok(out)
        }
        fn describe(&self) -> String {
            "echo://test".into()
        }
    }

    /// D-54: transport echoing a valid response but with a corrupted id —
    /// exercises the sequential anti-spoofing mismatch arm.
    struct WrongIdTransport;
    impl DnsTransport for WrongIdTransport {
        fn query(&self, wire: &[u8]) -> Result<Vec<u8>, crate::transports::DnsTransportError> {
            let mut out = EchoTransport(std::time::Duration::ZERO).query(wire)?;
            out[0] ^= 0xFF; // corrupt the echoed transaction id
            Ok(out)
        }
        fn describe(&self) -> String {
            "wrongid://test".into()
        }
    }

    #[test]
    fn racing_picks_valid_over_garbage_and_dead() {
        let mut client = DnsClient::new(
            vec![
                Arc::new(GarbageTransport),
                Arc::new(DeadTransport),
                Arc::new(EchoTransport(std::time::Duration::from_millis(30))),
            ],
            DnsCache::new(),
        );
        let resp = client
            .resolve_racing("race.example", Qtype::A)
            .expect("racing must win");
        assert_eq!(resp.rcode, 0);
        assert!(!resp.answers.is_empty());
        // Winner cached: sequential resolve now hits cache.
        let again = client.resolve("race.example", Qtype::A).expect("cache");
        assert_eq!(again.rcode, 0);
    }

    #[test]
    fn racing_all_bad_fails_typed() {
        let mut client = build_client(vec![Arc::new(GarbageTransport), Arc::new(DeadTransport)]);
        let err = client
            .resolve_racing("x.example", Qtype::A)
            .expect_err("no valid response");
        assert!(matches!(err, DnsResolveError::AllTransportsFailed(_)));
    }

    #[test]
    fn racing_empty_chain_typed() {
        let mut client = build_client(vec![]);
        let err = client
            .resolve_racing("x.example", Qtype::A)
            .expect_err("empty chain");
        assert!(matches!(err, DnsResolveError::AllTransportsFailed(_)));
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
                truncated: false,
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

    // -- D-54: sequential resolve arms, racing cache hit, describe arms --

    #[test]
    fn sequential_resolve_caches_valid_answer() {
        // D-54: the Ok/id-match/cache arm of sequential resolve.
        let mut client = build_client(vec![Arc::new(EchoTransport(std::time::Duration::ZERO))]);
        let resp = client
            .resolve("seq.example", Qtype::A)
            .expect("valid answer");
        assert!(!resp.answers.is_empty());
        // Swap the chain to dead: the cache must still serve the answer.
        client.transports = vec![Arc::new(DeadTransport)];
        let again = client.resolve("seq.example", Qtype::A).expect("cache hit");
        assert_eq!(again.rcode, resp.rcode);
    }

    #[test]
    fn sequential_id_mismatch_rejected() {
        // D-54: anti-spoofing id check on the sequential path.
        let mut client = build_client(vec![Arc::new(WrongIdTransport), Arc::new(DeadTransport)]);
        let err = client
            .resolve("id.example", Qtype::A)
            .expect_err("mismatch must fail");
        match err {
            DnsResolveError::AllTransportsFailed(msg) => {
                assert!(msg.contains("id mismatch"), "msg = {msg}");
            }
            other => panic!("expected AllTransportsFailed, got {other:?}"),
        }
    }

    #[test]
    fn sequential_garbage_falls_through() {
        // D-54: the wire-parse error arm of sequential resolve — garbage
        // is recorded and the chain continues to a valid responder.
        let mut client = build_client(vec![
            Arc::new(GarbageTransport),
            Arc::new(EchoTransport(std::time::Duration::ZERO)),
        ]);
        let resp = client.resolve("garb.example", Qtype::A).expect("echo wins");
        assert!(!resp.answers.is_empty());
    }

    #[test]
    fn racing_cache_hit_short_circuits() {
        // D-54: resolve_racing serves cached entries before touching any
        // transport (a dead chain must not matter).
        let mut client = build_client(vec![Arc::new(DeadTransport)]);
        client.cache.put(
            "rc.example",
            Qtype::A,
            DnsResponse {
                id: 1,
                rcode: 0,
                truncated: false,
                answers: vec![],
            },
        );
        let resp = client
            .resolve_racing("rc.example", Qtype::A)
            .expect("cache hit");
        assert_eq!(resp.rcode, 0);
    }

    #[test]
    fn transport_describe_strings() {
        // D-54: diagnostic descriptors of the fake transports.
        assert_eq!(GarbageTransport.describe(), "garbage://test");
        assert_eq!(
            EchoTransport(std::time::Duration::ZERO).describe(),
            "echo://test"
        );
        assert_eq!(WrongIdTransport.describe(), "wrongid://test");
    }
}
