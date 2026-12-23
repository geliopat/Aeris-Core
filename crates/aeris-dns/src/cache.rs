//! TTL + negative DNS cache (DNS-04 subset for stage 7): positive entries
//! expire at their TTL, negative responses (rcode != 0, e.g. NXDOMAIN)
//! are cached for a bounded negative TTL so a failing name does not
//! hammer the uplink. Fail-closed: only well-formed responses are stored.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::wire::{DnsResponse, Qtype};

/// Default negative-cache TTL (NXDOMAIN / REFUSED / SERVFAIL), seconds.
/// Mirrors the reference default order (Mihomo: negative TTL small).
pub const NEGATIVE_TTL_SECS: u32 = 30;

#[derive(Clone, Debug)]
struct Entry {
    resp: DnsResponse,
    expires_at: Instant,
}

/// Bounded in-memory DNS cache with TTL expiry and negative caching.
#[derive(Debug)]
pub struct DnsCache {
    map: HashMap<(String, Qtype), Entry>,
    now: Instant,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    /// Create an empty cache.
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            now: Instant::now(),
        }
    }

    /// Look up a cached response; expired entries are dropped on access.
    pub fn get(&mut self, name: &str, qtype: Qtype) -> Option<DnsResponse> {
        let key = (name.to_ascii_lowercase(), qtype);
        let entry = self.map.get(&key)?;
        if self.now >= entry.expires_at {
            self.map.remove(&key);
            return None;
        }
        Some(entry.resp.clone())
    }

    /// Store a parsed response. Positive entries live for their minimum
    /// answer TTL; negative responses (rcode != 0 or zero answers) for
    /// [`NEGATIVE_TTL_SECS`]. Zero answers with rcode=0 (NODATA) are also
    /// negative-cached.
    pub fn put(&mut self, name: &str, qtype: Qtype, resp: DnsResponse) {
        let key = (name.to_ascii_lowercase(), qtype);
        let ttl = if resp.rcode != 0 || resp.answers.is_empty() {
            NEGATIVE_TTL_SECS
        } else {
            resp.answers
                .iter()
                .map(|r| r.ttl)
                .min()
                .unwrap_or(NEGATIVE_TTL_SECS)
        };
        let ttl = ttl.min(3600); // hard cap, defence against broken TTLs
        self.map.insert(
            key,
            Entry {
                resp,
                expires_at: self.now + Duration::from_secs(ttl as u64),
            },
        );
    }

    /// Current entry count (test hook).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when the cache holds no entries (test hook).
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Advance the cache clock (test hook for expiry without sleeping).
    pub fn advance(&mut self, d: Duration) {
        self.now += d;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::RecordData;
    use std::net::Ipv4Addr;

    fn resp(rcode: u8, answers: Vec<u32>) -> DnsResponse {
        DnsResponse {
            id: 1,
            rcode,
            answers: answers
                .into_iter()
                .map(|ttl| crate::wire::Record {
                    name: "example.com".into(),
                    qtype: Qtype::A,
                    ttl,
                    data: RecordData::A(Ipv4Addr::LOCALHOST),
                })
                .collect(),
        }
    }

    #[test]
    fn positive_ttl_expiry() {
        let mut c = DnsCache::new();
        c.put("example.com", Qtype::A, resp(0, vec![60]));
        assert!(c.get("example.com", Qtype::A).is_some());
        c.advance(Duration::from_secs(61));
        assert!(c.get("example.com", Qtype::A).is_none());
    }

    #[test]
    fn negative_cached_bounded() {
        let mut c = DnsCache::new();
        c.put("nx.example", Qtype::A, resp(3, vec![]));
        assert!(c.get("nx.example", Qtype::A).is_some());
        c.advance(Duration::from_secs(NEGATIVE_TTL_SECS as u64 + 1));
        assert!(c.get("nx.example", Qtype::A).is_none());
    }

    #[test]
    fn case_insensitive_keys() {
        let mut c = DnsCache::new();
        c.put("Example.COM", Qtype::A, resp(0, vec![10]));
        assert!(c.get("example.com", Qtype::A).is_some());
        assert!(c.get("EXAMPLE.COM", Qtype::A).is_some());
    }

    #[test]
    fn ttl_capped_at_one_hour() {
        let mut c = DnsCache::new();
        c.put("big.example", Qtype::A, resp(0, vec![999_999]));
        c.advance(Duration::from_secs(3601));
        assert!(c.get("big.example", Qtype::A).is_none());
    }
}
