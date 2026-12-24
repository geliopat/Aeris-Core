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

    /// DNS-04 stale-while-revalidate: returns `(fresh, stale)`. When the
    /// entry expired recently (within `stale_window`), the stale value is
    /// offered alongside a refresh signal — the caller may serve stale and
    /// refresh asynchronously (Mihomo-style), never silently serving
    /// arbitrarily old data.
    pub fn get_stale(
        &mut self,
        name: &str,
        qtype: Qtype,
        stale_window: Duration,
    ) -> (Option<DnsResponse>, Option<DnsResponse>) {
        let key = (name.to_ascii_lowercase(), qtype);
        let entry = match self.map.get(&key) {
            Some(e) => e,
            None => return (None, None),
        };
        if self.now < entry.expires_at {
            return (Some(entry.resp.clone()), None);
        }
        let fresh_enough = self.now.duration_since(entry.expires_at) <= stale_window;
        (None, fresh_enough.then(|| entry.resp.clone()))
    }

    /// DNS-04 prefetch hint: true when the entry is still valid but its
    /// remaining lifetime is under `window` — the orchestrator may refresh
    /// proactively before expiry.
    pub fn needs_prefetch(&self, name: &str, qtype: Qtype, window: Duration) -> bool {
        let key = (name.to_ascii_lowercase(), qtype);
        match self.map.get(&key) {
            Some(e) if self.now < e.expires_at => e.expires_at.duration_since(self.now) <= window,
            _ => false,
        }
    }

    /// DNS-04 cleanup: drop expired entries; returns purged count.
    pub fn purge_expired(&mut self) -> usize {
        let before = self.map.len();
        self.map.retain(|_, e| self.now < e.expires_at);
        before - self.map.len()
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
            truncated: false,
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

    #[test]
    fn stale_window_serves_recently_expired() {
        let mut c = DnsCache::new();
        c.put("s.example", Qtype::A, resp(0, vec![60]));
        // Fresh entry → fresh only.
        let (fresh, stale) = c.get_stale("s.example", Qtype::A, Duration::from_secs(30));
        assert!(fresh.is_some() && stale.is_none());
        // Expired 10s ago, window 30s → stale offered.
        c.advance(Duration::from_secs(70));
        let (fresh, stale) = c.get_stale("s.example", Qtype::A, Duration::from_secs(30));
        assert!(fresh.is_none() && stale.is_some());
        // Expired 100s ago → nothing served (fail-closed on old data).
        c.advance(Duration::from_secs(100));
        let (fresh, stale) = c.get_stale("s.example", Qtype::A, Duration::from_secs(30));
        assert!(fresh.is_none() && stale.is_none());
    }

    #[test]
    fn prefetch_window_hint() {
        let c = {
            let mut c = DnsCache::new();
            c.put("p.example", Qtype::A, resp(0, vec![120]));
            c
        };
        // 120s remaining; window 60s → no prefetch yet.
        assert!(!c.needs_prefetch("p.example", Qtype::A, Duration::from_secs(60)));
        let mut c2 = {
            let mut c = DnsCache::new();
            c.put("p.example", Qtype::A, resp(0, vec![120]));
            c
        };
        c2.advance(Duration::from_secs(65)); // 55s remaining
        assert!(c2.needs_prefetch("p.example", Qtype::A, Duration::from_secs(60)));
    }

    #[test]
    fn default_constructs_empty() {
        // D-54: the Default impl is part of the public surface.
        let c = DnsCache::default();
        assert!(c.is_empty());
        assert_eq!(c.len(), 0);
        let mut c = DnsCache::default();
        c.put("d.example", Qtype::A, resp(0, vec![60]));
        assert!(!c.is_empty());
    }

    #[test]
    fn stale_and_prefetch_misses() {
        // D-54: unknown-key arms of get_stale and needs_prefetch.
        let mut c = DnsCache::new();
        assert_eq!(
            c.get_stale("unknown.example", Qtype::A, Duration::from_secs(30)),
            (None, None)
        );
        assert!(!c.needs_prefetch("unknown.example", Qtype::A, Duration::from_secs(30)));
        // An expired entry never reports a prefetch hint (validity guard).
        c.put("x.example", Qtype::A, resp(0, vec![10]));
        c.advance(Duration::from_secs(11));
        assert!(!c.needs_prefetch("x.example", Qtype::A, Duration::from_secs(60)));
    }

    #[test]
    fn purge_expired_cleans() {
        let mut c = DnsCache::new();
        c.put("a.example", Qtype::A, resp(0, vec![10]));
        c.put("b.example", Qtype::A, resp(0, vec![500]));
        c.advance(Duration::from_secs(11));
        assert_eq!(c.purge_expired(), 1);
        assert_eq!(c.len(), 1);
    }
}
