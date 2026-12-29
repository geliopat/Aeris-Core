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
///
/// Clock model (audit DNS-CACHE-1 fix): `anchor` is captured once at
/// construction; [`DnsCache::now`] reports `anchor + anchor.elapsed()`
/// (the real monotonic reading in production) plus `offset`, which only
/// the [`DnsCache::advance`] test hook moves. The previous design froze
/// `now` at construction, so entries never expired outside tests.
///
/// `Clone` (этап 12, срез 12-15): the answer cache travels across a
/// recovery rebind (the 11-5 retention pin — a network event does NOT
/// clear the cache); the clone duplicates the entries at the clone
/// moment (the original stays attached to its resolver).
#[derive(Clone, Debug)]
pub struct DnsCache {
    map: HashMap<(String, Qtype), Entry>,
    anchor: Instant,
    offset: Duration,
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
            anchor: Instant::now(),
            offset: Duration::ZERO,
        }
    }

    /// Current cache time: real monotonic reading plus the test-hook
    /// offset. Every expiry comparison goes through this method — never
    /// through a value frozen at construction.
    fn now(&self) -> Instant {
        self.anchor + self.anchor.elapsed() + self.offset
    }

    /// Look up a cached response; expired entries are dropped on access.
    pub fn get(&mut self, name: &str, qtype: Qtype) -> Option<DnsResponse> {
        let key = (name.to_ascii_lowercase(), qtype);
        let entry = self.map.get(&key)?;
        if self.now() >= entry.expires_at {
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
                expires_at: self.now() + Duration::from_secs(ttl as u64),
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

    /// Advance the cache clock (test hook for expiry without sleeping):
    /// shifts [`DnsCache::now`] by `d` on top of the real monotonic
    /// reading. Production code never calls this.
    pub fn advance(&mut self, d: Duration) {
        self.offset += d;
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
        let now = self.now();
        if now < entry.expires_at {
            return (Some(entry.resp.clone()), None);
        }
        let fresh_enough = now.duration_since(entry.expires_at) <= stale_window;
        (None, fresh_enough.then(|| entry.resp.clone()))
    }

    /// DNS-04 prefetch hint: true when the entry is still valid but its
    /// remaining lifetime is under `window` — the orchestrator may refresh
    /// proactively before expiry.
    pub fn needs_prefetch(&self, name: &str, qtype: Qtype, window: Duration) -> bool {
        let key = (name.to_ascii_lowercase(), qtype);
        let now = self.now();
        match self.map.get(&key) {
            Some(e) if now < e.expires_at => e.expires_at.duration_since(now) <= window,
            _ => false,
        }
    }

    /// DNS-04 cleanup: drop expired entries; returns purged count.
    pub fn purge_expired(&mut self) -> usize {
        let before = self.map.len();
        let now = self.now();
        self.map.retain(|_, e| now < e.expires_at);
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
    fn clone_preserves_the_entries() {
        // 12-15 retention-пин: клон переносит кэш через ребинд
        // (мгновение клона; оригинал остаётся при своём резолвере).
        let mut c = DnsCache::new();
        c.put("example.com", Qtype::A, resp(0, vec![60]));
        let mut clone = c.clone();
        assert!(clone.get("example.com", Qtype::A).is_some());
        // Расхождение после клона: запись в клон оригинал НЕ трогает.
        clone.put("other.example", Qtype::A, resp(0, vec![60]));
        assert!(c.get("other.example", Qtype::A).is_none());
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
    fn purge_expired_cleans() {
        let mut c = DnsCache::new();
        c.put("a.example", Qtype::A, resp(0, vec![10]));
        c.put("b.example", Qtype::A, resp(0, vec![500]));
        c.advance(Duration::from_secs(11));
        assert_eq!(c.purge_expired(), 1);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn production_clock_expires_entries() {
        // Audit DNS-CACHE-1 regression: in production (no `advance`
        // hook) the cache clock must track the real monotonic reading —
        // previously `now` was frozen at construction and entries never
        // expired. A 1s-TTL entry must expire after ~1s of real time.
        let mut c = DnsCache::new();
        c.put("live.example", Qtype::A, resp(0, vec![1]));
        assert!(
            c.get("live.example", Qtype::A).is_some(),
            "fresh entry must be served"
        );
        std::thread::sleep(Duration::from_millis(1100));
        assert!(
            c.get("live.example", Qtype::A).is_none(),
            "entry must expire with the real clock (DNS-CACHE-1)"
        );
    }
}
