//! Fake-IP engine (DNS-03, stage 7): Mihomo-style `fake-ip` mode — a DNS
//! query for a non-filtered name gets a synthetic IP from the configured
//! range (`198.18.0.1/16` in the owner's prod config), mapped name ↔ IP
//! with TTL expiry and reuse while the mapping is alive. The reverse
//! direction (fake IP → name) feeds the routing layer so real connections
//! know the original SNI/Host. `fake-ip-filter` names never get a fake
//! answer (they resolve for real, per the owner's config including
//! `+.sweetyyoba.com`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

/// Default fake-IP TTL when config does not override (Mihomo: 1 day).
pub const DEFAULT_FAKE_IP_TTL: Duration = Duration::from_secs(86_400);

/// Owner prod range: 198.18.0.1/16 (CONFIGURATION §5).
pub const OWNER_FAKE_IP_RANGE: &str = "198.18.0.1/16";

/// Parse a CIDR range into a start IP and the number of usable hosts.
/// Fail-closed on malformed input.
pub fn parse_range(cidr: &str) -> Result<(Ipv4Addr, u32), String> {
    let (base, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| format!("fake-ip: bad CIDR '{cidr}'"))?;
    let base: Ipv4Addr = base
        .parse()
        .map_err(|e| format!("fake-ip: bad base IP '{base}': {e}"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|e| format!("fake-ip: bad prefix '{prefix}': {e}"))?;
    if !(8..=30).contains(&prefix) {
        return Err(format!("fake-ip: prefix {prefix} out of supported range"));
    }
    let hosts = 1u32 << (32 - u32::from(prefix));
    Ok((base, hosts))
}

/// One name ↔ fake-IP binding with expiry.
#[derive(Clone, Debug)]
struct Binding {
    ip: Ipv4Addr,
    expires: Instant,
}

/// Fake-IP allocator over a CIDR range.
#[derive(Debug)]
pub struct FakeIpEngine {
    base_u32: u32,
    size: u32,
    next_offset: u32,
    by_name: HashMap<String, Binding>,
    by_ip: HashMap<u32, String>,
    ttl: Duration,
    /// Lowercased suffix filters (owner's `fake-ip-filter`).
    filters: Vec<String>,
}

impl FakeIpEngine {
    /// Build from a CIDR range string (owner form `198.18.0.1/16`).
    pub fn new(cidr: &str, filters: &[String], ttl: Option<Duration>) -> Result<Self, String> {
        let (base, size) = parse_range(cidr)?;
        Ok(Self {
            base_u32: u32::from(base),
            size,
            next_offset: 1, // .1 reserved as gateway-ish in Mihomo layouts
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            ttl: ttl.unwrap_or(DEFAULT_FAKE_IP_TTL),
            filters: filters.iter().map(|f| f.trim().to_lowercase()).collect(),
        })
    }

    /// Whether a name must NOT receive a fake answer.
    pub fn is_filtered(&self, name: &str) -> bool {
        let name = name.to_lowercase();
        self.filters.iter().any(|f| {
            let f = f.trim_start_matches('+').trim_start_matches('.');
            name == f || name.ends_with(&format!(".{f}"))
        })
    }

    /// Allocate (or reuse) the fake IP for `name`. Returns None when the
    /// name is filtered. Expired bindings are replaced on demand.
    pub fn allocate(&mut self, name: &str) -> Option<Ipv4Addr> {
        let name = name.to_lowercase();
        if self.is_filtered(&name) {
            return None;
        }
        if let Some(b) = self.by_name.get(&name)
            && b.expires > Instant::now()
        {
            return Some(b.ip);
        }
        // Fresh allocation: sequential scan with wraparound, skipping
        // live offsets.
        for i in 0..self.size.saturating_sub(1) {
            let off = ((self.next_offset - 1 + i) % (self.size - 1)) + 1;
            let ip = self.base_u32 + off;
            if !self.by_ip.contains_key(&ip) {
                self.next_offset = off + 1;
                let binding = Binding {
                    ip: Ipv4Addr::from(ip),
                    expires: Instant::now() + self.ttl,
                };
                if let Some(old) = self.by_name.insert(name.clone(), binding.clone()) {
                    self.by_ip.remove(&u32::from(old.ip));
                }
                self.by_ip.insert(ip, name);
                return Some(Ipv4Addr::from(ip));
            }
        }
        None // range exhausted: fail-closed, caller falls back to real DNS
    }

    /// Reverse lookup: fake IP → original name (routing layer input).
    pub fn reverse(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        self.by_ip.get(&u32::from(v4)).cloned()
    }

    /// Snapshot of live bindings for persistence (DNS-03 store-fake-ip).
    pub fn snapshot(&self) -> HashMap<String, std::net::Ipv4Addr> {
        self.by_name
            .iter()
            .map(|(k, b)| (k.clone(), b.ip))
            .collect()
    }

    /// Seed from a persisted snapshot (restart consistency).
    pub fn seed(&mut self, map: HashMap<String, std::net::Ipv4Addr>) {
        for (name, ip) in map {
            let key = name.to_lowercase();
            let offset = u32::from(ip).wrapping_sub(self.base_u32);
            if offset == 0 || offset >= self.size {
                continue; // out of range: skip (fail-closed)
            }
            self.by_name.insert(
                key.clone(),
                Binding {
                    ip,
                    expires: Instant::now() + self.ttl,
                },
            );
            self.by_ip.insert(u32::from(ip), key);
        }
    }

    /// Drop expired bindings; returns how many were purged (observability).
    pub fn purge_expired(&mut self) -> usize {
        let now = Instant::now();
        let before = self.by_name.len();
        self.by_name.retain(|_, b| {
            let alive = b.expires > now;
            if !alive {
                self.by_ip.remove(&u32::from(b.ip));
            }
            alive
        });
        before - self.by_name.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(filters: &[&str]) -> FakeIpEngine {
        FakeIpEngine::new(
            OWNER_FAKE_IP_RANGE,
            &filters.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            None,
        )
        .expect("owner range parses")
    }

    #[test]
    fn owner_range_parses() {
        let (base, hosts) = parse_range(OWNER_FAKE_IP_RANGE).expect("parse");
        assert_eq!(base, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(hosts, 65_536);
    }

    #[test]
    fn bad_cidr_fail_closed() {
        assert!(parse_range("198.18.0.1").is_err());
        assert!(parse_range("x/16").is_err());
        assert!(parse_range("198.18.0.1/99").is_err());
        // D-54: non-numeric prefix fails at parse time, not the range check.
        assert!(parse_range("198.18.0.1/abc").is_err());
    }

    #[test]
    fn allocate_reuse_and_reverse() {
        let mut e = engine(&[]);
        let a = e.allocate("www.youtube.com").expect("alloc");
        let b = e.allocate("WWW.YOUTUBE.COM").expect("reuse");
        assert_eq!(a, b); // case-insensitive reuse
        assert_eq!(e.reverse(IpAddr::V4(a)).as_deref(), Some("www.youtube.com"));
        let c = e.allocate("dns.google").expect("alloc2");
        assert_ne!(a, c);
    }

    #[test]
    fn filtered_names_get_no_fake() {
        let mut e = engine(&["+dns.sweetyyoba.com", "api.example"]);
        assert!(e.allocate("x.dns.sweetyyoba.com").is_none());
        assert!(e.allocate("api.example").is_none());
        assert!(e.allocate("api.EXAMPLE").is_none()); // case-insensitive
        assert!(e.allocate("www.youtube.com").is_some());
    }

    #[test]
    fn exact_match_filter() {
        let mut e = engine(&["localhost.test"]);
        assert!(e.allocate("localhost.test").is_none());
    }

    #[test]
    fn expired_binding_replaced() {
        let mut e = FakeIpEngine::new(OWNER_FAKE_IP_RANGE, &[], Some(Duration::from_millis(1)))
            .expect("range");
        let a = e.allocate("a.test").expect("alloc");
        std::thread::sleep(Duration::from_millis(5));
        let b = e.allocate("a.test").expect("realloc");
        // Old binding purged, new one live.
        let _ = e.purge_expired(); // old binding already replaced; purge is idempotent
        assert_eq!(e.reverse(IpAddr::V4(b)).as_deref(), Some("a.test"));
        let _ = a;
    }

    #[test]
    fn snapshot_seed_roundtrip() {
        let mut e = engine(&[]);
        let ip = e.allocate("persist.test").expect("alloc");
        let snap = e.snapshot();
        let mut e2 = engine(&[]);
        e2.seed(snap);
        // Seeded binding is reused (same IP), not reallocated fresh.
        let again = e2.allocate("PERSIST.TEST").expect("reuse");
        assert_eq!(ip, again);
        assert_eq!(e2.reverse(IpAddr::V4(ip)).as_deref(), Some("persist.test"));
    }

    #[test]
    fn seed_skips_out_of_range() {
        let mut e = engine(&[]);
        let mut bad = HashMap::new();
        bad.insert("x.test".to_string(), Ipv4Addr::new(10, 0, 0, 1)); // вне 198.18/16
        e.seed(bad);
        assert!(e.snapshot().is_empty());
        // Name не «займатся» фиктивным приватным IP.
        let ip = e.allocate("x.test").expect("alloc");
        assert!(ip.octets() >= [198, 18, 0, 2]);
    }

    #[test]
    fn sequential_offsets_distinct() {
        let mut e = engine(&[]);
        let mut seen = std::collections::HashSet::new();
        for i in 0..100 {
            let ip = e.allocate(&format!("host{i}.test")).expect("alloc");
            assert!(seen.insert(ip), "duplicate fake IP at {i}");
            assert!(ip.octets() >= [198, 18, 0, 2]);
        }
    }

    #[test]
    fn exhausted_range_fails_closed() {
        // D-54: /30 leaves 3 usable hosts (.1 reserved gateway-ish); the
        // 4th name must return None after the wraparound scan skips the
        // occupied offsets, never alias a live binding.
        let mut e = FakeIpEngine::new("198.18.0.0/30", &[], None).expect("range");
        let a = e.allocate("one.test").expect("a");
        let b = e.allocate("two.test").expect("b");
        let c = e.allocate("three.test").expect("c");
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
        assert!(e.allocate("four.test").is_none(), "range must fail closed");
    }

    #[test]
    fn reverse_rejects_ipv6() {
        // D-54: the fake-IP space is v4-only; a v6 lookup must be None.
        let e = engine(&[]);
        let v6: IpAddr = "2001:4860:4860::8888".parse().unwrap();
        assert!(e.reverse(v6).is_none());
    }

    #[test]
    fn purge_expired_drops_reverse_mapping() {
        // D-54: purge must remove BOTH the name binding and its reverse
        // index entry, so a purged fake IP no longer resolves to a name.
        let mut e = FakeIpEngine::new(OWNER_FAKE_IP_RANGE, &[], Some(Duration::from_millis(1)))
            .expect("range");
        let ip = e.allocate("gone.test").expect("alloc");
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(e.purge_expired(), 1);
        assert!(e.reverse(IpAddr::V4(ip)).is_none());
        assert!(e.snapshot().is_empty());
    }
}
