//! IP cache — parity `ipcache*` family (zapret2 `pools.c:973-1209`
//! @ `b2be05b5b98`).
//!
//! Clean room (D-26/D-40): an independent transcription of the
//! address-keyed cache the desync engine uses for hostname caching
//! (`ipcache_put_hostname`/`ipcache_get_hostname`, desync.c:780-880)
//! and its rate-limited inactivity purge.
//!
//! Parity notes (divergences documented, D-36 discipline):
//!
//! 1. **Two hashes → one typed map.** The reference keeps separate
//!    v4/v6 uthash pools keyed by `{addr, iface[zero-padded fixed
//!    buffer]}`; Aeris uses one `HashMap` over an address VIEW
//!    (`IpAddrView` already carries the family) + the interface
//!    name. Structural divergence only.
//! 2. **iface key**: the reference zero-pads the name into a fixed
//!    `char iface[IFNAMSIZ]` key buffer truncated to `IFNAMSIZ - 1`
//!    bytes (`strnlen`, pools.c:1000-1008; the type definitions were
//!    verified against `pools.h` @ b2be05b5b98 — the file is absent
//!    from the captured snapshot). Aeris stores the interface name
//!    as-is (`Option<String>`); Windows iface names (`IfIdx.SubIfIdx`)
//!    are far below IFNAMSIZ — behaviourally identical for the
//!    reference's own traffic.
//! 3. **Clock injection**: `last` is boot seconds supplied by the
//!    caller (`touch`/`purge` take `now`), same discipline as
//!    [`crate::conntrack`].
//! 4. **No OOM paths**: the reference returns NULL on allocation
//!    failure; in Rust allocation failure is not a value error.
//! 5. **Purge semantics kept exactly**: `now >= last + lifetime`
//!    evicts; `lifetime == 0` means NEVER expire (parity :1193);
//!    rate limiting is «at most once per boot second» (parity
//!    :1199-1209 — a static `prev != now` guard, not an interval).
//! 6. **`ttl` field kept** as `u8` (parity `uint8_t ttl`, pools.h @
//!    b2be05b5b98; init 0). The snapshot shows no writer inside
//!    pools.c — the field is exposed for the desync engine
//!    (10e-единца 4b-ii reads/writes it via the TTL helpers).

use std::collections::HashMap;

use crate::dissect::IpAddrView;

/// Default cache lifetime, seconds (parity `IPCACHE_LIFETIME`,
/// params.h:39; `--ipcache-lifetime` option surface is 10a).
pub const LIFETIME_DEFAULT: u64 = 7200;

/// Cache key — parity `ip4if`/`ip6if` (address + interface).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    addr: IpAddrView,
    iface: Option<String>,
}

/// One cache entry — parity `ip_cache_item`.
#[derive(Debug, Clone, Default)]
pub struct Item {
    /// Last touch, boot seconds (parity `last`).
    pub last: u64,
    /// Cached hostname (parity `hostname`; NULL = none).
    pub hostname: Option<String>,
    /// Whether the hostname is a literal IP (parity
    /// `hostname_is_ip`).
    pub hostname_is_ip: bool,
    /// Engine-visible TTL field (parity `uint8_t ttl`; init 0, note 6).
    pub ttl: u8,
}

/// The IP cache — parity `ip_cache` (+ the v4/v6 pools).
#[derive(Debug, Default)]
pub struct IpCache {
    map: HashMap<Key, Item>,
    last_purge: u64,
}

impl IpCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries (test/observability helper).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the cache is empty (test/observability helper).
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Find an entry — parity `ipcacheFind` (:1124): the address
    /// selects the pool (v4 first in the reference's if/else
    /// chain; the typed view makes the selection inherent), the
    /// interface must match exactly (NULL iface == absent iface).
    pub fn find(&self, addr: IpAddrView, iface: Option<&str>) -> Option<&Item> {
        self.map.get(&Key {
            addr,
            iface: iface.map(str::to_owned),
        })
    }

    /// Find or create + touch — parity `ipcacheTouch` (:1140):
    /// existing entries keep their content, `last` refreshes; new
    /// entries start empty (parity `ipcache_item_init`).
    pub fn touch(&mut self, addr: IpAddrView, iface: Option<&str>, now: u64) -> &mut Item {
        let key = Key {
            addr,
            iface: iface.map(str::to_owned),
        };
        let item = self.map.entry(key).or_default();
        item.last = now; // parity ipcache_item_touch
        item
    }

    /// Rate-limited purge — parity `ipcachePurgeRateLimited`
    /// (:1200): at most once per distinct `now` value; `lifetime == 0`
    /// disables expiry entirely (parity note 5).
    pub fn purge_rate_limited(&mut self, now: u64, lifetime: u64) {
        if self.last_purge == now {
            return; // parity: static prev != now guard
        }
        self.last_purge = now;
        if lifetime == 0 {
            return; // 0 = no expire (parity :1193)
        }
        self.map
            .retain(|_key, item| now < item.last.wrapping_add(lifetime));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(octets: [u8; 4]) -> IpAddrView {
        IpAddrView::V4(octets)
    }

    fn v6(bytes: [u8; 16]) -> IpAddrView {
        IpAddrView::V6(bytes)
    }

    #[test]
    fn touch_creates_and_refreshes() {
        let mut c = IpCache::new();
        let a = v4([10, 0, 0, 1]);
        {
            let item = c.touch(a, None, 100);
            assert_eq!(item.last, 100);
            assert!(item.hostname.is_none());
            assert!(!item.hostname_is_ip);
            assert_eq!(item.ttl, 0);
        }
        // Second touch keeps content, refreshes last.
        {
            let item = c.touch(a, None, 200);
            item.hostname = Some("example.com".into());
        }
        let item = c.find(a, None).expect("found");
        assert_eq!(item.last, 200);
        assert_eq!(item.hostname.as_deref(), Some("example.com"));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn families_and_ifaces_are_distinct_keys() {
        let mut c = IpCache::new();
        c.touch(v4([10, 0, 0, 1]), None, 0);
        c.touch(v4([10, 0, 0, 1]), Some("7.2"), 0);
        c.touch(v6([0; 16]), None, 0);
        assert_eq!(c.len(), 3);
        assert!(c.find(v4([10, 0, 0, 1]), None).is_some());
        assert!(c.find(v4([10, 0, 0, 1]), Some("7.2")).is_some());
        assert!(c.find(v4([10, 0, 0, 1]), Some("8")).is_none());
        assert!(c.find(v6([0; 16]), None).is_some());
    }

    #[test]
    fn purge_evicts_by_lifetime() {
        let mut c = IpCache::new();
        c.touch(v4([10, 0, 0, 1]), None, 100);
        // Rate-limit gate: first call at a new `now` runs the sweep.
        c.purge_rate_limited(150, LIFETIME_DEFAULT);
        assert_eq!(c.len(), 1); // 150 < 100+7200
        // Same `now` again: no re-run, but the entry would survive
        // anyway — probe with a tiny lifetime instead.
        c.purge_rate_limited(150, 1); // gate: last_purge==150 → skip
        assert_eq!(c.len(), 1);
        c.purge_rate_limited(151, 1);
        assert_eq!(c.len(), 0); // 151 >= 100+1
    }

    #[test]
    fn lifetime_zero_never_expires() {
        let mut c = IpCache::new();
        c.touch(v4([10, 0, 0, 1]), None, 0);
        c.purge_rate_limited(1, 0);
        c.purge_rate_limited(u64::MAX, 0);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn purge_rate_limit_once_per_now() {
        let mut c = IpCache::new();
        c.touch(v4([10, 0, 0, 1]), None, 0);
        c.touch(v4([10, 0, 0, 2]), None, 50);
        // Sweep at now=60 with lifetime 55: entry1 (last=0) expires
        // (60 >= 0+55), entry2 (last=50) survives (60 < 105).
        c.purge_rate_limited(60, 55);
        assert_eq!(c.len(), 1);
        assert!(c.find(v4([10, 0, 0, 2]), None).is_some());
        // Repeated calls at the SAME now must not re-evaluate:
        // touch entry1 again at 58, then call purge at 60 again —
        // the guard skips, the fresh entry survives.
        c.touch(v4([10, 0, 0, 1]), None, 58);
        c.purge_rate_limited(60, 55);
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn default_lifetime_matches_reference() {
        assert_eq!(LIFETIME_DEFAULT, 7200);
    }
}
