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

/// Parse a CIDR range into the NETWORK address (host bits reset —
/// AUD-T2-26: эталон mihomo `component/fakeip/pool.go:105-118` —
/// аллокатор арифметикой смещений держится ВНУТРИ сети; прежняя
/// немаскированная база выдавала адреса вне сети, аудиторская форма
/// `198.18.0.3/30` → первый адрес `198.18.0.4`) and the number of
/// usable hosts. Fail-closed on malformed input.
///
/// Prefix grammar (B3 fix, owner Q13 «отказ ведущих нулей префикса
/// (netip-точная)»): pure ASCII digits, no sign, no leading zeros —
/// the reference `netip.ParsePrefix` refuses "024"/"+24" with "bad bits
/// after slash" (go1.27.1-confirmed); bare "0" is the only zero
/// spelling netip accepts. The base address rides the std `Ipv4Addr`
/// parser, which refuses leading-zero octets exactly like netip.
/// The `8..=30` supported range stays the documented Aeris house
/// boundary (the usable-hosts domain — stricter than netip by design;
/// recorded 12-42, not part of the B3 defect).
pub fn parse_range(cidr: &str) -> Result<(Ipv4Addr, u32), String> {
    let (base, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| format!("fake-ip: bad CIDR '{cidr}'"))?;
    let base: Ipv4Addr = base
        .parse()
        .map_err(|e| format!("fake-ip: bad base IP '{base}': {e}"))?;
    if prefix.is_empty()
        || !prefix.bytes().all(|b| b.is_ascii_digit())
        || (prefix.len() > 1 && prefix.starts_with('0'))
    {
        return Err(format!("fake-ip: bad prefix '{prefix}'"));
    }
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("fake-ip: bad prefix '{prefix}'"))?;
    if !(8..=30).contains(&prefix) {
        return Err(format!("fake-ip: prefix {prefix} out of supported range"));
    }
    let hosts = 1u32 << (32 - u32::from(prefix));
    // AUD-T2-26: host bits сбрасываются — база аллокатора сетевой
    // адрес (диапазон 8..=30: сдвиг маски всегда в домене).
    let mask = u32::MAX << (32 - u32::from(prefix));
    let base = Ipv4Addr::from(u32::from(base) & mask);
    Ok((base, hosts))
}

/// One name ↔ fake-IP binding with expiry.
#[derive(Clone, Debug)]
struct Binding {
    ip: Ipv4Addr,
    expires: Instant,
}

/// Fake-IP allocator over a CIDR range.
///
/// `Clone` (этап 12, срез 12-15): the live mappings travel across a
/// recovery rebind (the 11-5 retention pin — a network event does NOT
/// drop the Fake-IP mappings); the clone duplicates the binding table
/// at the clone moment (the original stays attached to its resolver).
#[derive(Clone, Debug)]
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
            // AUD-T2-26: база — сетевой адрес; аллокации идут с
            // СЕТЕВОГО+1 (сетевой адрес никогда не выдаётся).
            next_offset: 1,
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
        // live offsets. AUD-T2-08: занятый, но ИСТЁКший слот —
        // свободен (санитария по месту: иначе просроченные привязки
        // забивают пул и новые имена уходят в реальный DNS —
        // аудиторская форма «/30 + TTL=0: три выделения, четвёртое
        // имя — None»).
        let now = Instant::now();
        for i in 0..self.size.saturating_sub(1) {
            let off = ((self.next_offset - 1 + i) % (self.size - 1)) + 1;
            let ip = self.base_u32 + off;
            let occupant = self.by_ip.get(&ip).cloned();
            let alive = occupant
                .as_ref()
                .and_then(|name| self.by_name.get(name))
                .is_some_and(|b| b.expires > now);
            if !alive {
                // Слот свободен (никто не держит ИЛИ держит истёкший)
                // — санитара по месту: освободить просроченного
                // владельца (инвариант пар: by_ip[ip]=name ⟺
                // by_name[name].ip=ip — проверка защитная).
                if let Some(name) = occupant {
                    self.by_ip.remove(&ip);
                    if self
                        .by_name
                        .get(&name)
                        .is_some_and(|b| u32::from(b.ip) == ip)
                    {
                        self.by_name.remove(&name);
                    }
                }
                self.next_offset = off + 1;
                let binding = Binding {
                    ip: Ipv4Addr::from(ip),
                    expires: now + self.ttl,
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

    /// AUD-T2-22 (DNS-04 «очистка» + паритет `/fakeip/flush` —
    /// `hub/route/cache.go:13,18-24`): ПОЛНАЯ очистка таблицы
    /// привязок (ОБЕ стороны: name→ip и ip→name — обратный поиск не
    /// переживает привязку). TTL-чистка остаётся у
    /// [`FakeIpEngine::purge_expired`]. Возвращает число удалённых
    /// привязок.
    pub fn clear(&mut self) -> usize {
        let before = self.by_name.len();
        self.by_name.clear();
        self.by_ip.clear();
        before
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
        // AUD-T2-26: база — СЕТЕВОЙ адрес (host bits сброшены):
        // 198.18.0.1/16 → 198.18.0.0.
        let (base, hosts) = parse_range(OWNER_FAKE_IP_RANGE).expect("parse");
        assert_eq!(base, Ipv4Addr::new(198, 18, 0, 0));
        assert_eq!(hosts, 65_536);
    }

    #[test]
    fn bad_cidr_fail_closed() {
        assert!(parse_range("198.18.0.1").is_err());
        assert!(parse_range("x/16").is_err());
        assert!(parse_range("198.18.0.1/99").is_err());
    }

    #[test]
    fn b3_prefix_grammar_refuses_leading_zeros_and_signs() {
        // B3 (срез 12-42, владелец Q13 «отказ ведущих нулей префикса
        // (netip-точная)»): «024»/«+24» отказывают (у эталона
        // `netip.ParsePrefix` — «bad bits after slash»,
        // go1.27.1-confirmed).
        assert!(parse_range("198.18.0.1/24").is_ok());
        assert!(parse_range("198.18.0.1/024").is_err());
        assert!(parse_range("198.18.0.1/+24").is_err());
        assert!(parse_range("198.18.0.1/08").is_err());
        // Голый «0» — грамматика проходит, но дом-правило 8..=30
        // (задокументированная граница — строже нетип-диапазона;
        // записано 12-42, не часть B3-дефекта) отказывает.
        assert!(parse_range("198.18.0.1/0").is_err());
        // Ведущие нули октета — отказ (std `Ipv4Addr`, как netip).
        assert!(parse_range("198.018.0.1/16").is_err());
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
    fn clone_preserves_the_bindings() {
        // 12-15 retention-пин: клон переносит таблицу соответствий
        // через ребинд (мгновение клона; оригинал продолжает
        // работать — расхождение после клона допустимо).
        let mut e = engine(&[]);
        let a = e.allocate("www.youtube.com").expect("alloc");
        let clone = e.clone();
        assert_eq!(
            clone.reverse(IpAddr::V4(a)).as_deref(),
            Some("www.youtube.com")
        );
        // Оригинал жив: следующая аллокация НЕ коллидирует с клоном.
        let b = e.allocate("dns.google").expect("alloc2");
        assert_ne!(a, b);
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
        // Name не «займатся» фиктивным приватным IP. AUD-T2-26:
        // первая аллокация — СЕТЕВОЙ+1 (198.18.0.1).
        let ip = e.allocate("x.test").expect("alloc");
        assert!(ip.octets() >= [198, 18, 0, 1]);
    }

    #[test]
    fn sequential_offsets_distinct() {
        let mut e = engine(&[]);
        let mut seen = std::collections::HashSet::new();
        for i in 0..100 {
            let ip = e.allocate(&format!("host{i}.test")).expect("alloc");
            assert!(seen.insert(ip), "duplicate fake IP at {i}");
            // AUD-T2-26: нижняя граница — СЕТЕВОЙ адрес + 1.
            assert!(ip.octets() >= [198, 18, 0, 1]);
        }
    }

    // ----- AUD-T2-26 / AUD-T2-08: база в сети + санитария слотов -----

    #[test]
    fn allocation_stays_inside_the_network() {
        // AUD-T2-26 (аудиторская форма): 198.18.0.3/30 — прежний код
        // выдавал первый адрес 198.18.0.4 (ВНЕ сети .0-/3). Маска на
        // входе: база сетевая, аллокации строго внутри сети.
        let (base, hosts) = parse_range("198.18.0.3/30").expect("parse");
        assert_eq!(base, Ipv4Addr::new(198, 18, 0, 0));
        assert_eq!(hosts, 4);
        let mut e = FakeIpEngine::new("198.18.0.3/30", &[], None).expect("range");
        let net = u32::from(Ipv4Addr::new(198, 18, 0, 0));
        for name in ["a.test", "b.test", "c.test"] {
            let ip = e.allocate(name).expect("alloc");
            let off = u32::from(ip) - net;
            assert!((1..4).contains(&off), "inside the network: {ip}");
        }
        // Четвёртое имя: пул .1-.3 заполнен ЖИВЫМИ привязками —
        // честный отказ (call фолбэкит на реальный DNS).
        assert!(e.allocate("d.test").is_none());
    }

    #[test]
    fn expired_bindings_do_not_block_the_pool() {
        // AUD-T2-08 (аудиторская форма): /30, TTL=0 — три выделения
        // (.1-.3), четвёртое имя: прежний код давал None (слоты заняты
        // ПРОСРОЧЕННЫМИ привязками, purge не звался); с санитацией по
        // месту четвёртое имя получает слот.
        let mut e = FakeIpEngine::new("198.18.0.0/30", &[], Some(Duration::ZERO)).expect("range");
        let a1 = e.allocate("a.test").expect("first");
        let a2 = e.allocate("b.test").expect("second");
        let a3 = e.allocate("c.test").expect("third");
        let a4 = e.allocate("d.test").expect("the expired slot is reclaimed");
        let net = u32::from(Ipv4Addr::new(198, 18, 0, 0));
        for ip in [a1, a2, a3, a4] {
            let off = u32::from(ip) - net;
            assert!((1..4).contains(&off), "inside the network: {ip}");
        }
        // Reverse-таблица честна: слот перешёл d.test.
        assert_eq!(e.reverse(IpAddr::V4(a4)).as_deref(), Some("d.test"));
    }

    #[test]
    fn clear_wipes_both_directions() {
        // AUD-T2-22 (паритет `/fakeip/flush` —
        // hub/route/cache.go:13,18-24): полная очистка — ОБЕ
        // стороны (name→ip И ip→name); после флеша слоты пула
        // свободны (перераспределение честна).
        let mut e = engine(&[]);
        let a = e.allocate("a.test").expect("first");
        let b = e.allocate("b.test").expect("second");
        assert_eq!(e.clear(), 2);
        assert_eq!(e.reverse(IpAddr::V4(a)), None, "обратная сторона стёрта");
        assert_eq!(e.reverse(IpAddr::V4(b)), None);
        // Слоты освобождены: имя аллоцируется заново.
        assert!(e.allocate("a.test").is_some());
    }
}
