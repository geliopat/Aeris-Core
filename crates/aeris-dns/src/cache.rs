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

/// Internal cap on the cache entry count (AUD-T2-27 — документированное
/// внутреннее решение, D-26): эталон держит кэш резолвера ограниченных
/// размеров (mihomo `dns/resolver.go:495-504`); отложенный конфиг-ключ
/// `cache-max-size` (D-66 п.5) подключит значение, когда приземлится —
/// до тех пор зафиксирован МЕХАНИЗМ, а не число (дом-прецедент:
/// дисциплина NIC datagram cap). 4096 записей: потолок памяти
/// (разобранный ответ — сотни байт) с запасом на активный набор
/// имён; вытеснение — самое свежеистекающее (см. [`DnsCache::put`]).
pub const MAX_ENTRIES: usize = 4096;

/// AUD-T2-22 (DNS-04 stale; D-26 внутреннее решение): окно STALE —
/// срок, в котором ИСТЕКШАЯ запись ещё может быть выдана как stale
/// при провале обновления. Эталон выдаёт ЛЮБУЮ истёкшую запись с
/// TTL 1 + фоновое обновление (mihomo `dns/resolver.go:170-180`);
/// синхронный слой Aeris выдаёт stale ТОЛЬКО в окне (док
/// [`DnsCache::get_stale`]: «никогда не выдавать молча произвольно
/// старые данные»). 30 с — компромисс между живучестью при мёртвом
/// апстриме и свежестью выданных данных.
pub const STALE_WINDOW_SECS: u64 = 30;

/// AUD-T2-22 (DNS-04 prefetch; D-26 внутреннее решение): окно
/// PREFETCH — остаток жизни СВЕЖЕЙ записи, ниже которого доступ
/// запускает синхронное обновление ПЕРЕД выдачей (синхронный
/// аналог фонового обновления эталона: эталон обновляет после
/// истечения, синхронный слой — на доступе). 10 с — короткий
/// горизонт: здоровая запись не перерезачивается слишком рано.
pub const PREFETCH_WINDOW_SECS: u64 = 10;

#[derive(Clone, Debug)]
struct Entry {
    resp: DnsResponse,
    expires_at: Instant,
}

/// Clone the response with every answer TTL clamped to the remaining
/// lifetime (AUD-T2-09 — эталон mihomo `dns/resolver.go:169-179`):
/// выданный ответ НЕ заявляет срок жизни дольше, чем кэш сам его
/// держит (иначе downstream удерживает просроченный ответ).
fn with_remaining_ttl(resp: &DnsResponse, remaining_secs: u32) -> DnsResponse {
    let mut resp = resp.clone();
    for record in &mut resp.answers {
        record.ttl = record.ttl.min(remaining_secs);
    }
    resp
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
    /// AUD-T2-09: на выдаче — ОСТАТОК жизни записи, а не исходный TTL
    /// (исходный TTL заявлял срок дольше срока самого кэша).
    pub fn get(&mut self, name: &str, qtype: Qtype) -> Option<DnsResponse> {
        let key = (name.to_ascii_lowercase(), qtype);
        let entry = self.map.get(&key)?;
        let now = self.now();
        if now >= entry.expires_at {
            self.map.remove(&key);
            return None;
        }
        let remaining = entry.expires_at.duration_since(now).as_secs() as u32;
        Some(with_remaining_ttl(&entry.resp, remaining))
    }

    /// Store a parsed response. Positive entries live for their minimum
    /// answer TTL; negative responses (rcode != 0 or zero answers) for
    /// [`NEGATIVE_TTL_SECS`]. Zero answers with rcode=0 (NODATA) are also
    /// negative-cached. AUD-T2-27: кэш ОГРАНИЧЕН — новый ключ при
    /// потолке сначала чистит истёкшие записи, затем вытесняет самое
    /// свежеистекающее (память остаётся в потолке под нагрузкой;
    /// отложенный конфиг-ключ `cache-max-size` подключит значение —
    /// D-66 п.5).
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
        // Потолок — только для НОВОГО ключа (перезапись не растит).
        if !self.map.contains_key(&key) && self.map.len() >= MAX_ENTRIES {
            self.purge_expired();
            if self.map.len() >= MAX_ENTRIES
                && let Some(soonest) = self
                    .map
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(key, _)| key.clone())
            {
                self.map.remove(&soonest);
            }
        }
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
            // Fresh: остаток жизни на выдаче (AUD-T2-09).
            let remaining = entry.expires_at.duration_since(now).as_secs() as u32;
            return (Some(with_remaining_ttl(&entry.resp, remaining)), None);
        }
        let fresh_enough = now.duration_since(entry.expires_at) <= stale_window;
        // Stale: запись ИСТЕКЛА — остаток нулевой, на выдаче TTL 0
        // (AUD-T2-09: просроченные данные не заявляют срок жизни
        // дальше срока самого кэша).
        (
            None,
            fresh_enough.then(|| with_remaining_ttl(&entry.resp, 0)),
        )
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

    /// AUD-T2-22 (DNS-04 «очистка» + паритет флеш-поверхностей эталона
    /// — `hub/route/cache.go:11-30`: `/dns/flush` = полная очистка
    /// кэша): ПОЛНАЯ очистка кэша (НЕ только истёкшее — TTL-чистка
    /// остаётся у [`DnsCache::purge_expired`]). Возвращает число
    /// удалённых записей. Потребители — поверхности слота/пайплайна
    /// (раздельные вызовы: кэш и таблица fake-IP не пересекаются).
    pub fn clear(&mut self) -> usize {
        let before = self.map.len();
        self.map.clear();
        before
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
    fn clear_wipes_fresh_and_expired_alike() {
        // AUD-T2-22 (паритет `/dns/flush` — hub/route/cache.go:28-30):
        // полная очистка — СВЕЖИЕ записи не выживают (в отличие от
        // TTL-чистки `purge_expired`).
        let mut c = DnsCache::new();
        c.put("f.example", Qtype::A, resp(0, vec![600]));
        c.put("e.example", Qtype::A, resp(0, vec![10]));
        c.advance(Duration::from_secs(11));
        assert_eq!(c.clear(), 2, "обе записи удалены (свежая + истёкшая)");
        assert!(c.is_empty());
        assert_eq!(c.clear(), 0, "повторный флеш пуст");
    }

    // ----- AUD-T2-09 / AUD-T2-27: TTL на выдаче + ограниченный размер -----

    #[test]
    fn issuance_adjusts_ttl_to_the_remaining_lifetime() {
        // AUD-T2-09: TTL 60, выдача через 30 с — на выдаче остаток
        // (≤ 30), а не исходные 60 (исходный TTL позволял downstream
        // удержать ответ дольше срока в Aeris). Точное значение не
        // ассертится: между put и get течёт реальное время (усечение
        // вниз — честное направление: никогда не больше остатка).
        let mut c = DnsCache::new();
        c.put("t.example", Qtype::A, resp(0, vec![60]));
        c.advance(Duration::from_secs(30));
        let served = c.get("t.example", Qtype::A).expect("entry alive");
        // AUD-T2-09: остаток жизни ≤ 30 с (исходный TTL 60 уже не
        // едет). `<= 30` строго сильнее «не 60» — второе сравнение
        // избыточно (clippy redundant_comparisons).
        assert!(
            served.answers[0].ttl <= 30,
            "the remaining lifetime rides: {}",
            served.answers[0].ttl
        );
        // Fresh-выдача: TTL никогда не больше исходного.
        let mut fresh = DnsCache::new();
        fresh.put("f.example", Qtype::A, resp(0, vec![60]));
        let served = fresh.get("f.example", Qtype::A).expect("fresh");
        assert!(served.answers[0].ttl <= 60);
    }

    #[test]
    fn stale_issuance_carries_zero_ttl() {
        // AUD-T2-09: истёкшая запись в окне stale — TTL 0.
        let mut c = DnsCache::new();
        c.put("s2.example", Qtype::A, resp(0, vec![60]));
        c.advance(Duration::from_secs(70));
        let (fresh, stale) = c.get_stale("s2.example", Qtype::A, Duration::from_secs(30));
        assert!(fresh.is_none());
        let stale = stale.expect("stale within the window");
        assert_eq!(stale.answers[0].ttl, 0);
    }

    #[test]
    fn cache_is_bounded_and_evicts_the_soonest_expiry() {
        // AUD-T2-27: потолок — при вставке нового ключа вытесняется
        // самое свежеистекающее (разные TTL → строгий порядок).
        let mut c = DnsCache::new();
        for i in 0..MAX_ENTRIES {
            c.put(
                &format!("e{i}.example"),
                Qtype::A,
                resp(0, vec![600 + i as u32]),
            );
        }
        assert_eq!(c.len(), MAX_ENTRIES);
        c.put("new.example", Qtype::A, resp(0, vec![600]));
        assert_eq!(c.len(), MAX_ENTRIES, "the cap holds under insert");
        assert!(
            c.get("e0.example", Qtype::A).is_none(),
            "the soonest-expiring evicted"
        );
        assert!(c.get("e1.example", Qtype::A).is_some(), "the others ride");
        assert!(c.get("new.example", Qtype::A).is_some());
    }

    #[test]
    fn expired_entries_purge_before_eviction() {
        // AUD-T2-27: при потолке истёкшие чистятся ПЕРЕД вытеснением
        // живых (живые записи не платят вытеснением).
        let mut c = DnsCache::new();
        for i in 0..MAX_ENTRIES {
            c.put(&format!("x{i}.example"), Qtype::A, resp(0, vec![10]));
        }
        c.advance(Duration::from_secs(11)); // все истекли
        c.put("fresh.example", Qtype::A, resp(0, vec![600]));
        assert_eq!(c.len(), 1, "expired purged, the new entry rides");
        assert!(c.get("fresh.example", Qtype::A).is_some());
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
