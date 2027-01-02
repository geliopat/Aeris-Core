//! AUD-T2-14 (DNS-03 Redir-Host): таблица IP→домен, ВЫУЧЕННАЯ из
//! реальных DNS-ответов. Эталон: `dns/middleware.go:99-147`
//! (`withMapping` — на каждый A/AAAA-ответ каждого глобального
//! unicast-адреса пишется `ip → host` с TTL ответа, минимум 1
//! секунда) + `dns/enhancer.go:191` (размер таблицы — 4096) +
//! `tunnel/tunnel.go:292-312` (`preHandleMetadata` — IP-поток без
//! имени восстанавливает домен через `FindHostByIP`).
//!
//! Раздельные хранилища (паритет эталона): таблица fake-IP
//! (`fakeip.rs` — синтетические адреса) и эта таблица (РЕАЛЬНЫЕ
//! адреса) — РАЗНЫЕ слои; чтение (`OrchestratedResolver::host_for`)
//! зеркалит `FindHostByIP`: сначала fake-таблица, затем эта
//! таблица.
//!
//! Дисциплина потолка (дом-прецедент [`crate::cache`] AUD-T2-27,
//! D-26): при потолке — сначала чистка истёкшего, затем вытеснение
//! самое свежеистекающее. Эталонный LRU вытесняет по давности
//! доступа; вытеснение по сроке — документированная внутренняя
//! семантика (D-26), память остаётся в потолке.
//!
//! Часовая модель — та же, что у [`crate::cache::DnsCache`]
//! (AUD DNS-CACHE-1): `anchor` + тестовый офсет [`HostMapping::advance`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Потолок записи таблицы (паритет размера эталонного LRU —
/// `dns/enhancer.go:191`: `lru.WithSize(4096)`).
pub const MAX_ENTRIES: usize = 4096;

#[derive(Clone, Debug)]
struct Entry {
    name: String,
    expires_at: Instant,
}

/// Bounded IP→domain mapping learned from real DNS answers
/// (DNS-03 Redir-Host parity — AUD-T2-14).
#[derive(Clone, Debug)]
pub struct HostMapping {
    map: HashMap<IpAddr, Entry>,
    anchor: Instant,
    offset: Duration,
}

impl Default for HostMapping {
    fn default() -> Self {
        Self::new()
    }
}

impl HostMapping {
    /// Create an empty mapping table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            anchor: Instant::now(),
            offset: Duration::ZERO,
        }
    }

    /// Current mapping time (часовая модель [`crate::cache::DnsCache`]).
    fn now(&self) -> Instant {
        self.anchor + self.anchor.elapsed() + self.offset
    }

    /// Record `ip → name` with a TTL in seconds (минимум 1 — паритет
    /// `withMapping`, `dns/middleware.go:137-139`: `ttl < 1 → 1`).
    ///
    /// гейт ГЛОБАЛЬНОГО UNICAST-а — на стороне ЗАПИСИ в оркестраторе
    /// (паритет: `withMapping` проверяет `IsGlobalUnicast` —
    /// middleware.go:132-134; `withHosts` НЕ проверяет —
    /// middleware.go:64-66). Приватные адреса через hosts-слой в
    /// таблице ЖИВУТ (паритет).
    pub fn set(&mut self, ip: IpAddr, name: &str, ttl: u32) {
        let ttl = ttl.max(1);
        // Потолок — только для НОВОГО ключа (перезапись не растит).
        if !self.map.contains_key(&ip) && self.map.len() >= MAX_ENTRIES {
            self.purge_expired();
            if self.map.len() >= MAX_ENTRIES
                && let Some(soonest) = self
                    .map
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(ip, _)| *ip)
            {
                self.map.remove(&soonest);
            }
        }
        self.map.insert(
            ip,
            Entry {
                name: name.to_owned(),
                expires_at: self.now() + Duration::from_secs(u64::from(ttl)),
            },
        );
    }

    /// Look up the learned domain; истёкшие записи удаляются на
    /// доступе (паритет LRU с истечением — `mapping.Get`).
    pub fn get(&mut self, ip: IpAddr) -> Option<String> {
        let entry = self.map.get(&ip)?;
        if self.now() >= entry.expires_at {
            self.map.remove(&ip);
            return None;
        }
        Some(entry.name.clone())
    }

    /// Drop истёкшие записи; возвращает число удалённых (поверхность
    /// очистки — каденция на вызывающей стороне).
    pub fn purge_expired(&mut self) -> usize {
        let before = self.map.len();
        let now = self.now();
        self.map.retain(|_, e| now < e.expires_at);
        before - self.map.len()
    }

    /// ПОЛНАЯ очистка таблицы (зеркало поверхности флеша —
    /// [`crate::DnsCache::clear`]: TTL-чистка остаётся у
    /// [`HostMapping::purge_expired`]).
    pub fn clear(&mut self) -> usize {
        let before = self.map.len();
        self.map.clear();
        before
    }

    /// Current entry count (тестовый хук).
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when the table holds no entries (тестовый хук).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Advance the clock (тестовый хук истечения без сна — та же
    /// дисциплина, что у [`crate::cache::DnsCache::advance`]).
    pub fn advance(&mut self, d: Duration) {
        self.offset += d;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(octets: [u8; 4]) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(octets))
    }

    #[test]
    fn set_get_roundtrip() {
        let mut m = HostMapping::new();
        m.set(ip([93, 184, 216, 34]), "example.com", 60);
        assert_eq!(
            m.get(ip([93, 184, 216, 34])).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn ttl_below_one_clamps_to_one() {
        // Паритет middleware.go:137-139 (ttl < 1 → 1): TTL 0 живёт
        // одну секунду (не отпадает мгновенно).
        let mut m = HostMapping::new();
        m.set(ip([1, 1, 1, 1]), "a.test", 0);
        m.advance(Duration::from_millis(500));
        assert_eq!(m.get(ip([1, 1, 1, 1])).as_deref(), Some("a.test"));
        m.advance(Duration::from_secs(1));
        assert_eq!(m.get(ip([1, 1, 1, 1])), None, "TTL 1 истёк");
    }

    #[test]
    fn expired_entries_drop_on_access() {
        let mut m = HostMapping::new();
        m.set(ip([93, 184, 216, 1]), "x.test", 10);
        m.advance(Duration::from_secs(11));
        assert_eq!(m.get(ip([93, 184, 216, 1])), None);
        assert!(m.is_empty(), "истёкшая запись удалена на доступе");
    }

    #[test]
    fn overwrite_replaces_the_name() {
        let mut m = HostMapping::new();
        m.set(ip([8, 8, 8, 8]), "old.test", 60);
        m.set(ip([8, 8, 8, 8]), "new.test", 60);
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(ip([8, 8, 8, 8])).as_deref(), Some("new.test"));
    }

    #[test]
    fn cap_purges_expired_then_evicts_soonest() {
        // Дом-прецедент потолка (AUD-T2-27 дисциплина): сначала
        // чистка истёкшего, затем вытеснение самое
        // свежеистекающее — память в потолке.
        let mut m = HostMapping::new();
        for i in 0..MAX_ENTRIES {
            m.set(
                ip([10, 0, (i >> 8) as u8, (i & 0xFF) as u8]),
                "fill.test",
                600,
            );
        }
        assert_eq!(m.len(), MAX_ENTRIES);
        // Новый ключ при потолке: чистить нечего (все живы) —
        // вытесняется самое свежеистекающее.
        m.set(ip([10, 1, 0, 0]), "stale.test", 1);
        m.advance(Duration::from_secs(2));
        // Второй новый ключ: чистка снимает истёкший stale.test —
        // вытеснение не требуется.
        m.set(ip([10, 1, 0, 1]), "stale2.test", 1);
        m.advance(Duration::from_secs(2));
        m.set(ip([10, 2, 0, 0]), "fresh.test", 600);
        assert_eq!(m.len(), MAX_ENTRIES, "потолок держится");
        // Новый ключ жив, размер не вырос.
        assert_eq!(m.get(ip([10, 2, 0, 0])).as_deref(), Some("fresh.test"));
    }

    #[test]
    fn purge_and_clear_surfaces() {
        let mut m = HostMapping::new();
        m.set(ip([1, 1, 1, 1]), "a.test", 10);
        m.set(ip([2, 2, 2, 2]), "b.test", 600);
        m.advance(Duration::from_secs(11));
        assert_eq!(m.purge_expired(), 1);
        assert_eq!(m.len(), 1);
        assert_eq!(m.clear(), 1, "полная очистка стирает и свежие");
        assert!(m.is_empty());
    }
}
