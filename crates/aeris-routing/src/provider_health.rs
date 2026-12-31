//! Provider-level health-check registry (M-11, срез 13 — «протакивание
//! URL провайдерам»).
//!
//! # Паритет
//!
//! Эталон (mihomo @ FlClashZ):
//!
//! - `adapter/provider/parser.go:59-71` + `adapter/provider/
//!   healthcheck.go:195-217` (`NewHealthCheck`) — конструкция
//!   собственных настроек провайдера: `enable` → интервал (0
//!   дефолтится 300), пустой URL → ranges/интервал обнуляются,
//!   timeout 0 → 5000 мс ([`ProviderHealth::new`]);
//! - `adapter/outboundgroup/parser.go:149-151/251-259`
//!   (`addTestUrlToProviders`) + `adapter/provider/healthcheck.go:68-113`
//!   (`RegisterHealthCheckTask`/`splitAndAddFiltersToExtra`) —
//!   протакивание: группа с `use` и ЯВНЫМ URL регистрирует URL
//!   (ranges + фильтр + интервал) на КАЖДОМ используемом провайдере
//!   ([`ProviderHealth::register_task`]);
//! - `adapter/provider/healthcheck.go:115-117` (`auto`) —
//!   автоматическое расписание = интервал != 0 ([`ProviderHealth::
//!   auto`]).
//!
//! # Границы (задокументированные дивергенции)
//!
//! - Порядок исполнения осей: эталонная карта `extra`
//!   (`map[string]*extraOption`) недетерминирована, оси
//!   независимы; Aeris — `BTreeMap` (сортировка по URL, D-54):
//!   наблюдаемый итог (записи per-URL осей) тот же.
//! - Фильтры задачи — сегменты строки `filter` группы (сплит
//!   backtick, трим, пустые пропускаются, дедуп — паритет
//!   `splitAndAddFiltersToExtra`; эталонный набор — `set`,
//!   Aeris — порядок первого появления).
//! - Таймерная петля + lazy-правило тиков + fan-out зондов
//!   (эталон: лимит 10 + `singledo` 1s) — граница этапа 12 (та же
//!   дисциплина, что у групповых раундов: композиция сейчас,
//!   рантайм-владелец потом); [`ProviderHealth::auto`]/[`
//!   ProviderHealth::lazy`] несут расписание для будущего цикла.
//!
//! # Дисциплина
//!
//! Чистые данные: без I/O, без значений профиля в API — URL/фильтры
//! едут только в DATA-полями плана (никогда в диагностику).

use std::collections::BTreeMap;

use crate::health::StatusRanges;

/// One pass-through health-check task registered onto a provider by a
/// consuming group (M-11 — parity `RegisterHealthCheckTask` @
/// adapter/provider/healthcheck.go:68-101; the stored shape mirrors
/// `extraOption`: ranges + inclusion filters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderHealthTask {
    /// The test URL (trimmed; non-empty; distinct from the provider's
    /// own URL — the reference registration guards).
    pub url: String,
    /// The `expected-status` ranges of the registering group (the FIRST
    /// registration wins — a duplicate URL keeps the original ranges,
    /// healthcheck.go:87-96).
    pub ranges: Option<StatusRanges>,
    /// Inclusion filter expressions (parity `filters`: a member is
    /// probed only when its name matches at least one expression;
    /// empty = every member). Segments: backtick-split, trimmed,
    /// empties skipped, deduplicated in first-appearance order.
    pub filters: Vec<String>,
}

/// The provider-level health-check state: the provider's own settings
/// (parity `ParseProxyProvider`:59-71 + `NewHealthCheck`:195-217) plus
/// the pass-through tasks registered by consuming groups (M-11).
///
/// Construction: [`ProviderHealth::new`]; registration:
/// [`ProviderHealth::register_task`]; the round composition consumes
/// the accessors (aeris-core `deferred_apply::check_provider`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderHealth {
    own_url: String,
    own_ranges: Option<StatusRanges>,
    own_interval_secs: u64,
    own_timeout_ms: u64,
    own_lazy: bool,
    /// Tasks keyed by URL (sorted — D-54 determinism; the reference
    /// map order is nondeterministic and the axes are independent).
    tasks: BTreeMap<String, ProviderHealthTask>,
}

/// The reference default test timeout (healthcheck.go:200-202 —
/// `timeout == 0` resolves 5000 ms).
const DEFAULT_TEST_TIMEOUT_MS: u64 = 5_000;

/// The reference enabled-interval default (parser.go:66-68 —
/// `enable` + interval 0 resolves 300 s).
const DEFAULT_ENABLED_INTERVAL_SECS: u64 = 300;

impl ProviderHealth {
    /// The provider's own health-check settings (parity
    /// `ParseProxyProvider`:64-71 + `NewHealthCheck`:195-217):
    ///
    /// - `enable` → the interval resolves (0 → 300 s); disabled → 0;
    /// - an empty URL nulls the ranges AND the interval (the base axis
    ///   stays off — `execute` skips an empty URL);
    /// - a zero test timeout resolves 5000 ms.
    pub fn new(
        own_url: &str,
        own_ranges: Option<StatusRanges>,
        own_enabled: bool,
        own_interval_secs: u64,
        own_test_timeout_secs: u64,
        own_lazy: bool,
    ) -> Self {
        // parser.go:64-70 — enable → интервал (0 дефолтится 300).
        let interval = if own_enabled {
            if own_interval_secs == 0 {
                DEFAULT_ENABLED_INTERVAL_SECS
            } else {
                own_interval_secs
            }
        } else {
            0
        };
        // healthcheck.go:196-199 — пустой URL обнуляет ranges и интервал.
        let (ranges, interval) = if own_url.is_empty() {
            (None, 0)
        } else {
            (own_ranges, interval)
        };
        // healthcheck.go:200-202 — timeout 0 → 5000 ms.
        let timeout_ms = if own_test_timeout_secs == 0 {
            DEFAULT_TEST_TIMEOUT_MS
        } else {
            own_test_timeout_secs.saturating_mul(1000)
        };
        Self {
            own_url: own_url.to_owned(),
            own_ranges: ranges,
            own_interval_secs: interval,
            own_timeout_ms: timeout_ms,
            own_lazy,
            tasks: BTreeMap::new(),
        }
    }

    /// Registers one pass-through task (M-11 — parity
    /// `RegisterHealthCheckTask` @ healthcheck.go:68-101 +
    /// `splitAndAddFiltersToExtra`:103-113):
    ///
    /// - an empty (after trim) or self URL is ignored;
    /// - a zero own interval takes the group interval (the guard runs
    ///   BEFORE the dedup — a repeated registration still refreshes
    ///   the schedule, parity :78-81);
    /// - an existing URL keeps its ranges and MERGES the filter
    ///   segments (parity :87-96 — the `url != hc.url` guard inside
    ///   the merge branch always holds: the self URL was rejected);
    /// - a new URL stores the ranges + the segments.
    pub fn register_task(
        &mut self,
        url: &str,
        ranges: Option<StatusRanges>,
        filter: &str,
        interval_secs: u64,
    ) {
        // healthcheck.go:69-73 — трим; пустой/собственный URL — ignore.
        let url = url.trim();
        if url.is_empty() || url == self.own_url {
            return;
        }
        // healthcheck.go:78-81 — свой интервал 0 → интервал группы.
        if self.own_interval_secs == 0 {
            self.own_interval_secs = interval_secs;
        }
        // healthcheck.go:87-96 — существующая ось: ranges ПЕРВЫЕ,
        // фильтры сливаются (дедуп — паритетного набора).
        if let Some(task) = self.tasks.get_mut(url) {
            for segment in filter_segments(filter) {
                if !task.filters.contains(&segment) {
                    task.filters.push(segment);
                }
            }
            return;
        }
        // healthcheck.go:98-100 — новая ось.
        self.tasks.insert(
            url.to_owned(),
            ProviderHealthTask {
                url: url.to_owned(),
                ranges,
                filters: filter_segments(filter),
            },
        );
    }

    /// Parity `auto()` @ healthcheck.go:115-117 — the automatic
    /// schedule engages when the interval is non-zero.
    pub fn auto(&self) -> bool {
        self.own_interval_secs != 0
    }

    /// The provider's own test URL (empty = no base axis).
    pub fn url(&self) -> &str {
        &self.own_url
    }

    /// The provider's own `expected-status` ranges (base axis).
    pub fn ranges(&self) -> Option<&StatusRanges> {
        self.own_ranges.as_ref()
    }

    /// The resolved interval (seconds; own settings or the first
    /// pass-through registration — [`Self::auto`] gates on it).
    pub fn interval_secs(&self) -> u64 {
        self.own_interval_secs
    }

    /// The resolved probe timeout (milliseconds — every axis probes
    /// with the provider's own timeout; tasks never override it,
    /// healthcheck.go:181).
    pub fn timeout_ms(&self) -> u64 {
        self.own_timeout_ms
    }

    /// The provider's own `lazy` flag (the future timer loop's tick
    /// rule — этап 12).
    pub fn lazy(&self) -> bool {
        self.own_lazy
    }

    /// The pass-through tasks in sorted URL order (D-54).
    pub fn tasks(&self) -> &BTreeMap<String, ProviderHealthTask> {
        &self.tasks
    }
}

/// Parity `splitAndAddFiltersToExtra` @ healthcheck.go:103-113:
/// backtick-split, trim, empty segments skipped; the reference set
/// deduplicates — Aeris keeps the first-appearance order (D-54).
fn filter_segments(filter: &str) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    for segment in filter.split('`') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        if !segments.iter().any(|existing| existing == segment) {
            segments.push(segment.to_owned());
        }
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::parse_status_spec;

    fn ranges(spec: &str) -> Option<StatusRanges> {
        parse_status_spec(spec).expect("test spec parses")
    }

    // -- Konstruktsiya sobstvennykh nastroek (ParseProxyProvider +
    // NewHealthCheck) --------------------------------------------------

    #[test]
    fn empty_url_nulls_ranges_and_interval() {
        // healthcheck.go:196-199 — пустой URL: ranges/интервал 0,
        // даже при enable + интервале (базовая ось выключена).
        let plan = ProviderHealth::new("", ranges("200"), true, 60, 0, true);
        assert!(plan.url().is_empty());
        assert!(plan.ranges().is_none());
        assert_eq!(plan.interval_secs(), 0);
        assert!(!plan.auto());
    }

    #[test]
    fn enabled_interval_defaults_to_300() {
        // parser.go:64-70 — enable + 0 → 300; enable + явный → явный;
        // без enable → 0.
        let defaulted = ProviderHealth::new("http://p", None, true, 0, 0, true);
        assert_eq!(defaulted.interval_secs(), 300);
        assert!(defaulted.auto());
        let explicit = ProviderHealth::new("http://p", None, true, 60, 0, true);
        assert_eq!(explicit.interval_secs(), 60);
        let disabled = ProviderHealth::new("http://p", ranges("200"), false, 60, 0, true);
        assert_eq!(disabled.interval_secs(), 0);
        assert!(!disabled.auto());
    }

    #[test]
    fn timeout_zero_resolves_5000_ms() {
        // healthcheck.go:200-202.
        let plan = ProviderHealth::new("http://p", None, true, 0, 0, true);
        assert_eq!(plan.timeout_ms(), 5_000);
        let seconds = ProviderHealth::new("http://p", None, true, 0, 5, true);
        assert_eq!(seconds.timeout_ms(), 5_000);
    }

    #[test]
    fn url_nonempty_keeps_ranges_and_lazy() {
        let plan = ProviderHealth::new("http://p", ranges("200/204"), true, 0, 0, false);
        assert!(plan.ranges().is_some_and(|ranges| ranges.check(204)));
        assert!(!plan.lazy());
    }

    // -- Protakivanie (RegisterHealthCheckTask) -------------------------

    #[test]
    fn empty_and_self_urls_are_ignored() {
        // healthcheck.go:69-73.
        let mut plan = ProviderHealth::new("http://own", None, true, 0, 0, true);
        plan.register_task("   ", None, "", 60);
        plan.register_task("http://own", None, "", 60);
        assert!(plan.tasks().is_empty());
        // Интервал НЕ тронут отклонёнными регистрациями.
        assert_eq!(plan.interval_secs(), 300);
    }

    #[test]
    fn new_task_stores_ranges_and_filter_segments() {
        // healthcheck.go:98-100 + splitAndAddFiltersToExtra:103-113 —
        // сплит backtick, трим, пустые пропускаются, дедуп.
        let mut plan = ProviderHealth::new("http://own", None, true, 0, 0, true);
        plan.register_task(" http://task ", ranges("204"), "a` `b``a", 45);
        let task = plan.tasks().get("http://task").expect("registered");
        assert_eq!(task.url, "http://task");
        assert!(task.ranges.as_ref().is_some_and(|ranges| ranges.check(204)));
        // «a», пустой (пропуск), «b», пустой (пропуск), «a» (дедуп).
        assert_eq!(task.filters, vec!["a".to_owned(), "b".to_owned()]);
        // Интервал группы (свой 0 → 300 уже от enable; явный интервал
        // НЕ перетирается — свой ненулевой).
        assert_eq!(plan.interval_secs(), 300);
    }

    #[test]
    fn zero_own_interval_takes_the_group_interval() {
        // healthcheck.go:78-81 — провайдер без своей оси (интервал 0)
        // становится автоматическим от интервала группы.
        let mut plan = ProviderHealth::new("", None, false, 0, 0, true);
        assert!(!plan.auto());
        plan.register_task("http://task", None, "", 90);
        assert!(plan.auto());
        assert_eq!(plan.interval_secs(), 90);
        // Повторная регистрация другим интервалом — свой НЕ меняется.
        plan.register_task("http://task2", None, "", 120);
        assert_eq!(plan.interval_secs(), 90);
    }

    #[test]
    fn duplicate_url_merges_filters_and_keeps_first_ranges() {
        // healthcheck.go:87-96 — существующая ось: интервал
        // обновляется ДО дедупа, ranges ПЕРВЫЕ, фильтры сливаются.
        let mut plan = ProviderHealth::new("", None, false, 0, 0, true);
        plan.register_task("http://task", ranges("200"), "a", 60);
        plan.register_task("http://task", ranges("204"), "b`a`c", 0);
        let task = plan.tasks().get("http://task").expect("task");
        // Ranges ПЕРВОЙ регистрации сохранены.
        assert!(task.ranges.as_ref().is_some_and(|ranges| ranges.check(200)));
        assert!(!task.ranges.as_ref().is_some_and(|ranges| ranges.check(204)));
        // Фильтры слиты с дедупом (порядок первого появления).
        assert_eq!(
            task.filters,
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]
        );
    }

    #[test]
    fn interval_guard_runs_before_dedup() {
        // Паритет порядка healthcheck.go:78-81 → :87: повторная
        // регистрация ВСЕЕЁ обновляет нулевой интервал.
        let mut plan = ProviderHealth::new("", None, false, 0, 0, true);
        // Свой интервал 0; первая регистрация с интервалом 0 —
        // интервал остаётся 0 (авто выключено)...
        plan.register_task("http://task", None, "", 0);
        assert!(!plan.auto());
        // ...вторая (дубликат URL) с интервалом группы — включает.
        plan.register_task("http://task", None, "", 75);
        assert!(plan.auto());
        assert_eq!(plan.interval_secs(), 75);
    }

    #[test]
    fn tasks_are_sorted_by_url() {
        // D-54 — детерминированный порядок осей (эталонная карта
        // недетерминирована; оси независимы).
        let mut plan = ProviderHealth::new("", None, false, 0, 0, true);
        plan.register_task("http://z", None, "", 60);
        plan.register_task("http://a", None, "", 60);
        plan.register_task("http://m", None, "", 60);
        let urls: Vec<&str> = plan.tasks().keys().map(String::as_str).collect();
        assert_eq!(urls, vec!["http://a", "http://m", "http://z"]);
    }

    #[test]
    fn own_url_empty_allows_registration_of_any_url() {
        // Пустой свой URL — «собственного» нет; любой трим-непустой
        // URL регистрируется (паритет :69-73 — сравнение с "" не
        // срабатывает для непустого).
        let mut plan = ProviderHealth::new("", None, false, 0, 0, true);
        plan.register_task("http://task", None, "", 60);
        assert_eq!(plan.tasks().len(), 1);
    }
}
