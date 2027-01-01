//! Stage 12 (slice 12-6a) — the core runtime host: the config-snapshot
//! owner INSIDE the core process.
//!
//! # Shape
//!
//! The service is the configuration authority (ARCHITECTURE §1; the
//! `ProfileStore` composition of 12-3b-ii) and pushes its current
//! snapshot to the registered worker over endpoint B
//! (`core.config.sync` — IPC-CONTRACT §4, owner decision (a) of
//! 29.12.2026). [`RuntimeHost`] is the worker-side OWNER of that
//! snapshot: the stage-3 runtime cycles (NTP wiring of 12-6b first)
//! read the applied document through it instead of reaching into the
//! IPC layer.
//!
//! # Boundaries
//!
//! - The generation is the SERVICE's authority: the host stores what
//!   it is given (a restarted worker receives the current generation
//!   again — the push side decides, the host never second-guesses it).
//! - Fail-closed standalone (the `ntp_hub` precedent): `apply_config`
//!   re-parses and re-checks the document itself — it never assumes the
//!   service's structural gate ran. The `aeris_config::Error` format
//!   carries field paths only, never profile values (the DIAGNOSTICS
//!   discipline — safe for the IPC error envelope).
//! - AUD-T2-16 (паритет CFG-03 «last-good on error»): ДО своп-а
//!   снимка `apply_config` консумирует ЧИСТО-семантический
//!   DNS-вердикт ([`validate_dns_semantics`](crate::dns_config::
//!   validate_dns_semantics): маппинг → экспрессивность bootstrap →
//!   слой политики). Семантический отказ поколения НЕ обнаруживается
//!   уже после остановки живой сессии режиссёром — прежний снимок
//!   сохраняется, форвард направлениям не уходит, старая сессия
//!   цела. Единственное исключение из «чистого» вердикта —
//!   УСЛОВНАЯ LAN-проба (только при наличии hosts-секции): провал
//!   энумерации деградирует в пустой список инжекта, и вердикт
//!   маппинга честен (`lan`-маркер при пустом списке отказывает;
//!   сессия перепробивает адреса заново — TOCTOU-поле сужено до
//!   одного прогона). Scope валидации — DNS-семантика; остальные
//!   семантические слои сессии (устройство Wintun, ассембли) —
//!   отдельная сделка (журнал триажа, остаточная граница T2-16).
//! - The NTP slot is 12-6b: this slice delivers the ownership skeleton
//!   (apply/generation/document access) + the documented seam where the
//!   runtime cycles compose over the applied snapshot.
//! - 5б (паритет-фоллоу-аут, решения владельца 01.01 узлы 5/6):
//!   КАЖДАЯ успешная генерация несёт СВОЙ [`NodePoolRegistry`]
//!   (ОДИН `Arc` на generation — TUN- и провайдер-направления
//!   консумируют один экземпляр: «НЕ раздельные реестры»).
//!   [`RuntimeHost::snapshot`] отдаёт документ + реестр АТОМНО под
//!   одним локом (гонка «два форварда читают разные генерации»
//!   исключена); `document()` сохранён (NTP-путь — чистый документ).
//!   Старый реестр дропается, когда ПОСЛЕДНЕЕ поколение потребителей
//!   дропит свой `Arc` (ReCreate-дисциплина — «удаление ноды =
//!   закрытие пула» через стоп предыдущей сессии).
//! - Poison recovery follows the `core_root`/`ipc_status` precedent:
//!   the state machine is the truth, never the lock.
//!
//! # Failure discipline
//!
//! - A failed apply leaves the PREVIOUS snapshot untouched (the owner
//!   keeps the last known-good state — the ReCreate parity drops the
//!   previous handle only when the new state is ready). AUD-T2-16
//!   расширил дисциплину на СЕМАНТИКУ: DNS-вердикт консумируется ДО
//!   своп-а (см. Boundaries) — структурно валидное, но семантически
//!   отказанное поколение не убивает живую сессию.
//! - Determinism (D-54): no clock; I/O — только условная LAN-проба
//!   (AUD-T2-16: энумерация интерфейсов при наличии hosts-секции;
//!   провал деградирует в пустой инжект — вердикт маппинга честен).

use aeris_config::ConfigDocument;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::node_pools::{AppliedSnapshot, NodePoolRegistry};

/// The apply failure (AUD-T2-16): типизированный и БЕЗЗНАЧКОВЫЙ —
/// варианты несут только пути ключей и статическую лексику причин
/// (DIAGNOSTICS-дисциплина — безопасен для IPC-конверта
/// `service_mode`, где ошибка упаковывается через `to_string()`).
#[derive(Debug)]
pub enum ApplyError {
    /// YAML не распарсился или структурный гейт отказал форме
    /// (`aeris_config::Error` — пути полей, НИКОГДА значения
    /// профиля).
    Config(aeris_config::Error),
    /// DNS-семантический слой отказал поколению (маппинг /
    /// экспрессивность bootstrap / политика) — AUD-T2-16: своп
    /// НЕ состоялся, прежний снимок жив.
    Dns(crate::dns_config::ApplyDnsError),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(error) => write!(f, "{error}"),
            Self::Dns(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ApplyError {}

/// The applied snapshot: the service generation + the parsed document
/// + the generation's shared node-pool registry (5б).
struct AppliedConfig {
    generation: u64,
    document: Arc<ConfigDocument>,
    pools: Arc<NodePoolRegistry>,
}

/// The worker-side owner of the pushed config snapshot (slice 12-6a).
#[derive(Default)]
pub struct RuntimeHost {
    applied: Mutex<Option<AppliedConfig>>,
}

impl RuntimeHost {
    /// An empty host: no snapshot applied yet (the worker starts before
    /// the service's first push — honest `None` states).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies one pushed snapshot: parse + the structural gate +
    /// the DNS-semantic verdict (AUD-T2-16 — fail-closed standalone,
    /// the module docs), then replaces the previous state. On ANY
    /// failure the previous snapshot stays (CFG-03 «last-good on
    /// error»: живая сессия не останавливается ради поколения,
    /// которое всё равно не собралось бы).
    ///
    /// # Errors
    ///
    /// [`ApplyError::Config`] when the YAML fails parsing or the
    /// structural gate (field paths only — never profile values);
    /// [`ApplyError::Dns`] when the DNS-semantic layer
    /// ([`validate_dns_semantics`](crate::dns_config::validate_dns_semantics))
    /// rejects the generation (структурная лексика причины — без
    /// значений профиля).
    pub fn apply_config(&self, generation: u64, yaml: &str) -> Result<(), ApplyError> {
        let document = ConfigDocument::parse(yaml.to_owned()).map_err(ApplyError::Config)?;
        document.check().map_err(ApplyError::Config)?;
        // AUD-T2-16: DNS-семантический вердикт ДО своп-а. LAN-проба
        // УСЛОВНА (единственное I/O): только при наличии hosts-секции
        // (без неё `lan`-маркер недостижим — инжект не нужен); провал
        // энумерации деградирует в пустой список, и вердикт маппинга
        // честен (D-54 — проба живёт в проводке, не в маппере).
        let lan_addresses = if document.hosts_section().is_some() {
            crate::dns_bundle::probe_lan_addresses().unwrap_or_default()
        } else {
            Vec::new()
        };
        crate::dns_config::validate_dns_semantics(&document, &lan_addresses)
            .map_err(ApplyError::Dns)?;
        let mut guard = lock(&self.applied);
        *guard = Some(AppliedConfig {
            generation,
            document: Arc::new(document),
            // 5б: СВОЙ реестр на КАЖДУЮ успешную генерацию (жизненный
            // цикл — док модуля: дроп последнего поколения потребителей).
            pools: Arc::new(NodePoolRegistry::new()),
        });
        Ok(())
    }

    /// The generation of the applied snapshot (`None` — nothing applied
    /// yet; diagnostics only, never an identity boundary).
    #[must_use]
    pub fn applied_generation(&self) -> Option<u64> {
        lock(&self.applied)
            .as_ref()
            .map(|applied| applied.generation)
    }

    /// The applied document for the runtime cycles (the 12-6b NTP slot
    /// and the stage-3 directions compose over it); `None` until the
    /// first successful apply.
    #[must_use]
    pub fn document(&self) -> Option<Arc<ConfigDocument>> {
        lock(&self.applied)
            .as_ref()
            .map(|applied| Arc::clone(&applied.document))
    }

    /// The applied generation as a payload (5б): документ + ОБЩИЙ
    /// реестр пулов АТОМНО под одним локом — форварды направлений
    /// (`tun_direction` / `provider_wiring`) читают ЕДИНУЮ
    /// генерацию (гонка «два форварда читают разные генерации»
    /// исключена). `None` до первого успешного apply.
    #[must_use]
    pub fn snapshot(&self) -> Option<AppliedSnapshot> {
        lock(&self.applied).as_ref().map(|applied| AppliedSnapshot {
            document: Arc::clone(&applied.document),
            pools: Arc::clone(&applied.pools),
        })
    }
}

/// Lock helper with poison recovery (the `core_root`/`ipc_status`
/// precedent: the state machine is the truth, never the lock).
fn lock(mutex: &Mutex<Option<AppliedConfig>>) -> MutexGuard<'_, Option<AppliedConfig>> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "mode: rule\nmixed-port: 7890\n";

    #[test]
    fn fresh_host_owns_nothing() {
        let host = RuntimeHost::new();
        assert_eq!(host.applied_generation(), None);
        assert!(host.document().is_none());
        assert!(host.snapshot().is_none());
    }

    #[test]
    fn each_generation_carries_its_own_registry() {
        // 5б: КАЖДАЯ успешная генерация — СВОЙ реестр (ReCreate-
        // дисциплина: «удаление ноды — закрытие пула» через дроп
        // последнего поколения потребителей).
        let host = RuntimeHost::new();
        host.apply_config(1, VALID).expect("first");
        let first = host.snapshot().expect("snapshot");
        host.apply_config(2, "mode: rule\n").expect("second");
        let second = host.snapshot().expect("snapshot");
        // Смена generation = смена реестра.
        assert!(!Arc::ptr_eq(&first.pools, &second.pools));
        // Клон снимка текущей генерации — тот же экземпляр.
        let twin = second.clone();
        assert!(Arc::ptr_eq(&second.pools, &twin.pools));
        assert!(Arc::ptr_eq(&second.document, &twin.document));
    }

    #[test]
    fn registry_survives_a_failed_apply() {
        // Проваленный apply НЕ трогает снимок (дисциплина модуля) —
        // реестр прежней генерации остаётся тот же экземпляр.
        let host = RuntimeHost::new();
        host.apply_config(1, VALID).expect("first");
        let before = host.snapshot().expect("snapshot");
        host.apply_config(2, "mode: rule\nproxies: [\n")
            .expect_err("broken YAML fails");
        let after = host.snapshot().expect("snapshot");
        assert!(Arc::ptr_eq(&before.pools, &after.pools));
        assert!(Arc::ptr_eq(&before.document, &after.document));
    }

    #[test]
    fn apply_stores_the_generation_and_document() {
        let host = RuntimeHost::new();
        host.apply_config(7, VALID).expect("valid snapshot applies");
        assert_eq!(host.applied_generation(), Some(7));
        let document = host.document().expect("document");
        // The structural gate passed on the same shapes the service's
        // store checks (the skeleton profile is valid by construction).
        document.check().expect("applied document passes the gate");
    }

    #[test]
    fn re_apply_replaces_the_previous_snapshot() {
        // The ReCreate discipline (parity `updateNTP`): every config
        // change replaces the old state — the host keeps the LAST
        // applied generation, never a merge.
        let host = RuntimeHost::new();
        host.apply_config(1, VALID).expect("first");
        host.apply_config(2, "mode: rule\n").expect("second");
        assert_eq!(host.applied_generation(), Some(2));
    }

    #[test]
    fn broken_yaml_fails_and_keeps_the_previous_snapshot() {
        let host = RuntimeHost::new();
        host.apply_config(3, VALID).expect("valid first");
        // An unterminated flow sequence — a YAML syntax error.
        let error = host
            .apply_config(4, "mode: rule\nproxies: [\n")
            .expect_err("broken YAML fails");
        // The value-free diagnostics discipline (safe for the envelope:
        // the Syntax rendering omits the input).
        assert!(
            matches!(error, ApplyError::Config(aeris_config::Error::Syntax)),
            "{error}"
        );
        // The owner keeps the last known-good state.
        assert_eq!(host.applied_generation(), Some(3));
        assert!(host.document().is_some());
    }

    #[test]
    fn gate_failure_fails_and_keeps_the_previous_snapshot() {
        // Fail-closed standalone (the `ntp_hub` precedent): the host
        // re-checks — a parseable but structurally invalid document
        // (the `ntp.enable` non-bool shape the gate rejects) never
        // lands.
        let host = RuntimeHost::new();
        host.apply_config(5, VALID).expect("valid first");
        let error = host
            .apply_config(6, "mode: rule\nntp:\n  enable: 1\n")
            .expect_err("gate rejects the shape");
        assert!(
            matches!(error, ApplyError::Config(aeris_config::Error::Shape(_))),
            "{error}"
        );
        assert_eq!(host.applied_generation(), Some(5));
    }

    #[test]
    fn apply_is_deterministic() {
        // D-54: the same document always yields the same owner state —
        // the second apply of the same text passes the same gate and
        // the check report matches.
        let host = RuntimeHost::new();
        host.apply_config(9, VALID).expect("first");
        let first = host.document().expect("document");
        host.apply_config(10, VALID).expect("second");
        let second = host.document().expect("document");
        assert_eq!(
            first.check().expect("first gate"),
            second.check().expect("second gate")
        );
        assert_eq!(host.applied_generation(), Some(10));
    }

    // ===== AUD-T2-16: DNS-семантический вердикт ДО своп-а =====

    /// Шаблон ожидания для DNS-отказов: своп НЕ состоялся, прежний
    /// снимок цел (CFG-03 «last-good on error»).
    fn assert_dns_refusal_keeps_the_previous(host: &RuntimeHost, error: ApplyError) {
        assert!(
            matches!(error, ApplyError::Dns(_)),
            "the semantic layer must refuse, got {error}"
        );
        // Display — безопасен для IPC-конверта (пути/лексика, БЕЗ
        // значений профиля).
        let rendered = error.to_string();
        assert!(rendered.starts_with("the dns semantics:"), "{rendered}");
        assert_eq!(host.applied_generation(), Some(1));
        assert!(host.document().is_some());
    }

    #[test]
    fn the_finding_trace_empty_default_nameserver_refuses_before_the_swap() {
        // Трасса находки AUD-T2-16: `default-nameserver: []` проходит
        // СТРУКТУРНЫЙ гейт (форма списка валидна — aeris-config), но
        // маппинг отказывает (паритет len-check config.go:1469-1471).
        // ДО T2-16 отказ обнаруживался в сессии УЖЕ ПОСЛЕ остановки
        // живой сессии режиссёром (`director_loop` стопает старое
        // поколение до спавна нового); ТЕПЕРЬ — до своп-а: прежний
        // снимок цел, форвард направлениям не уходит.
        let host = RuntimeHost::new();
        host.apply_config(1, VALID).expect("valid first");
        let before = host.snapshot().expect("snapshot");
        let error = host
            .apply_config(2, "mode: rule\ndns:\n  default-nameserver: []\n")
            .expect_err("the semantic layer refuses");
        assert_dns_refusal_keeps_the_previous(&host, error);
        let after = host.snapshot().expect("snapshot");
        assert!(Arc::ptr_eq(&before.document, &after.document));
        assert!(Arc::ptr_eq(&before.pools, &after.pools));
    }

    #[test]
    fn enable_with_empty_nameserver_refuses_before_the_swap() {
        // Паритет config.go:1419-1421 (D9/D-66 п.2): enable + пустой
        // nameserver → отказ маппинга — ДО своп-а.
        let host = RuntimeHost::new();
        host.apply_config(1, VALID).expect("valid first");
        let error = host
            .apply_config(2, "mode: rule\ndns:\n  enable: true\n  nameserver: []\n")
            .expect_err("the mapping refuses");
        assert_dns_refusal_keeps_the_previous(&host, error);
    }

    #[test]
    fn a_bare_ipcidr_literal_refuses_at_the_policy_layer() {
        // Голый IP-литерал БЕЗ префикса: маппер грамматику НЕ
        // консумирует (только форма списка — dns_config.rs
        // fallback-filter), STRICT-CIDR — слой политики (AUD-T2-05).
        // Apply-валидация обязана поймать это ДО своп-а (иначе отказ
        // пришёл бы из сессии после остановки живой).
        let host = RuntimeHost::new();
        host.apply_config(1, VALID).expect("valid first");
        let error = host
            .apply_config(
                2,
                "mode: rule\ndns:\n  fallback-filter:\n    ipcidr:\n      - 223.5.5.5\n",
            )
            .expect_err("the policy layer refuses");
        assert!(matches!(
            error,
            ApplyError::Dns(crate::dns_config::ApplyDnsError::Policy(_))
        ));
        assert_eq!(host.applied_generation(), Some(1));
    }

    #[test]
    fn an_inexpressible_bootstrap_entry_refuses_before_the_swap() {
        // `system` проходит маппер (validate_bootstrap_endpoints
        // разрешает System-форму — dns_config.rs), но НЕ экспрессивен
        // как plain-сокетная bootstrap-цепь (D-36) — отвал в
        // `map_bootstrap_servers`. Apply-валидация консумирует этот
        // слой (иначе отказ пришёл бы из бундла сессии).
        let host = RuntimeHost::new();
        host.apply_config(1, VALID).expect("valid first");
        let error = host
            .apply_config(2, "mode: rule\ndns:\n  default-nameserver:\n    - system\n")
            .expect_err("the bootstrap layer refuses");
        assert!(matches!(
            error,
            ApplyError::Dns(crate::dns_config::ApplyDnsError::Bootstrap(_))
        ));
        assert_eq!(host.applied_generation(), Some(1));
    }

    #[test]
    fn a_valid_dns_generation_passes_the_semantic_verdict() {
        // Валидный DNS-конфиг проходит все три слоя — своп состоялся
        // (вердикт НЕ ложноплохой: нормальная генерация живёт).
        let host = RuntimeHost::new();
        host.apply_config(
            4,
            "mode: rule\ndns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  \
             default-nameserver:\n    - 223.5.5.5\n",
        )
        .expect("the valid generation applies");
        assert_eq!(host.applied_generation(), Some(4));
    }
}
