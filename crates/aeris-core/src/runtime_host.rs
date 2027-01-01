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
//!   previous handle only when the new state is ready).
//! - Determinism (D-54): no clock, no I/O beyond the pure parse/check.

use aeris_config::ConfigDocument;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::node_pools::{AppliedSnapshot, NodePoolRegistry};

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

    /// Applies one pushed snapshot: parse + the structural gate
    /// (fail-closed standalone — the module docs), then replaces the
    /// previous state. On ANY failure the previous snapshot stays.
    ///
    /// # Errors
    ///
    /// [`aeris_config::Error`] when the YAML fails parsing or the
    /// structural gate (field paths only — never profile values).
    pub fn apply_config(&self, generation: u64, yaml: &str) -> Result<(), aeris_config::Error> {
        let document = ConfigDocument::parse(yaml.to_owned())?;
        document.check()?;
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
        assert!(matches!(error, aeris_config::Error::Syntax), "{error}");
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
        assert!(matches!(error, aeris_config::Error::Shape(_)), "{error}");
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
}
