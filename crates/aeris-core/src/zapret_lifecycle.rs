//! Lifecycle bridge (10g-4в, D-g25): the concrete `CandidateTransport`
//! over [`ZapretRuntime`] + the headless escalation-cycle API.
//!
//! # Placement and gating
//!
//! The bridge restarts the ZAPRET engine per candidate
//! ([`ZapretRuntime`] — WinDivert, `#[cfg(windows)]`), so the whole
//! module is Windows-gated (the zapret_runtime/zapret_divert
//! precedent). The escalation-cycle orchestrator is pure logic over
//! the `CandidateTransport` seam + the escalation primitives
//! (escalation.rs:67-72 — «крейт даёт решающие примитивы, core-мост
//! владеет исполнением цикла»); it lives here because its only
//! concrete transport is the Windows bridge.
//!
//! # Restore discipline (D-g25 / autoselect divergence 3)
//!
//! «never override the user's choice»: the cycle only DECIDES
//! ([`EscalationDecision`]); the APPLY is explicit (D4) — the
//! composition point (11/12) executes it (engine restart over the
//! winner) or restores the user's state. The honest `engine_ran`
//! comes from the real engine state (autoselect divergence 4):
//! [`ZapretCandidateTransport::engine_start`] surfaces the real
//! [`ZapretRuntime::start`] outcome.
//!
//! # Cycle execution (D-g24)
//!
//! The cycle rides OUTSIDE the tick grid (a worker thread at the
//! composition point): a probe takes seconds, the grid ticks every
//! ~100 ms. [`aeris_dpi::watchdog::WatchdogScheduler`] (10g-4б)
//! decides WHEN a cycle is due; this module executes WHAT (probe the
//! pool → decide against the baseline → revalidate).
//!
//! # Staging status (AUD-T5-13 — после проводки каденса, D-75)
//!
//! Каденс-схема УТВЕРЖДЕНА (владелец 02.01.2027 — журнал п.12;
//! запись D-75): поле `zapret.cadence-minutes` (дефолт 15 —
//! паритет zapret2-gui@78bc61e useWatchdog.ts, кламп 5..=120 —
//! правка D-55). Каденс консумируется планировочным мостом
//! [`ZapretWatchdog`](crate::zapret_watchdog::ZapretWatchdog)
//! (каденс из применённых настроек + общий
//! [`aeris_dpi::escalation::ProbeCycleLock`]).
//!
//! ОСТАТОК живого цикла (задокументирован — активационная
//! поверхность, НЕ мёртвая ветвь): Цикл — БИБЛИОТЕЧНАЯ операция
//! (ядро-мост владеет исполнением; тесты — этот модуль), но
//! рабочий процесс его ПОКА не консумит: manual-apply —
//! утверждённый дефолт (DPI-04; DEFAULTS:32 «Ручной выбор по
//! умолчанию; наблюдение/автоопционально»; D4 — применение есть
//! явная операция API). Opt-in-поверхность наблюдение/авто
//! (UI/API-операция), корпус кандидатов автоподбора (T5-06 —
//! этапы 14–15) и диспетч воркера в живой композиции — стадия
//! сервиса/API (PARITY §7 остаток: рантайм-сервис/CLI/инсталлятор
//! + живая проводка).
//!
//! # Divergences (documented, D-36 discipline)
//!
//! 1. **Candidate pool = engine input** (autoselect divergence 1):
//!    the pool is the caller's; [`candidate_settings`] maps each
//!    candidate to the single declared strategy (id/args), the source
//!    stays `None`.
//! 2. **No cancellation callback** (autoselect divergence 3): the
//!    cycle is a synchronous function over the seam; the user-
//!    interaction gating (and the restore) is the composition point's.
//! 3. **The probe leg is the 10g-4а bridge**: `probe_candidate`
//!    forwards to [`DirectProbeTransport`] while the candidate engine
//!    state is active (the engine intercepts the probe's traffic —
//!    «через нужный DIRECT-путь и DNS ядра», ARCHITECTURE:81).

use std::sync::{Arc, Mutex};

use aeris_dpi::autoselect::{
    AutoSelectMode, CandidateTransport, StrategyCandidate, run_autoselect,
};
use aeris_dpi::escalation::{
    EscalationDecision, PreApplySnapshot, ProbeCycleLock, decide_escalation, revalidate,
};
use aeris_dpi::lua_runtime::DlogSink;
use aeris_dpi::probe::{ProbeConfig, ProbeOutcome, ProbeRequest, ProbeTransport};
use aeris_windivert::WinDivertLibrary;

use crate::zapret_outbound::{ZapretSettings, ZapretStrategy};
use crate::zapret_probe::DirectProbeTransport;
use crate::zapret_runtime::{ZapretRuntime, ZapretStart};

// ---------------------------------------------------------------------------
// the candidate settings mapping (the StrategyCandidate → ZapretStrategy map)
// ---------------------------------------------------------------------------

/// Map one candidate onto the engine settings: the base settings with
/// the candidate as the SINGLE declared strategy (the
/// `StrategyCandidate` → `ZapretStrategy` mapping: id→id, args→args;
/// the provenance source stays `None` — the pool is the caller's,
/// autoselect divergence 1). The winws2 tokens are declarative (D-31 —
/// NEVER executed; the 10a grammar validates them at the engine
/// build).
#[must_use]
pub fn candidate_settings(base: &ZapretSettings, candidate: &StrategyCandidate) -> ZapretSettings {
    let mut settings = base.clone();
    settings.strategies = vec![ZapretStrategy {
        id: candidate.id.clone(),
        source: None,
        args: candidate.args.clone(),
    }];
    settings
}

// ---------------------------------------------------------------------------
// the concrete CandidateTransport bridge (Windows gate)
// ---------------------------------------------------------------------------

/// The candidate transport bridge (D-g25): each candidate engine
/// state is a [`ZapretRuntime`] restarted over the candidate's
/// declarative winws2 tokens.
///
/// The library is CLONED per `engine_start` (the module handle is
/// shared, platform.rs:808-818 — one load, many restarts). The probe
/// leg is the [`DirectProbeTransport`] (10g-4а): the probe runs while
/// the candidate engine state is active.
pub struct ZapretCandidateTransport {
    /// The loaded WinDivert boundary (cloned per engine_start).
    library: WinDivertLibrary,
    /// The diagnostics sink (cloned per engine_start).
    dlog: Arc<dyn DlogSink>,
    /// The base settings (mode/strategy-mode/standalone/lists/
    /// ctrack_timeouts); the `strategies` field is REPLACED per
    /// candidate ([`candidate_settings`]).
    base: ZapretSettings,
    /// The probe transport (the 10g-4а bridge).
    probe: DirectProbeTransport,
    /// The currently-running candidate engine state (interior
    /// mutability — the trait is `Send + Sync + 'static`).
    current: Mutex<Option<ZapretRuntime>>,
}

impl ZapretCandidateTransport {
    /// A fresh bridge: the library + the sink + the base settings +
    /// the probe transport (injected — tests/composition; the
    /// production path loads the library at the composition point,
    /// stage 11/12).
    #[must_use]
    pub fn new(
        library: WinDivertLibrary,
        dlog: Arc<dyn DlogSink>,
        base: ZapretSettings,
        probe: DirectProbeTransport,
    ) -> Self {
        Self {
            library,
            dlog,
            base,
            probe,
            current: Mutex::new(None),
        }
    }

    /// Stop the currently-running engine (if any) — the graceful
    /// teardown (stop + join; the RAII capture close rides the owning
    /// thread, D-g21). Poison-tolerant: a panicking probe must not
    /// strand the engine.
    fn stop_current(&self) {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(runtime) = guard.take() {
            runtime.stop();
            runtime.join();
        }
    }
}

impl CandidateTransport for ZapretCandidateTransport {
    fn engine_start(&self, candidate: &StrategyCandidate) -> Result<(), String> {
        // A stale engine must not linger (defensive — the autoselect
        // orchestrator stops each candidate, but a prior failure
        // could leave one running).
        self.stop_current();
        let settings = candidate_settings(&self.base, candidate);
        match ZapretRuntime::start(self.library.clone(), settings, Arc::clone(&self.dlog)) {
            Ok(ZapretStart::Running(runtime)) => {
                let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(runtime);
                Ok(())
            }
            // The wf-save diagnostic mode saved the filter instead
            // of starting the capture (D-g32) — a candidate MUST run
            // the capture to serve the probes: an honest refusal
            // (the schema does not expose `--wf-save` to the
            // candidates; the arm keeps the surface exhaustive).
            Ok(ZapretStart::FilterSaved { path }) => Err(format!(
                "wf-save mode: the candidate saved the filter to {path} instead of starting the capture"
            )),
            // AUD-T5-11: the dry-run validation mode validated
            // without starting the capture — a candidate MUST run
            // the capture to serve the probes: an honest refusal
            // (the schema does not expose `--dry-run` to the
            // candidates; the arm keeps the surface exhaustive).
            Ok(ZapretStart::DryRun) => Err(
                "dry-run mode: the candidate validated the settings without starting the capture"
                    .to_owned(),
            ),
            // The honest reason (the rendered text — no secrets,
            // AGENTS §2): the engine cannot run for this candidate.
            Err(err) => Err(err.to_string()),
        }
    }

    fn probe_candidate(
        &self,
        _candidate: &StrategyCandidate,
        request: &ProbeRequest,
    ) -> ProbeOutcome {
        // The candidate engine state is active (the engine
        // intercepts the probe's traffic); the probe leg is the
        // transport-level bridge (10g-4а).
        self.probe.probe(request)
    }

    fn engine_stop(&self, _candidate: &StrategyCandidate) {
        // Stop the running candidate engine state (the crate calls
        // it after the candidate's probes; the core bridge owns the
        // restore to the original state — autoselect divergence 3).
        self.stop_current();
    }
}

// ---------------------------------------------------------------------------
// the headless escalation cycle API
// ---------------------------------------------------------------------------

/// The headless escalation cycle outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscalationCycleOutcome {
    /// The probe-cycle lock was HELD (a manual autoselect cycle or
    /// another escalation is in flight) — this cycle retreats
    /// (whoever acquired first works, escalation fact 8). No probe
    /// ran.
    Locked,
    /// The cycle ran and decided. The decision is POST-revalidation;
    /// the APPLY is explicit (D4) — the caller executes
    /// `EscalationDecision::Apply` (engine restart over the winner)
    /// or restores the user's choice.
    Decided(EscalationDecision),
}

/// Run ONE headless escalation cycle (the core bridge owns the cycle
/// execution — escalation.rs:67-72; the crate gives the decision
/// primitives).
///
/// The cycle:
/// 1. acquire the [`ProbeCycleLock`] (held → [`EscalationCycleOutcome::Locked`]);
/// 2. probe the candidate pool (the crate autoselect machinery —
///    screen → finalists → the full suite per finalist, each through
///    a restarted candidate engine state);
/// 3. [`decide_escalation`] against the baseline (strict superiority —
///    escalation fact 6);
/// 4. revalidate at decision time (the snapshot is read NOW — the
///    cycle takes time; a user switch/stop/disable during the cycle
///    wins, escalation fact 7);
/// 5. release the lock + return the decision.
///
/// The APPLY is NOT executed here (D4 — «применение остаётся
/// явным»): the composition point (11/12) executes the decision
/// (engine restart over the winner) or restores. `fast_mode` is false
/// — the escalation needs the full picture, not the first-perfect
/// stop.
// The cycle inputs are genuinely distinct (the pool / the probe-depth
// preset / the baseline context / the lock / the transport / the clock
// / the snapshot provider) — the composition point reads them
// individually; a context struct would obscure the seam (the
// too-many-arguments house pattern: tun_runtime/tun_pipeline/pipeline).
#[allow(clippy::too_many_arguments)]
pub fn run_escalation_cycle(
    candidates: &[StrategyCandidate],
    mode: AutoSelectMode,
    base_config: &ProbeConfig,
    current_id: &str,
    trigger_subscore: u32,
    lock: &ProbeCycleLock,
    transport: &dyn CandidateTransport,
    now_ns: u64,
    revalidation: impl FnOnce() -> PreApplySnapshot,
) -> EscalationCycleOutcome {
    // 1. the lock (synchronous claim before the first wait —
    // escalation fact 8).
    if !lock.try_acquire() {
        return EscalationCycleOutcome::Locked;
    }
    // 2. probe the pool (the crate machinery).
    let report = run_autoselect(candidates, mode, base_config, false, transport, now_ns);
    // 3. decide against the baseline.
    let decision = decide_escalation(&report.finals, current_id, trigger_subscore);
    // 4. revalidate before apply (the snapshot rides the decision
    // time — «a cycle takes minutes»).
    let decision = match decision {
        EscalationDecision::Apply {
            winner_id,
            baseline,
            winner_score,
        } => {
            let snapshot = revalidation();
            if revalidate(&snapshot, current_id) {
                EscalationDecision::Apply {
                    winner_id,
                    baseline,
                    winner_score,
                }
            } else {
                // a user switch/stop/disable during the cycle wins.
                EscalationDecision::NoChange
            }
        }
        no_change => no_change,
    };
    // 5. release the lock (the finally-block parity).
    lock.release();
    EscalationCycleOutcome::Decided(decision)
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_dpi::probe::{ProbeMetrics, ProbePhase};
    use std::collections::HashMap;

    // --- the mock candidate transport (the deterministic seam double) ---

    struct MockTransport {
        outcomes: HashMap<String, ProbeOutcome>,
        started: Mutex<Vec<String>>,
        stopped: Mutex<Vec<String>>,
    }

    impl MockTransport {
        fn new(outcomes: Vec<(&str, ProbeOutcome)>) -> Self {
            Self {
                outcomes: outcomes
                    .into_iter()
                    .map(|(id, outcome)| (id.to_owned(), outcome))
                    .collect(),
                started: Mutex::new(Vec::new()),
                stopped: Mutex::new(Vec::new()),
            }
        }

        fn started(&self) -> Vec<String> {
            self.started.lock().unwrap().clone()
        }
    }

    /// A reachable, fast success (classifies Operational).
    fn success(latency_ms: u64) -> ProbeOutcome {
        ProbeOutcome::Success {
            metrics: ProbeMetrics {
                http_status: Some(200),
                latency_ms: Some(latency_ms),
                ..Default::default()
            },
        }
    }

    /// An unreachable target (classifies Blocked).
    fn blocked() -> ProbeOutcome {
        ProbeOutcome::Failure {
            phase: ProbePhase::Http,
            detail: "mock: blocked".to_owned(),
        }
    }

    impl CandidateTransport for MockTransport {
        fn engine_start(&self, candidate: &StrategyCandidate) -> Result<(), String> {
            self.started.lock().unwrap().push(candidate.id.clone());
            Ok(())
        }

        fn probe_candidate(
            &self,
            candidate: &StrategyCandidate,
            _request: &ProbeRequest,
        ) -> ProbeOutcome {
            self.outcomes
                .get(&candidate.id)
                .cloned()
                .unwrap_or_else(blocked)
        }

        fn engine_stop(&self, candidate: &StrategyCandidate) {
            self.stopped.lock().unwrap().push(candidate.id.clone());
        }
    }

    fn candidate(id: &str) -> StrategyCandidate {
        StrategyCandidate {
            id: id.to_owned(),
            description: format!("mock candidate {id}"),
            args: vec!["--wf-tcp=443".to_owned()],
        }
    }

    /// A revalidation snapshot that PASSES (the watchdog still enabled,
    /// the engine running, the trigger strategy still active, no
    /// manual cycle open).
    fn valid_snapshot(active: &str) -> PreApplySnapshot {
        PreApplySnapshot {
            enabled: true,
            engine_running: true,
            active_strategy: Some(active.to_owned()),
            manual_cycle_open: false,
        }
    }

    // ===== the lock gate =====

    #[test]
    fn locked_cycle_retreats_without_probing() {
        let lock = ProbeCycleLock::default();
        // someone else holds the lock (a manual cycle / another escalation).
        assert!(lock.try_acquire());
        let transport = MockTransport::new(vec![("win", success(10))]);
        let candidates = vec![candidate("win")];
        let outcome = run_escalation_cycle(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            "current",
            0,
            &lock,
            &transport,
            0,
            || valid_snapshot("current"),
        );
        assert_eq!(outcome, EscalationCycleOutcome::Locked);
        // no probe ran (the cycle retreated before touching the engine).
        assert!(transport.started().is_empty());
        lock.release();
    }

    // ===== the apply path =====

    #[test]
    fn free_cycle_applies_a_strictly_better_winner() {
        let lock = ProbeCycleLock::default();
        let transport = MockTransport::new(vec![("win", success(10)), ("current", blocked())]);
        let candidates = vec![candidate("win"), candidate("current")];
        let outcome = run_escalation_cycle(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            "current",
            0,
            &lock,
            &transport,
            0,
            || valid_snapshot("current"),
        );
        match outcome {
            EscalationCycleOutcome::Decided(EscalationDecision::Apply { winner_id, .. }) => {
                assert_eq!(winner_id, "win");
            }
            other => panic!("expected Apply, got {other:?}"),
        }
        // the lock was released (a following cycle can claim it).
        assert!(lock.try_acquire());
        lock.release();
    }

    // ===== the revalidate veto =====

    #[test]
    fn revalidate_veto_overrides_the_apply() {
        let lock = ProbeCycleLock::default();
        let transport = MockTransport::new(vec![("win", success(10)), ("current", blocked())]);
        let candidates = vec![candidate("win"), candidate("current")];
        // the user disabled the watchdog DURING the cycle.
        let outcome = run_escalation_cycle(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            "current",
            0,
            &lock,
            &transport,
            0,
            || PreApplySnapshot {
                enabled: false,
                ..valid_snapshot("current")
            },
        );
        assert_eq!(
            outcome,
            EscalationCycleOutcome::Decided(EscalationDecision::NoChange)
        );
    }

    #[test]
    fn revalidate_veto_on_strategy_switch() {
        let lock = ProbeCycleLock::default();
        let transport = MockTransport::new(vec![("win", success(10)), ("current", blocked())]);
        let candidates = vec![candidate("win"), candidate("current")];
        // the user switched to ANOTHER strategy during the cycle (the
        // trigger strategy "current" is no longer active).
        let outcome = run_escalation_cycle(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            "current",
            0,
            &lock,
            &transport,
            0,
            || valid_snapshot("other-strategy"),
        );
        assert_eq!(
            outcome,
            EscalationCycleOutcome::Decided(EscalationDecision::NoChange)
        );
    }

    // ===== no usable winner → NoChange =====

    #[test]
    fn no_usable_winner_is_no_change() {
        let lock = ProbeCycleLock::default();
        // both candidates blocked → no finalist survives the screen
        // with a reachable YouTube → no usable winner.
        let transport = MockTransport::new(vec![("a", blocked()), ("b", blocked())]);
        let candidates = vec![candidate("a"), candidate("b")];
        let outcome = run_escalation_cycle(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            "current",
            0,
            &lock,
            &transport,
            0,
            || valid_snapshot("current"),
        );
        assert_eq!(
            outcome,
            EscalationCycleOutcome::Decided(EscalationDecision::NoChange)
        );
        // the lock was still released.
        assert!(lock.try_acquire());
        lock.release();
    }

    // ===== the baseline parity: a recovered present cannot lose =====

    #[test]
    fn current_strategy_in_the_pool_sets_the_baseline() {
        let lock = ProbeCycleLock::default();
        // the CURRENT strategy also probes well (Operational) — its
        // fresh subscore replaces the trigger baseline. The winner
        // ("win") ties the current → NO strict superiority → NoChange
        // («a recovered present cannot lose to an equal candidate»).
        let transport = MockTransport::new(vec![("win", success(10)), ("current", success(10))]);
        let candidates = vec![candidate("win"), candidate("current")];
        let outcome = run_escalation_cycle(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            "current",
            0, // the trigger says degraded, but the fresh current probe recovers.
            &lock,
            &transport,
            0,
            || valid_snapshot("current"),
        );
        // win ties current (both Operational) → pick_watchdog_winner
        // ranks by subscore desc then ping asc; a tie keeps the first
        // usable — but decide_escalation returns NoChange when the
        // winner IS the current strategy OR the score is not strictly
        // greater. Here both tie, so no strict win over the baseline.
        assert_eq!(
            outcome,
            EscalationCycleOutcome::Decided(EscalationDecision::NoChange)
        );
    }

    // ===== the candidate settings mapping =====

    #[test]
    fn candidate_settings_maps_id_and_args() {
        let base = ZapretSettings::default();
        let cand = StrategyCandidate {
            id: "s1".to_owned(),
            description: "d".to_owned(),
            args: vec!["--wf-tcp=443".to_owned(), "--wf-udp=443".to_owned()],
        };
        let settings = candidate_settings(&base, &cand);
        assert_eq!(settings.strategies.len(), 1);
        assert_eq!(settings.strategies[0].id, "s1");
        assert_eq!(settings.strategies[0].source, None);
        assert_eq!(
            settings.strategies[0].args,
            vec!["--wf-tcp=443".to_owned(), "--wf-udp=443".to_owned()]
        );
        // the base fields survive (only `strategies` is replaced).
        assert_eq!(settings.mode, base.mode);
        assert_eq!(settings.standalone, base.standalone);
    }
}
