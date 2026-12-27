//! Autoselect engine — DPI-04 (stage 10, slice 10f-2а).
//!
//! Clean room (D-26/D-40): the engine is an independent transcription
//! of the pinned requirement surface and the reference autotune
//! shapes — no upstream code is copied.
//!
//! ## Requirement facts (pinned docs)
//!
//! - DPI-04 (REQUIREMENTS:35): quick/standard/extended/custom
//!   autoselect, history, manual apply default, four HTTPS probes,
//!   configurable tests;
//! - ARCHITECTURE:81: «Автоподбор quick/standard/extended/custom,
//!   заданные цели, историю сохранять; применение результата вручную
//!   по умолчанию, не менять стратегию молча»; наблюдение/авто —
//!   опционально;
//! - D-31: BAT-стратегии интерпретируются как декларативные наборы
//!   параметров — кандидатые наборы живут как декларативные данные
//!   (валидируются грамматикой 10a), БЕЗ исполнения BAT/CMD;
//! - D4 (journal «10f — ПЛАН»): движок выдаёт [`Proposal`] —
//!   применение явное (manual apply by default).
//!
//! ## Reference parity facts (zapret2-gui@78bc61e)
//!
//! - двухфазный цикл (AutoTuneModal.tsx + probes.rs): фаза 1 —
//!   экран каждого кандидата (только YouTube — дешёвая проба), фаза
//!   2 — полный набор проб на финалистах (cap 8 —
//!   `AUTO_TUNE_FINALIST_LIMIT`);
//! - ранжирование скрина (probes.rs canonical): статус-ранг
//!   (Operational=0/Degraded=1/иное=2), тай-брейк по задержке
//!   YouTube; жизнеспособность скрина = движок реально работал +
//!   ошибка отсутствует + YouTube Operational|Degraded («заблокированный
//!   YouTube — стратегия не решает главную боль, как бы хорошо ни
//!   делал Discord»);
//! - итоговый счёт: Operational=2/Degraded=1/иное=0 (`scoreStatus`,
//!   watchdog.ts), суммируется по сервисам; победитель модалки —
//!   максимальный полный счёт, тай-брейк средний пинг; быстрый режим
//!   (дефолт ВКЛ) — стоп фазы 2 на первом идеальном счёте;
//! - победитель требует `score > 0` и реально работавшего движка
//!   (`engine_running`) — «кандидат, не починивший ничего, не победа»;
//! - честный провал: если ничего не набрало — результат показывается
//!   как есть (подсказка классификатора — поверхность GUI/10g, не
//!   крейта).
//!
//! ## Divergences (documented, D-36 discipline)
//!
//! 1. **Candidate pool = engine input.** The gui ships a fixed
//!    candidate list (its own engine presets + imported strategies);
//!    Aeris candidates are declarative parameter sets supplied by
//!    the caller (the core knows the available strategies — 10g;
//!    fixtures build pools from the pinned Flowseal revisions via
//!    the 10a grammar). The modes adjust probe DEPTH (attempts/
//!    early stop/deep body), never pool contents.
//! 2. **Score range = 2 × number of probed targets.** The gui sums
//!    three services (its YouTube probe merges YouTube+GoogleVideo);
//!    Aeris probes the four D-16 targets separately → 0..8 for the
//!    default set. Only HTTPS-kind records feed the score (decision
//!    D7 — QUIC/UDP records never merge into verdicts).
//! 3. **No cancellation callback in the crate engine.** The gui loop
//!    is cancellable from the UI thread; the crate engine is a pure
//!    synchronous function over the seam — the core bridge (10g)
//!    owns user-interaction gating (and the restore discipline:
//!    «never override the user's choice»).
//! 4. **No engine-lifecycle inference.** `engine_ran` comes from the
//!    transport's [`CandidateTransport::engine_start`] result — the
//!    core bridge reports the real engine state (parity the gui
//!    `engine_running` flag: statuses of a never-started engine mean
//!    «unreachable», not «blocked by DPI»).

use std::cmp::Ordering;
use std::time::Duration;

use crate::probe::{
    ProbeConfig, ProbeKind, ProbeOutcome, ProbeRecord, ProbeRequest, ProbeStatus, ProbeTarget,
    classify, run_suite,
};

/// Re-export for the report shape (the proposal/policy types live
/// with the probe model — 10f-1).
pub use crate::probe::{AutoselectPolicy, Proposal};

// ---------------------------------------------------------------------------
// modes (DPI-04 quick/standard/extended/custom — decision D3)
// ---------------------------------------------------------------------------

/// The autoselect modes (DPI-04). The vocabulary is the pinned
/// requirement surface; the probe-depth semantics derive from the
/// blockcheck2 scan levels (manual.md:5191-5194) + the gui fast-mode
/// shape (decision D3, journal «10f — ПЛАН»). `veryquick`/`force`
/// from blockcheck2 are NOT claimed (they never entered DPI-04).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AutoSelectMode {
    /// Minimal shape: one attempt, the suite stops after the first
    /// failure (parity the blockcheck2 `quick` level: «прекращение
    /// тестирования после первой неудачи»), light probes.
    Quick,
    /// Full probe set, multiple attempts, testing does NOT stop on
    /// failure (parity the blockcheck2 `standard` level), light
    /// probes.
    #[default]
    Standard,
    /// The standard shape + the deep-body phase (the freeze-zone
    /// check — the gui watchdog runs the deep YouTube probe on
    /// re-checks) + the full candidate pool (pool contents are the
    /// caller's — divergence note 1).
    Extended,
    /// Everything caller-configured (configurable tests — DPI-04;
    /// the mode preset passes the config through untouched).
    Custom,
}

/// Attempts per probe in the standard/extended shapes (Aeris
/// decision: the blockcheck2 reference leaves the attempt count to
/// the user dialog — «Количество попыток задается в диалоге»; 3 is
/// the bounded default, documented here).
pub const STANDARD_ATTEMPTS: u32 = 3;

/// Finalist cap (parity `AUTO_TUNE_FINALIST_LIMIT`).
pub const FINALIST_LIMIT: usize = 8;

impl AutoSelectMode {
    /// Apply the mode preset to a base config (the caller's
    /// customization — targets/kinds/attempts for
    /// [`AutoSelectMode::Custom`] — survives: the preset only
    /// overrides the depth knobs it owns).
    pub fn apply_to(self, config: &mut ProbeConfig) {
        match self {
            Self::Quick => {
                config.attempts = 1;
                config.early_stop_on_failure = true;
                config.deep_body = false;
            }
            Self::Standard => {
                config.attempts = STANDARD_ATTEMPTS;
                config.early_stop_on_failure = false;
                config.deep_body = false;
            }
            Self::Extended => {
                config.attempts = STANDARD_ATTEMPTS;
                config.early_stop_on_failure = false;
                config.deep_body = true;
            }
            Self::Custom => {}
        }
    }
}

// ---------------------------------------------------------------------------
// candidates (D-31: declarative parameter sets)
// ---------------------------------------------------------------------------

/// One autoselect candidate: a declarative winws2 option set (D-31 —
/// BAT-стратегии как декларативные наборы параметров; the tokens are
/// validated by the 10a grammar, never executed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrategyCandidate {
    /// Stable candidate identifier (the pool's namespace).
    pub id: String,
    /// Human-readable description.
    pub description: String,
    /// The declarative option tokens (e.g. `--filter-tcp=443`,
    /// `--lua-desync=...`) — the profile surface of 10a.
    pub args: Vec<String>,
}

// ---------------------------------------------------------------------------
// transport seam (candidate context — decision D1 extends to candidates)
// ---------------------------------------------------------------------------

/// The candidate transport seam: probes run «через нужный DIRECT-путь
/// и DNS ядра» (ARCHITECTURE:81) while the candidate engine state is
/// active — the concrete lifecycle (engine start/stop per candidate,
/// restore discipline «never override the user's choice») is the core
/// bridge's concern (slice 10g). The crate engine orchestrates the
/// ORDER: start → probes → stop, per candidate phase (parity the gui
/// per-strategy engine restart of `probe_strategy`).
pub trait CandidateTransport: Send + Sync + 'static {
    /// Start the candidate engine state; `Err(honest reason)` when
    /// the engine cannot run (parity the gui `engine_running` flag +
    /// the ADMIN_REQUIRED/SVC_UNREACHABLE abort shapes — the abort
    /// policy on such errors is the core layer's; the crate engine
    /// records the failure and keeps the honest statuses).
    fn engine_start(&self, candidate: &StrategyCandidate) -> Result<(), String>;

    /// Run one probe through the started candidate engine state.
    fn probe_candidate(
        &self,
        candidate: &StrategyCandidate,
        request: &ProbeRequest,
    ) -> ProbeOutcome;

    /// Stop the candidate engine state (the crate calls it after the
    /// candidate's probes; the core bridge owns the restore to the
    /// original state — divergence note 3).
    fn engine_stop(&self, candidate: &StrategyCandidate);
}

// ---------------------------------------------------------------------------
// screen + final results (gui parity shapes)
// ---------------------------------------------------------------------------

/// Phase-1 screen result (parity `StrategyScreenResult`): the screen
/// is YouTube-only — «Discord/voice are NOT measured here and must
/// never be inferred from this result».
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScreenResult {
    /// Candidate identifier.
    pub candidate_id: String,
    /// YouTube probe status.
    pub youtube_status: ProbeStatus,
    /// YouTube latency, ms.
    pub youtube_ms: Option<u64>,
    /// Whether the candidate engine really ran (parity
    /// `engine_running`).
    pub engine_ran: bool,
    /// Honest failure reason (engine start failure; probe failures
    /// classify as statuses, not errors).
    pub error: Option<String>,
}

impl ScreenResult {
    /// Viable for phase 2 (parity `is_viable`): the engine really
    /// ran, nothing failed, YouTube reachable (Operational or
    /// Degraded) through it.
    pub fn is_viable(&self) -> bool {
        self.engine_ran
            && self.error.is_none()
            && matches!(
                self.youtube_status,
                ProbeStatus::Operational | ProbeStatus::Degraded
            )
    }
}

/// Phase-2 final result (parity `StrategyProbeResult`): the full
/// probe set ran through the candidate engine state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalResult {
    /// Candidate identifier.
    pub candidate_id: String,
    /// The full-suite records (D-16 targets × configured kinds).
    pub records: Vec<ProbeRecord>,
    /// Full score (divergence note 2: Operational=2/Degraded=1/
    /// иное=0 summed over the HTTPS-kind records).
    pub score: u32,
    /// Average ping over the successful latencies, ms.
    pub average_ping_ms: Option<u64>,
    /// Whether the candidate engine really ran.
    pub engine_ran: bool,
    /// Honest failure reason (engine start failure).
    pub error: Option<String>,
}

/// Score of one status (parity `scoreStatus`, watchdog.ts).
fn score_status(status: ProbeStatus) -> u32 {
    match status {
        ProbeStatus::Operational => 2,
        ProbeStatus::Degraded => 1,
        ProbeStatus::Blocked | ProbeStatus::Checking => 0,
    }
}

impl FinalResult {
    /// The full score (HTTPS-kind records only — decision D7).
    pub fn full_score(&self) -> u32 {
        self.score
    }

    /// The escalation subscore (YouTube/GoogleVideo/DiscordGateway —
    /// WITHOUT DiscordVoice): the voice probe reads an HTTPS
    /// regions endpoint that can report Degraded even when real UDP
    /// voice works, so it must not decide the escalation (parity the
    /// watchdog `ytDiscScore` exclusion, documented reason).
    pub fn escalation_subscore(&self) -> u32 {
        self.records
            .iter()
            .filter(|r| r.kind == ProbeKind::Https)
            .filter(|r| r.target != ProbeTarget::DiscordVoice)
            .map(|r| score_status(r.status))
            .sum()
    }

    /// A perfect result: every HTTPS record Operational (parity
    /// `isPerfectProbeResult` — the fast-mode stop condition).
    pub fn is_perfect(&self) -> bool {
        let https: Vec<_> = self
            .records
            .iter()
            .filter(|r| r.kind == ProbeKind::Https)
            .collect();
        !https.is_empty()
            && https.iter().all(|r| r.status == ProbeStatus::Operational)
            && self.engine_ran
            && self.error.is_none()
    }

    /// A usable winner (parity the modal gate): a positive score and
    /// a really-running engine.
    pub fn is_win_usable(&self) -> bool {
        self.score > 0 && self.engine_ran && self.error.is_none()
    }
}

/// Derive a [`FinalResult`] from a candidate suite run (the score +
/// average ping mapping above; engine-start failures produce an
/// empty-records result with the honest error).
fn finalize(
    candidate: &StrategyCandidate,
    engine_error: Option<String>,
    records: Vec<ProbeRecord>,
) -> FinalResult {
    let https_records: Vec<_> = records
        .iter()
        .filter(|r| r.kind == ProbeKind::Https)
        .collect();
    let score: u32 = https_records.iter().map(|r| score_status(r.status)).sum();
    let latencies: Vec<u64> = https_records
        .iter()
        .filter_map(|r| r.metrics.latency_ms)
        .collect();
    let average_ping_ms = if latencies.is_empty() {
        None
    } else {
        let total: u64 = latencies.iter().sum();
        Some(total / u64::try_from(latencies.len()).expect("non-empty latency set"))
    };
    FinalResult {
        candidate_id: candidate.id.clone(),
        records,
        score,
        average_ping_ms,
        engine_ran: engine_error.is_none(),
        error: engine_error,
    }
}

// ---------------------------------------------------------------------------
// screen ranking (probes.rs canonical order)
// ---------------------------------------------------------------------------

/// Screen-phase rank (parity `screen_status_rank`): reachable
/// YouTube first; Blocked/Checking sort last — they are never
/// finalists, but the order stays total so the ranking is stable.
fn screen_status_rank(status: ProbeStatus) -> u8 {
    match status {
        ProbeStatus::Operational => 0,
        ProbeStatus::Degraded => 1,
        ProbeStatus::Blocked | ProbeStatus::Checking => 2,
    }
}

/// Screen comparator (parity `compare_screen_results`): rank, then
/// YouTube latency (absent latency sorts last).
fn compare_screen_results(a: &ScreenResult, b: &ScreenResult) -> Ordering {
    screen_status_rank(a.youtube_status)
        .cmp(&screen_status_rank(b.youtube_status))
        .then_with(|| {
            a.youtube_ms
                .unwrap_or(u64::MAX)
                .cmp(&b.youtube_ms.unwrap_or(u64::MAX))
        })
}

/// Finalists for phase 2 (parity `select_finalists`): viable screens
/// only, best first, capped at `limit`.
pub fn select_finalists(screened: &[ScreenResult], limit: usize) -> Vec<ScreenResult> {
    let mut ranked: Vec<ScreenResult> =
        screened.iter().filter(|r| r.is_viable()).cloned().collect();
    ranked.sort_by(compare_screen_results);
    ranked.truncate(limit);
    ranked
}

// ---------------------------------------------------------------------------
// the two-phase engine
// ---------------------------------------------------------------------------

/// The screen target (parity: phase 1 is YouTube-only).
const SCREEN_TARGET: ProbeTarget = ProbeTarget::YouTube;

/// The autoselect report (the honest output — D4: a proposal only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoselectReport {
    /// Phase-1 screens, in candidate order.
    pub screens: Vec<ScreenResult>,
    /// Phase-2 finals, in ranked finalist order (empty when no
    /// candidate survived the screen — the screened evidence stays
    /// in `screens`, parity the gui honest-failure shape).
    pub finals: Vec<FinalResult>,
    /// The winner, when a usable one exists (parity the modal gate:
    /// score > 0 + really-running engine; ranking: full score desc,
    /// average ping asc).
    pub winner: Option<String>,
    /// The proposal for the winner (D4 — applying is explicit;
    /// `None` on an honest failure).
    pub proposal: Option<Proposal>,
    /// Whether the fast mode stopped phase 2 early (the first
    /// perfect score — parity the gui fast-mode default-on shape).
    pub fast_mode_stopped_early: bool,
}

/// Run the two-phase autoselect over the candidate pool.
///
/// The mode preset adjusts the probe depth (decision D3); the base
/// config carries the caller's target/kind customization. `fast_mode`
/// stops phase 2 at the first perfect score (parity the gui default).
/// `now_ns` stamps the records (injected clock — the crate discipline).
pub fn run_autoselect(
    candidates: &[StrategyCandidate],
    mode: AutoSelectMode,
    base_config: &ProbeConfig,
    fast_mode: bool,
    transport: &dyn CandidateTransport,
    now_ns: u64,
) -> AutoselectReport {
    let mut config = base_config.clone();
    mode.apply_to(&mut config);

    // -- phase 1: screen every candidate (YouTube only) ------------------
    let mut screens: Vec<ScreenResult> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let engine_error = transport.engine_start(candidate).err();
        let screen = if let Some(error) = engine_error {
            // parity: a never-started engine means «unreachable», the
            // screen records the honest error, no probe runs.
            ScreenResult {
                candidate_id: candidate.id.clone(),
                youtube_status: ProbeStatus::Blocked,
                youtube_ms: None,
                engine_ran: false,
                error: Some(error),
            }
        } else {
            let request = ProbeRequest {
                target: SCREEN_TARGET,
                kind: ProbeKind::Https,
                deep_body: config.deep_body,
                timeout: Duration::from_millis(config.timeout_ms),
            };
            let outcome = transport.probe_candidate(candidate, &request);
            transport.engine_stop(candidate);
            let youtube_ms = match &outcome {
                ProbeOutcome::Success { metrics } => metrics.latency_ms,
                _ => None,
            };
            ScreenResult {
                candidate_id: candidate.id.clone(),
                youtube_status: classify(&outcome, config.rtt_degraded_ms),
                youtube_ms,
                engine_ran: true,
                error: None,
            }
        };
        screens.push(screen);
    }

    // -- phase 2: full probes on the ranked finalists ---------------------
    let finalists = select_finalists(&screens, FINALIST_LIMIT);
    let mut finals: Vec<FinalResult> = Vec::with_capacity(finalists.len());
    let mut fast_mode_stopped_early = false;
    for finalist in &finalists {
        let candidate = candidates
            .iter()
            .find(|c| c.id == finalist.candidate_id)
            .expect("finalists come from the screened pool");
        let engine_error = transport.engine_start(candidate).err();
        let result = if let Some(error) = engine_error {
            finalize(candidate, Some(error), Vec::new())
        } else {
            let shim = CandidateShim {
                transport,
                candidate,
            };
            let suite = run_suite(&config, &shim, now_ns, None);
            transport.engine_stop(candidate);
            finalize(candidate, None, suite.records)
        };
        let perfect = result.is_perfect();
        finals.push(result);
        // parity the gui fast mode: the first perfect full score ends
        // the run — the remaining finalists cannot beat all-Operational.
        if fast_mode && perfect {
            fast_mode_stopped_early = true;
            break;
        }
    }

    // -- winner + proposal (D4: manual apply — the report is a proposal) --
    let winner = pick_winner(&finals);
    let proposal = winner.map(|w| build_proposal(w, now_ns));
    let winner_id = winner.map(|w| w.candidate_id.clone());

    AutoselectReport {
        screens,
        finals,
        winner: winner_id,
        proposal,
        fast_mode_stopped_early,
    }
}

/// The shim forwarding the candidate context into the probe seam
/// (the suite runner stays candidate-agnostic — 10f-1 reuse).
struct CandidateShim<'a> {
    transport: &'a dyn CandidateTransport,
    candidate: &'a StrategyCandidate,
}

impl crate::probe::ProbeTransport for CandidateShim<'_> {
    fn probe(&self, request: &ProbeRequest) -> ProbeOutcome {
        self.transport.probe_candidate(self.candidate, request)
    }
}

/// Pick the winner (parity the modal gate + sort): usable results
/// only (score > 0 + really-running engine), full score desc, average
/// ping asc (absent ping sorts last).
fn pick_winner(finals: &[FinalResult]) -> Option<&FinalResult> {
    let mut usable: Vec<&FinalResult> = finals.iter().filter(|r| r.is_win_usable()).collect();
    usable.sort_by(|a, b| {
        b.score.cmp(&a.score).then_with(|| {
            a.average_ping_ms
                .unwrap_or(u64::MAX)
                .cmp(&b.average_ping_ms.unwrap_or(u64::MAX))
        })
    });
    usable.first().copied()
}

/// Build the proposal for the winner (D4 — the rationale carries the
/// human-readable probe summary; applying stays explicit).
fn build_proposal(winner: &FinalResult, now_ns: u64) -> Proposal {
    let https_count = winner
        .records
        .iter()
        .filter(|r| r.kind == ProbeKind::Https)
        .count();
    let rationale = format!(
        "автоподбор: счёт {} из {} (средний пинг {} мс)",
        winner.score,
        2 * https_count,
        winner.average_ping_ms.unwrap_or(0),
    );
    Proposal {
        candidate_id: winner.candidate_id.clone(),
        rationale,
        supporting_records: winner.records.clone(),
        created_at_ns: now_ns,
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{ProbeMetrics, ProbeOutcome, ProbePhase, ProbeRecord};

    fn candidate(id: &str) -> StrategyCandidate {
        StrategyCandidate {
            id: id.to_owned(),
            description: format!("тестовый кандидат {id}"),
            args: vec!["--filter-tcp=443".to_owned()],
        }
    }

    /// One record with the given status/latency (the score tests
    /// build result sets directly).
    fn rec(
        target: ProbeTarget,
        kind: ProbeKind,
        status: ProbeStatus,
        latency_ms: Option<u64>,
    ) -> ProbeRecord {
        ProbeRecord {
            target,
            kind,
            status,
            metrics: ProbeMetrics {
                latency_ms,
                ..ProbeMetrics::default()
            },
            detail: None,
            observed_at_ns: 0,
        }
    }

    /// Scriptable candidate transport (decision D1 — unit tests run
    /// over the seam, never over the network). Per candidate: an
    /// optional engine-start error + per-target outcomes.
    ///
    /// `Mutex` (not `RefCell`): the trait demands `Send + Sync`
    /// (the core bridge shares implementations across threads —
    /// 10g); the mock stays single-threaded in practice.
    struct MockCandidateTransport {
        /// (candidate id, target id) → outcome.
        script: Vec<(String, String, ProbeOutcome)>,
        /// Candidates whose engine fails to start (honest reason).
        dead: Vec<String>,
        /// Call log (start/stop ordering assertions).
        log: std::sync::Mutex<Vec<String>>,
    }

    impl MockCandidateTransport {
        fn new(script: Vec<(String, String, ProbeOutcome)>, dead: Vec<String>) -> Self {
            Self {
                script,
                dead,
                log: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn ok(status: u16, latency_ms: u64) -> ProbeOutcome {
            ProbeOutcome::Success {
                metrics: ProbeMetrics {
                    dns_ms: Some(5),
                    latency_ms: Some(latency_ms),
                    http_status: Some(status),
                    ..ProbeMetrics::default()
                },
            }
        }

        fn blocked() -> ProbeOutcome {
            ProbeOutcome::Failure {
                phase: ProbePhase::Tcp,
                detail: "blocked".to_owned(),
            }
        }
    }

    impl CandidateTransport for MockCandidateTransport {
        fn engine_start(&self, candidate: &StrategyCandidate) -> Result<(), String> {
            self.log
                .lock()
                .expect("log lock")
                .push(format!("start:{}", candidate.id));
            if self.dead.contains(&candidate.id) {
                return Err("engine failed".to_owned());
            }
            Ok(())
        }

        fn probe_candidate(
            &self,
            candidate: &StrategyCandidate,
            request: &ProbeRequest,
        ) -> ProbeOutcome {
            self.log.lock().expect("log lock").push(format!(
                "probe:{}:{}",
                candidate.id,
                request.target.id()
            ));
            self.script
                .iter()
                .find(|(id, target, _)| id == &candidate.id && target == request.target.id())
                .map(|(_, _, o)| o.clone())
                .unwrap_or_else(Self::blocked)
        }

        fn engine_stop(&self, candidate: &StrategyCandidate) {
            self.log
                .lock()
                .expect("log lock")
                .push(format!("stop:{}", candidate.id));
        }
    }

    // -- mode presets (decision D3) ---------------------------------------

    #[test]
    fn mode_presets_adjust_depth_knobs() {
        let mut quick = ProbeConfig::default();
        AutoSelectMode::Quick.apply_to(&mut quick);
        assert_eq!(quick.attempts, 1);
        assert!(quick.early_stop_on_failure);
        assert!(!quick.deep_body);

        let mut standard = ProbeConfig::default();
        AutoSelectMode::Standard.apply_to(&mut standard);
        assert_eq!(standard.attempts, STANDARD_ATTEMPTS);
        assert!(!standard.early_stop_on_failure);
        assert!(!standard.deep_body);

        let mut extended = ProbeConfig::default();
        AutoSelectMode::Extended.apply_to(&mut extended);
        assert_eq!(extended.attempts, STANDARD_ATTEMPTS);
        assert!(!extended.early_stop_on_failure);
        assert!(extended.deep_body);

        // Custom: the config passes through untouched.
        let custom_input = ProbeConfig {
            attempts: 7,
            early_stop_on_failure: true,
            deep_body: true,
            ..ProbeConfig::default()
        };
        let mut custom = custom_input.clone();
        AutoSelectMode::Custom.apply_to(&mut custom);
        assert_eq!(custom, custom_input);

        // the default mode is Standard (DPI-04 vocabulary anchor)
        assert_eq!(AutoSelectMode::default(), AutoSelectMode::Standard);
    }

    // -- screen ranking parity (probes.rs canonical) ------------------------

    fn screen(id: &str, status: ProbeStatus, ms: Option<u64>, ran: bool) -> ScreenResult {
        ScreenResult {
            candidate_id: id.to_owned(),
            youtube_status: status,
            youtube_ms: ms,
            engine_ran: ran,
            error: if ran { None } else { Some("dead".to_owned()) },
        }
    }

    #[test]
    fn screen_viability_needs_engine_and_reachable_youtube() {
        assert!(screen("ok", ProbeStatus::Operational, Some(90), true).is_viable());
        assert!(screen("ok", ProbeStatus::Degraded, Some(90), true).is_viable());
        // blocked YouTube — «стратегия не решает главную боль»
        assert!(!screen("blocked", ProbeStatus::Blocked, None, true).is_viable());
        assert!(!screen("checking", ProbeStatus::Checking, None, true).is_viable());
        // a dead engine is never viable (statuses mean «unreachable»)
        assert!(!screen("dead", ProbeStatus::Operational, Some(10), false).is_viable());
    }

    #[test]
    fn finalists_ranked_capped_viable_only() {
        let input = vec![
            screen("slow-op", ProbeStatus::Operational, Some(300), true),
            screen("blocked", ProbeStatus::Blocked, None, true),
            screen("fast-op", ProbeStatus::Operational, Some(90), true),
            screen("degraded", ProbeStatus::Degraded, Some(50), true),
            screen("checking", ProbeStatus::Checking, None, true),
            screen("dead-engine", ProbeStatus::Operational, Some(10), false),
        ];
        let out = select_finalists(&input, 8);
        let ids: Vec<&str> = out.iter().map(|r| r.candidate_id.as_str()).collect();
        // viable only; operational first by latency, then degraded
        assert_eq!(ids, vec!["fast-op", "slow-op", "degraded"]);

        // the cap keeps the best (parity AUTO_TUNE_FINALIST_LIMIT shape)
        let many: Vec<ScreenResult> = (0..10)
            .map(|i| {
                screen(
                    &format!("c{i}"),
                    ProbeStatus::Operational,
                    Some(100 + i * 10),
                    true,
                )
            })
            .collect();
        let capped = select_finalists(&many, FINALIST_LIMIT);
        assert_eq!(capped.len(), FINALIST_LIMIT);
        assert_eq!(capped[0].candidate_id, "c0");
        assert_eq!(capped[FINALIST_LIMIT - 1].candidate_id, "c7");

        // nothing viable → empty finalists (honest failure shape)
        assert!(select_finalists(&[], 8).is_empty());
    }

    // -- scoring parity (watchdog.ts scoreStatus) ---------------------------

    #[test]
    fn score_and_subscore_mapping() {
        // YouTube Operational (2) + GoogleVideo Degraded (1) +
        // DiscordGateway Operational (2) + DiscordVoice Blocked (0).
        let result = FinalResult {
            candidate_id: "c".to_owned(),
            records: vec![
                rec(
                    ProbeTarget::YouTube,
                    ProbeKind::Https,
                    ProbeStatus::Operational,
                    Some(100),
                ),
                rec(
                    ProbeTarget::GoogleVideo,
                    ProbeKind::Https,
                    ProbeStatus::Degraded,
                    Some(500),
                ),
                rec(
                    ProbeTarget::DiscordGateway,
                    ProbeKind::Https,
                    ProbeStatus::Operational,
                    Some(120),
                ),
                rec(
                    ProbeTarget::DiscordVoice,
                    ProbeKind::Https,
                    ProbeStatus::Blocked,
                    None,
                ),
            ],
            score: 5,
            average_ping_ms: Some(240),
            engine_ran: true,
            error: None,
        };
        assert_eq!(result.full_score(), 5);
        // parity: voice EXCLUDED from the escalation subscore
        // (2+1+2 = 5 — the blocked voice does not subtract).
        assert_eq!(result.escalation_subscore(), 5);
        assert!(result.is_win_usable());
        assert!(!result.is_perfect()); // one blocked record
    }

    #[test]
    fn perfect_result_and_quic_separation() {
        let all_op = FinalResult {
            candidate_id: "c".to_owned(),
            records: vec![
                rec(
                    ProbeTarget::YouTube,
                    ProbeKind::Https,
                    ProbeStatus::Operational,
                    Some(100),
                ),
                rec(
                    ProbeTarget::GoogleVideo,
                    ProbeKind::Https,
                    ProbeStatus::Operational,
                    Some(100),
                ),
                rec(
                    ProbeTarget::DiscordGateway,
                    ProbeKind::Https,
                    ProbeStatus::Operational,
                    Some(100),
                ),
                rec(
                    ProbeTarget::DiscordVoice,
                    ProbeKind::Https,
                    ProbeStatus::Operational,
                    Some(100),
                ),
            ],
            score: 8,
            average_ping_ms: Some(100),
            engine_ran: true,
            error: None,
        };
        assert!(all_op.is_perfect());
        // a QUIC success never inflates the verdict (decision D7)
        let with_quic = FinalResult {
            records: vec![
                rec(
                    ProbeTarget::YouTube,
                    ProbeKind::Https,
                    ProbeStatus::Blocked,
                    None,
                ),
                rec(
                    ProbeTarget::YouTube,
                    ProbeKind::Quic,
                    ProbeStatus::Operational,
                    Some(10),
                ),
            ],
            score: 0,
            ..all_op.clone()
        };
        assert!(!with_quic.is_perfect());
        assert_eq!(with_quic.full_score(), 0);
    }

    // -- the two-phase engine ------------------------------------------------

    #[test]
    fn autoselect_two_phase_happy_path() {
        // c1: screen operational → finalist → full set operational →
        //     perfect → fast-mode stop; c2: screen blocked → not a
        //     finalist (never reaches phase 2).
        let transport = MockCandidateTransport::new(
            vec![
                // c1 (screen + finals share the script entries)
                (
                    "c1".to_owned(),
                    "youtube".to_owned(),
                    MockCandidateTransport::ok(200, 80),
                ),
                (
                    "c1".to_owned(),
                    "googlevideo".to_owned(),
                    MockCandidateTransport::ok(200, 90),
                ),
                (
                    "c1".to_owned(),
                    "discord-gateway".to_owned(),
                    MockCandidateTransport::ok(200, 100),
                ),
                (
                    "c1".to_owned(),
                    "discord-voice".to_owned(),
                    MockCandidateTransport::ok(200, 110),
                ),
                // c2: screen blocked
                (
                    "c2".to_owned(),
                    "youtube".to_owned(),
                    MockCandidateTransport::blocked(),
                ),
            ],
            vec![],
        );
        let candidates = vec![candidate("c1"), candidate("c2")];
        let report = run_autoselect(
            &candidates,
            AutoSelectMode::Quick,
            &ProbeConfig::default(),
            true,
            &transport,
            1_000,
        );
        // both screened
        assert_eq!(report.screens.len(), 2);
        assert_eq!(report.screens[0].youtube_status, ProbeStatus::Operational);
        assert_eq!(report.screens[1].youtube_status, ProbeStatus::Blocked);
        // only c1 survived the screen → one final
        assert_eq!(report.finals.len(), 1);
        assert_eq!(report.finals[0].candidate_id, "c1");
        assert_eq!(report.finals[0].score, 8);
        assert!(report.finals[0].is_perfect());
        // fast mode: the perfect score stopped phase 2
        assert!(report.fast_mode_stopped_early);
        // winner + proposal (D4)
        assert_eq!(report.winner.as_deref(), Some("c1"));
        let proposal = report.proposal.expect("proposal");
        assert_eq!(proposal.candidate_id, "c1");
        assert_eq!(proposal.created_at_ns, 1_000);
        assert!(!proposal.rationale.is_empty());
        // the engine lifecycle ran per candidate phase in order:
        // screen(start,probe,stop) → screen(c2) → phase2(start,
        // один run_suite по всем целям, stop)
        let log = transport.log.lock().expect("log lock");
        assert_eq!(
            log.as_slice(),
            [
                "start:c1",
                "probe:c1:youtube",
                "stop:c1",
                "start:c2",
                "probe:c2:youtube",
                "stop:c2",
                "start:c1",
                "probe:c1:youtube",
                "probe:c1:googlevideo",
                "probe:c1:discord-gateway",
                "probe:c1:discord-voice",
                "stop:c1",
            ]
        );
    }

    #[test]
    fn autoselect_dead_engine_records_honest_error() {
        // parity engine_running=false: statuses mean «unreachable»,
        // the error is shown, the candidate is not a finalist.
        let transport = MockCandidateTransport::new(vec![], vec!["dead-c".to_owned()]);
        let candidates = vec![candidate("dead-c")];
        let report = run_autoselect(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            false,
            &transport,
            2_000,
        );
        assert_eq!(report.screens.len(), 1);
        assert!(!report.screens[0].engine_ran);
        assert_eq!(report.screens[0].error.as_deref(), Some("engine failed"));
        assert!(report.finals.is_empty());
        assert_eq!(report.winner, None);
        assert!(report.proposal.is_none());
        // no probes ran for the dead engine
        assert!(
            !transport
                .log
                .lock()
                .expect("log lock")
                .iter()
                .any(|e| e.starts_with("probe:"))
        );
    }

    #[test]
    fn autoselect_honest_failure_no_winner() {
        // «кандидат, не починивший ничего, не победа»: all screens
        // blocked → no finalists → no winner → no proposal (the
        // screened evidence stays visible — honest failure shape).
        let transport = MockCandidateTransport::new(
            vec![
                (
                    "c1".to_owned(),
                    "youtube".to_owned(),
                    MockCandidateTransport::blocked(),
                ),
                (
                    "c2".to_owned(),
                    "youtube".to_owned(),
                    MockCandidateTransport::blocked(),
                ),
            ],
            vec![],
        );
        let candidates = vec![candidate("c1"), candidate("c2")];
        let report = run_autoselect(
            &candidates,
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            false,
            &transport,
            3_000,
        );
        assert_eq!(report.screens.len(), 2);
        assert!(report.finals.is_empty());
        assert_eq!(report.winner, None);
        assert!(report.proposal.is_none());
    }

    #[test]
    fn autoselect_winner_ranks_score_then_ping() {
        // c1: full operational; c2: one degraded record (403) —
        // c1 wins on score (parity: score desc, ping tie-break).
        // Custom mode: attempts=1, NO early stop (Quick/Standard
        // presets would distort the record counts).
        let script = vec![
            // screens (c1 lower latency → first finalist)
            (
                "c1".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c2".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 120),
            ),
            // c1 finals: all operational (score 8)
            (
                "c1".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c1".to_owned(),
                "googlevideo".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c1".to_owned(),
                "discord-gateway".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c1".to_owned(),
                "discord-voice".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            // c2 finals: googlevideo 403 → Degraded (score 7)
            (
                "c2".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 120),
            ),
            (
                "c2".to_owned(),
                "googlevideo".to_owned(),
                MockCandidateTransport::ok(403, 120),
            ),
            (
                "c2".to_owned(),
                "discord-gateway".to_owned(),
                MockCandidateTransport::ok(200, 120),
            ),
            (
                "c2".to_owned(),
                "discord-voice".to_owned(),
                MockCandidateTransport::ok(200, 120),
            ),
        ];
        let transport = MockCandidateTransport::new(script, vec![]);
        let candidates = vec![candidate("c1"), candidate("c2")];
        let report = run_autoselect(
            &candidates,
            AutoSelectMode::Custom,
            &ProbeConfig::default(),
            false,
            &transport,
            4_000,
        );
        assert_eq!(report.finals.len(), 2);
        // c1 score 8 (all operational), c2 score 7 (403 → Degraded)
        let c1 = report
            .finals
            .iter()
            .find(|r| r.candidate_id == "c1")
            .unwrap();
        let c2 = report
            .finals
            .iter()
            .find(|r| r.candidate_id == "c2")
            .unwrap();
        assert_eq!(c1.full_score(), 8);
        assert_eq!(c2.full_score(), 7);
        // c2 escalation subscore: 2+1+2 = 5 (voice excluded)
        assert_eq!(c2.escalation_subscore(), 5);
        // winner: c1 (score 8 > 7)
        assert_eq!(report.winner.as_deref(), Some("c1"));
    }

    #[test]
    fn autoselect_winner_tie_breaks_by_ping() {
        // equal full scores (8 vs 8) → the lower average ping wins
        // (parity the modal sort: score desc, ping asc).
        let script = vec![
            // screens: c1 faster → first finalist (order does not
            // matter for the winner, both are viable)
            (
                "c1".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c2".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 300),
            ),
            // c1 finals: all operational @ 100
            (
                "c1".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c1".to_owned(),
                "googlevideo".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c1".to_owned(),
                "discord-gateway".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            (
                "c1".to_owned(),
                "discord-voice".to_owned(),
                MockCandidateTransport::ok(200, 100),
            ),
            // c2 finals: all operational @ 300 (same score, slower)
            (
                "c2".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 300),
            ),
            (
                "c2".to_owned(),
                "googlevideo".to_owned(),
                MockCandidateTransport::ok(200, 300),
            ),
            (
                "c2".to_owned(),
                "discord-gateway".to_owned(),
                MockCandidateTransport::ok(200, 300),
            ),
            (
                "c2".to_owned(),
                "discord-voice".to_owned(),
                MockCandidateTransport::ok(200, 300),
            ),
        ];
        let transport = MockCandidateTransport::new(script, vec![]);
        let candidates = vec![candidate("c1"), candidate("c2")];
        let report = run_autoselect(
            &candidates,
            AutoSelectMode::Custom,
            &ProbeConfig::default(),
            false,
            &transport,
            4_500,
        );
        let c1 = report
            .finals
            .iter()
            .find(|r| r.candidate_id == "c1")
            .unwrap();
        let c2 = report
            .finals
            .iter()
            .find(|r| r.candidate_id == "c2")
            .unwrap();
        assert_eq!(c1.full_score(), c2.full_score());
        assert_eq!(c1.average_ping_ms, Some(100));
        assert_eq!(c2.average_ping_ms, Some(300));
        // the lower average ping wins
        assert_eq!(report.winner.as_deref(), Some("c1"));
    }

    #[test]
    fn autoselect_fast_mode_stops_at_perfect() {
        // two finalists, both would be usable: c1 is probed first
        // (lower screen latency → ranked first) and perfect → phase 2
        // stops; c2 never reaches phase 2.
        let script = vec![
            // screens: c1 lower latency → first finalist
            (
                "c1".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 50),
            ),
            (
                "c2".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 60),
            ),
            // c1 finals: all operational (perfect)
            (
                "c1".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(200, 50),
            ),
            (
                "c1".to_owned(),
                "googlevideo".to_owned(),
                MockCandidateTransport::ok(200, 50),
            ),
            (
                "c1".to_owned(),
                "discord-gateway".to_owned(),
                MockCandidateTransport::ok(200, 50),
            ),
            (
                "c1".to_owned(),
                "discord-voice".to_owned(),
                MockCandidateTransport::ok(200, 50),
            ),
            // c2 finals would be degraded (403) — but c2 must NOT
            // reach phase 2 (the fast stop fires first).
            (
                "c2".to_owned(),
                "youtube".to_owned(),
                MockCandidateTransport::ok(403, 60),
            ),
        ];
        let transport = MockCandidateTransport::new(script, vec![]);
        let candidates = vec![candidate("c1"), candidate("c2")];
        let report = run_autoselect(
            &candidates,
            AutoSelectMode::Custom,
            &ProbeConfig::default(),
            true, // fast mode
            &transport,
            5_000,
        );
        // finalist order by screen latency: c1 (50) before c2 (60);
        // the perfect c1 result stopped the run after one final.
        assert_eq!(report.finals.len(), 1);
        assert_eq!(report.finals[0].candidate_id, "c1");
        assert!(report.fast_mode_stopped_early);
        // phase 2 (from the SECOND «start:c1» onward) has no c2
        // probes: the screen probe of c2 stays in phase 1.
        let log = transport.log.lock().expect("log lock");
        let phase2_start = log
            .iter()
            .rposition(|e| e == "start:c1")
            .expect("phase 2 start present");
        let phase2_c2_probes = log[phase2_start..]
            .iter()
            .filter(|e| e.starts_with("probe:c2"))
            .count();
        assert_eq!(phase2_c2_probes, 0);
    }

    #[test]
    fn autoselect_empty_pool_is_honest() {
        let transport = MockCandidateTransport::new(vec![], vec![]);
        let report = run_autoselect(
            &[],
            AutoSelectMode::Standard,
            &ProbeConfig::default(),
            false,
            &transport,
            6_000,
        );
        assert!(report.screens.is_empty());
        assert!(report.finals.is_empty());
        assert_eq!(report.winner, None);
        assert!(report.proposal.is_none());
    }

    #[test]
    fn autoselect_policy_reexport_manual_default() {
        // D4 re-export check: the policy default stays manual.
        let policy = AutoselectPolicy::default();
        assert!(!policy.auto_apply);
    }
}
