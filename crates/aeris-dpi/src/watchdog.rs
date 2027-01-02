//! watchdog — the probe-cycle scheduler (D-g24, slice 10g-4б).
//!
//! # Placement (why here, in the crate)
//!
//! The escalation module draws the layer line (escalation.rs:61-72):
//! the CRATE gives pure decision primitives over snapshots; the core
//! bridge (10g) maps real engine/UI state and OWNS the async
//! scheduling (the worker thread that runs the headless cycle).
//! [`WatchdogScheduler`] is the pure due-decision state machine of
//! that story — synchronous, deterministic, every input injected —
//! so it lives beside the primitives it composes
//! ([`crate::escalation::clamp_tick_interval`],
//! [`crate::escalation::ProbeCycleLock`], [`crate::escalation::
//! light_check_verdict`], [`crate::escalation::EscalationStreak`]).
//! The async EXECUTION of a cycle (precheck → engine restart on a
//! candidate → restore with retries) is the core bridge's concern
//! (slice 10g-4в / composition 11/12) — NOT this module.
//!
//! # Grid independence
//!
//! The binding point is the tun_runtime tick grid (tun_runtime.rs
//! phase 5 — the health-phase precedent: an additive optional field
//! and a cumulative counter riding the ticks). But the primitive
//! does NOT depend on the grid: the input is the tick's monotonic
//! instant `now_ns`. The standalone composition drives it
//! identically (the TUN runtime does not run there — the grid does
//! not tick — yet the scheduler keeps its contract). Cycle
//! execution rides OUTSIDE the grid (a worker thread): a probe
//! takes seconds, the grid ticks every ~100 ms — the due-decision
//! must never block the grid.
//!
//! # Cadence parity
//!
//! The cadence is clamped to the parity bounds (5..=120 minutes,
//! [`crate::escalation::clamp_tick_interval`] — gui
//! `Math.min(120, Math.max(5, intervalMinutes))`). The minute-scale
//! progress is DERIVED from the tick stream (the grid passes
//! `now_ns`; the scheduler measures elapsed against the cadence —
//! it owns NO independent timer; «минутный счётчик — производный
//! от тиков грида»).
//!
//! # Staging status (AUD-T5-13 — после проводки каденса, D-75)
//!
//! Каденс-схема УТВЕРЖДЕНА (владелец 02.01.2027 — журнал п.12;
//! запись D-75): поле `zapret.cadence-minutes` (опциональный int,
//! дефолт 15 — паритет useWatchdog.ts, кламп 5..=120 — правка
//! D-55). Каденс консумируется core-мостом — планировочный шов
//! `ZapretWatchdog` (модуль `zapret_watchdog` в aeris-core):
//! каденс из применённых настроек + общий
//! [`crate::escalation::ProbeCycleLock`] + решение «когда назрел».
//!
//! ОСТАТОК живого цикла (задокументирован — активационная
//! поверхность): наблюдение/авто — ОПЦИОНАЛЬНАЯ возможность
//! (DEFAULTS:32; ARCHITECTURE:81 — ручной выбор по умолчанию);
//! opt-in-поверхность (UI/API-операция), корпус кандидатов
//! (T5-06 — этапы 14–15) и диспетч воркера в живой композиции —
//! стадия сервиса/API. До них [`WatchdogScheduler`] драйвится
//! мостом/композицией с инъецированными входами (D-54) — рабочий
//! процесс его ПОКА не консумит (честная фиксация, не мёртвая
//! ветвь: шов публичный, тесты — этот модуль + zapret_watchdog).

use crate::escalation::{EscalationStreak, StreakStep, clamp_tick_interval, light_check_verdict};
use crate::probe::ProbeRecord;

/// Nanoseconds in one minute (the derived-counter unit).
const MINUTE_NS: u64 = 60 * 1_000_000_000;

// ---------------------------------------------------------------------------
// the due decision
// ---------------------------------------------------------------------------

/// The due-decision of one scheduler tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DueDecision {
    /// Not due yet (elapsed < cadence).
    NotDue,
    /// Due by time, but a cycle is already in flight — DEFER. The
    /// counter does NOT reset; the next tick re-decides (once the
    /// lock frees, the owed cycle fires). Overlap is excluded by the
    /// injected `cycle_running` fact — the caller reads
    /// [`crate::escalation::ProbeCycleLock::is_held`].
    Deferred,
    /// Due: run a cycle (the caller spawns the worker and takes the
    /// lock). The counter resets to `now_ns` — the next cycle is due
    /// a full cadence later.
    Due,
}

// ---------------------------------------------------------------------------
// the scheduler
// ---------------------------------------------------------------------------

/// The probe-cycle scheduler (D-g24): a pure state machine deciding
/// WHEN a watchdog cycle is due.
///
/// The cadence is clamped to the parity bounds (5..=120 minutes).
/// The clock starts at `start_ns`; the first cycle is due a cadence
/// after it. [`WatchdogScheduler::on_tick`] advances one grid tick
/// and returns the [`DueDecision`]; the caller supplies the injected
/// `cycle_running` fact (the `ProbeCycleLock` state) so an in-flight
/// cycle defers the owed firing instead of overlapping.
#[derive(Clone, Debug)]
pub struct WatchdogScheduler {
    /// The clamped cadence (minutes, 5..=120).
    cadence_minutes: u64,
    /// The cadence threshold in nanoseconds (derived from the
    /// clamped cadence; 120 min = 7.2e12 ns — fits `u64`).
    cadence_ns: u64,
    /// The instant the last cycle fired (or the scheduler start).
    last_fire_ns: u64,
}

impl WatchdogScheduler {
    /// A fresh scheduler: `cadence_minutes` clamped to the parity
    /// bounds; the clock starts at `start_ns`.
    #[must_use]
    pub fn new(cadence_minutes: u64, start_ns: u64) -> Self {
        let cadence = clamp_tick_interval(cadence_minutes);
        Self {
            cadence_minutes: cadence,
            cadence_ns: cadence * MINUTE_NS,
            last_fire_ns: start_ns,
        }
    }

    /// The clamped cadence (minutes).
    #[must_use]
    pub fn cadence_minutes(&self) -> u64 {
        self.cadence_minutes
    }

    /// Elapsed nanoseconds since the last fire (as of `now_ns`;
    /// saturating — a backwards clock reads as zero, never wraps).
    #[must_use]
    pub fn elapsed_ns(&self, now_ns: u64) -> u64 {
        now_ns.saturating_sub(self.last_fire_ns)
    }

    /// The derived minute-scale progress («минутный счётчик —
    /// производный от тиков грида»: floor of the elapsed nanoseconds
    /// in minutes; the scheduler owns no independent timer).
    #[must_use]
    pub fn elapsed_minutes(&self, now_ns: u64) -> u64 {
        self.elapsed_ns(now_ns) / MINUTE_NS
    }

    /// Advance one tick. `now_ns` is the tick's monotonic instant;
    /// `cycle_running` is the injected `ProbeCycleLock::is_held()`
    /// fact (a cycle is in flight). Returns the [`DueDecision`].
    pub fn on_tick(&mut self, now_ns: u64, cycle_running: bool) -> DueDecision {
        if self.elapsed_ns(now_ns) < self.cadence_ns {
            return DueDecision::NotDue;
        }
        if cycle_running {
            // Due by time but a cycle is in flight — defer WITHOUT
            // resetting (the next tick re-decides once the lock
            // frees). Overlap excluded (parity: the module-level
            // cycle flag).
            return DueDecision::Deferred;
        }
        self.last_fire_ns = now_ns;
        DueDecision::Due
    }

    /// Re-arm the clock (a cadence change / a manual cycle / a
    /// strategy swap resets the schedule — parity: a re-arm starts
    /// the counter fresh, mirroring
    /// [`crate::escalation::EscalationStreak::note_rearm`]). The
    /// next cycle is due a full cadence after `now_ns`.
    pub fn rearm(&mut self, now_ns: u64) {
        self.last_fire_ns = now_ns;
    }
}

// ---------------------------------------------------------------------------
// the pure tick pipeline (composition: observation → verdict → streak)
// ---------------------------------------------------------------------------

/// The pure tick pipeline (D-g24 «чистая сборка»): classify the
/// light-check records and feed the streak. This is the
/// `наблюдение → light_check_verdict → стрик` assembly — pure (no
/// I/O): the caller supplies the records (from the probe bridge) and
/// the streak; the returned [`StreakStep`] tells the caller whether
/// to escalate (the escalation EXECUTION is the core bridge's — this
/// module decides, the bridge acts).
///
/// The classification respects the pinned contracts through the
/// pipeline: DiscordVoice never decides (D8), QUIC/UDP never
/// degrade (D7), a mid-flight «checking» report proves nothing
/// (the streak skips — neither grows nor resets).
pub fn tick_pipeline(streak: &mut EscalationStreak, records: &[ProbeRecord]) -> StreakStep {
    let observation = light_check_verdict(records);
    streak.observe(&observation)
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escalation::ProbeCycleLock;
    use crate::probe::{ProbeKind, ProbeMetrics, ProbeRecord, ProbeStatus, ProbeTarget};

    fn record(target: ProbeTarget, kind: ProbeKind, status: ProbeStatus) -> ProbeRecord {
        ProbeRecord {
            target,
            kind,
            status,
            metrics: ProbeMetrics::default(),
            detail: None,
            observed_at_ns: 0,
        }
    }

    // ===== cadence clamping (parity clamp_tick_interval) =====

    #[test]
    fn cadence_clamps_to_parity_bounds() {
        assert_eq!(WatchdogScheduler::new(0, 0).cadence_minutes(), 5);
        assert_eq!(WatchdogScheduler::new(1, 0).cadence_minutes(), 5);
        assert_eq!(WatchdogScheduler::new(4, 0).cadence_minutes(), 5);
        assert_eq!(WatchdogScheduler::new(5, 0).cadence_minutes(), 5);
        // The default parity (useWatchdog.ts: 15).
        assert_eq!(WatchdogScheduler::new(15, 0).cadence_minutes(), 15);
        assert_eq!(WatchdogScheduler::new(120, 0).cadence_minutes(), 120);
        assert_eq!(WatchdogScheduler::new(200, 0).cadence_minutes(), 120);
        assert_eq!(WatchdogScheduler::new(u64::MAX, 0).cadence_minutes(), 120);
    }

    // ===== the due decision =====

    #[test]
    fn not_due_before_cadence() {
        let mut s = WatchdogScheduler::new(5, 0);
        assert_eq!(s.on_tick(5 * MINUTE_NS - 1, false), DueDecision::NotDue);
        // Elapsed zero (now == start) is never due.
        assert_eq!(s.on_tick(0, false), DueDecision::NotDue);
    }

    #[test]
    fn due_at_cadence_and_resets() {
        let mut s = WatchdogScheduler::new(5, 0);
        assert_eq!(s.on_tick(5 * MINUTE_NS, false), DueDecision::Due);
        // The counter reset: one second after the fire is NOT due.
        assert_eq!(
            s.on_tick(5 * MINUTE_NS + 1_000_000_000, false),
            DueDecision::NotDue
        );
        // The next due is a full cadence after the fire (10 min).
        assert_eq!(s.on_tick(10 * MINUTE_NS, false), DueDecision::Due);
    }

    #[test]
    fn deferred_when_cycle_running_then_fires_on_free() {
        let mut s = WatchdogScheduler::new(5, 0);
        // Due by time but a cycle is in flight — defer (NO reset).
        assert_eq!(s.on_tick(5 * MINUTE_NS, true), DueDecision::Deferred);
        // Still running — still deferred (the elapsed keeps growing;
        // the owed firing is never lost).
        assert_eq!(s.on_tick(6 * MINUTE_NS, true), DueDecision::Deferred);
        // The cycle freed — it fires now (the counter resets to 6min).
        assert_eq!(s.on_tick(6 * MINUTE_NS, false), DueDecision::Due);
        // The next due is a cadence after 6min = 11min.
        assert_eq!(s.on_tick(11 * MINUTE_NS, false), DueDecision::Due);
    }

    #[test]
    fn rearm_resets_the_clock() {
        let mut s = WatchdogScheduler::new(5, 0);
        assert_eq!(s.on_tick(5 * MINUTE_NS, false), DueDecision::Due);
        // Re-arm at 6min (a cadence change / a manual cycle): the
        // next due is 5min after 6min = 11min, NOT 10min.
        s.rearm(6 * MINUTE_NS);
        assert_eq!(s.on_tick(10 * MINUTE_NS, false), DueDecision::NotDue);
        assert_eq!(s.on_tick(11 * MINUTE_NS, false), DueDecision::Due);
    }

    #[test]
    fn elapsed_counter_is_derived_and_start_relative() {
        // The derived minute counter floors the elapsed nanoseconds.
        let s = WatchdogScheduler::new(15, 0);
        assert_eq!(s.elapsed_minutes(0), 0);
        assert_eq!(s.elapsed_minutes(7 * MINUTE_NS), 7);
        assert_eq!(s.elapsed_minutes(7 * MINUTE_NS + 59 * 1_000_000_000), 7);
        assert_eq!(s.elapsed_minutes(8 * MINUTE_NS), 8);
        // The clock is start-relative.
        let start = 1_000 * MINUTE_NS;
        let mut s2 = WatchdogScheduler::new(5, start);
        assert_eq!(s2.elapsed_ns(start), 0);
        assert_eq!(s2.elapsed_ns(start + 3 * MINUTE_NS), 3 * MINUTE_NS);
        assert_eq!(s2.on_tick(start + 5 * MINUTE_NS, false), DueDecision::Due);
        // A backwards clock reads as zero elapsed (never wraps).
        let mut s3 = WatchdogScheduler::new(5, 100);
        assert_eq!(s3.elapsed_ns(50), 0);
        assert_eq!(s3.on_tick(50, false), DueDecision::NotDue);
    }

    // ===== the lock integration (the injected fact mirrors is_held) =====

    #[test]
    fn cycle_running_fact_mirrors_the_lock() {
        let lock = ProbeCycleLock::default();
        // Lock free — the owed firing fires.
        assert!(!lock.is_held());
        let mut s = WatchdogScheduler::new(5, 0);
        assert_eq!(s.on_tick(5 * MINUTE_NS, lock.is_held()), DueDecision::Due);
        // A manual cycle takes the lock — a fresh scheduler DEFERS.
        assert!(lock.try_acquire());
        let mut s2 = WatchdogScheduler::new(5, 0);
        assert_eq!(
            s2.on_tick(5 * MINUTE_NS, lock.is_held()),
            DueDecision::Deferred
        );
        // The manual cycle releases — the owed firing fires.
        lock.release();
        assert_eq!(s2.on_tick(5 * MINUTE_NS, lock.is_held()), DueDecision::Due);
    }

    // ===== the tick pipeline composition (observation → verdict → streak) =====

    #[test]
    fn tick_pipeline_healthy_resets_the_streak() {
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let degraded = vec![record(
            ProbeTarget::YouTube,
            ProbeKind::Https,
            ProbeStatus::Degraded,
        )];
        let healthy = vec![
            record(
                ProbeTarget::YouTube,
                ProbeKind::Https,
                ProbeStatus::Operational,
            ),
            record(
                ProbeTarget::DiscordGateway,
                ProbeKind::Https,
                ProbeStatus::Operational,
            ),
        ];
        assert_eq!(tick_pipeline(&mut streak, &degraded), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 1);
        // A clean tick resets the streak (parity: a recovered present).
        assert_eq!(tick_pipeline(&mut streak, &healthy), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 0);
    }

    #[test]
    fn tick_pipeline_escalates_at_threshold() {
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let blocked = vec![record(
            ProbeTarget::YouTube,
            ProbeKind::Https,
            ProbeStatus::Blocked,
        )];
        // The threshold is 2 consecutive degradations (parity
        // `ESCALATION_STREAK_THRESHOLD`): the FIRST tick grows the
        // streak and continues.
        assert_eq!(tick_pipeline(&mut streak, &blocked), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 1);
        // The SECOND degraded tick fires the escalation.
        assert_eq!(tick_pipeline(&mut streak, &blocked), StreakStep::Escalate);
        assert_eq!(streak.consecutive(), 0, "the streak resets after escalate");
    }

    #[test]
    fn tick_pipeline_indeterminate_skips() {
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let degraded = vec![record(
            ProbeTarget::YouTube,
            ProbeKind::Https,
            ProbeStatus::Degraded,
        )];
        let checking = vec![record(
            ProbeTarget::YouTube,
            ProbeKind::Https,
            ProbeStatus::Checking,
        )];
        assert_eq!(tick_pipeline(&mut streak, &degraded), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 1);
        // A mid-flight report proves nothing — skip (neither grows
        // nor resets; parity «skipped, not counted»).
        assert_eq!(tick_pipeline(&mut streak, &checking), StreakStep::Skipped);
        assert_eq!(streak.consecutive(), 1);
    }

    #[test]
    fn tick_pipeline_voice_never_decides() {
        // D8: the DiscordVoice artifact never decides — a degraded
        // voice record alone classifies Healthy through the pipeline.
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let voice = vec![record(
            ProbeTarget::DiscordVoice,
            ProbeKind::Https,
            ProbeStatus::Degraded,
        )];
        // Build a streak of 1 with a counting target first.
        let degraded = vec![record(
            ProbeTarget::YouTube,
            ProbeKind::Https,
            ProbeStatus::Degraded,
        )];
        assert_eq!(tick_pipeline(&mut streak, &degraded), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 1);
        // The voice-only tick is Healthy (voice excluded) — resets.
        assert_eq!(tick_pipeline(&mut streak, &voice), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 0);
    }

    #[test]
    fn tick_pipeline_quic_never_degrades() {
        // D7: a QUIC/UDP record never gives a degradation proof.
        let mut streak = EscalationStreak::new(Some("s1".to_owned()));
        let quic = vec![record(
            ProbeTarget::YouTube,
            ProbeKind::Quic,
            ProbeStatus::Blocked,
        )];
        assert_eq!(tick_pipeline(&mut streak, &quic), StreakStep::Continue);
        assert_eq!(streak.consecutive(), 0, "QUIC never counts → Healthy");
    }
}
