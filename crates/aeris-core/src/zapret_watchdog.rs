//! ZAPRET watchdog scheduling bridge (AUD-T5-13 — [D-75](../../docs/DECISIONS.md)).
//!
//! # Placement (why here, in the core)
//!
//! The escalation module draws the layer line (escalation.rs:61-72):
//! the CRATE gives pure decision primitives over snapshots; the core
//! bridge maps real engine/UI state and OWNS the async scheduling
//! (the worker thread that runs the headless cycle).
//! [`ZapretWatchdog`] is that core-bridge scheduling concern in its
//! synchronous seam: the cadence comes from the applied settings
//! (`zapret.cadence-minutes` — D-55 правка), the due decision rides
//! [`aeris_dpi::watchdog::WatchdogScheduler`] (a pure state machine —
//! the scheduler owns NO independent timer), and the cycle lock is
//! SHARED with the manual cycle (escalation fact 8 — whoever acquires
//! first works).
//!
//! The async EXECUTION of a cycle stays the composition's concern
//! (10g-4в / service-API stage): on [`aeris_dpi::watchdog::
//! DueDecision::Due`] the composition dispatches the worker (OUTSIDE
//! the tick grid — a probe takes seconds, the grid ticks every
//! ~100 ms; watchdog.rs «Grid independence») that runs
//! [`crate::zapret_lifecycle::run_escalation_cycle`] over the SAME
//! lock. The apply stays explicit (D4 — «применение результата
//! вручную по умолчанию», ARCHITECTURE:81): the cycle DECIDES; the
//! composition executes or restores.
//!
//! # Activation (DEFAULTS:31-32 сохранены)
//!
//! «Ручной выбор по умолчанию; наблюдение/авто — опционально»
//! (DEFAULTS:32; ARCHITECTURE:81). The cadence field CONFIGURES the
//! schedule; it does NOT activate anything. The observation/auto
//! opt-in surface (UI/API operation) rides the service/API stage —
//! until then the bridge is inert: the composition simply does not
//! drive [`on_tick`](ZapretWatchdog::on_tick). No parameter is
//! invented (AGENTS §2): the approved surface is exactly
//! `zapret.cadence-minutes` (журнал 02.01.2027, п.12).
//!
//! # Staging status (AUD-T5-13 — после проводки каденса)
//!
//! Каденс-схема УТВЕРЖДЕНА (владелец 02.01.2027 — D-75) и
//! консумируется ЗДЕСЬ (мост строится из применённых настроек).
//! ОСТАТОК живого цикла (задокументирован, НЕ мёртвая ветвь —
//! активационная поверхность): (1) opt-in наблюдение/авто —
//! UI/API-операция (стадия сервиса/API); (2) корпус кандидатов
//! автоподбора — T5-06 (этапы 14–15); (3) диспетч воркера в живой
//! композиции — тот же остаток. До них [`on_tick`]
//! ([`ZapretWatchdog::on_tick`]) драйвится только композицией/тестами
//! с инъецированными входами (D-54).

use std::sync::Arc;

use aeris_dpi::escalation::ProbeCycleLock;
use aeris_dpi::watchdog::{DueDecision, WatchdogScheduler};

use crate::zapret_outbound::ZapretSettings;

// ---------------------------------------------------------------------------
// the scheduling bridge
// ---------------------------------------------------------------------------

/// The watchdog scheduling bridge (AUD-T5-13 — D-75): the core-
/// bridge seam between the applied settings (the cadence), the pure
/// due-decision machine ([`WatchdogScheduler`]) and the shared cycle
/// lock ([`ProbeCycleLock`]).
///
/// The bridge is SYNCHRONOUS and PURE over its injected clock: every
/// tick supplies the monotonic instant `now_ns`; the composition
/// supplies the driver (the tick grid or the standalone composition —
/// watchdog.rs «Grid independence»). On [`DueDecision::Due`] the
/// lock was FREE at the decision instant — the composition dispatches
/// the worker through [`run_escalation_cycle`](crate::zapret_lifecycle::run_escalation_cycle)
/// over [`lock`](ZapretWatchdog::lock) (a manual cycle that wins the
/// race reads `Locked` — an honest retreat, escalation fact 8).
#[derive(Clone, Debug)]
pub struct ZapretWatchdog {
    /// The pure due-decision machine (the cadence rides it — clamped
    /// to the parity bounds 5..=120).
    scheduler: WatchdogScheduler,
    /// The cycle lock SHARED with the manual cycle (the composition
    /// hands the SAME handle to the worker dispatch — fact 8).
    lock: Arc<ProbeCycleLock>,
}

impl ZapretWatchdog {
    /// The bridge over the applied settings: the cadence is consumed
    /// HERE (`settings.cadence_minutes` — the semantic layer already
    /// clamped it; [`WatchdogScheduler::new`] mirrors the parity
    /// bounds defensively); the clock starts at `start_ns`; the lock
    /// is fresh (the composition shares it afterwards).
    #[must_use]
    pub fn from_settings(settings: &ZapretSettings, start_ns: u64) -> Self {
        Self {
            scheduler: WatchdogScheduler::new(settings.cadence_minutes, start_ns),
            lock: Arc::new(ProbeCycleLock::default()),
        }
    }

    /// The bridge over an injected scheduler + lock (the composition
    /// supplies a pre-armed schedule — a manual cycle / a strategy
    /// swap re-arms; the tests inject the facts, D-54).
    #[must_use]
    pub fn with_parts(scheduler: WatchdogScheduler, lock: Arc<ProbeCycleLock>) -> Self {
        Self { scheduler, lock }
    }

    /// The effective (clamped) cadence in minutes (5..=120 — parity
    /// bounds).
    #[must_use]
    pub fn cadence_minutes(&self) -> u64 {
        self.scheduler.cadence_minutes()
    }

    /// The shared cycle lock (the manual cycle and the watchdog ride
    /// the SAME handle — escalation fact 8; the composition clones
    /// the `Arc` into the worker dispatch).
    #[must_use]
    pub fn lock(&self) -> &Arc<ProbeCycleLock> {
        &self.lock
    }

    /// Advance one tick: the due decision over the injected `now_ns`
    /// and the shared-lock fact (`is_held`). The scheduler owns NO
    /// independent timer — the minute-scale progress is derived from
    /// the caller's clock stream (watchdog.rs «Cadence parity»).
    pub fn on_tick(&mut self, now_ns: u64) -> DueDecision {
        self.scheduler.on_tick(now_ns, self.lock.is_held())
    }

    /// Re-arm the clock (a manual cycle / a strategy swap resets the
    /// schedule — parity `EscalationStreak::note_rearm`): the next
    /// cycle is due a full cadence after `now_ns`.
    pub fn rearm(&mut self, now_ns: u64) {
        self.scheduler.rearm(now_ns);
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE_NS: u64 = 60 * 1_000_000_000;

    /// The settings over the explicit cadence (the semantic-layer
    /// shape the bridge consumes).
    fn settings(cadence_minutes: u64) -> ZapretSettings {
        ZapretSettings {
            cadence_minutes,
            ..Default::default()
        }
    }

    #[test]
    fn from_settings_consumes_the_parity_default() {
        // The cadence field is NOT dead: the bridge consumes it. The
        // default settings carry the parity 15 (useWatchdog.ts).
        let bridge = ZapretWatchdog::from_settings(&ZapretSettings::default(), 0);
        assert_eq!(bridge.cadence_minutes(), 15);
    }

    #[test]
    fn from_settings_consumes_the_configured_cadence() {
        let bridge = ZapretWatchdog::from_settings(&settings(30), 0);
        assert_eq!(bridge.cadence_minutes(), 30);
        // The parity bounds ride the scheduler defensively (the
        // semantic layer clamps already — a raw out-of-bounds value
        // still clamps, never wraps).
        assert_eq!(
            ZapretWatchdog::from_settings(&settings(0), 0).cadence_minutes(),
            5
        );
        assert_eq!(
            ZapretWatchdog::from_settings(&settings(200), 0).cadence_minutes(),
            120
        );
    }

    #[test]
    fn tick_decision_rides_the_cadence_and_the_shared_lock() {
        let mut bridge = ZapretWatchdog::from_settings(&settings(5), 0);
        // Not due before the cadence.
        assert_eq!(bridge.on_tick(5 * MINUTE_NS - 1), DueDecision::NotDue);
        // Due at the cadence (the lock free).
        assert_eq!(bridge.on_tick(5 * MINUTE_NS), DueDecision::Due);
        // The counter reset: one second after the fire is NOT due.
        assert_eq!(
            bridge.on_tick(5 * MINUTE_NS + 1_000_000_000),
            DueDecision::NotDue
        );

        // A manual cycle holds the SHARED lock — the owed firing
        // DEFERS (fact 8: whoever acquires first works). The armed
        // scheduler SHARES the bridge lock (a fresh bridge carries a
        // fresh lock — the sharing is the composition's).
        assert!(bridge.lock().try_acquire());
        let mut armed =
            ZapretWatchdog::with_parts(WatchdogScheduler::new(5, 0), Arc::clone(bridge.lock()));
        assert_eq!(armed.on_tick(5 * MINUTE_NS), DueDecision::Deferred);
        // The manual cycle releases — the owed firing fires.
        bridge.lock().release();
        assert_eq!(armed.on_tick(5 * MINUTE_NS), DueDecision::Due);
    }

    #[test]
    fn the_lock_handle_is_shared_with_the_worker_dispatch() {
        // The composition clones the Arc into the worker dispatch —
        // the clone sees the SAME lock (fact 8).
        let bridge = ZapretWatchdog::from_settings(&ZapretSettings::default(), 0);
        let dispatch_handle = Arc::clone(bridge.lock());
        assert!(dispatch_handle.try_acquire());
        // The bridge reads the held fact through its own handle.
        let mut view =
            ZapretWatchdog::with_parts(WatchdogScheduler::new(5, 0), Arc::clone(&dispatch_handle));
        assert_eq!(view.on_tick(5 * MINUTE_NS), DueDecision::Deferred);
        dispatch_handle.release();
        assert_eq!(view.on_tick(5 * MINUTE_NS), DueDecision::Due);
    }

    #[test]
    fn rearm_restarts_the_schedule() {
        let mut bridge = ZapretWatchdog::from_settings(&settings(5), 0);
        assert_eq!(bridge.on_tick(5 * MINUTE_NS), DueDecision::Due);
        // A manual cycle re-arms at 6min: the next due is 11min.
        bridge.rearm(6 * MINUTE_NS);
        assert_eq!(bridge.on_tick(10 * MINUTE_NS), DueDecision::NotDue);
        assert_eq!(bridge.on_tick(11 * MINUTE_NS), DueDecision::Due);
    }
}
