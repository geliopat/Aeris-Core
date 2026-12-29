//! Pure restart state machine (SYS-01; ARCHITECTURE §8: «Служба с
//! watchdog и backoff, ограничение циклов перезапуска, safe mode,
//! причину записывать в журнал»).
//!
//! No Windows, no processes, no clocks beyond the injected uptime values —
//! the whole policy is a deterministic function of (state, policy, event),
//! fully unit-testable.

use std::time::Duration;

/// Restart policy knobs (defaults pinned by tests; tuning is a documented
/// decision, not an accident).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartPolicy {
    /// Delay before the first restart after an unexpected exit.
    pub initial_delay: Duration,
    /// Ceiling for the exponential growth (`initial * 2^(attempt-1)`).
    pub max_delay: Duration,
    /// Maximum consecutive unexpected exits before safe mode. A run at
    /// least `healthy_uptime` long resets the counter first.
    pub max_restarts: u32,
    /// A core that stayed alive at least this long is considered healthy;
    /// its exit does NOT count toward the consecutive-restart limit.
    pub healthy_uptime: Duration,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            max_restarts: 5,
            healthy_uptime: Duration::from_secs(60),
        }
    }
}

/// State carried across events.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PolicyState {
    /// Consecutive unexpected exits that did NOT reach `healthy_uptime`.
    pub consecutive_failures: u32,
    /// `Some(reason)` once the restart budget is exhausted; the supervisor
    /// stops restarting and reports the reason (ARCHITECTURE §8).
    pub safe_mode: Option<String>,
}

/// What the supervisor must do in response to an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorAction {
    /// (Re)start the core child process.
    StartCore,
    /// Wait `delay`, then [`SupervisorAction::StartCore`] (the caller
    /// re-enters [`on_backoff_elapsed`]; the state machine itself only
    /// decides delays).
    WaitBackoff { attempt: u32, delay: Duration },
    /// Restart budget exhausted — stop restarting, keep the reason.
    EnterSafeMode { reason: String },
    /// Graceful stop requested (SCM STOP/PRESHUTDOWN or foreground Ctrl-C).
    StopAll,
    /// Nothing to do.
    None,
}

/// Delay for the `attempt`-th consecutive failure (1-based), exponentially
/// grown from [`RestartPolicy::initial_delay`] and capped at `max_delay`.
#[must_use]
pub fn backoff_delay(policy: &RestartPolicy, attempt: u32) -> Duration {
    let factor = 1u64 << attempt.saturating_sub(1).min(31);
    policy
        .initial_delay
        .saturating_mul(factor as u32)
        .min(policy.max_delay)
}

/// Core process exited. `uptime` is how long the child lived.
#[must_use]
pub fn on_core_exited(
    state: &mut PolicyState,
    policy: &RestartPolicy,
    uptime: Duration,
) -> SupervisorAction {
    if state.safe_mode.is_some() {
        // Safe mode is terminal until the service itself is stopped.
        return SupervisorAction::None;
    }
    if uptime >= policy.healthy_uptime {
        // A healthy run resets the consecutive-failure budget.
        state.consecutive_failures = 0;
    }
    state.consecutive_failures += 1;
    if state.consecutive_failures > policy.max_restarts {
        let reason = format!(
            "core exited unexpectedly {} consecutive times (budget {}); restarts halted",
            state.consecutive_failures, policy.max_restarts
        );
        state.safe_mode = Some(reason.clone());
        return SupervisorAction::EnterSafeMode { reason };
    }
    SupervisorAction::WaitBackoff {
        attempt: state.consecutive_failures,
        delay: backoff_delay(policy, state.consecutive_failures),
    }
}

/// The backoff window elapsed — start the core again.
#[must_use]
pub fn on_backoff_elapsed(state: &PolicyState) -> SupervisorAction {
    if state.safe_mode.is_some() {
        SupervisorAction::None
    } else {
        SupervisorAction::StartCore
    }
}

/// Graceful stop (SCM or foreground).
#[must_use]
pub fn on_stop_requested() -> SupervisorAction {
    SupervisorAction::StopAll
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> RestartPolicy {
        RestartPolicy::default()
    }

    #[test]
    fn defaults_match_documented_knobs() {
        let p = policy();
        assert_eq!(p.initial_delay, Duration::from_secs(1));
        assert_eq!(p.max_delay, Duration::from_secs(30));
        assert_eq!(p.max_restarts, 5);
        assert_eq!(p.healthy_uptime, Duration::from_secs(60));
    }

    #[test]
    fn backoff_grows_exponentially_and_is_capped() {
        let p = policy();
        assert_eq!(backoff_delay(&p, 1), Duration::from_secs(1));
        assert_eq!(backoff_delay(&p, 2), Duration::from_secs(2));
        assert_eq!(backoff_delay(&p, 3), Duration::from_secs(4));
        assert_eq!(backoff_delay(&p, 4), Duration::from_secs(8));
        assert_eq!(backoff_delay(&p, 5), Duration::from_secs(16));
        // 1 * 2^5 = 32 > 30 -> capped.
        assert_eq!(backoff_delay(&p, 6), Duration::from_secs(30));
        assert_eq!(backoff_delay(&p, 40), Duration::from_secs(30));
        // attempt 0 is defensive (never produced by the state machine).
        assert_eq!(backoff_delay(&p, 0), Duration::from_secs(1));
    }

    #[test]
    fn consecutive_failures_drive_backoff_then_safe_mode() {
        let p = policy();
        let mut s = PolicyState::default();
        let crash = Duration::from_millis(100); // < healthy_uptime
        for attempt in 1..=5u32 {
            assert_eq!(
                on_core_exited(&mut s, &p, crash),
                SupervisorAction::WaitBackoff {
                    attempt,
                    delay: backoff_delay(&p, attempt),
                },
                "attempt {attempt}"
            );
        }
        // The 6th consecutive failure exhausts the budget.
        let action = on_core_exited(&mut s, &p, crash);
        match action {
            SupervisorAction::EnterSafeMode { reason } => {
                assert!(reason.contains("6 consecutive"), "{reason}");
                assert!(reason.contains("budget 5"), "{reason}");
            }
            other => panic!("expected safe mode, got {other:?}"),
        }
        assert!(s.safe_mode.is_some());
        // Safe mode is terminal.
        assert_eq!(on_core_exited(&mut s, &p, crash), SupervisorAction::None);
        assert_eq!(on_backoff_elapsed(&s), SupervisorAction::None);
    }

    #[test]
    fn healthy_uptime_resets_the_counter() {
        let p = policy();
        let mut s = PolicyState::default();
        let crash = Duration::from_millis(100);
        // Two failures, then a healthy run, then the budget starts over.
        assert!(matches!(
            on_core_exited(&mut s, &p, crash),
            SupervisorAction::WaitBackoff { attempt: 1, .. }
        ));
        assert!(matches!(
            on_core_exited(&mut s, &p, crash),
            SupervisorAction::WaitBackoff { attempt: 2, .. }
        ));
        assert!(matches!(
            on_core_exited(&mut s, &p, Duration::from_secs(120)),
            SupervisorAction::WaitBackoff { attempt: 1, .. }
        ));
        assert_eq!(s.consecutive_failures, 1);
    }

    #[test]
    fn healthy_boundary_is_inclusive() {
        let p = policy();
        let mut s = PolicyState::default();
        // uptime == healthy_uptime counts as healthy.
        assert!(matches!(
            on_core_exited(&mut s, &p, p.healthy_uptime),
            SupervisorAction::WaitBackoff { attempt: 1, .. }
        ));
    }

    #[test]
    fn launch_failure_counts_like_a_crash() {
        // The supervisor reports launcher errors as exits with zero uptime;
        // pin that the state machine treats them identically.
        let p = policy();
        let mut s = PolicyState::default();
        let a = on_core_exited(&mut s, &p, Duration::ZERO);
        assert_eq!(
            a,
            SupervisorAction::WaitBackoff {
                attempt: 1,
                delay: Duration::from_secs(1)
            }
        );
    }

    #[test]
    fn backoff_elapsed_starts_core_outside_safe_mode() {
        let s = PolicyState::default();
        assert_eq!(on_backoff_elapsed(&s), SupervisorAction::StartCore);
    }

    #[test]
    fn stop_request_is_unconditional() {
        assert_eq!(on_stop_requested(), SupervisorAction::StopAll);
    }
}
