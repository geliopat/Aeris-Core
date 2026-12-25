//! Retry backoff for provider refresh (stage 8, sub-item 4).
//!
//! # Reference parity
//!
//! Mirrors Mihomo `component/slowdown.Backoff` (derived from
//! jpillora/backoff v1.0.0 — see the reference source header) as
//! configured by `resource.NewFetcher`: `Factor=2`, `Jitter=false`,
//! `Min=min(10s, interval)`, `Max=interval`. The fetcher never calls
//! `Duration()`; it drives `AddAttempt`/`Attempt`/`ForAttempt` directly
//! (failed refreshes shorten the next wait; success resets the counter).
//!
//! # Divergence (documented)
//!
//! `Jitter` is not implemented: the reference fetcher always sets it to
//! `false`, and the jitter path would require a randomness dependency
//! the reference itself never activates here. The reference uses
//! `math.Pow`; for `Factor=2` and integral attempts `f64::powf` is exact
//! (powers of two), so the arithmetic matches bit-for-bit.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Parity: `maxInt64 = float64(math.MaxInt64 - 512)` — the float64
/// ceiling beyond which the reference clamps to `Max`.
const MAX_INT64: f64 = (i64::MAX - 512) as f64;

/// Exponential backoff counter, parity `slowdown.Backoff` (no-jitter).
#[derive(Debug)]
pub struct Backoff {
    factor: f64,
    min: Duration,
    max: Duration,
    attempt: AtomicU64,
}

impl Backoff {
    /// New backoff with the reference constructor's shape; `factor <= 0`
    /// and non-positive bounds fall back to the reference defaults
    /// inside [`Backoff::for_attempt`] (parity).
    pub fn new(factor: f64, min: Duration, max: Duration) -> Self {
        Self {
            factor,
            min,
            max,
            attempt: AtomicU64::new(0),
        }
    }

    /// Parity: `Fetcher` wiring — `Min=min(10s, interval)`, `Max=interval`,
    /// `Factor=2`, no jitter.
    pub fn for_interval(interval: Duration) -> Self {
        let min = Duration::from_secs(10).min(interval);
        Self::new(2.0, min, interval)
    }

    /// Parity: `ForAttempt` — `Min * Factor^attempt`, defaults for
    /// non-positive fields, `Min>=Max` short-circuit, overflow clamps to
    /// `Max`, result clamped to `[Min, Max]`. `attempt` is zero-based
    /// (first failure waits `Min`).
    pub fn for_attempt(&self, attempt: f64) -> Duration {
        // Zero-values are nonsensical, so the reference applies defaults.
        let min = if self.min <= Duration::ZERO {
            Duration::from_millis(100)
        } else {
            self.min
        };
        let max = if self.max <= Duration::ZERO {
            Duration::from_secs(10)
        } else {
            self.max
        };
        if min >= max {
            // Short-circuit.
            return max;
        }
        let factor = if self.factor <= 0.0 { 2.0 } else { self.factor };
        let min_nanos = min.as_secs_f64() * 1e9;
        let durf = min_nanos * factor.powf(attempt);
        // Ensure float64 won't overflow int64 (reference: maxInt64 guard).
        if durf > MAX_INT64 {
            return max;
        }
        // Parity: time.Duration(durf) truncates toward zero; durf >= 0.
        let dur = Duration::from_nanos(durf as u64);
        if dur < min {
            min
        } else if dur > max {
            max
        } else {
            dur
        }
    }

    /// Parity: `Duration` — returns `ForAttempt` for the counter value
    /// *before* incrementing it (reference: `ForAttempt(Add(1)-1)`).
    pub fn duration(&self) -> Duration {
        let previous = self.attempt.fetch_add(1, Ordering::SeqCst);
        self.for_attempt(previous as f64)
    }

    /// Parity: `Reset` — restart the attempt counter at zero.
    pub fn reset(&self) {
        self.attempt.store(0, Ordering::SeqCst);
    }

    /// Parity: `Attempt` — the current attempt counter as float64.
    pub fn attempt(&self) -> f64 {
        self.attempt.load(Ordering::SeqCst) as f64
    }

    /// Parity: `AddAttempt` — increment the attempt counter by one.
    pub fn add_attempt(&self) {
        self.attempt.fetch_add(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubling_within_bounds() {
        // Fetcher wiring for interval=300s: Min=10s, Max=300s, Factor=2.
        let backoff = Backoff::for_interval(Duration::from_secs(300));
        assert_eq!(backoff.for_attempt(0.0), Duration::from_secs(10));
        assert_eq!(backoff.for_attempt(1.0), Duration::from_secs(20));
        assert_eq!(backoff.for_attempt(2.0), Duration::from_secs(40));
        assert_eq!(backoff.for_attempt(3.0), Duration::from_secs(80));
        assert_eq!(backoff.for_attempt(4.0), Duration::from_secs(160));
        // 320s exceeds Max=300s → clamp.
        assert_eq!(backoff.for_attempt(5.0), Duration::from_secs(300));
        assert_eq!(backoff.for_attempt(50.0), Duration::from_secs(300));
    }

    #[test]
    fn interval_below_ten_seconds_uses_interval_as_min() {
        // min(10s, 5s) = 5s, Max=5s → Min>=Max short-circuit returns Max.
        let backoff = Backoff::for_interval(Duration::from_secs(5));
        assert_eq!(backoff.for_attempt(0.0), Duration::from_secs(5));
        assert_eq!(backoff.for_attempt(3.0), Duration::from_secs(5));
    }

    #[test]
    fn zero_bounds_apply_reference_defaults() {
        // Min<=0 → 100ms, Max<=0 → 10s (reference defaults).
        let backoff = Backoff::new(2.0, Duration::ZERO, Duration::ZERO);
        assert_eq!(backoff.for_attempt(0.0), Duration::from_millis(100));
        assert_eq!(backoff.for_attempt(1.0), Duration::from_millis(200));
        assert_eq!(backoff.for_attempt(7.0), Duration::from_secs(10)); // 12.8s clamped
        // Negative factor falls back to 2.
        let backoff = Backoff::new(-1.0, Duration::from_millis(100), Duration::from_secs(10));
        assert_eq!(backoff.for_attempt(2.0), Duration::from_millis(400));
    }

    #[test]
    fn overflow_clamps_to_max() {
        // 100ms * 2^64 ns exceeds the float64 int64 ceiling → Max.
        let backoff = Backoff::new(2.0, Duration::from_millis(100), Duration::from_secs(60));
        assert_eq!(backoff.for_attempt(64.0), Duration::from_secs(60));
        assert_eq!(backoff.for_attempt(1000.0), Duration::from_secs(60));
    }

    #[test]
    fn attempt_counter_semantics() {
        let backoff = Backoff::new(2.0, Duration::from_secs(1), Duration::from_secs(8));
        assert_eq!(backoff.attempt(), 0.0);
        backoff.add_attempt();
        backoff.add_attempt();
        assert_eq!(backoff.attempt(), 2.0);
        assert_eq!(
            backoff.for_attempt(backoff.attempt()),
            Duration::from_secs(4)
        );
        // duration() returns ForAttempt(old) then increments (parity).
        assert_eq!(backoff.duration(), Duration::from_secs(4));
        assert_eq!(backoff.attempt(), 3.0);
        backoff.reset();
        assert_eq!(backoff.attempt(), 0.0);
        assert_eq!(backoff.duration(), Duration::from_secs(1));
    }

    #[test]
    fn truncation_matches_duration_int64() {
        // 1500ns-scale values truncate like time.Duration(float64).
        let backoff = Backoff::new(
            2.0,
            Duration::from_nanos(1_500_000_000),
            Duration::from_secs(100),
        );
        assert_eq!(
            backoff.for_attempt(0.0),
            Duration::from_nanos(1_500_000_000)
        );
        assert_eq!(
            backoff.for_attempt(1.0),
            Duration::from_nanos(3_000_000_000)
        );
    }

    #[test]
    fn decay_factor_clamps_up_to_min() {
        // A decay factor (< 1) makes the raw duration fall below Min; the
        // parity clamp raises it back to Min (the `dur < min` arm).
        let backoff = Backoff::new(0.5, Duration::from_secs(1), Duration::from_secs(10));
        assert_eq!(backoff.for_attempt(1.0), Duration::from_secs(1)); // 0.5s < Min
        assert_eq!(backoff.for_attempt(2.0), Duration::from_secs(1)); // 0.25s < Min
        // The clamp never exceeds Max either.
        let backoff = Backoff::new(0.5, Duration::ZERO, Duration::ZERO);
        assert_eq!(backoff.for_attempt(1.0), Duration::from_millis(100));
    }
}
