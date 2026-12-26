//! Global clock offset store — parity mihomo `ntp/time.go` (28 lines):
//! an `atomic.Int64` nanosecond offset; `Now() = time.Now() + offset`.
//!
//! Consumers (`VMess` auth timestamp, `REALITY` session-ID timestamp) call
//! [`now_unix`] instead of the bare system clock. With the default zero
//! offset the result is identical to the system clock, so behaviour without
//! a running NTP service is unchanged (mihomo parity: `ntp.Now` is wired
//! everywhere, the offset defaults to 0).

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sntp::NTP_EPOCH_TO_UNIX_SECS;

/// The global offset in nanoseconds (mihomo `_offset`).
static OFFSET_NANOS: AtomicI64 = AtomicI64::new(0);

/// Nanoseconds per second.
const NANOS_PER_SEC: i128 = 1_000_000_000;

/// Set the global offset (mihomo `SetOffset`).
pub fn set_offset(nanos: i64) {
    OFFSET_NANOS.store(nanos, Ordering::Relaxed);
}

/// Read the global offset in nanoseconds (mihomo `GetOffset`).
#[must_use]
pub fn get_offset_nanos() -> i64 {
    OFFSET_NANOS.load(Ordering::Relaxed)
}

/// Current Unix time in seconds with the global offset applied
/// (mihomo `ntp.Now().Unix()`): floor division — parity with Go
/// `time.Time.Unix()` for pre-epoch values too.
#[must_use]
pub fn now_unix() -> i64 {
    // checked math: system nanos (u128) + offset (i64) cannot realistically
    // overflow i128; the final cast to i64 is saturating-by-construction
    // for any real timestamp (|t| < 2^63 ns ≈ ±292 years from epoch).
    let nanos = system_nanos_with_offset();
    let secs = nanos.div_euclid(NANOS_PER_SEC); // floor — Go `.Unix()` parity
    // i128 → i64: real timestamps fit; the clamp keeps the function total.
    i64::try_from(secs).unwrap_or(if secs < 0 { i64::MIN } else { i64::MAX })
}

/// System wall time in nanoseconds since the Unix epoch WITHOUT the global
/// offset (parity: the SNTP exchange bookkeeping uses the bare system
/// clock — the reference records `time.Now()`, never `ntp.Now`). Using the
/// offset-adjusted clock here would make every re-sync compute
/// `δ − Δ_stale` instead of the absolute `δ`.
#[must_use]
pub(crate) fn system_unix_nanos() -> i128 {
    let system = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i128::try_from(system.as_nanos()).unwrap_or(i128::MAX)
}

/// System nanos since the Unix epoch + the global offset. The u128→i128
/// conversion is total-by-construction: nanos since 1970 fit `i128` for any
/// realistic `SystemTime`; the saturating path keeps the function total.
fn system_nanos_with_offset() -> i128 {
    let system = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let nanos = i128::try_from(system.as_nanos()).unwrap_or(i128::MAX);
    nanos + i128::from(get_offset_nanos())
}

/// Seconds between the NTP epoch and the Unix epoch, re-exported for the
/// service tests that build synthetic server responses.
#[doc(hidden)]
#[must_use]
pub const fn ntp_epoch_to_unix_secs() -> i64 {
    NTP_EPOCH_TO_UNIX_SECS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serializes the tests that touch the process-global offset store.
    /// `cargo test` runs tests in parallel threads inside one binary; an
    /// interleaved `set_offset` (e.g. the zero-reset of a sibling test)
    /// clobbers a critical section below — CI regression 26.12 (run
    /// 51924847334: `offset_shifts_floor` observed a zeroed offset
    /// between its two readings). Same pattern as the `SERIAL` guards in
    /// `tests/service_loop.rs` and
    /// `aeris-connect/tests/vmess_ntp_interop.rs`.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// Locks the offset store for the duration of one test. Poison is
    /// tolerated: a single panicking test must not cascade-fail siblings.
    fn lock_offset() -> std::sync::MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Zero offset: `now_unix()` tracks the system clock.
    #[test]
    fn zero_offset_tracks_system() {
        let _guard = lock_offset();
        set_offset(0);
        let a = now_unix();
        let b = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system time")
                .as_secs(),
        )
        .unwrap_or(i64::MAX);
        // Same second in virtually all runs; allow ±1 s boundary jitter.
        assert!((a - b).abs() <= 1, "a={a} b={b}");
    }

    /// Positive offset shifts forward; negative shifts back (floor parity:
    /// a negative offset crossing a second boundary floors, never rounds).
    #[test]
    fn offset_shifts_floor() {
        let _guard = lock_offset();
        set_offset(90 * 1_000_000_000); // +90 s
        let shifted = now_unix();
        set_offset(-90 * 1_000_000_000); // -90 s
        let back = now_unix();
        set_offset(0);
        // floor(t1+90) - floor(t2-90) = 180 + (floor(t1) - floor(t2)); the
        // two adjacent readings share a system second except when the pair
        // straddles a second boundary (then -1; a wall-clock adjustment
        // could add +1). Hence 179..=181, exact 180 the common case.
        assert!(
            (179..=181).contains(&(shifted - back)),
            "shifted-back={} outside 179..=181",
            shifted - back
        );
    }

    /// The offset store is process-global and last-write-wins (mihomo
    /// atomic semantics).
    #[test]
    fn store_is_last_write_wins() {
        let _guard = lock_offset();
        set_offset(42);
        assert_eq!(get_offset_nanos(), 42);
        set_offset(-7);
        assert_eq!(get_offset_nanos(), -7);
        set_offset(0);
    }
}
