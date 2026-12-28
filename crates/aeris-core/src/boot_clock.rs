//! Boot-time clock source (10g-3б-1, D-g20): the reference's
//! `boottime`/`boottime_ms` (helpers.c:762-774 — the Windows branch
//! maps the monotonic clock, helpers.h:120-126): milliseconds (and
//! seconds) since boot, immune to time-of-day adjustments.
//!
//! Unsafe confinement: the `console_ctrl` precedent — the raw
//! kernel32 call lives HERE; the rest of the crate stays
//! unsafe-free. The windows-sys pin rides the EXISTING graph node
//! (zero new nodes — the `Win32_System_SystemInformation` feature is
//! metadata-only on the pinned 0.101.0).
//!
//! ONE-source discipline (D-g20 — the bridge requirement): the
//! runtime composition injects [`boot_ms`] as the engine TimerClock
//! (ms boot epoch) and derives the ConntrackClock from the SAME
//! source ([`boot_secs`] = ms/1000) — no drift between the two
//! clocks. The tests inject fake clocks (the bridge discipline — the
//! engine never reads this module directly).
//!
//! Windows-only by construction: the capture runtime (the sole
//! consumer — [`crate::zapret_runtime`]) is Windows-only, so the
//! module carries NO non-Windows stub (the crate stays
//! cross-compilable: the module is `#[cfg(windows)]`-gated in
//! `lib.rs`).

#![allow(unsafe_code)]

use windows_sys::Win32::System::SystemInformation::GetTickCount64;

/// Milliseconds since boot (parity `boottime_ms`, helpers.c:767-774 —
/// the monotonic branch; `GetTickCount64` is the Windows analogue:
/// boot epoch, immune to time-of-day adjustments).
#[must_use]
pub(crate) fn boot_ms() -> u64 {
    // SAFETY: a pure kernel32 query — no handle, no caller state,
    // cannot fail (the documented Win32 contract).
    unsafe { GetTickCount64() }
}

/// Seconds since boot (parity `boottime`, helpers.c:762-766 — derived
/// from the SAME source as [`boot_ms`]: one source, no drift, D-g20).
#[must_use]
pub(crate) fn boot_secs() -> u64 {
    boot_ms() / 1000
}
