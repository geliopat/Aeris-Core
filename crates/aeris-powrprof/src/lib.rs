//! `aeris-powrprof` — powrprof.dll FFI boundary (этап 12, срез
//! 12-8b — сеть/восстановление, класс «питание»).
//!
//! This crate is the dedicated FFI boundary for the Windows power
//! suspend/resume notifications (`powrprof.dll`), following the
//! `aeris-iphlpapi`/`aeris-wfp`/`aeris-windivert` precedent:
//! domain-agnostic (no recovery, config or routing knowledge lives
//! here — the boundary REPORTS the OS event classes, the mapping into
//! the Aeris recovery vocabulary rides the domain side) so that the
//! domain crates keep their `#![forbid(unsafe_code)]` guarantee. Raw
//! `powrprof` calls are confined to the private `platform` module
//! with per-call SAFETY documentation.
//!
//! # Provenance and licensing
//!
//! - `powrprof.dll` is a Windows system component (no redistribution);
//!   the API declarations come from the pinned `windows-sys` 0.101.0
//!   Win32 metadata bindings (the existing pin shared with
//!   `aeris-ipc`/`aeris-store`/`aeris-dns`/`aeris-iphlpapi` — ZERO
//!   new external graph nodes; the features ride the existing node —
//!   the P3-A precedent).
//! - The call grammar mirrors the reference product shape (mihomo
//!   `component\power\event_windows.go:53-67`: `DEVICE_NOTIFY_CALLBACK`
//!   flag, `DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS` recipient — NO HWND,
//!   callback switch over the three PBT classes) researched
//!   clean-room; no reference code is copied (UPSTREAM-LICENSES).
//!
//! # Safety model
//!
//! - The registration holds ONE strong reference to the heap bridge
//!   (the raw context pointer taken at construction); `Drop` cancels
//!   the registration FIRST and THEN reclaims the raw reference (the
//!   strong-count pair balances — no leak, no dangling; the 12-8a
//!   discipline).
//! - The callback body never blocks and never panics across the FFI
//!   edge (`try_send` + an atomic counter — no allocation, no locks
//!   beyond the channel's internal one).
//! - The notification class requires NO admin rights (read-only
//!   notification — the live structural tests run unprivileged).
//!
//! # Surface (suspend/resume notifications)
//!
//! - [`SuspendResumeNotifier`] (этап 12 срез 12-8b): регистрация
//!   `PowerRegisterSuspendResumeNotification` + RAII-отписка
//!   (`PowerUnregisterSuspendResumeNotification`) + мост «колбэк →
//!   ограниченная очередь» со счётчиком переполнений; типизированные
//!   классы [`PowerEvent`] (граница докладирует класс ОС —
//!   доменно-агностично; маппинг в словарь восстановления — дело
//!   домена).
//!
//! The crate is Windows-only by design; on other targets it compiles
//! to a fail-closed stub.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::{PowerEvent, PowrprofError, SuspendResumeNotifier};

/// Non-Windows targets: the fail-closed stub surface (Aeris ships
/// Windows 10 22H2 / Windows 11 x64 only).
#[cfg(not(windows))]
mod platform_stub {
    //! Non-Windows stub: every call refuses fail-closed (the domain
    //! crates never reach this path — Aeris targets Windows only).

    /// One power event class as reported by the OS (same shape as
    /// the Windows surface; the stub never produces values).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PowerEvent {
        /// `PBT_APMSUSPEND` — the system is suspending.
        Suspending,
        /// `PBT_APMRESUMESUSPEND` — the system resumed from
        /// suspend (user-initiated resume path).
        ResumeSuspend,
        /// `PBT_APMRESUMEAUTOMATIC` — the system resumed
        /// automatically (the automatic resume path).
        ResumeAutomatic,
    }

    /// Platform-level failure (same grammar as the Windows surface).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
    pub enum PowrprofError {
        /// The OS power API is unavailable on this target.
        #[error("platform: power API unsupported on this target")]
        Unsupported,
        /// The notification bridge capacity is zero (fail-closed
        /// input validation — unreachable on the stub; the variant
        /// keeps the cross-target grammar exhaustive).
        #[error("platform: power bridge capacity must be positive")]
        InvalidCapacity,
    }

    /// The RAII suspend/resume notifier (same shape as the Windows
    /// surface). Non-Windows: the constructor always refuses
    /// fail-closed; the drain methods keep the cross-target grammar
    /// exhaustive.
    pub struct SuspendResumeNotifier {
        _unconstructible: (),
    }

    impl SuspendResumeNotifier {
        /// Registers the notification. Non-Windows: always refuses
        /// fail-closed.
        pub fn new(_capacity: usize) -> Result<Self, PowrprofError> {
            Err(PowrprofError::Unsupported)
        }

        /// Tries to receive one pending event (unreachable on the
        /// stub — the grammar keeps the exhaustive shape).
        pub fn try_recv(&self) -> Result<PowerEvent, std::sync::mpsc::TryRecvError> {
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        }

        /// The honest overflow counter (always zero on the stub —
        /// the constructor never succeeds).
        #[must_use]
        pub fn overflowed_events(&self) -> usize {
            0
        }
    }
}

#[cfg(not(windows))]
pub use platform_stub::{PowerEvent, PowrprofError, SuspendResumeNotifier};
