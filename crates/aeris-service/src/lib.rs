//! `AerisSvc` service skeleton (SYS-01, stage 12 slice 12-3a).
//!
//! The service and the core are DIFFERENT processes (D-62,
//! ARCHITECTURE §1): `aeris-svc` owns the SCM lifecycle and supervises
//! `aeris-core.exe` as a child process (watchdog, backoff, safe mode —
//! REQUIREMENTS SYS-01, ARCHITECTURE §8: bounded restart cycles, safe
//! mode, the reason logged).
//!
//! Module map:
//! - [`policy`] — pure restart state machine (no Windows, no processes):
//!   exponential backoff with a ceiling, bounded consecutive-restart
//!   counter, healthy-uptime counter reset, safe mode with a reason;
//! - [`supervisor`] — the run loop around a child process, with an
//!   injectable launcher/process surface so the loop is unit-testable
//!   without spawning real processes; slice 12-3c-i adds the exit
//!   observation and the fatal-signal hooks (the §7 version
//!   incompatibility halts the safe cycle without spending the budget);
//! - [`eventlog`] (Windows only) — the service Event Log channel
//!   (slice 12-3c-i): pure event rendering + honest stderr fallback;
//! - [`dacl_watch`] — pure DACL re-derivation state machine
//!   (slice 12-3c-ii): WHEN a console-session change is real enough to
//!   re-derive the endpoint-A DACL (stability threshold against
//!   transient flaps);
//! - [`scm`] (Windows only) — ServiceMain/dispatcher/control-handler FFI
//!   over `windows-sys` (already pinned in the graph; no new nodes) +
//!   endpoint-B/A hosting, the core watch (`core.unavailable` session
//!   close — IPC-CONTRACT §6) and the core worker launch.
//!
//! Honest skeleton status: endpoint-B hosting landed with slice 12-3b,
//! endpoint-A hosting with slice 12-3b-ii (the service-mode split:
//! lifecycle methods route to the core through B; config/profile/rules
//! stay local — the service hosts the `ProfileStore`), the service
//! observability/recovery cluster with slice 12-3c-i (Event Log,
//! `core.unavailable`, §7 safe-cycle wiring) and the DACL
//! re-derivation with slice 12-3c-ii (console-session watcher →
//! `session.reset`). Still open (12-3c-iii): the live ELEVATED gate —
//! IPC-CONTRACT §1 service mode.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
pub mod dacl_watch;
pub mod policy;
pub mod supervisor;

#[cfg(windows)]
pub mod eventlog;
#[cfg(windows)]
pub mod scm;

/// SCM service name (D-62). The executable name is deliberately different
/// (`aeris-svc.exe`): the SCM name is what appears in the registry,
/// `sc.exe` and the Event Log.
pub const SERVICE_NAME: &str = "AerisSvc";
/// Display name shown by `services.msc` (D-62).
pub const DISPLAY_NAME: &str = "Aeris Core";
