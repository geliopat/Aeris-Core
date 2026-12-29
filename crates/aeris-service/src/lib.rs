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
//!   without spawning real processes;
//! - [`scm`] (Windows only) — ServiceMain/dispatcher/control-handler FFI
//!   over `windows-sys` (already pinned in the graph; no new nodes) +
//!   endpoint-B hosting and the core worker launch (slice 12-3b).
//!
//! Honest skeleton status: endpoint-B hosting landed with slice 12-3b
//! (the service hosts `\\.\pipe\aeris.core.v1`, launches
//! `aeris-core.exe service`, logs registrations to stderr) and
//! endpoint-A hosting landed with slice 12-3b-ii (the service-mode
//! split: lifecycle methods route to the core through B;
//! config/profile/rules stay local — the service hosts the
//! `ProfileStore`); still open: the Event Log writer, DACL
//! re-derivation and the safe-mode wiring for version incompatibility
//! (12-3c) — IPC-CONTRACT §1 service mode.

pub mod policy;
pub mod supervisor;

#[cfg(windows)]
pub mod scm;

/// SCM service name (D-62). The executable name is deliberately different
/// (`aeris-svc.exe`): the SCM name is what appears in the registry,
/// `sc.exe` and the Event Log.
pub const SERVICE_NAME: &str = "AerisSvc";
/// Display name shown by `services.msc` (D-62).
pub const DISPLAY_NAME: &str = "Aeris Core";
