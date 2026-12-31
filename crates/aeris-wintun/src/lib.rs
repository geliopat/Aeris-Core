//! `aeris-wintun` — Wintun FFI boundary (TUN-02, ROADMAP stage 9).
//!
//! This crate is the dedicated FFI boundary for the Wintun device layer,
//! following the `aeris-store` precedent: domain-agnostic (no tunnel,
//! config, or routing knowledge lives here) so that `aeris-tun` can keep
//! its `#![forbid(unsafe_code)]` guarantee. Raw Win32/Wintun calls are
//! confined to [`platform`] with per-call SAFETY documentation.
//!
//! # Provenance and licensing
//!
//! - API surface: WireGuard/wintun pinned revision `ec0a6b98456fe1ba52567bb
//!   add4bbf5f64315a1` (`api/wintun.h` + `api/exports.def`), recorded in
//!   UPSTREAM.md / UPSTREAM-LICENSES.md. Clean-room semantics research —
//!   no reference code is copied.
//! - The official signed `wintun.dll` binary is loaded at runtime through
//!   the documented API; the prebuilt-binaries license permits
//!   distribution alongside software using the permitted API (notices
//!   kept, unmodified binaries only).
//!
//! # Safety model
//!
//! - DLL loading uses a restricted search (application directory +
//!   system32 only; never cwd/PATH — anti DLL-hijack), or an explicit
//!   path supplied by the caller.
//! - RAII types own their handles exactly once: `Drop` closes the adapter
//!   / ends the session; received packets release their ring slot; a
//!   send packet is consumed by `send` (Wintun has no cancel API — an
//!   un-sent packet leaks its ring slot until session end, documented
//!   on the type).
//! - The module handle is never released (the library lives for the
//!   process lifetime — standard for driver shim DLLs); cloning
//!   [`platform::WintunLibrary`] shares the handle without an extra
//!   reference count.
//!
//! # Deferred surface (documented, not silently missing)
//!
//! - `WintunDeleteDriver` (installer/uninstaller concern) — bound in
//!   the stage-12 дистрибуция slice (решение владельца 29.12):
//!   [`WintunLibrary::delete_driver`]; DESTRUCTIVE — автоматических
//!   живых гейтов нет (ручная операция инсталлятора, R10-D3).
//! - `WintunSetLogger` was deferred in C.2 and bound in C.5d
//!   (diagnostics consolidation): [`WintunLibrary::set_logger`] with
//!   the [`WintunLoggerCallback`] type (concurrency contract pinned:
//!   the driver may call concurrently — sinks serialize themselves),
//!   [`WintunLoggerLevel`] and the [`decode_logger_message`] helper.
//!
//! The crate is Windows-only by design; on other targets it compiles to
//! an empty crate.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::{
    Adapter, Guid, GuidError, MAX_IP_PACKET_SIZE, MAX_RING_CAPACITY, MIN_RING_CAPACITY, SendPacket,
    Session, WaitOutcome, WintunError, WintunLibrary, WintunLoggerCallback, WintunLoggerLevel,
    decode_logger_message, default_candidate_paths,
};
