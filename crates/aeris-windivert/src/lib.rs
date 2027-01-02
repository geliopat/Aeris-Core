//! `aeris-windivert` — WinDivert FFI boundary (stage 10, slice 10d).
//!
//! This crate is the dedicated FFI boundary for the packet-capture layer,
//! following the `aeris-wintun` precedent (TUN-02): domain-agnostic (no
//! DPI, filter-construction or routing knowledge lives here) so that the
//! domain crates keep their guarantees. Raw Win32/WinDivert calls are
//! confined to [`platform`] with per-call SAFETY documentation.
//!
//! # Provenance and licensing
//!
//! - API surface: basil00/WinDivert pinned revision
//!   `479a87fda91b815cc978d70f8f4b1acf5b999148` (`include/windivert.h` +
//!   `dll/windivert.def`, SHA256 registered in UPSTREAM-LICENSES.md),
//!   recorded in UPSTREAM.md. Clean-room semantics research — no
//!   reference code is copied.
//! - License: the WinDivert LICENSE is dual (LGPL v3 OR GPL v2); owner
//!   decision R10-D2 (27.12) selects the LGPL v3 branch. The official
//!   signed `WinDivert.dll` (+ `WinDivert64.sys` driver, stage 12
//!   delivery concern per R10-D3) is loaded at runtime through the
//!   documented API; binaries are NOT redistributed by this repository.
//!
//! # Safety model
//!
//! - DLL loading uses a restricted search (application directory +
//!   system32 only; never cwd/PATH — anti DLL-hijack), or an explicit
//!   path supplied by the caller; the TOFU hash pin (wintun precedent
//!   WINTUN-SEC-1) verifies/records the SHA-256 of the exact file
//!   BEFORE `LoadLibraryExW` maps it.
//! - RAII types own their handles exactly once: `Drop` on
//!   [`platform::WinDivertHandle`] closes the handle (best effort);
//!   [`platform::WinDivertHandle::close`] is the error-checked path.
//! - The module handle is never released (the library lives for the
//!   process lifetime — standard for driver shim DLLs); cloning
//!   [`platform::WinDivertLibrary`] shares the handle without an extra
//!   reference count.
//! - `WinDivertAddress` is a raw-bytes wrapper with typed accessors:
//!   the C struct uses MSVC bitfields and a union whose layout this
//!   crate never assumes in Rust — bytes round-trip exactly (send
//!   parity), accessors parse the pinned little-endian layout.
//!
//! # Deferred surface (documented, not silently missing)
//!
//! - The Helper API (`WinDivertHelperParsePacket`, `CalcChecksums`,
//!   `HashPacket`, filter compile/eval/format, address parse/format,
//!   byte-order helpers) stays UNBOUND by requirement: the reference
//!   packet pipeline never calls `WinDivertHelper*` anywhere (10e
//!   FACT recon, plan_stage10_dpi — dissection, checksums and
//!   filters are all native), so the pipeline is not its consumer.
//!   It binds only if a future consumer demands it (e.g. 10f
//!   diagnostics).
//! - Overlapped `RecvEx`/`SendEx` wrappers: the raw Ex entry points are
//!   bound (function table), but the ergonomic overlapped I/O types
//!   (event pairing, completion waiting) land with the 10e pipeline.
//! - The duplicate-filter mutex (`Global\winws2_arg_*` parity) is a
//!   core-service singleton concern — slice 10g, not this crate.
//!
//! The crate is Windows-only by design; on other targets it compiles to
//! an empty crate.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::{
    Address, BATCH_MAX, Event, ExOutcome, ExPending, HandleFlags, Layer, MTU_MAX,
    PARAM_QUEUE_LENGTH_DEFAULT, PARAM_QUEUE_LENGTH_MAX, PARAM_QUEUE_LENGTH_MIN,
    PARAM_QUEUE_SIZE_DEFAULT, PARAM_QUEUE_SIZE_MAX, PARAM_QUEUE_SIZE_MIN, PARAM_QUEUE_TIME_DEFAULT,
    PARAM_QUEUE_TIME_MAX, PARAM_QUEUE_TIME_MIN, PRIORITY_HIGHEST, PRIORITY_LOWEST, Param, Shutdown,
    SliceOutcome, WinDivertError, WinDivertHandle, WinDivertLibrary, default_candidate_paths,
};
