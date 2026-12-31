//! `aeris-wfp` — WFP (Windows Filtering Platform) FFI boundary
//! (TUN-02 Kill Switch runtime, P3-C C.5c).
//!
//! This crate is the dedicated FFI boundary for the Windows Filtering
//! Platform, following the `aeris-wintun`/`aeris-store` precedent:
//! domain-agnostic (no tunnel, config, routing, or Kill Switch policy
//! knowledge lives here — the `aeris-tun` kill-switch plan is
//! translated onto these specs by the domain-side bridge) so that
//! domain crates keep their `#![forbid(unsafe_code)]` guarantee. Raw
//! `fwpuclnt` calls are confined to [`platform`] with per-call SAFETY
//! documentation.
//!
//! # Provenance and licensing
//!
//! - `fwpuclnt.dll` is a Windows system component (no redistribution);
//!   the API declarations come from the pinned `windows-sys` 0.101.0
//!   Win32 metadata bindings, loaded through `windows_link` with the
//!   "system" search mode (anti DLL-hijack).
//! - Semantics were researched clean-room against the pinned
//!   references (sing-tun `28b73db` `internal/winsys` +
//!   `tun_windows.go`, Xray `cb0b20e` `tun_windows_wfp.go`); the
//!   GUID/constant vectors in the tests are those references' own
//!   literals used as oracle vectors. No reference code is copied
//!   (UPSTREAM-LICENSES §«P3-C C.4 референс-ревизии»).
//!
//! # Safety model
//!
//! - The engine handle is owned exactly once: `Drop` closes it; a
//!   dynamic session's close tears down every object the session
//!   created (the Kill Switch cleanup path).
//! - A `Transaction` guard aborts on drop unless committed — an
//!   abandoned transaction can never hold the BFE write lock.
//! - Condition pointer backings are heap-boxed for the duration of
//!   the synchronous call (documented at each construction site).
//!
//! # Deferred surface (documented, not silently missing)
//!
//! - Callout registration is out of scope. Filter/sublayer
//!   enumeration landed with slice 12-4 (the persistent Kill Switch
//!   orphan cleanup: `enumerate_filters`/`enumerate_sublayers`);
//!   teardown of recorded objects stays by key (`delete_sublayer`/
//!   `delete_filter` receipts), persistence reaping is the
//!   orchestrator's start-up concern (C.7).
//! - The Xray-style leak grammar (`dns`/`all`/`allexceptlan`/...) is
//!   a C.7 candidate (DNS-05) — the boundary value set covers the
//!   plan's needs; wider match types/range values land with it.
//!
//! The crate is Windows-only by design; on other targets it compiles
//! to an empty crate.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::{
    ConditionField, ConditionSpec, Engine, FilterReceipt, FilterRecord, FilterSpec, Guid,
    MatchType, SublayerRecord, SublayerSpec, Transaction, WfpAction, WfpError, WfpLayer, WfpValue,
    error_name,
};
