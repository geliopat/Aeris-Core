//! `aeris-iphlpapi` — IP Helper API FFI boundary (TUN lifecycle,
//! P3-C C.7d4).
//!
//! This crate is the dedicated FFI boundary for the Windows IP Helper
//! API (`iphlpapi.dll`), following the `aeris-wintun`/`aeris-wfp`/
//! `aeris-store` precedent: domain-agnostic (no tunnel, config, or
//! routing knowledge lives here — the interface enumeration results
//! ride the domain side: the AVTO name scan consumes them at device
//! start, the WFP plan consumes the interface index) so that the
//! domain crates keep their `#![forbid(unsafe_code)]` guarantee. Raw
//! `iphlpapi` calls are confined to the private `platform` module
//! with per-call SAFETY documentation.
//!
//! # Provenance and licensing
//!
//! - `iphlpapi.dll` is a Windows system component (no redistribution);
//!   the API declarations come from the pinned `windows-sys` 0.101.0
//!   Win32 metadata bindings (the existing pin shared with
//!   `aeris-dns`/`aeris-wfp` — no new external graph node).
//! - The call grammar mirrors the reference product shape (initial
//!   buffer sizing, overflow retry, bounded walk) researched
//!   clean-room; no reference code is copied (UPSTREAM-LICENSES).
//!
//! # Safety model
//!
//! - The adapter buffer is caller-owned stack memory for the duration
//!   of the synchronous call; every chain walk is bounds-checked and
//!   step-capped (a corrupted `Next` pointer cannot loop forever).
//! - String reads are NUL-bounded scans with a code-unit cap
//!   (an unterminated string cannot run away).
//!
//! # Deferred surface (documented, not silently missing)
//!
//! - Interface CONFIGURATION (addresses/DNS/NLMTU/routes via
//!   `iphlpapi`, the C.7d lifecycle slice's second half) joins with
//!   C.7d4c (ELEVATED live gates); this slice carries enumeration
//!   only (readable without admin rights).
//!
//! The crate is Windows-only by design; on other targets it compiles
//! to a fail-closed stub.

#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::{AdapterInfo, IphlpapiError, adapters};

/// Non-Windows targets: the fail-closed stub surface (Aeris ships
/// Windows 10 22H2 / Windows 11 x64 only).
#[cfg(not(windows))]
pub use platform_stub::{AdapterInfo, IphlpapiError, adapters};

#[cfg(not(windows))]
mod platform_stub {
    //! Non-Windows stub: every call refuses fail-closed (the domain
    //! crates never reach this path — Aeris targets Windows only).

    /// One enumerated network adapter (same shape as the Windows
    /// surface; the stub never produces values).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AdapterInfo {
        /// Human-readable interface name.
        pub name: String,
        /// Adapter device name.
        pub adapter_name: String,
        /// Interface index (never zero for a real adapter).
        pub if_index: u32,
        /// Operational status is up.
        pub oper_up: bool,
    }

    /// Platform-level failure (no address details leaked into messages).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
    pub enum IphlpapiError {
        /// The OS introspection API is unavailable on this target.
        #[error("platform: interface enumeration unsupported on this target")]
        Unsupported,
    }

    /// Enumerate network adapters. Non-Windows: always refuses
    /// fail-closed.
    pub fn adapters() -> Result<Vec<AdapterInfo>, IphlpapiError> {
        Err(IphlpapiError::Unsupported)
    }
}
