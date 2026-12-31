//! Aeris Windows persistence primitives (D-28 storage boundary).
//!
//! This crate is the FFI boundary for disk persistence used by
//! `aeris-config::persist`: atomic file replacement (`MoveFileExW`) and
//! strict DACL application/inspection for the profiles store. It is
//! domain-agnostic — no profile, config, or IPC knowledge lives here — and
//! exists so that `aeris-config` can keep its `#![forbid(unsafe_code)]`
//! guarantee.
//!
//! The crate is Windows-only by design; on other targets it compiles to an
//! empty crate. Unsafe code is confined to [`platform`] with per-call SAFETY
//! documentation (see the module docs there).

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::{
    STRICT_PROFILES_DACL_SDDL, apply_strict_dacl, copy_file_atomic, describe_dacl, replace_file,
    write_file_atomic,
};
