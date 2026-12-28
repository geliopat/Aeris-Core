#![cfg(windows)]
//! Env-gated live gates for the WinDivert transport adapter
//! (10g-3а, D-g9 — the slice-10d env pattern).
//!
//! Precedent: `aeris-windivert/tests/windivert_live_gates.rs` — the
//! test skips itself unless `AERIS_WINDIVERT_DLL` points at an
//! official WinDivert.dll (the pinned revision's prebuilt binary,
//! UPSTREAM-LICENSES; the driver WinDivert64.sys is a manual-install
//! concern per R10-D3). Without admin rights or without the driver
//! installed, handle creation MUST fail with an explicit typed error
//! (never panic/hang); with driver + admin the adapter lifecycle runs.
//!
//! The deterministic adapter tests ride the fake port in
//! `src/zapret_divert.rs` (D-54) — the live gates cover ONLY the
//! boundary path the fake cannot (the real open/close lifecycle).
//!
//! Run manually on a machine with the official binary:
//! `$env:AERIS_WINDIVERT_DLL = "C:\path\to\WinDivert.dll"; cargo test -p aeris-core --test zapret_divert_live_gates -- --nocapture`

use aeris_core::zapret_divert::DivertAdapter;
use aeris_windivert::{WinDivertError, WinDivertLibrary};

/// Load the library when the env gate is present; `None` skips the
/// test.
fn library() -> Option<WinDivertLibrary> {
    let path = std::env::var_os("AERIS_WINDIVERT_DLL")?;
    let path = std::path::PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINDIVERT_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    match WinDivertLibrary::load_from(&path) {
        Ok(library) => Some(library),
        Err(err) => {
            eprintln!("skip: WinDivert.dll load failed: {err}");
            None
        }
    }
}

#[test]
fn adapter_open_close_lifecycle_is_explicit_with_or_without_driver() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return;
    };
    // The inert "false" filter captures nothing — safe without traffic
    // (the 10d live-gate discipline).
    match DivertAdapter::open_system(library, "false", 0) {
        Ok(mut adapter) => {
            // Driver present AND permissions sufficient: the explicit
            // close must succeed; the stats stay zero (no packets —
            // the inert filter).
            adapter.close().expect("close of a live adapter");
            assert_eq!(
                adapter.stats(),
                &aeris_core::zapret_divert::DivertAdapterStats::default()
            );
            println!("adapter open/close lifecycle verified");
        }
        Err(WinDivertError::OpenFailed { code } | WinDivertError::DriverImageHash { code }) => {
            // No driver or no admin rights: the failure MUST be
            // explicit (never panic/hang).
            println!("open failed (Win32 {code}) — explicit failure verified");
        }
        Err(other) => panic!("unexpected open error: {other}"),
    }
}
