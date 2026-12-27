#![cfg(windows)]
//! Env-gated live gates for the WinDivert capture boundary (stage 10,
//! slice 10d).
//!
//! Precedent: `aeris-wintun/tests/wintun_live_gates.rs` — the test skips
//! itself unless `AERIS_WINDIVERT_DLL` points at an official WinDivert.dll
//! (the pinned revision's prebuilt binary, UPSTREAM-LICENSES; the driver
//! WinDivert64.sys is a manual-install concern per R10-D3). Without
//! admin rights or without the driver installed, handle creation MUST
//! fail with an explicit typed error (never panic/hang); with driver +
//! admin the lifecycle runs.
//!
//! Run manually on a machine with the official binary:
//! `$env:AERIS_WINDIVERT_DLL = "C:\path\to\WinDivert.dll"; cargo test -p aeris-windivert --test windivert_live_gates -- --nocapture`

use std::path::PathBuf;

use aeris_windivert::{Layer, Param, Shutdown, WinDivertError, WinDivertHandle, WinDivertLibrary};

/// Load the library when the env gate is present; `None` skips the test.
fn library() -> Option<WinDivertLibrary> {
    let path = std::env::var_os("AERIS_WINDIVERT_DLL")?;
    let path = PathBuf::from(path);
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

/// Open a handle with the inert `false` filter (captures nothing — safe
/// without traffic), or report the explicit failure. Returns `None` when
/// the driver/admin path is unavailable (the failure IS the contract).
fn open_inert(library: &WinDivertLibrary) -> Option<WinDivertHandle> {
    match library.open("false", Layer::Network, 0, Default::default()) {
        Ok(handle) => Some(handle),
        Err(WinDivertError::OpenFailed { code } | WinDivertError::DriverImageHash { code }) => {
            // No driver or no admin rights: the failure MUST be explicit.
            println!("open failed (Win32 {code}) — explicit failure verified");
            None
        }
        Err(other) => panic!("unexpected open error: {other}"),
    }
}

#[test]
fn open_close_lifecycle_is_explicit_with_or_without_driver() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return;
    };
    if let Some(mut handle) = open_inert(&library) {
        // Driver present AND permissions sufficient: explicit close must
        // succeed; a second explicit close is a no-op (slot taken).
        handle.close().expect("close of a live handle");
        handle.close().expect("double close is idempotent");
        println!("open/close lifecycle verified");
    }
}

#[test]
fn parameter_roundtrip_on_live_handle() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return;
    };
    let Some(handle) = open_inert(&library) else {
        return;
    };
    // Queue length roundtrip (the value is within the pinned bounds; the
    // driver validates explicitly).
    handle
        .set_param(
            Param::QueueLength,
            aeris_windivert::PARAM_QUEUE_LENGTH_DEFAULT,
        )
        .expect("set_param QueueLength");
    let value = handle
        .get_param(Param::QueueLength)
        .expect("get_param QueueLength");
    println!("queue length roundtrip: {value}");
    // Driver version probe (the reference liveness analog).
    let major = handle.get_param(Param::VersionMajor).unwrap_or(0);
    let minor = handle.get_param(Param::VersionMinor).unwrap_or(0);
    println!("driver version: {major}.{minor}");
    // Graceful shutdown, then Drop closes.
    handle.shutdown(Shutdown::Both).expect("shutdown");
}

#[test]
fn closed_handle_errors_are_typed() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return;
    };
    let mut handle = match open_inert(&library) {
        Some(handle) => handle,
        None => return,
    };
    handle.close().expect("close");
    // Every operation on a closed handle is an explicit typed error.
    assert!(matches!(
        handle.recv(&mut [0u8; 64]),
        Err(WinDivertError::HandleClosed)
    ));
    assert!(matches!(
        handle.get_param(Param::QueueLength),
        Err(WinDivertError::HandleClosed)
    ));
    println!("closed-handle errors verified");
}
