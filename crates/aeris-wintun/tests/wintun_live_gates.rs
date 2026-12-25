#![cfg(windows)]
//! Env-gated live gates for the Wintun device boundary (TUN-02, P3-C C.2).
//!
//! Precedent: the committed L-gates like `awg_connect_interop` — the test
//! skips itself unless `AERIS_WINTUN_DLL` points at an official wintun.dll
//! (the pinned revision's prebuilt binary, UPSTREAM-LICENSES). Without
//! admin rights or without the driver installed, adapter creation MUST
//! fail with an explicit typed error (never panic/hang); with driver +
//! admin the full lifecycle runs.
//!
//! Run manually on a machine with the official binary:
//! `$env:AERIS_WINTUN_DLL = "C:\path\to\wintun.dll"; cargo test -p aeris-wintun --test wintun_live_gates -- --nocapture`

use std::path::PathBuf;

use aeris_wintun::{WintunError, WintunLibrary, WintunLoggerLevel};

/// Load the library when the env gate is present; `None` skips the test.
fn library() -> Option<WintunLibrary> {
    let path = std::env::var_os("AERIS_WINTUN_DLL")?;
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINTUN_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    match WintunLibrary::load_from(&path) {
        Ok(library) => Some(library),
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            None
        }
    }
}

#[test]
fn load_and_driver_version_probe() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINTUN_DLL");
        return;
    };
    // Plumbing verified either way: a version proves the driver is loaded,
    // DriverNotLoaded proves the call path works without it. Anything else
    // is a contract violation.
    match library.running_driver_version() {
        Ok(version) => println!("wintun driver version: {version:#x}"),
        Err(WintunError::DriverNotLoaded) => {
            println!("driver not installed — symbol resolution + call path verified")
        }
        Err(other) => panic!("unexpected driver version error: {other}"),
    }
}

#[test]
fn adapter_lifecycle_is_explicit_with_or_without_driver() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINTUN_DLL");
        return;
    };
    let name = format!("AerisProbe{}", std::process::id());
    match library.create_adapter(&name, "aeris-live-gate", None) {
        Ok(adapter) => {
            // Driver present AND permissions sufficient: exercise the
            // lifecycle (luid, session start, read-wait timeout, drop
            // removes the adapter).
            let luid = adapter.luid().expect("luid of a live adapter");
            println!("probe adapter luid: {luid:#x}");
            match adapter.start_session(aeris_wintun::MIN_RING_CAPACITY) {
                Ok(session) => {
                    // No traffic on a fresh adapter: a short wait must
                    // either time out or report an explicit buffer state.
                    let outcome = session
                        .wait_readable(Some(std::time::Duration::from_millis(50)))
                        .expect("wait on session event");
                    println!("read-wait outcome: {outcome:?}");
                    match session.receive_packet() {
                        Ok(packet) => {
                            println!("unexpected packet of {} bytes", packet.len());
                        }
                        Err(
                            WintunError::BufferExhausted
                            | WintunError::AdapterTerminating
                            | WintunError::BufferCorrupt,
                        ) => println!("receive buffer state explicit: ok"),
                        Err(other) => panic!("unexpected receive error: {other}"),
                    }
                    // Drop ends the session and closes/removes the adapter.
                }
                Err(WintunError::StartSessionFailed(code)) => {
                    println!("session start failed (Win32 {code}) — explicit failure")
                }
                Err(other) => panic!("unexpected session error: {other}"),
            }
        }
        Err(WintunError::CreateAdapterFailed(code)) => {
            // No driver or no admin rights: the failure MUST be explicit.
            println!("adapter creation failed (Win32 {code}) — explicit failure verified")
        }
        Err(other) => panic!("unexpected adapter creation error: {other}"),
    }
}

#[test]
fn logger_registration_roundtrip() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINTUN_DLL");
        return;
    };
    // C.5d: WintunSetLogger is a pure user-mode global setter — the
    // call itself needs no admin rights or driver. Register a sink,
    // then disable it (None = the pinned disable path). Message
    // delivery needs adapter activity (driver) — out of this gate's
    // scope; the pinned concurrency contract lives on the callback type.
    extern "system" fn sink(_level: WintunLoggerLevel, _timestamp: u64, _message: *const u16) {}
    library.set_logger(Some(sink));
    library.set_logger(None);
    println!("logger registered + disabled (delivery needs driver activity)");
}
