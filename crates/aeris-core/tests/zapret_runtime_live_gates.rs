#![cfg(windows)]
//! Env-gated live gate for the DPI runtime composition (10g-3б-1,
//! D-g21 — the `AERIS_WINDIVERT_DLL` pattern, the zapret_divert live
//! gate precedent).
//!
//! The deterministic loop discipline rides the fake port in
//! `src/zapret_runtime.rs` (D-54); the live gate covers ONLY the
//! composition the fake cannot: the real library load → engine build
//! → filter construction → capture open → start/stop/join lifecycle.
//! Without admin rights or without the driver installed, the open
//! MUST fail with an explicit typed error (never panic/hang).
//!
//! Run manually on a machine with the official binary:
//! `$env:AERIS_WINDIVERT_DLL = "C:\path\to\WinDivert.dll"; cargo test -p aeris-core --test zapret_runtime_live_gates -- --nocapture`

use std::sync::Arc;

use aeris_core::zapret_outbound::{ZapretSettings, ZapretStrategy};
use aeris_core::zapret_runtime::{ZapretRuntime, ZapretRuntimeError, ZapretStart};
use aeris_dpi::lua_runtime::RecordingDlogSink;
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
fn runtime_start_stop_join_lifecycle_is_explicit_with_or_without_driver() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return;
    };
    // A port token so the filter builds (the engine's capture params
    // + the default intercept=true — the composition rides them; the
    // narrow capture keeps the live traffic minimal).
    let settings = ZapretSettings {
        strategies: vec![ZapretStrategy {
            id: "live".to_owned(),
            source: None,
            args: vec!["--wf-tcp-in=443".to_owned()],
        }],
        ..Default::default()
    };
    match ZapretRuntime::start(library, settings, Arc::new(RecordingDlogSink::new())) {
        Ok(ZapretStart::Running(runtime)) => {
            // The loop runs on its own thread; the stop rides the
            // slice cadence (D-g19 — ≤50 ms per wait); the join
            // reaps the owning thread (the RAII teardown — D-g21).
            runtime.stop();
            runtime.join();
            println!("runtime start/stop/join lifecycle verified");
        }
        // The default settings never carry `--wf-save` (D-g32) —
        // the arm keeps the surface exhaustive.
        Ok(ZapretStart::FilterSaved { path }) => {
            panic!("unexpected wf-save mode: {path}")
        }
        // AUD-T5-11: the default settings never carry `--dry-run` —
        // the arm keeps the surface exhaustive.
        Ok(ZapretStart::DryRun) => panic!("unexpected dry-run mode"),
        Err(
            ZapretRuntimeError::Capture(WinDivertError::OpenFailed { code })
            | ZapretRuntimeError::Capture(WinDivertError::DriverImageHash { code }),
        ) => {
            // No driver or no admin rights: the failure MUST be
            // explicit (never panic/hang).
            println!("open failed (Win32 {code}) — explicit failure verified");
        }
        Err(other) => panic!("unexpected startup error: {other}"),
    }
}

/// AUD-T5-11: the `--dry-run` validation short-cycle — the settings
/// validate (engine build + filter construction), NO startup side
/// effect rides (no wf-save write, no dedup guard, no capture open —
/// the open never happens, so NO admin rights are needed) and the
/// thread exits with the `DryRun` outcome.
#[test]
fn dry_run_validation_short_cycle_exits_without_capture() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return;
    };
    let settings = ZapretSettings {
        strategies: vec![ZapretStrategy {
            id: "dry".to_owned(),
            source: None,
            args: vec!["--wf-tcp-in=443".to_owned(), "--dry-run".to_owned()],
        }],
        ..Default::default()
    };
    match ZapretRuntime::start(library, settings, Arc::new(RecordingDlogSink::new())) {
        Ok(ZapretStart::DryRun) => {
            println!("dry-run validation short-cycle verified (no capture open)");
        }
        // The settings never carry the diagnostic modes — the arms
        // keep the surface exhaustive.
        Ok(other) => panic!("unexpected start outcome: {other:?}"),
        Err(err) => panic!("unexpected startup error: {err}"),
    }
}
