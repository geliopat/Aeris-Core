#![cfg(windows)]
//! Env-gated live gate for the lifecycle bridge (10g-4в, D-g25 —
//! the `AERIS_WINDIVERT_DLL` pattern, the zapret_runtime live gate
//! precedent).
//!
//! The deterministic orchestrator logic rides the mock transport in
//! `src/zapret_lifecycle.rs` (the CI gate); the live gate covers
//! ONLY the concrete bridge the mock cannot: the real library load →
//! per-candidate engine restart (`ZapretRuntime::start` over the
//! candidate tokens) → engine stop. Without admin rights or the
//! driver installed, the engine start MUST fail with an explicit
//! honest reason (never panic/hang).
//!
//! Run manually on a machine with the official binary:
//! `$env:AERIS_WINDIVERT_DLL = "C:\path\to\WinDivert.dll"; cargo test
//! -p aeris-core --test zapret_lifecycle_live_gates -- --nocapture`

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

use aeris_core::zapret_lifecycle::{ZapretCandidateTransport, candidate_settings};
use aeris_core::zapret_outbound::ZapretSettings;
use aeris_core::zapret_probe::DirectProbeTransport;
use aeris_dpi::autoselect::{CandidateTransport, StrategyCandidate};
use aeris_dpi::lua_runtime::RecordingDlogSink;
use aeris_windivert::WinDivertLibrary;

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
fn candidate_engine_restart_lifecycle_is_explicit() {
    let Some(library) = library() else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return;
    };
    // The probe leg is 10g-4а's live gate; here the engine restart is
    // the focus (the probe field is held, not exercised). The system
    // trust config builds without network — a failure here is a
    // config error, skipped honestly (never panic).
    let nameservers = vec![SocketAddr::from_str("8.8.8.8:53").expect("valid test nameserver")];
    let probe = match DirectProbeTransport::with_system_trust(nameservers) {
        Ok(probe) => probe,
        Err(err) => {
            eprintln!("skip: system trust config failed: {err}");
            return;
        }
    };
    let transport = ZapretCandidateTransport::new(
        library,
        Arc::new(RecordingDlogSink::new()),
        ZapretSettings::default(),
        probe,
    );
    let candidate = StrategyCandidate {
        id: "live".to_owned(),
        description: "live candidate".to_owned(),
        // A port token so the filter builds (the engine's capture
        // params — the narrow capture keeps the live traffic minimal;
        // the zapret_runtime live gate precedent).
        args: vec!["--wf-tcp-in=443".to_owned()],
    };

    // the mapping is honest: the candidate becomes the single declared
    // strategy (id/args; the source stays None).
    let settings = candidate_settings(&ZapretSettings::default(), &candidate);
    assert_eq!(settings.strategies.len(), 1);
    assert_eq!(settings.strategies[0].id, "live");
    assert_eq!(settings.strategies[0].source, None);
    assert_eq!(settings.strategies[0].args, vec!["--wf-tcp-in=443"]);

    match transport.engine_start(&candidate) {
        Ok(()) => {
            // the engine runs on its own thread; the stop rides the
            // slice cadence (D-g19); the join reaps the owning thread
            // (the RAII teardown — D-g21).
            transport.engine_stop(&candidate);
            println!("candidate engine restart lifecycle verified");
        }
        Err(reason) => {
            // no driver or no admin rights: the failure MUST be
            // explicit + honest (never panic/hang). The rendered text
            // carries no secrets (AGENTS §2).
            println!("engine start refused (honest): {reason}");
        }
    }
}
