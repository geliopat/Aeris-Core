#![cfg(windows)]
//! C.7d4c d4c.2 live gates: the WFP runtime application seam on real
//! Windows — the host probes ([`aeris_tun::resolve_tun_if_index`],
//! [`aeris_tun::resolve_app_id`]) + the engine lifecycle driver
//! ([`aeris_tun::open_wfp_engine`] → [`aeris_tun::apply_wfp_plan`] →
//! [`aeris_tun::WfpApplication::teardown`]).
//!
//! Precedents: `wfp_plan_gates.rs` (the plan → bridge → engine
//! roundtrip with a synthetic index), `killswitch_device_live_gates.rs`
//! (the A8.3 real-adapter seam with a manual engine sequence),
//! `aeris-wfp/tests/wfp_live_gates.rs` (the engine administration
//! discipline). This gate closes the d4c.2 slice: the probes and the
//! lifecycle driver — the units the d4c.3 runtime composition calls.
//!
//! Env gates (explicit skip, never panic/hang — D-35 fail-closed):
//! - `AERIS_WFP_LIVE` — the engine administration precedent; without
//!   admin rights the engine open fails with the typed diagnostic and
//!   the gates skip explicitly.
//! - `AERIS_WINTUN_DLL` — the official wintun.dll (UPSTREAM-LICENSES);
//!   required only by the real-adapter seam (adapter start needs
//!   admin + driver).
//!
//! The `persistent` session model is deliberately NOT exercised live:
//! persistent objects survive process exit (pollution risk on shared
//! hosts); the flag mapping (`plan.persistent` → `Engine::open`) is
//! one line of faithful code, verified by the type system.
//!
//! Run manually on an elevated shell:
//! `$env:AERIS_WFP_LIVE = "1"; cargo test -p aeris-tun --test wfp_runtime_live_gates -- --nocapture`
//! With the real-adapter seam:
//! `$env:AERIS_WFP_LIVE = "1"; $env:AERIS_WINTUN_DLL = "C:\path\wintun.dll"; cargo test -p aeris-tun --test wfp_runtime_live_gates -- --nocapture`

use std::path::PathBuf;

use aeris_tun::{
    ConditionField, ConditionValue, DeviceStartRequest, KillSwitchMode, TunDevice, WfpApplication,
    WfpPlan, WfpPlanInput, WintunTunDevice, apply_wfp_plan, open_wfp_engine, resolve_app_id,
    resolve_tun_if_index,
};
use aeris_wfp::WfpError;
use aeris_wintun::WintunLibrary;

/// Transport app identity for the probe plans (the wfp_plan_gates
/// mirror — an arbitrary blob; in a dynamic session it matches
/// nothing).
static TRANSPORT_APP: [u8; 8] = [0xA5; 8];

/// The WG tunnel profile MTU policy anchor (the amneziawg-go
/// `DefaultMTU`, device/tun.go:14 — the same literal the composition
/// uses; aeris-tun does not depend on aeris-core, hence the local
/// spelling).
const WG_TUNNEL_PROFILE_MTU: u32 = 1420;

/// The env gate: `false` skips the test.
fn gate_enabled() -> bool {
    if std::env::var_os("AERIS_WFP_LIVE").is_none() {
        eprintln!("skip: no AERIS_WFP_LIVE");
        return false;
    }
    true
}

/// Both env gates present, else `None` (explicit skip — the
/// killswitch_device_live_gates shape).
fn wintun_gate() -> Option<WintunLibrary> {
    if std::env::var_os("AERIS_WFP_LIVE").is_none() {
        eprintln!("skip: no AERIS_WFP_LIVE");
        return None;
    }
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

fn probe_plan(mode: KillSwitchMode, tun_if_index: u32) -> WfpPlan {
    WfpPlan::build(&WfpPlanInput {
        mode,
        tun_if_index,
        has_v6: true,
        transport_app_id: &TRANSPORT_APP,
        excluded_app_ids: &[],
        strict_wfp: false,
    })
}

/// The lifecycle driver roundtrip: open (dynamic session from the
/// plan) → apply the strict plan → the recorded filter count matches
/// the plan → teardown by the recorded keys → the engine closes
/// cleanly on drop.
#[test]
fn lifecycle_driver_roundtrip() {
    if !gate_enabled() {
        return;
    }
    let plan = probe_plan(KillSwitchMode::Strict, 42);
    // Without admin rights the open fails with the typed diagnostic:
    // explicit skip, never a hang (D-35).
    let engine = match open_wfp_engine("AerisWfpRuntimeGate", &plan) {
        Ok(engine) => engine,
        Err(WfpError::EngineOpen(code)) => {
            println!(
                "engine open refused (HRESULT {code:#010x}) — needs elevation, skipped explicitly"
            );
            return;
        }
        Err(other) => panic!("unexpected engine open error: {other}"),
    };
    let application = apply_wfp_plan(&engine, &plan).expect("apply the strict plan");
    assert_eq!(
        application.filter_count(),
        plan.filters.len(),
        "every plan filter must carry a recorded key"
    );
    // The teardown discipline consumes the recorded keys (filters →
    // sublayer); the dynamic session reclaims everything on drop.
    application
        .teardown(&engine)
        .expect("teardown by recorded keys");
    println!(
        "lifecycle driver roundtrip ok: sublayer + {} filters, teardown by keys",
        plan.filters.len()
    );
}

/// The app-id host probe on the test executable (engine-independent
/// resolution — the aeris-wfp gate precedent: both the resolved blob
/// and the typed refusal are explicit outcomes, never a panic).
#[test]
fn app_id_probe_resolves_current_exe() {
    if !gate_enabled() {
        return;
    }
    let exe = std::env::current_exe().expect("current exe");
    match resolve_app_id(&exe) {
        Ok(blob) => {
            assert!(!blob.is_empty(), "AppId blob must not be empty");
            println!("app-id probe resolved: {} bytes", blob.len());
        }
        Err(WfpError::GetAppId(code)) => {
            println!("app-id probe refused (HRESULT {code:#010x}) — explicit outcome");
        }
        Err(other) => panic!("unexpected app-id error: {other}"),
    }
}

/// The full d4c.2 seam on real Windows: start a real Wintun adapter →
/// the enumeration probe resolves its GENUINE index → the strict plan
/// binds that index (the tunnel permits carry the real value — the
/// A8.3 assertion through the domain probe) → the lifecycle driver
/// applies and tears it down → the device closes.
#[test]
fn probe_and_driver_bind_real_started_adapter() {
    let Some(library) = wintun_gate() else {
        return;
    };
    // Probe name carries the process id: no collision with other runs.
    let name = format!("AerisWfpRuntime{}", std::process::id());
    let request = DeviceStartRequest {
        device: name.clone(),
        occupied_names: Vec::new(),
        ring_capacity: None,
    };
    // Without admin rights / driver the retry policy exhausts into the
    // typed error: explicit skip, never a hang (D-35).
    let mut device = match WintunTunDevice::start(&library, &request, WG_TUNNEL_PROFILE_MTU) {
        Ok(device) => device,
        Err(err) => {
            println!("device start refused ({err}) — needs elevation, skipped explicitly");
            return;
        }
    };
    println!("real adapter started: {name} (MTU {WG_TUNNEL_PROFILE_MTU})");

    // The enumeration probe resolves the genuine index (the value the
    // runtime composition resolves at device start).
    let if_index = match resolve_tun_if_index(&name) {
        Ok(Some(index)) => index,
        Ok(None) => panic!("the started adapter must enumerate"),
        Err(err) => panic!("enumeration failed: {err}"),
    };
    assert_ne!(if_index, 0, "a real adapter never carries index 0");
    println!("probe resolved real interface index: {if_index}");

    // Domain layer: the plan on the REAL index; the tunnel permits
    // must carry the genuine value (the A8.3 assertion shape).
    let plan = probe_plan(KillSwitchMode::Strict, if_index);
    let tunnel_permits: Vec<_> = plan
        .filters
        .iter()
        .filter(|f| f.display_name.starts_with("Aeris: allow tunnel interface"))
        .collect();
    assert_eq!(tunnel_permits.len(), 2, "the v4/v6 permit pair");
    for filter in &tunnel_permits {
        let index_conditions: Vec<_> = filter
            .conditions
            .iter()
            .filter(|c| c.field == ConditionField::LocalInterfaceIndex)
            .collect();
        assert_eq!(index_conditions.len(), 1);
        assert_eq!(
            index_conditions[0].value,
            ConditionValue::Uint32(if_index),
            "the permit must bind the REAL index: {}",
            filter.display_name
        );
    }

    // Engine layer: the lifecycle driver on the real plan (the d4c.2
    // unit — open → apply → teardown; the engine administration needs
    // the elevation the adapter start already proved). The driver's
    // open rides the plan's session model (Strict → dynamic).
    let engine = open_wfp_engine("AerisWfpRuntimeDeviceGate", &plan)
        .expect("admin rights (the adapter start already proved them)");
    let application: WfpApplication =
        apply_wfp_plan(&engine, &plan).expect("apply the plan on the real index");
    assert_eq!(application.filter_count(), plan.filters.len());
    application
        .teardown(&engine)
        .expect("teardown by recorded keys");
    println!(
        "real-index plan applied and torn down via the driver: {} filters",
        plan.filters.len()
    );

    // The device closes (idempotent; RAII would close on drop anyway).
    device.close().expect("device close");
    println!("adapter closed — d4c.2 seam complete");
}
