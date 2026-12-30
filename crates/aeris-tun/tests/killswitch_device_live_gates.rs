#![cfg(windows)]
//! A8.3 live gate: the Kill Switch plan bound to a REAL started
//! Wintun adapter — its genuine interface index from the enumeration
//! boundary ([`aeris_iphlpapi`]) rides the tunnel-interface permits.
//!
//! The C.5d plan gates (`wfp_plan_gates.rs`) prove the plan → bridge →
//! engine roundtrip on real Windows but with a synthetic index (42);
//! this gate closes the last seam of the A8.3 WFP slice: the domain
//! plan consumes the index the OS actually assigned to the adapter the
//! tunnel profile started — the same value the runtime composition
//! resolves at device start (the AVTO occupied-names enumeration).
//!
//! Env gates (both required, else explicit skip — D-35 fail-closed):
//! - `AERIS_WFP_LIVE` — the engine roundtrip precedent
//!   (`wfp_live_gates.rs`, `wfp_plan_gates.rs`);
//! - `AERIS_WINTUN_DLL` — the official wintun.dll (UPSTREAM-LICENSES).
//!
//! Adapter start additionally needs admin rights; without them the
//! start exhausts into the typed retry error and the gate skips
//! explicitly (never panic/hang).
//!
//! Run manually on an elevated shell with the official binary:
//! `$env:AERIS_WFP_LIVE = "1"; $env:AERIS_WINTUN_DLL = "C:\path\wintun.dll"; cargo test -p aeris-tun --test killswitch_device_live_gates -- --nocapture`

use std::path::PathBuf;

use aeris_tun::{
    ConditionField, ConditionValue, DeviceStartRequest, KillSwitchMode, TunDevice, WfpPlan,
    WfpPlanInput, WintunTunDevice, plan_specs, sublayer_spec,
};
use aeris_wfp::Engine;
use aeris_wintun::WintunLibrary;

/// Transport app identity for the probe plan (the wfp_plan_gates
/// mirror — an arbitrary blob; in a dynamic session it matches
/// nothing).
static TRANSPORT_APP: [u8; 8] = [0xA5; 8];

/// The WG tunnel profile MTU policy anchor (the amneziawg-go
/// `DefaultMTU`, device/tun.go:14 — the same literal the composition
/// uses; aeris-tun does not depend on aeris-core, hence the local
/// spelling).
const WG_TUNNEL_PROFILE_MTU: u32 = 1420;

/// Both env gates present, else `None` (explicit skip).
fn gates_enabled() -> Option<WintunLibrary> {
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

/// Resolve the real interface index of the started adapter through the
/// enumeration boundary (the runtime composition's resolution shape).
/// The Wintun adapter's friendly name equals the requested device name;
/// the device-name spelling is checked against BOTH name fields so a
/// FriendlyName fallback (aeris-iphlpapi shape rule) cannot hide the
/// adapter.
fn real_if_index(device_name: &str) -> Option<u32> {
    let list = aeris_iphlpapi::adapters().expect("GetAdaptersAddresses must succeed");
    list.iter()
        .find(|a| a.name == device_name || a.adapter_name.contains(device_name))
        .map(|a| a.if_index)
}

/// The full A8.3 seam on real Windows: start a real Wintun adapter →
/// resolve its genuine index → build the strict Kill Switch plan on
/// that index (the tunnel permits must carry the REAL value) → apply
/// through the engine → teardown by recorded keys → close the device.
#[test]
fn killswitch_plan_binds_real_adapter_index() {
    let Some(library) = gates_enabled() else {
        return;
    };
    // Probe name carries the process id: no collision with other runs.
    let name = format!("AerisKsDevice{}", std::process::id());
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
    println!("real adapter started: {name} (MTU {WG_TUNNEL_PROFILE_MTU})",);

    // The genuine index from the enumeration boundary — the value the
    // runtime composition resolves at device start.
    let if_index = real_if_index(&name).expect("the started adapter must enumerate");
    assert_ne!(if_index, 0, "a real adapter never carries index 0");
    println!("enumerated real interface index: {if_index}");

    // Domain layer: the plan on the REAL index.
    let plan = WfpPlan::build(&WfpPlanInput {
        mode: KillSwitchMode::Strict,
        tun_if_index: if_index,
        has_v6: true,
        transport_app_id: &TRANSPORT_APP,
        excluded_app_ids: &[],
        strict_wfp: false,
    });
    // The tunnel-interface permits carry the genuine index (both
    // families — the plan's v4/v6 pair).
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

    // Engine layer: apply/teardown roundtrip on the real plan (the
    // wfp_plan_gates discipline — filters before the sublayer).
    let engine = Engine::open("AerisKsDeviceGate", false)
        .expect("admin rights (the adapter start already proved them)");
    let txn = engine.begin_transaction().expect("begin transaction");
    let sublayer_key = engine
        .add_sublayer(&sublayer_spec(&plan.sublayer))
        .expect("add sublayer");
    let (_sublayer, filter_specs) = plan_specs(&plan, sublayer_key);
    let mut receipts = Vec::with_capacity(filter_specs.len());
    for spec in &filter_specs {
        receipts.push(engine.add_filter(spec).expect("add plan filter"));
    }
    txn.commit().expect("commit transaction");
    println!(
        "strict plan on the real index applied: sublayer + {} filters",
        receipts.len()
    );
    for receipt in &receipts {
        engine.delete_filter(receipt.key).expect("delete filter");
    }
    engine
        .delete_sublayer(sublayer_key)
        .expect("delete sublayer");
    println!("teardown by key verified");

    // The device closes (idempotent; RAII would close on drop anyway).
    device.close().expect("device close");
    println!("adapter closed — gate complete");
}
