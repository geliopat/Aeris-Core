#![cfg(windows)]
//! Env-gated plan-driven WFP integration gates (TUN-02, P3-C C.5d):
//! build the Kill Switch plan (pure domain data), map it through the
//! `wfp_bridge`, and apply it through the `aeris-wfp` engine — the
//! end-to-end path on real Windows.
//!
//! Precedent: `aeris-wfp/tests/wfp_live_gates.rs` and
//! `aeris-wintun/tests/wintun_live_gates.rs` — the test skips itself
//! unless `AERIS_WFP_LIVE` is set. Engine administration requires
//! admin rights (F4, PARITY §9.3): without them the gates print an
//! explicit skip — never panic/hang (fail-closed, D-35).
//!
//! Run manually on an elevated shell:
//! `$env:AERIS_WFP_LIVE = "1"; cargo test -p aeris-tun --test wfp_plan_gates -- --nocapture`

use aeris_tun::{KillSwitchMode, WfpPlan, WfpPlanInput, plan_specs, sublayer_spec};
use aeris_wfp::Engine;

/// Transport app identity for the probe plans (an arbitrary 8-byte
/// blob — in a dynamic session it creates a filter matching nothing).
static TRANSPORT_APP: [u8; 8] = [0xA5; 8];

/// The env gate: `false` skips the test.
fn gate_enabled() -> bool {
    if std::env::var_os("AERIS_WFP_LIVE").is_none() {
        eprintln!("skip: no AERIS_WFP_LIVE");
        return false;
    }
    true
}

fn probe_plan(mode: KillSwitchMode) -> WfpPlan {
    WfpPlan::build(&WfpPlanInput {
        mode,
        tun_if_index: 42,
        has_v6: true,
        transport_app_id: &TRANSPORT_APP,
        excluded_app_ids: &[],
        strict_wfp: false,
    })
}

#[test]
fn strict_plan_apply_and_teardown_roundtrip() {
    if !gate_enabled() {
        return;
    }
    // Domain layer: the plan is pure data (no policy decision lives
    // in this gate — the builder was tested in the killswitch suite).
    let plan = probe_plan(KillSwitchMode::Strict);
    // Engine layer: without admin rights the open fails explicitly.
    let Ok(engine) = Engine::open("AerisPlanGate", false) else {
        println!("no admin rights — plan roundtrip needs elevation, skipped explicitly");
        return;
    };
    // Bridge layer: the applier creates the sublayer first, records
    // its key, then maps every filter against that key.
    let txn = engine.begin_transaction().expect("begin transaction");
    let sublayer_key = engine
        .add_sublayer(&sublayer_spec(&plan.sublayer))
        .expect("add sublayer");
    let (_sublayer, filter_specs) = plan_specs(&plan, sublayer_key);
    assert_eq!(filter_specs.len(), plan.filters.len());
    let mut receipts = Vec::with_capacity(filter_specs.len());
    for spec in &filter_specs {
        receipts.push(engine.add_filter(spec).expect("add plan filter"));
    }
    txn.commit().expect("commit transaction");
    println!(
        "strict plan applied: sublayer + {} filters (hard transport permits intact)",
        receipts.len()
    );
    // Teardown by recorded keys (filters before the sublayer).
    for receipt in &receipts {
        engine.delete_filter(receipt.key).expect("delete filter");
    }
    engine
        .delete_sublayer(sublayer_key)
        .expect("delete sublayer");
    println!("teardown by key verified");
}

#[test]
fn off_mode_plan_applies_sublayer_only() {
    if !gate_enabled() {
        return;
    }
    let Ok(engine) = Engine::open("AerisPlanGateOff", false) else {
        println!("no admin rights — off-mode roundtrip needs elevation, skipped explicitly");
        return;
    };
    let plan = probe_plan(KillSwitchMode::Off);
    // Off mode: zero filters — the empty transaction still commits
    // (the guard's no-op path) and the sublayer tears down cleanly.
    assert!(plan.filters.is_empty());
    let txn = engine.begin_transaction().expect("begin");
    let key = engine
        .add_sublayer(&sublayer_spec(&plan.sublayer))
        .expect("add sublayer");
    let (_sublayer, filters) = plan_specs(&plan, key);
    assert!(filters.is_empty());
    txn.commit().expect("commit empty");
    engine.delete_sublayer(key).expect("delete sublayer");
    println!("off-mode plan: sublayer only, zero filters, teardown ok");
}
