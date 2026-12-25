#![cfg(windows)]
//! Env-gated live gates for the WFP boundary (TUN-02 Kill Switch
//! runtime, P3-C C.5c).
//!
//! Precedent: `wintun_live_gates.rs` — the test skips itself unless
//! `AERIS_WFP_LIVE` is set. `fwpuclnt.dll` is a system DLL (always
//! present), but engine administration requires admin rights: without
//! them the engine open MUST fail with an explicit typed error
//! (`E_ACCESSDENIED`) — never panic/hang (fail-closed, D-35). With
//! admin the full lifecycle runs. The dev host has no admin rights
//! (F4, PARITY §9.3): these gates are the documented manual path.
//!
//! Run manually on an elevated shell:
//! `$env:AERIS_WFP_LIVE = "1"; cargo test -p aeris-wfp --test wfp_live_gates -- --nocapture`

use aeris_wfp::{
    ConditionField, ConditionSpec, Engine, FilterSpec, MatchType, SublayerSpec, WfpAction,
    WfpError, WfpLayer, WfpValue, error_name,
};

/// The env gate: `None` skips the test.
fn gate() -> Option<()> {
    if std::env::var_os("AERIS_WFP_LIVE").is_none() {
        eprintln!("skip: no AERIS_WFP_LIVE");
        return None;
    }
    Some(())
}

fn describe(code: u32) -> String {
    match error_name(code) {
        Some(name) => format!("{code:#010x} ({name})"),
        None => format!("{code:#010x}"),
    }
}

#[test]
fn engine_open_requires_admin_or_fails_explicitly() {
    let Some(()) = gate() else { return };
    match Engine::open("AerisProbe", false) {
        Ok(_engine) => {
            // Admin rights present: the dynamic session opened and
            // closes on drop (teardown path exercised).
            println!("engine opened (admin) — dynamic session lifecycle ok");
        }
        Err(WfpError::EngineOpen(code)) => {
            // No admin: the failure MUST be explicit and typed.
            println!(
                "engine open refused ({}) — explicit failure verified",
                describe(code)
            );
        }
        Err(other) => panic!("unexpected engine open error: {other}"),
    }
}

#[test]
fn apply_plan_and_teardown_roundtrip() {
    let Some(()) = gate() else { return };
    let Ok(engine) = Engine::open("AerisProbe", false) else {
        println!("no admin rights — apply roundtrip needs elevation, skipped explicitly");
        return;
    };
    // Transaction: sublayer + a hard permit + a default block, then
    // teardown by recorded key (the persistent-mode cleanup path).
    let txn = engine.begin_transaction().expect("begin transaction");
    let sublayer_key = engine
        .add_sublayer(&SublayerSpec {
            display_name: "AerisProbe".to_owned(),
            weight: u16::MAX,
        })
        .expect("add sublayer");
    let permit = engine
        .add_filter(&FilterSpec {
            display_name: "AerisProbe: permit".to_owned(),
            layer: WfpLayer::AleAuthConnectV4,
            sublayer_key,
            flags: 8, // CLEAR_ACTION_RIGHT (hard permit shape)
            action: WfpAction::Permit,
            weight: 13,
            conditions: vec![ConditionSpec {
                field: ConditionField::IpRemotePort,
                match_type: MatchType::Equal,
                value: WfpValue::Uint16(443),
            }],
        })
        .expect("add permit filter");
    let block = engine
        .add_filter(&FilterSpec {
            display_name: "AerisProbe: block".to_owned(),
            layer: WfpLayer::AleAuthConnectV4,
            sublayer_key,
            flags: 0,
            action: WfpAction::Block,
            weight: 10,
            conditions: vec![],
        })
        .expect("add block filter");
    txn.commit().expect("commit transaction");
    println!(
        "roundtrip applied: sublayer {sublayer_key}, filters {} / {}",
        permit.id, block.id
    );
    // Teardown by key (order: filters before the sublayer).
    engine.delete_filter(permit.key).expect("delete permit");
    engine.delete_filter(block.key).expect("delete block");
    engine
        .delete_sublayer(sublayer_key)
        .expect("delete sublayer");
    println!("teardown by key verified");
}

#[test]
fn transaction_guard_aborts_without_commit() {
    let Some(()) = gate() else { return };
    let Ok(engine) = Engine::open("AerisProbe", false) else {
        println!("no admin rights — abort path needs elevation, skipped explicitly");
        return;
    };
    // Begin, touch nothing, drop the guard uncommitted: the drop
    // aborts. A subsequent transaction on the same engine must work
    // (the abandoned one released its lock).
    {
        let _txn = engine.begin_transaction().expect("begin");
        // dropped without commit → abort on drop.
    }
    let txn = engine
        .begin_transaction()
        .expect("second begin after abort");
    txn.commit().expect("second commit");
    println!("uncommitted guard aborted; follow-up transaction committed");
}

#[test]
fn app_id_resolution_from_own_executable() {
    let Some(()) = gate() else { return };
    // Engine-independent resolution; the blob is the WFP identity of
    // the test executable.
    let exe = std::env::current_exe().expect("current exe");
    match Engine::get_app_id(&exe) {
        Ok(blob) => {
            assert!(!blob.is_empty(), "AppId blob must not be empty");
            println!("AppId resolved: {} bytes", blob.len());
        }
        Err(WfpError::GetAppId(code)) => {
            println!(
                "AppId resolution refused ({}) — explicit failure",
                describe(code)
            );
        }
        Err(other) => panic!("unexpected AppId error: {other}"),
    }
}
