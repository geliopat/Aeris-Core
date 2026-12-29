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
//!
//! # Network safety discipline (incident lesson, 2026-12-28)
//!
//! A live gate must NEVER be able to break the host network. Every
//! probe Block filter carries [`inert_block_condition`] (cannot match
//! live traffic) and a [`CleanupGuard`] reaps recorded objects even
//! during panic unwinding. A condition-less ALE_AUTH_CONNECT_V4 Block
//! filter blocks ALL new outbound TCP/UDP on the host; removal
//! required a host reboot (measured during slice 12-4 development).

use aeris_wfp::{
    ConditionField, ConditionSpec, Engine, FilterSpec, Guid, MatchType, SublayerSpec, WfpAction,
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

/// A unique per-run probe name suffix (GUID — no collisions across
/// runs; the gate never touches another probe's objects).
fn probe_suffix() -> String {
    aeris_wfp::Guid::random()
        .expect("UuidCreate")
        .to_canonical_string()
}

fn describe(code: u32) -> String {
    match error_name(code) {
        Some(name) => format!("{code:#010x} ({name})"),
        None => format!("{code:#010x}"),
    }
}

/// Conditions that can NEVER match live traffic, attached to every
/// probe Block filter: remote port 0 is reserved and cannot appear on
/// a real connect flow, so even if a panic leaks the filter before
/// cleanup it cannot affect the host network. Incident lesson: a
/// condition-less ALE_AUTH_CONNECT_V4 Block filter blocks ALL new
/// outbound TCP/UDP on the host (removal required a reboot) — never
/// create one, guarded or not.
fn inert_block_condition() -> Vec<ConditionSpec> {
    vec![ConditionSpec {
        field: ConditionField::IpRemotePort,
        match_type: MatchType::Equal,
        value: WfpValue::Uint16(0),
    }]
}

/// RAII cleanup backstop: deletes recorded probe objects on drop —
/// including during panic unwinding — so a crashed gate never leaves
/// objects on the host. Best-effort by contract: deletion failures
/// print a LEFTOVER line, never panic (a panic inside a panicking
/// test aborts the process). The happy path acknowledges the records
/// ([`CleanupGuard::forget_all`]) after the test's own explicit
/// teardown, so a clean run prints nothing.
struct CleanupGuard<'a> {
    engine: &'a Engine,
    filters: Vec<(String, Guid)>,
    sublayers: Vec<(String, Guid)>,
}

impl<'a> CleanupGuard<'a> {
    fn new(engine: &'a Engine) -> Self {
        Self {
            engine,
            filters: Vec::new(),
            sublayers: Vec::new(),
        }
    }

    /// Record a filter so the drop reaps it if the test does not.
    fn record_filter(&mut self, name: &str, key: Guid) {
        self.filters.push((name.to_owned(), key));
    }

    /// Record a sublayer so the drop reaps it if the test does not.
    fn record_sublayer(&mut self, name: &str, key: Guid) {
        self.sublayers.push((name.to_owned(), key));
    }

    /// Happy path: the objects were explicitly deleted by the test —
    /// forget the records so the drop does not re-delete them (the
    /// second delete would fail and print a misleading LEFTOVER).
    fn forget_all(&mut self) {
        self.filters.clear();
        self.sublayers.clear();
    }
}

impl Drop for CleanupGuard<'_> {
    fn drop(&mut self) {
        // Filters first, sublayers last (a sublayer with filters on
        // it cannot be deleted before those filters are gone).
        for (name, key) in self.filters.drain(..) {
            if let Err(err) = self.engine.delete_filter(key) {
                eprintln!("LEFTOVER: filter {name} ({key}) could not be deleted: {err}");
            }
        }
        for (name, key) in self.sublayers.drain(..) {
            if let Err(err) = self.engine.delete_sublayer(key) {
                eprintln!("LEFTOVER: sublayer {name} ({key}) could not be deleted: {err}");
            }
        }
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
    // Panic backstop: everything recorded is reaped on unwind.
    let mut guard = CleanupGuard::new(&engine);
    // Transaction: sublayer + a hard permit + a default block, then
    // teardown by recorded key (the persistent-mode cleanup path).
    let txn = engine.begin_transaction().expect("begin transaction");
    let sublayer_key = engine
        .add_sublayer(&SublayerSpec {
            display_name: "AerisProbe".to_owned(),
            weight: u16::MAX,
        })
        .expect("add sublayer");
    guard.record_sublayer("AerisProbe", sublayer_key);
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
    guard.record_filter("AerisProbe: permit", permit.key);
    let block = engine
        .add_filter(&FilterSpec {
            display_name: "AerisProbe: block".to_owned(),
            layer: WfpLayer::AleAuthConnectV4,
            sublayer_key,
            flags: 0,
            action: WfpAction::Block,
            weight: 10,
            // Inert conditions: even a leaked block filter cannot
            // match live traffic (see `inert_block_condition`).
            conditions: inert_block_condition(),
        })
        .expect("add block filter");
    guard.record_filter("AerisProbe: block", block.key);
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
    guard.forget_all();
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

/// Slice 12-4 enumeration roundtrip (dynamic session): create
/// sublayer + filters with unique names → enumerate → the records
/// carry the recorded keys/names → delete by key → enumerate → gone.
///
/// This gate is ALSO the verification surface of the SDK release
/// protocol in `drain_filters`/`drain_sublayers` (cursor batches;
/// `FwpmFreeMemory0` on the pointer ARRAY only — the array owns the
/// entries, freeing one individually corrupts the heap, measured on
/// the elevated host): a wrong protocol crashes the process here or
/// leaks per call — the elevated host runs the full loop several
/// times to shake both out.
///
/// Network safety: every Block filter carries [`inert_block_condition`]
/// (cannot match live traffic) and the [`CleanupGuard`] reaps recorded
/// objects even during panic unwinding — a crashed gate must never
/// leave a traffic-affecting orphan on the host (incident lesson).
#[test]
fn enumerate_roundtrip_lists_and_removes_objects() {
    let Some(()) = gate() else { return };
    let Ok(engine) = Engine::open("AerisProbe", false) else {
        println!("no admin rights — enumeration needs elevation, skipped explicitly");
        return;
    };
    let mut guard = CleanupGuard::new(&engine);
    for round in 0..3 {
        let suffix = format!("{}-r{round}", probe_suffix());
        let sublayer_name = format!("AerisGateProbe:{suffix}");
        let txn = engine.begin_transaction().expect("begin transaction");
        let sublayer_key = engine
            .add_sublayer(&SublayerSpec {
                display_name: sublayer_name.clone(),
                weight: u16::MAX,
            })
            .expect("add sublayer");
        guard.record_sublayer(&sublayer_name, sublayer_key);
        let permit = engine
            .add_filter(&FilterSpec {
                display_name: format!("{sublayer_name}: permit"),
                layer: WfpLayer::AleAuthConnectV4,
                sublayer_key,
                flags: 8,
                action: WfpAction::Permit,
                weight: 13,
                conditions: vec![],
            })
            .expect("add permit filter");
        guard.record_filter(&format!("{sublayer_name}: permit"), permit.key);
        let block = engine
            .add_filter(&FilterSpec {
                display_name: format!("{sublayer_name}: block"),
                layer: WfpLayer::AleAuthConnectV4,
                sublayer_key,
                flags: 0,
                action: WfpAction::Block,
                weight: 10,
                conditions: inert_block_condition(),
            })
            .expect("add block filter");
        guard.record_filter(&format!("{sublayer_name}: block"), block.key);
        txn.commit().expect("commit transaction");

        // Enumeration sees the fresh objects (identity + keys).
        let filters = engine.enumerate_filters().expect("enumerate filters");
        let found: Vec<_> = filters
            .iter()
            .filter(|f| f.display_name.starts_with(&sublayer_name))
            .collect();
        assert_eq!(found.len(), 2, "round {round}: both probes must be visible");
        let keys: Vec<_> = found.iter().map(|f| f.key).collect();
        assert!(keys.contains(&permit.key) && keys.contains(&block.key));
        let block_record = found
            .iter()
            .find(|f| f.display_name.ends_with(": block"))
            .expect("block record");
        // FWP_ACTION_BLOCK = 0x1001 (pinned oracle vector —
        // `scalar_constants_match_pinned_references`).
        assert_eq!(block_record.action_type, 0x1001);
        assert_eq!(block_record.sublayer_key, sublayer_key);

        let sublayers = engine.enumerate_sublayers().expect("enumerate sublayers");
        let sublayer = sublayers
            .iter()
            .find(|s| s.key == sublayer_key)
            .expect("sublayer record");
        assert_eq!(sublayer.display_name, sublayer_name);

        // Teardown by recorded keys, then the enumeration confirms.
        engine.delete_filter(permit.key).expect("delete permit");
        engine.delete_filter(block.key).expect("delete block");
        engine
            .delete_sublayer(sublayer_key)
            .expect("delete sublayer");
        guard.forget_all();
        let filters = engine.enumerate_filters().expect("re-enumerate filters");
        assert!(
            !filters
                .iter()
                .any(|f| f.display_name.starts_with(&sublayer_name)),
            "round {round}: probes must be gone after teardown"
        );
        let sublayers = engine
            .enumerate_sublayers()
            .expect("re-enumerate sublayers");
        assert!(
            !sublayers.iter().any(|s| s.key == sublayer_key),
            "round {round}: sublayer must be gone after teardown"
        );
    }
    println!("enumeration roundtrip verified (3 rounds — release protocol exercised)");
}

/// Slice 12-4 orphan scenario (persistent session): objects created
/// by a dropped persistent session SURVIVE (the orphan the startup
/// cleanup must reap) → a fresh persistent enumeration finds them →
/// the key-based cleanup removes them. Failures print the leftover
/// keys explicitly (never leave orphans silently on the host).
///
/// Network safety: the leak filter carries [`inert_block_condition`]
/// (cannot match live traffic) AND the [`CleanupGuard`] holds a
/// dedicated cleanup engine that outlives every phase — recorded
/// objects are reaped even during panic unwinding. The incident (a
/// condition-less persistent Block orphan breaking the host network
/// until reboot) must never reproduce from a gate.
#[test]
fn persistent_orphans_survive_and_key_cleanup_reaps_them() {
    let Some(()) = gate() else { return };
    // The cleanup engine outlives every phase and backs the guard:
    // a failed admin check doubles as the elevation skip.
    let Ok(cleanup_engine) = Engine::open("AerisOrphanCleanup", false) else {
        println!("no admin rights — the orphan scenario needs elevation, skipped explicitly");
        return;
    };
    let mut guard = CleanupGuard::new(&cleanup_engine);
    let suffix = probe_suffix();
    let sublayer_name = format!("AerisOrphanProbe:{suffix}");
    // Phase 1: persistent session creates objects, then drops (the
    // objects survive — the crash/orphan shape of the persistent mode).
    {
        let engine = Engine::open(&format!("AerisOrphanProbe:{suffix}"), true)
            .expect("open persistent engine");
        let txn = engine.begin_transaction().expect("begin transaction");
        let sublayer_key = engine
            .add_sublayer(&SublayerSpec {
                display_name: sublayer_name.clone(),
                weight: u16::MAX,
            })
            .expect("add sublayer");
        guard.record_sublayer(&sublayer_name, sublayer_key);
        let leak = engine
            .add_filter(&FilterSpec {
                display_name: format!("{sublayer_name}: leak"),
                layer: WfpLayer::AleAuthConnectV4,
                sublayer_key,
                flags: 0,
                action: WfpAction::Block,
                weight: 10,
                conditions: inert_block_condition(),
            })
            .expect("add orphan filter");
        guard.record_filter(&format!("{sublayer_name}: leak"), leak.key);
        txn.commit().expect("commit transaction");
        println!(
            "orphans created: sublayer {sublayer_key}, filter {}",
            leak.key
        );
        // Drop: the persistent session's objects outlive the handle.
    }
    // Phase 2: a fresh persistent session enumerates the orphans.
    let engine = Engine::open(&format!("AerisOrphanProbe2:{suffix}"), true)
        .expect("reopen persistent engine");
    let filters = engine
        .enumerate_filters()
        .expect("enumerate after crash shape");
    let orphans: Vec<_> = filters
        .iter()
        .filter(|f| f.display_name.starts_with(&sublayer_name))
        .collect();
    assert_eq!(orphans.len(), 1, "the orphan filter must survive the drop");
    let sublayers = engine.enumerate_sublayers().expect("enumerate sublayers");
    let orphan_sublayer = sublayers
        .iter()
        .find(|s| s.display_name == sublayer_name)
        .expect("the orphan sublayer must survive the drop");
    // Phase 3: key-based cleanup (filters first, sublayer last).
    for orphan in orphans {
        if let Err(err) = engine.delete_filter(orphan.key) {
            println!(
                "LEFTOVER: filter {} could not be deleted: {err}",
                orphan.key
            );
        }
    }
    if let Err(err) = engine.delete_sublayer(orphan_sublayer.key) {
        println!(
            "LEFTOVER: sublayer {} could not be deleted: {err}",
            orphan_sublayer.key
        );
    }
    // Confirm the cleanup.
    let filters = engine.enumerate_filters().expect("re-enumerate filters");
    let left = filters
        .iter()
        .filter(|f| f.display_name.starts_with(&sublayer_name))
        .count();
    assert_eq!(left, 0, "no orphan filter may remain (see LEFTOVER lines)");
    let sublayers = engine
        .enumerate_sublayers()
        .expect("re-enumerate sublayers");
    assert!(
        !sublayers.iter().any(|s| s.display_name == sublayer_name),
        "no orphan sublayer may remain (see LEFTOVER lines)"
    );
    // Only now forget: any panic above still lets the guard reap.
    guard.forget_all();
    println!("persistent orphan scenario verified (survive → enumerate → reap)");
}
