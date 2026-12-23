//! Prod validation against the owner's live Mihomo group topology (D-37).
//!
//! Gated test: set `AERIS_LIVE_PROXIES_JSON` to a dump of the reference
//! core's `/proxies` API endpoint (the reference controller runs locally),
//! e.g. from PowerShell:
//!
//! ```powershell
//! Invoke-RestMethod http://127.0.0.1:9090/proxies |
//!   ConvertTo-Json -Depth 6 | Set-Content live_proxies.json
//! ```
//!
//! Without the env var the test skips (same pattern as
//! `AERIS_LIVE_RULES_JSON` / `AERIS_XRAY_BIN`). The dump carries the
//! owner's real group and node names and is never committed.
//!
//! # Parity scope
//!
//! - `select` groups: the live `now` field is the owner's current pin; the
//!   engine must accept the pin and select it back (exact parity check).
//! - `load-balance` groups: the reference hashes keys with a per-process
//!   random seed (`hash/maphash`), so the exact member for a given host is
//!   not reproducible even between two runs of the reference. The engine
//!   checks are structural: member validity, per-key stickiness and
//!   distribution across members — not exact bucket parity.
//! - Only counts and indices are reported; profile values (group/node
//!   names) are never logged (logging policy, AGENTS §2).

use std::collections::BTreeSet;

use aeris_routing::{
    GroupKind, GroupSet, GroupSpec, LoadBalanceStrategy, NON_COUNTED_TARGETS, SelectionContext,
};
use serde_json::Value;

/// Maps the reference API proxy type name onto the Aeris group kind.
/// Returns None for non-group entries (protocols, builtins).
fn api_group_kind(api_type: &str) -> Option<GroupKind> {
    match api_type {
        "Selector" => Some(GroupKind::Select),
        "URLTest" => Some(GroupKind::UrlTest),
        "Fallback" => Some(GroupKind::Fallback),
        "LoadBalance" => Some(GroupKind::LoadBalance),
        _ => None,
    }
}

/// Reconstructs group specs from the `/proxies` dump.
fn reconstruct(dump: &Value) -> (Vec<GroupSpec>, Vec<String>, usize) {
    let proxies = dump
        .get("proxies")
        .and_then(Value::as_object)
        .expect("dump must contain a proxies object");
    let mut specs = Vec::new();
    let mut other_types = Vec::new();
    let mut groups = 0;
    // Deterministic iteration over the API object.
    let mut names: Vec<&String> = proxies.keys().collect();
    names.sort();
    for name in names {
        let entry = &proxies[name];
        let api_type = entry
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match api_group_kind(api_type) {
            Some(kind) => {
                groups += 1;
                let all: Vec<String> = entry
                    .get("all")
                    .and_then(Value::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let mut spec = GroupSpec::new(name.clone(), kind, all);
                if kind == GroupKind::LoadBalance {
                    // The live dump exposes no strategy for default-config
                    // groups; the reference default is consistent-hashing.
                    spec.strategy = LoadBalanceStrategy::default();
                }
                specs.push(spec);
            }
            None => other_types.push(api_type.to_owned()),
        }
    }
    (specs, other_types, groups)
}

/// Uppercases the reference builtin type names for the non-counted-target
/// comparison (the API reports `Direct`, `Reject`, ... while rule targets
/// use the config spelling).
fn builtin_upper(api_type: &str) -> Option<String> {
    match api_type {
        "Direct" => Some("DIRECT".to_owned()),
        "Reject" => Some("REJECT".to_owned()),
        "RejectDrop" => Some("REJECT-DROP".to_owned()),
        "Pass" => Some("PASS".to_owned()),
        "Compatible" => Some("COMPATIBLE".to_owned()),
        _ => None,
    }
}

#[test]
fn sanitized_owner_shape_corpus() {
    // Synthetic analog of the owner's live topology (stage-8 sanitization
    // practice: example names, no real endpoints): select groups over node
    // pools, a load-balance group, builtin-style members.
    let specs = vec![
        GroupSpec::new(
            "Manual",
            GroupKind::Select,
            vec!["node-a.example".to_owned(), "node-b.example".to_owned()],
        )
        .with_fixed("node-b.example"),
        GroupSpec::new(
            "Auto",
            GroupKind::UrlTest,
            vec!["node-a.example".to_owned(), "node-b.example".to_owned()],
        ),
        GroupSpec::new(
            "Balanced",
            GroupKind::LoadBalance,
            vec![
                "node-a.example".to_owned(),
                "node-b.example".to_owned(),
                "node-c.example".to_owned(),
                "node-d.example".to_owned(),
            ],
        ),
    ];
    let mut set = GroupSet::compile(&specs).expect("sanitized corpus compiles");
    assert_eq!(set.len(), 3);

    // The fixed pin is honoured by the select group.
    let selected = set.get_mut("Manual").expect("manual").select(
        &aeris_routing::MemberHealthTable::new(),
        &SelectionContext::new(0),
        true,
    );
    assert_eq!(selected.name, "node-b.example");

    // The load-balance group distributes across sites deterministically
    // per eTLD+1 key and stays sticky per key. Subdomains of one site
    // share the key by design (reference parity), so the sample uses
    // distinct registrable domains.
    let mut seen = BTreeSet::new();
    for i in 0..40 {
        let host = format!("host{i}.site{i}.example{i}.net");
        let selected = set.get_mut("Balanced").expect("balanced").select(
            &aeris_routing::MemberHealthTable::new(),
            &SelectionContext::new(0).with_host(&host),
            true,
        );
        seen.insert(selected.name);
    }
    assert!(seen.len() >= 2, "distribution too flat: {seen:?}");
}

#[test]
fn live_owner_topology() {
    let Ok(path) = std::env::var("AERIS_LIVE_PROXIES_JSON") else {
        eprintln!("skip: AERIS_LIVE_PROXIES_JSON not set (prod topology unavailable)");
        return;
    };
    let text = std::fs::read_to_string(&path).expect("read live proxies dump");
    let dump: Value = serde_json::from_str(&text).expect("parse live proxies dump");
    let (specs, other_types, group_count) = reconstruct(&dump);

    // The whole owner topology must compile through the Aeris engine.
    let mut set = GroupSet::compile(&specs).expect("live topology must compile");
    assert_eq!(set.len(), group_count);
    assert!(!set.is_empty());

    // Builtin coverage: every builtin type the owner runs must be
    // represented in the non-counted-target parity list (PassRule is
    // deliberately absent — the reference counts its dial failures).
    let builtins: BTreeSet<String> = other_types
        .iter()
        .filter_map(|t| builtin_upper(t))
        .collect();
    for builtin in &builtins {
        assert!(
            NON_COUNTED_TARGETS.contains(&builtin.as_str()),
            "builtin {builtin} missing from NON_COUNTED_TARGETS"
        );
    }
    // Report counts only — never profile values (logging policy).
    eprintln!(
        "live topology: {group_count} groups compiled, {} other entries ({} builtins recognized)",
        other_types.len(),
        builtins.len()
    );

    let mut selector_pin_checks = 0;
    let mut lb_groups = 0;
    for spec in &specs {
        let kind = set.get(&spec.name).expect("compiled group").kind();
        match kind {
            GroupKind::Select => {
                // The live `now` is the owner's pin; find it in the dump.
                let entry = dump
                    .get("proxies")
                    .and_then(Value::as_object)
                    .expect("proxies object")
                    .get(&spec.name)
                    .expect("group entry");
                let Some(now) = entry.get("now").and_then(Value::as_str) else {
                    continue;
                };
                if now.is_empty() {
                    continue;
                }
                // The pin must be a member and must select back.
                let group_mut = set.get_mut(&spec.name).expect("group");
                group_mut.set_selected(now).expect("live pin is a member");
                let selected = group_mut.select(
                    &aeris_routing::MemberHealthTable::new(),
                    &SelectionContext::new(0),
                    true,
                );
                assert_eq!(selected.name, now, "pin round-trip failed");
                selector_pin_checks += 1;
            }
            GroupKind::LoadBalance => {
                lb_groups += 1;
                let health = aeris_routing::MemberHealthTable::new();
                // Structural checks: valid member, per-key stickiness,
                // distribution (exact bucket parity is impossible — the
                // reference seeds its hash per process).
                let host = "stickiness.example".to_owned();
                let ctx = SelectionContext::new(0).with_host(&host);
                let first = set
                    .get_mut(&spec.name)
                    .expect("group")
                    .select(&health, &ctx, true)
                    .name;
                for _ in 0..5 {
                    assert_eq!(
                        set.get_mut(&spec.name)
                            .expect("group")
                            .select(&health, &ctx, true)
                            .name,
                        first
                    );
                }
                if set.get(&spec.name).expect("group").members().len() >= 4 {
                    let mut seen = BTreeSet::new();
                    for i in 0..40 {
                        let host = format!("dist{i}.site{i}.example{i}.net");
                        let ctx = SelectionContext::new(0).with_host(&host);
                        seen.insert(
                            set.get_mut(&spec.name)
                                .expect("group")
                                .select(&health, &ctx, true)
                                .name,
                        );
                    }
                    assert!(seen.len() >= 2, "LB distribution too flat");
                }
            }
            GroupKind::UrlTest | GroupKind::Fallback => {
                // Not present in the owner topology today; the engine path
                // is covered by the unit/integration suites.
            }
        }
    }
    eprintln!(
        "live sampling: {selector_pin_checks} selector pin round-trips, {lb_groups} load-balance groups verified structurally"
    );
    assert!(
        selector_pin_checks > 0,
        "the owner topology must contain selectors"
    );
}
