//! Integration tests for the group selection engine and its interaction
//! with the rule chain (stage 8, sub-item 2).

use std::net::IpAddr;

use aeris_routing::{
    ChainRule, DEFAULT_TEST_URL, GroupCompileError, GroupKind, GroupKindError, GroupSet, GroupSpec,
    HashKeyMode, HealthPolicy, HealthState, LoadBalanceStrategy, MemberHealthTable, Metadata,
    NO_DELAY, ProbeOutcome, RuleChain, RuleProviderSet, RuleSource, SelectionContext, SetError,
    UrlProber, parse_status_spec, run_health_round,
};

fn members(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("ip fixture")
}

/// Health table with canned alive/delay states for the reference test URL.
fn table(entries: &[(&str, bool, u16)]) -> MemberHealthTable {
    let mut table = MemberHealthTable::new();
    for (member, alive, delay) in entries {
        let outcome = if *alive {
            ProbeOutcome::Alive {
                delay_ms: u32::from(*delay),
                status: Some(204),
            }
        } else {
            ProbeOutcome::Failed
        };
        table.record(member, DEFAULT_TEST_URL, outcome, None);
    }
    table
}

#[test]
fn compile_mixed_set_and_lookup() {
    let set = GroupSet::compile(&[
        GroupSpec::new("manual", GroupKind::Select, members(&["node-a", "node-b"])),
        GroupSpec::new(
            "auto",
            GroupKind::UrlTest,
            members(&["node-a", "node-b", "node-c"]),
        ),
        GroupSpec::new(
            "backup",
            GroupKind::Fallback,
            members(&["node-a", "node-b"]),
        ),
        GroupSpec::new(
            "balanced",
            GroupKind::LoadBalance,
            members(&["node-a", "node-b", "node-c"]),
        ),
    ])
    .expect("mixed set compiles");
    assert_eq!(set.len(), 4);
    assert!(!set.is_empty());
    assert!(set.get("missing").is_none());
    assert_eq!(set.get("auto").expect("auto").kind(), GroupKind::UrlTest);
    assert_eq!(
        set.names().collect::<Vec<_>>(),
        vec!["auto", "backup", "balanced", "manual"]
    );
}

#[test]
fn selection_through_group_set_mut() {
    let mut set = GroupSet::compile(&[
        GroupSpec::new("manual", GroupKind::Select, members(&["a", "b", "c"])),
        GroupSpec::new("auto", GroupKind::UrlTest, members(&["a", "b", "c"])),
        GroupSpec::new("backup", GroupKind::Fallback, members(&["a", "b", "c"])),
    ])
    .expect("compiles");
    let health = table(&[("a", false, 0), ("b", true, 30), ("c", true, 90)]);
    let ctx = SelectionContext::new(0);

    // select: first member without a pin.
    let selected = set
        .get_mut("manual")
        .expect("manual")
        .select(&health, &ctx, true);
    assert_eq!(selected.name, "a");

    // url-test: fastest alive member.
    let selected = set
        .get_mut("auto")
        .expect("auto")
        .select(&health, &ctx, true);
    assert_eq!(selected.name, "b");

    // fallback: first alive in order.
    let selected = set
        .get_mut("backup")
        .expect("backup")
        .select(&health, &ctx, true);
    assert_eq!(selected.name, "b");
}

#[test]
fn rule_decision_resolves_through_groups() {
    // The runtime flow: a rule decision names a group; the group names a
    // member node. Verify the two engines compose through public names.
    let rules = RuleChain::compile(
        &[
            ChainRule::new("DOMAIN-SUFFIX,video.example,Streaming", RuleSource::User),
            ChainRule::new("MATCH,Manual", RuleSource::Provider),
        ],
        &std::collections::BTreeMap::new(),
        &RuleProviderSet::new(),
    )
    .expect("rules compile");
    let mut set = GroupSet::compile(&[
        GroupSpec::new(
            "Streaming",
            GroupKind::UrlTest,
            members(&["node-helsinki", "node-ams"]),
        ),
        GroupSpec::new("Manual", GroupKind::Select, members(&["node-ru"])),
    ])
    .expect("groups compile");

    let mut md = Metadata::new().with_domain("watch.video.example");
    let decision = rules.first_match(&mut md, None).expect("match");
    assert_eq!(decision.target, "Streaming");
    let group = set.get(decision.target).expect("group exists");
    assert_eq!(group.kind(), GroupKind::UrlTest);

    // MATCH target resolves to the pinned select group.
    let mut md = Metadata::new().with_domain("other.example");
    let decision = rules.first_match(&mut md, None).expect("match");
    let group = set.get(decision.target).expect("group exists");
    assert_eq!(group.kind(), GroupKind::Select);
    // No pin on Manual: first member.
    let selected = set.get_mut("Manual").expect("manual").select(
        &MemberHealthTable::new(),
        &SelectionContext::new(0),
        true,
    );
    assert_eq!(selected.name, "node-ru");
}

#[test]
fn health_round_drives_selection() {
    // Injected prober feeds the health table; the url-test group then
    // follows the measurements.
    struct CannedProber;
    impl UrlProber for CannedProber {
        fn probe(&mut self, member: &str, _url: &str, _timeout_ms: u64) -> ProbeOutcome {
            match member {
                "fast" => ProbeOutcome::Alive {
                    delay_ms: 25,
                    status: Some(204),
                },
                "slow" => ProbeOutcome::Alive {
                    delay_ms: 300,
                    status: Some(204),
                },
                _ => ProbeOutcome::Failed,
            }
        }
    }
    let names: Vec<String> = members(&["fast", "slow", "dead"]);
    let mut health = MemberHealthTable::new();
    let mut prober = CannedProber;
    run_health_round(
        &mut health,
        &mut prober,
        &names,
        DEFAULT_TEST_URL,
        None,
        5_000,
    );
    assert_eq!(
        health
            .get("dead")
            .expect("dead")
            .last_delay_for_test_url(DEFAULT_TEST_URL),
        NO_DELAY
    );

    let mut set = GroupSet::compile(&[GroupSpec::new("auto", GroupKind::UrlTest, names.clone())])
        .expect("compiles");
    let selected =
        set.get_mut("auto")
            .expect("auto")
            .select(&health, &SelectionContext::new(0), true);
    assert_eq!(selected.name, "fast");
}

#[test]
fn expected_status_gates_health_results() {
    // A member whose probe returns an unexpected status is dead for the
    // group's expected-status restriction.
    struct StatusProber(u16);
    impl UrlProber for StatusProber {
        fn probe(&mut self, _member: &str, _url: &str, _timeout_ms: u64) -> ProbeOutcome {
            ProbeOutcome::Alive {
                delay_ms: 10,
                status: Some(self.0),
            }
        }
    }
    let ranges = parse_status_spec("200/302").expect("ranges").expect("some");
    let names: Vec<String> = members(&["ok", "wrong"]);
    let mut health = MemberHealthTable::new();
    let mut prober = StatusProber(404);
    run_health_round(
        &mut health,
        &mut prober,
        &names,
        DEFAULT_TEST_URL,
        Some(&ranges),
        5_000,
    );
    // Both members returned 404: both dead for the restriction.
    assert!(
        !health
            .get("ok")
            .expect("ok")
            .alive_for_test_url(DEFAULT_TEST_URL)
    );

    let mut prober = StatusProber(204);
    run_health_round(
        &mut health,
        &mut prober,
        &names,
        DEFAULT_TEST_URL,
        Some(&ranges),
        5_000,
    );
    // 204 is still outside 200/302: still dead.
    assert!(
        !health
            .get("ok")
            .expect("ok")
            .alive_for_test_url(DEFAULT_TEST_URL)
    );

    let mut prober = StatusProber(302);
    run_health_round(
        &mut health,
        &mut prober,
        &names,
        DEFAULT_TEST_URL,
        Some(&ranges),
        5_000,
    );
    assert!(
        health
            .get("ok")
            .expect("ok")
            .alive_for_test_url(DEFAULT_TEST_URL)
    );
}

#[test]
fn dial_failure_policy_integration() {
    // The group policy feeds the health state: select groups never auto
    // check; url-test groups escalate after the configured failures.
    let set = GroupSet::compile(&[
        GroupSpec::new("manual", GroupKind::Select, members(&["a"])),
        GroupSpec::new("auto", GroupKind::UrlTest, members(&["a", "b"])),
    ])
    .expect("compiles");
    let select_policy = set.get("manual").expect("select").policy();
    assert_eq!(select_policy.interval_secs, 0);
    let auto_policy = set.get("auto").expect("auto").policy();
    assert_eq!(auto_policy, HealthPolicy::default());
    assert_eq!(auto_policy.fail_window_ms, 5_000);

    let mut state = HealthState::new();
    let mut triggered = 0;
    for now in [1_000, 1_100, 1_200, 1_300] {
        if state.on_dial_failed(aeris_routing::DialFailureKind::Transport, &auto_policy, now) {
            triggered += 1;
        }
    }
    assert_eq!(triggered, 0);
    // Fifth failure inside the window escalates.
    assert!(state.on_dial_failed(
        aeris_routing::DialFailureKind::Transport,
        &auto_policy,
        1_500
    ));
}

#[test]
fn load_balance_strategies_through_public_api() {
    let mut set = GroupSet::compile(&[
        GroupSpec::new("rr", GroupKind::LoadBalance, members(&["a", "b", "c"]))
            .with_strategy(LoadBalanceStrategy::RoundRobin),
        GroupSpec::new("ch", GroupKind::LoadBalance, members(&["a", "b", "c"]))
            .with_strategy(LoadBalanceStrategy::ConsistentHashing),
        GroupSpec::new("sticky", GroupKind::LoadBalance, members(&["a", "b", "c"]))
            .with_strategy(LoadBalanceStrategy::StickySessions),
        GroupSpec::new(
            "user-pin",
            GroupKind::LoadBalance,
            members(&["a", "b", "c"]),
        )
        .with_hash_key(HashKeyMode::InUser),
    ])
    .expect("compiles");
    let health = table(&[("a", true, 0), ("b", true, 0), ("c", true, 0)]);

    // Round-robin advances on the dial path.
    let seen: Vec<String> = (0..4)
        .map(|_| {
            set.get_mut("rr")
                .expect("rr")
                .select(&health, &SelectionContext::new(0), true)
                .name
        })
        .collect();
    assert_eq!(seen, vec!["a", "b", "c", "a"]);

    // Consistent hashing: stable per host.
    let ctx = SelectionContext::new(0).with_host("stable.example");
    let first = set
        .get_mut("ch")
        .expect("ch")
        .select(&health, &ctx, true)
        .name;
    for _ in 0..3 {
        assert_eq!(
            set.get_mut("ch")
                .expect("ch")
                .select(&health, &ctx, true)
                .name,
            first
        );
    }

    // Sticky sessions: stable per session key (src+dst).
    let session = SelectionContext::new(0)
        .with_src_ip(ip("192.0.2.10"))
        .with_host("session.example");
    let pinned = set
        .get_mut("sticky")
        .expect("sticky")
        .select(&health, &session, true)
        .name;
    for _ in 0..3 {
        assert_eq!(
            set.get_mut("sticky")
                .expect("sticky")
                .select(&health, &session, true)
                .name,
            pinned
        );
    }

    // in-user hash key: same user pins across hosts.
    let user1 = SelectionContext::new(0)
        .with_host("one.example")
        .with_in_user("bob");
    let user2 = SelectionContext::new(0)
        .with_host("two.example")
        .with_in_user("bob");
    let pinned_user = set
        .get_mut("user-pin")
        .expect("user-pin")
        .select(&health, &user1, true)
        .name;
    assert_eq!(
        set.get_mut("user-pin")
            .expect("user-pin")
            .select(&health, &user2, true)
            .name,
        pinned_user
    );
}

#[test]
fn set_semantics_and_errors() {
    let mut set = GroupSet::compile(&[
        GroupSpec::new("manual", GroupKind::Select, members(&["a", "b"])),
        GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a"])),
    ])
    .expect("compiles");
    let manual = set.get_mut("manual").expect("manual");
    assert_eq!(
        manual.set_selected("ghost"),
        Err(SetError::MemberNotFound("ghost".into()))
    );
    manual.set_selected("b").unwrap();
    assert_eq!(manual.selected(), Some("b"));
    let lb = set.get_mut("lb").expect("lb");
    assert_eq!(
        lb.set_selected("a"),
        Err(SetError::NotSelectable(GroupKind::LoadBalance))
    );
}

#[test]
fn removed_and_unknown_kinds_fail_closed() {
    assert_eq!(GroupKind::parse("relay"), Err(GroupKindError::Removed));
    // smart/adaptive: excluded from scope by owner decision D-39 —
    // rejected fail-closed as unsupported.
    assert_eq!(
        GroupKind::parse("smart"),
        Err(GroupKindError::Unsupported("smart".into()))
    );
    assert_eq!(
        GroupKind::parse("adaptive"),
        Err(GroupKindError::Unsupported("adaptive".into()))
    );
    // Round-trip through the reference type names.
    for kind in [
        GroupKind::Select,
        GroupKind::UrlTest,
        GroupKind::Fallback,
        GroupKind::LoadBalance,
    ] {
        assert_eq!(GroupKind::parse(kind.as_str()).expect("round trip"), kind);
    }
}

#[test]
fn duplicate_group_names_rejected() {
    let specs = vec![
        GroupSpec::new("g", GroupKind::Select, members(&["a"])),
        GroupSpec::new("g", GroupKind::Fallback, members(&["b"])),
    ];
    assert_eq!(
        GroupSet::compile(&specs).unwrap_err(),
        GroupCompileError::DuplicateName("g".into())
    );
}

#[test]
fn status_ranges_public_surface() {
    // A valid spec parses and checks.
    let ranges = parse_status_spec("200-204").expect("parses").expect("some");
    assert!(ranges.check(202));
    assert!(!ranges.check(205));
    // Empty spec: no restriction.
    assert!(parse_status_spec("").expect("empty ok").is_none());
    // Invalid segments fail.
    assert!(parse_status_spec("2xx").is_err());
}

#[test]
fn disable_udp_spec_defaults_and_builder() {
    // 12-45 P8: `disable-udp` — нулевой дефолт (эталонный bool) +
    // билдер-сеттер; спецификация компилируется БЕЗ изменения
    // семантики выбора (поле — материал индекса UDP-способности,
    // NOT GroupSet).
    let spec = GroupSpec::new("g", GroupKind::Select, members(&["a"]));
    assert!(!spec.disable_udp, "нулевой дефолт");
    let spec = spec.with_disable_udp(true);
    assert!(spec.disable_udp, "билдер ставит флаг");
    // Компиляция с флагом — тот же набор/выбор (поле не консумит).
    let set = GroupSet::compile(&[spec]).expect("compile с disable-udp");
    assert!(set.get("g").is_some());
}
