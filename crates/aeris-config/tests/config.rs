use aeris_config::{
    ConfigDocument, Error, MAX_INPUT_BYTES, ProfileStore, StoreError, UserRule, UserRules,
};
use std::sync::Arc;

fn parse(source: &str) -> ConfigDocument {
    ConfigDocument::parse(source.to_owned()).expect("parse fixture")
}

#[test]
fn preserves_source_and_checks_synthetic_fixture() {
    let source = include_str!("fixtures/basic.yaml");
    let document = parse(source);
    assert_eq!(document.original(), source);
    let report = document.check().expect("structural check");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.rules_after_match, 0);
}

#[test]
fn accepts_mips_tun_stack_from_flclashx_reference() {
    // FlClashX (MIPS variant) reference core emits `stack: mips` (owner prod
    // config, 2026-12-23); the reference accepts it, so the schema must too.
    let source = include_str!("fixtures/basic.yaml").replace("stack: rips", "stack: mips");
    let document = parse(&source);
    let report = document.check().expect("mips stack accepted");
    assert_eq!(report.unchecked_top_level_fields, 0);
    // An unknown stack value still fails closed.
    let bad = include_str!("fixtures/basic.yaml").replace("stack: rips", "stack: bogus");
    assert!(parse(&bad).check().is_err());
}

#[test]
fn accepts_explicit_null_list_fields_from_flclashx_reference() {
    // FlClashX emits explicit `null` for unused list fields
    // (`direct-nameserver: null`, `nameserver-policy: null`, ...); the
    // reference unmarshals null into an empty slice, so the schema must
    // accept it (owner prod config, 2026-12-23).
    let source = include_str!("fixtures/basic.yaml").replace(
        "  respect-rules: true",
        "  respect-rules: true\n  direct-nameserver: null\n  proxy-server-nameserver: null",
    );
    // Root-level `proxy-providers: null` (FlClashX emits it when no providers
    // are configured) must also pass.
    let source = format!("proxy-providers: null\n{source}");
    let document = parse(&source);
    let report = document.check().expect("null list fields accepted");
    assert_eq!(report.unchecked_top_level_fields, 0);
    // A non-list value for such a field still fails closed.
    let bad = source.replace("direct-nameserver: null", "direct-nameserver: 42");
    assert!(parse(&bad).check().is_err());
}

#[test]
fn rejects_invalid_yaml() {
    for source in [
        "mode: [",
        "mode: rule\nmode: global",
        "mode: rule\n---\nmode: direct",
        "mode: !include file.yaml",
    ] {
        assert!(ConfigDocument::parse(source.to_owned()).is_err());
    }
}

#[test]
fn rejects_invalid_root_and_large_input() {
    for source in ["", "{}", "[]", "123"] {
        assert!(ConfigDocument::parse(source.to_owned()).is_err());
    }
    assert!(matches!(
        ConfigDocument::parse(" ".repeat(MAX_INPUT_BYTES + 1)),
        Err(Error::TooLarge)
    ));
}

#[test]
fn rejects_bad_types_and_ports() {
    for source in [
        "mixed-port: 65536",
        "mode: invalid",
        "tun: []",
        "dns: {nameserver: 123}",
        "proxies: [{name: A, type: vless, server: proxy.example, port: 0}]",
    ] {
        assert!(parse(source).check().is_err());
    }
}

#[test]
fn accepts_hosts_scalar_list_alias_and_lan_shapes_without_rewriting_source() {
    let source = include_str!("fixtures/hosts.yaml");
    let document = parse(source);
    let report = document.check().expect("host mapping shape");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
}

#[test]
fn accepts_omitted_null_and_empty_hosts_mappings() {
    for source in ["mode: rule", "hosts: null", "hosts: {}"] {
        let document = parse(source);
        let report = document.check().expect("optional hosts mapping");
        assert_eq!(report.unchecked_top_level_fields, 0);
        assert_eq!(document.original(), source);
    }
}

#[test]
fn rejects_invalid_hosts_shapes_without_echoing_keys_or_values() {
    for (hosts, path) in [
        ("['private.example']", "hosts"),
        ("private.example", "hosts"),
        ("{'  ': 192.0.2.1}", "hosts.key"),
        ("{private.example: false}", "hosts[]"),
        ("{private.example: null}", "hosts[]"),
        ("{private.example: ''}", "hosts[]"),
        ("{private.example: []}", "hosts[]"),
        (
            "{private.example: {alias: private-target.example}}",
            "hosts[]",
        ),
        ("{private.example: [192.0.2.1, 53]}", "hosts[][]"),
        ("{private.example: [null]}", "hosts[][]"),
        ("{private.example: ['   ']}", "hosts[][]"),
        ("{private.example: [[private-target.example]]}", "hosts[][]"),
    ] {
        let source = format!("hosts: {hosts}");
        let error = parse(&source).check().expect_err("invalid hosts shape");
        assert_eq!(error, Error::Shape(path.to_owned()));
        assert_eq!(error.to_string(), format!("invalid structure at {path}"));
    }
}

#[test]
fn invalid_hosts_refresh_preserves_the_last_good_snapshot() {
    let source = include_str!("fixtures/hosts.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = "hosts: {private.example: []}";
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(invalid)),
        Err(StoreError::Invalid(Error::Shape(path))) if path == "hosts[]"
    ));
    let current = store.current().expect("last good snapshot");
    assert!(Arc::ptr_eq(&prior, &current));
    assert_eq!(current.original(), source);
}

#[test]
fn checks_fallback_filter_shapes_and_preserves_source() {
    let source = include_str!("fixtures/fallback-filter.yaml");
    let document = parse(source);
    let report = document
        .check()
        .expect("fallback filter shape and CIDR checks");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
}

#[test]
fn accepts_omitted_null_and_empty_fallback_filters() {
    for source in [
        "dns: {}",
        "dns: {fallback-filter: null}",
        "dns: {fallback-filter: {}}",
        "dns: {fallback: ['https://backup.example/dns-query'], fallback-filter: {geoip: null, geoip-code: null, ipcidr: null, domain: null, geosite: null}}",
        "dns: {fallback-filter: {geoip-code: '', ipcidr: [], domain: [], geosite: []}}",
        "dns: {fallback-filter: {domain: [''], geosite: [''], provider-extra: {shape: null}}}",
    ] {
        let document = parse(source);
        document.check().expect("optional fallback filter shape");
        assert_eq!(document.original(), source);
    }
}

#[test]
fn rejects_invalid_fallback_filter_shapes_without_echoing_values() {
    for (filter, path) in [
        (
            "['https://private.example/probe?token=fixture']",
            "dns.fallback-filter",
        ),
        ("{geoip: 'false'}", "dns.fallback-filter.geoip"),
        ("{geoip-code: 53}", "dns.fallback-filter.geoip-code"),
        ("{ipcidr: false}", "dns.fallback-filter.ipcidr"),
        ("{ipcidr: [null]}", "dns.fallback-filter.ipcidr[]"),
        ("{domain: private.example}", "dns.fallback-filter.domain"),
        ("{domain: [53]}", "dns.fallback-filter.domain[]"),
        ("{geosite: {name: private}}", "dns.fallback-filter.geosite"),
        (
            "{geosite: [[private.example]]}",
            "dns.fallback-filter.geosite[]",
        ),
    ] {
        let source = format!("dns: {{fallback-filter: {filter}}}");
        let error = parse(&source)
            .check()
            .expect_err("invalid fallback filter shape");
        assert_eq!(error, Error::Shape(path.to_owned()));
        assert_eq!(error.to_string(), format!("invalid structure at {path}"));
    }
}

#[test]
fn validates_fallback_cidr_prefixes_only_with_configured_resolvers() {
    let dormant = "fallback-filter: {ipcidr: ['private.example/24']}";
    for source in [
        format!("dns: {{{dormant}}}"),
        format!("dns: {{fallback: [], {dormant}}}"),
    ] {
        let document = parse(&source);
        document
            .check()
            .expect("dormant filter preserves CIDR strings");
        assert_eq!(document.original(), source);
    }
    for ipcidr in ["private.example/24", "192.0.2.7/33", "2001:db8::7/129"] {
        let source = format!(
            "dns: {{fallback: ['https://backup.example/dns-query'], fallback-filter: {{ipcidr: ['{ipcidr}']}}}}"
        );
        let error = parse(&source).check().expect_err("invalid configured CIDR");
        assert_eq!(
            error,
            Error::Shape("dns.fallback-filter.ipcidr[]".to_owned())
        );
        assert_eq!(
            error.to_string(),
            "invalid structure at dns.fallback-filter.ipcidr[]"
        );
    }
}

#[test]
fn rejects_invalid_fallback_refresh_and_retains_the_last_good_snapshot() {
    let source = include_str!("fixtures/fallback-filter.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = source.replace("192.0.2.17/24", "192.0.2.17/33");
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(&invalid)),
        Err(StoreError::Invalid(Error::Shape(path))) if path == "dns.fallback-filter.ipcidr[]"
    ));
    let current = store.current().expect("last good snapshot");
    assert!(Arc::ptr_eq(&prior, &current));
    assert_eq!(current.original(), source);
}

#[test]
fn accepts_nameserver_policy_scalars_and_lists_without_rewriting_source() {
    let source = include_str!("fixtures/nameserver-policy.yaml");
    let document = parse(source);
    let report = document.check().expect("policy shape");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
}

#[test]
fn accepts_empty_optional_nameserver_policy_shapes() {
    for source in [
        "dns: {}",
        "dns: {nameserver-policy: null}",
        "dns: {nameserver-policy: {}}",
        "dns: {nameserver-policy: {disabled.example: []}}",
    ] {
        let document = parse(source);
        document.check().expect("empty policy shape");
        assert_eq!(document.original(), source);
    }
}

#[test]
fn rejects_invalid_nameserver_policy_shapes_without_echoing_selectors_or_values() {
    for (policy, path) in [
        (
            "['https://private.example/probe?token=fixture']",
            "dns.nameserver-policy",
        ),
        ("false", "dns.nameserver-policy"),
        (
            "{\"   \": tls://resolver.example}",
            "dns.nameserver-policy.key",
        ),
        ("{private.example: null}", "dns.nameserver-policy[]"),
        ("{private.example: 53}", "dns.nameserver-policy[]"),
        ("{private.example: '  '}", "dns.nameserver-policy[]"),
        (
            "{private.example: {url: 'tls://private.example'}}",
            "dns.nameserver-policy[]",
        ),
        (
            "{private.example: [tls://resolver.example, false]}",
            "dns.nameserver-policy[][]",
        ),
        ("{private.example: [null]}", "dns.nameserver-policy[][]"),
        ("{private.example: ['']}", "dns.nameserver-policy[][]"),
        (
            "{private.example: [[tls://resolver.example]]}",
            "dns.nameserver-policy[][]",
        ),
    ] {
        let source = format!("dns: {{nameserver-policy: {policy}}}");
        let error = parse(&source).check().expect_err("invalid policy shape");
        assert_eq!(error, Error::Shape(path.to_owned()));
        assert_eq!(error.to_string(), format!("invalid structure at {path}"));
    }
}

#[test]
fn invalid_nameserver_policy_refresh_preserves_the_last_good_snapshot() {
    let source = include_str!("fixtures/nameserver-policy.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = "dns: {nameserver-policy: {private.example: [null]}}";
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(invalid)),
        Err(StoreError::Invalid(Error::Shape(field))) if field == "dns.nameserver-policy[][]"
    ));
    let current = store.current().expect("last good snapshot");
    assert!(Arc::ptr_eq(&prior, &current));
    assert_eq!(current.original(), source);
}

#[test]
fn checks_synthetic_group_health_profile_and_preserves_source() {
    let source = include_str!("fixtures/group-health.yaml");
    let document = parse(source);
    let report = document.check().expect("health field shape and references");
    assert_eq!(report.unchecked_top_level_fields, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(document.original().as_bytes(), source.as_bytes());
    assert_eq!(
        document
            .preview_rules(&UserRules::default())
            .collect::<Vec<_>>(),
        ["DOMAIN,service.example,Selected", "MATCH,Measured"]
    );
}

#[test]
fn rejects_invalid_group_health_shapes_without_echoing_values() {
    for (field, value) in [
        ("url", "['https://secret.example/probe?token=fixture']"),
        ("interval", "'300'"),
        ("interval", "-1"),
        ("interval", "9223372036854775808"),
        ("timeout", "true"),
        ("timeout", "0.5"),
        ("timeout", "-1"),
        ("lazy", "'false'"),
        ("tolerance", "-1"),
        ("tolerance", "65536"),
        ("tolerance", "'50'"),
    ] {
        let source = format!(
            "proxy-groups: [{{name: Measured, type: url-test, proxies: [DIRECT], {field}: {value}}}]"
        );
        let error = parse(&source).check().expect_err("invalid health field");
        assert_eq!(error, Error::Shape(format!("proxy-groups[].{field}")));
        assert_eq!(
            error.to_string(),
            format!("invalid structure at proxy-groups[].{field}")
        );
    }
}

#[test]
fn health_fields_keep_zero_and_empty_values_and_scope_tolerance() {
    let source = "proxy-groups:\n  - {name: One, type: url-test, proxies: [DIRECT], url: '', interval: 0, timeout: 0, lazy: false, tolerance: 0}\n  - {name: Two, type: url-test, proxies: [One], tolerance: 65535}\n  - {name: Three, type: load-balance, proxies: [Two], tolerance: [opaque], strategy: round-robin}";
    parse(source).check().expect("supported boundary shapes");
}

#[test]
fn invalid_group_health_refresh_preserves_the_previous_snapshot() {
    let source = include_str!("fixtures/group-health.yaml");
    let store = ProfileStore::new(parse(source), UserRules::default()).expect("profile store");
    let prior = store.current().expect("current snapshot");
    let invalid = source.replace("timeout: 4200", "timeout: invalid");
    assert!(matches!(
        store.refresh_provider(prior.generation(), parse(&invalid)),
        Err(StoreError::Invalid(Error::Shape(field))) if field == "proxy-groups[].timeout"
    ));
    assert!(Arc::ptr_eq(
        &prior,
        &store.current().expect("preserved snapshot")
    ));
}

#[test]
fn rejects_dangling_and_cyclic_dependencies() {
    let missing = "proxy-groups: [{name: A, type: select, proxies: [B]}]";
    assert!(matches!(parse(missing).check(), Err(Error::Reference(_))));
    let cyclic = "proxy-groups: [{name: A, type: select, proxies: [B]}, {name: B, type: select, proxies: [A]}]";
    assert_eq!(parse(cyclic).check(), Err(Error::Cycle));
    let self_cycle = "proxy-groups: [{name: A, type: select, proxies: [A]}]";
    assert_eq!(parse(self_cycle).check(), Err(Error::Cycle));
}

#[test]
fn duplicate_names_and_rule_references_fail() {
    let duplicate = "proxy-groups: [{name: A, type: select}, {name: A, type: select}]";
    assert_eq!(parse(duplicate).check(), Err(Error::DuplicateName));
    for source in [
        "rules: ['MATCH,Missing']",
        "rules: ['RULE-SET,Missing,DIRECT']",
        "proxy-groups: [{name: A, type: select, use: [Missing]}]",
    ] {
        assert!(matches!(parse(source).check(), Err(Error::Reference(_))));
    }
}

#[test]
fn accepts_explicit_and_implicit_global_groups() {
    let implicit = concat!(
        "proxies:\n",
        "  - {name: A, type: socks5, server: proxy.example, port: 1080, dialer-proxy: GLOBAL}\n",
        "rules: ['MATCH,GLOBAL']",
    );
    let explicit = concat!(
        "proxy-groups:\n",
        "  - {name: A, type: select, proxies: [GLOBAL]}\n",
        "  - {name: GLOBAL, type: select, proxies: [DIRECT]}\n",
        "rules: ['MATCH,GLOBAL']",
    );
    for source in [implicit, explicit] {
        let document = parse(source);
        document.check().expect("valid GLOBAL group reference");
        assert_eq!(document.original(), source);
    }
}

#[test]
fn rejects_implicit_global_as_a_group_member() {
    let source = "proxy-groups: [{name: A, type: select, proxies: [GLOBAL]}]";
    assert_eq!(
        parse(source).check(),
        Err(Error::Reference("proxy-groups[].proxies[]".to_owned()))
    );
}

#[test]
fn global_group_does_not_allow_duplicate_or_reserved_names() {
    for source in [
        "proxies: [{name: GLOBAL, type: socks5, server: proxy.example, port: 1080}]",
        concat!(
            "proxy-groups:\n",
            "  - {name: GLOBAL, type: select, proxies: [DIRECT]}\n",
            "  - {name: GLOBAL, type: select, proxies: [REJECT]}\n",
        ),
        "proxy-groups: [{name: DIRECT, type: select, proxies: [REJECT]}]",
    ] {
        assert_eq!(parse(source).check(), Err(Error::DuplicateName), "{source}");
    }
}

#[test]
fn rejects_cycles_through_an_explicit_global_group() {
    let self_cycle = "proxy-groups: [{name: GLOBAL, type: select, proxies: [GLOBAL]}]";
    let mutual_cycle = concat!(
        "proxy-groups:\n",
        "  - {name: A, type: select, proxies: [GLOBAL]}\n",
        "  - {name: GLOBAL, type: select, proxies: [A]}\n",
    );
    for source in [self_cycle, mutual_cycle] {
        assert_eq!(parse(source).check(), Err(Error::Cycle), "{source}");
    }
}

#[test]
fn reports_unchecked_fields_and_unreachable_rules() {
    let report = parse("mode: rule\ncustom: true\nrules: ['MATCH,DIRECT', 'AND,opaque']")
        .check()
        .expect("structural check");
    assert_eq!(report.unchecked_top_level_fields, 1);
    assert_eq!(report.unchecked_rule_matchers, 1);
    assert_eq!(report.rules_after_match, 1);
}

#[test]
fn accepts_mihomo_rule_options_without_rewriting_rules() {
    let source = concat!(
        "rule-providers: {example: {}}\nrules:\n",
        "  - IP-CIDR, 192.0.2.0/24, DIRECT, no-resolve\n",
        "  - ip-cidr6,2001:db8::/32,DIRECT,src,no-resolve\n",
        "  - GEOIP,US,DIRECT,src\n",
        "  - IP-ASN,64496,DIRECT,no-resolve,src\n",
        "  - RULE-SET,example,DIRECT,no-resolve\n",
        "  - match,DIRECT",
    );
    let document = parse(source);
    let user = UserRules::parse("['IP-CIDR,198.51.100.0/24,REJECT,src']").expect("user rules");
    let report = document
        .check_with_user_rules(Some(&user))
        .expect("structural rule check");
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(document.original(), source);
    assert_eq!(
        document.preview_rules(&user).nth(2),
        Some("ip-cidr6,2001:db8::/32,DIRECT,src,no-resolve")
    );
}

#[test]
fn rejects_unrecognized_or_misplaced_options_for_checked_rules() {
    for rule in [
        "DOMAIN,example.org,DIRECT,unexpected,garbage",
        "domain,example.org,DIRECT,no-resolve",
        "PROCESS-NAME,process.exe,DIRECT,src",
        "GEOSITE,example,DIRECT,no-resolve",
        "IP-CIDR,192.0.2.0/24,DIRECT,",
        "IP-ASN,64496,DIRECT,no-resolve,unknown",
        "IP-CIDR6,2001:db8::/32,DIRECT,NO-RESOLVE",
        "IP-CIDR,192.0.2.0/24,DIRECT,\tno-resolve",
        "IP-CIDR,192.0.2.0/24,DIRECT,\u{00a0}src",
        "RULE-SET,example,DIRECT,unknown",
    ] {
        let source = format!("rule-providers: {{example: {{}}}}\nrules: ['{rule}']");
        let expected = Error::Shape("rules[].options".to_owned());
        assert_eq!(parse(&source).check(), Err(expected.clone()), "{rule}");
        let user = UserRules::parse(&format!("['{rule}']")).expect("user rules");
        let document = parse("rule-providers: {example: {}}\nrules: ['MATCH,DIRECT']");
        assert_eq!(document.check_with_user_rules(Some(&user)), Err(expected));
    }
}

#[test]
fn cidr_aliases_accept_both_address_families_and_preserve_host_bits() {
    let source = concat!(
        "rules:\n",
        "  - IP-CIDR6,192.0.2.7/24,DIRECT\n",
        "  - IP-CIDR,2001:db8::7/32,DIRECT\n",
        "  - IP-CIDR,0.0.0.0/0,DIRECT\n",
        "  - IP-CIDR6,::ffff:192.0.2.7/128,DIRECT",
    );
    let document = parse(source);
    let report = document.check().expect("structural CIDR check");
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(document.original(), source);
}

#[test]
fn rejects_invalid_ip_prefixes_without_echoing_payload() {
    for rule in [
        "IP-CIDR,secret-value/24,DIRECT",
        "IP-CIDR,192.0.2.1,DIRECT",
        "IP-CIDR,192.0.2.1/33,DIRECT",
        "IP-CIDR6,2001:db8::1/129,DIRECT",
        "IP-CIDR6,fe80::1%eth0/64,DIRECT",
        "IP-CIDR,192.0.2.1/024,DIRECT",
        "IP-CIDR,192.0.2.1/+24,DIRECT",
        "IP-CIDR6,::/-1,DIRECT",
        "IP-CIDR,\t192.0.2.1/24,DIRECT",
        "IP-CIDR6,\u{00a0}2001:db8::/32,DIRECT",
    ] {
        let source = format!("rules: ['{rule}']");
        let expected = Error::Shape("rules[].IP-CIDR".to_owned());
        assert_eq!(parse(&source).check(), Err(expected.clone()), "{rule}");
        let user = UserRules::parse(&format!("['{rule}']")).expect("user rules");
        let document = parse("rules: ['MATCH,DIRECT']");
        assert_eq!(document.check_with_user_rules(Some(&user)), Err(expected));
    }
}

#[test]
fn user_rules_precede_provider_without_mutation() {
    let source = "rules: ['DOMAIN,example.org,DIRECT', 'MATCH,DIRECT']";
    let document = parse(source);
    let user = UserRules::parse("['DOMAIN,example.org,REJECT']").expect("user rules");
    let rules: Vec<_> = document.preview_rules(&user).collect();
    assert_eq!(
        rules,
        [
            "DOMAIN,example.org,REJECT",
            "DOMAIN,example.org,DIRECT",
            "MATCH,DIRECT",
        ]
    );
    assert_eq!(document.original(), source);
}

#[test]
fn disabled_user_rules_do_not_affect_validation_or_order() {
    let document = parse("rules: ['DOMAIN,provider.example,DIRECT', 'MATCH,DIRECT']");
    let user = UserRules::from_entries(vec![
        UserRule::new("MATCH,DIRECT".to_owned(), false).expect("entry"),
        UserRule::new("DOMAIN,user.example,REJECT".to_owned(), true).expect("entry"),
        UserRule::new("DOMAIN,disabled.example,Unknown".to_owned(), false).expect("entry"),
        UserRule::new(
            "AND,((DOMAIN,unchecked.example),(NETWORK,TCP)),DIRECT".to_owned(),
            false,
        )
        .expect("entry"),
    ])
    .expect("user rules");
    let report = document
        .check_with_user_rules(Some(&user))
        .expect("structural check");
    assert_eq!(report.user_rules_after_match, 0);
    assert_eq!(report.rules_after_match, 0);
    assert_eq!(report.unchecked_rule_matchers, 0);
    assert_eq!(
        document.preview_rules(&user).collect::<Vec<_>>(),
        [
            "DOMAIN,user.example,REJECT",
            "DOMAIN,provider.example,DIRECT",
            "MATCH,DIRECT",
        ]
    );
    assert_eq!(user.entries().len(), 4);
    assert!(!user.entries()[0].enabled());
    assert_eq!(user.entries()[0].text(), "MATCH,DIRECT");
}

#[test]
fn parses_legacy_user_rules_as_enabled_without_accepting_a_new_yaml_format() {
    let user =
        UserRules::parse("['DOMAIN,user.example,DIRECT', 'MATCH,DIRECT']").expect("legacy rules");
    assert!(user.entries().iter().all(UserRule::enabled));
    assert!(UserRules::parse("[{text: 'MATCH,DIRECT', enabled: false}]").is_err());
    assert!(UserRules::parse("['missing-separator']").is_err());
    assert!(UserRule::new("missing-separator".to_owned(), false).is_err());
}

#[test]
fn typed_user_rules_enforce_entry_and_aggregate_byte_limits() {
    fn text(bytes: usize) -> String {
        let mut text = "s".repeat(bytes - 1);
        text.push(',');
        text
    }

    assert!(matches!(
        UserRule::new(text(MAX_INPUT_BYTES + 1), false),
        Err(Error::TooLarge)
    ));
    let entry = UserRule::new(text(MAX_INPUT_BYTES), false).expect("entry at byte limit");
    let exact = UserRules::from_entries(vec![entry.clone(), entry.clone()]);
    assert!(exact.is_ok());
    drop(exact);
    let extra = UserRule::new(",".to_owned(), false).expect("disabled entry");
    assert!(matches!(
        UserRules::from_entries(vec![entry.clone(), entry, extra]),
        Err(Error::TooLarge)
    ));
}

#[test]
fn typed_user_rules_enforce_entry_count_without_excluding_disabled_rules() {
    let max_entries = serde_saphyr::Budget::default().max_events;
    let disabled = UserRule::new("MATCH,DIRECT".to_owned(), false).expect("disabled entry");
    assert!(UserRules::from_entries(vec![disabled.clone(); max_entries]).is_ok());
    assert!(matches!(
        UserRules::from_entries(vec![disabled; max_entries + 1]),
        Err(Error::TooLarge)
    ));
}

#[test]
fn legacy_user_rules_keep_the_existing_decoded_scalar_budget_for_aliases() {
    let suffix = "s".repeat(MAX_INPUT_BYTES / 2);
    let source = format!("[&rule 'DOMAIN,{suffix},DIRECT', *rule, *rule]");
    assert!(source.len() < MAX_INPUT_BYTES);
    let user = UserRules::parse(&source).expect("aliases fit the decoded scalar budget");
    assert_eq!(user.entries().len(), 3);
    assert!(user.entries().iter().all(UserRule::enabled));
    assert!(
        user.entries()
            .iter()
            .map(|entry| entry.text().len())
            .sum::<usize>()
            > MAX_INPUT_BYTES
    );
}

#[test]
fn diagnostics_do_not_echo_secrets() {
    let result = parse("proxies: [{name: A, type: secret-value}]").check();
    let error = result.expect_err("invalid protocol");
    assert!(!error.to_string().contains("secret-value"));
}

// ---------------------------------------------------------------------------
// Stage 2 reference-compatibility checks (D-26 parser review, D-28)
// ---------------------------------------------------------------------------

#[test]
fn mode_is_case_insensitive_like_the_reference() {
    for mode in [
        "rule", "Rule", "RULE", "global", "Global", "direct", "Direct",
    ] {
        let source = format!("mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    assert!(parse("mode: rules\n").check().is_err());
}

#[test]
fn enhanced_mode_matches_the_reference_set_case_insensitively() {
    for mode in [
        "normal",
        "fake-ip",
        "redir-host",
        "Fake-IP",
        "REDIR-HOST",
        "Normal",
    ] {
        let source = format!("mode: rule\ndns:\n  enhanced-mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    // "hybrid" is not in the pinned reference DNSModeMapping.
    let source = "mode: rule\ndns:\n  enhanced-mode: hybrid\n";
    assert!(parse(source).check().is_err());
}

#[test]
fn log_level_and_find_process_mode_enums() {
    for level in [
        "debug", "info", "warning", "error", "silent", "INFO", "Silent",
    ] {
        let source = format!("mode: rule\nlog-level: {level}\n");
        assert!(parse(&source).check().is_ok(), "accepted {level}");
    }
    assert!(parse("mode: rule\nlog-level: verbose\n").check().is_err());
    for mode in ["always", "off", "strict", "Always", "OFF"] {
        let source = format!("mode: rule\nfind-process-mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    assert!(
        parse("mode: rule\nfind-process-mode: sometimes\n")
            .check()
            .is_err()
    );
}

#[test]
fn fake_ip_filter_mode_enum() {
    for mode in ["blacklist", "whitelist", "rule", "Blacklist", "RULE"] {
        let source = format!("mode: rule\ndns:\n  fake-ip-filter-mode: {mode}\n");
        assert!(parse(&source).check().is_ok(), "accepted {mode}");
    }
    assert!(
        parse("mode: rule\ndns:\n  fake-ip-filter-mode: sometimes\n")
            .check()
            .is_err()
    );
}

#[test]
fn fake_ip_disable_mapping_is_an_optional_bool() {
    // Mihomo v1.19.35 (af0c8cd6) RawDNS.FakeIPDisableMapping is a plain
    // bool: absent means false, and a present value must be a boolean.
    for value in ["true", "false"] {
        let source = format!("mode: rule\ndns:\n  fake-ip-disable-mapping: {value}\n");
        assert!(parse(&source).check().is_ok(), "accepted {value}");
    }
    assert!(
        parse("mode: rule\ndns:\n  fake-ip-disable-mapping: sometimes\n")
            .check()
            .is_err()
    );
}

#[test]
fn use_hosts_and_use_system_hosts_are_optional_bools() {
    // Reference defaults are true and an absent key keeps the default;
    // a present non-null value must use the go-yaml v3 boolean
    // spellings (same optional-bool precedent as the test above).
    for key in ["use-hosts", "use-system-hosts"] {
        for value in ["true", "false", "True", "False", "TRUE", "FALSE"] {
            let source = format!("mode: rule\ndns:\n  {key}: {value}\n");
            assert!(parse(&source).check().is_ok(), "accepted {key}: {value}");
        }
        let source = format!("mode: rule\ndns:\n  {key}: sometimes\n");
        assert!(parse(&source).check().is_err(), "rejected {key}: sometimes");
    }
}

#[test]
fn fake_ip_range_validated_only_in_fake_ip_mode() {
    // In fake-ip mode the reference parses fake-ip-range as a CIDR prefix.
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: not-a-cidr\n")
            .check()
            .is_err()
    );
    // The empty string is the reference default and is allowed.
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: \"\"\n")
            .check()
            .is_ok()
    );
    // Outside fake-ip mode the reference ignores the field, so a malformed
    // value passes (the same configured-feature precedent as fallback-filter).
    assert!(
        parse("mode: rule\ndns:\n  enhanced-mode: redir-host\n  fake-ip-range: not-a-cidr\n")
            .check()
            .is_ok()
    );
}

#[test]
fn profile_requires_reference_boolean_spellings() {
    // go-yaml v3 (the pinned reference) accepts only true/True/TRUE/false/False/FALSE.
    for value in ["true", "True", "TRUE", "false", "False", "FALSE"] {
        let source =
            format!("mode: rule\nprofile:\n  store-selected: {value}\n  store-fake-ip: false\n");
        assert!(parse(&source).check().is_ok(), "accepted {value}");
    }
    // YAML 1.1 boolean forms are plain strings to the reference and are rejected.
    for value in ["yEs", "yes", "on", "y", "n", "no", "off", "tRue"] {
        let source = format!("mode: rule\nprofile:\n  store-selected: {value}\n");
        assert!(parse(&source).check().is_err(), "rejected {value}");
    }
    // Non-boolean scalars are rejected.
    assert!(
        parse("mode: rule\nprofile:\n  store-selected: 1\n")
            .check()
            .is_err()
    );
}

#[test]
fn strict_booleans_align_with_the_reference() {
    // allow-lan is a bool field: only the reference spellings are accepted.
    assert!(parse("mode: rule\nallow-lan: true\n").check().is_ok());
    assert!(parse("mode: rule\nallow-lan: FALSE\n").check().is_ok());
    assert!(parse("mode: rule\nallow-lan: yes\n").check().is_err());
    assert!(parse("mode: rule\nallow-lan: on\n").check().is_err());
    // A string field holding a bool-like word is a string to the reference and
    // is now accepted (the decoder used to turn it into a boolean).
    assert!(parse("mode: rule\nexternal-ui: yes\n").check().is_ok());
}

#[test]
fn leading_zero_integers_resolve_as_octal_like_the_reference() {
    // go-yaml v3 ParseInt base 0 reads 017 as octal 15 (an int); the previous
    // decoder produced a float that the port check rejected.
    assert!(parse("mode: rule\nredir-port: 017\n").check().is_ok());
    assert!(parse("mode: rule\nmixed-port: 0755\n").check().is_ok());
}

#[test]
fn section_two_type_checks() {
    // LAN CIDR lists (RawConfig []netip.Prefix).
    assert!(
        parse("mode: rule\nlan-allowed-ips:\n  - 192.0.2.0/24\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\nlan-allowed-ips:\n  - not-a-cidr\n")
            .check()
            .is_err()
    );
    // geox-url string map (RawGeoXUrl).
    assert!(
        parse("mode: rule\ngeox-url:\n  geoip: https://geo.example/geoip.dat\n")
            .check()
            .is_ok()
    );
    assert!(
        parse("mode: rule\ngeox-url:\n  geoip: 123\n")
            .check()
            .is_err()
    );
    // geodata-mode bool (RawConfig bool).
    assert!(parse("mode: rule\ngeodata-mode: true\n").check().is_ok());
    assert!(parse("mode: rule\ngeodata-mode: yes\n").check().is_err());
}

#[test]
fn section_two_diagnostics_do_not_echo_values() {
    let source = "mode: rule\nexternal-controller: 123\n";
    let error = parse(source)
        .check()
        .expect_err("must reject a non-string controller");
    let message = error.to_string();
    assert!(
        !message.contains("123"),
        "diagnostic must not echo the value"
    );
    assert!(
        message.contains("external-controller"),
        "diagnostic carries the field path"
    );
}

#[test]
fn reload_accessors_read_raw_values_lazily() {
    // Every reload/geo accessor field present with reference shapes.
    let source = "\
mode: rule
rule-providers:
  private:
    type: http
    behavior: ipcidr
    url: https://rules.example/private.yaml
proxy-providers:
  provider-sub:
    type: http
    url: https://sub.example/sub.yaml
geox-url:
  geoip: https://geo.example/geoip.dat
  mmdb: https://geo.example/geoip.metadb
  asn: https://geo.example/GeoLite2-ASN.mmdb
  geosite: https://geo.example/geosite.dat
geo-auto-update: true
geo-update-interval: 48
etag-support: false
global-ua: aeris-test/1.0
geodata-mode: true
";
    let doc = parse(source);
    // Provider maps read lazily.
    let rule = doc.rule_providers().expect("rule-providers map");
    assert_eq!(rule.len(), 1);
    assert!(rule.contains_key("private"));
    assert!(
        doc.proxy_providers()
            .expect("proxy-providers map")
            .contains_key("provider-sub")
    );
    // geox-url values pass through verbatim.
    let geox = doc.geox_url().expect("geox-url map");
    assert_eq!(
        geox.get("geoip").and_then(|v| v.as_str()),
        Some("https://geo.example/geoip.dat")
    );
    assert_eq!(
        geox.get("mmdb").and_then(|v| v.as_str()),
        Some("https://geo.example/geoip.metadb")
    );
    assert_eq!(
        geox.get("asn").and_then(|v| v.as_str()),
        Some("https://geo.example/GeoLite2-ASN.mmdb")
    );
    assert_eq!(
        geox.get("geosite").and_then(|v| v.as_str()),
        Some("https://geo.example/geosite.dat")
    );
    // Scalars read lazily.
    assert_eq!(doc.geo_auto_update(), Some(true));
    assert_eq!(doc.geo_update_interval(), Some(48));
    assert_eq!(doc.etag_support(), Some(false));
    assert_eq!(doc.global_ua(), Some("aeris-test/1.0"));
    assert_eq!(doc.geodata_mode(), Some(true));
}

#[test]
fn reload_accessors_return_none_when_absent_or_wrong_type() {
    // Absent fields → None (reference defaults are the consumer's job).
    let doc = parse("mode: rule\n");
    assert!(doc.rule_providers().is_none());
    assert!(doc.proxy_providers().is_none());
    assert!(doc.geox_url().is_none());
    assert_eq!(doc.geo_auto_update(), None);
    assert_eq!(doc.geo_update_interval(), None);
    assert_eq!(doc.etag_support(), None);
    assert_eq!(doc.global_ua(), None);
    assert_eq!(doc.geodata_mode(), None);

    // Wrong types → None (strict raw reads, no weak typing; parse() does not
    // validate, so the document still decodes).
    let doc = parse(
        "mode: rule\n\
geo-auto-update: 'yes'\n\
geo-update-interval: '48'\n\
etag-support: 1\n\
global-ua: 42\n\
geodata-mode: []\n\
rule-providers: []\n\
proxy-providers: null\n\
geox-url: 'x'\n",
    );
    assert_eq!(doc.geo_auto_update(), None);
    assert_eq!(doc.geo_update_interval(), None);
    assert_eq!(doc.etag_support(), None);
    assert_eq!(doc.global_ua(), None);
    assert_eq!(doc.geodata_mode(), None);
    assert!(doc.rule_providers().is_none());
    assert!(doc.proxy_providers().is_none());
    assert!(doc.geox_url().is_none());
}

// ---------------------------------------------------------------------------
// D-54 batch 2: per-line gap closure (config boundary)
// ---------------------------------------------------------------------------

/// Unique temp directory under the system temp folder; removed on drop.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "aeris-config-test-{}-{}-{}",
            std::process::id(),
            tag,
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp dir created");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn error_display_messages_carry_paths_only() {
    // Every variant renders a generic message; Shape/Reference carry the
    // field path only, never a supplied value (diagnostics policy).
    assert_eq!(Error::Read.to_string(), "cannot read configuration");
    assert_eq!(
        Error::TooLarge.to_string(),
        "configuration exceeds input size limit"
    );
    assert_eq!(Error::Encoding.to_string(), "configuration is not UTF-8");
    assert_eq!(
        Error::Syntax.to_string(),
        "invalid, duplicate, or unsupported YAML; input omitted"
    );
    assert_eq!(
        Error::Shape("a.b".to_owned()).to_string(),
        "invalid structure at a.b"
    );
    assert_eq!(
        Error::Reference("a.b".to_owned()).to_string(),
        "unresolved reference at a.b"
    );
    assert_eq!(Error::Cycle.to_string(), "cyclic proxy/group dependency");
    assert_eq!(
        Error::DuplicateName.to_string(),
        "duplicate or reserved proxy/group name"
    );
    // The std::error::Error surface adds no source detail.
    assert!(std::error::Error::source(&Error::Cycle).is_none());
}

#[test]
fn group_types_outside_the_approved_set_fail_closed() {
    // D-39: the approved group-type set is select/url-test/fallback/
    // load-balance. `relay` was removed upstream; the FlClash extensions
    // `smart`/`adaptive` are out of scope. aeris-routing rejects them at
    // compile time (GroupKind::parse), so the config boundary must fail
    // closed at the earliest point.
    for kind in ["bogus", "relay", "smart", "adaptive"] {
        let source = format!("proxy-groups: [{{name: A, type: {kind}, proxies: [DIRECT]}}]");
        assert_eq!(
            parse(&source).check(),
            Err(Error::Shape("proxy-groups[].type".to_owned())),
            "type {kind:?} must be rejected"
        );
    }
    for kind in ["select", "url-test", "fallback", "load-balance"] {
        let source = format!("proxy-groups: [{{name: A, type: {kind}, proxies: [DIRECT]}}]");
        parse(&source).check().expect("approved type {kind}");
    }
}

#[test]
fn tun_section_without_stack_passes_the_enum_guard() {
    // enum_field's absent-field branch: `tun` present without `stack`
    // keeps the reference default (every tun field is optional).
    let source = "mode: rule\ntun:\n  enable: true\n";
    parse(source).check().expect("tun without stack");
    // A present non-string stack still fails closed.
    let source = "mode: rule\ntun:\n  stack: 42\n";
    assert_eq!(
        parse(source).check(),
        Err(Error::Shape("stack".to_owned())),
        "non-string stack rejected"
    );
}

#[test]
fn fake_ip_range_non_string_types_fail_closed() {
    // fake-ip-range/range6 shape checks apply while fake-ip mode is
    // active; a present non-string value fails closed.
    let source = "mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 42\n";
    assert_eq!(
        parse(source).check(),
        Err(Error::Shape("fake-ip-range".to_owned()))
    );
    let source = "mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range6: [192.168.0.0/56]\n";
    assert_eq!(
        parse(source).check(),
        Err(Error::Shape("fake-ip-range6".to_owned()))
    );
    // Null keeps the reference default (not set).
    let source = "mode: rule\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: null\n";
    parse(source).check().expect("null fake-ip-range");
}

#[test]
fn match_and_matcher_rules_reject_empty_parts() {
    // MATCH: the target must be present, non-empty and the only part.
    for source in ["rules: ['MATCH,']", "rules: ['MATCH, DIRECT, extra']"] {
        assert_eq!(
            parse(source).check(),
            Err(Error::Shape("rules[].MATCH".to_owned())),
            "{source}"
        );
    }
    // Matcher rules: matcher and target both required and non-empty.
    for source in [
        "rules: ['DOMAIN,,DIRECT']",
        "rules: ['DOMAIN-SUFFIX,example.org,']",
        "rules: ['IP-CIDR,198.18.0.0/16,']",
    ] {
        assert_eq!(
            parse(source).check(),
            Err(Error::Shape("rules[]".to_owned())),
            "{source}"
        );
    }
}

#[test]
fn provider_names_reject_blank_keys() {
    // provider_names: a blank provider name fails closed at the boundary.
    for field in ["rule-providers", "proxy-providers"] {
        let source = format!("{field}: {{\"   \": {{}}}}\n");
        assert_eq!(
            parse(&source).check(),
            Err(Error::Shape(field.to_owned())),
            "{field} blank key"
        );
    }
}

#[test]
fn graph_sort_visits_nodes_with_several_predecessors() {
    // check_graph topological sort: C has two predecessors, so its
    // in-degree passes through 2 -> 1 (no push) before 1 -> 0 (push).
    let source = concat!(
        "proxy-groups:\n",
        "  - {name: A, type: select, proxies: [C]}\n",
        "  - {name: B, type: select, proxies: [C]}\n",
        "  - {name: C, type: select, proxies: [DIRECT]}\n",
        "rules: ['MATCH,A']",
    );
    parse(source)
        .check()
        .expect("valid DAG with a shared child");
}

#[test]
fn user_rules_after_match_are_counted() {
    // User rules are checked before provider rules; a MATCH inside the
    // user rules sets the matched flag, later user rules and the provider
    // rules are counted as post-MATCH.
    let rules = UserRules::parse("['MATCH,DIRECT', 'DOMAIN,example.org,DIRECT']").expect("rules");
    let document = parse("mode: rule\nrules: ['MATCH,DIRECT']");
    let report = document.check_with_user_rules(Some(&rules)).expect("check");
    assert_eq!(report.user_rules_after_match, 1);
    assert_eq!(report.rules_after_match, 1);
}

#[test]
fn proxies_accessor_exposes_the_raw_array_only() {
    // proxies(): the raw decoded array; no validation, no defaults.
    let document = parse(
        "mode: rule\nproxies:\n  - {name: A, type: socks5, server: proxy.example, port: 1080}\n  - {name: B, type: socks5, server: proxy.example, port: 1081}\n",
    );
    assert_eq!(document.proxies().map(<[_]>::len), Some(2));
    // Absent.
    assert_eq!(parse("mode: rule").proxies(), None);
    // Not an array: strict raw read yields None (parse does not validate).
    assert_eq!(parse("mode: rule\nproxies: 42").proxies(), None);
}

#[test]
fn read_files_apply_size_and_encoding_guards() {
    // ConfigDocument::read and UserRules::read share the bounded-read,
    // size-limit and UTF-8 policy; diagnostics never carry the path.
    let dir = TempDir::new("bounded-read");
    // Missing file.
    assert!(matches!(
        ConfigDocument::read(&dir.path().join("absent.yaml")),
        Err(Error::Read)
    ));
    assert!(matches!(
        UserRules::read(&dir.path().join("absent.yaml")),
        Err(Error::Read)
    ));
    // Oversized file: the bounded read stops at MAX_INPUT_BYTES + 1.
    let big = dir.path().join("big.yaml");
    std::fs::write(&big, vec![b'a'; MAX_INPUT_BYTES + 1]).expect("write oversized file");
    assert!(matches!(ConfigDocument::read(&big), Err(Error::TooLarge)));
    assert!(matches!(UserRules::read(&big), Err(Error::TooLarge)));
    // Invalid UTF-8.
    let bad = dir.path().join("bad.yaml");
    std::fs::write(&bad, [0xff, 0xfe, 0x00, 0x80]).expect("write invalid utf-8");
    assert!(matches!(ConfigDocument::read(&bad), Err(Error::Encoding)));
    assert!(matches!(UserRules::read(&bad), Err(Error::Encoding)));
    // A valid file round-trips through the same pipeline (both readers).
    let good = dir.path().join("good.yaml");
    std::fs::write(&good, b"['DOMAIN,example.org,DIRECT']").expect("write valid rules");
    let rules = UserRules::read(&good).expect("user rules");
    assert_eq!(rules.entries().len(), 1);
    assert_eq!(rules.entries()[0].text(), "DOMAIN,example.org,DIRECT");
    // ConfigDocument::read succeeds on a valid profile and keeps the text.
    let profile = dir.path().join("profile.yaml");
    std::fs::write(&profile, b"mode: rule\n").expect("write valid profile");
    let document = ConfigDocument::read(&profile).expect("document");
    assert_eq!(document.original(), "mode: rule\n");
    assert!(document.check().is_ok());
}
