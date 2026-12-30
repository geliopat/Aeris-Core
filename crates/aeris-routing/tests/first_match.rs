//! Engine-level tests: first-match order, resolution hook, sub-rules,
//! warnings and compile errors. Semantics anchored to Mihomo v1.19.35
//! (`af0c8cd6`); fixtures are synthetic (sanitized), per stage-2 practice.

use std::collections::BTreeMap;
use std::net::IpAddr;

use aeris_routing::{
    ChainRule, CompileError, HostResolver, Metadata, Network, ParseError, RuleBehavior, RuleChain,
    RuleProviderSet, RuleSource, WarningKind, compile_inline_provider,
};

fn user(text: &str) -> ChainRule {
    ChainRule::new(text, RuleSource::User)
}

fn provider(text: &str) -> ChainRule {
    ChainRule::new(text, RuleSource::Provider)
}

fn compile(chain: &[ChainRule]) -> RuleChain {
    RuleChain::compile(chain, &BTreeMap::new(), &RuleProviderSet::new())
        .expect("fixture chain must compile")
}

/// Canned resolver recording call count (resolution-once parity checks).
struct CannedResolver {
    table: Vec<(&'static str, Option<IpAddr>)>,
    calls: usize,
}

impl CannedResolver {
    fn new(table: &[(&'static str, Option<IpAddr>)]) -> Self {
        Self {
            table: table.to_vec(),
            calls: 0,
        }
    }
}

impl HostResolver for CannedResolver {
    fn resolve(&mut self, domain: &str) -> Option<IpAddr> {
        self.calls += 1;
        self.table
            .iter()
            .find(|(d, _)| *d == domain)
            .and_then(|(_, ip)| *ip)
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("valid fixture IP")
}

#[test]
fn first_match_wins_in_chain_order() {
    let chain = compile(&[
        user("DOMAIN-SUFFIX,shared.org,UserShared"),
        provider("DOMAIN,b.example.org,ProviderB"),
        provider("MATCH,Final"),
    ]);
    // User rules precede provider rules: both match, user wins.
    let mut md = Metadata::new().with_domain("a.shared.org");
    let decision = chain.first_match(&mut md, None).expect("match");
    assert_eq!(decision.index, 0);
    assert_eq!(decision.source, RuleSource::User);
    assert_eq!(decision.target, "UserShared");
    assert_eq!(decision.rule, "DOMAIN-SUFFIX,shared.org,UserShared");

    // User suffix does not match; the provider rule fires.
    let mut md = Metadata::new().with_domain("b.example.org");
    let decision = chain.first_match(&mut md, None).expect("match");
    assert_eq!(decision.index, 1);
    assert_eq!(decision.source, RuleSource::Provider);
    assert_eq!(decision.target, "ProviderB");

    // Nothing else matches: MATCH terminates.
    let mut md = Metadata::new().with_domain("other.org");
    let decision = chain.first_match(&mut md, None).expect("match");
    assert_eq!(decision.index, 2);
    assert_eq!(decision.target, "Final");
}

#[test]
fn no_match_returns_none() {
    let chain = compile(&[provider("DOMAIN,example.org,Proxy")]);
    let mut md = Metadata::new().with_domain("other.org");
    assert!(chain.first_match(&mut md, None).is_none());
    // Empty chain never matches.
    let empty = compile(&[]);
    assert!(empty.is_empty());
    assert!(empty.first_match(&mut md, None).is_none());
}

#[test]
fn pass_target_keeps_scanning() {
    // Reference tunnel parity: a PASS match continues rule processing.
    let chain = compile(&[
        provider("DOMAIN,pay.example.org,PASS"),
        provider("DOMAIN-SUFFIX,example.org,Fallback"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new().with_domain("pay.example.org");
    let decision = chain.first_match(&mut md, None).expect("match");
    assert_eq!(decision.index, 1);
    assert_eq!(decision.target, "Fallback");
}

#[test]
fn domain_matcher_is_exact() {
    let chain = compile(&[provider("DOMAIN,exact.org,Exact"), provider("MATCH,Final")]);
    let mut md = Metadata::new().with_domain("exact.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Exact");
    let mut md = Metadata::new().with_domain("sub.exact.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
    let mut md = Metadata::new().with_domain("exact.org.evil.net");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
}

#[test]
fn suffix_does_not_match_bare_substring() {
    // Reference parity: HasSuffix("." + suffix) — `notexample.org` must not
    // match suffix `example.org`.
    let chain = compile(&[
        provider("DOMAIN-SUFFIX,example.org,Suffix"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new().with_domain("notexample.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
    let mut md = Metadata::new().with_domain("example.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Suffix");
    let mut md = Metadata::new().with_domain("a.example.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Suffix");
}

#[test]
fn keyword_and_domain_case_semantics() {
    // Reference parity: the domain rules lowercase the query host at match
    // time (`strings.ToLower(metadata.RuleHost())`, Unicode-aware); payloads
    // are lowercased at compile time. A mixed-case host matches.
    let chain = compile(&[provider("DOMAIN-KEYWORD,Tube,Keyword")]);
    let mut md = Metadata::new().with_domain("youtube.com");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Keyword");
    let mut md = Metadata::new().with_domain("YouTube.COM");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Keyword");
}

#[test]
fn process_matcher_is_case_insensitive() {
    let chain = compile(&[
        provider("PROCESS-NAME,app.exe,ByName"),
        provider("PROCESS-PATH,C:\\Apps\\app.exe,ByPath"),
    ]);
    let mut md = Metadata::new().with_process_name("APP.EXE");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "ByName");
    let mut md = Metadata::new().with_process_path(r"C:\apps\APP.exe");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "ByPath");
    // Missing process data never matches.
    let mut md = Metadata::new();
    assert!(chain.first_match(&mut md, None).is_none());
}

#[test]
fn ip_cidr_resolver_hook_parity() {
    let chain = compile(&[
        provider("IP-CIDR,10.0.0.0/8,Private"),
        provider("IP-CIDR,192.168.0.0/16,LAN,src"),
        provider("MATCH,Final"),
    ]);
    // Domain without resolved IP triggers resolution once; the result is
    // stored back so later rules observe it.
    let mut resolver = CannedResolver::new(&[("private.example", Some(ip("10.1.2.3")))]);
    let mut md = Metadata::new().with_domain("private.example");
    let decision = chain
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "Private");
    assert_eq!(resolver.calls, 1);
    assert_eq!(md.dst_ip(), Some(ip("10.1.2.3")));

    // A second non-no-resolve rule must not re-resolve within one pass
    // (reference resolves at most once per connection).
    let chain2 = compile(&[
        provider("IP-CIDR,10.0.0.0/8,First"),
        provider("IP-CIDR,10.1.0.0/16,Second"),
        provider("MATCH,Final"),
    ]);
    let mut resolver = CannedResolver::new(&[("host.example", Some(ip("10.1.2.3")))]);
    let mut md = Metadata::new().with_domain("host.example");
    let decision = chain2
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "First");
    assert_eq!(resolver.calls, 1);

    // Resolution failure: rule does not match, scan continues.
    let mut resolver = CannedResolver::new(&[("nowhere.example", None)]);
    let mut md = Metadata::new().with_domain("nowhere.example");
    let decision = chain
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "Final");
    assert_eq!(resolver.calls, 1);

    // src variant never resolves (uses src IP directly) and never writes
    // the resolved address back.
    let chain_src = compile(&[
        provider("IP-CIDR,192.168.0.0/16,LAN,src"),
        provider("MATCH,Final"),
    ]);
    let mut resolver = CannedResolver::new(&[("src.example", Some(ip("192.168.5.5")))]);
    let mut md = Metadata::new()
        .with_domain("src.example")
        .with_src_ip(ip("192.168.1.1"));
    let decision = chain_src
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "LAN");
    assert_eq!(resolver.calls, 0);
    assert!(md.dst_ip().is_none());
}

#[test]
fn no_resolve_skips_resolution() {
    let chain = compile(&[
        provider("IP-CIDR,10.0.0.0/8,Private,no-resolve"),
        provider("MATCH,Final"),
    ]);
    let mut resolver = CannedResolver::new(&[("host.example", Some(ip("10.9.9.9")))]);
    let mut md = Metadata::new().with_domain("host.example");
    let decision = chain
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "Final");
    assert_eq!(resolver.calls, 0);
}

#[test]
fn already_resolved_metadata_skips_hook() {
    let chain = compile(&[
        provider("IP-CIDR,10.0.0.0/8,Private"),
        provider("MATCH,Final"),
    ]);
    let mut resolver = CannedResolver::new(&[("host.example", Some(ip("172.16.0.1")))]);
    let mut md = Metadata::new()
        .with_domain("host.example")
        .with_dst_ip(ip("10.2.3.4"));
    let decision = chain
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "Private");
    assert_eq!(resolver.calls, 0);
}

#[test]
fn logic_rules_semantics() {
    let chain = compile(&[
        provider("AND,((DOMAIN-SUFFIX,example.net),(DOMAIN,internal.example.net)),Internal"),
        provider("OR,((DOMAIN,one.org),(DOMAIN,two.org)),Either"),
        provider("NOT,((DOMAIN-SUFFIX,sponsored.example)),NoSponsor"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new().with_domain("internal.example.net");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Internal");
    // AND fails on the exact-domain arm even though the suffix arm matches.
    let mut md = Metadata::new().with_domain("cdn.example.net");
    assert_eq!(
        chain.first_match(&mut md, None).unwrap().target,
        "NoSponsor"
    );
    let mut md = Metadata::new().with_domain("one.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Either");
    let mut md = Metadata::new().with_domain("two.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Either");
    // NOT: everything except sponsored.example reaches the NOT rule first.
    let mut md = Metadata::new().with_domain("plain.example");
    assert_eq!(
        chain.first_match(&mut md, None).unwrap().target,
        "NoSponsor"
    );
    let mut md = Metadata::new().with_domain("ads.sponsored.example");
    // sponsored.example matches the suffix -> NOT fails -> MATCH.
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
}

#[test]
fn vacuous_and_matches_reference_parity() {
    // Whole-payload single group is skipped by the reference range filter:
    // AND with zero groups matches vacuously.
    let chain = compile(&[
        provider("AND,(DOMAIN,never-match.example),Vacuous"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new().with_domain("anything.org");
    let decision = chain.first_match(&mut md, None).expect("match");
    assert_eq!(decision.index, 0);
    assert_eq!(decision.target, "Vacuous");
}

#[test]
fn sub_rule_scan_parity() {
    let mut sets = BTreeMap::new();
    sets.insert(
        "streaming".to_owned(),
        vec![
            "DOMAIN-SUFFIX,video.example,VidDirect".to_owned(),
            "MATCH,VidFinal".to_owned(),
            "DOMAIN,unreachable.example,VidNever".to_owned(),
        ],
    );
    sets.insert(
        "nested".to_owned(),
        vec!["DOMAIN-SUFFIX,example.net,Deep".to_owned()],
    );
    let chain = RuleChain::compile(
        &[
            provider("SUB-RULE,(DOMAIN-SUFFIX,example),streaming"),
            provider("SUB-RULE,(OR,((DOMAIN-SUFFIX,example.net),(DOMAIN,x.example.net))),nested"),
            provider("MATCH,Final"),
        ],
        &sets,
        &RuleProviderSet::new(),
    )
    .expect("compiles");

    // Payload matches -> set scan; first set match wins.
    let mut md = Metadata::new().with_domain("a.video.example");
    assert_eq!(
        chain.first_match(&mut md, None).unwrap().target,
        "VidDirect"
    );
    // Payload matches but no set rule before MATCH -> VidFinal; rules after
    // the set's MATCH are unreachable.
    let mut md = Metadata::new().with_domain("b.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "VidFinal");
    // Payload does not match -> next chain rule.
    let mut md = Metadata::new().with_domain("other.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
    // Nested set via OR payload.
    let mut md = Metadata::new().with_domain("a.example.net");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Deep");

    // Unreachable warning inside the set (index 2 after MATCH at index 1).
    let unreachable = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::Unreachable)
        .count();
    assert_eq!(unreachable, 1);
}

#[test]
fn sub_rule_pass_rule_marker_continues_set_scan() {
    // Defensive parity: a sub-rule targeting PASS-RULE keeps the scan going.
    // Aeris validation rejects such targets upstream; the engine honours the
    // marker if one reaches it.
    let mut sets = BTreeMap::new();
    sets.insert(
        "s".to_owned(),
        vec![
            "DOMAIN,pass.example,PASS-RULE".to_owned(),
            "DOMAIN-SUFFIX,example.org,Real".to_owned(),
        ],
    );
    let chain = RuleChain::compile(
        &[provider(
            "SUB-RULE,(OR,((DOMAIN-SUFFIX,example.org),(DOMAIN,pass.example))),s",
        )],
        &sets,
        &RuleProviderSet::new(),
    )
    .expect("compiles");
    let mut md = Metadata::new().with_domain("pass.example");
    // Payload matches; set scan: first rule matches PASS-RULE -> continue;
    // second rule (suffix example.org) does not match pass.example -> none.
    assert!(chain.first_match(&mut md, None).is_none());
    let mut md = Metadata::new().with_domain("x.example.org");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Real");
}

#[test]
fn sub_rule_errors() {
    // Unknown set reference fails compilation.
    let err = RuleChain::compile(
        &[provider("SUB-RULE,(DOMAIN,a.org),missing")],
        &BTreeMap::new(),
        &RuleProviderSet::new(),
    )
    .expect_err("must fail");
    assert_eq!(
        err,
        CompileError::SubRuleSetMissing {
            index: 0,
            source: RuleSource::Provider,
            set: "missing".into()
        }
    );

    // Cyclic sets fail compilation.
    let mut sets = BTreeMap::new();
    sets.insert("a".to_owned(), vec!["SUB-RULE,(DOMAIN,a.org),b".to_owned()]);
    sets.insert("b".to_owned(), vec!["SUB-RULE,(DOMAIN,b.org),a".to_owned()]);
    let err = RuleChain::compile(&[], &sets, &RuleProviderSet::new()).expect_err("must fail");
    match err {
        CompileError::SubRuleCycle { sets: path } => {
            assert!(path.len() >= 2);
            assert_eq!(path[0], path[path.len() - 1]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn deferred_types_never_match_and_warn() {
    let chain = compile(&[
        provider("GEOIP,RU,Geo"),
        provider("GEOSITE,category-canonical,Geo"),
        provider("IP-ASN,151692,Asn"),
        provider("RULE-SET,myset,Set"),
        provider("DOMAIN-REGEX,^abc,Regex"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new()
        .with_domain("abc.example")
        .with_dst_ip(ip("8.8.8.8"));
    let decision = chain.first_match(&mut md, None).expect("match");
    assert_eq!(decision.index, 5);
    assert_eq!(decision.target, "Final");

    let warnings = chain.warnings();
    let requires_resource: Vec<_> = warnings
        .iter()
        .filter(|w| w.kind == WarningKind::RequiresResource)
        .collect();
    // GEOIP/GEOSITE/IP-ASN await geodata; RULE-SET with an absent
    // provider reports ProviderMissing instead (slice A behaviour).
    assert_eq!(requires_resource.len(), 3);
    assert_eq!(
        requires_resource
            .iter()
            .map(|w| w.rule_type.as_str())
            .collect::<Vec<_>>(),
        ["GEOIP", "GEOSITE", "IP-ASN"]
    );
    let provider_missing: Vec<_> = warnings
        .iter()
        .filter(|w| w.kind == WarningKind::ProviderMissing)
        .collect();
    assert_eq!(provider_missing.len(), 1);
    assert_eq!(provider_missing[0].rule_type, "RULE-SET");
    let unsupported: Vec<_> = warnings
        .iter()
        .filter(|w| w.kind == WarningKind::UnsupportedMatcher)
        .collect();
    assert_eq!(unsupported.len(), 1);
    assert_eq!(unsupported[0].rule_type, "DOMAIN-REGEX");
}

#[test]
fn unreachable_after_match_warns() {
    let chain = compile(&[
        provider("DOMAIN,first.org,First"),
        provider("MATCH,Final"),
        provider("DOMAIN,never.org,Never"),
        user("DOMAIN-SUFFIX,org,UserTooLate"),
    ]);
    let warnings = chain.warnings();
    assert_eq!(warnings.len(), 2);
    assert!(warnings.iter().all(|w| w.kind == WarningKind::Unreachable));
    // First match still works.
    let mut md = Metadata::new().with_domain("never.org");
    let decision = chain.first_match(&mut md, None).unwrap();
    assert_eq!(decision.target, "Final");
}

#[test]
fn compile_errors_carry_positions() {
    let err = RuleChain::compile(
        &[provider("DOMAIN,ok.org,Ok"), user("DOMAIN")],
        &BTreeMap::new(),
        &RuleProviderSet::new(),
    )
    .expect_err("must fail");
    assert_eq!(
        err,
        CompileError::Rule {
            index: 1,
            source: RuleSource::User,
            reason: ParseError::MissingPayload
        }
    );
}

#[test]
fn nested_logic_with_mixed_types() {
    // OR of (AND of domain+cidr) and plain domain — resolution inside logic.
    let chain = compile(&[
        provider(
            "OR,((AND,(DOMAIN-SUFFIX,secure.example),(IP-CIDR,10.0.0.0/8)),(DOMAIN,plain.example)),Combo",
        ),
        provider("MATCH,Final"),
    ]);
    let mut resolver = CannedResolver::new(&[("cdn.secure.example", Some(ip("10.4.5.6")))]);
    let mut md = Metadata::new().with_domain("cdn.secure.example");
    let decision = chain
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "Combo");
    // Same domain, resolved outside the prefix -> AND fails -> OR second
    // arm fails -> MATCH.
    let mut resolver = CannedResolver::new(&[("cdn.secure.example", Some(ip("8.8.8.8")))]);
    let mut md = Metadata::new().with_domain("cdn.secure.example");
    let decision = chain
        .first_match(&mut md, Some(&mut resolver))
        .expect("match");
    assert_eq!(decision.target, "Final");
}

// -- (срез 12-25, D2) NETWORK / DST-PORT matching -------------------------

#[test]
fn network_and_dst_port_match() {
    let chain = compile(&[
        provider("NETWORK,tcp,Proxy"),
        provider("DST-PORT,19200-19500,Voice"),
        provider("DST-PORT,*,AnyPort"),
        provider("MATCH,Final"),
    ]);
    // NETWORK: the protocol equality (reference NetworkType parity).
    let mut md = Metadata::new().with_network(Network::Tcp);
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "Proxy"
    );
    // UDP falls through the TCP rule to the port rule.
    let mut md = Metadata::new()
        .with_network(Network::Udp)
        .with_dst_port(19300);
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "Voice"
    );
    // The wildcard DST-PORT matches any PRESENT port.
    let mut md = Metadata::new().with_dst_port(8443);
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "AnyPort"
    );
    // Out of range: the wildcard catches it (chain order).
    let mut md = Metadata::new().with_dst_port(22);
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "AnyPort"
    );
    // ABSENT network/port never match (defensive divergence from the
    // reference zero-value quirk): MATCH terminates.
    let mut md = Metadata::new();
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "Final"
    );
}

#[test]
fn network_and_dst_port_in_and_or() {
    // The owner-profile shape (срез 12-25, D2): AND((NETWORK,udp),
    // (DST-PORT,19200-19500)) — Discord-voice parity.
    let chain = compile(&[
        provider("AND,((NETWORK,udp),(DST-PORT,19200-19500)),Voice"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new()
        .with_network(Network::Udp)
        .with_dst_port(19300);
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "Voice"
    );
    // TCP on the voice range: AND fails -> MATCH.
    let mut md = Metadata::new()
        .with_network(Network::Tcp)
        .with_dst_port(19300);
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "Final"
    );
    // UDP outside the range: AND fails -> MATCH.
    let mut md = Metadata::new().with_network(Network::Udp).with_dst_port(53);
    assert_eq!(
        chain.first_match(&mut md, None).expect("match").target,
        "Final"
    );
}

#[test]
fn network_bad_payload_fails_compilation() {
    // The reference NewNetworkType rejects anything but TCP/UDP; Aeris
    // surfaces the parse error (fail-closed at compile).
    let err = RuleChain::compile(
        &[provider("NETWORK,icmp,Proxy")],
        &BTreeMap::new(),
        &RuleProviderSet::new(),
    )
    .expect_err("must fail");
    match err {
        CompileError::Rule { reason, .. } => {
            assert_eq!(reason, ParseError::BadNetwork);
        }
        other => panic!("{other:?}"),
    }
    // DST-PORT grammar rejection (u16 domain enforced).
    let err = RuleChain::compile(
        &[provider("DST-PORT,70000,Proxy")],
        &BTreeMap::new(),
        &RuleProviderSet::new(),
    )
    .expect_err("must fail");
    match err {
        CompileError::Rule { reason, .. } => {
            assert_eq!(reason, ParseError::BadPort);
        }
        other => panic!("{other:?}"),
    }
}

// -- (срез 12-26, D1) requires_process: the enrichment gate ----------------

#[test]
fn requires_process_scans_entries_logic_sets_and_providers() {
    // Plain entry + PROCESS-PATH.
    assert!(
        compile(&[
            provider("PROCESS-NAME,app.exe,Proxy"),
            provider("MATCH,Final")
        ])
        .requires_process()
    );
    assert!(compile(&[provider(r"PROCESS-PATH,C:\Apps\app.exe,Proxy")]).requires_process());
    // Inside logic (AND/NOT nesting — the owner-profile shapes).
    assert!(
        compile(&[provider("AND,((PROCESS-NAME,app.exe),(NETWORK,tcp)),Proxy")]).requires_process()
    );
    assert!(compile(&[provider("NOT,((PROCESS-NAME,app.exe)),Proxy")]).requires_process());
    // SUB-RULE payload + the referenced set members.
    let mut sets = BTreeMap::new();
    sets.insert(
        "apps".to_owned(),
        vec!["PROCESS-NAME,app.exe,Proxy".to_owned()],
    );
    let chain = RuleChain::compile(
        &[provider("SUB-RULE,(PROCESS-NAME,app.exe,Proxy),apps")],
        &sets,
        &RuleProviderSet::new(),
    )
    .expect("compile");
    assert!(chain.requires_process());
    // Provider classical lists (RULE-SET resolution).
    let mut providers = RuleProviderSet::new();
    providers.insert(
        "apps",
        compile_inline_provider(
            RuleBehavior::Classical,
            &["PROCESS-NAME,app.exe,Proxy".to_owned()],
        )
        .expect("fixture provider must compile"),
    );
    let chain = RuleChain::compile(
        &[provider("RULE-SET,apps,Proxy"), provider("MATCH,Final")],
        &BTreeMap::new(),
        &providers,
    )
    .expect("compile");
    assert!(chain.requires_process());
    // Chains WITHOUT process rules never raise the flag.
    assert!(
        !compile(&[
            provider("DOMAIN,example.com,Proxy"),
            provider("MATCH,Final")
        ])
        .requires_process()
    );
    // The inert PROCESS-NAME-REGEX (Unsupported in Aeris) does NOT
    // raise it (documented scope note - engine.rs requires_process).
    assert!(
        !compile(&[
            provider("PROCESS-NAME-REGEX,.*app.*,Proxy"),
            provider("MATCH,Final")
        ])
        .requires_process()
    );
}

// -- (срез 12-45 P8) first_match_with_accept: UDP-гейт приёмника ----------

#[test]
fn accept_rejection_skips_the_rule_and_continues() {
    // Паритет mihomo tunnel.go:691-694: цель, которую приёмник
    // ОТВЕРГ, ПРОПУСКАЕТСЯ — разбор продолжается СЛЕДУЮЩИМ правилом
    // (НЕ отказ сессии).
    let chain = compile(&[
        provider("DOMAIN,example.org,TcpOnly"),
        provider("DOMAIN-SUFFIX,example.org,Fallback"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new().with_domain("example.org");
    // Приёмник отвергает ТОЛЬКО точную цель первого правила.
    let decision = chain
        .first_match_with_accept(&mut md, None, &|target| target != "TcpOnly")
        .expect("match");
    assert_eq!(decision.index, 1, "правило 0 пропущено — сработало 1");
    assert_eq!(decision.target, "Fallback");
}

#[test]
fn accept_rejection_of_every_target_falls_through() {
    // Все цели отвергнуты → NONE (интеграционный слой решает
    // фолбэк — контракт first_match сохранён).
    let chain = compile(&[
        provider("DOMAIN,example.org,TcpOnly"),
        provider("MATCH,Final"),
    ]);
    let mut md = Metadata::new().with_domain("example.org");
    assert!(
        chain
            .first_match_with_accept(&mut md, None, &|_| false)
            .is_none()
    );
}

#[test]
fn always_accepting_predicate_matches_first_match() {
    // Делегат-форма: всегда-разрешающий приёмник = прежнее
    // поведение first_match (инертность 12-14).
    let chain = compile(&[
        provider("DOMAIN,pay.example.org,PASS"),
        provider("DOMAIN-SUFFIX,example.org,Fallback"),
        provider("MATCH,Final"),
    ]);
    let mut a = Metadata::new().with_domain("pay.example.org");
    let mut b = Metadata::new().with_domain("pay.example.org");
    let via_plain = chain.first_match(&mut a, None).expect("match");
    let via_accept = chain
        .first_match_with_accept(&mut b, None, &|_| true)
        .expect("match");
    assert_eq!(via_plain.index, via_accept.index);
    assert_eq!(via_plain.target, via_accept.target);
}

#[test]
fn pass_target_never_reaches_the_predicate() {
    // PASS-цель продолжает скан ДО приёмника (гейт — только для
    // финальных целей; паритет порядка tunnel.go:679-694).
    let chain = compile(&[
        provider("DOMAIN,pay.example.org,PASS"),
        provider("DOMAIN-SUFFIX,example.org,Fallback"),
    ]);
    // Приёмник отвергает всё: PASS проскочил, Fallback отвергнут →
    // NONE (иных правил нет).
    let mut md = Metadata::new().with_domain("pay.example.org");
    assert!(
        chain
            .first_match_with_accept(&mut md, None, &|_| false)
            .is_none()
    );
    // Приёмник отвергает только Fallback — тот же итог (SCAN
    // продолжился после PASS).
    let mut md = Metadata::new().with_domain("pay.example.org");
    assert!(
        chain
            .first_match_with_accept(&mut md, None, &|t| t != "Fallback")
            .is_none()
    );
}
