//! Integration tests for rule providers through the rule chain
//! (stage 8, sub-item 3, slice A). Semantics anchored to Mihomo v1.19.35
//! (`af0c8cd6`): `RULE-SET` resolution, `src`/`no-resolve` gating, the
//! three provider behaviors and the missing-provider warning.
//! Fixtures are synthetic (sanitized), per stage-2 practice.

use std::collections::BTreeMap;
use std::net::IpAddr;

use aeris_routing::{
    ChainRule, CompiledProvider, HostResolver, Metadata, RuleBehavior, RuleChain, RuleProviderSet,
    RuleSource, WarningKind, compile_inline_provider, compile_provider,
};

fn ip(text: &str) -> IpAddr {
    text.parse().expect("fixture ip")
}

fn user(text: &str) -> ChainRule {
    ChainRule::new(text, RuleSource::User)
}

fn provider_rule(text: &str) -> ChainRule {
    ChainRule::new(text, RuleSource::Provider)
}

/// Canned resolver recording call count (resolution-once parity checks).
struct CannedResolver {
    address: IpAddr,
    calls: usize,
}

impl HostResolver for CannedResolver {
    fn resolve(&mut self, _domain: &str) -> Option<IpAddr> {
        self.calls += 1;
        Some(self.address)
    }
}

fn inline(behavior: RuleBehavior, lines: &[&str]) -> CompiledProvider {
    compile_inline_provider(
        behavior,
        &lines
            .iter()
            .map(|line| (*line).to_owned())
            .collect::<Vec<_>>(),
    )
    .expect("fixture provider must compile")
}

// -- domain behavior through the chain --------------------------------------

#[test]
fn domain_provider_matches_through_chain() {
    let mut providers = RuleProviderSet::new();
    providers.insert(
        "ads",
        inline(
            RuleBehavior::Domain,
            &["+.adstrack.example", ".tracker.example"],
        ),
    );
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,ads,Block"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    // Suffix shorthand: deeper hosts match.
    let mut md = Metadata::new().with_domain("cdn.adstrack.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Block");
    // The exact domain itself does not match `.X` (suffix only).
    let mut md = Metadata::new().with_domain("tracker.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
    // `+.X` matches the exact domain too.
    let mut md = Metadata::new().with_domain("adstrack.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Block");
    // Unrelated host falls through.
    let mut md = Metadata::new().with_domain("news.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
}

// -- ipcidr behavior through the chain ---------------------------------------

#[test]
fn ipcidr_provider_matches_dst_and_resolves() {
    let mut providers = RuleProviderSet::new();
    providers.insert(
        "lan",
        inline(RuleBehavior::IpCidr, &["10.0.0.0/8", "192.168.1.0/24"]),
    );
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,lan,Direct"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    let mut md = Metadata::new().with_dst_ip(ip("10.1.2.3"));
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Direct");
    let mut md = Metadata::new().with_dst_ip(ip("8.8.8.8"));
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");

    // Domain-only metadata: the provider match resolves once and stores
    // the result back into the metadata (reference helper parity).
    let mut md = Metadata::new().with_domain("router.example");
    let mut resolver = CannedResolver {
        address: ip("192.168.1.64"),
        calls: 0,
    };
    assert_eq!(
        chain
            .first_match(&mut md, Some(&mut resolver))
            .unwrap()
            .target,
        "Direct"
    );
    assert_eq!(resolver.calls, 1);
    assert_eq!(md.dst_ip(), Some(ip("192.168.1.64")));
}

// -- classical behavior through the chain ------------------------------------

#[test]
fn classical_provider_and_entry_requires_all_inner_rules() {
    let mut providers = RuleProviderSet::new();
    providers.insert(
        "mixed",
        inline(
            RuleBehavior::Classical,
            &[
                "DOMAIN-SUFFIX,video.example",
                "AND,((DOMAIN-SUFFIX,news.example),(IP-CIDR,198.51.100.0/24))",
            ],
        ),
    );
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,mixed,Custom"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    let mut md = Metadata::new().with_domain("watch.video.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Custom");

    // AND requires both inner rules: domain alone is not enough.
    let mut md = Metadata::new().with_domain("a.news.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
    let mut md = Metadata::new()
        .with_domain("b.news.example")
        .with_dst_ip(ip("198.51.100.5"));
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Custom");
}

#[test]
fn classical_provider_not_entry_excludes_one_domain() {
    let mut providers = RuleProviderSet::new();
    providers.insert(
        "notset",
        inline(RuleBehavior::Classical, &["NOT,((DOMAIN,pass.example))"]),
    );
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,notset,Custom"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    // NOT passes everything except the excluded domain.
    let mut md = Metadata::new().with_domain("anything.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Custom");
    let mut md = Metadata::new().with_domain("pass.example");
    // pass.example is excluded by NOT and nothing else matches.
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
}

// -- src option ---------------------------------------------------------------

#[test]
fn src_option_swaps_addresses_for_provider_match() {
    let mut providers = RuleProviderSet::new();
    // The provider covers the *source* network only.
    providers.insert("srcnet", inline(RuleBehavior::IpCidr, &["172.16.0.0/12"]));
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,srcnet,VpnIn,src"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    // src=172.16.5.5 (in the provider), dst=8.8.8.8 (outside).
    let mut md = Metadata::new()
        .with_src_ip(ip("172.16.5.5"))
        .with_dst_ip(ip("8.8.8.8"));
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "VpnIn");
    // After the match the metadata is restored (reference parity).
    assert_eq!(md.src_ip(), Some(ip("172.16.5.5")));
    assert_eq!(md.dst_ip(), Some(ip("8.8.8.8")));

    // Both outside -> no match.
    let mut md = Metadata::new()
        .with_src_ip(ip("10.0.0.1"))
        .with_dst_ip(ip("8.8.8.8"));
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
}

// -- no-resolve option --------------------------------------------------------

#[test]
fn no_resolve_option_blocks_resolution_during_provider_match() {
    let mut providers = RuleProviderSet::new();
    // Provider network matches only what the resolver would return.
    providers.insert("probe", inline(RuleBehavior::IpCidr, &["203.0.113.0/24"]));
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,probe,Probe,no-resolve"),
            provider_rule("IP-CIDR,203.0.113.7/32,Resolvable"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    let mut md = Metadata::new().with_domain("host.example");
    let mut resolver = CannedResolver {
        address: ip("203.0.113.7"),
        calls: 0,
    };
    // The provider match must not resolve; the following IP-CIDR rule
    // resolves once (resolution gating is scoped to the provider match).
    assert_eq!(
        chain
            .first_match(&mut md, Some(&mut resolver))
            .unwrap()
            .target,
        "Resolvable"
    );
    assert_eq!(resolver.calls, 1);
}

// -- missing provider ---------------------------------------------------------

#[test]
fn missing_provider_never_matches_and_warns() {
    let providers = RuleProviderSet::new(); // empty set
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,ghost,Ghost"),
            provider_rule("DOMAIN,ok.example,Ok"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    // Absent provider: silent no-match (reference parity), the chain
    // continues to the next rule.
    let mut md = Metadata::new().with_domain("ghost.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
    let mut md = Metadata::new().with_domain("ok.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Ok");

    // Aeris divergence from the silent reference: compile reports it.
    let missing: Vec<_> = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::ProviderMissing)
        .collect();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].rule_type, "RULE-SET");
}

#[test]
fn present_provider_suppresses_provider_missing_warning() {
    let mut providers = RuleProviderSet::new();
    providers.insert("real", inline(RuleBehavior::Domain, &["a.example"]));
    let chain = RuleChain::compile(
        &[provider_rule("RULE-SET,real,Real")],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");
    assert!(chain.warnings().is_empty());
}

// -- nested RULE-SET inside logic ---------------------------------------------

#[test]
fn nested_rule_set_inside_logic_resolves() {
    // Reference parity: logic sub-rules go through the same ParseRule,
    // which handles RULE-SET (rules_parser.go passes ParseRule itself).
    let mut providers = RuleProviderSet::new();
    providers.insert("inner", inline(RuleBehavior::Domain, &["+.nested.example"]));
    let chain = RuleChain::compile(
        &[provider_rule(
            "AND,((RULE-SET,inner),(DOMAIN-SUFFIX,nested.example)),Hit",
        )],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    // Both inner rules match -> AND fires.
    let mut md = Metadata::new().with_domain("a.nested.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Hit");
    // Unrelated host: neither inner rule matches.
    let mut md = Metadata::new().with_domain("b.other.example");
    assert!(chain.first_match(&mut md, None).is_none());
}

// -- YAML payload end to end ---------------------------------------------------

#[test]
fn yaml_payload_compiles_and_matches() {
    let payload = b"payload:\n  - DOMAIN-SUFFIX,example.com\n  - DOMAIN,exact.example\n";
    let provider = compile_provider(
        RuleBehavior::Classical,
        aeris_routing::RuleFormat::Yaml,
        payload,
    )
    .expect("yaml provider compiles");
    assert_eq!(provider.stats().inserted, 2);

    let mut providers = RuleProviderSet::new();
    providers.insert("yamlset", provider);
    let chain = RuleChain::compile(
        &[
            provider_rule("RULE-SET,yamlset,Yaml"),
            provider_rule("MATCH,Final"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    let mut md = Metadata::new().with_domain("sub.example.com");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Yaml");
    let mut md = Metadata::new().with_domain("exact.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Yaml");
    let mut md = Metadata::new().with_domain("other.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "Final");
}

// -- first-match ordering ------------------------------------------------------

#[test]
fn ruleset_participates_in_first_match_order() {
    let mut providers = RuleProviderSet::new();
    providers.insert("both", inline(RuleBehavior::Domain, &["overlap.example"]));
    let chain = RuleChain::compile(
        &[
            user("DOMAIN,overlap.example,UserWins"),
            provider_rule("RULE-SET,both,ProviderWins"),
        ],
        &BTreeMap::new(),
        &providers,
    )
    .expect("chain compiles");

    // User rules precede provider rules: the user rule fires first.
    let mut md = Metadata::new().with_domain("overlap.example");
    assert_eq!(chain.first_match(&mut md, None).unwrap().target, "UserWins");
}
