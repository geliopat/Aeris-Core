//! Prod validation against the owner's live Mihomo rule corpus (D-37).
//!
//! Gated test: set `AERIS_LIVE_RULES_JSON` to a dump of the reference
//! core's `/rules` API endpoint (the reference controller runs locally),
//! e.g. from PowerShell:
//!
//! ```powershell
//! Invoke-RestMethod http://127.0.0.1:9090/rules |
//!   ConvertTo-Json -Depth 5 | Set-Content live_rules.json
//! ```
//!
//! Without the env var the test skips (same pattern as `AERIS_XRAY_BIN`).
//! The dump carries the owner's real domains/groups and is never committed.
//!
//! The API returns parsed rules, not original strings: simple types are
//! reconstructed as `TYPE,payload,target`; logic types (`AND`/`OR`/`NOT`/
//! `SUB-RULE`) are skipped because the API re-renders their payload and the
//! original grammar is not recoverable from it. The sampling oracle below
//! is an independent first-match model over the reconstructed corpus.

use std::collections::BTreeMap;
use std::net::IpAddr;

use aeris_routing::{
    ChainRule, CidrPrefix, HostResolver, Metadata, RuleChain, RuleProviderSet, RuleSource,
    WarningKind,
};
use serde_json::Value;

/// Resolver that always fails: the sampling oracles model rules without
/// resolved IPs, so a failed resolution keeps the reference behaviour
/// (the rule simply does not match, the scan continues).
struct FailingResolver;

impl HostResolver for FailingResolver {
    fn resolve(&mut self, _domain: &str) -> Option<IpAddr> {
        None
    }
}

/// Maps a reference API rule type name onto the Aeris rule-string type.
enum ApiTypeMapping {
    /// Reconstructible as `TYPE,payload,target`.
    Known(&'static str),
    /// Logic type: the API re-renders the payload, the original grammar is
    /// not recoverable; skip honestly.
    SkipLogic,
    /// Type unknown to the mapping; skip and report.
    Unknown,
}

fn api_type_to_rule_type(api_type: &str) -> ApiTypeMapping {
    match api_type {
        "Domain" => ApiTypeMapping::Known("DOMAIN"),
        "DomainSuffix" => ApiTypeMapping::Known("DOMAIN-SUFFIX"),
        "DomainKeyword" => ApiTypeMapping::Known("DOMAIN-KEYWORD"),
        "IPCIDR" => ApiTypeMapping::Known("IP-CIDR"),
        "IPCIDR6" => ApiTypeMapping::Known("IP-CIDR6"),
        "GeoIP" => ApiTypeMapping::Known("GEOIP"),
        "GeoSite" => ApiTypeMapping::Known("GEOSITE"),
        "IPASN" => ApiTypeMapping::Known("IP-ASN"),
        "ProcessName" => ApiTypeMapping::Known("PROCESS-NAME"),
        "ProcessPath" => ApiTypeMapping::Known("PROCESS-PATH"),
        "ProcessNameRegex" => ApiTypeMapping::Known("PROCESS-NAME-REGEX"),
        "ProcessPathRegex" => ApiTypeMapping::Known("PROCESS-PATH-REGEX"),
        "ProcessNameWildcard" => ApiTypeMapping::Known("PROCESS-NAME-WILDCARD"),
        "ProcessPathWildcard" => ApiTypeMapping::Known("PROCESS-PATH-WILDCARD"),
        "RuleSet" => ApiTypeMapping::Known("RULE-SET"),
        "Network" => ApiTypeMapping::Known("NETWORK"),
        "DSCP" => ApiTypeMapping::Known("DSCP"),
        "SrcPort" => ApiTypeMapping::Known("SRC-PORT"),
        "DstPort" => ApiTypeMapping::Known("DST-PORT"),
        "InPort" => ApiTypeMapping::Known("IN-PORT"),
        "UID" => ApiTypeMapping::Known("UID"),
        "InType" => ApiTypeMapping::Known("IN-TYPE"),
        "InUser" => ApiTypeMapping::Known("IN-USER"),
        "InName" => ApiTypeMapping::Known("IN-NAME"),
        "RematchName" => ApiTypeMapping::Known("REMATCH-NAME"),
        "Match" => ApiTypeMapping::Known("MATCH"),
        "NOT" | "OR" | "AND" | "SubRules" | "FINAL" => ApiTypeMapping::SkipLogic,
        _ => ApiTypeMapping::Unknown,
    }
}

/// Reconstructs rule strings from the API dump; returns the chain plus
/// counters for the report.
fn reconstruct(dump: &Value) -> (Vec<ChainRule>, usize, usize) {
    let rules = dump
        .get("rules")
        .and_then(Value::as_array)
        .expect("dump must contain a rules array");
    let mut chain = Vec::with_capacity(rules.len());
    let mut skipped_logic = 0;
    let mut skipped_unknown = 0;
    for rule in rules {
        let api_type = rule.get("type").and_then(Value::as_str).unwrap_or_default();
        let rule_type = match api_type_to_rule_type(api_type) {
            ApiTypeMapping::Known(rule_type) => rule_type,
            ApiTypeMapping::SkipLogic => {
                skipped_logic += 1;
                continue;
            }
            ApiTypeMapping::Unknown => {
                skipped_unknown += 1;
                continue;
            }
        };
        let payload = rule
            .get("payload")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let target = rule
            .get("proxy")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if target.is_empty() {
            // The reference API always resolves targets; an empty one would
            // make the line unparseable, so skip it honestly.
            skipped_unknown += 1;
            continue;
        }
        let text = if rule_type == "MATCH" {
            format!("MATCH,{target}")
        } else {
            format!("{rule_type},{payload},{target}")
        };
        chain.push(ChainRule::new(text, RuleSource::Provider));
    }
    (chain, skipped_logic, skipped_unknown)
}

/// Independent first-match oracle for domain-only metadata over suffix/
/// keyword/exact domain rules (everything else in the corpus cannot fire
/// without domain/process data). A probe matching no domain rule falls
/// through to the terminating MATCH rule.
fn expected_domain_index(corpus: &[String], probe: &str) -> usize {
    corpus
        .iter()
        .position(|line| {
            let mut parts = line.split(',');
            let (tp, payload) = match (parts.next(), parts.next()) {
                (Some(tp), Some(payload)) => (tp, payload),
                _ => return false,
            };
            match tp {
                "DOMAIN" => payload == probe,
                "DOMAIN-SUFFIX" => {
                    probe == payload
                        || probe
                            .strip_suffix(payload)
                            .is_some_and(|rest| rest.ends_with('.'))
                }
                "DOMAIN-KEYWORD" => probe.contains(payload),
                _ => false,
            }
        })
        .unwrap_or_else(|| {
            corpus
                .iter()
                .position(|line| line.starts_with("MATCH,"))
                .expect("corpus must contain a terminating MATCH")
        })
}

fn expected_process_index(corpus: &[String], probe: &str) -> usize {
    corpus
        .iter()
        .position(|line| {
            let mut parts = line.split(',');
            match (parts.next(), parts.next()) {
                (Some("PROCESS-NAME"), Some(payload)) => payload.eq_ignore_ascii_case(probe),
                _ => false,
            }
        })
        .expect("probe process must match its own rule")
}

/// True for destination-based IP-CIDR lines (the `src` option excluded;
/// the target name is skipped when looking for options, reference parity).
fn is_destination_cidr(line: &str) -> bool {
    let mut parts = line.split(',');
    match (parts.next(), parts.next()) {
        (Some("IP-CIDR") | Some("IP-CIDR6"), Some(_)) => {
            parts.next(); // target
            !parts.any(|option| option == "src")
        }
        _ => false,
    }
}

fn expected_cidr_index(corpus: &[String], line_index: usize) -> usize {
    let line = &corpus[line_index];
    let payload = line.split(',').nth(1).expect("cidr payload");
    let prefix = CidrPrefix::parse(payload).expect("cidr fixture");
    let probe = prefix.addr();
    corpus
        .iter()
        .position(|other| {
            is_destination_cidr(other)
                && other
                    .split(',')
                    .nth(1)
                    .and_then(|payload| CidrPrefix::parse(payload).ok())
                    .is_some_and(|p| p.contains(probe))
        })
        .expect("probe IP must match its own rule")
}

#[test]
fn sanitized_owner_shape_corpus() {
    // Synthetic analog of the owner's live rule composition (stage-2
    // sanitization practice: example domains, no real endpoints). Covers
    // the mixture the owner actually runs: suffix rules, process rules,
    // rule-sets, geodata, regex types and a terminating MATCH.
    let corpus = [
        "DOMAIN-SUFFIX,ipv4-internet.example.net,DIRECT",
        "DOMAIN-SUFFIX,internal.example.org,Internal",
        "PROCESS-NAME,GearGameProbe.exe,Game",
        "RULE-SET,geoip-private,DIRECT",
        "RULE-SET,ai,Proxy",
        "GEOSITE,category-ip-geo-detect,Proxy",
        "PROCESS-NAME-REGEX,(?i)^(probe|test)\\.exe$,Proxy",
        "IP-CIDR,203.0.113.0/24,Probe",
        "IP-CIDR,198.51.100.7/32,ProbeHost",
        "GEOIP,RU,Proxy",
        "MATCH,Final",
    ];
    let chain_rules: Vec<ChainRule> = corpus
        .iter()
        .map(|line| ChainRule::new(*line, RuleSource::Provider))
        .collect();
    let chain = RuleChain::compile(&chain_rules, &BTreeMap::new(), &RuleProviderSet::new())
        .expect("sanitized corpus compiles");

    // Geodata types (GEOSITE, GEOIP) warn as RequiresResource; the 2x
    // RULE-SET entries reference absent providers -> ProviderMissing
    // (slice A behaviour: an absent provider never matches).
    let requires_resource = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::RequiresResource)
        .count();
    assert_eq!(requires_resource, 2);
    let provider_missing = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::ProviderMissing)
        .count();
    assert_eq!(provider_missing, 2);
    // Regex types are known to the reference but unapproved in Aeris.
    let unsupported = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::UnsupportedMatcher)
        .count();
    assert_eq!(unsupported, 1);

    // Domain sampling against the oracle.
    let texts: Vec<String> = corpus.iter().map(|s| s.to_string()).collect();
    for probe in [
        "deep.internal.example.org",
        "internal.example.org",
        "unrelated.example.com",
    ] {
        let mut md = Metadata::new().with_domain(probe);
        let decision = chain
            .first_match(&mut md, Some(&mut FailingResolver))
            .expect("decision");
        let expected = expected_domain_index(&texts, probe);
        assert_eq!(decision.index, expected, "domain {probe}");
    }
    // Process sampling.
    let mut md = Metadata::new().with_process_name("geargameprobe.EXE");
    let decision = chain.first_match(&mut md, None).expect("decision");
    assert_eq!(
        decision.index,
        expected_process_index(&texts, "GearGameProbe.exe")
    );
    // IP sampling.
    let mut md = Metadata::new().with_dst_ip("198.51.100.7".parse().unwrap());
    let decision = chain.first_match(&mut md, None).expect("decision");
    let cidr_line = texts
        .iter()
        .position(|t| t.starts_with("IP-CIDR,198.51.100.7"))
        .unwrap();
    assert_eq!(decision.index, expected_cidr_index(&texts, cidr_line));
    // Terminating MATCH.
    let mut md = Metadata::new().with_domain("nothing.example");
    let decision = chain.first_match(&mut md, None).expect("decision");
    assert_eq!(decision.target, "Final");
}

#[test]
fn live_owner_corpus() {
    let Ok(path) = std::env::var("AERIS_LIVE_RULES_JSON") else {
        eprintln!("skip: AERIS_LIVE_RULES_JSON not set (prod corpus unavailable)");
        return;
    };
    let text = std::fs::read_to_string(&path).expect("read live rules dump");
    let dump: Value = serde_json::from_str(&text).expect("parse live rules dump");
    let (chain_rules, skipped_logic, skipped_unknown) = reconstruct(&dump);
    let texts: Vec<String> = chain_rules.iter().map(|r| r.text.clone()).collect();

    // The whole owner corpus must compile through the Aeris engine.
    let chain = RuleChain::compile(&chain_rules, &BTreeMap::new(), &RuleProviderSet::new())
        .expect("live corpus must compile");

    let requires_resource = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::RequiresResource)
        .count();
    let provider_missing = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::ProviderMissing)
        .count();
    let unsupported = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::UnsupportedMatcher)
        .count();
    let unreachable = chain
        .warnings()
        .iter()
        .filter(|w| w.kind == WarningKind::Unreachable)
        .count();
    // Report only counts and indices — never profile values (logging policy).
    eprintln!(
        "live corpus: {} reconstructed, {} logic skipped, {} unknown skipped; warnings: {} requires-resource, {} provider-missing, {} unsupported, {} unreachable",
        texts.len(),
        skipped_logic,
        skipped_unknown,
        requires_resource,
        provider_missing,
        unsupported,
        unreachable
    );
    assert!(!chain.is_empty());

    // Domain sampling against the independent oracle.
    let mut domain_probes = 0;
    for (index, line) in texts.iter().enumerate() {
        let Some(payload) = line.split(',').nth(1) else {
            continue;
        };
        let tp = line.split(',').next().unwrap_or_default();
        if !matches!(tp, "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD") || payload.is_empty() {
            continue;
        }
        let probe = payload.to_owned();
        let mut md = Metadata::new().with_domain(&probe);
        let decision = chain
            .first_match(&mut md, Some(&mut FailingResolver))
            .expect("decision");
        let expected = expected_domain_index(&texts, &probe);
        assert_eq!(
            decision.index, expected,
            "domain probe at corpus index {index}"
        );
        domain_probes += 1;
    }
    assert!(domain_probes > 0, "corpus must contain domain rules");

    // Process sampling.
    let mut process_probes = 0;
    for (index, line) in texts.iter().enumerate() {
        let mut parts = line.split(',');
        if parts.next() != Some("PROCESS-NAME") {
            continue;
        }
        let Some(payload) = parts.next() else {
            continue;
        };
        if payload.is_empty() {
            continue;
        }
        let mut md = Metadata::new().with_process_name(payload);
        let decision = chain.first_match(&mut md, None).expect("decision");
        let expected = expected_process_index(&texts, payload);
        assert_eq!(
            decision.index, expected,
            "process probe at corpus index {index}"
        );
        process_probes += 1;
    }

    // IP sampling.
    let mut ip_probes = 0;
    for (index, line) in texts.iter().enumerate() {
        if !is_destination_cidr(line) {
            continue;
        }
        let Some(payload) = line.split(',').nth(1) else {
            continue;
        };
        let Ok(prefix) = CidrPrefix::parse(payload) else {
            continue;
        };
        let mut md = Metadata::new().with_dst_ip(prefix.addr());
        let decision = chain.first_match(&mut md, None).expect("decision");
        let expected = expected_cidr_index(&texts, index);
        assert_eq!(decision.index, expected, "ip probe at corpus index {index}");
        ip_probes += 1;
    }

    eprintln!(
        "live sampling: {domain_probes} domain, {process_probes} process, {ip_probes} ip probes verified"
    );
}
