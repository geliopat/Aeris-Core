//! Oracle comparison test (stage 8, sub-item 3, slice A).
//!
//! The fixtures were recorded from the reference Mihomo core (v1.19.35,
//! `af0c8cd6`) with an in-package Go harness over `rulesParse` + the three
//! strategies (domain/ipcidr/classical) and `RuleMatchHelper{}` (no
//! resolution). Reproduction (requires the reference checkout and Go):
//!
//! ```text
//! git -C <Clash.Meta> archive af0c8cd6 | tar -x -C <tmp>
//! # add a `package provider` test file recording rulesParse results for
//! # each vector (error text / Count() / per-query Match), then:
//! #   $env:AERIS_ORACLE_VECTORS = ".../provider_oracle_vectors.json"
//! #   $env:AERIS_ORACLE_OUT = ".../provider_oracle_results.json"
//! #   go test ./rules/provider/ -run TestOracleP3 -count=1
//! ```
//!
//! The harness avoids rule types that need runtime resources or the
//! tunnel registry (GEOIP/GEOSITE/IP-ASN initialise geodata at parse
//! time; nested RULE-SET needs the provider registry). The geodata
//! paths have their own oracle harness over the owner's corpus
//! (`geo_oracle.rs` plus the reference-side `oracle_geo_test.go`,
//! documented there); the nested RULE-SET path stays with the
//! unit/integration tests.
//!
//! This test replays both sides and compares:
//! - compile errors (reference `ErrNoPayload` <-> `ProviderError::NoPayload`),
//! - insertion counts (reference `Count()` <-> [`aeris_routing`
//!   `ProviderStats::inserted`]),
//! - match outcomes per query (strategy `Match` <-> chain `RULE-SET`
//!   first-match through the compiled provider set).

use std::collections::BTreeMap;

use aeris_routing::{
    ChainRule, Metadata, ProviderError, RuleBehavior, RuleChain, RuleFormat, RuleProviderSet,
    RuleSource, compile_provider,
};
use serde::Deserialize;

const VECTORS_JSON: &str = include_str!("fixtures/provider_oracle_vectors.json");
const RESULTS_JSON: &str = include_str!("fixtures/provider_oracle_results.json");

#[derive(Deserialize)]
struct Query {
    #[serde(default)]
    host: String,
    #[serde(default)]
    dst_ip: String,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    behavior: String,
    format: String,
    payload: String,
    #[serde(default)]
    queries: Vec<Query>,
}

#[derive(Deserialize)]
struct OracleResult {
    id: String,
    #[serde(default)]
    error: String,
    count: usize,
    #[serde(default)]
    matches: Vec<bool>,
}

#[test]
fn provider_oracle_parity() {
    let vectors: Vec<Vector> = serde_json::from_str(VECTORS_JSON).expect("vectors fixture");
    let results: Vec<OracleResult> = serde_json::from_str(RESULTS_JSON).expect("results fixture");
    assert_eq!(vectors.len(), results.len(), "fixture pairing");

    for (vector, expected) in vectors.iter().zip(&results) {
        assert_eq!(vector.id, expected.id, "fixture order");
        let behavior = RuleBehavior::parse(&vector.behavior).expect("vector behavior");
        let format = RuleFormat::parse(&vector.format).expect("vector format");
        let compiled = compile_provider(behavior, format, vector.payload.as_bytes());

        // Error parity: ErrNoPayload is the only recorded reference
        // failure; anything else means the harness or vectors drifted.
        match (&compiled, expected.error.is_empty()) {
            (Ok(_), true) => {}
            (Err(ProviderError::NoPayload), false) => {
                assert_eq!(
                    expected.error, "file must have a `payload` field",
                    "vector {}: reference error text",
                    vector.id
                );
            }
            (other, _) => panic!(
                "vector {}: unexpected reference/aeris outcome {:?}",
                vector.id, other
            ),
        }
        let Ok(provider) = compiled else {
            continue;
        };

        // Insertion-count parity (reference Count() <-> stats.inserted).
        assert_eq!(
            provider.stats().inserted,
            expected.count,
            "vector {}: inserted count",
            vector.id
        );

        // Match parity through a chain RULE-SET rule.
        if expected.matches.is_empty() {
            continue;
        }
        let mut providers = RuleProviderSet::new();
        providers.insert(vector.id.clone(), provider);
        let chain = RuleChain::compile(
            &[
                ChainRule::new(format!("RULE-SET,{},HIT", vector.id), RuleSource::Provider),
                ChainRule::new("MATCH,MISS", RuleSource::Provider),
            ],
            &BTreeMap::new(),
            &providers,
        )
        .expect("chain compiles");

        for (query, expected_match) in vector.queries.iter().zip(&expected.matches) {
            let mut md = Metadata::new();
            if !query.host.is_empty() {
                md = md.with_domain(query.host.clone());
            }
            if !query.dst_ip.is_empty() {
                md = md.with_dst_ip(query.dst_ip.parse().expect("vector dst_ip"));
            }
            let matched = chain
                .first_match(&mut md, None)
                .is_some_and(|d| d.target == "HIT");
            assert_eq!(
                matched, *expected_match,
                "vector {} query host={:?} dst_ip={:?}",
                vector.id, query.host, query.dst_ip
            );
        }
    }
}
