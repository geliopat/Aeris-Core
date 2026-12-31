//! Oracle comparison test (stage 8, sub-item 3, slice C): MRS rule sets.
//!
//! Two verification layers over the owner's rule-set corpus:
//!
//! 1. **Corpus decode** (corpus env only): every `*.mrs` file decodes
//!    through [`decode_mrs`] — this exercises the zstd decoder against
//!    real writer frames (real FHD variants, content checksums) rather
//!    than the hand-crafted raw-block frames of the unit tests, and the
//!    succinct bodies against real writer output (the invariants the
//!    reader validates are exactly the ones the writer produces).
//! 2. **Oracle parity**: the results recorded by the Go harness
//!    `oracle_mrs_test.go` (reference-side, Mihomo v1.19.35 `af0c8cd6`,
//!    not part of this repository) are replayed through the full Aeris
//!    integration path — [`decode_mrs`] structural facts, then
//!    [`compile_provider`] + `RuleProviderSet` + a `RULE-SET` chain rule +
//!    `first_match` per recorded query. Reproduction (requires the
//!    reference checkout, Go and the corpus):
//!
//! ```text
//! #   $env:AERIS_ORACLE_MRS_DIR = "<dir with the *.mrs files>"
//! #   $env:AERIS_ORACLE_MRS_OUT = "<results dir>/results.json"
//! #   go test ./rules/provider/ -run TestOracleMrs -count=1
//! ```
//!
//! The recorded queries were derived reference-side from the file contents
//! (host queries from the pattern samples, boundary queries from the range
//! samples) and are replayed verbatim, so both sides observe identical
//! inputs; the comparison is reference-vs-Aeris, not against hand-written
//! expectations. The reference `Foreach` order is unspecified, so domain
//! patterns compare by count only; IP ranges compare structurally (the
//! sample formula is mirrored exactly — keep the harness in sync).
//!
//! Env gates (the corpus and the recorded results live outside the
//! repository and are never committed — инструкция владельца, M-13;
//! НЕ D-37):
//!
//! - `AERIS_ROUTING_MRS_DIR` — directory holding the corpus `*.mrs` files
//!   (read-only). Without it every test skips.
//! - `AERIS_ORACLE_MRS_RESULTS` — directory holding the recorded
//!   `results.json`. Without it only the parity test skips.

use std::collections::BTreeMap;
use std::path::PathBuf;

use aeris_routing::geodata::{BEHAVIOR_DOMAIN, BEHAVIOR_IPCIDR, MrsBody, MrsError, decode_mrs};
use aeris_routing::{
    ChainRule, Metadata, RuleBehavior, RuleChain, RuleFormat, RuleProviderSet, RuleSource,
    compile_provider,
};
use serde::Deserialize;

const CORPUS_ENV: &str = "AERIS_ROUTING_MRS_DIR";
const RESULTS_ENV: &str = "AERIS_ORACLE_MRS_RESULTS";

/// Range sample size mirrored from the harness `mrsRangeSampleMax`.
const RANGE_SAMPLE_MAX: usize = 200;

// ---------------------------------------------------------------------------
// Recorded results
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MrsResult {
    id: String,
    behavior: i64,
    count: i64,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    pattern_count: Option<usize>,
    #[serde(default)]
    range_count: Option<usize>,
    #[serde(default)]
    ranges: Vec<String>,
    #[serde(default)]
    queries: Vec<String>,
    #[serde(default)]
    matches: Vec<bool>,
}

// ---------------------------------------------------------------------------
// Corpus access
// ---------------------------------------------------------------------------

fn corpus_dir() -> Option<PathBuf> {
    std::env::var_os(CORPUS_ENV).map(PathBuf::from)
}

fn corpus_files(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read corpus dir {}: {error}", dir.display()))
        .filter_map(|entry| {
            let entry = entry.expect("corpus dir entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_file = entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false);
            if is_file && name.ends_with(".mrs") {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

fn read_corpus(dir: &std::path::Path, name: &str) -> Vec<u8> {
    let path = dir.join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

// ---------------------------------------------------------------------------
// Layer 1: corpus decode
// ---------------------------------------------------------------------------

#[test]
fn mrs_corpus_decode() {
    let Some(dir) = corpus_dir() else {
        eprintln!("skipped: {CORPUS_ENV} not set");
        return;
    };
    let files = corpus_files(&dir);
    assert!(!files.is_empty(), "no .mrs files under {}", dir.display());
    for name in &files {
        let payload = read_corpus(&dir, name);
        // The behavior byte lives inside the payload: try the domain
        // behavior, fall back to IP CIDR on a typed mismatch. Any other
        // failure class is a hard error.
        let decoded = match decode_mrs(&payload, BEHAVIOR_DOMAIN) {
            Ok(decoded) => decoded,
            Err(MrsError::BehaviorMismatch) => decode_mrs(&payload, BEHAVIOR_IPCIDR)
                .unwrap_or_else(|error| panic!("{name}: ipcidr decode: {error}")),
            Err(error) => panic!("{name}: domain decode: {error}"),
        };
        assert!(
            decoded.count >= 0,
            "{name}: negative envelope count survived decoding"
        );
        let body_kind = match &decoded.body {
            MrsBody::DomainPatterns(_) => "domain",
            MrsBody::IpRanges(_) => "ipcidr",
        };
        eprintln!(
            "decoded {name}: behavior={body_kind} count={} body_ok",
            decoded.count
        );
    }
    eprintln!("mrs_corpus_decode: {} files decoded", files.len());
}

// ---------------------------------------------------------------------------
// Layer 2: oracle parity
// ---------------------------------------------------------------------------

/// Mirrors the harness `mrsSampleRanges` formula exactly (keep in sync):
/// two head + two tail boundary items plus an even stride across the
/// middle; all items when they fit.
fn sample_ranges(ranges: &[(std::net::IpAddr, std::net::IpAddr)], max: usize) -> Vec<String> {
    let format = |(from, to): &(std::net::IpAddr, std::net::IpAddr)| format!("{from}/{to}");
    let n = ranges.len();
    if n <= max {
        return ranges.iter().map(format).collect();
    }
    let mut out: Vec<String> = Vec::with_capacity(max);
    out.push(format(&ranges[0]));
    out.push(format(&ranges[1]));
    let stride = (n - 2) as f64 / (max - 4) as f64;
    for i in 2..max - 2 {
        out.push(format(&ranges[2 + ((i - 2) as f64 * stride) as usize]));
    }
    out.push(format(&ranges[n - 2]));
    out.push(format(&ranges[n - 1]));
    out
}

#[test]
fn mrs_oracle_parity() {
    let Some(dir) = corpus_dir() else {
        eprintln!("skipped: {CORPUS_ENV} not set");
        return;
    };
    let Some(results_dir) = std::env::var_os(RESULTS_ENV).map(PathBuf::from) else {
        eprintln!("skipped: {RESULTS_ENV} not set");
        return;
    };

    let results_path = results_dir.join("results.json");
    let recorded: Vec<MrsResult> = serde_json::from_str(
        &std::fs::read_to_string(&results_path)
            .unwrap_or_else(|error| panic!("read {}: {error}", results_path.display())),
    )
    .unwrap_or_else(|error| panic!("parse {}: {error}", results_path.display()));
    assert!(!recorded.is_empty(), "recorded results are empty");

    let mut total_queries = 0usize;
    for result in &recorded {
        let payload = read_corpus(&dir, &result.id);

        // 1. Structural decode through the reader.
        let behavior = match result.behavior {
            0 => RuleBehavior::Domain,
            1 => RuleBehavior::IpCidr,
            other => panic!("file {}: unknown behavior byte {other}", result.id),
        };
        let expected_byte = match behavior {
            RuleBehavior::Domain => BEHAVIOR_DOMAIN,
            RuleBehavior::IpCidr => BEHAVIOR_IPCIDR,
            RuleBehavior::Classical => unreachable!("gated above"),
        };
        let decode_result = decode_mrs(&payload, expected_byte);
        // Fail-closed parity (D-35): if the reference harness recorded a
        // decode error for this file, Aeris must reject it too. The current
        // corpus exercises no error path, but the guard keeps the recorded
        // schema honest instead of leaving the field unread.
        if let Some(reference_error) = &result.error {
            assert!(
                decode_result.is_err(),
                "file {}: reference errored ({reference_error}) but Aeris decoded it",
                result.id
            );
            continue;
        }
        let decoded =
            decode_result.unwrap_or_else(|error| panic!("file {}: decode: {error}", result.id));
        assert_eq!(
            decoded.count, result.count,
            "file {}: envelope count",
            result.id
        );
        match (&decoded.body, behavior) {
            (MrsBody::DomainPatterns(patterns), RuleBehavior::Domain) => {
                let expected = result
                    .pattern_count
                    .unwrap_or_else(|| panic!("file {}: no pattern count", result.id));
                assert_eq!(
                    patterns.len(),
                    expected,
                    "file {}: pattern count (Foreach bijection)",
                    result.id
                );
            }
            (MrsBody::IpRanges(ranges), RuleBehavior::IpCidr) => {
                let expected = result
                    .range_count
                    .unwrap_or_else(|| panic!("file {}: no range count", result.id));
                assert_eq!(ranges.len(), expected, "file {}: range count", result.id);
                assert_eq!(
                    sample_ranges(ranges, RANGE_SAMPLE_MAX),
                    result.ranges,
                    "file {}: range sample",
                    result.id
                );
            }
            _ => panic!("file {}: body kind mismatch", result.id),
        }

        // 2. Compile through the integration surface; the envelope count
        //    is taken verbatim (reference FromMrs parity).
        let provider = compile_provider(behavior, RuleFormat::Mrs, &payload)
            .unwrap_or_else(|error| panic!("file {}: compile: {error}", result.id));
        assert_eq!(
            provider.stats().inserted,
            usize::try_from(result.count).expect("non-negative recorded count"),
            "file {}: inserted count",
            result.id
        );
        assert_eq!(provider.stats().skipped, 0, "file {}: skipped", result.id);

        // 3. Replay every recorded query through a RULE-SET chain.
        let name = result.id.strip_suffix(".mrs").unwrap_or(&result.id);
        let mut providers = RuleProviderSet::new();
        providers.insert(name, provider);
        let chain = RuleChain::compile(
            &[
                ChainRule::new(format!("RULE-SET,{name},Block"), RuleSource::Provider),
                ChainRule::new("MATCH,Final", RuleSource::Provider),
            ],
            &BTreeMap::new(),
            &providers,
        )
        .unwrap_or_else(|error| panic!("file {}: chain: {error}", result.id));

        assert_eq!(
            result.queries.len(),
            result.matches.len(),
            "file {}: query/result alignment",
            result.id
        );
        for (query, expected) in result.queries.iter().zip(result.matches.iter()) {
            let mut metadata = match behavior {
                RuleBehavior::Domain => Metadata::new().with_domain(query.clone()),
                RuleBehavior::IpCidr => Metadata::new().with_dst_ip(
                    query
                        .parse()
                        .unwrap_or_else(|_| panic!("file {}: query {query}", result.id)),
                ),
                RuleBehavior::Classical => unreachable!("gated above"),
            };
            let matched = chain
                .first_match(&mut metadata, None)
                .is_some_and(|decision| decision.target == "Block");
            assert_eq!(matched, *expected, "file {}: query {query}", result.id);
            total_queries += 1;
        }
    }
    eprintln!(
        "mrs_oracle_parity: {} files, {total_queries} queries compared (corpus {})",
        recorded.len(),
        dir.display()
    );
}
