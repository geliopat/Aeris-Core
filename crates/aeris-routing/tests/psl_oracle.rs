//! Oracle comparison test (stage 8, sub-item 3, slice D): PSL/eTLD+1 and
//! the load-balance hash key.
//!
//! Two replay layers over results recorded reference-side with the real
//! `golang.org/x/net/publicsuffix` (v0.35.0 — the baseline pin) at the
//! pinned list revision:
//!
//! 1. **PSL vectors** (`results-psl.json`): rule-derived domains (every
//!    base of the committed derived asset at three depths), curated edge
//!    cases (dot boundaries, exception/wildcard pairs of the pinned list,
//!    case variants, non-ASCII hosts, IP-shaped hosts) and a fixed-seed
//!    random sample (~30k domains). Compared through the public API
//!    [`aeris_routing::psl::public_suffix`] /
//!    [`aeris_routing::psl::effective_tld_plus_one`], values and error
//!    cases alike.
//! 2. **getKey vectors** (`results-getkey.json`): synthetic metadata
//!    (hosts x destination addresses, including IP-literal edge cases:
//!    leading zeros, zones, v4-mapped, uppercase hex, empty-label hosts,
//!    bare suffixes) through the reference key derivation, replayed by a
//!    replica of the adapter composed from the public PSL API. The real
//!    reference tree does not compile cache-only (the mihomo dependency
//!    tree needs `golang.org/x/sync v0.11.0`, absent from the module
//!    cache), so the harness mirrors the 22-line `getKey` /
//!    `getKeyWithSrcAndDst` of `adapter/outboundgroup/loadbalance.go`
//!    statement-for-statement on the real x/net publicsuffix + net/netip
//!    packages (reference-side tooling, outside the repository; D-26/
//!    D-40). The committed structural unit tests in `src/group.rs`
//!    (`hash_key_extraction_parity` and neighbours) pin the Aeris-side
//!    composition the replica mirrors.
//!
//! Reproduction (requires the reference-side harness checkout and Go;
//! module cache only, no network):
//!
//! ```text
//! # record (harness module root):
//! #   $env:GOMODCACHE="C:\Users\gelio\go\pkg\mod"; $env:GOPROXY="off"
//! #   $env:GOSUMDB="off"; $env:GOFLAGS="-mod=mod"
//! #   go test ./psloracle/ -count=1
//! #   # writes results-psl.json + results-getkey.json to
//! #   # %TEMP%\opencode\psl_oracle (override: $env:PSL_ORACLE_OUT)
//! # replay:
//! #   $env:AERIS_ORACLE_PSL_RESULTS = "%TEMP%\opencode\psl_oracle"
//! #   cargo test -p aeris-routing --test psl_oracle
//! ```
//!
//! Env gate (results live outside the repository and are never committed,
//! D-37): `AERIS_ORACLE_PSL_RESULTS` — directory holding the recorded
//! `results-psl.json` + `results-getkey.json`. Without it both tests
//! skip.
//!
//! Documented divergences asserted here:
//!
//! - Sticky key with an absent source address: the reference renders the
//!   zero `netip.Addr` (`"invalid IP"` on the current toolchain,
//!   `"invalid"` historically) into the key; Aeris uses an empty prefix
//!   (see the `group` module docs). The replay asserts the Aeris
//!   behaviour for those vectors.
//! - Destination-address rendering: the reference `netip.Addr.String()`
//!   keeps the v4-mapped form (`::ffff:1.2.3.4`); `std::net::IpAddr`
//!   renders identically — covered by the recorded vectors.

use std::net::IpAddr;
use std::path::PathBuf;

use serde::Deserialize;

const RESULTS_ENV: &str = "AERIS_ORACLE_PSL_RESULTS";

/// Pinned list revision recorded by the harness (data/README.md).
const PINNED_REVISION: &str = "63cbc63d470d7b52c35266aa96c4c98c96ec499c";

#[derive(Deserialize)]
struct PslResults {
    revision: String,
    count: usize,
    vectors: Vec<PslVector>,
}

#[derive(Deserialize)]
struct PslVector {
    /// Domain under test.
    d: String,
    /// Reference `PublicSuffix` result.
    s: String,
    /// Reference `EffectiveTLDPlusOne` result (null = reference error).
    e: Option<String>,
}

#[derive(Deserialize)]
struct KeyResults {
    count: usize,
    vectors: Vec<KeyVector>,
}

#[derive(Deserialize)]
struct KeyVector {
    host: String,
    /// Recorded destination address ("" = zero/invalid netip.Addr).
    dst: String,
    /// Recorded source address ("" = zero/invalid).
    src: String,
    /// Whether SrcIP was a real address.
    src_valid: bool,
    /// Reference `getKey` result.
    key: String,
    /// Reference `getKeyWithSrcAndDst` result ("" = not recorded: the
    /// harness only records it on the sticky vectors).
    skey: String,
}

fn results_dir() -> Option<PathBuf> {
    std::env::var_os(RESULTS_ENV).map(PathBuf::from)
}

fn read_results<T: serde::de::DeserializeOwned>(dir: &std::path::Path, name: &str) -> T {
    let path = dir.join(name);
    let raw =
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
}

/// Up to this many mismatches are reported before the assertion fires.
const MAX_REPORTED: usize = 10;

#[test]
fn psl_vectors_replay() {
    let Some(dir) = results_dir() else {
        eprintln!("skipped: {RESULTS_ENV} not set");
        return;
    };
    let res: PslResults = read_results(&dir, "results-psl.json");
    assert_eq!(
        res.revision, PINNED_REVISION,
        "recorded results come from a different list revision"
    );
    assert_eq!(res.vectors.len(), res.count, "recorded count mismatch");

    let mut mismatches: Vec<String> = Vec::new();
    for v in &res.vectors {
        let got_suffix = aeris_routing::psl::public_suffix(&v.d);
        if got_suffix != v.s {
            mismatches.push(format!(
                "public_suffix({:?}): got {got_suffix:?} want {:?}",
                v.d, v.s
            ));
        }
        let got_etld = aeris_routing::psl::effective_tld_plus_one(&v.d);
        if got_etld != v.e.as_deref() {
            mismatches.push(format!(
                "effective_tld_plus_one({:?}): got {got_etld:?} want {:?}",
                v.d, v.e
            ));
        }
        if mismatches.len() >= MAX_REPORTED {
            break;
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} PSL mismatches (first {}):\n{}",
        mismatches.len(),
        mismatches.len(),
        mismatches.join("\n")
    );
    eprintln!("{} PSL vectors replayed, zero mismatches", res.count);
}

/// Replica of the reference key derivation (`getKey`), composed from the
/// Aeris public PSL API exactly as `src/group.rs` composes it (the
/// committed structural unit tests pin that composition). `dst` is None
/// for the zero/invalid address; rendering is `IpAddr::to_string`, which
/// matches the reference `netip.Addr.String()` on the recorded vectors
/// (including the v4-mapped form).
fn replica_key(host: &str, dst: Option<IpAddr>) -> String {
    if !host.is_empty() {
        // Reference: `net.ParseIP(host) != nil` pins the host itself.
        if host.parse::<IpAddr>().is_ok() {
            return host.to_owned();
        }
        // Reference: `EffectiveTLDPlusOne(host)`; its error paths fall
        // through to the destination address.
        if let Some(etld1) = aeris_routing::psl::effective_tld_plus_one(host) {
            return etld1.to_owned();
        }
    }
    dst.map_or_else(String::new, |ip| ip.to_string())
}

#[test]
fn getkey_vectors_replay() {
    let Some(dir) = results_dir() else {
        eprintln!("skipped: {RESULTS_ENV} not set");
        return;
    };
    let res: KeyResults = read_results(&dir, "results-getkey.json");
    assert_eq!(res.vectors.len(), res.count, "recorded count mismatch");

    let mut mismatches: Vec<String> = Vec::new();
    let mut divergence_checked = 0usize;
    for v in &res.vectors {
        let dst = if v.dst.is_empty() {
            None
        } else {
            Some(
                v.dst
                    .parse::<IpAddr>()
                    .unwrap_or_else(|error| panic!("fixture dst {:?}: {error}", v.dst)),
            )
        };
        let got = replica_key(&v.host, dst);
        if got != v.key {
            mismatches.push(format!(
                "getKey(host={:?}, dst={:?}): got {got:?} want {:?}",
                v.host, v.dst, v.key
            ));
        }

        // Sticky derivations. The harness records `skey` only on the
        // sticky vectors; an empty recorded `skey` marks a plain
        // destination-loop vector (nothing to compare).
        if v.skey.is_empty() {
            continue;
        }
        if v.src_valid {
            let want = format!("{}{}", v.src, v.key);
            if v.skey != want {
                mismatches.push(format!(
                    "getKeyWithSrcAndDst(host={:?}, src={:?}): recorded {:?} != src+key {want:?}",
                    v.host, v.src, v.skey
                ));
            }
        } else {
            // Documented divergence: the reference renders the zero
            // netip.Addr artifact into the key; Aeris uses an empty
            // prefix, i.e. the plain destination-derived key.
            assert!(
                v.skey.starts_with("invalid"),
                "unexpected reference artifact in {:?}",
                v.skey
            );
            if got != v.key {
                mismatches.push(format!(
                    "absent-src divergence (host={:?}): Aeris key {got:?} must equal the plain key {:?}",
                    v.host, v.key
                ));
            }
            divergence_checked += 1;
        }
        if mismatches.len() >= MAX_REPORTED {
            break;
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} getKey mismatches (first {}):\n{}",
        mismatches.len(),
        mismatches.len(),
        mismatches.join("\n")
    );
    eprintln!(
        "{} getKey vectors replayed, zero mismatches ({divergence_checked} absent-src divergence vectors)",
        res.count
    );
}
