//! Oracle comparison test (stage 8, sub-item 3, slices B/C): geodata.
//!
//! Two verification layers over the owner's geodata corpus:
//!
//! 1. **Structural facts** (constants committed below, probe-recorded):
//!    `GeoIP.dat` / `GeoSite.dat` decode counters and the MaxMind reader
//!    metadata + lookups, recorded from the reference-side probe
//!    (maxminddb-golang v1.12.0 and the reference protobuf loaders). If
//!    the corpus is refreshed these constants must be re-recorded — that
//!    is exactly what the gate exists for.
//! 2. **Oracle parity**: the committed vector fixture
//!    `fixtures/geo_oracle_vectors.json` is replayed through
//!    `RuleChain::compile_with_geo` + `first_match` and compared against
//!    results recorded from the reference Mihomo core (v1.19.35,
//!    `af0c8cd6`) with the Go harness `oracle_geo_test.go` (reference-side,
//!    not part of this repository). Reproduction (requires the reference
//!    checkout, Go and the corpus):
//!
//! ```text
//! # one process per mode (the reference mmdb singletons are process-global):
//! #   $env:AERIS_ORACLE_GEO_MODE = "dat"   # then "mmdb"
//! #   $env:AERIS_ORACLE_GEO_HOME = "<home dir with the corpus files>"
//! #   $env:AERIS_ORACLE_GEO_VECTORS = ".../tests/fixtures/geo_oracle_vectors.json"
//! #   $env:AERIS_ORACLE_GEO_OUT = "<results dir>/results-<mode>.json"
//! #   go test ./rules/provider/ -run TestOracleGeo -count=1
//! ```
//!
//! The comparison covers the match outcome per query plus the metadata
//! geo caches after the match (`SrcGeoIP`/`DstGeoIP`: null = never
//! queried vs `[]` = queried with an empty result; `SrcIPASN`/`DstIPASN`:
//! the `"<asn> <org>"` records) — the parity targets of the Aeris
//! metadata cache design. Construction failures compare the error
//! taxonomy (missing country/list, payload grammar), not the reference
//! error text.
//!
//! Env gates (the corpus and the recorded results live outside the
//! repository and are never committed, D-37):
//!
//! - `AERIS_ROUTING_GEO_CORPUS` — directory holding the corpus files
//!   `GeoIP.dat`, `GeoSite.dat`, `ASN.mmdb`, `geoip.metadb` (the profile
//!   geodata directories plus the installed `GEOIP.metadb`, copied under
//!   these names). Without it every test skips.
//! - `AERIS_ORACLE_GEO_RESULTS` — directory holding the recorded
//!   `results-dat.json` + `results-mmdb.json`. Without it only the
//!   parity test skips (the structural tests still run).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aeris_routing::geodata::{
    GeoData, GeoIpEntry, GeoIpIndexSet, GeoSiteDomainKind, GeoSiteEntry, GeoSiteIndexSet, Mmdb,
    decode_geoip_list, decode_geosite_list,
};
use aeris_routing::{ChainRule, CompileError, Metadata, RuleChain, RuleProviderSet, RuleSource};
use serde::Deserialize;

const CORPUS_ENV: &str = "AERIS_ROUTING_GEO_CORPUS";
const RESULTS_ENV: &str = "AERIS_ORACLE_GEO_RESULTS";

/// Recorded structural facts (probe-verified constants; see the module
/// docs for the reproduction procedure).
const GEOIP_ENTRIES: usize = 267;
const GEOIP_CIDRS_RU: usize = 25492;
const GEOIP_CIDRS_US: usize = 247451;
const GEOIP_CIDRS_CN: usize = 5427;
const GEOIP_CIDRS_DE: usize = 74600;
const GEOSITE_LISTS: usize = 1573;
const GEOSITE_DOMAINS: usize = 3938950;
const GEOSITE_PLAIN: usize = 0;
const GEOSITE_REGEX: usize = 367;
const GEOSITE_DOMAIN_KIND: usize = 3930903;
const GEOSITE_FULL: usize = 7680;
const GEOSITE_WITH_ATTRS: usize = 8470;
const ASN_DB_NODES: u32 = 1072747;
const METADB_NODES: u32 = 1403193;

// ---------------------------------------------------------------------------
// Corpus access
// ---------------------------------------------------------------------------

fn corpus_dir() -> Option<PathBuf> {
    std::env::var_os(CORPUS_ENV).map(PathBuf::from)
}

fn read_corpus(dir: &Path, name: &str) -> Vec<u8> {
    let path = dir.join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Decode counters of one `GeoIP.dat`.
struct GeoIpFacts {
    entries: usize,
    cidrs_by_country: BTreeMap<String, usize>,
}

impl GeoIpFacts {
    fn of(entries: &[GeoIpEntry]) -> Self {
        let mut cidrs_by_country = BTreeMap::new();
        for entry in entries {
            *cidrs_by_country
                .entry(entry.country_code.to_lowercase())
                .or_default() += entry.cidrs.len();
        }
        Self {
            entries: entries.len(),
            cidrs_by_country,
        }
    }

    fn cidrs(&self, country: &str) -> usize {
        self.cidrs_by_country.get(country).copied().unwrap_or(0)
    }
}

/// Decode counters of one `GeoSite.dat`.
struct GeoSiteFacts {
    lists: usize,
    domains: usize,
    plain: usize,
    regex: usize,
    domain: usize,
    full: usize,
    with_attrs: usize,
}

impl GeoSiteFacts {
    fn of(entries: &[GeoSiteEntry]) -> Self {
        let mut facts = Self {
            lists: entries.len(),
            domains: 0,
            plain: 0,
            regex: 0,
            domain: 0,
            full: 0,
            with_attrs: 0,
        };
        for entry in entries {
            facts.domains += entry.domains.len();
            for domain in &entry.domains {
                if !domain.attrs.is_empty() {
                    facts.with_attrs += 1;
                }
                match domain.kind {
                    GeoSiteDomainKind::Plain => facts.plain += 1,
                    GeoSiteDomainKind::Regex => facts.regex += 1,
                    GeoSiteDomainKind::Domain => facts.domain += 1,
                    GeoSiteDomainKind::Full => facts.full += 1,
                }
            }
        }
        facts
    }
}

/// The shared corpus state: both reference-mode bundles plus the decode
/// facts. Decoding the 95 MB `GeoSite.dat` once serves every test
/// (`OnceLock`, tests run in parallel threads).
struct Shared {
    geoip_facts: GeoIpFacts,
    geosite_facts: GeoSiteFacts,
    /// Geodata mode (`.dat` indexes), mirrors the reference `dat` phase.
    dat_geo: GeoData,
    /// mmdb mode (`geoip.metadb` + `ASN.mmdb`), mirrors the `mmdb` phase.
    mmdb_geo: GeoData,
}

fn shared() -> &'static Shared {
    static SHARED: OnceLock<Shared> = OnceLock::new();
    SHARED.get_or_init(|| {
        let dir = corpus_dir().expect("corpus env set before shared()");
        let geoip_entries =
            decode_geoip_list(&read_corpus(&dir, "GeoIP.dat")).expect("decode GeoIP.dat");
        let geoip_facts = GeoIpFacts::of(&geoip_entries);
        let geoip_index = GeoIpIndexSet::from_entries(geoip_entries);
        let geosite_entries =
            decode_geosite_list(&read_corpus(&dir, "GeoSite.dat")).expect("decode GeoSite.dat");
        let geosite_facts = GeoSiteFacts::of(&geosite_entries);
        let geosite_index = GeoSiteIndexSet::from_entries(geosite_entries);
        Shared {
            geoip_facts,
            geosite_facts,
            dat_geo: GeoData::new()
                .with_geoip(geoip_index)
                .with_geosite(geosite_index),
            mmdb_geo: GeoData::new()
                .with_geoip_mmdb(Mmdb::parse(&read_corpus(&dir, "geoip.metadb")).expect("metadb"))
                .with_asn_db(Mmdb::parse(&read_corpus(&dir, "ASN.mmdb")).expect("ASN.mmdb")),
        }
    })
}

// ---------------------------------------------------------------------------
// Structural facts
// ---------------------------------------------------------------------------

#[test]
fn geoip_dat_structure() {
    if corpus_dir().is_none() {
        eprintln!("skipped: {CORPUS_ENV} not set");
        return;
    }
    let facts = &shared().geoip_facts;
    assert_eq!(facts.entries, GEOIP_ENTRIES, "GeoIP.dat entry count");
    assert_eq!(facts.cidrs("ru"), GEOIP_CIDRS_RU, "RU CIDR count");
    assert_eq!(facts.cidrs("us"), GEOIP_CIDRS_US, "US CIDR count");
    assert_eq!(facts.cidrs("cn"), GEOIP_CIDRS_CN, "CN CIDR count");
    assert_eq!(facts.cidrs("de"), GEOIP_CIDRS_DE, "DE CIDR count");
}

#[test]
fn geosite_dat_structure() {
    if corpus_dir().is_none() {
        eprintln!("skipped: {CORPUS_ENV} not set");
        return;
    }
    let facts = &shared().geosite_facts;
    assert_eq!(facts.lists, GEOSITE_LISTS, "GeoSite.dat list count");
    assert_eq!(facts.domains, GEOSITE_DOMAINS, "GeoSite.dat domain count");
    assert_eq!(facts.plain, GEOSITE_PLAIN, "Plain domain count");
    assert_eq!(facts.regex, GEOSITE_REGEX, "Regex domain count");
    assert_eq!(facts.domain, GEOSITE_DOMAIN_KIND, "Domain kind count");
    assert_eq!(facts.full, GEOSITE_FULL, "Full domain count");
    assert_eq!(
        facts.with_attrs, GEOSITE_WITH_ATTRS,
        "attribute-carrying domains"
    );
}

#[test]
fn mmdb_facts() {
    let Some(dir) = corpus_dir() else {
        eprintln!("skipped: {CORPUS_ENV} not set");
        return;
    };
    let asn = Mmdb::parse(&read_corpus(&dir, "ASN.mmdb")).expect("parse ASN.mmdb");
    assert_eq!(asn.metadata().database_type, "GeoLite2-ASN");
    assert_eq!(asn.metadata().ip_version, 6);
    assert_eq!(asn.metadata().node_count, ASN_DB_NODES);
    assert_eq!(asn.metadata().record_size, 24);
    // Reference `ASNReader.LookupASN` over the corpus (probe-recorded):
    // the miss record is the reference zero struct ("0", "").
    let asn_lookups = [
        ("8.8.8.8", ("15169", "Google LLC")),
        ("1.1.1.1", ("13335", "Cloudflare, Inc.")),
        ("93.184.216.34", ("0", "")),
        ("2001:4860:4860::8888", ("15169", "Google LLC")),
        (
            "78.110.150.55",
            ("43530", "Limited Liability Company Irtelcom"),
        ),
    ];
    for (ip, expected) in asn_lookups {
        let parsed: IpAddr = ip.parse().expect("valid ip");
        assert_eq!(
            asn.lookup_asn(parsed),
            (expected.0.to_owned(), expected.1.to_owned()),
            "ASN lookup {ip}"
        );
    }

    let metadb = Mmdb::parse(&read_corpus(&dir, "geoip.metadb")).expect("parse geoip.metadb");
    assert_eq!(metadb.metadata().database_type, "Meta-geoip0");
    assert_eq!(metadb.metadata().ip_version, 6);
    assert_eq!(metadb.metadata().node_count, METADB_NODES);
    assert_eq!(metadb.metadata().record_size, 24);
    // Reference `LookupCode` over the corpus (probe-recorded); the v6
    // record order differs from v4 — data-order fidelity matters.
    let code_lookups = [
        ("8.8.8.8", vec!["us", "google"]),
        ("1.1.1.1", vec!["au", "cloudflare"]),
        ("192.168.1.1", vec!["private"]),
        ("78.110.150.55", vec!["ru"]),
        ("2001:4860:4860::8888", vec!["google", "us"]),
    ];
    for (ip, expected) in code_lookups {
        let parsed: IpAddr = ip.parse().expect("valid ip");
        let expected: Vec<String> = expected.into_iter().map(str::to_owned).collect();
        assert_eq!(metadb.lookup_code(parsed), expected, "geoip lookup {ip}");
    }
}

// ---------------------------------------------------------------------------
// Oracle parity
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct OracleQuery {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    src_ip: Option<String>,
    #[serde(default)]
    dst_ip: Option<String>,
}

#[derive(Deserialize)]
struct OracleVector {
    id: String,
    mode: String,
    #[serde(rename = "type")]
    rtype: String,
    payload: String,
    target: String,
    #[serde(default)]
    is_src: bool,
    #[serde(default)]
    no_resolve: bool,
    #[serde(default)]
    queries: Vec<OracleQuery>,
}

#[derive(Deserialize)]
struct OracleQueryResult {
    #[serde(rename = "match")]
    matched: bool,
    /// `null` = never queried, `[]` = queried with an empty result.
    src_geoip: Option<Vec<String>>,
    dst_geoip: Option<Vec<String>>,
    src_ip_asn: String,
    dst_ip_asn: String,
}

#[derive(Deserialize)]
struct OracleResult {
    id: String,
    mode: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    results: Option<Vec<OracleQueryResult>>,
}

/// The rule line the vectors denote (`src` implies no-resolve, reference
/// `parse_params` parity).
fn rule_line(vector: &OracleVector) -> String {
    let mut line = format!("{},{},{}", vector.rtype, vector.payload, vector.target);
    if vector.is_src {
        line.push_str(",src");
    }
    if vector.no_resolve {
        line.push_str(",no-resolve");
    }
    line
}

/// Reference GEOSITE grammar for the construction-failure taxonomy
/// (`component/geodata/utils.go`): strip one leading `!`, split at the
/// first `@`, trim the list name — an empty name is a payload grammar
/// error, anything else is a missing list.
fn geosite_error_kind(payload: &str) -> &'static str {
    let name = payload.strip_prefix('!').unwrap_or(payload);
    let name = name.split('@').next().unwrap_or("").trim();
    if name.is_empty() { "payload" } else { "list" }
}

#[test]
fn oracle_geodata_parity() {
    let Some(dir) = corpus_dir() else {
        eprintln!("skipped: {CORPUS_ENV} not set");
        return;
    };
    let Some(results_dir) = std::env::var_os(RESULTS_ENV).map(PathBuf::from) else {
        eprintln!("skipped: {RESULTS_ENV} not set");
        return;
    };

    let vectors_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/geo_oracle_vectors.json");
    let vectors: Vec<OracleVector> = serde_json::from_str(
        &std::fs::read_to_string(&vectors_path)
            .unwrap_or_else(|error| panic!("read {}: {error}", vectors_path.display())),
    )
    .expect("parse vectors fixture");
    let mut results: HashMap<String, OracleResult> = HashMap::new();
    for name in ["results-dat.json", "results-mmdb.json"] {
        let path = results_dir.join(name);
        let recorded: Vec<OracleResult> = serde_json::from_str(
            &std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display())),
        )
        .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
        for result in recorded {
            let id = result.id.clone();
            assert!(
                results.insert(id.clone(), result).is_none(),
                "duplicate recorded id {id}"
            );
        }
    }

    let shared = shared();
    for vector in &vectors {
        let result = results
            .get(&vector.id)
            .unwrap_or_else(|| panic!("vector {}: no recorded result", vector.id));
        assert_eq!(result.mode, vector.mode, "vector {} mode", vector.id);

        let geo = match vector.mode.as_str() {
            "dat" => &shared.dat_geo,
            "mmdb" => &shared.mmdb_geo,
            other => panic!("vector {}: unknown mode {other}", vector.id),
        };
        let compiled = RuleChain::compile_with_geo(
            &[ChainRule::new(rule_line(vector), RuleSource::User)],
            &BTreeMap::new(),
            &RuleProviderSet::new(),
            geo,
        );

        let Some(recorded_error) = &result.error else {
            // Construction succeeds: replay every query and compare the
            // match outcome plus the metadata geo caches.
            let chain = compiled.unwrap_or_else(|error| {
                panic!(
                    "vector {}: reference constructs the rule, Aeris rejects: {error}",
                    vector.id
                )
            });
            assert_eq!(chain.len(), 1);
            let recorded_results = result
                .results
                .as_ref()
                .unwrap_or_else(|| panic!("vector {}: no recorded results", vector.id));
            assert_eq!(
                recorded_results.len(),
                vector.queries.len(),
                "vector {} query count",
                vector.id
            );
            for (index, (query, expected)) in
                vector.queries.iter().zip(recorded_results).enumerate()
            {
                let mut metadata = Metadata::new();
                if let Some(host) = &query.host {
                    metadata = metadata.with_domain(host.clone());
                }
                if let Some(ip) = &query.src_ip {
                    metadata = metadata.with_src_ip(
                        ip.parse()
                            .unwrap_or_else(|_| panic!("vector {}: src_ip {ip}", vector.id)),
                    );
                }
                if let Some(ip) = &query.dst_ip {
                    metadata = metadata.with_dst_ip(
                        ip.parse()
                            .unwrap_or_else(|_| panic!("vector {}: dst_ip {ip}", vector.id)),
                    );
                }
                let decision = chain.first_match(&mut metadata, None);
                assert_eq!(
                    decision.is_some(),
                    expected.matched,
                    "vector {} query {}: match",
                    vector.id,
                    index
                );
                if let Some(decision) = decision {
                    assert_eq!(decision.index, 0);
                    assert_eq!(decision.target, vector.target);
                }
                // Metadata geo caches — the parity targets of the cache
                // design (nil vs empty distinction included).
                assert_eq!(
                    metadata.src_geoip().map(<[String]>::to_vec),
                    expected.src_geoip,
                    "vector {} query {}: src_geoip",
                    vector.id,
                    index
                );
                assert_eq!(
                    metadata.dst_geoip().map(<[String]>::to_vec),
                    expected.dst_geoip,
                    "vector {} query {}: dst_geoip",
                    vector.id,
                    index
                );
                assert_eq!(
                    metadata.src_ip_asn(),
                    expected.src_ip_asn,
                    "vector {} query {}: src_ip_asn",
                    vector.id,
                    index
                );
                assert_eq!(
                    metadata.dst_ip_asn(),
                    expected.dst_ip_asn,
                    "vector {} query {}: dst_ip_asn",
                    vector.id,
                    index
                );
            }
            continue;
        };

        // Construction failure: compare the error taxonomy.
        let Err(error) = compiled else {
            panic!(
                "vector {}: reference construction fails ({recorded_error:?}), Aeris compiled it",
                vector.id
            );
        };
        let expected = match vector.rtype.as_str() {
            "GEOIP" => CompileError::GeoCountryMissing {
                index: 0,
                source: RuleSource::User,
            },
            "GEOSITE" => match geosite_error_kind(&vector.payload) {
                "payload" => CompileError::GeoSitePayload {
                    index: 0,
                    source: RuleSource::User,
                },
                _ => CompileError::GeoSiteListMissing {
                    index: 0,
                    source: RuleSource::User,
                },
            },
            other => panic!(
                "vector {}: no recorded failure expected for {other}",
                vector.id
            ),
        };
        assert_eq!(error, expected, "vector {} error taxonomy", vector.id);
    }
    eprintln!(
        "oracle_geodata_parity: {} vectors compared (corpus {})",
        vectors.len(),
        dir.display()
    );
}
