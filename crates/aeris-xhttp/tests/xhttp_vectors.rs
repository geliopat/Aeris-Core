//! Cross-validation of the Rust XHTTP wire format against the real Xray-core
//! reference (baseline `900fb48`) and Go standard libraries.
//!
//! The expected vectors below were produced by a Go oracle built from the
//! Xray-core source at the pinned baseline, calling `splithttp` functions
//! directly, plus `golang.org/x/net/http2/hpack` and `net/url`. They are
//! synthetic test vectors (not real secrets). This proves the Rust wire format
//! matches the reference byte-for-byte for escaping, HPACK lengths, path
//! normalization, meta placement, padding extraction and validation.
//!
//! Regenerate the oracle vectors with:
//!   tools/gen-xhttp-oracle.ps1
//! which clones Xray-core at the pinned baseline, builds the oracle module and
//! writes `tests/vectors/xhttp-vectors.json`.

use aeris_xhttp::Rng;
use aeris_xhttp::config::{XHttpOptions, XHttpSettings};
use aeris_xhttp::hpack::huffman_encode_length;
use aeris_xhttp::placement::Placement;
use aeris_xhttp::request::{
    RequestTarget, extract_meta, prepare_download_request, prepare_packet_request,
};
use aeris_xhttp::urlutil;
use aeris_xhttp::xpadding::{
    PaddingMethod, RequestView, extract_padding, generate_padding, is_padding_valid,
};

use serde::Deserialize;

// ---------------------------------------------------------------------------
// Vector shapes (mirror the Go oracle's JSON output).
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct VectorDoc {
    query_escape: Vec<EscapeVector>,
    path_escape: Vec<EscapeVector>,
    query_roundtrips: Vec<QueryRoundtrip>,
    hpack_lengths: Vec<HpackVector>,
    normalized_paths: Vec<NormalizedPathVector>,
    meta_apply: Vec<MetaApplyVector>,
    meta_extract: Vec<MetaExtractVector>,
    padding_extract: Vec<PaddingExtractVector>,
    padding_valid: Vec<PaddingValidVector>,
    generate_padding: Vec<GeneratePaddingVector>,
    normalized_defaults: Vec<NormalizedDefaults>,
}

#[derive(Deserialize)]
struct EscapeVector {
    input: String,
    output: String,
}

#[derive(Deserialize)]
struct QueryRoundtrip {
    raw: String,
    pairs: Vec<(String, String)>,
    encoded: String,
}

#[derive(Deserialize)]
struct HpackVector {
    input: String,
    bytes: u64,
}

#[derive(Deserialize)]
struct NormalizedPathVector {
    path: String,
    session_placement: String,
    seq_placement: String,
    path_out: String,
    query_out: String,
}

#[derive(Deserialize)]
struct MetaApplyVector {
    session_placement: String,
    seq_placement: String,
    session_key: String,
    seq_key: String,
    initial_path: String,
    initial_query: String,
    session: String,
    seq: String,
    path_out: String,
    query_pairs: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    cookie: String,
}

#[derive(Deserialize)]
struct MetaExtractVector {
    session_placement: String,
    seq_placement: String,
    session_key: String,
    seq_key: String,
    base_path: String,
    full_path: String,
    query: String,
    session: String,
    seq: String,
}

#[derive(Deserialize)]
struct PaddingExtractVector {
    obfs_mode: bool,
    x_key: String,
    x_header: String,
    x_placement: String,
    #[serde(default)]
    headers: Option<Vec<(String, String)>>,
    query: String,
    value: String,
}

#[derive(Deserialize)]
struct PaddingValidVector {
    value: String,
    from: u32,
    to: u32,
    method: String,
    valid: bool,
}

#[derive(Deserialize)]
struct GeneratePaddingVector {
    method: String,
    length: u32,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct NormalizedDefaults {
    session_placement: String,
    seq_placement: String,
    session_key: String,
    seq_key: String,
    uplink_data_placement: String,
    uplink_http_method: String,
    x_padding_from: u32,
    x_padding_to: u32,
    chunk_from: u32,
    chunk_to: u32,
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

fn load_vectors() -> VectorDoc {
    let raw = include_str!("vectors/xhttp-vectors.json");
    serde_json::from_str(raw).expect("valid vectors JSON")
}

/// Deterministic test RNG (xorshift64*), independent of the crate's internal
/// TestRng (which is pub(crate)).
struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
}

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> aeris_xhttp::Result<()> {
        for byte in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = (self.0 >> 24) as u8;
        }
        Ok(())
    }
}

fn target() -> RequestTarget {
    RequestTarget {
        scheme: "https".to_string(),
        host: "example.com".to_string(),
    }
}

/// Stable-sort pairs by key (matching Go's sortedPairs grouping).
fn sort_by_key(pairs: &[(String, String)]) -> Vec<&(String, String)> {
    let mut v: Vec<&(String, String)> = pairs.iter().collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// Join cookie pairs the way Go's http.Cookie serialization does.
fn join_cookies(cookies: &[(String, String)]) -> String {
    cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Parse a Cookie header value (`k1=v1; k2=v2`) into pairs.
/// The oracle stores cookies as header pairs [("Cookie", "k=v; ...")];
/// Rust's RequestView expects parsed (name, value) pairs.
fn parse_cookie_header(header_pairs: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in header_pairs {
        if !name.eq_ignore_ascii_case("Cookie") {
            continue;
        }
        for part in value.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((k, v)) = part.split_once('=') {
                out.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Tests: escaping parity (Go net/url).
// ---------------------------------------------------------------------------

#[test]
fn query_escape_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.query_escape {
        assert_eq!(
            urlutil::query_escape(&v.input),
            v.output,
            "query_escape({:?})",
            v.input
        );
    }
}

#[test]
fn path_escape_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.path_escape {
        assert_eq!(
            urlutil::path_escape(&v.input),
            v.output,
            "path_escape({:?})",
            v.input
        );
    }
}

#[test]
fn query_roundtrip_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.query_roundtrips {
        let rust_pairs = urlutil::parse_query(&v.raw);
        let rust_encoded = urlutil::encode_query(&rust_pairs);

        // Encoded form must match exactly (Go Values.Encode: sorted keys,
        // per-key values in insertion order).
        assert_eq!(rust_encoded, v.encoded, "encode(parse({:?}))", v.raw);

        // Pair multiset must match (Go sortedPairs groups by key; Rust
        // preserves insertion order — stable-sort by key to compare).
        let rust_sorted = sort_by_key(&rust_pairs);
        let oracle_sorted = sort_by_key(&v.pairs);
        assert_eq!(
            rust_sorted.len(),
            oracle_sorted.len(),
            "pair count for {:?}",
            v.raw
        );
        for (r, o) in rust_sorted.iter().zip(oracle_sorted.iter()) {
            assert_eq!(r, o, "pair mismatch for {:?}", v.raw);
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: HPACK Huffman length parity (golang.org/x/net/http2/hpack).
// ---------------------------------------------------------------------------

#[test]
fn hpack_length_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.hpack_lengths {
        assert_eq!(
            huffman_encode_length(v.input.as_bytes()),
            v.bytes,
            "huffman_encode_length({:?})",
            v.input
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: path/query normalization parity (Xray GetNormalizedPath/Query).
// ---------------------------------------------------------------------------

#[test]
fn normalized_path_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.normalized_paths {
        let opts = XHttpOptions {
            path: v.path.clone(),
            session_placement: v.session_placement.clone(),
            seq_placement: v.seq_placement.clone(),
            ..Default::default()
        };
        let settings =
            XHttpSettings::try_new(&opts).unwrap_or_else(|e| panic!("try_new({:?}): {e}", v.path));
        assert_eq!(
            settings.normalized_path(),
            v.path_out,
            "normalized_path for path={:?} sp={:?} seqp={:?}",
            v.path,
            v.session_placement,
            v.seq_placement
        );
        assert_eq!(
            settings.config_query(),
            v.query_out,
            "config_query for path={:?}",
            v.path
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: meta application parity (Xray ApplyMetaToRequest).
// ---------------------------------------------------------------------------

#[test]
fn meta_apply_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.meta_apply {
        // Build the request path with query (Xray semantics: split at '?').
        let full_path = if v.initial_query.is_empty() {
            v.initial_path.clone()
        } else {
            format!("{}?{}", v.initial_path, v.initial_query)
        };

        let opts = XHttpOptions {
            path: full_path,
            session_placement: v.session_placement.clone(),
            seq_placement: v.seq_placement.clone(),
            session_key: v.session_key.clone(),
            seq_key: v.seq_key.clone(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();

        // Use prepare_packet_request when seq is present (mirrors
        // FillPacketRequest → ApplyMetaToRequest(req, session, seq));
        // prepare_download_request when seq is empty (mirrors
        // FillStreamRequest → ApplyMetaToRequest(req, session, "")).
        let mut rng = TestRng::new(42);
        let req = if v.seq.is_empty() {
            prepare_download_request(&settings, &target(), &v.session, &mut rng).unwrap()
        } else {
            let seq_num: u64 = v.seq.parse().unwrap();
            prepare_packet_request(&settings, &target(), &v.session, seq_num, &[], &mut rng)
                .unwrap()
        };

        // Filter out padding artifacts (Referer header from non-obfs
        // queryInHeader placement — the oracle's ApplyMetaToRequest does
        // not apply padding) and the browser masquerade headers (D-35:
        // applied by prepare_* but absent from the oracle vectors).
        const MASQUERADE_HEADERS: [&str; 13] = [
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "dnt",
            "user-agent",
            "accept-language",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-fetch-site",
            "priority",
            "cache-control",
            "pragma",
            "accept",
        ];
        let headers_no_pad: Vec<&(String, String)> = req
            .headers
            .iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("Referer")
                    && !MASQUERADE_HEADERS
                        .iter()
                        .any(|m| k.eq_ignore_ascii_case(m))
            })
            .collect();

        // Path comparison (both logical/decoded).
        assert_eq!(
            req.path, v.path_out,
            "meta_apply path: sp={:?} seqp={:?} session={:?} seq={:?}",
            v.session_placement, v.seq_placement, v.session, v.seq
        );

        // Query comparison: stable-sort both by key.
        let rust_sorted = sort_by_key(&req.query);
        let oracle_sorted = sort_by_key(&v.query_pairs);
        assert_eq!(
            rust_sorted.len(),
            oracle_sorted.len(),
            "meta_apply query count: sp={:?} seqp={:?}",
            v.session_placement,
            v.seq_placement
        );
        for (r, o) in rust_sorted.iter().zip(oracle_sorted.iter()) {
            assert_eq!(
                r, o,
                "meta_apply query pair: sp={:?} seqp={:?}",
                v.session_placement, v.seq_placement
            );
        }

        // Header comparison: case-insensitive sort (Go canonicalizes).
        // Exclude Cookie header: the oracle stores cookies in req.Header,
        // Rust keeps them in req.cookies (compared separately below).
        let mut rust_hdr_sorted: Vec<&(String, String)> = headers_no_pad.clone();
        rust_hdr_sorted.sort_by_key(|a| a.0.to_ascii_lowercase());
        let mut oracle_hdr_sorted: Vec<&(String, String)> = v
            .headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("Cookie"))
            .collect();
        oracle_hdr_sorted.sort_by_key(|a| a.0.to_ascii_lowercase());
        assert_eq!(
            rust_hdr_sorted.len(),
            oracle_hdr_sorted.len(),
            "meta_apply header count: sp={:?} seqp={:?}",
            v.session_placement,
            v.seq_placement
        );
        for (r, o) in rust_hdr_sorted.iter().zip(oracle_hdr_sorted.iter()) {
            assert_eq!(
                r.0.to_ascii_lowercase(),
                o.0.to_ascii_lowercase(),
                "meta_apply header name: sp={:?} seqp={:?}",
                v.session_placement,
                v.seq_placement
            );
            assert_eq!(
                r.1, o.1,
                "meta_apply header value: sp={:?} seqp={:?}",
                v.session_placement, v.seq_placement
            );
        }

        // Cookie comparison: join Rust pairs, compare to Go's Cookie header.
        let rust_cookie = join_cookies(&req.cookies);
        assert_eq!(
            rust_cookie, v.cookie,
            "meta_apply cookie: sp={:?} seqp={:?}",
            v.session_placement, v.seq_placement
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: meta extraction parity (Xray ExtractMetaFromRequest).
// ---------------------------------------------------------------------------

#[test]
fn meta_extract_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.meta_extract {
        let opts = XHttpOptions {
            path: v.base_path.clone(), // extract_meta strips normalized_path; oracle uses base_path
            session_placement: v.session_placement.clone(),
            seq_placement: v.seq_placement.clone(),
            session_key: v.session_key.clone(),
            seq_key: v.seq_key.clone(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();

        // Build RequestView mirroring the oracle's request construction.
        let query_pairs = if v.query.is_empty() {
            Vec::new()
        } else {
            urlutil::parse_query(&v.query)
        };

        let mut headers = Vec::new();
        let mut cookies = Vec::new();

        // Mirror the oracle: set headers/cookies when placement is header/cookie.
        if v.session_placement == "header" || v.seq_placement == "header" {
            let skey = if v.session_key.is_empty() {
                if v.session_placement == "header" {
                    "X-Session"
                } else {
                    ""
                }
            } else {
                &v.session_key
            };
            let qkey = if v.seq_key.is_empty() {
                if v.seq_placement == "header" {
                    "X-Seq"
                } else {
                    ""
                }
            } else {
                &v.seq_key
            };
            if !skey.is_empty() {
                headers.push((skey.to_string(), "HSID".to_string()));
            }
            if !qkey.is_empty() {
                headers.push((qkey.to_string(), "42".to_string()));
            }
        }
        if v.session_placement == "cookie" || v.seq_placement == "cookie" {
            let skey = if v.session_key.is_empty() {
                if v.session_placement == "cookie" {
                    "x_session"
                } else {
                    ""
                }
            } else {
                &v.session_key
            };
            let qkey = if v.seq_key.is_empty() {
                if v.seq_placement == "cookie" {
                    "x_seq"
                } else {
                    ""
                }
            } else {
                &v.seq_key
            };
            if !skey.is_empty() {
                cookies.push((skey.to_string(), "CSID".to_string()));
            }
            if !qkey.is_empty() {
                cookies.push((qkey.to_string(), "43".to_string()));
            }
        }

        let request = RequestView {
            path: v.full_path.clone(),
            query: query_pairs,
            headers,
            cookies,
        };

        let (session, seq) = extract_meta(&settings, &request);
        assert_eq!(
            session, v.session,
            "meta_extract session: sp={:?} seqp={:?} full={:?}",
            v.session_placement, v.seq_placement, v.full_path
        );
        assert_eq!(
            seq, v.seq,
            "meta_extract seq: sp={:?} seqp={:?} full={:?}",
            v.session_placement, v.seq_placement, v.full_path
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: padding extraction parity (Xray ExtractXPaddingFromRequest).
// ---------------------------------------------------------------------------

#[test]
fn padding_extract_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.padding_extract {
        let placement = Placement::parse("x-padding-placement", &v.x_placement)
            .unwrap_or(Placement::QueryInHeader);

        let request = RequestView {
            path: "/".to_string(),
            query: if v.query.is_empty() {
                Vec::new()
            } else {
                urlutil::parse_query(&v.query)
            },
            headers: v.headers.clone().unwrap_or_default(),
            // The oracle stores cookies as a "Cookie" header entry in
            // `headers`; parse it into (name, value) pairs for RequestView.
            cookies: parse_cookie_header(v.headers.as_deref().unwrap_or(&[])),
        };

        let got = extract_padding(v.obfs_mode, placement, &v.x_key, &v.x_header, &request);

        // Go returns "" when not found; Rust returns None. Normalize.
        let got_normalized = got.unwrap_or_default();
        assert_eq!(
            got_normalized, v.value,
            "padding_extract: obfs={:?} placement={:?} key={:?} query={:?}",
            v.obfs_mode, v.x_placement, v.x_key, v.query
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: padding validation parity (Xray IsPaddingValid).
// ---------------------------------------------------------------------------

#[test]
fn padding_valid_matches_go_oracle() {
    let doc = load_vectors();
    for v in &doc.padding_valid {
        let method = PaddingMethod::parse("x-padding-method", &v.method).unwrap();
        let got = is_padding_valid(&v.value, v.from, v.to, method);
        assert_eq!(
            got, v.valid,
            "is_padding_valid({:?}, {}, {}, {:?})",
            v.value, v.from, v.to, v.method
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: padding generation parity (Xray GeneratePadding).
// ---------------------------------------------------------------------------

#[test]
fn generate_padding_matches_go_oracle() {
    let doc = load_vectors();
    let mut rng = TestRng::new(7);
    for v in &doc.generate_padding {
        let method = PaddingMethod::parse("x-padding-method", &v.method).unwrap();
        let got = generate_padding(method, v.length, &mut rng).unwrap();

        match method {
            PaddingMethod::RepeatX => {
                // Exact value comparison.
                assert_eq!(got, v.value, "generate_padding repeat-x len={}", v.length);
            }
            PaddingMethod::Tokenish => {
                // Value is random; check the structural invariant:
                // |huffman_encode_length(got) - target| <= 2.
                let encoded = huffman_encode_length(got.as_bytes());
                let from = v.length.saturating_sub(2);
                let to = v.length + 2;
                assert!(
                    encoded >= u64::from(from) && encoded <= u64::from(to),
                    "tokenish invariant: target={}, encoded={}, len={}",
                    v.length,
                    encoded,
                    got.len()
                );
                // Charset: base62 + X/Z adjusters only.
                assert!(
                    got.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "tokenish charset: {:?}",
                    got
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: normalized defaults parity (Xray config getters).
// ---------------------------------------------------------------------------

#[test]
fn normalized_defaults_match_go_oracle() {
    let doc = load_vectors();
    // Config index mapping (mirrors the oracle's genNormalizedDefaults order):
    // 0: zero config
    // 1: {SessionIDPlacement: "header", SeqPlacement: "query"}
    // 2: {SessionIDPlacement: "cookie", SeqPlacement: "cookie"}
    // 3: {UplinkDataPlacement: "cookie"}
    // 4: {UplinkDataPlacement: "header"}
    // 5: {UplinkChunkSize: {10, 20}}
    // 6: {UplinkChunkSize: {10, 500}}
    let configs: Vec<XHttpOptions> = vec![
        XHttpOptions::default(),
        XHttpOptions {
            session_placement: "header".into(),
            seq_placement: "query".into(),
            ..Default::default()
        },
        XHttpOptions {
            session_placement: "cookie".into(),
            seq_placement: "cookie".into(),
            ..Default::default()
        },
        XHttpOptions {
            mode: "packet-up".into(), // cookie data placement requires explicit packet-up
            uplink_data_placement: "cookie".into(),
            ..Default::default()
        },
        XHttpOptions {
            mode: "packet-up".into(), // header data placement requires explicit packet-up
            uplink_data_placement: "header".into(),
            ..Default::default()
        },
        XHttpOptions {
            mode: "packet-up".into(),
            uplink_chunk_size: "10-20".into(),
            ..Default::default()
        },
        XHttpOptions {
            mode: "packet-up".into(),
            uplink_chunk_size: "10-500".into(),
            ..Default::default()
        },
    ];

    for (i, v) in doc.normalized_defaults.iter().enumerate() {
        let settings =
            XHttpSettings::try_new(&configs[i]).unwrap_or_else(|e| panic!("config {i}: {e}"));

        assert_eq!(
            settings.session_placement().as_str(),
            v.session_placement,
            "defaults[{i}] session_placement"
        );
        assert_eq!(
            settings.seq_placement().as_str(),
            v.seq_placement,
            "defaults[{i}] seq_placement"
        );
        assert_eq!(
            settings.session_key(),
            v.session_key,
            "defaults[{i}] session_key"
        );
        assert_eq!(settings.seq_key(), v.seq_key, "defaults[{i}] seq_key");
        assert_eq!(
            settings.uplink_data_placement().as_str(),
            v.uplink_data_placement,
            "defaults[{i}] uplink_data_placement"
        );
        assert_eq!(
            settings.uplink_http_method(),
            v.uplink_http_method,
            "defaults[{i}] uplink_http_method"
        );
        assert_eq!(
            settings.x_padding_bytes().from,
            v.x_padding_from,
            "defaults[{i}] x_padding_from"
        );
        assert_eq!(
            settings.x_padding_bytes().to,
            v.x_padding_to,
            "defaults[{i}] x_padding_to"
        );

        // Chunk size: documented divergence for header placement.
        // Xray uses 3..4 KB (3000..4000); Mihomo (client reference, wins for
        // config interpretation) uses 3..4 KiB (3072..4096). See
        // docs/XHTTP-IMPLEMENTATION.md.
        if i == 4 {
            // Header placement: assert Mihomo values, not Go values.
            assert_eq!(
                settings.uplink_chunk_size().from,
                3072,
                "defaults[{i}] chunk_from (Mihomo divergence)"
            );
            assert_eq!(
                settings.uplink_chunk_size().to,
                4096,
                "defaults[{i}] chunk_to (Mihomo divergence)"
            );
        } else {
            assert_eq!(
                settings.uplink_chunk_size().from,
                v.chunk_from,
                "defaults[{i}] chunk_from"
            );
            assert_eq!(
                settings.uplink_chunk_size().to,
                v.chunk_to,
                "defaults[{i}] chunk_to"
            );
        }
    }
}
