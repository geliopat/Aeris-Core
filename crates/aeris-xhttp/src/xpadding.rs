//! XHTTP padding (xpadding): generation, validation and extraction.
//!
//! Reference: Xray `splithttp/xpadding.go` and Mihomo
//! `transport/xhttp/xpadding.go` (identical algorithm). Padding obfuscates
//! request sizes: a random-length string is carried in a header (default: a
//! pseudo-`Referer` URL with `?x_padding=<pad>`), a cookie or a query
//! parameter. Two methods:
//!
//! - `repeat-x` (default): `"X" * length`, where `length` is the raw target
//!   (`x-padding-bytes`). The padding is carried as a run of a single 8-bit
//!   code character, so the on-the-wire size (after HPACK, for HTTP/2) still
//!   tracks the requested length.
//! - `tokenish`: a random base62 string sized at `ceil(target / 0.8)` (the
//!   reference constant: base62 Huffman-encodes to ~0.8 bytes/char) adjusted
//!   so its HPACK Huffman encoded length (see [`crate::hpack`]) lands within
//!   ±2 bytes of the target — making the padding look like random tokens
//!   rather than a run of 'X'. The adjuster characters alternate 'X'/'Z'
//!   purely to avoid long runs of identical characters.
//!
//! Server-side validation (`IsPaddingValid`) and extraction
//! (`ExtractXPaddingFromRequest`) are included for the mock server and interop
//! diagnostics; the client preparation lives in [`crate::request`].

use crate::hpack::huffman_encode_length;
use crate::{Error, Placement, Range, Result, Rng};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingMethod {
    RepeatX,
    Tokenish,
}

impl PaddingMethod {
    /// Parses `x-padding-method` (case-sensitive; `""` is normalized to
    /// `RepeatX` by the settings layer).
    pub fn parse(field: &'static str, value: &str) -> Result<Self> {
        match value {
            "repeat-x" => Ok(Self::RepeatX),
            "tokenish" => Ok(Self::Tokenish),
            _ => Err(Error::InvalidPaddingMethod { field }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RepeatX => "repeat-x",
            Self::Tokenish => "tokenish",
        }
    }
}

/// Base62 charset used by tokenish padding (reference `charsetBase62`).
const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Tolerance for tokenish Huffman-length validation (reference
/// `validationTolerance = 2`).
const VALIDATION_TOLERANCE: u32 = 2;

/// Generates a padding value of the requested target length (Go
/// `GeneratePadding`). `length == 0` yields the empty string.
pub fn generate_padding(method: PaddingMethod, length: u32, rng: &mut impl Rng) -> Result<String> {
    if length == 0 {
        return Ok(String::new());
    }
    match method {
        PaddingMethod::RepeatX => Ok("X".repeat(length as usize)),
        PaddingMethod::Tokenish => generate_tokenish(length, rng),
    }
}

/// Tokenish generation (Go `GenerateTokenishPaddingBase62`): start from
/// `ceil(length / 0.8)` random base62 characters, then adjust until the HPACK
/// Huffman encoded length is within ±2 bytes of the target (at most 150
/// iterations; append alternating 'X'/'Z' to grow, truncate from the end to
/// shrink). The integer `ceil(length / 0.8) == (5*length + 3) / 4` matches
/// the reference's float64 arithmetic for every realistic length.
fn generate_tokenish(target: u32, rng: &mut impl Rng) -> Result<String> {
    // ceil(target / 0.8) == (5*target + 3) / 4 == (5*target).div_ceil(4) for
    // integer arithmetic; clamped to usize defensively.
    let initial = (5u64 * u64::from(target))
        .div_ceil(4)
        .max(1)
        .min(usize::MAX as u64) as usize;
    let mut chars = Vec::with_capacity(initial);
    let index_range = Range {
        from: 0,
        to: (BASE62.len() - 1) as u32,
    };
    for _ in 0..initial {
        let idx = index_range.rand(rng)? as usize;
        chars.push(BASE62[idx]);
    }

    let mut adjust_char = b'X';
    for _ in 0..150 {
        let diff = huffman_encode_length(&chars) as i64 - i64::from(target);
        if diff.abs() <= i64::from(VALIDATION_TOLERANCE) {
            break;
        }
        if diff < 0 {
            chars.push(adjust_char);
            adjust_char = if adjust_char == b'X' { b'Z' } else { b'X' };
        } else if chars.len() > 1 {
            chars.pop();
        } else {
            // J (D-54 б3): unreachable — a single base62/adjuster character
            // Huffman-encodes to at most 1 byte (codes are <= 8 bits), so
            // diff = 1 - target <= 0 for every target >= 1 (target 0 returns
            // earlier); the tolerance check always breaks first.
            break;
        }
    }
    // J (D-54 б3): the map_err branch is unreachable — BASE62 plus the 'X'/'Z'
    // adjusters are pure ASCII, hence valid UTF-8 by construction.
    String::from_utf8(chars).map_err(|_| Error::InvalidUtf8)
}

/// Server-side padding validation (Go `IsPaddingValid`): `repeat-x` checks the
/// raw length against `[from, to]`; `tokenish` checks the Huffman encoded
/// length against `[from - 2, to + 2]` (floored at 0). An empty value is
/// always invalid.
pub fn is_padding_valid(value: &str, from: u32, to: u32, method: PaddingMethod) -> bool {
    if value.is_empty() {
        return false;
    }
    match method {
        PaddingMethod::Tokenish => {
            let encoded = huffman_encode_length(value.as_bytes());
            let from = from.saturating_sub(VALIDATION_TOLERANCE);
            let to = to.saturating_add(VALIDATION_TOLERANCE);
            encoded >= u64::from(from) && encoded <= u64::from(to)
        }
        PaddingMethod::RepeatX => {
            let len = value.len() as u64;
            len >= u64::from(from) && len <= u64::from(to)
        }
    }
}

/// A parsed request view for server-side extraction (the transport layer maps
/// `http::request::Parts` onto this; the mock server builds it directly).
#[derive(Debug, Clone, Default)]
pub struct RequestView {
    /// Request-target path (without the configured base prefix).
    pub path: String,
    /// Decoded query pairs.
    pub query: Vec<(String, String)>,
    /// Header pairs (names as received).
    pub headers: Vec<(String, String)>,
    /// Cookie pairs (already split from the `Cookie` header).
    pub cookies: Vec<(String, String)>,
}

impl RequestView {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn query_value(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Server-side padding extraction (Go `ExtractXPaddingFromRequest`).
///
/// Non-obfs mode: the pseudo-`Referer` URL query (`x_padding`) when a Referer
/// is present, otherwise the request query `x_padding`. Obfs mode: cookie →
/// header (raw or query-in-header depending on placement) → query.
pub fn extract_padding(
    obfs_mode: bool,
    placement: Placement,
    key: &str,
    header: &str,
    request: &RequestView,
) -> Option<String> {
    if !obfs_mode {
        // Reference: a non-empty Referer always wins (returning "" when the
        // key is absent — validation treats "" as invalid); only an absent/
        // empty Referer falls back to the request query.
        if let Some(referer) = request.header("Referer").filter(|r| !r.is_empty()) {
            // Parse the pseudo-URL query and pull `x_padding` (raw query
            // after '?', first occurrence, percent-decoded like Go).
            let query = referer.split_once('?').map_or("", |(_, q)| q);
            return Some(
                crate::urlutil::parse_query(query)
                    .into_iter()
                    .find(|(k, _)| k == "x_padding")
                    .map(|(_, v)| v)
                    .unwrap_or_default(),
            );
        }
        return request.query_value("x_padding").map(str::to_owned);
    }

    if let Some(value) = request.cookie(key).filter(|v| !v.is_empty()) {
        return Some(value.to_owned());
    }
    if let Some(value) = request.header(header).filter(|v| !v.is_empty()) {
        return Some(match placement {
            Placement::Header => value.to_owned(),
            _ => {
                let query = value.split_once('?').map_or("", |(_, q)| q);
                crate::urlutil::parse_query(query)
                    .into_iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v)
                    .unwrap_or_default()
            }
        });
    }
    if let Some(value) = request.query_value(key).filter(|v| !v.is_empty()) {
        return Some(value.to_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    #[test]
    fn parse_method() {
        assert_eq!(
            PaddingMethod::parse("f", "repeat-x").unwrap(),
            PaddingMethod::RepeatX
        );
        assert_eq!(
            PaddingMethod::parse("f", "tokenish").unwrap(),
            PaddingMethod::Tokenish
        );
        assert!(PaddingMethod::parse("f", "Repeat-X").is_err());
        assert!(PaddingMethod::parse("f", "").is_err());
    }

    #[test]
    fn repeat_x_generation() {
        let mut rng = TestRng::new(1);
        assert_eq!(
            generate_padding(PaddingMethod::RepeatX, 0, &mut rng).unwrap(),
            ""
        );
        let pad = generate_padding(PaddingMethod::RepeatX, 250, &mut rng).unwrap();
        assert_eq!(pad.len(), 250);
        assert!(pad.bytes().all(|b| b == b'X'));
    }

    #[test]
    fn tokenish_generation_hits_target_within_tolerance() {
        let mut rng = TestRng::new(0xC0FFEE);
        for target in [1u32, 2, 10, 100, 250, 500, 999, 1000] {
            let pad = generate_padding(PaddingMethod::Tokenish, target, &mut rng).unwrap();
            let encoded = huffman_encode_length(pad.as_bytes());
            let from = target.saturating_sub(VALIDATION_TOLERANCE);
            let to = target + VALIDATION_TOLERANCE;
            assert!(
                encoded >= u64::from(from) && encoded <= u64::from(to),
                "target {target}: encoded {encoded}, pad len {}",
                pad.len()
            );
            // Tokenish padding is base62 plus the 'X'/'Z' adjusters.
            assert!(pad.bytes().all(|b| b.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn tokenish_zero_length() {
        let mut rng = TestRng::new(1);
        assert_eq!(
            generate_padding(PaddingMethod::Tokenish, 0, &mut rng).unwrap(),
            ""
        );
    }

    #[test]
    fn validation_repeat_x_bounds() {
        assert!(is_padding_valid(
            &"X".repeat(100),
            100,
            1000,
            PaddingMethod::RepeatX
        ));
        assert!(is_padding_valid(
            &"X".repeat(1000),
            100,
            1000,
            PaddingMethod::RepeatX
        ));
        assert!(!is_padding_valid(
            &"X".repeat(99),
            100,
            1000,
            PaddingMethod::RepeatX
        ));
        assert!(!is_padding_valid(
            &"X".repeat(1001),
            100,
            1000,
            PaddingMethod::RepeatX
        ));
        assert!(!is_padding_valid("", 100, 1000, PaddingMethod::RepeatX));
    }

    #[test]
    fn validation_tokenish_tolerance() {
        // Huffman length within ±2 of the range bounds is valid.
        let pad = generate_padding(PaddingMethod::Tokenish, 500, &mut TestRng::new(5)).unwrap();
        assert!(is_padding_valid(&pad, 100, 1000, PaddingMethod::Tokenish));
        // A range that cannot contain any Huffman length near it fails.
        assert!(!is_padding_valid(&pad, 1, 2, PaddingMethod::Tokenish));
    }

    #[test]
    fn extract_default_referer_form() {
        let request = RequestView {
            headers: vec![(
                "Referer".to_string(),
                "https://example.com/?x_padding=ABCDEF".to_string(),
            )],
            ..Default::default()
        };
        let got = extract_padding(
            false,
            Placement::QueryInHeader,
            "x_padding",
            "X-Padding",
            &request,
        );
        assert_eq!(got.as_deref(), Some("ABCDEF"));
    }

    #[test]
    fn extract_falls_back_to_query() {
        let request = RequestView {
            query: vec![("x_padding".to_string(), "Q1".to_string())],
            ..Default::default()
        };
        let got = extract_padding(
            false,
            Placement::QueryInHeader,
            "x_padding",
            "X-Padding",
            &request,
        );
        assert_eq!(got.as_deref(), Some("Q1"));
    }

    #[test]
    fn extract_obfs_priority_cookie_header_query() {
        let request = RequestView {
            query: vec![("k".to_string(), "from-query".to_string())],
            headers: vec![("X-Custom".to_string(), "from-header".to_string())],
            cookies: vec![("k".to_string(), "from-cookie".to_string())],
            ..Default::default()
        };
        let got = extract_padding(true, Placement::Header, "k", "X-Custom", &request);
        assert_eq!(got.as_deref(), Some("from-cookie"));

        let request_no_cookie = RequestView {
            query: vec![("k".to_string(), "from-query".to_string())],
            headers: vec![(
                "X-Custom".to_string(),
                "https://x/?k=from-header-url".to_string(),
            )],
            cookies: vec![],
            ..Default::default()
        };
        let got = extract_padding(
            true,
            Placement::QueryInHeader,
            "k",
            "X-Custom",
            &request_no_cookie,
        );
        assert_eq!(got.as_deref(), Some("from-header-url"));
    }

    #[test]
    fn extract_empty_values_are_skipped() {
        // Non-obfs: an empty Referer falls through to the request query.
        let request = RequestView {
            headers: vec![("Referer".to_string(), String::new())],
            query: vec![("x_padding".to_string(), "Q1".to_string())],
            ..Default::default()
        };
        let got = extract_padding(
            false,
            Placement::QueryInHeader,
            "x_padding",
            "X-Padding",
            &request,
        );
        assert_eq!(got.as_deref(), Some("Q1"));

        // Non-obfs: a Referer without '?' yields "" (key absent in the
        // pseudo-URL query), not the request query — the reference returns
        // the empty Referer result.
        let request = RequestView {
            headers: vec![(
                "Referer".to_string(),
                "https://example.com/noquery".to_string(),
            )],
            query: vec![("x_padding".to_string(), "Q1".to_string())],
            ..Default::default()
        };
        let got = extract_padding(
            false,
            Placement::QueryInHeader,
            "x_padding",
            "X-Padding",
            &request,
        );
        assert_eq!(got.as_deref(), Some(""));

        // Obfs: empty cookie and empty header values are skipped.
        let request = RequestView {
            query: vec![("k".to_string(), "from-query".to_string())],
            headers: vec![("X-Custom".to_string(), String::new())],
            cookies: vec![("k".to_string(), String::new())],
            ..Default::default()
        };
        let got = extract_padding(true, Placement::Header, "k", "X-Custom", &request);
        assert_eq!(got.as_deref(), Some("from-query"));

        // Obfs: nothing present at all → None.
        let request = RequestView::default();
        let got = extract_padding(true, Placement::Header, "k", "X-Custom", &request);
        assert_eq!(got, None);
    }

    #[test]
    fn extract_obfs_header_without_query_string_yields_empty() {
        // Query-in-header placement with a header value lacking '?': the
        // pseudo-URL query is empty → key not found → "".
        let request = RequestView {
            headers: vec![("X-Custom".to_string(), "plain-value".to_string())],
            ..Default::default()
        };
        let got = extract_padding(true, Placement::QueryInHeader, "k", "X-Custom", &request);
        assert_eq!(got.as_deref(), Some(""));
    }

    #[test]
    fn tokenish_very_small_targets_terminate() {
        // Tiny targets exercise the shrink-to-one-character break branch:
        // a single base62/adjuster character Huffman-encodes to 1 byte, so
        // targets >= 4 cannot reach the ±2 window and the loop breaks at
        // length 1 instead of panicking.
        let mut rng = TestRng::new(0xBEEF);
        for target in [1u32, 2, 3, 4, 5, 6, 7] {
            let pad = generate_padding(PaddingMethod::Tokenish, target, &mut rng).unwrap();
            assert!(!pad.is_empty(), "target {target}");
            assert!(
                pad.bytes().all(|b| b.is_ascii_alphanumeric()),
                "target {target}: {pad}"
            );
        }
    }

    #[test]
    fn validation_bounds_edge_cases() {
        // Saturating lower bound: from < tolerance floors at 0 without
        // wrapping.
        assert!(is_padding_valid("X", 0, 1, PaddingMethod::RepeatX));
        // Tokenish with a huge upper bound saturates instead of overflowing.
        let pad = "a".repeat(100);
        assert!(is_padding_valid(&pad, 0, u32::MAX, PaddingMethod::Tokenish));
        // Repeat-x bounds are exact (no tolerance): length outside [from, to]
        // fails even where the tokenish check with ±2 would pass.
        assert!(!is_padding_valid(
            &"X".repeat(3),
            1,
            2,
            PaddingMethod::RepeatX
        ));
        assert!(is_padding_valid(
            &"X".repeat(3),
            1,
            2,
            PaddingMethod::Tokenish
        ));
    }

    /// Rng drawing the fixed 32-bit word `word` for every 4-byte request
    /// (Range::rand reads one u32 word per draw).
    struct FixedWordRng(u32);

    impl Rng for FixedWordRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            let word = self.0.to_le_bytes();
            for (i, b) in dest.iter_mut().enumerate() {
                *b = word[i % 4];
            }
            Ok(())
        }
    }

    #[test]
    fn tokenish_shrink_branch_is_deterministic() {
        // 'X' (BASE62 index 33) Huffman-encodes to 8 bits, so a fixed draw
        // of index 33 makes every initial character 8 bits wide: the encoded
        // length equals the character count (15 for target 12), above the
        // ±2 window — the pop branch shrinks exactly one character.
        let mut rng = FixedWordRng(33);
        let pad = generate_padding(PaddingMethod::Tokenish, 12, &mut rng).unwrap();
        assert_eq!(pad.len(), 14);
        assert!(pad.bytes().all(|b| b == b'X'), "pad: {pad}");
        // Invariant holds: 14 * 8 bits = 14 bytes, |14 - 12| = 2.
        assert_eq!(huffman_encode_length(pad.as_bytes()), 14);
    }

    #[test]
    fn tokenish_grow_branch_is_deterministic() {
        // '0' (index 0) Huffman-encodes to 5 bits: 125 initial characters
        // (ceil(5*100/4)) encode to 79 bytes — 21 below target 100 — so the
        // grow branch appends alternating 'X'/'Z' adjusters (8 bits = exactly
        // one encoded byte each) until the window is reached: 19 pushes.
        let mut rng = FixedWordRng(0);
        let pad = generate_padding(PaddingMethod::Tokenish, 100, &mut rng).unwrap();
        assert_eq!(pad.len(), 144); // 125 initial + 19 adjusters
        assert!(pad.starts_with(&"0".repeat(125)));
        for (i, c) in pad[125..].bytes().enumerate() {
            assert_eq!(c, if i % 2 == 0 { b'X' } else { b'Z' }, "adjuster {i}");
        }
        let encoded = huffman_encode_length(pad.as_bytes());
        assert!((98..=102).contains(&encoded), "encoded {encoded}");
    }

    #[test]
    fn request_view_lookup_case_rules() {
        // Headers are matched case-insensitively; cookies and query keys
        // exactly (Go http.Header canonicalization vs raw cookie/query keys).
        let request = RequestView {
            headers: vec![("X-Custom".to_string(), "hv".to_string())],
            cookies: vec![("k".to_string(), "cv".to_string())],
            query: vec![("q".to_string(), "qv".to_string())],
            ..Default::default()
        };
        assert_eq!(request.header("x-custom"), Some("hv"));
        assert_eq!(request.header("X-CUSTOM"), Some("hv"));
        assert_eq!(request.cookie("K"), None);
        assert_eq!(request.cookie("k"), Some("cv"));
        assert_eq!(request.query_value("Q"), None);
        assert_eq!(request.query_value("q"), Some("qv"));
        assert_eq!(request.header("Missing"), None);
        assert_eq!(request.cookie("Missing"), None);
        assert_eq!(request.query_value("Missing"), None);
    }
}
