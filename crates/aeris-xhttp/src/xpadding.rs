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
            break;
        }
    }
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
}
