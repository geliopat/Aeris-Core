//! Wire-level URL query/path escaping with exact parity to Go `net/url`
//! (the reference implementation builds request URLs with Go's url package,
//! so byte-exact interop requires the same escaping rules).
//!
//! Rules derived from `golang/go` `src/net/url` (`shouldEscape` for
//! `encodeQueryComponent` / `encodePath`, `escape`, `Values.Encode`,
//! `ParseQuery`):
//!
//! - Query component: unreserved `A-Za-z0-9-_.~` pass through; space becomes
//!   `+`; everything else is `%XX` with upper-case hex.
//! - Path: unreserved plus `$&+,/:;=@` pass through; everything else (space
//!   included) is `%XX` upper-case. Note Go escapes `?` in paths but not the
//!   sub-delims listed above.
//! - `Values.Encode`: keys sorted bytewise; values per key keep insertion
//!   order; joined `key=value` with `&`.
//! - `ParseQuery`: split on `&`, skip empty segments, split key/value on the
//!   first `=`, percent-unescape both (`+` → space in query); malformed
//!   escapes make the pair be silently dropped (Go `URL.Query()` ignores
//!   parse errors).

/// Escapes a string for use as a query key or value (Go `QueryEscape`).
pub fn query_escape(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Escapes a string for use as a URL path (Go `encodePath`).
pub fn path_escape(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
                    | b'~'
                    | b'$'
                    | b'&'
                    | b'+'
                    | b','
                    | b'/'
                    | b':'
                    | b';'
                    | b'='
                    | b'@'
            )
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Percent-decodes a query component (Go `QueryUnescape`): `+` → space,
/// `%XX` → byte. Returns `None` on malformed escapes (the reference then
/// drops the whole key/value pair).
fn query_unescape(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                // Need two more bytes for the hex pair.
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Parses a raw query string into decoded pairs (Go `URL.Query()` semantics:
/// malformed pairs are dropped, empty segments skipped, duplicates kept in
/// order).
pub fn parse_query(raw: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for segment in raw.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (key, value) = match segment.split_once('=') {
            Some((k, v)) => (k, v),
            None => (segment, ""),
        };
        if let (Some(k), Some(v)) = (query_unescape(key), query_unescape(value)) {
            pairs.push((k, v));
        }
    }
    pairs
}

/// Encodes query pairs the way Go `url.Values.Encode` does: keys sorted
/// bytewise, per-key values in insertion order.
pub fn encode_query(pairs: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = pairs.iter().collect();
    // Stable sort: equal keys keep insertion order (Go keeps the per-key
    // value slice order; keys are unique after `slices.Sort` + grouping).
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (key, value) in sorted {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(&query_escape(key));
        out.push('=');
        out.push_str(&query_escape(value));
    }
    out
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_escape_matches_go_rules() {
        // Unreserved pass through.
        assert_eq!(query_escape("aZ0-_.~"), "aZ0-_.~");
        // Space becomes '+'.
        assert_eq!(query_escape("a b"), "a+b");
        // Reserved and special characters are escaped upper-case.
        assert_eq!(query_escape("a=b&c"), "a%3Db%26c");
        assert_eq!(query_escape("/?%"), "%2F%3F%25");
        // Non-ASCII bytes are escaped individually (UTF-8 passthrough of Go).
        assert_eq!(query_escape("é"), "%C3%A9");
        assert_eq!(query_escape(""), "");
    }

    #[test]
    fn path_escape_matches_go_rules() {
        assert_eq!(path_escape("/a/b_c-d.e~f"), "/a/b_c-d.e~f");
        // Go keeps sub-delims and ':' '@' in paths but escapes '?'.
        assert_eq!(path_escape("$&+,/:;=@"), "$&+,/:;=@");
        assert_eq!(path_escape("?"), "%3F");
        assert_eq!(path_escape(" "), "%20"); // not '+' in path mode
        assert_eq!(path_escape("a b"), "a%20b");
        assert_eq!(path_escape("%"), "%25");
    }

    #[test]
    fn parse_query_semantics() {
        assert_eq!(
            parse_query("a=1&b=2"),
            vec![("a".into(), "1".into()), ("b".into(), "2".into())]
        );
        // Empty segments skipped; missing '=' means empty value.
        assert_eq!(parse_query("&&a=1&&"), vec![("a".into(), "1".into())]);
        assert_eq!(parse_query("flag"), vec![("flag".into(), "".into())]);
        // '+' decodes to space; %XX decodes.
        assert_eq!(parse_query("a=x%20y+w"), vec![("a".into(), "x y w".into())]);
        // Malformed escapes drop the pair (Go URL.Query behaviour).
        assert_eq!(parse_query("a=%ZZ&b=2"), vec![("b".into(), "2".into())]);
        assert_eq!(parse_query("a=%"), vec![]);
        // Duplicate keys kept in order.
        assert_eq!(
            parse_query("a=1&b=2&a=3"),
            vec![
                ("a".into(), "1".into()),
                ("b".into(), "2".into()),
                ("a".into(), "3".into())
            ]
        );
    }

    #[test]
    fn encode_query_sorts_keys_and_escapes() {
        let pairs = vec![
            ("z".to_string(), "1".to_string()),
            ("a".to_string(), "x y".to_string()),
            ("a".to_string(), "2".to_string()),
        ];
        assert_eq!(encode_query(&pairs), "a=x+y&a=2&z=1");
        assert_eq!(encode_query(&[]), "");
    }

    #[test]
    fn parse_encode_round_trip_stable() {
        let raw = "b=2&a=1%20x";
        let pairs = parse_query(raw);
        assert_eq!(encode_query(&pairs), "a=1+x&b=2");
    }

    #[test]
    fn query_unescape_invalid_utf8_drops_pair() {
        // Decoded bytes must form valid UTF-8; otherwise the pair is dropped
        // (Go QueryUnescape error → URL.Query() ignores the pair).
        assert_eq!(parse_query("a=%FF"), vec![]);
        assert_eq!(parse_query("a=%FF&b=2"), vec![("b".into(), "2".into())]);
        // Truncated 2-byte sequence: invalid continuation byte.
        assert_eq!(parse_query("a=%C3%28"), vec![]);
        // Key-side invalid UTF-8 drops the pair too.
        assert_eq!(parse_query("%FF=1"), vec![]);
        // Trailing '%' and a single hex digit at end of input.
        assert_eq!(parse_query("a=1%"), vec![]);
        assert_eq!(parse_query("a=%2"), vec![]);
        // '%' followed by whitespace is not a hex pair.
        assert_eq!(parse_query("a=% 1"), vec![]);
    }

    #[test]
    fn query_unescape_valid_multibyte_utf8() {
        // %C3%A9 decodes to 'é' (valid 2-byte UTF-8); 3-byte sequences work.
        assert_eq!(parse_query("a=%C3%A9"), vec![("a".into(), "é".into())]);
        assert_eq!(parse_query("a=%E2%82%AC"), vec![("a".into(), "€".into())]);
        // '+' still decodes to space between escapes.
        assert_eq!(
            parse_query("a=%C3%A9+%C3%A9"),
            vec![("a".into(), "é é".into())]
        );
    }

    #[test]
    fn parse_query_edge_shapes() {
        // Value containing '=' keeps everything after the first '='.
        assert_eq!(parse_query("a=1=2"), vec![("a".into(), "1=2".into())]);
        // Key without '=' maps to an empty value.
        assert_eq!(parse_query("=1"), vec![("".into(), "1".into())]);
        // Whole query empty → no pairs.
        assert_eq!(parse_query(""), vec![]);
        // Only separators → no pairs.
        assert_eq!(parse_query("&&&"), vec![]);
    }

    #[test]
    fn encode_query_escapes_keys_and_values() {
        let pairs = vec![("a b".to_string(), "c&d".to_string())];
        assert_eq!(encode_query(&pairs), "a+b=c%26d");
        // Non-ASCII bytes escape per-byte and keys sort bytewise: "аб"
        // (D0 B0 ...) precedes "ключ" (D0 BA ...).
        let pairs = vec![
            ("ключ".to_string(), "a".to_string()),
            ("аб".to_string(), "b".to_string()),
        ];
        assert_eq!(
            encode_query(&pairs),
            "%D0%B0%D0%B1=b&%D0%BA%D0%BB%D1%8E%D1%87=a"
        );
        // Round trip through parse_query reproduces the pairs (in encoded,
        // i.e. sorted, order — parse preserves insertion order).
        let encoded = encode_query(&pairs);
        assert!(encoded.is_ascii());
        assert_eq!(
            parse_query(&encoded),
            vec![
                ("аб".to_string(), "b".to_string()),
                ("ключ".to_string(), "a".to_string())
            ]
        );
    }
}
