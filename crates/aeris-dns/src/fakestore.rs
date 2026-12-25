//! Fake-IP persistence (DNS-03 `store-fake-ip`, stage 7): the name ↔
//! fake-IP mapping survives restarts via a JSON file on disk, so a
//! restarted client keeps answering consistently for names already in
//! flight. Atomic replace (write temp + rename) per AGENTS §4; no
//! secrets in the file (names and IPs only).

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Persistence errors (typed, no payload echoes).
#[derive(Debug, Error)]
pub enum FakeIpStoreError {
    /// I/O failure on save/load.
    #[error("fake-ip store: {0}")]
    Io(#[from] std::io::Error),
    /// File content is malformed JSON or wrong shape.
    #[error("fake-ip store: corrupt file")]
    Corrupt,
}

/// On-disk shape: `{ "<name>": "<ip>", ... }`.
pub struct FakeIpStore;

impl FakeIpStore {
    /// Save `map` atomically to `path` (temp file + rename).
    pub fn save(path: &Path, map: &HashMap<String, IpAddr>) -> Result<(), FakeIpStoreError> {
        let tmp = tmp_path(path);
        let mut out = String::from("{");
        let mut first = true;
        for (name, ip) in map {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&serde_json_string(name));
            out.push(':');
            out.push_str(&serde_json_string(&ip.to_string()));
        }
        out.push('}');
        fs::write(&tmp, out)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Load the mapping from `path`. Missing file → empty map (not an
    /// error). Corrupt content → [`FakeIpStoreError::Corrupt`] (fail-
    /// closed: caller restarts fresh rather than trusting bad state).
    pub fn load(path: &Path) -> Result<HashMap<String, IpAddr>, FakeIpStoreError> {
        let raw = match fs::read_to_string(path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(e) => return Err(e.into()),
        };
        parse_store(&raw)
    }
}

/// Minimal JSON object parser for the store shape (flat string→string).
/// Hand-rolled to keep the dependency tree minimal (DEPENDENCY-POLICY).
fn parse_store(raw: &str) -> Result<HashMap<String, IpAddr>, FakeIpStoreError> {
    let raw = raw.trim();
    if raw == "{}" {
        return Ok(HashMap::new());
    }
    let inner = raw
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(FakeIpStoreError::Corrupt)?;
    let mut map = HashMap::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        // key
        let key_len = parse_json_string(rest).ok_or(FakeIpStoreError::Corrupt)?;
        let key = unquote(&rest[..key_len]);
        rest = rest[key_len..].trim_start();
        rest = rest
            .strip_prefix(':')
            .ok_or(FakeIpStoreError::Corrupt)?
            .trim_start();
        // value
        let val_len = parse_json_string(rest).ok_or(FakeIpStoreError::Corrupt)?;
        let val = unquote(&rest[..val_len]);
        rest = rest[val_len..].trim_start();
        let ip: IpAddr = val.parse().map_err(|_| FakeIpStoreError::Corrupt)?;
        map.insert(key.to_lowercase(), ip);
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix(',') {
            rest = r.trim_start();
        }
    }
    Ok(map)
}

/// Strip JSON quotes and unescape the subset `serde_json_string` emits.
fn unquote(s: &str) -> String {
    let inner = s
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(cp) = u32::from_str_radix(&hex, 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        out.push(ch);
                    }
                }
                _ => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse a JSON string starting at 0; returns its byte length incl. quotes.
fn parse_json_string(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Minimal JSON string escaper (control chars + quotes + backslash).
fn serde_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut t = path.as_os_str().to_os_string();
    t.push(".tmp");
    PathBuf::from(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn tmpfile(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "aeris-fakeip-test-{tag}-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn roundtrip_save_load() {
        let p = tmpfile("rt");
        let mut map = HashMap::new();
        map.insert(
            "www.youtube.com".to_string(),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
        );
        map.insert(
            "dns.google".to_string(),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3)),
        );
        FakeIpStore::save(&p, &map).expect("save");
        let got = FakeIpStore::load(&p).expect("load");
        assert_eq!(got, map);
        fs::remove_file(&p).ok();
    }

    #[test]
    fn missing_file_is_empty_not_error() {
        let p = tmpfile("missing");
        let got = FakeIpStore::load(&p).expect("load");
        assert!(got.is_empty());
    }

    #[test]
    fn corrupt_file_fail_closed() {
        let p = tmpfile("corrupt");
        fs::write(&p, "{not json").expect("write");
        assert!(matches!(
            FakeIpStore::load(&p),
            Err(FakeIpStoreError::Corrupt)
        ));
        fs::remove_file(&p).ok();
    }

    #[test]
    fn bad_ip_value_fail_closed() {
        let p = tmpfile("badip");
        fs::write(&p, r#"{"a.test":"not-an-ip"}"#).expect("write");
        assert!(matches!(
            FakeIpStore::load(&p),
            Err(FakeIpStoreError::Corrupt)
        ));
        fs::remove_file(&p).ok();
    }

    #[test]
    fn keys_case_insensitive_on_load() {
        let p = tmpfile("case");
        fs::write(&p, r#"{"WWW.YouTube.COM":"198.18.0.9"}"#).expect("write");
        let got = FakeIpStore::load(&p).expect("load");
        assert!(got.contains_key("www.youtube.com"));
        fs::remove_file(&p).ok();
    }

    // -- D-54 gap closure: empty shape, escapes, parser arms, IO errors --

    #[test]
    fn empty_map_roundtrip() {
        // D-54: the "{}" fast path of parse_store.
        let p = tmpfile("empty");
        FakeIpStore::save(&p, &HashMap::new()).expect("save");
        let got = FakeIpStore::load(&p).expect("load");
        assert!(got.is_empty());
        fs::remove_file(&p).ok();
    }

    #[test]
    fn escape_roundtrip_special_chars() {
        // D-54: names carrying quote/backslash/newline/CR/tab and a
        // control char survive the save→load roundtrip through the
        // escaper and unescaper arms.
        let p = tmpfile("esc");
        let mut map = HashMap::new();
        map.insert(
            "we\"ird\\name\n\t\r".to_string(),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 4)),
        );
        map.insert(
            "ctrl\u{1}char".to_string(),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)),
        );
        FakeIpStore::save(&p, &map).expect("save");
        let got = FakeIpStore::load(&p).expect("load");
        assert_eq!(got, map);
        fs::remove_file(&p).ok();
    }

    #[test]
    fn unquote_escape_arms() {
        // D-54: direct arms of the unescaper.
        assert_eq!(unquote("\"\\q\""), ""); // unknown escape: dropped
        assert_eq!(unquote("\"\\uD800\""), ""); // lone surrogate: dropped
        assert_eq!(unquote("\"\\u0041\""), "A"); // valid BMP escape
        assert_eq!(unquote("noquotes"), "noquotes"); // passthrough
    }

    #[test]
    fn parse_json_string_arms() {
        // D-54: string scanner arms (non-string, unterminated, escaped).
        assert_eq!(parse_json_string("abc"), None);
        assert_eq!(parse_json_string("\"abc"), None);
        assert_eq!(parse_json_string("\"a\\\"b\""), Some(6));
        assert_eq!(parse_json_string("\"abc\""), Some(5));
    }

    #[test]
    fn corrupt_shapes_fail_closed() {
        // D-54: structural corruptions the happy-path tests miss.
        // Unquoted key.
        let p = tmpfile("nokeyquote");
        fs::write(&p, "{a.test:\"1.2.3.4\"}").expect("write");
        assert!(matches!(
            FakeIpStore::load(&p),
            Err(FakeIpStoreError::Corrupt)
        ));
        // Missing colon between key and value.
        fs::write(&p, "{\"a.test\" \"1.2.3.4\"}").expect("write");
        assert!(matches!(
            FakeIpStore::load(&p),
            Err(FakeIpStoreError::Corrupt)
        ));
        // Unterminated value string.
        fs::write(&p, "{\"a.test\":\"1.2.3.4}").expect("write");
        assert!(matches!(
            FakeIpStore::load(&p),
            Err(FakeIpStoreError::Corrupt)
        ));
        fs::remove_file(&p).ok();
    }

    #[test]
    fn load_non_notfound_error_is_io() {
        // D-54: a read error that is NOT NotFound surfaces as Io — the
        // store never silently degrades to an empty map on real errors.
        // (A directory read is NOT usable as the probe: Windows reports
        // it as NotFound (os 3), which the NotFound arm absorbs. An
        // invalid-filename path gives os 123 → InvalidFilename.)
        let bad = std::env::temp_dir().join("aeris<>invalid|name.json");
        let err = FakeIpStore::load(&bad).expect_err("invalid name must fail");
        assert!(matches!(err, FakeIpStoreError::Io(_)));
    }
}
