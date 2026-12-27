//! Lua-facing configuration grammar — parity with `nfqws.c`
//! `parse_lua_call`/`item_name`/`lua_call_param_add` (call grammar),
//! `load_blob_to_collection`/`is_hexstring`/`parse_filespec` (blob
//! specs) and the `IDX_LUA_INIT` handling @ `b2be05b5b98`.
//!
//! The Lua runtime itself (mlua, decision R10-D1) is slice 10c; this
//! module is the typed parameter model only.

use crate::error::DpiError;
use crate::l7::L7PMask;
use crate::ranges::PacketRange;

/// Parity `is_identifier`: first char `[A-Za-z_]`, the rest
/// `[A-Za-z0-9_]` (reference `is_letter`/`is_digit` are ASCII).
pub fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false; // parity: *p == 0 fails both checks
    };
    if !first.is_ascii_alphabetic() && first != '_' {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// One `key[=value]` parameter of a lua-desync call (parity
/// `lua_call_param_add`: key must be an identifier, value is any
/// string up to the next `:`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LuaCallParam {
    pub key: String,
    pub value: Option<String>,
}

/// A parsed `--lua-desync` call (parity `struct func_list` entry).
///
/// `payload_type`/`range_in`/`range_out` are the parser-level
/// modifiers (`--payload`, `--in-range`, `--out-range`) captured at
/// call time; the reference assigns them to every call and resets
/// them on `--new` (they persist across calls within a profile).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LuaDesyncCall {
    pub func: String,
    pub args: Vec<LuaCallParam>,
    pub payload_type: L7PMask,
    pub range_in: PacketRange,
    pub range_out: PacketRange,
}

/// Parity `parse_lua_call`: `func[:p1=v1[:p2=v2...]]` where the
/// function name and every parameter key must be identifiers;
/// parameters are separated by `:`, `\:` escapes a literal colon
/// inside a value (the backslash is swallowed — parity memmove);
/// a trailing `:` with an empty remainder yields zero parameters.
pub fn parse_lua_call(
    spec: &str,
    payload_type: L7PMask,
    range_in: PacketRange,
    range_out: PacketRange,
) -> Result<LuaDesyncCall, DpiError> {
    let invalid = || DpiError::InvalidValue {
        option: "--lua-desync",
        value: spec.to_owned(),
        reason: "call grammar: func[:key[=value][:key[=value]...]]",
    };
    // parity item_name: name is up to the first ':'
    let (name, rest) = match spec.find(':') {
        Some(idx) => (&spec[..idx], &spec[idx + 1..]),
        None => (spec, ""),
    };
    if !is_identifier(name) {
        return Err(invalid());
    }
    let mut args = Vec::new();
    // parity: the remainder is split on unescaped ':' with \: swallow
    let mut pos = 0;
    while pos < rest.len() {
        let mut part = String::new();
        let mut iter = rest[pos..].chars().peekable();
        let mut consumed = 0;
        loop {
            match iter.next() {
                Some('\\') if iter.peek() == Some(&':') => {
                    // parity memmove: swallow the backslash, keep ':'
                    iter.next();
                    part.push(':');
                    consumed += 2; // both ASCII
                }
                Some(':') => {
                    // the delimiter is consumed: parity advances `p`
                    // past the colon (`p = e + 1`), so a trailing
                    // colon ends the scan without an empty part
                    consumed += 1;
                    break;
                }
                Some(c) => {
                    part.push(c);
                    consumed += c.len_utf8();
                }
                None => {
                    consumed = rest.len() - pos;
                    break;
                }
            }
        }
        // parity lua_call_param_add: key[=value], key is identifier
        let (key, value) = match part.find('=') {
            Some(idx) => (&part[..idx], Some(part[idx + 1..].to_owned())),
            None => (part.as_str(), None),
        };
        if !is_identifier(key) {
            return Err(invalid());
        }
        args.push(LuaCallParam {
            key: key.to_owned(),
            value,
        });
        // progress is guaranteed: an empty part yields an empty key,
        // which `is_identifier` rejects above.
        pos += consumed;
    }
    Ok(LuaDesyncCall {
        func: name.to_owned(),
        args,
        payload_type,
        range_in,
        range_out,
    })
}

/// Blob source (parity `load_blob_to_collection` remainder after
/// `item_name`): a `0x`-prefixed hex literal or a file reference
/// with an optional `+ofs@` prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobSource {
    /// `0xHEX` literal (parity `is_hexstring`: `0x` prefix; content
    /// validation happens at load time — slice 10c).
    Hex(String),
    /// File reference with optional offset (parity `parse_filespec`:
    /// `[+ofs]@file` / `@file` / `file`).
    File { path: String, offset: Option<u64> },
}

/// A parsed `--blob` spec (parity `load_blob_to_collection` +
/// `item_name`): `name:source` with an identifier name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobSpec {
    pub name: String,
    pub source: BlobSource,
}

/// Parity `--blob=<name>:<source>` parsing. File size/offset bounds
/// and duplicate detection against default blobs are runtime
/// concerns (slice 10c — lib.rs divergence note 6); duplicates among
/// user-declared blobs are rejected by the engine parser.
pub fn parse_blob_spec(spec: &str) -> Result<BlobSpec, DpiError> {
    let invalid = || DpiError::InvalidValue {
        option: "--blob",
        value: spec.to_owned(),
        reason: "blob grammar: name:[+ofs]@file|0xHEX",
    };
    let (name, rest) = match spec.find(':') {
        Some(idx) => (&spec[..idx], &spec[idx + 1..]),
        None => return Err(invalid()), // parity item_name: no colon -> empty remainder path fails later; explicit here
    };
    if !is_identifier(name) {
        return Err(invalid());
    }
    // parity is_hexstring: literal `0x` prefix
    let source = if rest.starts_with("0x") {
        BlobSource::Hex(rest.to_owned())
    } else {
        // parity parse_filespec: [+ofs]@file / @file / file
        let mut offset = None;
        let mut rest = rest;
        if let Some(after_plus) = rest.strip_prefix('+') {
            let digits: String = after_plus
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if digits.is_empty() {
                return Err(invalid());
            }
            offset = Some(digits.parse::<u64>().map_err(|_| invalid())?);
            // parity: skip to '@' (required in Aeris — a missing '@'
            // after the offset leaves an empty filename in the
            // reference; tightened, lib.rs divergence note 5)
            rest = after_plus
                .find('@')
                .map(|idx| &after_plus[idx + 1..])
                .ok_or_else(invalid)?;
        }
        let path = rest.strip_prefix('@').unwrap_or(rest);
        if path.is_empty() {
            return Err(invalid());
        }
        BlobSource::File {
            path: path.to_owned(),
            offset,
        }
    };
    Ok(BlobSpec {
        name: name.to_owned(),
        source,
    })
}

/// Parity `IDX_LUA_INIT`: the raw source string is recorded; the
/// reference keeps the `@` prefix after realpath resolution. File
/// resolution is a slice-10c runtime concern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LuaInitSource {
    pub raw: String,
}

impl LuaInitSource {
    pub fn parse(optarg: &str) -> Self {
        Self {
            raw: optarg.to_owned(),
        }
    }
    pub fn is_file_ref(&self) -> bool {
        self.raw.starts_with('@')
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l7::L7PMask;
    use crate::ranges::{RANGE_ALWAYS, RANGE_NEVER};

    fn no_mods() -> (L7PMask, PacketRange, PacketRange) {
        (L7PMask::ALL, RANGE_NEVER, RANGE_ALWAYS)
    }

    #[test]
    fn identifier_parity() {
        assert!(is_identifier("fake"));
        assert!(is_identifier("_x9"));
        assert!(!is_identifier(""));
        assert!(!is_identifier("9x"));
        assert!(!is_identifier("a-b"));
        assert!(!is_identifier("a b"));
    }

    #[test]
    fn call_grammar_flowseal_fixtures() {
        // real calls from the pinned general.bat / service.bat
        let (p, ri, ro) = no_mods();
        let c = parse_lua_call("fake:blob=quic_google:repeats=6", p, ri, ro).unwrap();
        assert_eq!(c.func, "fake");
        assert_eq!(c.args.len(), 2);
        assert_eq!(
            c.args[0],
            LuaCallParam {
                key: "blob".into(),
                value: Some("quic_google".into())
            }
        );
        assert_eq!(
            c.args[1],
            LuaCallParam {
                key: "repeats".into(),
                value: Some("6".into())
            }
        );

        let c = parse_lua_call(
            "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google",
            p,
            ri,
            ro,
        )
        .unwrap();
        assert_eq!(c.func, "multisplit");
        assert_eq!(c.args.len(), 3);

        // trailing payload parameter (GameFilter profiles)
        let c = parse_lua_call(
            "multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:payload=all",
            p,
            ri,
            ro,
        )
        .unwrap();
        assert_eq!(
            c.args.last().unwrap(),
            &LuaCallParam {
                key: "payload".into(),
                value: Some("all".into())
            }
        );

        // YoutubeWS calls: no params and comma-value param
        let c = parse_lua_call("wssize_first_retry", p, ri, ro).unwrap();
        assert_eq!(c.func, "wssize_first_retry");
        assert!(c.args.is_empty());
        let c = parse_lua_call("wssize_fixer:wsize=1:scale=1", p, ri, ro).unwrap();
        assert_eq!(c.args.len(), 2);
        let c = parse_lua_call("multidisorder:pos=1,midsld-1:ip_id=zero", p, ri, ro).unwrap();
        assert_eq!(
            c.args[0],
            LuaCallParam {
                key: "pos".into(),
                value: Some("1,midsld-1".into())
            }
        );
        assert_eq!(
            c.args[1],
            LuaCallParam {
                key: "ip_id".into(),
                value: Some("zero".into())
            }
        );

        // modifiers captured at call time
        let mask = L7PMask::parse_list("--payload", "quic_initial").unwrap();
        let c = parse_lua_call("fake", mask, RANGE_NEVER, RANGE_ALWAYS).unwrap();
        assert_eq!(c.payload_type, mask);
    }

    #[test]
    fn call_grammar_edge_cases() {
        let (p, ri, ro) = no_mods();
        // trailing colon -> zero params
        let c = parse_lua_call("fake:", p, ri, ro).unwrap();
        assert!(c.args.is_empty());
        // regression: a trailing colon after a param ends the scan
        // without an empty part (parity: `p = e + 1` past the colon)
        let c = parse_lua_call("fake:a:", p, ri, ro).unwrap();
        assert_eq!(c.args.len(), 1);
        assert_eq!(
            c.args[0],
            LuaCallParam {
                key: "a".into(),
                value: None
            }
        );
        // escaped colon inside a value
        let c = parse_lua_call(r"fake:blob=a\:b", p, ri, ro).unwrap();
        assert_eq!(
            c.args[0],
            LuaCallParam {
                key: "blob".into(),
                value: Some(r"a:b".into())
            }
        );
        // key without '='
        let c = parse_lua_call("fake:flag", p, ri, ro).unwrap();
        assert_eq!(
            c.args[0],
            LuaCallParam {
                key: "flag".into(),
                value: None
            }
        );
        // errors
        assert!(parse_lua_call(":x", p, ri, ro).is_err()); // empty func
        assert!(parse_lua_call("a-b", p, ri, ro).is_err()); // bad identifier
        assert!(parse_lua_call("fake:9key=v", p, ri, ro).is_err()); // bad param key
        assert!(parse_lua_call("fake:=v", p, ri, ro).is_err()); // empty param key
    }

    #[test]
    fn blob_spec_grammar() {
        // hex literal
        let b = parse_blob_spec("gz:0x00000000").unwrap();
        assert_eq!(b.name, "gz");
        assert_eq!(b.source, BlobSource::Hex("0x00000000".to_owned()));
        // @file
        let b = parse_blob_spec("myblob:@data/blob.bin").unwrap();
        assert_eq!(
            b.source,
            BlobSource::File {
                path: "data/blob.bin".into(),
                offset: None
            }
        );
        // bare file
        let b = parse_blob_spec("myblob:blob.bin").unwrap();
        assert_eq!(
            b.source,
            BlobSource::File {
                path: "blob.bin".into(),
                offset: None
            }
        );
        // +ofs@file
        let b = parse_blob_spec("myblob:+128@data/blob.bin").unwrap();
        assert_eq!(
            b.source,
            BlobSource::File {
                path: "data/blob.bin".into(),
                offset: Some(128)
            }
        );
        // errors
        assert!(parse_blob_spec("nocolon").is_err());
        assert!(parse_blob_spec("9name:x").is_err());
        assert!(parse_blob_spec("name:+@f").is_err()); // empty offset
        assert!(parse_blob_spec("name:+12f").is_err()); // missing '@' after offset (tightened)
        assert!(parse_blob_spec("name:@").is_err()); // empty path
        assert!(parse_blob_spec("name:").is_err()); // empty source
    }

    #[test]
    fn lua_init_source() {
        let s = LuaInitSource::parse(r#"@"lua\blobs.lua""#);
        assert!(s.is_file_ref());
        let s = LuaInitSource::parse("literal code");
        assert!(!s.is_file_ref());
    }
}
