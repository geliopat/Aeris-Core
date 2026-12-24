//! Weakly-typed provider schema decoding (stage 8, sub-item 4, slice R4).
//!
//! # Reference parity
//!
//! Mirrors the Mihomo provider schemas decoded through the weakly-typed
//! `common/structure` decoder (reference Mihomo v1.19.35 `af0c8cd6`;
//! verification vectors in `tests/fixtures/reload_schema_*`):
//!
//! - `rules/provider/parse.go` `ruleProviderSchema`
//! - `adapter/provider/parser.go` `proxyProviderSchema` + `healthCheckSchema`
//!
//! Decoding contract (reference semantics, reproduced exactly):
//!
//! - **Key matching**: exact tag-name match first; otherwise a
//!   case-insensitive (`strings.EqualFold`) fallback scan. Divergence: the
//!   reference scans the Go map in random order (first fold-match wins);
//!   Aeris scans keys in sorted order so the outcome is deterministic.
//!   There is no key replacer — `size_limit` does NOT match `size-limit`.
//! - **Unknown keys are ignored** (no `ErrorUnused`).
//! - **Required fields** (tags without `omitempty`): rule `type`/`behavior`,
//!   proxy `type`, health-check `enable`. A missing required field yields
//!   `'<name>' has unset fields: <sorted, ", "-joined>`; optional fields
//!   never contribute to that error.
//! - **Null values**: a present-but-null field value is a no-op (the field
//!   keeps its current/default value, the key counts as matched). A null
//!   element inside a slice keeps the slice element's zero value. A null
//!   value inside a map errors (`filed <path> invalid` — the reference's
//!   "filed" typo is kept verbatim for parity).
//! - **Weak conversions** (parity `decodeInt`/`decodeString`/`decodeBool`/
//!   `decodeSlice`/`decodeMap` with `WeaklyTypedInput: true`):
//!   - string ← string | int | uint | float (float spells via Go
//!     `strconv.FormatFloat(v, 'E', -1, 64)`); bool/array/object error.
//!   - int ← int | uint | float (truncate toward zero) | string
//!     (`strconv.ParseInt(s, 0, 64)` — base prefixes 0x/0o/0b, leading-zero
//!     octal, Go integer-literal underscore rules, i64 range); bool errors.
//!   - bool ← bool | int/uint (`!= 0`); string/float error.
//!   - slice ← slice only (element-wise weak decode); non-slice errors.
//!   - map ← map only; non-map errors.
//! - **Error accumulation**: per-field errors accumulate in struct field
//!   declaration order, joined with `,` (no space); the unset-fields error
//!   is appended last. Divergence: Aeris error text never carries input
//!   values (AGENTS §2 logging policy; precedent aeris-config) — the
//!   reference embeds the offending value in parse errors.
//!
//! # Scope decisions (D-45)
//!
//! - The proxy `override` block is NOT decoded: the field is not part of
//!   the Aeris schema (owner decision — no provider override). The key is
//!   silently ignored like any unknown key; the reference decodes it and
//!   fails on malformed override values (divergence pinned by fixture P15).
//! - `age-secret-key` / `dialer-proxy` / `proxy` are decoded and carried
//!   structurally; their runtime application lands in stage 11.
//!
//! # Input shape
//!
//! The decoder consumes `serde_json::Value` mappings — the same value tree
//! `aeris-config` produces from YAML. Value-kind classification matches
//! go-yaml v3 resolution: integer literals within i64/u64 are integers,
//! everything else numeric is a float.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{Map, Value};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// String→integer parse failure class (parity `strconv.ParseInt` errors:
/// `ErrSyntax` / `ErrRange`). Aeris carries the class only — the reference
/// embeds the offending value in the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseIntError {
    /// Malformed digits, prefix, underscores or surrounding whitespace.
    Syntax,
    /// Magnitude outside the i64 range.
    Range,
}

/// Provider schema decoding failure. Variants mirror the reference error
/// texts one-for-one, except that input values are never embedded (the
/// reference's `strconv` errors quote the value; Aeris carries the field
/// name + failure class instead — documented divergence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// `'<name>' has unset fields: <fields>` — missing required fields
    /// (sorted, `", "`-joined). `name` is empty at the document root, a
    /// dot-joined path for nested structs (e.g. `health-check`).
    UnsetFields { name: String, fields: Vec<String> },
    /// `'<field>' expected type '<expected>', got unconvertible type '<got>'`.
    Unconvertible {
        field: String,
        expected: &'static str,
        got: &'static str,
    },
    /// `'<field>' is not a slice`.
    NotSlice { field: String },
    /// `'<field>' expected a map, got '<got>'`.
    NotMap { field: String, got: &'static str },
    /// `filed <field> invalid` — null value inside a map (the reference
    /// "filed" typo is kept verbatim).
    InvalidMapValue { field: String },
    /// `cannot parse '<field>' as int: invalid syntax|value out of range`.
    ParseInt { field: String, kind: ParseIntError },
    /// Several field errors joined with `,` (parity `strings.Join(",", …)`).
    Combined(Vec<SchemaError>),
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsetFields { name, fields } => {
                write!(f, "'{name}' has unset fields: {}", fields.join(", "))
            }
            Self::Unconvertible {
                field,
                expected,
                got,
            } => {
                write!(
                    f,
                    "'{field}' expected type '{expected}', got unconvertible type '{got}'"
                )
            }
            Self::NotSlice { field } => write!(f, "'{field}' is not a slice"),
            Self::NotMap { field, got } => write!(f, "'{field}' expected a map, got '{got}'"),
            Self::InvalidMapValue { field } => write!(f, "filed {field} invalid"),
            Self::ParseInt { field, kind } => {
                let reason = match kind {
                    ParseIntError::Syntax => "invalid syntax",
                    ParseIntError::Range => "value out of range",
                };
                write!(f, "cannot parse '{field}' as int: {reason}")
            }
            Self::Combined(errors) => {
                for (index, error) in errors.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{error}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for SchemaError {}

/// Go-side value kind spelling for error messages (parity
/// `dataVal.Type()` strings the reference prints).
fn got_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "nil",
        Value::Bool(_) => "bool",
        Value::Number(number) => {
            if number.as_i64().is_some() {
                "int"
            } else if number.as_u64().is_some() {
                "uint64"
            } else {
                "float64"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "[]interface {}",
        Value::Object(_) => "map[string]interface {}",
    }
}

// ---------------------------------------------------------------------------
// Weak conversions
// ---------------------------------------------------------------------------

/// Go `strconv.FormatFloat(v, 'E', -1, 64)` spelling: shortest
/// round-trip digits, mantissa + `E±DD` exponent (exponent padded to two
/// digits). Rust's `LowerExp` produces the shortest round-trip decimal as
/// well; the spelling is reshaped here. Fixture vectors R16/R58/R59/R60
/// pin the oracle outputs.
fn format_float_e(value: f64) -> String {
    let text = format!("{value:e}");
    let (mantissa, exponent) = text
        .split_once('e')
        .expect("LowerExp always emits an exponent");
    let (sign, digits) = match exponent.strip_prefix('-') {
        Some(rest) => ('-', rest),
        None => ('+', exponent),
    };
    // Exponent digits are pure ASCII by construction.
    let exponent: i32 = digits
        .parse()
        .expect("LowerExp exponent is a decimal integer");
    format!("{mantissa}E{sign}{exponent:02}")
}

/// Parity `decodeString` weak conversions: string stays, int/uint format
/// decimal, float formats via `format_float_e`; bool/array/object error.
fn to_string(field: &str, value: &Value) -> Result<String, SchemaError> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Ok(int.to_string())
            } else if let Some(uint) = number.as_u64() {
                Ok(uint.to_string())
            } else {
                Ok(format_float_e(number.as_f64().unwrap_or(f64::NAN)))
            }
        }
        other => Err(SchemaError::Unconvertible {
            field: field.to_owned(),
            expected: "string",
            got: got_kind(other),
        }),
    }
}

/// Parity `decodeInt` weak conversions: int/uint stay, float truncates
/// toward zero (`int64(v)` conversion semantics), string parses via
/// [`parse_int_base0`]; bool/array/object error.
fn to_int(field: &str, value: &Value) -> Result<i64, SchemaError> {
    match value {
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Ok(int)
            } else if let Some(uint) = number.as_u64() {
                // go-yaml resolves out-of-i64 integers as uint64; the weak
                // conversion wraps like the reference `int64(dataVal.Uint())`.
                Ok(uint as i64)
            } else {
                let float = number.as_f64().unwrap_or(f64::NAN);
                // Go `int64(float)` truncates toward zero; out-of-range
                // saturates on amd64 (Rust `as` matches).
                Ok(float as i64)
            }
        }
        Value::String(text) => parse_int_base0(field, text),
        other => Err(SchemaError::Unconvertible {
            field: field.to_owned(),
            expected: "int",
            got: got_kind(other),
        }),
    }
}

/// Parity `decodeBool` weak conversions: bool stays, int/uint map through
/// `!= 0`; string/float/array/object error.
fn to_bool(field: &str, value: &Value) -> Result<bool, SchemaError> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Ok(int != 0)
            } else if let Some(uint) = number.as_u64() {
                Ok(uint != 0)
            } else {
                Err(SchemaError::Unconvertible {
                    field: field.to_owned(),
                    expected: "bool",
                    got: "float64",
                })
            }
        }
        other => Err(SchemaError::Unconvertible {
            field: field.to_owned(),
            expected: "bool",
            got: got_kind(other),
        }),
    }
}

/// Parity `decodeSlice` into `[]string`: slice required, elements weakly
/// decoded to string; a null element keeps the zero value (empty string).
fn to_string_slice(field: &str, value: &Value) -> Result<Vec<String>, SchemaError> {
    let items = value.as_array().ok_or_else(|| SchemaError::NotSlice {
        field: field.to_owned(),
    })?;
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let element_field = format!("{field}[{index}]");
        if item.is_null() {
            // Parity: weak mode keeps the zero value for null elements.
            out.push(String::new());
            continue;
        }
        out.push(to_string(&element_field, item)?);
    }
    Ok(out)
}

/// Parity `decodeMap` into `map[string][]string` (the `header` field):
/// map required; each value weakly decoded to `[]string`; a null value
/// errors (`filed <field>[<key>] invalid`). Errors accumulate in sorted
/// key order — divergence: the reference iterates the Go map randomly.
fn to_header_map(value: &Value) -> Result<BTreeMap<String, Vec<String>>, SchemaError> {
    let map = value.as_object().ok_or_else(|| SchemaError::NotMap {
        field: "header".to_owned(),
        got: got_kind(value),
    })?;
    let mut errors: Vec<SchemaError> = Vec::new();
    let mut out = BTreeMap::new();
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for key in keys {
        let field = format!("header[{key}]");
        let entry = &map[key];
        if entry.is_null() {
            errors.push(SchemaError::InvalidMapValue { field });
            continue;
        }
        match to_string_slice(&field, entry) {
            Ok(values) => {
                out.insert(key.clone(), values);
            }
            Err(error) => errors.push(error),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(SchemaError::Combined(errors))
    }
}

/// Parity `decodeSlice` into `[]map[string]any` (the proxy `payload`):
/// slice required; object elements are carried verbatim; a null element
/// becomes [`Value::Null`] (parity: the reference keeps a nil map in the
/// slice, preserving the element count); anything else errors.
fn to_payload_objects(field: &str, value: &Value) -> Result<Vec<Value>, SchemaError> {
    let items = value.as_array().ok_or_else(|| SchemaError::NotSlice {
        field: field.to_owned(),
    })?;
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let element_field = format!("{field}[{index}]");
        if item.is_null() {
            out.push(Value::Null);
            continue;
        }
        if item.is_object() {
            out.push(item.clone());
            continue;
        }
        return Err(SchemaError::NotMap {
            field: element_field,
            got: got_kind(item),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// strconv.ParseInt(s, 0, 64) parity
// ---------------------------------------------------------------------------

/// Parity `strconv.ParseInt(s, 0, 64)` (base-0 semantics): leading sign,
/// base prefixes (`0b`/`0o`/`0x`, case-insensitive, requiring three
/// characters), leading-zero octal, decimal default; underscores allowed
/// per Go integer-literal rules ([`underscore_ok`]); i64 range check with
/// the reference's asymmetric cutoff (`+2^63` rejected, `-2^63` accepted).
fn parse_int_base0(field: &str, text: &str) -> Result<i64, SchemaError> {
    let invalid = || SchemaError::ParseInt {
        field: field.to_owned(),
        kind: ParseIntError::Syntax,
    };
    let range = || SchemaError::ParseInt {
        field: field.to_owned(),
        kind: ParseIntError::Range,
    };
    if text.is_empty() {
        return Err(invalid());
    }
    // Parity: one optional leading sign.
    let (negative, rest) = match text.as_bytes()[0] {
        b'+' => (false, &text[1..]),
        b'-' => (true, &text[1..]),
        _ => (false, text),
    };
    if rest.is_empty() {
        return Err(invalid());
    }
    // Parity ParseUint base detection (prefix requires len >= 3).
    let bytes = rest.as_bytes();
    let (base, digits): (u32, &[u8]) = if bytes[0] == b'0' {
        if bytes.len() >= 3 {
            match bytes[1].to_ascii_lowercase() {
                b'b' => (2, &bytes[2..]),
                b'o' => (8, &bytes[2..]),
                b'x' => (16, &bytes[2..]),
                _ => (8, &bytes[1..]),
            }
        } else {
            (8, &bytes[1..])
        }
    } else {
        (10, bytes)
    };
    // Digit accumulation; underscores skipped (validated afterwards).
    let mut underscores = false;
    let mut magnitude: u64 = 0;
    for &byte in digits {
        if byte == b'_' {
            underscores = true;
            continue;
        }
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'z' => byte - b'a' + 10,
            b'A'..=b'Z' => byte - b'A' + 10,
            _ => return Err(invalid()),
        };
        if u32::from(digit) >= base {
            return Err(invalid());
        }
        magnitude = magnitude
            .checked_mul(u64::from(base))
            .and_then(|value| value.checked_add(u64::from(digit)))
            .ok_or_else(range)?;
    }
    if underscores && !underscore_ok(rest) {
        return Err(invalid());
    }
    // Parity ParseInt range check: cutoff = 2^63.
    const CUTOFF: u64 = 1u64 << 63;
    if !negative && magnitude >= CUTOFF {
        return Err(range());
    }
    if negative && magnitude > CUTOFF {
        return Err(range());
    }
    let value = magnitude as i64;
    Ok(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// Parity `underscoreOK` (Go internal/strconv): underscores must sit
/// between digits, or directly after a base prefix (the prefix counts as a
/// digit for separator purposes); no leading/trailing/doubled underscores.
/// `text` is the post-sign string (prefix included).
fn underscore_ok(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    // '^' = start, '0' = digit or base prefix, '_' = underscore, '!' = other.
    let mut saw = b'^';
    let mut hex = false;
    if bytes.len() >= 2
        && bytes[0] == b'0'
        && matches!(bytes[1].to_ascii_lowercase(), b'b' | b'o' | b'x')
    {
        index = 2;
        saw = b'0';
        hex = bytes[1].eq_ignore_ascii_case(&b'x');
    }
    while index < bytes.len() {
        let byte = bytes[index];
        let lower = byte.to_ascii_lowercase();
        if byte.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&lower)) {
            saw = b'0';
        } else if byte == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            // Defensive arm (J-class, D-54): unreachable from the only
            // caller — `parse_int_base0` validates every non-underscore
            // byte against the base *before* invoking `underscore_ok`, so
            // a byte reaching here always satisfies the digit test above.
            // Kept for parity with the reference state machine (Go
            // `underscoreOK` has the same shape).
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
        index += 1;
    }
    saw != b'_'
}

// ---------------------------------------------------------------------------
// Key matching
// ---------------------------------------------------------------------------

/// Parity `decodeStructFromMap` key resolution: exact tag match first,
/// then a case-insensitive fallback scan. Divergence: the reference scans
/// the Go map in random order; Aeris scans sorted keys so duplicate fold
/// matches resolve deterministically. `eq_ignore_ascii_case` covers the
/// reference's `strings.EqualFold` for the ASCII keys YAML produces in
/// practice.
fn find_key<'a>(map: &'a Map<String, Value>, tag: &str) -> Option<&'a Value> {
    if let Some(value) = map.get(tag) {
        return Some(value);
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys.into_iter()
        .find(|key| key.eq_ignore_ascii_case(tag))
        .and_then(|key| map.get(key))
}

// ---------------------------------------------------------------------------
// Rule provider schema
// ---------------------------------------------------------------------------

/// Parity `rules/provider/parse.go` `ruleProviderSchema` (struct tags are
/// the decoding contract; field order mirrors the reference declaration —
/// it drives error accumulation order).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleProviderSchema {
    /// `type` — vehicle selector (required).
    pub provider_type: String,
    /// `behavior` — rule behavior vocabulary (required).
    pub behavior: String,
    /// `path` — local file location.
    pub path: String,
    /// `url` — remote source.
    pub url: String,
    /// `proxy` — fetch proxy name (stage 11 application, D-45).
    pub proxy: String,
    /// `format` — payload format (`""`/yaml/text/mrs).
    pub format: String,
    /// `interval` — refresh interval in seconds.
    pub interval: i64,
    /// `size-limit` — body cap in bytes.
    pub size_limit: i64,
    /// `payload` — inline fallback rules.
    pub payload: Vec<String>,
    /// `header` — extra request headers.
    pub header: BTreeMap<String, Vec<String>>,
    /// `path-in-bundle` — 7z bundle entry (contents deferred).
    pub path_in_bundle: String,
}

/// Decode one rule-provider mapping (parity `ParseRuleProvider` decode
/// step). Unknown keys are ignored; the `override`-style divergence does
/// not apply here (the rule schema has no override block).
pub fn decode_rule_provider(value: &Value) -> Result<RuleProviderSchema, SchemaError> {
    let map = value.as_object().ok_or_else(|| SchemaError::NotMap {
        field: String::new(),
        got: got_kind(value),
    })?;
    let mut schema = RuleProviderSchema::default();
    let mut errors: Vec<SchemaError> = Vec::new();
    // Required (no omitempty) fields accumulate here, sorted at the end.
    let mut unset: Vec<String> = Vec::new();

    // Declaration order (parity struct field order):
    // type, behavior, path, url, proxy, format, interval, size-limit,
    // payload, header, path-in-bundle.
    match find_key(map, "type") {
        None => unset.push("type".to_owned()),
        Some(Value::Null) => {}
        Some(entry) => match to_string("type", entry) {
            Ok(text) => schema.provider_type = text,
            Err(error) => errors.push(error),
        },
    }
    match find_key(map, "behavior") {
        None => unset.push("behavior".to_owned()),
        Some(Value::Null) => {}
        Some(entry) => match to_string("behavior", entry) {
            Ok(text) => schema.behavior = text,
            Err(error) => errors.push(error),
        },
    }
    decode_optional_string(map, "path", &mut schema.path, &mut errors);
    decode_optional_string(map, "url", &mut schema.url, &mut errors);
    decode_optional_string(map, "proxy", &mut schema.proxy, &mut errors);
    decode_optional_string(map, "format", &mut schema.format, &mut errors);
    decode_optional_int(map, "interval", &mut schema.interval, &mut errors);
    decode_optional_int(map, "size-limit", &mut schema.size_limit, &mut errors);
    if let Some(entry) = find_key(map, "payload")
        && !entry.is_null()
    {
        match to_string_slice("payload", entry) {
            Ok(values) => schema.payload = values,
            Err(error) => errors.push(error),
        }
    }
    if let Some(entry) = find_key(map, "header")
        && !entry.is_null()
    {
        match to_header_map(entry) {
            Ok(headers) => schema.header = headers,
            Err(error) => errors.push(error),
        }
    }
    decode_optional_string(
        map,
        "path-in-bundle",
        &mut schema.path_in_bundle,
        &mut errors,
    );

    // Parity: unset fields sorted, joined ", ", appended after field errors.
    if !unset.is_empty() {
        unset.sort();
        errors.push(SchemaError::UnsetFields {
            name: String::new(),
            fields: unset,
        });
    }
    if errors.is_empty() {
        Ok(schema)
    } else {
        Err(SchemaError::Combined(errors))
    }
}

fn decode_optional_string(
    map: &Map<String, Value>,
    tag: &str,
    target: &mut String,
    errors: &mut Vec<SchemaError>,
) {
    match find_key(map, tag) {
        // Parity: absent optional field — silently skipped; null — no-op.
        None | Some(Value::Null) => {}
        Some(entry) => match to_string(tag, entry) {
            Ok(text) => *target = text,
            Err(error) => errors.push(error),
        },
    }
}

fn decode_optional_int(
    map: &Map<String, Value>,
    tag: &str,
    target: &mut i64,
    errors: &mut Vec<SchemaError>,
) {
    match find_key(map, tag) {
        None | Some(Value::Null) => {}
        Some(entry) => match to_int(tag, entry) {
            Ok(value) => *target = value,
            Err(error) => errors.push(error),
        },
    }
}

// ---------------------------------------------------------------------------
// Proxy provider schema
// ---------------------------------------------------------------------------

/// Parity `adapter/provider/parser.go` `healthCheckSchema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckSchema {
    /// `enable` — required within the block.
    pub enable: bool,
    /// `url` — test URL.
    pub url: String,
    /// `interval` — seconds; the caller defaults it to 300 when enabled
    /// and zero (parity `ParseProxyProvider`).
    pub interval: i64,
    /// `timeout` — test timeout in seconds.
    pub test_timeout: i64,
    /// `lazy` — parity pre-initialization: `ParseProxyProvider` sets
    /// `true` before decoding; a missing/null key keeps the default.
    pub lazy: bool,
    /// `expected-status` — accepted status ranges (raw spelling; range
    /// parsing lands with health-check execution, stage 11).
    pub expected_status: String,
}

impl Default for HealthCheckSchema {
    fn default() -> Self {
        Self {
            enable: false,
            url: String::new(),
            interval: 0,
            test_timeout: 0,
            // Parity ParseProxyProvider pre-initialization.
            lazy: true,
            expected_status: String::new(),
        }
    }
}

/// Parity `adapter/provider/parser.go` `proxyProviderSchema`. The
/// reference's `override` block is intentionally absent (D-45: not part of
/// the Aeris schema; the key is ignored like any unknown key).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyProviderSchema {
    /// `type` — vehicle selector (required).
    pub provider_type: String,
    /// `path` — local file location.
    pub path: String,
    /// `url` — remote source.
    pub url: String,
    /// `proxy` — fetch proxy name (stage 11 application, D-45).
    pub proxy: String,
    /// `interval` — refresh interval in seconds.
    pub interval: i64,
    /// `filter` — inclusion filter.
    pub filter: String,
    /// `exclude-filter` — exclusion filter.
    pub exclude_filter: String,
    /// `exclude-type` — proxy type exclusion.
    pub exclude_type: String,
    /// `dialer-proxy` — structural passthrough (stage 11, D-45).
    pub dialer_proxy: String,
    /// `size-limit` — body cap in bytes.
    pub size_limit: i64,
    /// `payload` — inline proxy mappings (null elements become
    /// [`Value::Null`], preserving the reference's nil-map element count).
    pub payload: Vec<Value>,
    /// `age-secret-key` — structural passthrough (stage 11, D-45).
    pub age_secret_key: String,
    /// `health-check` — nested block (Lazy pre-initialized true).
    pub health_check: HealthCheckSchema,
    /// `header` — extra request headers.
    pub header: BTreeMap<String, Vec<String>>,
}

/// Decode one proxy-provider mapping (parity `ParseProxyProvider` decode
/// step). Declaration order: type, path, url, proxy, interval, filter,
/// exclude-filter, exclude-type, dialer-proxy, size-limit, payload,
/// age-secret-key, health-check, header — `override` skipped (D-45).
pub fn decode_proxy_provider(value: &Value) -> Result<ProxyProviderSchema, SchemaError> {
    let map = value.as_object().ok_or_else(|| SchemaError::NotMap {
        field: String::new(),
        got: got_kind(value),
    })?;
    // Parity: Lazy defaults true before decoding.
    let mut schema = ProxyProviderSchema::default();
    let mut errors: Vec<SchemaError> = Vec::new();
    let mut unset: Vec<String> = Vec::new();

    match find_key(map, "type") {
        None => unset.push("type".to_owned()),
        Some(Value::Null) => {}
        Some(entry) => match to_string("type", entry) {
            Ok(text) => schema.provider_type = text,
            Err(error) => errors.push(error),
        },
    }
    decode_optional_string(map, "path", &mut schema.path, &mut errors);
    decode_optional_string(map, "url", &mut schema.url, &mut errors);
    decode_optional_string(map, "proxy", &mut schema.proxy, &mut errors);
    decode_optional_int(map, "interval", &mut schema.interval, &mut errors);
    decode_optional_string(map, "filter", &mut schema.filter, &mut errors);
    decode_optional_string(
        map,
        "exclude-filter",
        &mut schema.exclude_filter,
        &mut errors,
    );
    decode_optional_string(map, "exclude-type", &mut schema.exclude_type, &mut errors);
    decode_optional_string(map, "dialer-proxy", &mut schema.dialer_proxy, &mut errors);
    decode_optional_int(map, "size-limit", &mut schema.size_limit, &mut errors);
    if let Some(entry) = find_key(map, "payload")
        && !entry.is_null()
    {
        match to_payload_objects("payload", entry) {
            Ok(payload) => schema.payload = payload,
            Err(error) => errors.push(error),
        }
    }
    decode_optional_string(
        map,
        "age-secret-key",
        &mut schema.age_secret_key,
        &mut errors,
    );
    // health-check: present + non-null → nested decode; null → no-op
    // (parity: Lazy keeps its pre-initialized true).
    if let Some(entry) = find_key(map, "health-check")
        && !entry.is_null()
    {
        match decode_health_check(entry) {
            Ok(health_check) => schema.health_check = health_check,
            Err(error) => errors.push(error),
        }
    }
    // `override`: ignored by design (D-45 divergence pin, fixture P15).
    if let Some(entry) = find_key(map, "header")
        && !entry.is_null()
    {
        match to_header_map(entry) {
            Ok(headers) => schema.header = headers,
            Err(error) => errors.push(error),
        }
    }

    if !unset.is_empty() {
        unset.sort();
        errors.push(SchemaError::UnsetFields {
            name: String::new(),
            fields: unset,
        });
    }
    if errors.is_empty() {
        Ok(schema)
    } else {
        Err(SchemaError::Combined(errors))
    }
}

/// Decode the nested health-check block (parity `decodeStruct` on
/// `healthCheckSchema`; the error name is the dot-joined field path).
fn decode_health_check(value: &Value) -> Result<HealthCheckSchema, SchemaError> {
    // Parity pre-initialization inherited from the parent schema.
    let mut schema = HealthCheckSchema::default();
    let map = value.as_object().ok_or_else(|| SchemaError::NotMap {
        field: "health-check".to_owned(),
        got: got_kind(value),
    })?;
    let mut errors: Vec<SchemaError> = Vec::new();
    let mut unset: Vec<String> = Vec::new();

    match find_key(map, "enable") {
        None => unset.push("enable".to_owned()),
        Some(Value::Null) => {}
        Some(entry) => match to_bool("health-check.enable", entry) {
            Ok(flag) => schema.enable = flag,
            Err(error) => errors.push(error),
        },
    }
    decode_optional_nested_string(map, "health-check", "url", &mut schema.url, &mut errors);
    decode_optional_nested_int(
        map,
        "health-check",
        "interval",
        &mut schema.interval,
        &mut errors,
    );
    decode_optional_nested_int(
        map,
        "health-check",
        "timeout",
        &mut schema.test_timeout,
        &mut errors,
    );
    match find_key(map, "lazy") {
        Some(Value::Null) | None => {}
        Some(entry) => match to_bool("health-check.lazy", entry) {
            Ok(flag) => schema.lazy = flag,
            Err(error) => errors.push(error),
        },
    }
    decode_optional_nested_string(
        map,
        "health-check",
        "expected-status",
        &mut schema.expected_status,
        &mut errors,
    );

    if !unset.is_empty() {
        unset.sort();
        errors.push(SchemaError::UnsetFields {
            name: "health-check".to_owned(),
            fields: unset,
        });
    }
    if errors.is_empty() {
        Ok(schema)
    } else {
        Err(SchemaError::Combined(errors))
    }
}

fn decode_optional_nested_string(
    map: &Map<String, Value>,
    prefix: &str,
    tag: &str,
    target: &mut String,
    errors: &mut Vec<SchemaError>,
) {
    let field = format!("{prefix}.{tag}");
    match find_key(map, tag) {
        None | Some(Value::Null) => {}
        Some(entry) => match to_string(&field, entry) {
            Ok(text) => *target = text,
            Err(error) => errors.push(error),
        },
    }
}

fn decode_optional_nested_int(
    map: &Map<String, Value>,
    prefix: &str,
    tag: &str,
    target: &mut i64,
    errors: &mut Vec<SchemaError>,
) {
    let field = format!("{prefix}.{tag}");
    match find_key(map, tag) {
        None | Some(Value::Null) => {}
        Some(entry) => match to_int(&field, entry) {
            Ok(value) => *target = value,
            Err(error) => errors.push(error),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_int_base0_vectors() {
        // Parity pins from tests/fixtures/reload_schema_results.json.
        let ok: &[(&str, i64)] = &[
            ("300", 300),
            ("0x10", 16),
            ("010", 8),
            ("0b101", 5),
            ("1_000", 1000),
            ("0x_1", 1),
            ("0_10", 8),
            ("+42", 42),
            ("-0x10", -16),
            ("0X1F", 31),
            ("0o17", 15),
            ("-0", 0),
            ("9223372036854775807", i64::MAX),
            ("-9223372036854775808", i64::MIN),
        ];
        for (text, expected) in ok {
            assert_eq!(
                parse_int_base0("interval", text).as_ref(),
                Ok(expected),
                "vector {text:?}"
            );
        }
        let syntax: &[&str] = &[
            "", " ", " 42", "42 ", "_1", "1_", "1__0", "0x_", "0x", "08", "0b2", "1e3",
        ];
        for text in syntax {
            assert_eq!(
                parse_int_base0("interval", text),
                Err(SchemaError::ParseInt {
                    field: "interval".to_owned(),
                    kind: ParseIntError::Syntax
                }),
                "vector {text:?}"
            );
        }
        let range: &[&str] = &[
            "99999999999999999999",
            "9223372036854775808",
            "-9223372036854775809",
        ];
        for text in range {
            assert_eq!(
                parse_int_base0("interval", text),
                Err(SchemaError::ParseInt {
                    field: "interval".to_owned(),
                    kind: ParseIntError::Range
                }),
                "vector {text:?}"
            );
        }
    }

    #[test]
    fn float_e_format_pins() {
        // Parity Go strconv.FormatFloat(v, 'E', -1, 64).
        assert_eq!(format_float_e(1.5), "1.5E+00");
        assert_eq!(format_float_e(-0.0), "-0E+00");
        assert_eq!(format_float_e(1e100), "1E+100");
        assert_eq!(format_float_e(1.25e-10), "1.25E-10");
        assert_eq!(format_float_e(3.5), "3.5E+00");
        assert_eq!(format_float_e(100.0), "1E+02");
    }

    #[test]
    fn underscore_rules() {
        assert!(underscore_ok("0x_1"));
        assert!(!underscore_ok("0x_"));
        assert!(underscore_ok("0_10"));
        assert!(!underscore_ok("_1"));
        assert!(!underscore_ok("1_"));
        assert!(!underscore_ok("1__0"));
        assert!(underscore_ok("1_000"));
    }

    // ------------------------------------------------------------------
    // D-54 deep coverage: weak-conversion spellings + error accumulation
    // through the public decoders (parity vectors below pin the reference
    // `dataVal.Type()` strings and the weak-mode outcomes).
    // ------------------------------------------------------------------

    #[test]
    fn got_kind_spelling_pins() {
        // "nil": a null top-level value is not a map (early NotMap).
        assert_eq!(
            decode_rule_provider(&Value::Null),
            Err(SchemaError::NotMap {
                field: String::new(),
                got: "nil",
            })
        );
        // "[]interface {}": a non-map top-level value.
        let value = serde_json::from_str::<Value>("[]").unwrap();
        assert_eq!(
            decode_proxy_provider(&value),
            Err(SchemaError::NotMap {
                field: String::new(),
                got: "[]interface {}",
            })
        );
        // "int"/"uint64"/"float64": non-object payload elements (the
        // reference keeps a nil map and counts the element; Aeris fails
        // closed on anything but object/null).
        for (text, kind) in [
            ("5", "int"),
            ("9223372036854775808", "uint64"),
            ("1.5", "float64"),
        ] {
            let value = serde_json::from_str::<Value>(&format!(
                r#"{{"type": "inline", "payload": [{text}]}}"#
            ))
            .unwrap();
            assert_eq!(
                decode_proxy_provider(&value),
                Err(SchemaError::Combined(vec![SchemaError::NotMap {
                    field: "payload[0]".to_string(),
                    got: kind,
                }])),
                "vector {text:?}"
            );
        }
        // "map[string]interface {}": an object where a string is expected.
        let value =
            serde_json::from_str::<Value>(r#"{"type": {"a": 1}, "behavior": "domain"}"#).unwrap();
        assert_eq!(
            decode_rule_provider(&value),
            Err(SchemaError::Combined(vec![SchemaError::Unconvertible {
                field: "type".to_string(),
                expected: "string",
                got: "map[string]interface {}",
            }]))
        );
    }

    #[test]
    fn weak_numeric_conversions_wrap_like_reference() {
        // to_string: out-of-i64 integers stay exact (uint spelling).
        let value =
            serde_json::from_str::<Value>(r#"{"type": 9223372036854775808, "behavior": "domain"}"#)
                .unwrap();
        let schema = decode_rule_provider(&value).unwrap();
        assert_eq!(schema.provider_type, "9223372036854775808");
        // to_int: wraps like the reference `int64(dataVal.Uint())` —
        // 2^63 wraps to i64::MIN.
        let value = serde_json::from_str::<Value>(
            r#"{"type": "file", "behavior": "domain", "interval": 9223372036854775808}"#,
        )
        .unwrap();
        let schema = decode_rule_provider(&value).unwrap();
        assert_eq!(schema.interval, i64::MIN);
        // to_bool: uint maps through `!= 0`.
        let value = serde_json::from_str::<Value>(
            r#"{"type": "inline", "health-check": {"enable": 9223372036854775808}}"#,
        )
        .unwrap();
        let schema = decode_proxy_provider(&value).unwrap();
        assert!(schema.health_check.enable);
    }

    #[test]
    fn optional_field_errors_accumulate() {
        // decode_optional_string: wrong-kind value for `path`.
        let value = json!({"type": "file", "behavior": "domain", "path": true});
        assert_eq!(
            decode_rule_provider(&value),
            Err(SchemaError::Combined(vec![SchemaError::Unconvertible {
                field: "path".to_string(),
                expected: "string",
                got: "bool",
            }]))
        );
        // to_header_map: non-map `header`.
        let value = json!({"type": "file", "behavior": "domain", "header": 5});
        assert_eq!(
            decode_rule_provider(&value),
            Err(SchemaError::Combined(vec![SchemaError::NotMap {
                field: "header".to_string(),
                got: "int",
            }]))
        );
        // parse_int_base0: leading sign without digits (parity Syntax).
        for text in ["+", "-"] {
            let value = json!({"type": "file", "behavior": "domain", "interval": text});
            assert_eq!(
                decode_rule_provider(&value),
                Err(SchemaError::Combined(vec![SchemaError::ParseInt {
                    field: "interval".to_string(),
                    kind: ParseIntError::Syntax,
                }])),
                "vector {text:?}"
            );
        }
    }

    #[test]
    fn proxy_schema_null_and_wrong_kind_pins() {
        // Parity: a null `type` keeps the zero value (no error); the empty
        // vehicle selector fails construction later (UnsupportedVehicle).
        let schema = decode_proxy_provider(&json!({"type": null})).unwrap();
        assert_eq!(schema.provider_type, "");
        // Wrong-kind `type` fails the decode (weak conversion error).
        assert_eq!(
            decode_proxy_provider(&json!({"type": true})),
            Err(SchemaError::Combined(vec![SchemaError::Unconvertible {
                field: "type".to_string(),
                expected: "string",
                got: "bool",
            }]))
        );
        // Non-map `header`.
        assert_eq!(
            decode_proxy_provider(&json!({"type": "inline", "header": 5})),
            Err(SchemaError::Combined(vec![SchemaError::NotMap {
                field: "header".to_string(),
                got: "int",
            }]))
        );
    }

    #[test]
    fn health_check_schema_null_and_wrong_kind_pins() {
        // Parity: a null `enable` keeps the pre-initialized false; the
        // block decodes without error (null is a no-op, not unset).
        let schema = decode_proxy_provider(&json!({
            "type": "inline",
            "health-check": {"enable": null},
        }))
        .unwrap();
        assert!(!schema.health_check.enable);
        assert!(schema.health_check.lazy); // parity pre-init true
        // Wrong-kind `lazy`. Nested-block errors wrap twice (the nested
        // decode accumulates into its own Combined, which the parent
        // accumulates again — parity go-yaml error joining).
        assert_eq!(
            decode_proxy_provider(&json!({
                "type": "inline",
                "health-check": {"enable": true, "lazy": "x"},
            })),
            Err(SchemaError::Combined(vec![SchemaError::Combined(vec![
                SchemaError::Unconvertible {
                    field: "health-check.lazy".to_string(),
                    expected: "bool",
                    got: "string",
                },
            ])]))
        );
        // Wrong-kind nested string `url`.
        assert_eq!(
            decode_proxy_provider(&json!({
                "type": "inline",
                "health-check": {"enable": true, "url": true},
            })),
            Err(SchemaError::Combined(vec![SchemaError::Combined(vec![
                SchemaError::Unconvertible {
                    field: "health-check.url".to_string(),
                    expected: "string",
                    got: "bool",
                },
            ])]))
        );
        // Unparseable nested int `interval`.
        assert_eq!(
            decode_proxy_provider(&json!({
                "type": "inline",
                "health-check": {"enable": true, "interval": "abc"},
            })),
            Err(SchemaError::Combined(vec![SchemaError::Combined(vec![
                SchemaError::ParseInt {
                    field: "health-check.interval".to_string(),
                    kind: ParseIntError::Syntax,
                },
            ])]))
        );
    }
}
