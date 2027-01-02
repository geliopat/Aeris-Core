#![forbid(unsafe_code)]

use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

mod protocol;
mod snapshot;
pub use snapshot::{ConfigSnapshot, ProfileStore, StoreError};

#[cfg(windows)]
pub mod persist;

pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DECODED_SCALAR_BYTES: usize = 32 * 1024 * 1024;
const GLOBAL_GROUP_NAME: &str = "GLOBAL";
const BUILTINS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    GLOBAL_GROUP_NAME,
    "ZAPRET",
    "DIRECT-NO-ZAPRET",
];
// 12-43 P14 (решение владельца 31.12 (a)): словарь ВЫРОВНЕН с гейтом
// эталона — `smart`/`adaptive` УБРАНЫ (mihomo `adapter/parser.go:218-219`:
// такой тип отвергается СРАЗУ на разборе — тайминг отказа как эталонный
// errType). D-39 в силе: реализаций этих типов в программе НЕТ (удалять
// нечего — только запись словаря); второй слой `GroupKind::parse`
// (aeris-routing) сохраняет ответ `Unsupported` (D-39-прецедент
// не изменился).
const GROUP_TYPES: &[&str] = &["select", "url-test", "fallback", "load-balance"];
// The reference protocol set (adapter/parser.go:226-228): `naive` is
// NOT a mihomo type — 12-39 C2 (owner decision Q6 «Отклонить все три»):
// `type: naive` fails the gate like any unknown type.
const PROTOCOLS: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "ss",
    "ss2022",
    "hysteria2",
    "tuic",
    "anytls",
    "wireguard",
    "socks5",
    "http",
];

/// Diagnostics intentionally omit input values, paths and third-party error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Read,
    TooLarge,
    Encoding,
    Syntax,
    Shape(String),
    Reference(String),
    Cycle,
    DuplicateName,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read => f.write_str("cannot read configuration"),
            Self::TooLarge => f.write_str("configuration exceeds input size limit"),
            Self::Encoding => f.write_str("configuration is not UTF-8"),
            Self::Syntax => f.write_str("invalid, duplicate, or unsupported YAML; input omitted"),
            Self::Shape(field) => write!(f, "invalid structure at {field}"),
            Self::Reference(field) => write!(f, "unresolved reference at {field}"),
            Self::Cycle => f.write_str("cyclic proxy/group dependency"),
            Self::DuplicateName => f.write_str("duplicate or reserved proxy/group name"),
        }
    }
}

impl std::error::Error for Error {}

/// This is a structural validation result, not a runtime-compatible configuration.
/// No field is applied, normalized, serialized back, or used to open a connection.
pub struct ConfigDocument {
    source: String,
    parsed: Map<String, Value>,
    /// The `dns.nameserver-policy` pairs in DOCUMENT order (D11 —
    /// срез 12-37); `None` when the walk never met a mapping at that
    /// path. Computed once at parse time (the targeted second pass).
    policy_order: PolicyPairs,
    /// The `dns.proxy-server-nameserver-policy` pairs in DOCUMENT
    /// order (M-15б-1 — the reference orderedmap set carries the key
    /// too, config.go:247-248); same absent/mismatch semantics as
    /// [`Self::policy_order`].
    proxy_policy_order: PolicyPairs,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CheckReport {
    /// Root keys with no structural checks. Checked sections may contain unchecked fields.
    pub unchecked_top_level_fields: usize,
    /// Rules whose matcher kind is outside the structural checker.
    pub unchecked_rule_matchers: usize,
    pub user_rules_after_match: usize,
    pub rules_after_match: usize,
}

fn shape(path: &str) -> Error {
    Error::Shape(path.to_owned())
}

/// The decoder options shared by the main decode and the
/// nameserver-policy order walk (D11, срез 12-37) — both passes MUST
/// agree exactly (same parser behaviour, same budgets, same scalar
/// resolution), or the two views of one document could diverge.
fn decoder_options() -> serde_saphyr::Options {
    let mut budget = serde_saphyr::Budget::default();
    budget.max_inclusion_depth = 0;
    budget.max_documents = 1;
    budget.max_depth = 48;
    budget.flow_nesting_limit = 48;
    budget.max_total_scalar_bytes = MAX_DECODED_SCALAR_BYTES;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);
    options.reject_unsupported_tags = true;
    options.reject_tagged_field_names = true;
    options.non_finite_float_policy = serde_saphyr::NonFiniteFloatPolicy::Reject;
    // Scalar resolution parity with the pinned reference (go-yaml v3, see
    // docs/CONFIG-IMPLEMENTATION.md): booleans only in the YAML 1.2 core
    // spellings, and leading-zero integers as octal like ParseInt base 0.
    options.strict_booleans = true;
    options.legacy_octal_numbers = true;
    options.with_snippet = false;
    options
}

fn decode(text: &str) -> Result<Value, Error> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(Error::TooLarge);
    }
    serde_saphyr::from_str_with_options(text, decoder_options()).map_err(|_| Error::Syntax)
}

// ---------------------------------------------------------------------------
// nameserver-policy document order (D11 — срез 12-37)
// ---------------------------------------------------------------------------

/// The order-walk result: the `dns.nameserver-policy` pairs as written
/// (document order), or `None` when the walk never met a mapping at
/// that path (absent/null/non-mapping — the structural gate and the
/// mappers own those shape errors; the sorted decode stays their
/// source).
type PolicyPairs = Option<Vec<(String, Value)>>;

/// The order-walk fallback shapes: anything that is not the mapping
/// chain the walk descends reads as ABSENT. The serde forwarding
/// defaults cover `visit_borrowed_str`/`visit_string` (→ `visit_str`)
/// and `visit_byte_buf` (→ `visit_bytes`). The seq variant DRAINS the
/// access (the parser must stay positioned for the following keys).
/// The typed-path visitors (`visit_some`, `visit_newtype_struct`,
/// `visit_enum`) stay unoverridden on purpose: `deserialize_any` over
/// YAML never reaches them (tags are rejected by the options), so a
/// call there is an invariant break — refusing loudly beats hiding.
macro_rules! policy_order_absent_shapes {
    ($lt:lifetime, $absent:expr) => {
        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_i8<E>(self, _: i8) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_i16<E>(self, _: i16) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_i32<E>(self, _: i32) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_i128<E>(self, _: i128) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_u8<E>(self, _: u8) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_u16<E>(self, _: u16) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_u32<E>(self, _: u32) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_u128<E>(self, _: u128) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_f32<E>(self, _: f32) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_char<E>(self, _: char) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_bytes<E>(self, _: &[u8]) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok($absent)
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<$lt>,
        {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok($absent)
        }
    };
}

/// The document root: descend into `dns`, skip everything else.
/// The value carries BOTH policy walks as written —
/// (`dns.nameserver-policy`, `dns.proxy-server-nameserver-policy`)
/// (M-15б-1: the reference orderedmap set has both keys,
/// config.go:246-248 — one walk collects both, the document is
/// parsed once).
struct RootWalk;

impl<'de> serde::de::Visitor<'de> for RootWalk {
    type Value = (PolicyPairs, PolicyPairs);

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a YAML mapping (the document root)")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut pairs = (None, None);
        while let Some(key) = map.next_key::<String>()? {
            if key == "dns" {
                pairs = map.next_value::<DnsSink>()?.0;
            } else {
                map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(pairs)
    }

    policy_order_absent_shapes!('de, (None, None));
}

/// The `dns` section: descend into `nameserver-policy` AND
/// `proxy-server-nameserver-policy` (M-15б-1), skip everything else
/// (the section keys are a fixed vocabulary — the reference struct,
/// config.go:222-251). Both keys ride ONE walk: each appears at most
/// once (the main decode rejects duplicate keys), so the pair tuple
/// is unambiguous regardless of the document key order.
struct DnsWalk;

impl<'de> serde::de::Visitor<'de> for DnsWalk {
    type Value = (PolicyPairs, PolicyPairs);

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a YAML mapping (the dns section)")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut nameserver_pairs = None;
        let mut proxy_pairs = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == "nameserver-policy" {
                nameserver_pairs = map.next_value::<PolicySink>()?.0;
            } else if key == "proxy-server-nameserver-policy" {
                proxy_pairs = map.next_value::<PolicySink>()?.0;
            } else {
                map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok((nameserver_pairs, proxy_pairs))
    }

    policy_order_absent_shapes!('de, (None, None));
}

/// The `nameserver-policy` mapping: collect the pairs AS WRITTEN (the
/// reference orderedmap walk, config.go:1345-1346). The values ride
/// `serde_json::Value` — the pair shapes are strings/arrays, so their
/// internal map order is irrelevant (the D10 split reads the KEY only).
struct PolicyWalk;

impl<'de> serde::de::Visitor<'de> for PolicyWalk {
    type Value = PolicyPairs;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a YAML mapping (the nameserver-policy section)")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut pairs = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value::<Value>()?;
            pairs.push((key, value));
        }
        Ok(Some(pairs))
    }

    policy_order_absent_shapes!('de, None);
}

/// The sink newtypes: `Deserialize::deserialize` must yield `Self`, so
/// each walk entry point wraps the visitor result in its pair carrier
/// (the walkers themselves stay unit visitors producing `PolicyPairs`
/// — or the root/dns pair tuple).
struct RootSink((PolicyPairs, PolicyPairs));
struct DnsSink((PolicyPairs, PolicyPairs));
struct PolicySink(PolicyPairs);

impl<'de> serde::Deserialize<'de> for RootSink {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(RootSink(deserializer.deserialize_any(RootWalk)?))
    }
}

impl<'de> serde::Deserialize<'de> for DnsSink {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(DnsSink(deserializer.deserialize_any(DnsWalk)?))
    }
}

impl<'de> serde::Deserialize<'de> for PolicySink {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(PolicySink(deserializer.deserialize_any(PolicyWalk)?))
    }
}

/// The targeted second pass (D11): the document-order pairs of
/// `dns.nameserver-policy` AND `dns.proxy-server-nameserver-policy`
/// (M-15б-1 — the reference orderedmap set carries both,
/// config.go:246-248). Runs on the SAME source with the SAME
/// options as the main decode (the duplicate-key policy is `Error`, so
/// every key is unique and string-typed once the main decode
/// succeeded); a parser-level failure here is an invariant break —
/// refuse rather than hide it. The size budget already rode the main
/// decode (the source cannot have grown).
fn extract_dns_policy_orders(text: &str) -> Result<(PolicyPairs, PolicyPairs), Error> {
    Ok(
        serde_saphyr::from_str_with_options::<RootSink>(text, decoder_options())
            .map_err(|_| Error::Syntax)?
            .0,
    )
}

fn mapping<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>, Error> {
    value.as_object().ok_or_else(|| shape(path))
}

fn sequence<'a>(value: &'a Value, path: &str) -> Result<&'a [Value], Error> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| shape(path))
}

fn list<'a>(map: &'a Map<String, Value>, field: &str) -> Result<&'a [Value], Error> {
    match map.get(field) {
        Some(value) => sequence(value, field),
        None => Ok(&[]),
    }
}

fn nonempty<'a>(value: &'a Value, path: &str) -> Result<&'a str, Error> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| shape(path))
}

fn required<'a>(map: &'a Map<String, Value>, field: &str, path: &str) -> Result<&'a str, Error> {
    nonempty(map.get(field).ok_or_else(|| shape(path))?, path)
}

/// Case-insensitive enum check. The pinned Mihomo unmarshals these enums with
/// `strings.ToLower` (TunnelMode, LogLevel, FindProcessMode, DNSMode,
/// FilterMode) or via a lowercasing `UnmarshalText` (TUNStack, see
/// constant/tun.go), so the accepted set is matched without regard to case.
fn enum_field_ci(map: &Map<String, Value>, field: &str, allowed: &[&str]) -> Result<(), Error> {
    // A null value reads as NOT SET (the reference keeps the field
    // default for null scalars — D-66 п.1, owner 30.12).
    if let Some(value) = map.get(field).filter(|v| !v.is_null()) {
        let value = nonempty(value, field)?;
        let matched = allowed
            .iter()
            .any(|candidate| value.eq_ignore_ascii_case(candidate));
        if !matched {
            return Err(shape(field));
        }
    }
    Ok(())
}

/// Optional plain-string field. Present (and non-null) values must be strings;
/// the empty string is allowed because the reference defaults several of these
/// fields to `""`. A null or absent value is treated as not set.
fn optional_string_field(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value) if value.is_string() => Ok(()),
        Some(_) => Err(shape(field)),
    }
}

/// Optional boolean field. Present (and non-null) values must be booleans;
/// with `strict_booleans` the reference spellings are already enforced.
fn optional_bool_field(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value) if value.is_boolean() => Ok(()),
        Some(_) => Err(shape(field)),
    }
}

/// Optional list of IPv4/IPv6 CIDR prefixes. The reference types these as
/// `[]netip.Prefix`, so a present value must be a list of valid prefixes;
/// an absent value is treated as not set. A null value reads as an EMPTY
/// list (D-66 п.14c, owner 30.12 «паритет: null обнуляет»: the reference
/// zeroes slice/map fields on null — go-yaml v3 `d.null` + experiment:
/// null over a pre-set slice yields nil), NOT «not set». The two readings
/// stay distinct in the arms below (TUN-C3, срез 12-42): ABSENT keeps the
/// reference default (`lan-*-ips` default `[0.0.0.0/0, ::/0]` —
/// config.go:490), EXPLICIT NULL wipes it to the empty slice. The gate
/// validates the shape either way; the zeroing becomes observable with
/// consumption (the keys ride the inert report — aeris-core
/// `general_config`; the interpretation is pinned by the gate tests).
fn optional_cidr_list_field(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    match map.get(field) {
        // Absent: the reference default survives.
        None => Ok(()),
        // Explicit null: the slice zeroes (TUN-C3 — owner Q14c); the
        // empty list IS the value, not «not set».
        Some(Value::Null) => Ok(()),
        Some(value) => {
            for item in sequence(value, field)? {
                let text = nonempty(item, field)?;
                check_ip_prefix(text, field)?;
            }
            Ok(())
        }
    }
}

/// Optional mapping of non-empty string keys to non-empty string values, used
/// for `geox-url`. Absent or null is treated as not set. Diagnostics carry the
/// field path only, never the supplied keys or values.
fn optional_string_map_field(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value) => {
            let inner = mapping(value, field)?;
            for (key, item) in inner {
                if key.trim().is_empty() || !item.as_str().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(shape(field));
                }
            }
            Ok(())
        }
    }
}

/// Strict boolean field. A null value reads as NOT SET: the pinned
/// reference keeps the field default for null scalars — go-yaml v3
/// (decode.go:580-582 → `d.null` no-ops for non-collection kinds;
/// experiment-confirmed: null over a pre-set `true` keeps `true`)
/// and the weak decoder (structure.go:54-59 — «we don't set
/// anything») agree. D-66 п.1 (owner 30.12: «паритет: мягко»).
/// Present non-null values must be booleans; with `strict_booleans`
/// the reference spellings are already enforced at decode time.
fn bool_field(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    if map
        .get(field)
        .is_some_and(|v| !v.is_null() && !v.is_boolean())
    {
        return Err(shape(field));
    }
    Ok(())
}

/// C7 (12-40c): weak boolean field shape — the reference proxy
/// decoder (`WeaklyTypedInput: true`, adapter/parser.go:12) decodes
/// Go `bool` from a boolean OR an integer (≠0 → true; `decodeBool`
/// structure.go:233-250 — a string or a float refuses: the decoder
/// carries no case for them). Null reads as NOT SET (D-66 п.1).
/// `tfo` / `mptcp` ride this shape (the value consumption lands in
/// aeris-connect — the dial options; TFO rides 12-40d).
fn weak_bool_field(map: &Map<String, Value>, field: &str, path: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value)
            if value.is_boolean() || value.as_i64().is_some() || value.as_u64().is_some() =>
        {
            Ok(())
        }
        Some(_) => Err(shape(path)),
    }
}

/// C7 (12-40c): weak string field shape — the reference decoder
/// stringifies integers into the Go `string` field (`decodeString`
/// structure.go:212-231, weakly typed); floats refuse at the gate
/// (the house float boundary — the A8.5 precedent: the reference
/// spelling would be `FormatFloat('E')` garbage like `1.5E+00`, a
/// documented stricter divergence). `interface-name` rides the shape
/// directly; `ip-version` rides it through the `DNSPrefer`
/// TextUnmarshaler (structure.go:607-627 → constant/dns.go:93-100):
/// ANY string or integer passes the gate — unknown spellings (and
/// every integer, which never matches the word map) map to DualStack
/// at the connect layer (the reference silence). Null reads as NOT
/// SET (D-66 п.1).
fn weak_string_field(map: &Map<String, Value>, field: &str, path: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value)
            if value.is_string() || value.as_i64().is_some() || value.as_u64().is_some() =>
        {
            Ok(())
        }
        Some(_) => Err(shape(path)),
    }
}

/// C7 (12-40c): strict integer field shape — the D12 precedent
/// (`listen-routing-mark`, lib.rs:1527-1535): the reference type is
/// Go `int`; any i64 integer decodes (negatives included), floats
/// and strings refuse at the gate even though the weak decoder
/// admits numeric strings / truncated floats (the house fail-closed
/// pattern — the reference would wrap the (i64::MAX, u64::MAX] range
/// silently). Null reads as NOT SET (D-66 п.1). `routing-mark` rides
/// this shape (the consumption — the honest warning — lands in
/// aeris-core, 12-40c).
fn strict_int_field(map: &Map<String, Value>, field: &str, path: &str) -> Result<(), Error> {
    if map
        .get(field)
        .is_some_and(|value| !value.is_null() && value.as_i64().is_none())
    {
        return Err(shape(path));
    }
    Ok(())
}

/// 12-41 C8 (пакет владельца 30.12, Q9 «Реализовать обёртку»):
/// shape-гейт `smux`-блока ноды — обёртка sing-mux адаптера эталона
/// (`adapter/parser.go:234-248` @ `af0c8cd6`: `mapping["smux"]`
/// декодируется слабым прокси-декодером в `SingMuxOption`
/// `adapter/outbound/singmux.go:23-39`; обёртка ставится ТОЛЬКО при
/// `enabled: true` — `parser.go:240`).
///
/// Формы — паритет слабого декодера (`WeaklyTypedInput: true`,
/// `adapter/parser.go:12`; нулл = НЕ задано — D-66 п.1):
/// - `enabled`/`padding`/`statistic`/`only-tcp` — бул | целое
///   (weak-бул, прецедент C7 `tfo`/`mptcp`);
/// - `protocol` — строка из множества эталона (`mux.NewClient`
///   `sing-mux@v0.3.12 client.go:71-80`: `""`/`h2mux`/`smux`/
///   `yamux`; неизвестное — ОТКАЗ ЗАГРУЗКИ в эталоне → время
///   отказа как эталоне, прецедент Q13/B3). Целые/булы отклонены:
///   эталон строкифицировал бы их в неизвестное имя и отказал;
/// - `max-connections`/`min-streams`/`max-streams` — Go `int` —
///   строгая целая дом-форма (прецедент D12/routing-mark);
/// - `brutal-opts` — вложенный блок {`enabled` weak-бул,
///   `up`/`down` слабые строки}: грамматика скоростей
///   (`utils.StringToBps`) — connect-слой (эталон при провале
///   парсинга ставит 0 бит/с БЕЗ отказа — отклонять на гейте =
///   новая дивергенция).
///
/// HOUSE-ужесточения (задокументированы в CONFIGURATION §3):
/// не-карта `smux` (скаляр/нуль-не-карта) ОТКЛОНЯЕТСЯ (эталон
/// тихо игнорирует — type-assertion `parser.go:234`); неизвестные
/// ключи блока отклоняются (эталонный декодер их игнорирует).
/// Null-запись `smux: null` — НЕ задано (нулевая форма D-66 п.1;
/// эталон: null не карта → без обёртки — паритет поведения).
fn check_smux_option(map: &Map<String, Value>) -> Result<(), Error> {
    const PREFIX: &str = "proxies[].smux";
    const SMUX_PROTOCOLS: &[&str] = &["", "h2mux", "smux", "yamux"];
    const SMUX_FIELDS: &[&str] = &[
        "enabled",
        "protocol",
        "max-connections",
        "min-streams",
        "max-streams",
        "padding",
        "statistic",
        "only-tcp",
        "brutal-opts",
    ];
    match map.get("smux") {
        None | Some(Value::Null) => Ok(()),
        Some(value) => {
            let opts = mapping(value, PREFIX)?;
            for key in opts.keys() {
                if !SMUX_FIELDS.contains(&key.as_str()) {
                    return Err(shape(PREFIX));
                }
            }
            for field in ["enabled", "padding", "statistic", "only-tcp"] {
                weak_bool_field(opts, field, &format!("{PREFIX}.{field}"))?;
            }
            // `protocol`: строка-множество (отказ-время как эталоне —
            // mux.NewClient отклоняет неизвестное при загрузке).
            match opts.get("protocol") {
                None | Some(Value::Null) => {}
                Some(Value::String(value)) => {
                    if !SMUX_PROTOCOLS.contains(&value.as_str()) {
                        return Err(shape(&format!("{PREFIX}.protocol")));
                    }
                }
                Some(_) => return Err(shape(&format!("{PREFIX}.protocol"))),
            }
            for field in ["max-connections", "min-streams", "max-streams"] {
                strict_int_field(opts, field, &format!("{PREFIX}.{field}"))?;
            }
            if let Some(value) = opts.get("brutal-opts").filter(|v| !v.is_null()) {
                let brutal = mapping(value, &format!("{PREFIX}.brutal-opts"))?;
                for key in brutal.keys() {
                    if key != "enabled" && key != "up" && key != "down" {
                        return Err(shape(&format!("{PREFIX}.brutal-opts")));
                    }
                }
                weak_bool_field(brutal, "enabled", &format!("{PREFIX}.brutal-opts.enabled"))?;
                for field in ["up", "down"] {
                    weak_string_field(brutal, field, &format!("{PREFIX}.brutal-opts.{field}"))?;
                }
            }
            Ok(())
        }
    }
}

fn string_list(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    // FlClashX/Mihomo emits explicit `null` for unused list fields
    // (`direct-nameserver: null`, `nameserver-policy: null`, ...); the
    // reference unmarshals null into an empty slice, so the schema must
    // accept it (owner prod config 23.12; CONFIGURATION parity, CFG-01).
    if map.get(field).is_some_and(Value::is_null) {
        return Ok(());
    }
    for value in list(map, field)? {
        // D-66 п.1 (D4, owner 30.12): the reference skips null list
        // elements silently (go-yaml v3 experiment: `[null, "a"]` →
        // `["a"]`; the weak decoder agrees — structure.go:282-286).
        if value.is_null() {
            continue;
        }
        nonempty(value, field)?;
    }
    Ok(())
}

/// Reference CIDR list — the decode-level `[]netip.Prefix` shape
/// (`RawTun.RouteAddress`/`RouteExcludeAddress`/`Inet6Address`/
/// `Inet4/6Route*` — config.go:288/297/299/323-326 @ af0c8cd6): the
/// reference refuses a malformed prefix AT YAML DECODE (netip
/// `TextUnmarshaler` → `ParsePrefix`), so the gate carries the identical
/// netip-exact grammar (`check_ip_prefix` — leading-zero refusal, owner
/// Q13 «грамматика CIDR на гейте (время отказа как эталон)»). The null
/// discipline rides `string_list` (FlClashX emission: explicit null =
/// empty slice — D-66 п.1; null elements skip).
fn cidr_list(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    if map.get(field).is_some_and(Value::is_null) {
        return Ok(());
    }
    for value in list(map, field)? {
        if value.is_null() {
            continue;
        }
        let text = nonempty(value, field)?;
        check_ip_prefix(text, field)?;
    }
    Ok(())
}

/// Reference bare-address list — the `[]netip.Addr` shape
/// (`RawTun.LoopbackAddress` — config.go:295 @ af0c8cd6): every element
/// must parse as a bare IPv4/IPv6 address (NO prefix — a `/` spelling
/// refuses, the `loopback-address` model parity). The address grammar
/// rides the std parsers: v4 leading-zero octets refuse exactly like
/// netip (go1.27.1-confirmed); v6 leading-zero groups are accepted by
/// both. The null discipline rides `string_list`.
fn address_list(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    if map.get(field).is_some_and(Value::is_null) {
        return Ok(());
    }
    for value in list(map, field)? {
        if value.is_null() {
            continue;
        }
        let text = nonempty(value, field)?;
        if text.parse::<IpAddr>().is_err() {
            return Err(shape(field));
        }
    }
    Ok(())
}

/// Windows reserved device names — the reference `isReservedName` base
/// set (go1.27.1 `internal/filepathlite/path_windows.go`: CON/PRN/AUX/
/// NUL, COM1-9/LPT1-9, CONIN$/CONOUT$; case-insensitive; the base cuts
/// at the first `:`/`.` and ignores trailing spaces). Divergences
/// (both documented, house posture fail-closed D-35):
/// - the Go extension probe (`RtlIsDosDeviceName_U` — Win11 accepts
///   "CON.txt", Go's own comment: "Since Windows 11, reserved names
///   with extensions are no longer reserved") is NOT linked, so Aeris
///   is STRICTER: every `BASE.*` spelling refuses;
/// - the exotic Go base spellings (superscript digits, `LPT0`…) stay
///   OUT — the Aeris side is more permissive there (the collision-prone
///   names ride).
fn is_reserved_device_name(part: &str) -> bool {
    let base = part
        .split([':', '.'])
        .next()
        .unwrap_or(part)
        .trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ((upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.len() == 4
        && matches!(upper.as_bytes()[3], b'1'..=b'9'))
}

/// The reference `filepath.IsLocal` parity (B1, срез 12-42, owner Q12 —
/// the `external-ui-name` verdict; go1.27.1
/// `internal/filepathlite/path_windows.go` `isLocal`, experiment-
/// confirmed): non-empty, no leading path separator, no `:` anywhere,
/// no reserved device-name element; a `.`/`..`-bearing path escapes
/// iff a `..` element has no preceding live element (the depth walk is
/// the anchor-free equivalent of the post-`Clean` `..`/`..\` prefix
/// verdict). The extension spellings ride the stricter [`is_reserved_device_name`]
/// verdict (`BASE.*` refuses — fail-closed D-35; the Win11-accepting
/// reference probe is not linked).
fn is_local_path(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    if bytes[0] == b'\\' || bytes[0] == b'/' {
        return false;
    }
    if text.contains(':') {
        return false;
    }
    let mut depth = 0usize;
    for part in text.split(['\\', '/']) {
        match part {
            "." => {}
            ".." => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            part => {
                if is_reserved_device_name(part) {
                    return false;
                }
                depth += 1;
            }
        }
    }
    true
}

/// The `external-ui` verdict — the reference `parseController`
/// config.go:811-814 (`ExternalUI != ""` → `IsSafePath(path)`;
/// constant/path.go:88-105 @ af0c8cd6). A RELATIVE path resolves under
/// the home anchor (`filepath.Join` cleans), so the escape verdict is
/// anchor-free: `..` with no preceding live element refuses (the `Rel`
/// result reads non-local). The cleaned elements carry the reserved
/// verdict (the reference runs `IsLocal` on the `Rel` RESULT — "CON/../a"
/// cleans to "a" and rides). The ABSOLUTE verdict needs the anchor
/// (SafePaths membership — homeDir + `SAFE_PATHS`): Aeris carries no
/// home/anchor concept yet and the key rides no runtime (the inert
/// report — `general_config`); the absolute acceptance at the gate is
/// the documented boundary (the anchor check lands with the
/// external-ui runtime). The reference env bypasses (`SKIP_SAFE_PATH_CHECK`,
/// `features.CMFA`) stay OUT — documented divergence (fail-closed
/// posture, D-35).
fn is_safe_relative_path(text: &str) -> bool {
    // IsLocal on the cleaned result: a colon anywhere refuses (Clean
    // preserves colons).
    if text.contains(':') {
        return false;
    }
    let mut stack: Vec<&str> = Vec::new();
    for part in text.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => {
                if stack.is_empty() {
                    return false;
                }
                stack.pop();
            }
            part => stack.push(part),
        }
    }
    // The cleaned result is relative without a leading separator; an
    // empty stack reads "." (IsLocal true).
    stack.is_empty() || stack.iter().all(|part| !is_reserved_device_name(part))
}

/// The `external-ui` gate check (B1): string shape; the empty string is
/// the reference default (the verdict rides `!= ""` only); relative
/// paths carry the anchor-free escape verdict; absolute paths ride the
/// documented anchor-deferral boundary ([`is_safe_relative_path`]).
fn check_external_ui(map: &Map<String, Value>) -> Result<(), Error> {
    match map.get("external-ui") {
        None | Some(Value::Null) => Ok(()),
        Some(value) => {
            let text = value.as_str().ok_or_else(|| shape("external-ui"))?;
            if text.is_empty() || std::path::Path::new(text).is_absolute() {
                return Ok(());
            }
            if !is_safe_relative_path(text) {
                return Err(shape("external-ui"));
            }
            Ok(())
        }
    }
}

/// The `external-ui-name` gate check (B1): string shape; the verdict
/// rides `!= ""` only ([`is_local_path`] — the reference IsLocal
/// config.go:815-817).
fn check_external_ui_name(map: &Map<String, Value>) -> Result<(), Error> {
    match map.get("external-ui-name") {
        None | Some(Value::Null) => Ok(()),
        Some(value) => {
            let text = value.as_str().ok_or_else(|| shape("external-ui-name"))?;
            if text.is_empty() || is_local_path(text) {
                return Ok(());
            }
            Err(shape("external-ui-name"))
        }
    }
}

/// DNS-section string lists (D-66 п.1, D5 — owner 30.12 «паритет:
/// мягко»): the pinned reference stringifies ANY scalar into a Go
/// string element (go-yaml v3 decode.go String case — experiment:
/// `[8080]` → `["8080"]`), so integer/boolean items are a valid
/// SHAPE; null items skip (D4). The item GRAMMAR stays runtime
/// semantics (endpoint/prefix validation downstream — an integer
/// that stringifies into a malformed endpoint fails there exactly
/// like the reference fails its parse). Float items stringify from
/// the decoded value (a pathological raw-text difference is
/// possible — Go keeps the raw node text). NON-DNS lists keep the
/// string-only shape (the established `skip-domain: [1, 2]`
/// refusal — integers carry no meaning there).
fn dns_string_list(map: &Map<String, Value>, field: &str) -> Result<(), Error> {
    if map.get(field).is_some_and(Value::is_null) {
        return Ok(());
    }
    for value in list(map, field)? {
        match value {
            Value::Null => continue,
            Value::String(text) => {
                if text.trim().is_empty() {
                    return Err(shape(field));
                }
            }
            Value::Number(_) | Value::Bool(_) => {}
            _ => return Err(shape(field)),
        }
    }
    Ok(())
}

/// The stringification of a scalar element (D-66 п.1, D5): mirrors
/// the reference `out.SetString(n.Value)` for list items whose
/// grammar the gate still checks (fallback-filter ipcidr).
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

// Port lists (`port-whitelist`, `sniff.*.ports`) — the reference decode
// is WIDER than the shared `string_list`: go-yaml v3 stringifies ANY
// scalar into a Go string (`[]string`), so integer items are a valid
// SHAPE (the real FlClashX profile emits `- 80`, `- 8080-8880` — the
// 30.12 пред-прогонная находка разбора), and an explicit null decodes as ""
// (skipped by `newIntRangesFromList`). The item GRAMMAR (N / N-M, the
// N>M swap, the empty-item skip) is runtime semantics
// (`NewUnsignedRangesFromList`), exactly like the other lists here.
// Non-port sniffer lists keep the string-only shape (the established
// `skip-domain: [1, 2]` refusal — integers carry no meaning there).
fn port_list_item(value: &Value, path: &str) -> Result<(), Error> {
    match value {
        Value::Null | Value::String(_) | Value::Number(_) | Value::Bool(_) => Ok(()),
        _ => Err(shape(path)),
    }
}

fn check_hosts(root: &Map<String, Value>) -> Result<(), Error> {
    let Some(hosts) = root.get("hosts").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    for (host, value) in mapping(hosts, "hosts")? {
        check_hosts_key(host)?;
        if let Some(values) = value.as_array() {
            if values.is_empty() {
                return Err(shape("hosts[]"));
            }
            for item in values {
                nonempty(item, "hosts[][]")?;
            }
        } else {
            nonempty(value, "hosts[]")?;
        }
    }
    Ok(())
}

/// The hosts-key grammar (D-64 решения владельца 30.12): leading/
/// trailing whitespace, a trailing dot, empty labels (`a..b`) и `*`
/// в средних позициях — отказ (единая дом-политика fail-closed;
/// эталон — warning+skip, config.go:1180-1182). Wildcard-префиксы
/// `*.`/`+.`/`.` валидны (поддержка — D-64 п.1); суффикс после
/// префикса — домен ≥2 меток без пустых меток и без `*`.
fn check_hosts_key(key: &str) -> Result<(), Error> {
    if key.trim().is_empty() {
        return Err(shape("hosts.key"));
    }
    if key != key.trim() || key.ends_with('.') {
        return Err(shape("hosts.key"));
    }
    let suffix = key
        .strip_prefix("*.")
        .or_else(|| key.strip_prefix("+."))
        .or_else(|| key.strip_prefix('.'));
    let rest = match suffix {
        Some(rest) => rest,
        None => {
            // Plain-ключ: пустые метки и `*` отказывают.
            if key.contains('*') || key.split('.').any(|label| label.is_empty()) {
                return Err(shape("hosts.key"));
            }
            return Ok(());
        }
    };
    if rest.is_empty()
        || rest.ends_with('.')
        || rest.contains('*')
        || rest.split('.').count() < 2
        || rest.split('.').any(|label| label.is_empty())
    {
        return Err(shape("hosts.key"));
    }
    Ok(())
}

fn check_nameserver_policy(dns: &Map<String, Value>) -> Result<(), Error> {
    let Some(policy) = dns
        .get("nameserver-policy")
        .filter(|value| !value.is_null())
    else {
        return Ok(());
    };
    for (selector, value) in mapping(policy, "dns.nameserver-policy")? {
        // M-15а (в, срез 14 — решение владельца 31.12 «выровнять по
        // эталону»): ведущий/хвостовой пробел ключа — отказ при загрузке
        // (паритет `ValidAndSplitDomain` domain.go:42-49 — «артефакт
        // копипасты»). Гейт видит СЫРОЙ ключ до D10-сплита, поэтому
        // ловит пробел по краям ключа; пробел внутри запятых субключей
        // ловит маппер (aeris-core `map_nameserver_policy`) пост-сплит —
        // паритет пост-сплит-валидации эталона (config.go:1408).
        if selector.trim().is_empty() || selector != selector.trim() {
            return Err(shape("dns.nameserver-policy.key"));
        }
        if let Some(resolvers) = value.as_array() {
            for resolver in resolvers {
                // D-66 п.1 (D4/D5): null elements skip silently;
                // scalars stringify (the reference `[]string`
                // tolerance — experiment: `[8080]` → `["8080"]`).
                match resolver {
                    Value::Null => continue,
                    Value::String(_) => {
                        nonempty(resolver, "dns.nameserver-policy[][]")?;
                    }
                    Value::Number(_) | Value::Bool(_) => {}
                    _ => return Err(shape("dns.nameserver-policy[][]")),
                }
            }
        } else {
            nonempty(value, "dns.nameserver-policy[]")?;
        }
    }
    Ok(())
}

fn check_fallback_filter(dns: &Map<String, Value>) -> Result<(), Error> {
    let Some(filter) = dns.get("fallback-filter").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let filter = mapping(filter, "dns.fallback-filter")?;
    if filter
        .get("geoip")
        .is_some_and(|value| !value.is_null() && !value.is_boolean())
    {
        return Err(shape("dns.fallback-filter.geoip"));
    }
    if filter
        .get("geoip-code")
        .is_some_and(|value| !value.is_null() && !value.is_string())
    {
        return Err(shape("dns.fallback-filter.geoip-code"));
    }
    let has_fallback = !list(dns, "fallback")?.is_empty();
    for (field, path, item_path) in [
        (
            "ipcidr",
            "dns.fallback-filter.ipcidr",
            "dns.fallback-filter.ipcidr[]",
        ),
        (
            "domain",
            "dns.fallback-filter.domain",
            "dns.fallback-filter.domain[]",
        ),
        (
            "geosite",
            "dns.fallback-filter.geosite",
            "dns.fallback-filter.geosite[]",
        ),
    ] {
        if let Some(values) = filter.get(field).filter(|value| !value.is_null()) {
            for value in sequence(values, path)? {
                // D-66 п.1 (D4/D5): null elements skip; scalars
                // stringify. The GRAMMAR (CIDR) stays unchanged.
                if value.is_null() {
                    continue;
                }
                let text = scalar_text(value).ok_or_else(|| shape(item_path))?;
                if has_fallback && field == "ipcidr" {
                    check_ip_prefix(&text, item_path)?;
                }
            }
        }
    }
    Ok(())
}

fn port(value: &Value, path: &str, allow_zero: bool) -> Result<(), Error> {
    let min = u64::from(!allow_zero);
    if value.as_u64().is_none_or(|n| !(min..=65_535).contains(&n)) {
        return Err(shape(path));
    }
    Ok(())
}

fn check_group_health(group: &Map<String, Value>, kind: &str) -> Result<(), Error> {
    if group.get("url").is_some_and(|value| !value.is_string()) {
        return Err(shape("proxy-groups[].url"));
    }
    for (field, path) in [
        ("interval", "proxy-groups[].interval"),
        ("timeout", "proxy-groups[].timeout"),
    ] {
        if group
            .get(field)
            .is_some_and(|value| value.as_i64().is_none_or(|number| number < 0))
        {
            return Err(shape(path));
        }
    }
    if group.get("lazy").is_some_and(|value| !value.is_boolean()) {
        return Err(shape("proxy-groups[].lazy"));
    }
    if kind == "url-test"
        && group.get("tolerance").is_some_and(|value| {
            value
                .as_u64()
                .is_none_or(|number| u16::try_from(number).is_err())
        })
    {
        return Err(shape("proxy-groups[].tolerance"));
    }
    // Membership shape (срез 12-20; паритет GroupCommonOption
    // parser.go:25-48). The reference decoder is weakly typed (string
    // spellings coerce); Aeris keeps its strict-shape precedent —
    // null reads as absent, the wrong type fails.
    for field in [
        "include-all",
        "include-all-proxies",
        "include-all-providers",
    ] {
        if group
            .get(field)
            .filter(|value| !value.is_null())
            .is_some_and(|value| !value.is_boolean())
        {
            let path: &str = match field {
                "include-all" => "proxy-groups[].include-all",
                "include-all-proxies" => "proxy-groups[].include-all-proxies",
                _ => "proxy-groups[].include-all-providers",
            };
            return Err(shape(path));
        }
    }
    for (field, path) in [
        ("filter", "proxy-groups[].filter"),
        ("exclude-filter", "proxy-groups[].exclude-filter"),
        ("empty-fallback", "proxy-groups[].empty-fallback"),
    ] {
        if group
            .get(field)
            .filter(|value| !value.is_null())
            .is_some_and(|value| !value.is_string())
        {
            return Err(shape(path));
        }
    }
    Ok(())
}

impl ConfigDocument {
    pub fn read(path: &Path) -> Result<Self, Error> {
        let file = File::open(path).map_err(|_| Error::Read)?;
        let mut bytes = Vec::new();
        file.take((MAX_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Read)?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(Error::TooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| Error::Encoding)?;
        Self::parse(text)
    }

    pub fn parse(source: String) -> Result<Self, Error> {
        let Value::Object(parsed) = decode(&source)? else {
            return Err(shape("root"));
        };
        if parsed.is_empty() {
            return Err(shape("root"));
        }
        // The order-recovery walk (D11): same source, same options —
        // after a successful decode a parser failure here is an
        // invariant break, propagated fail-closed.
        let (policy_order, proxy_policy_order) = extract_dns_policy_orders(&source)?;
        Ok(Self {
            source,
            parsed,
            policy_order,
            proxy_policy_order,
        })
    }

    /// Read-only original text, including comments and whitespace.
    pub fn original(&self) -> &str {
        &self.source
    }

    /// The raw decoded root mapping as parsed (12-42 — the inert-key
    /// report `aeris_core::general_config` scans top-level
    /// identities). Performs no validation and applies no defaults —
    /// the section-accessor precedent: the consumer owns the reference
    /// defaults and the diagnostics discipline (the report carries key
    /// identities, never values).
    #[must_use]
    pub fn root_section(&self) -> &Map<String, Value> {
        &self.parsed
    }

    /// The raw `proxies[]` array as parsed, or `None` when absent/not an array.
    ///
    /// This exposes the already-decoded values for downstream connection
    /// mapping; it performs no validation and applies no defaults. Callers must
    /// run [`ConfigDocument::check`] first (which validates each entry via
    /// `protocol::check_proxy`) before treating an entry as connectable.
    pub fn proxies(&self) -> Option<&[Value]> {
        self.parsed
            .get("proxies")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
    }

    /// The raw `tun` mapping as parsed, or `None` when absent, not a map, or
    /// explicitly null (C.7d3). Exposes the already-decoded values for the
    /// TUN wiring layer (aeris-core `tun_command`); it performs no validation
    /// and applies no defaults — the reference defaults are the caller's.
    /// [`ConfigDocument::check`] must run first (it type-checks the TUN
    /// section and rejects a null section outright, so the null read here is
    /// defensive only).
    pub fn tun_section(&self) -> Option<&Map<String, Value>> {
        self.parsed
            .get("tun")
            .filter(|value| !value.is_null())
            .and_then(Value::as_object)
    }

    /// The top-level `ipv6` flag as a bool, or `None` when absent/not a bool
    /// (C.7d3). Reference default when absent: true (`RawConfig.IPv6`).
    /// [`ConfigDocument::check`] must run first (it type-checks the flag).
    pub fn ipv6_enabled(&self) -> Option<bool> {
        self.parsed.get("ipv6").and_then(Value::as_bool)
    }

    /// The top-level `disable-keep-alive` flag as a bool, or `None` when
    /// absent/not a bool (12-43c N1 — решение владельца 30.12 (a)).
    /// Reference default when absent: false (нулевое значение `RawConfig`,
    /// config.go:452); консумпция — aeris-winsock (`TcpKeepAlivePolicy`,
    /// сет 12-43c). [`ConfigDocument::check`] must run first (it
    /// type-checks the flag).
    pub fn disable_keep_alive(&self) -> Option<bool> {
        self.parsed
            .get("disable-keep-alive")
            .and_then(Value::as_bool)
    }

    /// The top-level `keep-alive-idle` в секундах (i64 — эталонный тип
    /// Go `int`, config.go:450), or `None` when absent/not an integer
    /// (12-43c N1). Reference default when absent: 0 — нулевое значение
    /// читается рантайм-дефолтом 15s при применении (Go-семантика
    /// `defaultTCPKeepAliveIdle`); отрицательное — опция пропускается.
    /// [`ConfigDocument::check`] must run first.
    pub fn keep_alive_idle_secs(&self) -> Option<i64> {
        self.parsed.get("keep-alive-idle").and_then(Value::as_i64)
    }

    /// The top-level `keep-alive-interval` в секундах (i64 — эталонный
    /// тип Go `int`, config.go:451), or `None` when absent/not an
    /// integer (12-43c N1). Reference default when absent: 0 — рантайм-
    /// дефолт 15s при применении; отрицательное — опция пропускается.
    /// [`ConfigDocument::check`] must run first.
    pub fn keep_alive_interval_secs(&self) -> Option<i64> {
        self.parsed
            .get("keep-alive-interval")
            .and_then(Value::as_i64)
    }

    /// The top-level `unified-delay` flag as a bool, or `None` when
    /// absent/not a bool (12-43c N2). Reference default when absent:
    /// false (config.go:497). ГРАНИЦА консумпции: точка — вторая тёплая
    /// проба прод-хелс-замера (mihomo `adapter/adapter.go:259-274`),
    /// которая живёт в прод-композиции проб (P3-E — граница
    /// `health_runtime`); в 12-43c ключ гейтнут + аксессорен +
    /// заранее заведён в REPORTED-словарь aeris-core как «провод» под
    /// фичу (решение владельца 31.12 — «заранее как провод»: честная
    /// видимость до появления прод-пробера; консумпция — с
    /// прод-пробером, P-очередь). [`ConfigDocument::check`] must run
    /// first.
    pub fn unified_delay(&self) -> Option<bool> {
        self.parsed.get("unified-delay").and_then(Value::as_bool)
    }

    /// The top-level `tcp-concurrent` flag as a bool, or `None` when
    /// absent/not a bool (12-43c N2 — решение владельца 30.12 (a)).
    /// Reference default when absent: false (config.go:504 — дефолт
    /// ВЫКЛ, горячий путь принят владельцем осознанно); консумпция —
    /// гонка адресов aeris-connect (`race_addrs`, сет 12-43c).
    /// [`ConfigDocument::check`] must run first.
    pub fn tcp_concurrent(&self) -> Option<bool> {
        self.parsed.get("tcp-concurrent").and_then(Value::as_bool)
    }

    /// The top-level `interface-name` как есть, or `None` when absent/
    /// not a string (12-43c F — решение владельца 31.12 N6: КОНСУМПЦИЯ
    /// (дефолт-фолбэк)). Reference default when absent: `""` (нулевое
    /// значение — пустая строка ИЕРТИЧНА: эталонная консумпция проверяет
    /// `!= ""`, `dialer.go:106/163`). Консумпция — aeris-connect
    /// (`DialPolicy::default_interface`: нодный диал без собственного
    /// `interface-name` берёт верхнеуровневый).
    /// [`ConfigDocument::check`] must run first (string-форма).
    pub fn interface_name(&self) -> Option<&str> {
        self.parsed.get("interface-name").and_then(Value::as_str)
    }

    /// The raw `dns` mapping as parsed, or `None` when absent/not a map
    /// (C.7d3). The TUN wiring consumes `dns.fake-ip-range` from it (the
    /// derived IPv4 address rule); values pass through verbatim.
    /// [`ConfigDocument::check`] must run first.
    pub fn dns_section(&self) -> Option<&Map<String, Value>> {
        self.parsed.get("dns").and_then(Value::as_object)
    }

    /// The raw top-level `hosts` mapping as parsed, or `None` when
    /// absent/not a map (11-2a: the DNS config mapper consumes it —
    /// the `dns_section()` precedent; Mihomo keeps `hosts` top-level,
    /// `RawConfig.Hosts`, config.go:461). Performs no validation and
    /// applies no defaults; [`ConfigDocument::check`] must run first
    /// (it validates the section shape: non-empty keys, string or
    /// string-list values).
    pub fn hosts_section(&self) -> Option<&Map<String, Value>> {
        self.parsed.get("hosts").and_then(Value::as_object)
    }

    /// The `dns.nameserver-policy` pairs in DOCUMENT order (D11 —
    /// срез 12-37, решение владельца 30.12): the reference walks an
    /// orderedmap (`nsPolicy.Oldest()/Next()`, config.go:1345-1346);
    /// the sorted serde_json decode loses that order, so a targeted
    /// second pass over the source recovers it at parse time. `None`
    /// when the section is absent, null, or not a mapping — the
    /// structural gate and the mappers own those shape errors (the
    /// sorted decode stays their source). An EMPTY mapping reads as
    /// `Some(&[])` — the section was met.
    pub fn nameserver_policy_pairs(&self) -> Option<&[(String, Value)]> {
        self.policy_order.as_deref()
    }

    /// The `dns.proxy-server-nameserver-policy` pairs in DOCUMENT
    /// order (M-15б-1): the same walk and semantics as
    /// [`Self::nameserver_policy_pairs`] — the reference orderedmap
    /// carries the key (config.go:247-248); `None` when the section
    /// is absent, null, or not a mapping (the structural gate and the
    /// mappers own those shape errors). An EMPTY mapping reads as
    /// `Some(&[])` — the section was met.
    pub fn proxy_server_policy_pairs(&self) -> Option<&[(String, Value)]> {
        self.proxy_policy_order.as_deref()
    }

    /// The raw `kill-switch.mode` spelling, or `None` when the section,
    /// the key, or a non-string value is absent (C.7d3). The empty
    /// spelling is the semantic layer's absent-key convention (the
    /// DEFAULTS default resolves there, not here); [`ConfigDocument::check`]
    /// must run first (it validates the approved value set).
    pub fn kill_switch_mode(&self) -> Option<&str> {
        self.parsed
            .get("kill-switch")
            .and_then(Value::as_object)
            .and_then(|section| section.get("mode"))
            .and_then(Value::as_str)
    }

    /// The raw `zapret` mapping as parsed, or `None` when the section is
    /// absent, not a map, or explicitly null (D-55; the tun/kill-switch
    /// precedent). The ZAPRET-outbound semantic layer (aeris-core
    /// `zapret_outbound`, the 10g bridge) consumes it; it performs no
    /// validation and applies no defaults — the D-55 defaults resolve
    /// there (the semantic layer owns them, not this structural layer).
    /// [`ConfigDocument::check`] must run first (it validates the
    /// section shape: enums, strategy records, list members, timeouts).
    pub fn zapret_section(&self) -> Option<&Map<String, Value>> {
        self.parsed
            .get("zapret")
            .filter(|value| !value.is_null())
            .and_then(Value::as_object)
    }

    /// The raw `proxy-groups[]` array as parsed, or `None` when
    /// absent/not an array (11-1a: the routing adapter consumes it —
    /// the `proxies()` precedent). Performs no validation and applies
    /// no defaults; [`ConfigDocument::check`] must run first in the
    /// production composition (it validates each entry: name/type,
    /// health fields, member references, the dependency graph).
    pub fn proxy_groups(&self) -> Option<&[Value]> {
        self.parsed
            .get("proxy-groups")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
    }

    /// The raw `sub-rules` map (set name → rule lines), or `None` when
    /// absent, not a map, or explicitly null (11-1a: the routing adapter
    /// consumes it — the `rule_providers()` precedent, an explicit null
    /// reads as no sets). Performs no validation and applies no
    /// defaults; [`ConfigDocument::check`] must run first (11-6 moved
    /// the section into the checked set: non-blank set names, lists of
    /// non-blank strings or an explicit null). The adapter keeps its
    /// own fail-closed mapping (the `tun_command` precedent — the two
    /// layers accept the same shapes at the same field paths); the
    /// rule GRAMMAR rides the chain compilation, not this accessor.
    pub fn sub_rules(&self) -> Option<&Map<String, Value>> {
        self.parsed.get("sub-rules").and_then(Value::as_object)
    }

    /// The raw `ntp` mapping as parsed, or `None` when the section is
    /// absent or explicitly null (11-6: the NTP hub consumes it — the
    /// `zapret_section` precedent). Performs no validation and applies
    /// no defaults — the reference defaults resolve in the semantic
    /// layer (aeris-core `ntp_hub`, the tun_command precedent), not
    /// here. [`ConfigDocument::check`] must run first (it validates the
    /// section shape: the pinned `RawNTP` key set).
    pub fn ntp_section(&self) -> Option<&Map<String, Value>> {
        self.parsed
            .get("ntp")
            .filter(|value| !value.is_null())
            .and_then(Value::as_object)
    }

    /// The raw `sniffer` mapping as parsed, or `None` when the section is
    /// absent or explicitly null (стадия 4, срез 12-16-i: семантический
    /// маппер `aeris-core::sniffer_config` его потребляет — прецедент
    /// `ntp_section`/`zapret_section`). Performs no validation and applies
    /// no defaults — элементные грамматики (протоколы, порты/диапазоны,
    /// доменные образцы, CIDR-формы) резолвит семантический слой, а не
    /// этот структурный (линия разделения — проверка формы lib.rs:789-794).
    /// [`ConfigDocument::check`] must run first (it validates the section
    /// shape: the pinned `RawSniffer` key set, 11-6).
    pub fn sniffer_section(&self) -> Option<&Map<String, Value>> {
        self.parsed
            .get("sniffer")
            .filter(|value| !value.is_null())
            .and_then(Value::as_object)
    }

    // -- Lazy reload/geo accessors (stage 8 п.4) ---------------------------
    //
    // These expose already-decoded raw values for the reload/geo integration
    // layer; like [`ConfigDocument::proxies`] they perform no validation and
    // apply no defaults — the consumer owns the reference defaults (see
    // `aeris_reload::GeoSettings` for the geox-url/interval defaults and
    // `aeris_reload::HttpWiring` for the ETag/UA defaults). A missing or
    // wrongly-typed value reads as `None`; reads are strict (no weak typing).

    /// The raw `rule-providers` map (provider name → schema mapping), or
    /// `None` when absent or not a map.
    pub fn rule_providers(&self) -> Option<&Map<String, Value>> {
        self.parsed.get("rule-providers").and_then(Value::as_object)
    }

    /// The raw `proxy-providers` map, or `None` when absent or not a map.
    pub fn proxy_providers(&self) -> Option<&Map<String, Value>> {
        self.parsed
            .get("proxy-providers")
            .and_then(Value::as_object)
    }

    /// The raw `geox-url` map (keys `geoip`/`mmdb`/`asn`/`geosite`), or
    /// `None` when absent or not a map. Values pass through verbatim (no
    /// join/resolve — parity with the reference geox-url handling).
    pub fn geox_url(&self) -> Option<&Map<String, Value>> {
        self.parsed.get("geox-url").and_then(Value::as_object)
    }

    /// `geo-auto-update` as a bool, or `None` when absent/not a bool.
    /// Reference default: false.
    pub fn geo_auto_update(&self) -> Option<bool> {
        self.parsed.get("geo-auto-update").and_then(Value::as_bool)
    }

    /// `geo-update-interval` as an integer, or `None` when absent/not an
    /// integer. Reference default: 24 (hours).
    pub fn geo_update_interval(&self) -> Option<i64> {
        self.parsed
            .get("geo-update-interval")
            .and_then(Value::as_i64)
    }

    /// `etag-support` as a bool, or `None` when absent/not a bool.
    /// Reference default: true.
    pub fn etag_support(&self) -> Option<bool> {
        self.parsed.get("etag-support").and_then(Value::as_bool)
    }

    /// `global-ua` as a string, or `None` when absent/not a string.
    /// Reference default: `clash.meta/<version>`.
    pub fn global_ua(&self) -> Option<&str> {
        self.parsed.get("global-ua").and_then(Value::as_str)
    }

    /// `geodata-mode` as a bool, or `None` when absent/not a bool.
    /// Reference default: false.
    pub fn geodata_mode(&self) -> Option<bool> {
        self.parsed.get("geodata-mode").and_then(Value::as_bool)
    }

    /// `find-process-mode` as the raw spelling, or `None` when absent
    /// (срез 12-26, паритет-фикс D1). Reference default: `strict`
    /// (tunnel.go:65 — `FindProcessStrict`); [`ConfigDocument::check`]
    /// must run first (it validates the approved value set
    /// case-insensitively).
    pub fn find_process_mode(&self) -> Option<&str> {
        self.parsed.get("find-process-mode").and_then(Value::as_str)
    }

    pub fn check(&self) -> Result<CheckReport, Error> {
        self.check_with_user_rules(None)
    }

    pub fn check_with_user_rules(&self, user: Option<&UserRules>) -> Result<CheckReport, Error> {
        let root = &self.parsed;
        let mut report = CheckReport::default();
        // TunnelMode unmarshals case-insensitively in the pinned reference.
        enum_field_ci(root, "mode", &["rule", "global", "direct"])?;
        // LogLevel and FindProcessMode are optional and case-insensitive.
        enum_field_ci(
            root,
            "log-level",
            &["debug", "info", "warning", "error", "silent"],
        )?;
        enum_field_ci(root, "find-process-mode", &["always", "off", "strict"])?;
        for field in ["ipv6", "allow-lan"] {
            bool_field(root, field)?;
        }
        // 12-43c (N1/N2 — решения владельца 30.12): верхнеуровневые
        // рантайм-ключи. Keepalive-семейство: `disable-keep-alive` —
        // бул (консумпция — aeris-winsock `TcpKeepAlivePolicy`);
        // `keep-alive-idle`/`keep-alive-interval` — Go `int`
        // (config.go:450-451): отрицательные НЕСУТ этичны (пробы
        // диала отключаются / опция пропускается — Go-семантика
        // `setKeepAliveIdle/Interval`), поэтому строгая целая форма
        // (прецедент D12/routing-mark: любое i64-целое, флоты/строки
        // отклоняются). `tcp-concurrent` — бул (консумпция — гонка
        // адресов aeris-connect `race_addrs`); `unified-delay` — бул
        // (точка консумпции — прод-композиция проб (P3-E), граница
        // задокументирована в aeris-core `health_runtime`).
        for field in ["disable-keep-alive", "unified-delay", "tcp-concurrent"] {
            bool_field(root, field)?;
        }
        for field in ["keep-alive-idle", "keep-alive-interval"] {
            strict_int_field(root, field, field)?;
        }
        for field in [
            "port",
            "socks-port",
            "mixed-port",
            "redir-port",
            "tproxy-port",
        ] {
            if let Some(value) = root.get(field) {
                port(value, field, true)?;
            }
        }
        // CONFIGURATION section 2 compatible-syntax subset. These are optional
        // in the reference (RawConfig defaults to ""/false/empty), so a present
        // value is type-checked and an absent or null value is not set. Empty
        // strings are allowed for the string fields.
        for field in [
            "external-controller",
            "secret",
            "bind-address",
            "global-ua",
            "interface-name",
            // B1 (срез 12-42): external-ui-url carries NO path validation —
            // the reference only copies it (config.go:821); the type-check
            // parity rides the string shape.
            "external-ui-url",
        ] {
            optional_string_field(root, field)?;
        }
        // B1 (срез 12-42, owner Q12 «проверка пути как у эталона —
        // IsSafePath + IsLocal»): external-ui rides the IsSafePath verdict
        // (config.go:811-814 + constant/path.go:88-105); external-ui-name
        // rides IsLocal (config.go:815-817). The absolute-path anchor
        // verdict stays a documented boundary (no Aeris home/anchor
        // concept — `is_safe_relative_path`).
        check_external_ui(root)?;
        check_external_ui_name(root)?;
        for field in ["geodata-mode", "geo-auto-update"] {
            optional_bool_field(root, field)?;
        }
        for field in ["lan-allowed-ips", "lan-disallowed-ips"] {
            optional_cidr_list_field(root, field)?;
        }
        // B3/TUN-D3 (срез 12-42): skip-auth-prefixes — []netip.Prefix
        // (config.go:417 @ af0c8cd6), decode-level grammar (время отказа
        // как эталоне — Q13); the key carries no Aeris mirror (the inert
        // report — `general_config` — covers it).
        optional_cidr_list_field(root, "skip-auth-prefixes")?;
        optional_string_map_field(root, "geox-url")?;
        if let Some(value) = root.get("tun") {
            let tun = mapping(value, "tun")?;
            // `mips` is emitted by the FlClashX (MIPS variant) reference core
            // (owner prod config 23.12); the reference accepts it, so the
            // schema must not reject it (CONFIGURATION parity, CFG-01).
            // Case-insensitive: the pinned reference lowercases stack values
            // before matching (constant/tun.go `TUNStack.UnmarshalText`
            // resolves through `StackTypeMapping` with lowercased keys), so
            // `stack: System` is valid there and must not be rejected here.
            // `gvisor` stays OUT of the accepted set: D-04 replaces the
            // gvisor/mips lineage with the native RIPS stack.
            enum_field_ci(tun, "stack", &["system", "rips", "mixed", "auto", "mips"])?;
            // tun.congestion-controller: the pinned reference lowercases
            // the value and validates it against the registered mipstack
            // names (sing-tun `NewMipstack`: empty passes, anything
            // else outside AvailableCongestionControls() fails with
            // "invalid TCP congestion control"); the registered set is
            // {cubic, reno, bbr, bbr3} (mipstack congestion_api.go).
            // Aeris accepts the same spellings: `reno` maps to cubic
            // with an explicit diagnostic (owner decision 25.12).
            enum_field_ci(
                tun,
                "congestion-controller",
                &["cubic", "bbr", "bbr3", "reno"],
            )?;
            for field in [
                "enable",
                "auto-route",
                "strict-route",
                "auto-detect-interface",
            ] {
                bool_field(tun, field)?;
            }
            // dns-hijack rides the []string shape (config.go:280 @
            // af0c8cd6 — no CIDR decode grammar).
            string_list(tun, "dns-hijack")?;
            // B3 (срез 12-42, owner Q13 «грамматика CIDR на гейте
            // (время отказа как эталон)»): the decode-level
            // []netip.Prefix keys (config.go:288/297/299/323-326 @
            // af0c8cd6) carry the netip-exact grammar at the gate —
            // `route-exclude-address` MOVES from the plain string shape
            // to the CIDR grammar; the runtime sites carry the identical
            // check (aeris-tun `parse_prefix_bits`, aeris-dns
            // `fakeip::parse_range`, aeris-core `parse_fake_ip_range` —
            // the two layers never disagree).
            cidr_list(tun, "route-address")?;
            cidr_list(tun, "route-exclude-address")?;
            cidr_list(tun, "inet6-address")?;
            cidr_list(tun, "inet4-route-address")?;
            cidr_list(tun, "inet4-route-exclude-address")?;
            cidr_list(tun, "inet6-route-address")?;
            cidr_list(tun, "inet6-route-exclude-address")?;
            // []netip.Addr shape (config.go:295) — bare addresses, no
            // prefix (the model parity: `loopback-address` holds
            // addresses, the `/` spelling refuses).
            address_list(tun, "loopback-address")?;
            // tun.route-exclude-action: the Aeris exclusion-action
            // extension (11-3c — D-58), the set {drop, direct,
            // pipeline}, matched case-insensitively (the house
            // stack/congestion grammar shape). An absent key resolves
            // to the DEFAULTS default `drop` in the semantic layer
            // (aeris-tun `RouteExcludeAction::parse`); the unknown
            // spelling fails closed here AND in the semantic layer
            // (the kill-switch precedent — the two layers never
            // disagree; the value never renders — D-35).
            enum_field_ci(tun, "route-exclude-action", &["drop", "direct", "pipeline"])?;
        }
        // kill-switch: Aeris-specific policy section (ARCHITECTURE §5;
        // the C.5b contract fixed 25.12 — the exact value set is
        // pinned in YAML before the code). Top-level `kill-switch.mode`
        // with the set {off, proxy-only, strict, persistent}, matched
        // case-insensitively (the house stack/congestion grammar shape).
        // An absent key resolves to the DEFAULTS default `proxy-only`
        // in the semantic layer (aeris-tun `KillSwitchMode::parse`);
        // a null section is treated as not set (the Aeris `profile`
        // precedent). Unknown spellings fail closed here AND in the
        // semantic layer — they never silently select a weaker mode.
        if let Some(value) = root.get("kill-switch").filter(|v| !v.is_null()) {
            let kill_switch = mapping(value, "kill-switch")?;
            enum_field_ci(
                kill_switch,
                "mode",
                &["off", "proxy-only", "strict", "persistent"],
            )?;
        }
        // zapret: the Aeris-specific ZAPRET-outbound section
        // (CONFIGURATION §7; the D-31 outbound form; D-55 closes
        // TBD №3). The kill-switch precedent: an absent or null
        // section is not set — the semantic-layer defaults land in
        // the core bridge (10g-2), NOT here (this is structural
        // validation only). Enums match case-insensitively (the
        // house grammar shape); unknown spellings fail closed
        // (D-35). Diagnostics carry field paths only.
        if let Some(value) = root.get("zapret").filter(|v| !v.is_null()) {
            let zapret = mapping(value, "zapret")?;
            enum_field_ci(zapret, "mode", &["direct-only", "list-based"])?;
            enum_field_ci(zapret, "strategy-mode", &["strict-split", "full-bypass"])?;
            optional_bool_field(zapret, "standalone")?;
            // cadence-minutes (AUD-T5-13 — D-75): the optional
            // non-negative integer (the watchdog-cycle cadence; the
            // parity default 15 + the 5..=120 clamp ride the
            // SEMANTIC layer — the structural layer type-checks
            // only, the ctrack-timeouts precedent).
            if let Some(value) = zapret.get("cadence-minutes").filter(|v| !v.is_null())
                && value.as_u64().is_none()
            {
                return Err(shape("zapret.cadence-minutes"));
            }
            // strategies: a list of records {id*, source?, args?} —
            // the declarative token surface of D-31 (BAT-стратегии
            // как декларативные наборы). Token grammar validation
            // lands with the engine build (runtime 10g-2); the
            // structural layer checks shapes only (the rules
            // precedent).
            if let Some(strategies) = zapret.get("strategies").filter(|v| !v.is_null()) {
                for item in sequence(strategies, "zapret.strategies")? {
                    let strategy = mapping(item, "zapret.strategies")?;
                    required(strategy, "id", "zapret.strategies.id")?;
                    optional_string_field(strategy, "source")?;
                    if let Some(args) = strategy.get("args").filter(|v| !v.is_null()) {
                        for arg in sequence(args, "zapret.strategies.args")? {
                            nonempty(arg, "zapret.strategies.args")?;
                        }
                    }
                }
            }
            // lists: include/exclude/auto — string references to
            // sources (the 10b sources model: file/inline, Origin
            // provenance — runtime layer); the exclusions-first
            // ordering (DPI-03) is runtime.
            if let Some(lists) = zapret.get("lists").filter(|v| !v.is_null()) {
                let lists = mapping(lists, "zapret.lists")?;
                for field in ["include", "exclude", "auto"] {
                    string_list(lists, field)?;
                }
            }
            // engine: the §7 timeout surface. ctrack-timeouts parity
            // with the engine `--ctrack-timeouts` defaults
            // (60/300/60/60 — semantic layer); non-negative u32
            // integers (the proxy-groups interval/timeout and
            // tolerance precedents).
            if let Some(engine) = zapret.get("engine").filter(|v| !v.is_null()) {
                let engine = mapping(engine, "zapret.engine")?;
                if let Some(timeouts) = engine.get("ctrack-timeouts").filter(|v| !v.is_null()) {
                    let timeouts = mapping(timeouts, "zapret.engine.ctrack-timeouts")?;
                    for (field, path) in [
                        ("syn", "zapret.engine.ctrack-timeouts.syn"),
                        ("est", "zapret.engine.ctrack-timeouts.est"),
                        ("fin", "zapret.engine.ctrack-timeouts.fin"),
                        ("udp", "zapret.engine.ctrack-timeouts.udp"),
                    ] {
                        if timeouts.get(field).is_some_and(|value| {
                            value.as_u64().is_none_or(|n| u32::try_from(n).is_err())
                        }) {
                            return Err(shape(path));
                        }
                    }
                }
            }
        }
        // sniffer: the pinned Mihomo `RawSniffer`/`RawSniffingConfig`
        // mirror (CFG-01, 11-6; 0455d0d2 config/config.go). House
        // section grammar (the tun/dns/zapret precedent): unknown keys
        // inside the section are NOT rejected — only the pinned key
        // set is type-checked. The runtime application is the stage-12
        // sniffer boundary (D-38; PARITY §Sniffer), so no runtime hub
        // rides here.
        if let Some(value) = root.get("sniffer").filter(|v| !v.is_null()) {
            let sniffer = mapping(value, "sniffer")?;
            for field in [
                "enable",
                "override-destination",
                "force-dns-mapping",
                "parse-pure-ip",
            ] {
                bool_field(sniffer, field)?;
            }
            // String lists. The item grammars (sniffing protocol names,
            // port ranges, domains, and the `geoip:`/`rule-set:` forms
            // of the skip addresses — the reference parseDomain /
            // parseIPCIDR / NewUnsignedRangesFromList) are RUNTIME
            // semantics; the structural layer checks shapes only (the
            // tun.dns-hijack precedent).
            for field in [
                "sniffing",
                "force-domain",
                "skip-domain",
                "skip-src-address",
                "skip-dst-address",
            ] {
                string_list(sniffer, field)?;
            }
            // `port-whitelist` — порт-список: скаляр-строкификация
            // (`port_list_item`, паритет go-yaml v3 `[]string`).
            if let Some(value) = sniffer.get("port-whitelist").filter(|v| !v.is_null()) {
                for item in sequence(value, "port-whitelist")? {
                    port_list_item(item, "port-whitelist")?;
                }
            }
            // sniff: protocol name → per-protocol config
            // (RawSniffingConfig). The reference rejects an unknown
            // protocol name (parseSniffer: "not find the sniffer[..]");
            // the pinned set is constant/sniffer `List` {TLS, HTTP,
            // QUIC}, matched case-insensitively (the reference
            // uppercases the key before matching). Inside a record the
            // house grammar holds (unknown keys not rejected);
            // `override-destination` is a `*bool` — an explicit null
            // reads as "inherit the global value" (the reference
            // falls back to the section-level value).
            if let Some(sniff) = sniffer.get("sniff").filter(|v| !v.is_null()) {
                let sniff = mapping(sniff, "sniffer.sniff")?;
                for (protocol, config) in sniff {
                    if !["tls", "http", "quic"]
                        .iter()
                        .any(|known| protocol.eq_ignore_ascii_case(known))
                    {
                        return Err(shape("sniffer.sniff"));
                    }
                    // D-65 п.4 (решение владельца 30.12): явный null —
                    // zero-value запись (протокол ПРИНЯТ: пустые поля
                    // наследуют секционные значения) — паритет декодера
                    // эталона (null в структурное поле → пустой конфиг).
                    if config.is_null() {
                        continue;
                    }
                    let config = mapping(config, "sniffer.sniff")?;
                    // Explicit qualified paths (the check_fallback_filter
                    // precedent — the `string_list` helper would key and
                    // report on the same bare field name).
                    if let Some(ports) = config.get("ports").filter(|v| !v.is_null()) {
                        for item in sequence(ports, "sniffer.sniff.ports")? {
                            port_list_item(item, "sniffer.sniff.ports")?;
                        }
                    }
                    match config.get("override-destination") {
                        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
                        Some(_) => {
                            return Err(shape("sniffer.sniff.override-destination"));
                        }
                    }
                }
            }
        }
        // sub-rules: the set name → rule lines map (CFG-01, 11-6; the
        // pinned `RawConfig.SubRules map[string][]string`). The
        // structural layer checks the section SHAPE — the same
        // contract the 11-1a adapter mapping already owned
        // (`build_sub_rules` parity: same acceptance, same field
        // paths): non-blank set names; values are lists of non-blank
        // strings or an explicit null (reads as an empty set — the
        // FlClashX emission parity). The rule GRAMMAR (SUB-RULE
        // references, set cycles) rides the chain compilation
        // (`RuleChain::compile_with_geo`), not this gate. 12-39 C17:
        // the collected map also feeds the recursive RULE-SET provider
        // validation below (the reference parses EVERY declared set —
        // parseSubRules, config.go:1037-1059).
        let mut sub_rules: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        if let Some(value) = root.get("sub-rules").filter(|v| !v.is_null()) {
            let section = mapping(value, "sub-rules")?;
            for (name, lines) in section {
                if name.trim().is_empty() {
                    return Err(shape("sub-rules.key"));
                }
                if lines.is_null() {
                    continue;
                }
                let mut collected = Vec::new();
                for line in sequence(lines, "sub-rules[][]")? {
                    collected.push(nonempty(line, "sub-rules[][]")?);
                }
                // Owned keys: the recursion compares against rule
                // texts whose borrow lifetime is independent (user
                // rules vs. the parsed document).
                sub_rules.insert(name.to_owned(), collected);
            }
        }
        // ntp: the pinned Mihomo `RawNTP` mirror (CFG-01, 11-6;
        // config/config.go). Reference defaults (DefaultRawConfig):
        // enable false, server "time.apple.com", port 123, interval 30
        // (minutes); an absent or null section is not set (the
        // profile precedent) — the defaults resolve in the semantic
        // layer (aeris-core `ntp_hub`), NOT here. Null-field policy
        // follows the two house precedents: the BOOL flags take the
        // tun/dns `bool_field` treatment (a present null fails closed
        // — fail-closed beats a guessed default), while the optional
        // string/port/interval values treat null as not set (the
        // `optional_string_field` precedent). `dialer-proxy` and
        // `write-to-system` are checked here and deferred at runtime
        // (the aeris-ntp documented divergences; D-45 parse+store).
        if let Some(value) = root.get("ntp").filter(|v| !v.is_null()) {
            let ntp = mapping(value, "ntp")?;
            for field in ["enable", "write-to-system"] {
                bool_field(ntp, field)?;
            }
            optional_string_field(ntp, "server")?;
            optional_string_field(ntp, "dialer-proxy")?;
            if let Some(value) = ntp.get("port").filter(|v| !v.is_null()) {
                port(value, "ntp.port", false)?;
            }
            // interval: minutes; a non-negative integer (the
            // proxy-groups interval precedent); 0 disables the service
            // (the spawn guard — parity `ReCreateNTPService`).
            if let Some(value) = ntp.get("interval").filter(|v| !v.is_null())
                && value.as_i64().is_none_or(|minutes| minutes < 0)
            {
                return Err(shape("ntp.interval"));
            }
        }
        // D-66 п.1 (D2, owner 30.12 «паритет: мягко»): an explicit
        // `dns:` null reads as NOT SET — the reference keeps the
        // RawDnsConfig defaults (a struct-kind field with null data
        // is a no-op in both decoders: go-yaml v3 + structure.go:54-59;
        // experiment-confirmed).
        if let Some(value) = root.get("dns").filter(|v| !v.is_null()) {
            let dns = mapping(value, "dns")?;
            // DNSMode unmarshals case-insensitively; the pinned reference
            // accepts normal/fake-ip/redir-host (there is no "hybrid").
            enum_field_ci(dns, "enhanced-mode", &["normal", "fake-ip", "redir-host"])?;
            enum_field_ci(
                dns,
                "fake-ip-filter-mode",
                &["blacklist", "whitelist", "rule"],
            )?;
            // Mihomo v1.19.35 (af0c8cd6) added RawDNS.FakeIPDisableMapping,
            // a plain bool: an absent value means false, so only a present
            // non-null value is type-checked.
            optional_bool_field(dns, "fake-ip-disable-mapping")?;
            // use-hosts / use-system-hosts: reference defaults are true and
            // an absent key keeps the default, so only a present non-null
            // value is type-checked (same optional-bool precedent).
            optional_bool_field(dns, "use-hosts")?;
            optional_bool_field(dns, "use-system-hosts")?;
            // dnssec: an Aeris extension, NOT part of the pinned Mihomo
            // RawDNS key set (mihomo delegates DNSSEC validation upstream and
            // has no toggle). CONFIGURATION.md lists "DNSSEC optional" as a
            // required schema element, so the key is accepted here as an
            // opt-in bool (absent = false); the mihomo parity fixture stays
            // reference-pure (D-50).
            optional_bool_field(dns, "dnssec")?;
            for field in ["enable", "ipv6", "respect-rules"] {
                bool_field(dns, field)?;
            }
            for field in [
                "nameserver",
                "default-nameserver",
                "proxy-server-nameserver",
                "direct-nameserver",
                "fallback",
                "fake-ip-filter",
            ] {
                // D-66 п.1 (D5): DNS lists take scalar elements
                // (stringification parity) — dns_string_list.
                dns_string_list(dns, field)?;
            }
            // fake-ip-range/range6 (D15 CORRECTION; B3 revisit 12-42):
            // the reference parses BOTH prefixes UNCONDITIONALLY
            // (config.go:1491-1509 — `if cfg.FakeIPRange != ""`, no mode
            // gate), so the gate carries the refusal-timing parity
            // (owner Q13 «время отказа как эталон»): the grammar check
            // rides the key presence, NOT the fake-ip mode (the earlier
            // mode-gated check was the Aeris configured-feature
            // discipline — corrected here). An empty string is the
            // reference default and is allowed. The prefix grammar is
            // netip-exact (owner Q13 — leading zeros refuse; the
            // runtime sites carry the identical check — aeris-dns
            // `fakeip::parse_range`, aeris-core `parse_fake_ip_range`;
            // the family verdict stays runtime — `BadFakeIpRange` for a
            // v6 spelling in `fake-ip-range`).
            for field in ["fake-ip-range", "fake-ip-range6"] {
                if let Some(value) = dns.get(field).filter(|v| !v.is_null()) {
                    if value.is_string() {
                        if let Some(text) = value.as_str().filter(|s| !s.trim().is_empty()) {
                            check_ip_prefix(text, field)?;
                        }
                    } else {
                        return Err(shape(field));
                    }
                }
            }
            check_nameserver_policy(dns)?;
            check_fallback_filter(dns)?;
            // D12 (D-66 п.5, владелец 30.12 Q5, срез 12-38): the nine
            // deferred RawDNS keys (no RawDnsConfig slot — the visible
            // KeyDeferred warnings stay) are TYPE-CHECKED here, parity
            // with the reference decoder, which type-checks every
            // RawDNS field (config.go:222-251): a junk shape refuses
            // at load in both cores instead of riding silently. Null
            // reads as NOT SET (D-66 п.1). Application stays deferred
            // (Q5 — the interpretation is REPORTED in the slice record).
            for field in [
                "prefer-h3",
                "fallback-lazy-query",
                "direct-nameserver-follow-policy",
            ] {
                optional_bool_field(dns, field)?;
            }
            for field in ["listen", "cache-algorithm"] {
                optional_string_field(dns, field)?;
            }
            // ipv6-timeout: the reference type is `uint` (config.go:226;
            // 64-bit on the supported platforms) — any non-negative
            // integer decodes, including the (i64::MAX, u64::MAX] range
            // where `as_i64` is None; floats/strings/negatives refuse.
            if dns.get("ipv6-timeout").is_some_and(|value| {
                !value.is_null()
                    && value.as_i64().is_none_or(|number| number < 0)
                    && value.as_u64().is_none()
            }) {
                return Err(shape("ipv6-timeout"));
            }
            // listen-routing-mark / cache-max-size: the reference type
            // is `int` — any integer decodes (negatives included).
            for field in ["listen-routing-mark", "cache-max-size"] {
                if dns
                    .get(field)
                    .is_some_and(|value| !value.is_null() && value.as_i64().is_none())
                {
                    return Err(shape(field));
                }
            }
            // proxy-server-nameserver-policy: the reference type is
            // `*orderedmap.OrderedMap[string, any]` — a present value
            // must be a mapping; the values are `any` (no value check).
            if dns
                .get("proxy-server-nameserver-policy")
                .is_some_and(|value| !value.is_null() && !value.is_object())
            {
                return Err(shape("proxy-server-nameserver-policy"));
            }
        }
        check_hosts(root)?;
        // RawProfile: store-selected and store-fake-ip are optional booleans.
        // The pinned go-yaml v3 accepts YAML 1.1 spellings too (decode.go:683-693
        // converts yes/on/y/n/off into bool); Aeris `strict_booleans` is a
        // DELIBERATE stricter divergence (12-28, owner decision — the
        // reference-accepting spellings refuse here). Null reads as not set
        // (D-66 п.1). A null profile is not set.
        if let Some(value) = root.get("profile").filter(|v| !v.is_null()) {
            let profile = mapping(value, "profile")?;
            for field in ["store-selected", "store-fake-ip"] {
                optional_bool_field(profile, field)?;
            }
        }
        // 12-39 C14 (owner Q6 «Отклонить все три»): `default` is the
        // reserved proxy-provider name (adapter/provider/provider.go:28
        // ReservedName; the refusal rides config/config.go:937-939).
        // The reference checks ONLY proxy-providers — rule-providers
        // keep their names unchecked (parity of the check area).
        let providers = provider_names(root, "proxy-providers", true)?;
        let rule_providers = provider_names(root, "rule-providers", false)?;
        let mut graph = BTreeMap::<&str, Vec<&str>>::new();
        for proxy in list(root, "proxies")? {
            let p = mapping(proxy, "proxies[]")?;
            let name = required(p, "name", "proxies[].name")?;
            let kind = required(p, "type", "proxies[].type")?;
            if !PROTOCOLS.contains(&kind) {
                return Err(shape("proxies[].type"));
            }
            // 12-39 C3 (owner Q7 «Ослабить по типам»): the server/port
            // requirements follow the reference per-kind shapes.
            // hysteria2 carries a port RANGE (`ports`, string) instead
            // of the scalar port (hysteria2.go:240-268 — Port==0 without
            // ports is invalid); wireguard carries the address through
            // peers[] (the single-peer connect form resolves from the
            // entry, wireguard.go:378-385). vless and the remaining
            // kinds stay strict (the reference fields carry no
            // omitempty; the download-settings pointer overrides are
            // already null-tolerant in `protocol.rs`).
            let has_peers =
                kind == "wireguard" && p.get("peers").is_some_and(|value| !value.is_null());
            if kind == "hysteria2" {
                required(p, "server", "proxies[].server")?;
                let has_ports = p.get("ports").is_some_and(|value| !value.is_null());
                if has_ports && !p.get("ports").is_some_and(|value| value.is_string()) {
                    // The reference types `ports` as a Go string (the
                    // range grammar validates at the connect layer,
                    // aeris-connect hysteria2); the strict shape is the
                    // house fail-closed pattern (documented divergence).
                    return Err(shape("proxies[].ports"));
                }
                match p.get("port").filter(|value| !value.is_null()) {
                    // Port==0 rides ONLY together with a range
                    // (hysteria2.go:240-268).
                    Some(value) => port(value, "proxies[].port", has_ports)?,
                    None if has_ports => {}
                    None => return Err(shape("proxies[].port")),
                }
            } else if has_peers {
                // wireguard с peers[]: адрес несут записи пиров —
                // верхний server/port не обязательны (коннект-слой
                // резолвит пировый адрес из единственной записи).
            } else {
                required(p, "server", "proxies[].server")?;
                port(
                    p.get("port").ok_or_else(|| shape("proxies[].port"))?,
                    "proxies[].port",
                    false,
                )?;
            }
            protocol::check_proxy(p, kind)?;
            // 12-40c C7 часть 1 (пакет владельца 30.12): the five
            // BasicOption keys (base.go:193-207) ride the reference weak
            // proxy decoder shapes (adapter/parser.go:12 —
            // `WeaklyTypedInput: true`; per-key weak/strict semantics —
            // the helper docs above). Null reads as NOT SET (D-66 п.1).
            // Consumption: ip-version rides resolve_server (12-40c),
            // interface-name rides the TCP dial sites via the
            // connect_node_stream helper (12-40c); tfo rides the lazy
            // early-data wrapper (12-40d); routing-mark and mptcp carry honest
            // warnings / no-op (aeris-core node composition).
            weak_bool_field(p, "tfo", "proxies[].tfo")?;
            weak_bool_field(p, "mptcp", "proxies[].mptcp")?;
            weak_string_field(p, "interface-name", "proxies[].interface-name")?;
            weak_string_field(p, "ip-version", "proxies[].ip-version")?;
            strict_int_field(p, "routing-mark", "proxies[].routing-mark")?;
            // 12-41 C8 (Q9 «Реализовать обёртку»): `smux`-блок —
            // обёртка sing-mux адаптера (паритет parser.go:234-248);
            // консумпция — aeris-singmux (слои 12-41b/c).
            check_smux_option(p)?;
            let mut edges = Vec::new();
            if let Some(dialer) = p.get("dialer-proxy") {
                edges.push(nonempty(dialer, "proxies[].dialer-proxy")?);
            }
            if name == GLOBAL_GROUP_NAME {
                return Err(Error::DuplicateName);
            }
            add_node(&mut graph, name, edges)?;
        }
        let mut group_references_global = false;
        for group in list(root, "proxy-groups")? {
            let g = mapping(group, "proxy-groups[]")?;
            let name = required(g, "name", "proxy-groups[].name")?;
            let kind = required(g, "type", "proxy-groups[].type")?;
            if !GROUP_TYPES.contains(&kind) {
                return Err(shape("proxy-groups[].type"));
            }
            check_group_health(g, kind)?;
            // 12-39 C23a (owner Q6 «Отклонить все три»): the GROUP-level
            // `dialer-proxy` is refused at the gate. The pinned
            // reference only logs the key (outboundgroup/parser.go:68-70
            // — the value is ignored, no error returned); the owner
            // decision is stricter than the reference. The cascade
            // dialer-proxy stays a PROXY-level field (base.go:193-207).
            if g.contains_key("dialer-proxy") {
                return Err(shape("proxy-groups[].dialer-proxy"));
            }
            let mut edges = Vec::new();
            for member in list(g, "proxies")? {
                let member = nonempty(member, "proxy-groups[].proxies[]")?;
                group_references_global |= member == GLOBAL_GROUP_NAME;
                edges.push(member);
            }
            for provider in list(g, "use")? {
                let name = nonempty(provider, "proxy-groups[].use[]")?;
                if !providers.contains(name) {
                    return Err(Error::Reference("proxy-groups[].use[]".to_owned()));
                }
            }
            add_node(&mut graph, name, edges)?;
        }
        // The implicit GLOBAL group is created after other groups resolve their members.
        if group_references_global && !graph.contains_key(GLOBAL_GROUP_NAME) {
            return Err(Error::Reference("proxy-groups[].proxies[]".to_owned()));
        }
        check_graph(&graph)?;
        // 12-39 C17 (owner Q11 «Ошибка загрузки»): the reference parses
        // EVERY declared sub-rule set up front (parseSubRules,
        // config.go:1037-1059) — a nested RULE-SET with a missing
        // provider is a LOAD ERROR even for an unreferenced set. The
        // gate mirrors that with the recursive provider-name scan.
        for lines in sub_rules.values() {
            for line in lines {
                check_nested_rule_sets(line, &rule_providers, &sub_rules, &mut Vec::new())?;
            }
        }
        let mut matched = false;
        if let Some(user) = user {
            for rule in user.enabled_texts() {
                if matched {
                    report.user_rules_after_match += 1;
                }
                check_rule(
                    rule,
                    &graph,
                    &rule_providers,
                    &sub_rules,
                    &mut report,
                    &mut matched,
                )?;
            }
        }
        for rule in list(root, "rules")? {
            let rule = nonempty(rule, "rules[]")?;
            if matched {
                report.rules_after_match += 1;
            }
            check_rule(
                rule,
                &graph,
                &rule_providers,
                &sub_rules,
                &mut report,
                &mut matched,
            )?;
        }
        const CHECKED: &[&str] = &[
            "mode",
            "ipv6",
            "allow-lan",
            "log-level",
            "find-process-mode",
            // M-01 (решение владельца 31.12): пять рантайм-ключей
            // 12-43c (валидация выше — булы/строгое целое) реально
            // гейтнуты и должны считаться проверенными; ранее их
            // отсутствие в CHECKED завышало счётчик
            // `unchecked_top_level_fields`.
            "disable-keep-alive",
            "unified-delay",
            "tcp-concurrent",
            "keep-alive-idle",
            "keep-alive-interval",
            "port",
            "socks-port",
            "mixed-port",
            "redir-port",
            "tproxy-port",
            "external-controller",
            "external-ui",
            "external-ui-name",
            "external-ui-url",
            "secret",
            "bind-address",
            "global-ua",
            "interface-name",
            "geodata-mode",
            "geo-auto-update",
            "lan-allowed-ips",
            "lan-disallowed-ips",
            // B3/TUN-D3 (срез 12-42): the decode-level CIDR grammar
            // rides the gate (Q13 — время отказа как эталоне).
            "skip-auth-prefixes",
            "geox-url",
            "profile",
            "tun",
            "kill-switch",
            "zapret",
            "dns",
            "hosts",
            "proxies",
            "proxy-groups",
            "proxy-providers",
            "rule-providers",
            "rules",
            // 11-6 (CFG-01): the structural forms landed — the report
            // must not count them as unchecked anymore. `tunnels`,
            // `listeners` and `experimental` stay OUT deliberately
            // (D-34-монитор: their shapes were not verified against
            // the pinned sources; they ride a later slice, the
            // lan-controller fixture comment is the precedent).
            // D-70 (границы владельца, M-23): `tls`, `tuic-server`,
            // `iptables`, `clash-for-android` (отложенный
            // серверный/платформенный режим) и легаси `ss-config`/
            // `vmess-config` — ВНЕ CHECKED намеренно (честный
            // unchecked-счётчик); `geodata-loader` — граница, не
            // нужно (стратегий у Aeris нет).
            "sniffer",
            "sub-rules",
            "ntp",
        ];
        report.unchecked_top_level_fields = root
            .keys()
            .filter(|k| !CHECKED.contains(&k.as_str()))
            .count();
        Ok(report)
    }

    /// Previews enabled user rules followed by provider rules, without applying routing.
    pub fn preview_rules<'a>(&'a self, user: &'a UserRules) -> impl Iterator<Item = &'a str> {
        user.enabled_texts().chain(
            self.parsed
                .get("rules")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
    }
}

fn check_rule(
    rule: &str,
    graph: &BTreeMap<&str, Vec<&str>>,
    rule_providers: &BTreeSet<&str>,
    sub_rules: &BTreeMap<String, Vec<&str>>,
    report: &mut CheckReport,
    matched: &mut bool,
) -> Result<(), Error> {
    let mut parts = rule.split(',').map(|part| part.trim_matches(' '));
    let kind = parts.next().unwrap_or_default().to_ascii_uppercase();
    match kind.as_str() {
        "MATCH" => {
            let target = parts.next().ok_or_else(|| shape("rules[].MATCH"))?;
            if target.is_empty() {
                return Err(shape("rules[].MATCH"));
            }
            // Reference parity (срез 12-27, C15; base.go:52-55): MATCH
            // consumes the target and silently ignores any trailing parts.
            // The Aeris routing layer already drops them, so the gate must
            // not be stricter than BOTH the reference and its own router.
            check_target(graph, target)?;
            *matched = true;
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "GEOIP"
        | "GEOSITE" | "IP-ASN" | "PROCESS-NAME" | "PROCESS-PATH" | "RULE-SET" | "NETWORK"
        | "DST-PORT" => {
            let matcher = parts.next().ok_or_else(|| shape("rules[]"))?;
            let target = parts.next().ok_or_else(|| shape("rules[]"))?;
            if matcher.is_empty() || target.is_empty() {
                return Err(shape("rules[]"));
            }
            if matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6") {
                check_ip_prefix(matcher, "rules[].IP-CIDR")?;
            }
            let accepts_ip_options = matches!(
                kind.as_str(),
                "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN" | "RULE-SET"
            );
            for option in parts {
                if !accepts_ip_options || !matches!(option, "no-resolve" | "src") {
                    return Err(shape("rules[].options"));
                }
            }
            if kind == "RULE-SET" && !rule_providers.contains(matcher) {
                return Err(Error::Reference("rules[].RULE-SET".to_owned()));
            }
            check_target(graph, target)?;
        }
        // 12-39 C17 (owner Q11 «Ошибка загрузки»): the logic wrapper
        // and SUB-RULE lines carry nested rules — their RULE-SET
        // provider names validate RECURSIVELY (the reference collects
        // ProviderNames() through the logic tree, rules/logic/logic.go:252-257;
        // the refusal is a load error, config/config.go:1123-1127).
        // The rule grammar itself still rides the chain compilation
        // (aeris-routing); the gate extracts provider names only —
        // the report counter keeps its meaning.
        "AND" | "OR" | "NOT" | "SUB-RULE" => {
            check_nested_rule_sets(rule, rule_providers, sub_rules, &mut Vec::new())?;
            report.unchecked_rule_matchers += 1;
        }
        _ => report.unchecked_rule_matchers += 1,
    }
    Ok(())
}

/// 12-39 C17: recursive RULE-SET provider-name extraction for nested
/// rules. Parentheses are token boundaries; a `RULE-SET` token counts
/// as a reference only when preceded by a boundary (empty token, the
/// payload start, or a logic keyword) — a domain string accidentally
/// equal to `RULE-SET` must not false-positive. SUB-RULE targets
/// recurse into DECLARED sets only (the grammar, set existence and
/// cycles stay with the chain compilation — the gate adds no refusal
/// class beyond the owner decision); [`visited`] bounds the recursion.
fn check_nested_rule_sets(
    rule: &str,
    rule_providers: &BTreeSet<&str>,
    sub_rules: &BTreeMap<String, Vec<&str>>,
    visited: &mut Vec<String>,
) -> Result<(), Error> {
    let head = rule
        .split(',')
        .next()
        .unwrap_or_default()
        .trim_matches(' ')
        .to_ascii_uppercase();
    if head == "SUB-RULE" {
        // The target (set name) is the LAST part (the aeris-routing
        // parity: logic and sub-rule targets ride the tail).
        if let Some((_, set)) = rule.rsplit_once(',') {
            let set = set.trim_matches(' ');
            if !set.is_empty()
                && !visited.iter().any(|seen| seen == set)
                && let Some(lines) = sub_rules.get(set)
            {
                visited.push(set.to_owned());
                for line in lines {
                    check_nested_rule_sets(line, rule_providers, sub_rules, visited)?;
                }
                visited.pop();
            }
        }
    }
    // The payload is everything before the LAST comma; parentheses
    // become token boundaries.
    let payload = rule.rsplit_once(',').map_or(rule, |(payload, _)| payload);
    let flattened = payload.replace(['(', ')'], ",");
    let tokens: Vec<&str> = flattened
        .split(',')
        .map(|token| token.trim_matches(' '))
        .collect();
    for (index, token) in tokens.iter().enumerate() {
        if !token.eq_ignore_ascii_case("RULE-SET") {
            continue;
        }
        let previous = if index == 0 {
            String::new()
        } else {
            tokens[index - 1].to_ascii_uppercase()
        };
        let boundary = index == 0
            || previous.is_empty()
            || matches!(previous.as_str(), "AND" | "OR" | "NOT" | "SUB-RULE");
        if !boundary {
            continue;
        }
        if let Some(&name) = tokens.get(index + 1)
            && !name.is_empty()
            && !rule_providers.contains(name)
        {
            return Err(Error::Reference("rules[].RULE-SET".to_owned()));
        }
    }
    Ok(())
}

fn check_ip_prefix(matcher: &str, path: &str) -> Result<(), Error> {
    let (address, length) = matcher.rsplit_once('/').ok_or_else(|| shape(path))?;
    let address = address.parse::<IpAddr>().map_err(|_| shape(path))?;
    let max_length = if address.is_ipv4() { 32 } else { 128 };
    if length.starts_with('+')
        || (length.len() > 1 && length.starts_with('0'))
        || !length.parse::<u8>().is_ok_and(|bits| bits <= max_length)
    {
        return Err(shape(path));
    }
    Ok(())
}

fn provider_names<'a>(
    root: &'a Map<String, Value>,
    field: &str,
    reserved_default: bool,
) -> Result<BTreeSet<&'a str>, Error> {
    let mut result = BTreeSet::new();
    // FlClashX emits `proxy-providers: null` for the absent map; the
    // reference unmarshals null into an empty map (owner prod config
    // 23.12 — CONFIGURATION parity, CFG-01).
    if let Some(value) = root.get(field).filter(|v| !v.is_null()) {
        for (name, body) in mapping(value, field)? {
            if name.trim().is_empty() {
                return Err(shape(field));
            }
            // 12-39 C14 (owner Q6): `default` — the reserved provider
            // name; the reference refuses it for proxy-providers only
            // (config.go:937-939); rule-providers keep their names
            // unchecked (parity of the check area).
            if reserved_default && name == "default" {
                return Err(shape(field));
            }
            mapping(body, field)?;
            result.insert(name.as_str());
        }
    }
    Ok(result)
}

fn add_node<'a>(
    graph: &mut BTreeMap<&'a str, Vec<&'a str>>,
    name: &'a str,
    edges: Vec<&'a str>,
) -> Result<(), Error> {
    let reserved = name != GLOBAL_GROUP_NAME && BUILTINS.contains(&name);
    if reserved || graph.insert(name, edges).is_some() {
        return Err(Error::DuplicateName);
    }
    Ok(())
}

fn check_target(graph: &BTreeMap<&str, Vec<&str>>, target: &str) -> Result<(), Error> {
    // 12-39 C11 (owner Q10 «Отклонять на гейте»): GLOBAL rides as a
    // rule target ONLY with a DECLARED GLOBAL group. The reference
    // creates GLOBAL implicitly (config/config.go:980-993); the owner
    // decision is stricter, in line with C10 (group members already
    // require the declaration — the implicit-GLOBAL check above).
    if target == GLOBAL_GROUP_NAME && !graph.contains_key(GLOBAL_GROUP_NAME) {
        return Err(Error::Reference("rules[].target".to_owned()));
    }
    if graph.contains_key(target) || BUILTINS.contains(&target) {
        Ok(())
    } else {
        Err(Error::Reference("rules[].target".to_owned()))
    }
}

fn check_graph(graph: &BTreeMap<&str, Vec<&str>>) -> Result<(), Error> {
    let mut indegree: BTreeMap<&str, usize> = graph.keys().map(|&name| (name, 0)).collect();
    for edges in graph.values() {
        for &edge in edges {
            if let Some(count) = indegree.get_mut(edge) {
                *count += 1;
            } else if !BUILTINS.contains(&edge) {
                return Err(Error::Reference("proxy/group dependency".to_owned()));
            }
        }
    }
    let mut queue: VecDeque<&str> = indegree
        .iter()
        .filter_map(|(&name, &count)| (count == 0).then_some(name))
        .collect();
    let mut visited = 0;
    while let Some(name) = queue.pop_front() {
        visited += 1;
        for edge in &graph[name] {
            if let Some(count) = indegree.get_mut(edge) {
                *count -= 1;
                if *count == 0 {
                    queue.push_back(edge);
                }
            }
        }
    }
    if visited != graph.len() {
        return Err(Error::Cycle);
    }
    Ok(())
}

/// A user-owned rule and its participation in routing order.
#[derive(Clone)]
pub struct UserRule {
    text: String,
    enabled: bool,
}

impl UserRule {
    /// Checks the entry's byte limit and shape. Enabled rules undergo profile validation.
    pub fn new(text: String, enabled: bool) -> Result<Self, Error> {
        if text.len() > MAX_INPUT_BYTES {
            return Err(Error::TooLarge);
        }
        Self::from_text(text, enabled)
    }

    fn from_text(text: String, enabled: bool) -> Result<Self, Error> {
        if !text.contains(',') {
            return Err(shape("user-rules[]"));
        }
        Ok(Self { text, enabled })
    }

    /// Original rule text for display and editing.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether the rule participates in validation and the effective order.
    pub fn enabled(&self) -> bool {
        self.enabled
    }
}

/// Ordered user-owned rules stored separately from provider configuration.
#[derive(Default)]
pub struct UserRules {
    entries: Vec<UserRule>,
}

impl UserRules {
    /// Loads the existing YAML sequence of strings with all entries enabled.
    pub fn parse(source: &str) -> Result<Self, Error> {
        let value = decode(source)?;
        let entries = sequence(&value, "user-rules")?
            .iter()
            .map(|item| UserRule::from_text(nonempty(item, "user-rules[]")?.to_owned(), true))
            .collect::<Result<_, _>>()?;
        Ok(Self { entries })
    }

    /// Reads a user-rules file with the same bounded-read, size-limit, and
    /// UTF-8 policy as [`ConfigDocument::read`], then parses it. Diagnostics
    /// never carry the path or content.
    pub fn read(path: &Path) -> Result<Self, Error> {
        let file = File::open(path).map_err(|_| Error::Read)?;
        let mut bytes = Vec::new();
        file.take((MAX_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Read)?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(Error::TooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| Error::Encoding)?;
        Self::parse(&text)
    }

    /// Builds an ordered set, applying the input, decoded-scalar, and event limits.
    /// Disabled rules count toward the limits because the profile retains them for editing.
    pub fn from_entries(entries: Vec<UserRule>) -> Result<Self, Error> {
        if entries.len() > serde_saphyr::Budget::default().max_events {
            return Err(Error::TooLarge);
        }
        let mut remaining = MAX_DECODED_SCALAR_BYTES;
        for entry in &entries {
            let size = entry.text.len();
            if size > MAX_INPUT_BYTES {
                return Err(Error::TooLarge);
            }
            remaining = remaining.checked_sub(size).ok_or(Error::TooLarge)?;
        }
        Ok(Self { entries })
    }

    /// Returns all user entries in order, including disabled ones.
    pub fn entries(&self) -> &[UserRule] {
        &self.entries
    }

    fn enabled_texts(&self) -> impl Iterator<Item = &str> {
        self.entries
            .iter()
            .filter(|entry| entry.enabled())
            .map(UserRule::text)
    }
}
