//! 11-2a — `dns_config`: the YAML `dns:` → [`RawDnsConfig`] mapper
//! (этап 11, DNS-проводка; the `tun_command::map_raw_tun` precedent —
//! the structural gate types the section, THIS layer turns the decoded
//! values into the typed mirror, fail-closed standalone).
//!
//! # Shape
//!
//! [`map_dns_config`] maps the decoded `dns:` section PLUS the
//! top-level `hosts:` section (Mihomo keeps hosts top-level —
//! `RawConfig.Hosts`, config.go:461) onto the [`RawDnsConfig`] mirror
//! the stage-11 runtime consumes, plus the `enable` gate report
//! ([`DnsMapping::enabled`] — the reference consumes it for the
//! iptables DNS-redirect listener only, executor.go:506-510; the Aeris
//! composition decision rides the section presence + the 11-2c
//! wiring) and the deferral warnings ([`DnsMapping::warnings`]).
//! [`map_from_document`] is the [`ConfigDocument`] entry point (the
//! `dns_section()`/`hosts_section()` accessors).
//!
//! The mapped field set is the RawDnsConfig structure: nameserver,
//! fallback, default-nameserver, direct-nameserver, hosts (+ the `lan`
//! marker via the injected address list), nameserver-policy (comma
//! split — the parseNameServerPolicy parity), fallback-filter
//! (geoip/geoip-code/ipcidr/domain), enhanced-mode, fake-ip-range,
//! fake-ip-filter, fake-ip-ttl, respect-rules, use-hosts,
//! use-system-hosts, dnssec (the D-51 Aeris extension key). Endpoint
//! strings validate through [`aeris_dns::parse_endpoint`] AT MAP TIME
//! (fail-closed early with list positions; the policy layer re-parses —
//! dedup/normalisation stay there).
//!
//! # Parity pins (mihomo `af0c8cd6`, local sources `handoff-A43\mihomo-src`)
//!
//! - RawDNS key set (28 keys): config/config.go:222-251; the Aeris
//!   `dnssec` extension — CONFIGURATION.md §5, D-51 (CONFIGURATION.md:77).
//! - RawFallbackFilter: config/config.go:253-259.
//! - hosts parse + `lan` marker + non-loopback/non-link-local filter:
//!   config/config.go:1139-1188 (the filter — :1161).
//! - nameserver scheme set: config/config.go:1205-1311 (the Aeris
//!   parse_endpoint pin — the policy.rs docs).
//! - nameserver-policy comma split: config/config.go:1356-1378.
//! - default-nameserver pure-IP rule: config/config.go:1475-1489.
//! - fake-ip-range IPv4-only: config/config.go:1491-1499.
//! - ToStringSlice tolerance (string-or-list values):
//!   common/utils/slice.go:30-45.
//! - Reference defaults (use-hosts/use-system-hosts on, enhanced-mode
//!   redir-host, fake-ip-ttl 1): config/config.go:508-539 +
//!   `RawDnsConfig::default` (the Aeris anchor).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - Known reference keys WITHOUT a RawDnsConfig slot (prefer-h3,
//!   ipv6, ipv6-timeout, fallback-lazy-query, listen,
//!   listen-routing-mark, fake-ip-range6, fake-ip-filter-mode,
//!   fake-ip-disable-mapping, cache-algorithm, cache-max-size,
//!   proxy-server-nameserver, proxy-server-nameserver-policy,
//!   direct-nameserver-follow-policy) ride
//!   [`DnsWarning::KeyDeferred`] (the 11-1a deferral discipline: the
//!   key identity is schema vocabulary — never the value); a later
//!   runtime slice consumes them. Unknown keys are ignored (the house
//!   schema pattern — the aeris-reload R28 vector; Mihomo yaml
//!   parity).
//! - The reference `fallback-filter.geosite` is deprecated upstream
//!   (config.go:1608-1609 logs the replacement warning); Aeris keeps
//!   the gate shape and reports the deferral instead of materialising.
//! - `hosts` domain→domain mappings (the reference HostValue domain
//!   form) have no RawDnsConfig slot — they refuse fail-closed. The
//!   reference default `localhost → 127.0.0.1` entry (config.go:1143)
//!   is resolver-layer behaviour, NOT config data: the mirror keeps
//!   `RawDnsConfig::default` (empty) — the hosts shortcut wiring rides
//!   11-2c if needed.
//! - Single-IP model: multi-address hosts entries keep the first IP
//!   literal (the hosts_file.rs documented simplification); the `lan`
//!   marker expands to the FIRST suitable injected address (the same
//!   simplification over the reference multi-address form). The
//!   production LAN-address probe rides the composition slice (D-54 —
//!   the mapper takes the injection only).
//! - nameserver-policy order: serde_json maps iterate sorted (the
//!   document order is lost at decode), so comma-split pairs arrive in
//!   key order — deterministic (D-54) but not the reference orderedmap
//!   order. `geosite:`/`rule-set:` prefixed patterns pass through as
//!   stored patterns (the policy layer keeps them; the matcher runtime
//!   is outside this slice — they stay inert for suffix matching).
//! - The reference cross-field validations (enable+empty nameserver
//!   refusal, config.go:1419-1425; default-nameserver ≥1 entry,
//!   :1469-1471) stay OUT of the mirror — `RawDnsConfig::default`
//!   (empty lists) is legal in the Aeris model; the composition
//!   surface decides module installation.
//!
//! # Failure discipline
//!
//! - Fail-closed on malformed shapes with typed errors carrying the
//!   YAML key path + list positions ONLY — never profile values
//!   (resolver URLs, domains; the DIAGNOSTICS discipline — the
//!   assembly.rs pattern). The aeris-dns policy error class carries
//!   endpoint text (its crate owns that layer's diagnostics); this
//!   mapper strips the values and keeps the field identity.
//! - Null discipline mirrors the structural gate per field: list
//!   fields read explicit null as empty (the FlClashX emission parity
//!   — `string_list`); optional-bool fields (use-hosts,
//!   use-system-hosts, dnssec) read null as not set; strict-bool
//!   fields (enable, respect-rules) and the enhanced-mode string
//!   refuse null (the `bool_field`/`nonempty` gate parity);
//!   fake-ip-range/fake-ip-ttl null reads as absent (the gate skips
//!   null there).
//! - Warnings ride in deterministic order: the sorted key iteration
//!   (the `fallback-filter.geosite` deferral lands at its key's sorted
//!   position).
//! - Determinism (D-54): no randomness, no clock; sorted map
//!   iteration, document-order lists.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

use aeris_config::ConfigDocument;
use aeris_dns::{DnsMode, EndpointKind, RawDnsConfig, parse_endpoint, parse_range};

use serde_json::{Map, Value};

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Mapper failure — typed and value-free: the variants carry the YAML
/// key path (list positions allowed) and static reason vocabulary only,
/// never profile values (the DIAGNOSTICS discipline — the assembly.rs /
/// tun_command.rs precedent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsConfigError {
    /// A field failed its shape at the given YAML key path.
    InvalidField {
        /// The YAML key path (e.g. `dns.nameserver[2]`).
        field: String,
        /// The deterministic failure description (static vocabulary —
        /// never a profile value).
        reason: &'static str,
    },
}

impl fmt::Display for DnsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field, reason } => {
                write!(f, "invalid dns config field {field}: {reason}")
            }
        }
    }
}

impl std::error::Error for DnsConfigError {}

fn invalid(field: impl Into<String>, reason: &'static str) -> DnsConfigError {
    DnsConfigError::InvalidField {
        field: field.into(),
        reason,
    }
}

// ---------------------------------------------------------------------------
// warnings
// ---------------------------------------------------------------------------

/// Mapper warning: a known reference key parsed but NOT applied (no
/// RawDnsConfig slot yet — the 11-1a deferral discipline). Carries the
/// key identity (schema vocabulary) only, never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsWarning {
    /// The key is deferred to a later runtime slice.
    KeyDeferred {
        /// The deferred YAML key path (static vocabulary).
        key: &'static str,
    },
}

/// The known reference keys without a RawDnsConfig slot (the RawDNS
/// key set — config.go:222-251, minus the mapped fields and `enable`,
/// which rides [`DnsMapping::enabled`]): (section key, warning path).
/// Sorted for readability; the emission order rides the section
/// iteration (sorted).
const DEFERRED_KEYS: &[(&str, &str)] = &[
    ("cache-algorithm", "dns.cache-algorithm"),
    ("cache-max-size", "dns.cache-max-size"),
    (
        "direct-nameserver-follow-policy",
        "dns.direct-nameserver-follow-policy",
    ),
    ("fake-ip-disable-mapping", "dns.fake-ip-disable-mapping"),
    ("fake-ip-filter-mode", "dns.fake-ip-filter-mode"),
    ("fake-ip-range6", "dns.fake-ip-range6"),
    ("fallback-lazy-query", "dns.fallback-lazy-query"),
    ("ipv6", "dns.ipv6"),
    ("ipv6-timeout", "dns.ipv6-timeout"),
    ("listen", "dns.listen"),
    ("listen-routing-mark", "dns.listen-routing-mark"),
    ("prefer-h3", "dns.prefer-h3"),
    ("proxy-server-nameserver", "dns.proxy-server-nameserver"),
    (
        "proxy-server-nameserver-policy",
        "dns.proxy-server-nameserver-policy",
    ),
];

// ---------------------------------------------------------------------------
// the mapped result
// ---------------------------------------------------------------------------

/// The mapped DNS surfaces: the RawDnsConfig mirror, the `enable` gate
/// report and the deferral warnings (deterministic order — the sorted
/// key iteration).
#[derive(Debug, PartialEq)]
pub struct DnsMapping {
    /// The typed mirror for the stage-11 runtime (the policy layer
    /// consumes it — `DnsPolicy::from_config`).
    pub raw: RawDnsConfig,
    /// The `dns.enable` gate as written (reference default false — the
    /// Go zero value; the reference consumes it for the iptables
    /// DNS-redirect listener only, executor.go:506-510). The Aeris
    /// composition decision rides the section presence + the 11-2c
    /// wiring — reported here, not applied.
    pub enabled: bool,
    /// The deferral warnings in sorted key order (the
    /// `fallback-filter.geosite` deferral lands at its key's sorted
    /// position).
    pub warnings: Vec<DnsWarning>,
}

// ---------------------------------------------------------------------------
// the entry points
// ---------------------------------------------------------------------------

/// [`map_dns_config`] over the document sections (the production entry
/// point — the `dns_section()`/`hosts_section()` accessors). The
/// structural gate ([`ConfigDocument::check`]) stays the caller's: the
/// mapping is fail-closed ON ITS OWN (the `tun_command` precedent).
pub fn map_from_document(
    doc: &ConfigDocument,
    lan_addresses: &[IpAddr],
) -> Result<DnsMapping, DnsConfigError> {
    map_dns_config(doc.dns_section(), doc.hosts_section(), lan_addresses)
}

/// Maps the decoded `dns:` section + the top-level `hosts:` section
/// onto the [`RawDnsConfig`] mirror. Both sections optional (absent →
/// the reference defaults — [`RawDnsConfig::default`]).
/// `lan_addresses` injects the host LAN address list for the hosts
/// `lan` marker (D-54 — the production probe rides the composition
/// slice; the tests inject fixtures). See the module docs for the
/// field set, the null discipline and the failure policy.
pub fn map_dns_config(
    dns: Option<&Map<String, Value>>,
    hosts: Option<&Map<String, Value>>,
    lan_addresses: &[IpAddr],
) -> Result<DnsMapping, DnsConfigError> {
    let empty = Map::new();
    let dns = dns.unwrap_or(&empty);
    let mut raw = RawDnsConfig::default();
    let mut warnings = Vec::new();

    // The enable gate (strict bool — the gate's bool_field parity:
    // null refuses; absent keeps the reference default false).
    let enabled = want_bool(dns, "enable", "dns.enable", false, false)?;

    // enhanced-mode: empty = the reference default (redir-host) at the
    // policy layer; a present value validates against the reference
    // enum set (case-insensitive — DnsMode::parse).
    raw.enhanced_mode = want_enhanced_mode(dns)?;

    // The endpoint lists (parse_endpoint validation at map time —
    // fail-closed early with positions; the policy layer re-parses).
    raw.nameserver = want_string_list(dns, "nameserver", "dns.nameserver", &[])?;
    validate_endpoints(&raw.nameserver, "dns.nameserver")?;
    raw.fallback = want_string_list(dns, "fallback", "dns.fallback", &[])?;
    validate_endpoints(&raw.fallback, "dns.fallback")?;
    raw.default_nameserver =
        want_string_list(dns, "default-nameserver", "dns.default-nameserver", &[])?;
    validate_bootstrap_endpoints(&raw.default_nameserver)?;
    raw.direct_nameserver =
        want_string_list(dns, "direct-nameserver", "dns.direct-nameserver", &[])?;
    validate_endpoints(&raw.direct_nameserver, "dns.direct-nameserver")?;

    // fake-ip-range: empty = the reference default at the policy
    // layer; a present non-empty value must be an IPv4 CIDR prefix
    // (the mapper validates ALWAYS — the policy layer does too; the
    // gate validates only under fake-ip mode, the mapper is stricter
    // standalone by design).
    raw.fake_ip_range = want_fake_ip_range(dns)?;
    // fake-ip-filter: ABSENT keeps the reference default (three MS
    // NCSI/ConnectTest hosts, config.go:533-537 — срез 12-30) so
    // Windows network detection keeps working under fake-ip mode; an
    // explicit null still reads as empty (the FlClashX string_list
    // parity inside want_string_list).
    raw.fake_ip_filter = want_string_list(
        dns,
        "fake-ip-filter",
        "dns.fake-ip-filter",
        &fake_ip_filter_default(),
    )?;
    raw.fake_ip_ttl = want_u32(dns, "fake-ip-ttl", "dns.fake-ip-ttl", raw.fake_ip_ttl)?;

    // The bool gates (the null discipline per the gate parity:
    // optional-bool fields read null as not set, strict-bool refuse).
    raw.respect_rules = want_bool(
        dns,
        "respect-rules",
        "dns.respect-rules",
        raw.respect_rules,
        false,
    )?;
    raw.use_hosts = want_bool(dns, "use-hosts", "dns.use-hosts", raw.use_hosts, true)?;
    raw.use_system_hosts = want_bool(
        dns,
        "use-system-hosts",
        "dns.use-system-hosts",
        raw.use_system_hosts,
        true,
    )?;
    raw.dnssec = want_bool(dns, "dnssec", "dns.dnssec", raw.dnssec, true)?;

    // fallback-filter (the gate shape parity; geosite defers).
    if let Some(filter) = dns.get("fallback-filter").filter(|value| !value.is_null()) {
        let filter = filter
            .as_object()
            .ok_or_else(|| invalid("dns.fallback-filter", "expected a mapping"))?;
        raw.fallback_filter.geoip_enabled = want_bool(
            filter,
            "geoip",
            "dns.fallback-filter.geoip",
            raw.fallback_filter.geoip_enabled,
            true,
        )?;
        raw.fallback_filter.geoip_code =
            want_optional_string(filter, "geoip-code", "dns.fallback-filter.geoip-code")?;
        raw.fallback_filter.ipcidr =
            want_string_list(filter, "ipcidr", "dns.fallback-filter.ipcidr", &[])?;
        raw.fallback_filter.domain =
            want_string_list(filter, "domain", "dns.fallback-filter.domain", &[])?;
        // geosite: deprecated upstream (config.go:1608-1609); the gate
        // keeps the shape, the mirror reports the deferral (the value
        // never rides the warning).
        let geosite = want_string_list(filter, "geosite", "dns.fallback-filter.geosite", &[])?;
        let _ = geosite; // shape validated; the emission rides the sorted pass below
    }

    // nameserver-policy (comma split + pattern/endpoint validation).
    raw.policy_pairs = map_nameserver_policy(dns)?;

    // hosts (the top-level section; the lan marker via injection).
    raw.hosts = map_hosts(hosts, lan_addresses)?;

    // The deferral warnings: single sorted pass over the section keys
    // (determinism D-54). Unknown keys are ignored (the house schema
    // pattern — the module docs).
    for (key, value) in dns {
        if key == "fallback-filter" && !value.is_null() {
            // The geosite deferral lands at its key's sorted position.
            if let Some(filter) = value.as_object()
                && let Some(items) = filter
                    .get("geosite")
                    .filter(|item| !item.is_null())
                    .and_then(Value::as_array)
                && !items.is_empty()
            {
                warnings.push(DnsWarning::KeyDeferred {
                    key: "dns.fallback-filter.geosite",
                });
            }
            continue;
        }
        if let Some((_, path)) = DEFERRED_KEYS
            .iter()
            .find(|(key_name, _)| key_name == &key.as_str())
            && !value.is_null()
        {
            // The key identity is static vocabulary — the value (a
            // profile value) never rides the warning.
            warnings.push(DnsWarning::KeyDeferred { key: path });
        }
    }

    Ok(DnsMapping {
        raw,
        enabled,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// the field helpers (the tun_command want_* precedent)
// ---------------------------------------------------------------------------

/// A boolean field: absent keeps the default; `null_is_absent` true
/// reads explicit null as not set (the gate `optional_bool_field`
/// parity — use-hosts/use-system-hosts/dnssec), false refuses null
/// (the gate `bool_field` parity — enable/respect-rules).
fn want_bool(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: bool,
    null_is_absent: bool,
) -> Result<bool, DnsConfigError> {
    match section.get(key) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(Value::Null) if null_is_absent => Ok(default),
        Some(_) => Err(invalid(path, "expected a boolean")),
    }
}

/// A string-list field: absent keeps the default; explicit null reads
/// as empty (the FlClashX `string_list` parity); a bare string reads
/// as a one-element list (the Aeris scalar tolerance — the owner
/// instruction 11-2a; the reference `[]string` requires a list); list
/// items must be non-empty strings.
fn want_string_list(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: &[String],
) -> Result<Vec<String>, DnsConfigError> {
    match section.get(key) {
        None => Ok(default.to_vec()),
        Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(vec![text.clone()]),
        Some(Value::String(_)) => Err(invalid(path, "expected a non-empty string")),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(text) if !text.trim().is_empty() => Ok(text.clone()),
                _ => Err(invalid(path, "expected a list of non-empty strings")),
            })
            .collect(),
        Some(_) => Err(invalid(path, "expected a list of strings")),
    }
}

/// Reference `fake-ip-filter` default (mihomo DefaultRawConfig
/// config.go:533-537): the three MS NCSI/ConnectTest hosts. Injected
/// only when the key is ABSENT (срез 12-30); an explicit null reads
/// as empty (the FlClashX string_list parity).
fn fake_ip_filter_default() -> Vec<String> {
    [
        "dns.msftncsi.com",
        "www.msftncsi.com",
        "www.msftconnecttest.com",
    ]
    .iter()
    .map(|host| (*host).to_owned())
    .collect()
}

/// An optional string field: absent/null reads as `None`; a present
/// non-string refuses (the gate `optional_string_field` parity —
/// fallback-filter.geoip-code).
fn want_optional_string(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<Option<String>, DnsConfigError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(invalid(path, "expected a string")),
    }
}

/// A non-negative integer field: absent/null keeps the default; a
/// present non-integer or out-of-range value refuses (the
/// `want_optional_u32` precedent — null reads as absent because the
/// reference zero value clamps to the same default downstream).
fn want_u32(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: u32,
) -> Result<u32, DnsConfigError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or_else(|| invalid(path, "expected a non-negative integer"))?;
            u32::try_from(raw).map_err(|_| invalid(path, "value outside the u32 range"))
        }
    }
}

/// `enhanced-mode`: absent keeps the reference default (empty =
/// redir-host at the policy layer); the explicit empty spelling
/// refuses (the gate `nonempty` parity); a present value validates
/// against the reference enum set (case-insensitive —
/// [`DnsMode::parse`]); the stored spelling stays as written (the
/// policy layer lowercases at parse).
fn want_enhanced_mode(section: &Map<String, Value>) -> Result<String, DnsConfigError> {
    match section.get("enhanced-mode") {
        None => Ok(String::new()),
        Some(Value::String(text)) if !text.trim().is_empty() => {
            DnsMode::parse(text)
                .map_err(|_| invalid("dns.enhanced-mode", "unsupported enhanced-mode value"))?;
            Ok(text.clone())
        }
        Some(_) => Err(invalid("dns.enhanced-mode", "expected a string")),
    }
}

/// `fake-ip-range`: absent/null keeps the reference default (empty =
/// 198.18.0.1/16 at the policy layer); an empty string is the
/// reference default spelling and reads as absent (the gate parity —
/// the aeris-config fake-ip-range check); a present non-empty value
/// must be an IPv4 CIDR prefix (config.go:1491-1499 — the IPv6
/// refusal; [`parse_range`] rejects non-IPv4 bases). The value never
/// rides the error (the field path only).
fn want_fake_ip_range(section: &Map<String, Value>) -> Result<String, DnsConfigError> {
    match section.get("fake-ip-range") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(String::new()),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            parse_range(trimmed).map_err(|_| {
                invalid(
                    "dns.fake-ip-range",
                    "expected an IPv4 CIDR prefix (addr/bits)",
                )
            })?;
            Ok(trimmed.to_owned())
        }
        Some(_) => Err(invalid("dns.fake-ip-range", "expected a string")),
    }
}

// ---------------------------------------------------------------------------
// the endpoint validation
// ---------------------------------------------------------------------------

/// Every entry of an endpoint list parses through
/// [`aeris_dns::parse_endpoint`] (positions in the error path — the
/// mihomo `DNS NameServer[%d]` parity; the value text never rides —
/// the policy error class carries it, this mapper strips it).
fn validate_endpoints(list: &[String], path: &str) -> Result<(), DnsConfigError> {
    for (idx, entry) in list.iter().enumerate() {
        parse_endpoint(entry).map_err(|_| {
            invalid(
                format!("{path}[{idx}]"),
                "resolver endpoint entry is malformed",
            )
        })?;
    }
    Ok(())
}

/// The bootstrap list carries the mihomo pure-IP rule
/// (config.go:1475-1489): entries are plain IP literals (or
/// `system`) — a named host cannot bootstrap itself (the cycle the
/// three-layer model forbids). The validation rides
/// [`aeris_dns::parse_endpoint`]: scheme forms honour their host rule,
/// the bare form stays strict IP literals (bracketed IPv6 needs the
/// scheme — the reference re-prepends `udp://` via
/// parsePureDNSServer, config.go:1319-1340).
fn validate_bootstrap_endpoints(list: &[String]) -> Result<(), DnsConfigError> {
    for (idx, entry) in list.iter().enumerate() {
        let path = format!("dns.default-nameserver[{idx}]");
        let endpoint = parse_endpoint(entry)
            .map_err(|_| invalid(&path, "resolver endpoint entry is malformed"))?;
        if endpoint.kind != EndpointKind::System && endpoint.host.parse::<IpAddr>().is_err() {
            return Err(invalid(
                &path,
                "bootstrap entries must be pure IP literals (or system)",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// nameserver-policy
// ---------------------------------------------------------------------------

/// The `nameserver-policy` pairs: pattern → endpoint list. The value
/// forms follow the gate (`check_nameserver_policy`): a string or a
/// list of non-empty strings (an empty list is gate-legal — the
/// reference keeps the pair with empty nameservers). Comma-split keys
/// (config.go:1356-1378); every subkey validates through the policy
/// layer normalisation (trim `+`/`.` + lowercase — an empty
/// normalisation refuses, `DnsPolicy::from_config`). `geosite:`/
/// `rule-set:` prefixed patterns pass through as stored patterns (the
/// matcher runtime is outside this slice — documented inertness).
fn map_nameserver_policy(
    section: &Map<String, Value>,
) -> Result<Vec<(String, Vec<String>)>, DnsConfigError> {
    let Some(policy) = section
        .get("nameserver-policy")
        .filter(|value| !value.is_null())
    else {
        return Ok(Vec::new());
    };
    let policy = policy
        .as_object()
        .ok_or_else(|| invalid("dns.nameserver-policy", "expected a mapping"))?;
    let mut pairs: Vec<(String, Vec<String>)> = Vec::new();
    // Sorted iteration (serde_json default) — deterministic.
    for (key, value) in policy {
        if key.trim().is_empty() {
            return Err(invalid("dns.nameserver-policy", "empty pattern key"));
        }
        let endpoints = match value {
            Value::String(text) if !text.trim().is_empty() => vec![text.clone()],
            Value::Array(items) => items
                .iter()
                .map(|item| match item {
                    Value::String(text) if !text.trim().is_empty() => Ok(text.clone()),
                    _ => Err(invalid(
                        "dns.nameserver-policy[]",
                        "expected a list of non-empty strings",
                    )),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => {
                return Err(invalid(
                    "dns.nameserver-policy[]",
                    "expected a string or a list of non-empty strings",
                ));
            }
        };
        for subkey in key.split(',') {
            let normalized = subkey
                .trim()
                .trim_start_matches('+')
                .trim_start_matches('.')
                .to_lowercase();
            if normalized.is_empty() {
                return Err(invalid("dns.nameserver-policy", "empty pattern key"));
            }
            pairs.push((subkey.to_owned(), endpoints.clone()));
        }
    }
    // Endpoint validation per pair (positions: pair + entry index).
    for (pair_idx, (_, endpoints)) in pairs.iter().enumerate() {
        for (entry_idx, entry) in endpoints.iter().enumerate() {
            parse_endpoint(entry).map_err(|_| {
                invalid(
                    format!("dns.nameserver-policy[{pair_idx}][]{entry_idx}"),
                    "resolver endpoint entry is malformed",
                )
            })?;
        }
    }
    Ok(pairs)
}

// ---------------------------------------------------------------------------
// hosts
// ---------------------------------------------------------------------------

/// The hosts table mapping (the top-level `hosts:` section — Mihomo
/// `RawConfig.Hosts`). Values: a string or a list of strings
/// (ToStringSlice parity — slice.go:30-45; the gate `check_hosts`
/// keeps the shape). The `lan` marker (the sole entry) expands to the
/// first suitable injected LAN address (the reference filter:
/// non-loopback, non-link-local — config.go:1161); other entries keep
/// the first IP literal (the single-IP model — the hosts_file.rs
/// documented simplification). Domain→domain mappings refuse (no
/// RawDnsConfig slot — the module docs). Keys normalise (trim +
/// lowercase + trailing-dot strip — the hosts_file.rs normalisation
/// class); duplicates after normalisation refuse.
fn map_hosts(
    hosts: Option<&Map<String, Value>>,
    lan_addresses: &[IpAddr],
) -> Result<HashMap<String, IpAddr>, DnsConfigError> {
    let mut out: HashMap<String, IpAddr> = HashMap::new();
    // The null case rides the accessor (`as_object` on null yields
    // `None` — the hosts_section parity); absent reads as empty.
    let Some(hosts) = hosts else {
        return Ok(out);
    };
    let mut seen: Vec<String> = Vec::new();
    // Sorted iteration (serde_json default) — deterministic.
    for (key, value) in hosts {
        if key.trim().is_empty() {
            return Err(invalid("hosts", "empty hosts domain key"));
        }
        let normalized = normalize_hosts_key(key);
        if normalized.is_empty() {
            return Err(invalid("hosts", "empty hosts domain key"));
        }
        if seen.contains(&normalized) {
            return Err(invalid(
                "hosts[]",
                "duplicate hosts entry after name normalisation",
            ));
        }
        seen.push(normalized.clone());
        let items: Vec<String> = match value {
            Value::String(text) if !text.trim().is_empty() => vec![text.trim().to_owned()],
            Value::Array(items) if !items.is_empty() => items
                .iter()
                .map(|item| match item {
                    Value::String(text) if !text.trim().is_empty() => Ok(text.trim().to_owned()),
                    _ => Err(invalid("hosts[][]", "expected a list of non-empty strings")),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => {
                return Err(invalid(
                    "hosts[]",
                    "expected a string or a list of non-empty strings",
                ));
            }
        };
        let ip = if items.len() == 1 && items[0] == "lan" {
            lan_ip(lan_addresses)?
        } else {
            // The first IP literal wins (the single-IP model); anything
            // else (a domain value) refuses — no RawDnsConfig slot.
            let mut found = None;
            for item in &items {
                if let Ok(ip) = item.parse::<IpAddr>() {
                    found = Some(ip);
                    break;
                }
            }
            found.ok_or_else(|| {
                invalid(
                    "hosts[]",
                    "hosts entries must be IP literals (or the lan marker)",
                )
            })?
        };
        out.insert(normalized, ip);
    }
    Ok(out)
}

/// Hosts-key normalisation (trim + ASCII-lowercase + trailing-dot
/// strip — the hosts_file.rs normalisation class; the policy layer
/// lowercases query names, so the mirror keys must be lowercase to
/// hit).
fn normalize_hosts_key(key: &str) -> String {
    key.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The `lan` marker expansion: the first injected address that is
/// neither loopback nor link-local unicast (the reference filter —
/// config.go:1161). Fail-closed without a suitable address (the
/// reference degrades to a domain mapping — a form the Aeris mirror
/// does not model; the module docs record the divergence).
fn lan_ip(lan_addresses: &[IpAddr]) -> Result<IpAddr, DnsConfigError> {
    lan_addresses
        .iter()
        .copied()
        .find(|ip| !ip.is_loopback() && !is_link_local(*ip))
        .ok_or_else(|| invalid("hosts[]", "the lan marker requires an injected LAN address"))
}

/// Link-local unicast test (v4 169.254.0.0/16, v6 fe80::/10 — the
/// `net.IP.IsLinkLocalUnicast` parity).
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

// ---------------------------------------------------------------------------
// tests (D-54: fixtures drive the mapping without the OS/network)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_dns::DnsPolicy;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// The full-fixture YAML (every mapped key + the hosts section;
    /// reserved `.example` domains — CONFIGURATION.md:45).
    const FULL_FIXTURE: &str = r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://doh.example/dns-query
    - 1.1.1.1
  fallback:
    - tls://8.8.8.8
  default-nameserver:
    - 223.5.5.5
  direct-nameserver:
    - system
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4
    domain:
      - "+.example"
  nameserver-policy:
    ".example":
      - https://one.example/dns-query
    "two,three.example": 1.0.0.1
  respect-rules: true
  use-hosts: false
  use-system-hosts: false
  dnssec: true
  fake-ip-range: 198.18.0.0/16
  fake-ip-filter:
    - filtered.example
  fake-ip-ttl: 5
hosts:
  static.test: 10.0.0.1
  "Router.Lan.": 192.168.1.1
  lan-host.test: lan
"#;

    fn fixture_lan_addresses() -> Vec<IpAddr> {
        vec![
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), // loopback — skipped
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), // link-local — skipped
            IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)), // suitable
            IpAddr::V6(Ipv6Addr::LOCALHOST),         // loopback — skipped
        ]
    }

    fn map_fixture(yaml: &str, lan: &[IpAddr]) -> Result<DnsMapping, DnsConfigError> {
        let doc = ConfigDocument::parse(yaml.to_owned()).expect("the fixture parses");
        map_from_document(&doc, lan)
    }

    fn json_map(text: &str) -> Map<String, Value> {
        let value: Value = serde_json::from_str(text).expect("the json fixture parses");
        value.as_object().cloned().expect("an object")
    }

    // ===== (1) the full fixture maps every covered field =====

    #[test]
    fn full_fixture_maps_every_field() {
        let lan = fixture_lan_addresses();
        let mapping = map_fixture(FULL_FIXTURE, &lan).expect("the full fixture maps");
        assert!(mapping.enabled);
        assert!(mapping.warnings.is_empty(), "{:?}", mapping.warnings);
        let raw = &mapping.raw;
        assert_eq!(
            raw.nameserver,
            vec![
                "https://doh.example/dns-query".to_owned(),
                "1.1.1.1".to_owned()
            ]
        );
        assert_eq!(raw.fallback, vec!["tls://8.8.8.8".to_owned()]);
        assert_eq!(raw.default_nameserver, vec!["223.5.5.5".to_owned()]);
        assert_eq!(raw.direct_nameserver, vec!["system".to_owned()]);
        assert_eq!(raw.enhanced_mode, "fake-ip");
        assert_eq!(raw.fake_ip_range, "198.18.0.0/16");
        assert_eq!(raw.fake_ip_filter, vec!["filtered.example".to_owned()]);
        assert_eq!(raw.fake_ip_ttl, 5);
        assert!(raw.respect_rules);
        assert!(!raw.use_hosts);
        assert!(!raw.use_system_hosts);
        assert!(raw.dnssec);
        // fallback-filter
        assert!(raw.fallback_filter.geoip_enabled);
        assert_eq!(raw.fallback_filter.geoip_code.as_deref(), Some("CN"));
        assert_eq!(raw.fallback_filter.ipcidr, vec!["240.0.0.0/4".to_owned()]);
        assert_eq!(raw.fallback_filter.domain, vec!["+.example".to_owned()]);
        // nameserver-policy: sorted iteration, comma split
        assert_eq!(raw.policy_pairs.len(), 3);
        assert_eq!(raw.policy_pairs[0].0, ".example");
        assert_eq!(
            raw.policy_pairs[0].1,
            vec!["https://one.example/dns-query".to_owned()]
        );
        assert_eq!(raw.policy_pairs[1].0, "two");
        assert_eq!(raw.policy_pairs[2].0, "three.example");
        // hosts: normalisation + lan expansion
        assert_eq!(
            raw.hosts.get("static.test"),
            Some(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert_eq!(
            raw.hosts.get("router.lan"),
            Some(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        assert_eq!(
            raw.hosts.get("lan-host.test"),
            Some(&IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)))
        );
        // The mirror feeds the policy layer (round trip).
        let policy = DnsPolicy::from_config(raw).expect("the mirror feeds the policy layer");
        assert_eq!(policy.enhanced_mode, aeris_dns::DnsMode::FakeIp);
        assert!(policy.dnssec);
    }

    // ===== (2) defaults at absent sections/keys (Mihomo parity) =====

    #[test]
    fn absent_sections_give_reference_defaults() {
        let mapping = map_dns_config(None, None, &[]).expect("absent sections map");
        // The RawDnsConfig::default anchor (config.go:508-539 parity),
        // срез 12-30 refinement: the reference keeps the three MS
        // fake-ip-filter hosts even with the dns section ABSENT —
        // DefaultRawConfig is filled before the user YAML unmarshals
        // on top; only an explicit null clears the list.
        let expected = RawDnsConfig {
            fake_ip_filter: fake_ip_filter_default(),
            ..RawDnsConfig::default()
        };
        assert_eq!(mapping.raw, expected);
        assert!(!mapping.enabled);
        assert!(mapping.warnings.is_empty());
    }

    #[test]
    fn partial_section_keeps_reference_defaults() {
        let section = json_map(r#"{"nameserver": ["1.1.1.1"]}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.nameserver, vec!["1.1.1.1".to_owned()]);
        // The RawDnsConfig::default anchor (config.go:508-539 parity):
        assert!(mapping.raw.use_hosts);
        assert!(mapping.raw.use_system_hosts);
        assert_eq!(mapping.raw.fake_ip_ttl, 1);
        assert!(!mapping.raw.dnssec);
        assert!(!mapping.raw.respect_rules);
        assert_eq!(mapping.raw.enhanced_mode, "");
        assert_eq!(mapping.raw.fake_ip_range, "");
    }

    // ===== (3) endpoint formats (parse_endpoint parity) =====

    #[test]
    fn endpoint_formats_map_and_round_trip() {
        let section = json_map(
            r#"{
                "nameserver": [
                    "1.1.1.1",
                    "https://doh.example/dns-query",
                    "tls://8.8.8.8:853",
                    "quic://9.9.9.9",
                    "udp://1.0.0.1:5353",
                    "system",
                    "rcode://success",
                    "https://one.example/dns-query#RU group"
                ]
            }"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("formats map");
        let policy = DnsPolicy::from_config(&mapping.raw).expect("round trip");
        let kinds: Vec<EndpointKind> = policy.nameserver.iter().map(|ep| ep.kind.clone()).collect();
        assert_eq!(
            kinds,
            vec![
                EndpointKind::Plain,
                EndpointKind::Doh,
                EndpointKind::Dot,
                EndpointKind::Doq,
                EndpointKind::Plain,
                EndpointKind::System,
                EndpointKind::Rcode(0),
                EndpointKind::Doh,
            ]
        );
        // The group suffix rides the endpoint (DNS-02 `#группа` form).
        assert_eq!(policy.nameserver[7].group.as_deref(), Some("RU group"));
        // The bare system spelling maps to the system resolver.
        assert_eq!(mapping.raw.direct_nameserver, Vec::<String>::new());
    }

    #[test]
    fn bad_endpoint_fails_with_position() {
        let section = json_map(r#"{"nameserver": ["1.1.1.1", "ftp://bad.example/x"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("the bad endpoint refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "dns.nameserver[1]"
        ));
        // The value never rides (DIAGNOSTICS discipline).
        let text = err.to_string();
        assert!(!text.contains("ftp://bad.example"), "{text}");
        assert!(!text.contains("bad.example"), "{text}");
    }

    // ===== (4) fail-closed shapes =====

    #[test]
    fn wrong_shapes_fail_closed() {
        // A number where a string list belongs.
        let section = json_map(r#"{"nameserver": 42}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A nested list inside the list.
        let section = json_map(r#"{"nameserver": [["1.1.1.1"]]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An empty item.
        let section = json_map(r#"{"nameserver": ["1.1.1.1", ""]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A list where the enhanced-mode string belongs.
        let section = json_map(r#"{"enhanced-mode": ["fake-ip"]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An unknown enhanced-mode value.
        let section = json_map(r#"{"enhanced-mode": "hybrid"}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "dns.enhanced-mode"
        ));
        // A non-bool gate.
        let section = json_map(r#"{"use-hosts": "yes"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A negative ttl.
        let section = json_map(r#"{"fake-ip-ttl": -1}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-string fallback-filter field.
        let section = json_map(r#"{"fallback-filter": {"geoip": 1}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-mapping fallback-filter.
        let section = json_map(r#"{"fallback-filter": "geoip"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-mapping nameserver-policy.
        let section = json_map(r#"{"nameserver-policy": ["x"]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-string policy value.
        let section = json_map(r#"{"nameserver-policy": {"x.example": 42}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
    }

    #[test]
    fn fake_ip_range_shapes() {
        // IPv6 prefix refuses (config.go:1496-1498 parity).
        let section = json_map(r#"{"fake-ip-range": "2001:db8::/64"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-CIDR string refuses.
        let section = json_map(r#"{"fake-ip-range": "not-a-cidr"}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(!err.to_string().contains("not-a-cidr"));
        // A number refuses.
        let section = json_map(r#"{"fake-ip-range": 16}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // Empty string = the reference default spelling.
        let section = json_map(r#"{"fake-ip-range": ""}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("empty maps");
        assert_eq!(mapping.raw.fake_ip_range, "");
        // A valid prefix maps (and feeds the policy layer default).
        let section = json_map(r#"{"fake-ip-range": "10.0.0.0/8"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("valid maps");
        assert_eq!(mapping.raw.fake_ip_range, "10.0.0.0/8");
    }

    #[test]
    fn bootstrap_pure_ip_rule() {
        // Named hosts refuse (the bootstrap cycle the three-layer
        // model forbids — config.go:1475-1489).
        let section = json_map(r#"{"default-nameserver": ["dns.google"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. }
                if field == "dns.default-nameserver[0]"
        ));
        assert!(!err.to_string().contains("dns.google"));
        // DoH/DoT URLs with named hosts refuse too (the host is not an IP).
        let section = json_map(r#"{"default-nameserver": ["https://doh.example/dns-query"]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // IP literals (with schemes/ports) and `system` pass. Bracketed
        // IPv6 rides the scheme form: the bare form follows
        // parse_endpoint's bare-IP rule (brackets are URL syntax —
        // the reference re-prepends udp:// via parsePureDNSServer,
        // config.go:1319-1340; the Aeris bare branch stays strict).
        let section = json_map(
            r#"{"default-nameserver": ["1.1.1.1", "udp://2.2.2.2:5353", "system", "udp://[::1]:5353"]}"#,
        );
        assert!(map_dns_config(Some(&section), None, &[]).is_ok());
    }

    #[test]
    fn policy_pattern_shapes() {
        // An empty key refuses (the gate hosts...key parity).
        let section = json_map(r#"{"nameserver-policy": {"": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A key that normalises empty refuses.
        let section = json_map(r#"{"nameserver-policy": {".": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An empty comma subkey refuses.
        let section = json_map(r#"{"nameserver-policy": {"a.example,": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An empty endpoint list is gate-legal (the reference keeps the
        // pair with empty nameservers).
        let section = json_map(r#"{"nameserver-policy": {"a.example": []}}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.policy_pairs.len(), 1);
        assert!(mapping.raw.policy_pairs[0].1.is_empty());
        // A scalar string value maps (the gate scalar form).
        let section = json_map(r#"{"nameserver-policy": {"a.example": "1.1.1.1"}}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.policy_pairs[0].1, vec!["1.1.1.1".to_owned()]);
    }

    #[test]
    fn hosts_shape_failures() {
        // A domain value refuses (no RawDnsConfig slot).
        let section = json_map(r#"{"static.test": "not-an-ip"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(!err.to_string().contains("not-an-ip"));
        // An empty list refuses (the gate hosts[] parity).
        let section = json_map(r#"{"static.test": []}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // A number value refuses.
        let section = json_map(r#"{"static.test": 42}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // An empty key refuses.
        let section = json_map(r#"{"": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // A key normalising empty refuses.
        let section = json_map(r#"{"..": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
    }

    #[test]
    fn hosts_duplicates_refuse() {
        let section = json_map(r#"{"A.test": "10.0.0.1", "a.test": "10.0.0.2"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts[]"
        ));
    }

    // ===== the lan branch =====

    #[test]
    fn lan_marker_expands_to_first_suitable_address() {
        let section = json_map(
            r#"{"router.test": "lan", "listed": ["lan"], "mixed": ["10.0.0.1", "10.0.0.2"]}"#,
        );
        let lan = fixture_lan_addresses();
        let mapping = map_dns_config(None, Some(&section), &lan).expect("maps");
        // The first suitable injected address (loopback/link-local skipped).
        assert_eq!(
            mapping.raw.hosts.get("router.test"),
            Some(&IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)))
        );
        // The list form of the marker behaves the same.
        assert_eq!(
            mapping.raw.hosts.get("listed"),
            Some(&IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)))
        );
        // The first IP literal wins for multi-address entries.
        assert_eq!(
            mapping.raw.hosts.get("mixed"),
            Some(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn lan_without_addresses_refuses() {
        let section = json_map(r#"{"router.test": "lan"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts[]"
        ));
        // Only loopback/link-local injected: still refuses.
        let lan = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        assert!(map_dns_config(None, Some(&section), &lan).is_err());
    }

    #[test]
    fn link_local_filter_covers_fe80() {
        // fe80::/10 — the v6 link-local prefix (the IsLinkLocalUnicast
        // parity): fe80::1 refuses as unsuitable, the next address wins.
        let section = json_map(r#"{"router.test": "lan"}"#);
        let lan = vec![
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("febf::1".parse().unwrap()), // still link-local (fe80::/10)
            IpAddr::V6("2001:db8::1".parse().unwrap()), // suitable
        ];
        let mapping = map_dns_config(None, Some(&section), &lan).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("router.test"),
            Some(&IpAddr::V6("2001:db8::1".parse().unwrap()))
        );
    }

    // ===== (5) diagnostics without values =====

    #[test]
    fn diagnostics_carry_no_profile_values() {
        // Distinctive fixture values in failing positions.
        let section = json_map(
            r#"{
                "enhanced-mode": "secret-mode.example",
                "nameserver": ["https://secret-resolver.example/dns-query"],
                "default-nameserver": ["secret-bootstrap.example"]
            }"#,
        );
        // enhanced-mode fails first (the sorted field order) — but
        // check every surface independently.
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        let text = err.to_string();
        assert!(!text.contains("secret-mode.example"), "{text}");
        assert!(!text.contains("secret-resolver.example"), "{text}");
        assert!(!text.contains("secret-bootstrap.example"), "{text}");
        // The endpoint failure surface (enhanced-mode fixed): a bad
        // scheme refuses without the URL text.
        let section = json_map(r#"{"nameserver": ["ftp://secret-resolver.example"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(!err.to_string().contains("secret-resolver.example"));
        // The hosts surface.
        let section = json_map(r#"{"secret.test": "secret-value"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(!err.to_string().contains("secret.test"));
        assert!(!err.to_string().contains("secret-value"));
        // The warnings carry key identities only.
        let section = json_map(r#"{"listen": "secret-listen.example", "prefer-h3": true}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        let rendered = format!("{:?}", mapping.warnings);
        assert!(!rendered.contains("secret-listen.example"), "{rendered}");
    }

    // ===== (6) determinism =====

    #[test]
    fn mapping_is_deterministic() {
        let lan = fixture_lan_addresses();
        let first = map_fixture(FULL_FIXTURE, &lan).expect("maps");
        let second = map_fixture(FULL_FIXTURE, &lan).expect("maps");
        assert_eq!(first, second);
        // The warning order rides the sorted key iteration.
        let section = json_map(
            r#"{"prefer-h3": true, "cache-max-size": 4096, "listen": ":53", "unknown-key": 1}"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.warnings,
            vec![
                DnsWarning::KeyDeferred {
                    key: "dns.cache-max-size"
                },
                DnsWarning::KeyDeferred { key: "dns.listen" },
                DnsWarning::KeyDeferred {
                    key: "dns.prefer-h3"
                },
            ]
        );
    }

    // ===== the scalar tolerance + null discipline =====

    #[test]
    fn scalar_string_reads_as_one_element_list() {
        let section = json_map(r#"{"nameserver": "1.1.1.1", "fallback": "tls://8.8.8.8"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.nameserver, vec!["1.1.1.1".to_owned()]);
        assert_eq!(mapping.raw.fallback, vec!["tls://8.8.8.8".to_owned()]);
        // An empty scalar refuses (the empty-item discipline).
        let section = json_map(r#"{"nameserver": ""}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
    }

    #[test]
    fn null_discipline_mirrors_the_gate() {
        // List fields: null reads as empty (the FlClashX parity).
        let section = json_map(r#"{"nameserver": null, "fallback": null, "fake-ip-filter": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.nameserver.is_empty());
        assert!(mapping.raw.fallback.is_empty());
        assert!(mapping.raw.fake_ip_filter.is_empty());
        // Optional-bool fields: null reads as not set (the defaults).
        let section = json_map(r#"{"use-hosts": null, "use-system-hosts": null, "dnssec": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.use_hosts);
        assert!(mapping.raw.use_system_hosts);
        assert!(!mapping.raw.dnssec);
        // Strict-bool fields refuse null (the gate bool_field parity).
        let section = json_map(r#"{"enable": null}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        let section = json_map(r#"{"respect-rules": null}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // enhanced-mode refuses null (the gate nonempty parity).
        let section = json_map(r#"{"enhanced-mode": null}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // fake-ip-range/ttl: null reads as absent (the gate skips null).
        let section = json_map(r#"{"fake-ip-range": null, "fake-ip-ttl": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.fake_ip_range, "");
        assert_eq!(mapping.raw.fake_ip_ttl, 1);
        // A null hosts VALUE refuses (the entry shape discipline; the
        // null SECTION case rides the accessor — as_object yields None).
        let section = json_map(r#"{"static.test": null}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
    }

    #[test]
    fn fake_ip_filter_absent_keeps_the_reference_default() {
        // Срез 12-30 (паритет-кандидат C6-TUN): ABSENT keeps the
        // reference default (three MS NCSI/ConnectTest hosts,
        // config.go:533-537) — Windows network detection keeps
        // working under fake-ip mode without an explicit filter.
        let section = json_map(r#"{"nameserver": "1.1.1.1"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.fake_ip_filter,
            vec![
                "dns.msftncsi.com".to_owned(),
                "www.msftncsi.com".to_owned(),
                "www.msftconnecttest.com".to_owned()
            ]
        );
        // An explicit null still reads as empty (FlClashX parity).
        let section = json_map(r#"{"nameserver": "1.1.1.1", "fake-ip-filter": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.fake_ip_filter.is_empty());
        // An explicit list is unchanged.
        let section =
            json_map(r#"{"nameserver": "1.1.1.1", "fake-ip-filter": ["filtered.example"]}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.fake_ip_filter,
            vec!["filtered.example".to_owned()]
        );
    }

    // ===== the deferral warnings =====

    #[test]
    fn deferred_keys_warn_unknown_keys_ignore() {
        let section = json_map(
            r#"{"prefer-h3": true, "ipv6": false, "listen": ":7874", "cache-algorithm": "x",
                "experimental-key": {"nested": true}}"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        // Sorted order; the unknown key is ignored (the house pattern).
        assert_eq!(
            mapping.warnings,
            vec![
                DnsWarning::KeyDeferred {
                    key: "dns.cache-algorithm"
                },
                DnsWarning::KeyDeferred { key: "dns.ipv6" },
                DnsWarning::KeyDeferred { key: "dns.listen" },
                DnsWarning::KeyDeferred {
                    key: "dns.prefer-h3"
                },
            ]
        );
        // Null values do not defer (not set).
        let section = json_map(r#"{"prefer-h3": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.warnings.is_empty());
    }

    #[test]
    fn fallback_filter_geosite_defers() {
        let section = json_map(
            r#"{"fallback-filter": {"geosite": ["cn"], "domain": ["+.example"]}, "listen": ":53"}"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        // The geosite deferral lands at its key's sorted position
        // (fallback-filter < listen).
        assert_eq!(
            mapping.warnings,
            vec![
                DnsWarning::KeyDeferred {
                    key: "dns.fallback-filter.geosite"
                },
                DnsWarning::KeyDeferred { key: "dns.listen" },
            ]
        );
        // An empty geosite list does not defer.
        let section = json_map(r#"{"fallback-filter": {"geosite": []}}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.warnings.is_empty());
    }

    // ===== hosts normalisation =====

    #[test]
    fn hosts_keys_normalise() {
        let section = json_map(r#"{"Static.TEST.": "10.0.0.1", "Mixed.Example": "10.0.0.2"}"#);
        let mapping = map_dns_config(None, Some(&section), &[]).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("static.test"),
            Some(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert_eq!(
            mapping.raw.hosts.get("mixed.example"),
            Some(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
        // The policy layer hits the normalised keys (query lowercase).
        let policy = DnsPolicy::from_config(&mapping.raw).expect("policy");
        assert!(matches!(
            policy.chain_for("STATIC.test"),
            aeris_dns::ResolutionPlan::Hosts(_)
        ));
    }
}
