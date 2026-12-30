//! Typed TUN configuration model (C.1 slice).
//!
//! Reference basis (clean-room semantics research, pinned revisions):
//! - Mihomo `af0c8cd6` (v1.19.35) `config.RawTun` — the full raw field
//!   set; `DefaultRawConfig().Tun` — the reference defaults;
//!   `parseTun` — the derived IPv4 address rule (fake-ip range address
//!   re-prefixed to /30, default `198.18.0.1/16` when unset) and the
//!   `LC.Tun` resolved shape; `parseIPV6` — the IPv6 gate (top-level
//!   `ipv6` flag + host capability probe clear the IPv6 addresses);
//!   `config/utils.go verifyIP6` — the capability probe semantics.
//! - sing-tun / mihomo `common/utils` range grammar — `200`, `200-400`,
//!   per-element parsing, inverted-pair swap, unsigned endpoints.
//!
//! Divergences from the reference (each fail-closed, D-35 posture):
//! - Default `stack` is absent (resolves through `auto` with explicit
//!   diagnostics) instead of the reference's explicit `mips`: DEFAULTS
//!   forbids RIPS-as-default before stability confirmation.
//! - Range endpoints beyond the target width are rejected instead of
//!   silently wrapping through the u64 cast (`parseUnsigned` + T cast).
//! - Whitespace-only range elements are skipped instead of materialising
//!   a meaningless `0-0` range.
//! - Prefix lengths require pure ASCII digits WITHOUT leading zeros
//!   (B3 fix, owner Q13 «отказ ведущих нулей префикса (netip-точная)»:
//!   the reference `netip.ParsePrefix` refuses both a `+` sign and a
//!   leading-zero spelling — "bad bits after slash", go1.27.1-confirmed;
//!   bare `0` is the only zero spelling netip accepts).
//! - Negative `udp-timeout`/`icmp-timeout` are rejected (the reference
//!   passes them through unchecked).
//! - Explicit `tun.mtu` is validated against the device domain
//!   (68..=65535, C.7b) — the reference passes the raw `uint32`
//!   through unchecked; absent selects the documented stack default
//!   ([`TunConfig::effective_mtu`]).
//! - `tun.route-exclude-action` is an Aeris EXTENSION key (D-58): the
//!   reference carries NO packet-path exclusion filter at all (the
//!   exclusion lists are routing-level only); the default `drop`
//!   keeps the forwarder's fail-closed no-leak posture, `direct` /
//!   `pipeline` are the owner opt-ins.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::congestion::{CongestionAlgorithm, CongestionParseNote};
use crate::device::{DEFAULT_TUN_MTU, validate_mtu};
use crate::error::TunError;
use crate::stack::{ParseNote, TunStack};

/// Reference default fake-ip range address (mihomo `DefaultRawConfig`:
/// `dns.fake-ip-range: 198.18.0.1/16`); only its address feeds the
/// derived TUN IPv4 prefix.
const DEFAULT_FAKE_IP_RANGE_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// Reference default `inet6-address` (`DefaultRawConfig().Tun`).
const DEFAULT_INET6_ADDRESS: &str = "fdfe:dcba:9876::1/126";

/// An IPv4 CIDR prefix (address + prefix length). Mirrors the role of
/// `netip.Prefix` for the v4 fields without a new dependency; the
/// address is kept verbatim (no masking), matching `netip` semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    /// Network address as written (unmasked).
    pub addr: Ipv4Addr,
    /// Prefix length in bits (0..=32).
    pub bits: u8,
}

/// An IPv6 CIDR prefix (address + prefix length); see [`Ipv4Cidr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    /// Network address as written (unmasked).
    pub addr: Ipv6Addr,
    /// Prefix length in bits (0..=128).
    pub bits: u8,
}

/// A CIDR prefix of either address family — the typed mirror of the
/// reference `[]netip.Prefix` fields that accept mixed input (mihomo
/// `RawTun.RouteAddress`/`RouteExcludeAddress`, pinned rev `af0c8cd6`).
/// The family split mirrors the reference `Filter(Is4)`/`Filter(Is6)`
/// cut (mihomo `listener/sing_tun/server.go`): a pure dotted-quad
/// spelling is IPv4, everything else `netip` would parse (including
/// IPv4-mapped v6 spellings such as `::ffff:1.2.3.4`) is IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpCidr {
    /// IPv4 variant.
    V4(Ipv4Cidr),
    /// IPv6 variant.
    V6(Ipv6Cidr),
}

/// An inclusive range of unsigned endpoints (UID / port lists).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsignedRange {
    /// Lower endpoint (inclusive).
    pub start: u64,
    /// Upper endpoint (inclusive).
    pub end: u64,
}

impl UnsignedRange {
    /// Whether `value` falls inside the range (parity with
    /// `utils.Range.Contains`).
    pub fn contains(self, value: u64) -> bool {
        (self.start..=self.end).contains(&value)
    }
}

fn invalid(field: &'static str, reason: String) -> TunError {
    TunError::InvalidField { field, reason }
}

/// Parse an IPv4 CIDR prefix (`a.b.c.d/len`). Fail-closed on anything
/// the reference `netip.ParsePrefix` would reject, plus the documented
/// sign/whitespace divergences above.
fn parse_ipv4_cidr(value: &str, field: &'static str) -> Result<Ipv4Cidr, TunError> {
    let (addr_part, bits_part) = value.split_once('/').ok_or_else(|| {
        invalid(
            field,
            format!("\"{value}\" is not a CIDR prefix (missing \"/\")"),
        )
    })?;
    let addr: Ipv4Addr = addr_part.parse().map_err(|_| {
        invalid(
            field,
            format!("\"{addr_part}\" is not a valid IPv4 address"),
        )
    })?;
    let bits = parse_prefix_bits(bits_part, field)?;
    if bits > 32 {
        return Err(invalid(
            field,
            format!("IPv4 prefix length {bits} exceeds 32"),
        ));
    }
    Ok(Ipv4Cidr { addr, bits })
}

/// Parse an IPv6 CIDR prefix (`v6/len`); zone identifiers are rejected
/// (stricter than the reference `netip.ParseAddr`, which would accept a
/// zone on link-local addresses — documented, fail-closed direction).
fn parse_ipv6_cidr(value: &str, field: &'static str) -> Result<Ipv6Cidr, TunError> {
    let (addr_part, bits_part) = value.split_once('/').ok_or_else(|| {
        invalid(
            field,
            format!("\"{value}\" is not a CIDR prefix (missing \"/\")"),
        )
    })?;
    let addr: Ipv6Addr = addr_part.parse().map_err(|_| {
        invalid(
            field,
            format!("\"{addr_part}\" is not a valid IPv6 address"),
        )
    })?;
    let bits = parse_prefix_bits(bits_part, field)?;
    if bits > 128 {
        return Err(invalid(
            field,
            format!("IPv6 prefix length {bits} exceeds 128"),
        ));
    }
    Ok(Ipv6Cidr { addr, bits })
}

/// Parse a CIDR prefix of either family (mixed `route-address` lists).
/// Pure dotted-quad spellings resolve to IPv4 first; everything else
/// that `netip` would parse as IPv6 (including `::ffff:a.b.c.d`
/// v4-mapped forms, which `netip.Is4()` rejects) resolves to IPv6 —
/// parity with the reference family split.
fn parse_ip_cidr(value: &str, field: &'static str) -> Result<IpCidr, TunError> {
    let (addr_part, bits_part) = value.split_once('/').ok_or_else(|| {
        invalid(
            field,
            format!("\"{value}\" is not a CIDR prefix (missing \"/\")"),
        )
    })?;
    if let Ok(addr) = addr_part.parse::<Ipv4Addr>() {
        let bits = parse_prefix_bits(bits_part, field)?;
        if bits > 32 {
            return Err(invalid(
                field,
                format!("IPv4 prefix length {bits} exceeds 32"),
            ));
        }
        return Ok(IpCidr::V4(Ipv4Cidr { addr, bits }));
    }
    if let Ok(addr) = addr_part.parse::<Ipv6Addr>() {
        let bits = parse_prefix_bits(bits_part, field)?;
        if bits > 128 {
            return Err(invalid(
                field,
                format!("IPv6 prefix length {bits} exceeds 128"),
            ));
        }
        return Ok(IpCidr::V6(Ipv6Cidr { addr, bits }));
    }
    Err(invalid(
        field,
        format!("\"{addr_part}\" is not a valid IPv4 or IPv6 address"),
    ))
}

/// Prefix-length grammar: pure ASCII digits (no sign, no whitespace),
/// parsed without width overflow. Leading zeros are refused (B3, owner
/// Q13 — netip-exact): the reference `netip.ParsePrefix` rejects
/// "024"/"08" with "bad bits after slash" (go1.27.1-confirmed); bare
/// "0" is the only leading-zero spelling netip accepts. The gate
/// (`aeris-config::check_ip_prefix`) carries the identical check — the
/// two layers never disagree (the route-exclude-action precedent).
fn parse_prefix_bits(value: &str, field: &'static str) -> Result<u8, TunError> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(invalid(
            field,
            format!("\"{value}\" is not a valid prefix length"),
        ));
    }
    let parsed: u32 = value
        .parse()
        .map_err(|_| invalid(field, format!("prefix length \"{value}\" is out of range")))?;
    u8::try_from(parsed)
        .map_err(|_| invalid(field, format!("prefix length \"{value}\" is out of range")))
}

/// Parse a bare IP address (loopback-address fields hold addresses, not
/// prefixes — parity with `[]netip.Addr`).
fn parse_ip_addr(value: &str, field: &'static str) -> Result<IpAddr, TunError> {
    if let Ok(v4) = value.parse::<Ipv4Addr>() {
        return Ok(IpAddr::V4(v4));
    }
    if let Ok(v6) = value.parse::<Ipv6Addr>() {
        return Ok(IpAddr::V6(v6));
    }
    Err(invalid(
        field,
        format!("\"{value}\" is not a valid IP address"),
    ))
}

/// Parse one range endpoint. The reference trims the bracket/space cutset
/// (`strings.Trim(part, "[ ]")`) then `strconv.ParseUint`s the result;
/// Aeris additionally enforces the target width (no silent wrap).
fn parse_range_endpoint(raw: &str, max: u64, field: &'static str) -> Result<u64, TunError> {
    let trimmed = raw.trim_matches(['[', ' ', ']']);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(field, format!("invalid range endpoint \"{raw}\"")));
    }
    let value: u64 = trimmed
        .parse()
        .map_err(|_| invalid(field, format!("range endpoint \"{raw}\" is out of range")))?;
    if value > max {
        return Err(invalid(
            field,
            format!("range endpoint {value} exceeds maximum {max}"),
        ));
    }
    Ok(value)
}

/// Parse one range element of a UID/port-range list: `200` or `200-400`
/// (parity with `utils.newIntRange`; inverted pairs swap instead of
/// failing, parity with `utils.NewRange`).
fn parse_unsigned_range(
    spec: &str,
    max: u64,
    field: &'static str,
) -> Result<UnsignedRange, TunError> {
    let parts: Vec<&str> = spec.split('-').collect();
    match parts.as_slice() {
        [single] => {
            let start = parse_range_endpoint(single, max, field)?;
            Ok(UnsignedRange { start, end: start })
        }
        [start_raw, end_raw] => {
            let start = parse_range_endpoint(start_raw, max, field)?;
            let end = parse_range_endpoint(end_raw, max, field)?;
            if start > end {
                Ok(UnsignedRange {
                    start: end,
                    end: start,
                })
            } else {
                Ok(UnsignedRange { start, end })
            }
        }
        _ => Err(invalid(
            field,
            format!("more than one '-' in range \"{spec}\""),
        )),
    }
}

/// Parse a UID/port-range list. Empty elements are skipped (parity with
/// `newIntRangesFromList`); whitespace-only elements are skipped too —
/// documented divergence (the reference would materialise a `0-0`
/// range).
fn parse_unsigned_ranges(
    list: &[String],
    max: u64,
    field: &'static str,
) -> Result<Vec<UnsignedRange>, TunError> {
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_unsigned_range(trimmed, max, field)?);
    }
    Ok(out)
}

/// Maximum endpoint value for UID ranges (`uint32` in the reference).
const UID_MAX: u64 = u32::MAX as u64;
/// Maximum endpoint value for port ranges (`uint16` in the reference).
const PORT_MAX: u64 = u16::MAX as u64;

/// Raw TUN configuration as it arrives from the YAML boundary — the
/// typed mirror of the reference `config.RawTun` field set (pinned
/// revision `af0c8cd6`). The bridge layer (P3-E integration) fills it
/// from the parsed config document; [`TunConfig::from_raw`] then
/// validates and derives the resolved model.
///
/// Fields absent from the reference `RawTun` are NOT accepted here;
/// fields the reference marks platform-only (darwin `recvmsgx`/`sendmsgx`,
/// Android user/package lists) are kept for config parity and documented
/// inert on Windows.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)] // parity field set: consumers land with C.2+/P3-E.
pub struct RawTunConfig {
    /// `tun.enable`.
    pub enable: bool,
    /// `tun.device` (explicit adapter name; empty = auto).
    pub device: String,
    /// `tun.stack` raw spelling (approved set, case-insensitive).
    pub stack: String,
    /// `tun.dns-mode` (opaque at the config layer — parity).
    pub dns_mode: String,
    /// `tun.dns-hijack` entries (parsed at the device layer).
    pub dns_hijack: Vec<String>,
    /// `tun.auto-route`.
    pub auto_route: bool,
    /// `tun.auto-detect-interface`.
    pub auto_detect_interface: bool,
    /// `tun.mtu` (absent = stack default; see
    /// [`TunConfig::effective_mtu`]). Explicit values are validated
    /// against the device domain at build time (C.7b).
    pub mtu: Option<u32>,
    /// `tun.gso`.
    pub gso: bool,
    /// `tun.gso-max-size`.
    pub gso_max_size: Option<u32>,
    /// `tun.inet6-address` CIDR list (the reference comments `inet4-address`
    /// out of `RawTun`: the IPv4 side is derived, see [`TunConfig`]).
    pub inet6_address: Vec<String>,
    /// `tun.iproute2-table-index` (Linux; kept for parity).
    pub iproute2_table_index: Option<i32>,
    /// `tun.iproute2-rule-index` (Linux; kept for parity).
    pub iproute2_rule_index: Option<i32>,
    /// `tun.auto-redirect`.
    pub auto_redirect: bool,
    /// `tun.auto-redirect-input-mark`.
    pub auto_redirect_input_mark: Option<u32>,
    /// `tun.auto-redirect-output-mark`.
    pub auto_redirect_output_mark: Option<u32>,
    /// `tun.auto-redirect-iproute2-fallback-rule-index` (Linux).
    pub auto_redirect_iproute2_fallback_rule_index: Option<i32>,
    /// `tun.loopback-address` bare-IP list.
    pub loopback_address: Vec<String>,
    /// `tun.strict-route`.
    pub strict_route: bool,
    /// `tun.route-address` CIDR list.
    pub route_address: Vec<String>,
    /// `tun.route-address-set` rule-set references (resolved by the
    /// routing layer; opaque here — parity).
    pub route_address_set: Vec<String>,
    /// `tun.route-exclude-address` CIDR list.
    pub route_exclude_address: Vec<String>,
    /// `tun.route-exclude-action` raw spelling (Aeris extension, D-58:
    /// `drop`/`direct`/`pipeline`, case-insensitive; empty = absent →
    /// [`RouteExcludeAction::Drop`]).
    pub route_exclude_action: String,
    /// `tun.route-exclude-address-set` rule-set references.
    pub route_exclude_address_set: Vec<String>,
    /// `tun.include-interface` names.
    pub include_interface: Vec<String>,
    /// `tun.exclude-interface` names.
    pub exclude_interface: Vec<String>,
    /// `tun.include-uid` list.
    pub include_uid: Vec<u32>,
    /// `tun.include-uid-range` list (range grammar).
    pub include_uid_range: Vec<String>,
    /// `tun.exclude-uid` list.
    pub exclude_uid: Vec<u32>,
    /// `tun.exclude-uid-range` list.
    pub exclude_uid_range: Vec<String>,
    /// `tun.exclude-src-port` list.
    pub exclude_src_port: Vec<u16>,
    /// `tun.exclude-src-port-range` list.
    pub exclude_src_port_range: Vec<String>,
    /// `tun.exclude-dst-port` list.
    pub exclude_dst_port: Vec<u16>,
    /// `tun.exclude-dst-port-range` list.
    pub exclude_dst_port_range: Vec<String>,
    /// `tun.include-android-user` (Android-only; inert on Windows).
    pub include_android_user: Vec<i32>,
    /// `tun.include-package` (Android-only; inert on Windows).
    pub include_package: Vec<String>,
    /// `tun.exclude-package` (Android-only; inert on Windows).
    pub exclude_package: Vec<String>,
    /// `tun.include-mac-address` list.
    pub include_mac_address: Vec<String>,
    /// `tun.exclude-mac-address` list.
    pub exclude_mac_address: Vec<String>,
    /// `tun.endpoint-independent-nat`.
    pub endpoint_independent_nat: bool,
    /// `tun.udp-timeout` (nanoseconds in the reference stack options).
    pub udp_timeout: Option<i64>,
    /// `tun.icmp-timeout` (nanoseconds).
    pub icmp_timeout: Option<i64>,
    /// `tun.disable-icmp-forwarding`.
    pub disable_icmp_forwarding: bool,
    /// `tun.congestion-controller` (raw YAML spelling; parsed into
    /// [`CongestionAlgorithm`] at the config layer, C.4b).
    pub congestion_controller: String,
    /// `tun.file-descriptor` (inherited TUN fd).
    pub file_descriptor: Option<i32>,
    /// `tun.inet4-route-address` CIDR list.
    pub inet4_route_address: Vec<String>,
    /// `tun.inet6-route-address` CIDR list.
    pub inet6_route_address: Vec<String>,
    /// `tun.inet4-route-exclude-address` CIDR list.
    pub inet4_route_exclude_address: Vec<String>,
    /// `tun.inet6-route-exclude-address` CIDR list.
    pub inet6_route_exclude_address: Vec<String>,
    /// `tun.recvmsgx` (darwin-only; inert on Windows).
    pub recvmsgx: bool,
    /// `tun.sendmsgx` (darwin-only; inert on Windows).
    pub sendmsgx: bool,
    /// `tun.processors-per-channel` (non-public reference knob; kept for
    /// config parity, consumed by the native stack where applicable).
    pub processors_per_channel: Option<i32>,
}

impl Default for RawTunConfig {
    /// Reference defaults (`DefaultRawConfig().Tun`, pinned rev), with
    /// the documented stack divergence: the reference default is an
    /// explicit `mips`; Aeris leaves the spelling absent so resolution
    /// goes through `auto` with explicit diagnostics (DEFAULTS forbids
    /// RIPS-as-default before stability confirmation).
    fn default() -> Self {
        Self {
            enable: false,
            device: String::new(),
            stack: String::new(),
            dns_mode: String::new(),
            // Reference default hijacks all DNS queries.
            dns_hijack: vec!["0.0.0.0:53".to_owned()],
            auto_route: true,
            auto_detect_interface: true,
            mtu: None,
            gso: false,
            gso_max_size: None,
            inet6_address: vec![DEFAULT_INET6_ADDRESS.to_owned()],
            iproute2_table_index: None,
            iproute2_rule_index: None,
            auto_redirect: false,
            auto_redirect_input_mark: None,
            auto_redirect_output_mark: None,
            auto_redirect_iproute2_fallback_rule_index: None,
            loopback_address: Vec::new(),
            strict_route: false,
            route_address: Vec::new(),
            route_address_set: Vec::new(),
            route_exclude_address: Vec::new(),
            route_exclude_action: String::new(),
            route_exclude_address_set: Vec::new(),
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            include_uid: Vec::new(),
            include_uid_range: Vec::new(),
            exclude_uid: Vec::new(),
            exclude_uid_range: Vec::new(),
            exclude_src_port: Vec::new(),
            exclude_src_port_range: Vec::new(),
            exclude_dst_port: Vec::new(),
            exclude_dst_port_range: Vec::new(),
            include_android_user: Vec::new(),
            include_package: Vec::new(),
            exclude_package: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            endpoint_independent_nat: false,
            udp_timeout: None,
            icmp_timeout: None,
            disable_icmp_forwarding: false,
            congestion_controller: String::new(),
            file_descriptor: None,
            inet4_route_address: Vec::new(),
            inet6_route_address: Vec::new(),
            inet4_route_exclude_address: Vec::new(),
            inet6_route_exclude_address: Vec::new(),
            recvmsgx: true,
            sendmsgx: false,
            processors_per_channel: Some(1),
        }
    }
}

/// External inputs the reference reads from the surrounding config and
/// host at parse time (injected here so the model stays pure and unit
/// -testable; the runtime layer fills them with real probes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunBuildOptions {
    /// `dns.fake-ip-range` as validated by the aeris-dns layer; `None`
    /// (unset/invalid upstream) selects the reference default address
    /// `198.18.0.1` (parity: `parseTun` falls back to `198.18.0.1/16`).
    pub fake_ip_range: Option<Ipv4Cidr>,
    /// Top-level general `ipv6` flag (reference `RawConfig.IPv6`,
    /// default true) — first input of the `parseIPV6` gate.
    pub ipv6: bool,
    /// Host IPv6 capability (reference `verifyIP6()`: a global-unicast
    /// IPv6 interface exists, or interface enumeration failed). Injected
    /// by the runtime layer; unit tests set it explicitly.
    pub ipv6_capable: bool,
}

impl Default for TunBuildOptions {
    fn default() -> Self {
        Self {
            fake_ip_range: None,
            ipv6: true,
            ipv6_capable: true,
        }
    }
}

/// Resolved, validated TUN configuration consumed by the device layer
/// (C.2) and the routing integration (P3-E). Field coverage mirrors the
/// reference `LC.Tun` resolved shape (pinned rev `af0c8cd6`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)] // parity field set: consumers land with C.2+/P3-E.
pub struct TunConfig {
    /// `tun.enable`.
    pub enable: bool,
    /// `tun.device`.
    pub device: String,
    /// Resolved stack mode.
    pub stack: TunStack,
    /// How the raw stack spelling resolved (diagnostics material for
    /// [`crate::resolve`]).
    pub stack_parse_note: ParseNote,
    /// `tun.dns-mode` (opaque).
    pub dns_mode: String,
    /// `tun.dns-hijack`.
    pub dns_hijack: Vec<String>,
    /// `tun.auto-route`.
    pub auto_route: bool,
    /// `tun.auto-detect-interface`.
    pub auto_detect_interface: bool,
    /// `tun.mtu`.
    pub mtu: Option<u32>,
    /// `tun.gso`.
    pub gso: bool,
    /// `tun.gso-max-size`.
    pub gso_max_size: Option<u32>,
    /// Derived addressing: exactly one IPv4 prefix — the fake-ip range
    /// address re-prefixed to /30 (reference `parseTun` parity; the
    /// address is NOT masked, parity with `netip.PrefixFrom`).
    pub inet4_address: Vec<Ipv4Cidr>,
    /// `tun.inet6-address` after the `parseIPV6` gate (empty when the
    /// top-level `ipv6` flag is off or the host lacks IPv6).
    pub inet6_address: Vec<Ipv6Cidr>,
    /// `tun.iproute2-table-index`.
    pub iproute2_table_index: Option<i32>,
    /// `tun.iproute2-rule-index`.
    pub iproute2_rule_index: Option<i32>,
    /// `tun.auto-redirect`.
    pub auto_redirect: bool,
    /// `tun.auto-redirect-input-mark`.
    pub auto_redirect_input_mark: Option<u32>,
    /// `tun.auto-redirect-output-mark`.
    pub auto_redirect_output_mark: Option<u32>,
    /// `tun.auto-redirect-iproute2-fallback-rule-index`.
    pub auto_redirect_iproute2_fallback_rule_index: Option<i32>,
    /// `tun.loopback-address`.
    pub loopback_address: Vec<IpAddr>,
    /// `tun.strict-route`.
    pub strict_route: bool,
    /// `tun.route-address` (mixed-family list; the reference type is
    /// `[]netip.Prefix`).
    pub route_address: Vec<IpCidr>,
    /// `tun.route-address-set`.
    pub route_address_set: Vec<String>,
    /// `tun.route-exclude-address` (mixed-family list).
    pub route_exclude_address: Vec<IpCidr>,
    /// `tun.route-exclude-action` (typed; D-58 — the action for an
    /// excluded destination that reached the device).
    pub route_exclude_action: RouteExcludeAction,
    /// `tun.route-exclude-address-set`.
    pub route_exclude_address_set: Vec<String>,
    /// `tun.include-interface`.
    pub include_interface: Vec<String>,
    /// `tun.exclude-interface`.
    pub exclude_interface: Vec<String>,
    /// `tun.include-uid`.
    pub include_uid: Vec<u32>,
    /// `tun.include-uid-range` (parsed, u32-bounded).
    pub include_uid_range: Vec<UnsignedRange>,
    /// `tun.exclude-uid`.
    pub exclude_uid: Vec<u32>,
    /// `tun.exclude-uid-range` (parsed, u32-bounded).
    pub exclude_uid_range: Vec<UnsignedRange>,
    /// `tun.exclude-src-port`.
    pub exclude_src_port: Vec<u16>,
    /// `tun.exclude-src-port-range` (parsed, u16-bounded).
    pub exclude_src_port_range: Vec<UnsignedRange>,
    /// `tun.exclude-dst-port`.
    pub exclude_dst_port: Vec<u16>,
    /// `tun.exclude-dst-port-range` (parsed, u16-bounded).
    pub exclude_dst_port_range: Vec<UnsignedRange>,
    /// `tun.include-android-user` (inert on Windows).
    pub include_android_user: Vec<i32>,
    /// `tun.include-package` (inert on Windows).
    pub include_package: Vec<String>,
    /// `tun.exclude-package` (inert on Windows).
    pub exclude_package: Vec<String>,
    /// `tun.include-mac-address`.
    pub include_mac_address: Vec<String>,
    /// `tun.exclude-mac-address`.
    pub exclude_mac_address: Vec<String>,
    /// `tun.endpoint-independent-nat`.
    pub endpoint_independent_nat: bool,
    /// `tun.udp-timeout`.
    pub udp_timeout: Option<i64>,
    /// `tun.icmp-timeout`.
    pub icmp_timeout: Option<i64>,
    /// `tun.disable-icmp-forwarding`.
    pub disable_icmp_forwarding: bool,
    /// `tun.congestion-controller` (typed; C.4b).
    pub congestion_algorithm: CongestionAlgorithm,
    /// How the raw congestion-controller spelling resolved (C.4b).
    pub congestion_parse_note: CongestionParseNote,
    /// `tun.file-descriptor`.
    pub file_descriptor: Option<i32>,
    /// `tun.inet4-route-address`.
    pub inet4_route_address: Vec<Ipv4Cidr>,
    /// `tun.inet6-route-address`.
    pub inet6_route_address: Vec<Ipv6Cidr>,
    /// `tun.inet4-route-exclude-address`.
    pub inet4_route_exclude_address: Vec<Ipv4Cidr>,
    /// `tun.inet6-route-exclude-address`.
    pub inet6_route_exclude_address: Vec<Ipv6Cidr>,
    /// `tun.recvmsgx` (inert on Windows).
    pub recvmsgx: bool,
    /// `tun.sendmsgx` (inert on Windows).
    pub sendmsgx: bool,
    /// `tun.processors-per-channel`.
    pub processors_per_channel: Option<i32>,
}

/// The action for an excluded destination that reached the TUN device
/// (11-3c — `tun.route-exclude-action`; D-58).
///
/// Reference parity facts (mihomo pinned rev `af0c8cd6`): the
/// exclusion lists are ROUTING-level only (`tun_rules.go`
/// `BuildAutoRouteRanges` subtracts them from the route covers —
/// `server.go`, `redirect_nftables_rules.go`); the packet path carries
/// NO exclusion filter (`tun_windows.go` `ReadPacket`/`ReadFunc`
/// accepts every packet and the normal rules decide). The Aeris
/// forwarder diverges deliberately at the packet path (the C.7d
/// no-leak posture); this key lets the owner choose how far the
/// exclusion reaches (D-58).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouteExcludeAction {
    /// Drop the frame at the forwarder with the `dropped_excluded`
    /// counter — the current fail-closed behavior (the no-leak
    /// divergence from the reference; the default).
    #[default]
    Drop,
    /// Pass the excluded flow to the session layer; the pipeline
    /// routes it through the closed 11-3a DIRECT leg BEFORE the rules
    /// (the owner opt-in — narrower than the reference: the leg is the
    /// system-stack carry, the Kill-Switch priority holds by
    /// construction — the `direct_leg` module docs).
    Direct,
    /// Pass the excluded flow through the normal pipeline — the rules
    /// decide (the exact reference parity: the arrived packet rides
    /// the ordinary rule evaluation, DIRECT or proxy alike).
    Pipeline,
}

impl RouteExcludeAction {
    /// Parse the approved value set, case-insensitively (the house
    /// enum precedent — `TunStack::parse`/`KillSwitchMode::parse`);
    /// fail-closed on anything else.
    ///
    /// The empty string is the builder convention for an absent key
    /// and resolves to [`RouteExcludeAction::Drop`] (the current
    /// fail-closed behavior — the DEFAULTS posture; the structural
    /// gate rejects an explicit `""` earlier).
    ///
    /// Diagnostics (D-35): the failure carries the YAML key path and
    /// NEVER the input value.
    pub fn parse(value: &str) -> Result<Self, TunError> {
        match value.to_ascii_lowercase().as_str() {
            "drop" => Ok(Self::Drop),
            "direct" => Ok(Self::Direct),
            "pipeline" => Ok(Self::Pipeline),
            "" => Ok(Self::Drop),
            _ => Err(invalid(
                "tun.route-exclude-action",
                "expected one of: drop, direct, pipeline".to_owned(),
            )),
        }
    }

    /// Canonical YAML spelling (round-trip of [`RouteExcludeAction::parse`]).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Drop => "drop",
            Self::Direct => "direct",
            Self::Pipeline => "pipeline",
        }
    }
}

impl std::fmt::Display for RouteExcludeAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether `addr` lies inside the (possibly unmasked) prefix network —
/// the house containment grammar (the forwarder exception lists and
/// the pipeline exclusion plan share it; the receiver address is kept
/// verbatim, no masking — the `netip` semantics the prefix types
/// carry; a /0 prefix matches everything).
#[must_use]
pub fn cidr_contains_v4(cidr: Ipv4Cidr, addr: Ipv4Addr) -> bool {
    let cidr_octets = cidr.addr.octets();
    let addr_octets = addr.octets();
    let mut remaining = cidr.bits;
    for index in 0..4 {
        let mask = if remaining >= 8 {
            0xff
        } else if remaining == 0 {
            0x00
        } else {
            0xff << (8 - remaining)
        };
        if (addr_octets[index] & mask) != (cidr_octets[index] & mask) {
            return false;
        }
        remaining = remaining.saturating_sub(8);
    }
    true
}

/// IPv6 prefix containment (same grammar as [`cidr_contains_v4`]).
#[must_use]
pub fn cidr_contains_v6(cidr: Ipv6Cidr, addr: Ipv6Addr) -> bool {
    let cidr_octets = cidr.addr.octets();
    let addr_octets = addr.octets();
    let mut remaining = cidr.bits;
    for index in 0..16 {
        let mask = if remaining >= 8 {
            0xff
        } else if remaining == 0 {
            0x00
        } else {
            0xff << (8 - remaining)
        };
        if (addr_octets[index] & mask) != (cidr_octets[index] & mask) {
            return false;
        }
        remaining = remaining.saturating_sub(8);
    }
    true
}

/// Derived addressing view consumed by the device layer (C.2) and the
/// routing integration (P3-E): the single derived IPv4 /30 prefix, the
/// gated IPv6 prefixes, loopback addresses and the route tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunWiring {
    /// The derived IPv4 prefix (fake-ip-range address re-prefixed /30).
    pub inet4_address: Ipv4Cidr,
    /// Gated IPv6 prefixes (may be empty).
    pub inet6_addresses: Vec<Ipv6Cidr>,
    /// Loopback addresses.
    pub loopback_addresses: Vec<IpAddr>,
    /// `tun.route-address` IPv4 entries (reference family split:
    /// mihomo `Filter(Is4)` over the mixed list, order preserved).
    pub route_addresses_v4: Vec<Ipv4Cidr>,
    /// `tun.route-address` IPv6 entries (reference `Filter(Is6)`).
    pub route_addresses_v6: Vec<Ipv6Cidr>,
    /// `tun.route-exclude-address` IPv4 entries.
    pub route_exclude_addresses_v4: Vec<Ipv4Cidr>,
    /// `tun.route-exclude-address` IPv6 entries.
    pub route_exclude_addresses_v6: Vec<Ipv6Cidr>,
    /// `tun.route-exclude-action` (typed; D-58 — the forwarder reads
    /// the action from the SAME snapshot it reads the exclusion lists
    /// from; the pipeline exclusion plan installs from it).
    pub route_exclude_action: RouteExcludeAction,
    /// `tun.inet4-route-address`.
    pub inet4_route_addresses: Vec<Ipv4Cidr>,
    /// `tun.inet4-route-exclude-address`.
    pub inet4_route_exclude_addresses: Vec<Ipv4Cidr>,
    /// `tun.inet6-route-address`.
    pub inet6_route_addresses: Vec<Ipv6Cidr>,
    /// `tun.inet6-route-exclude-address`.
    pub inet6_route_exclude_addresses: Vec<Ipv6Cidr>,
}

impl TunConfig {
    /// Validate a raw configuration and derive the resolved model.
    ///
    /// Deterministic error order: stack spelling first, then the
    /// congestion-controller spelling, then fields in reference struct
    /// order. Every failure is an explicit [`TunError::InvalidField`]
    /// carrying the YAML key path (fail-closed, D-35); nothing is
    /// silently repaired.
    pub fn from_raw(raw: &RawTunConfig, opts: &TunBuildOptions) -> Result<Self, TunError> {
        let (stack, stack_parse_note) = TunStack::parse(&raw.stack)?;
        let (congestion_algorithm, congestion_parse_note) =
            CongestionAlgorithm::parse(&raw.congestion_controller)?;
        // 11-3c (D-58): the exclusion action — the Aeris scalar enum
        // rides the scalar parses ahead of the derived lists (the
        // C.7b ordering above).
        let route_exclude_action = RouteExcludeAction::parse(&raw.route_exclude_action)?;
        // C.7b: type-level scalar checked before derived lists (the
        // reference unmarshals scalar fields before list parsing); the
        // device domain bound is the single source of truth.
        if let Some(mtu) = raw.mtu {
            validate_mtu(mtu)?;
        }

        let parse_v4_list = |list: &[String], field: &'static str| {
            list.iter()
                .map(|item| parse_ipv4_cidr(item, field))
                .collect::<Result<Vec<_>, _>>()
        };
        let parse_v6_list = |list: &[String], field: &'static str| {
            list.iter()
                .map(|item| parse_ipv6_cidr(item, field))
                .collect::<Result<Vec<_>, _>>()
        };
        let parse_mixed_list = |list: &[String], field: &'static str| {
            list.iter()
                .map(|item| parse_ip_cidr(item, field))
                .collect::<Result<Vec<_>, _>>()
        };

        // Validate the IPv6 list BEFORE the gate discards it: the
        // reference unmarshals (and type-errors) the raw values before
        // parseIPV6 nils them out, so an invalid spelling must fail
        // regardless of the gate.
        let inet6_address_parsed = parse_v6_list(&raw.inet6_address, "tun.inet6-address")?;
        let inet6_address = if opts.ipv6 && opts.ipv6_capable {
            inet6_address_parsed
        } else {
            Vec::new()
        };

        let loopback_address = raw
            .loopback_address
            .iter()
            .map(|item| parse_ip_addr(item, "tun.loopback-address"))
            .collect::<Result<Vec<_>, _>>()?;

        let route_address = parse_mixed_list(&raw.route_address, "tun.route-address")?;
        let route_exclude_address =
            parse_mixed_list(&raw.route_exclude_address, "tun.route-exclude-address")?;
        let include_uid_range =
            parse_unsigned_ranges(&raw.include_uid_range, UID_MAX, "tun.include-uid-range")?;
        let exclude_uid_range =
            parse_unsigned_ranges(&raw.exclude_uid_range, UID_MAX, "tun.exclude-uid-range")?;
        let exclude_src_port_range = parse_unsigned_ranges(
            &raw.exclude_src_port_range,
            PORT_MAX,
            "tun.exclude-src-port-range",
        )?;
        let exclude_dst_port_range = parse_unsigned_ranges(
            &raw.exclude_dst_port_range,
            PORT_MAX,
            "tun.exclude-dst-port-range",
        )?;

        // Fail-closed divergence: negative timeouts are rejected instead
        // of passed through unchecked.
        if let Some(value) = raw.udp_timeout
            && value < 0
        {
            return Err(invalid("tun.udp-timeout", "negative timeout".to_owned()));
        }
        if let Some(value) = raw.icmp_timeout
            && value < 0
        {
            return Err(invalid("tun.icmp-timeout", "negative timeout".to_owned()));
        }

        let inet4_route_address =
            parse_v4_list(&raw.inet4_route_address, "tun.inet4-route-address")?;
        let inet6_route_address =
            parse_v6_list(&raw.inet6_route_address, "tun.inet6-route-address")?;
        let inet4_route_exclude_address = parse_v4_list(
            &raw.inet4_route_exclude_address,
            "tun.inet4-route-exclude-address",
        )?;
        let inet6_route_exclude_address = parse_v6_list(
            &raw.inet6_route_exclude_address,
            "tun.inet6-route-exclude-address",
        )?;

        // Reference parseTun derivation: the fake-ip range address
        // re-prefixed to /30 (default 198.18.0.1 when unset); the
        // address is kept verbatim (no masking — netip.PrefixFrom
        // parity).
        let derived_v4_addr = opts
            .fake_ip_range
            .map(|prefix| prefix.addr)
            .unwrap_or(DEFAULT_FAKE_IP_RANGE_ADDR);
        let inet4_address = vec![Ipv4Cidr {
            addr: derived_v4_addr,
            bits: 30,
        }];

        Ok(Self {
            enable: raw.enable,
            device: raw.device.clone(),
            stack,
            stack_parse_note,
            dns_mode: raw.dns_mode.clone(),
            dns_hijack: raw.dns_hijack.clone(),
            auto_route: raw.auto_route,
            auto_detect_interface: raw.auto_detect_interface,
            mtu: raw.mtu,
            gso: raw.gso,
            gso_max_size: raw.gso_max_size,
            inet4_address,
            inet6_address,
            iproute2_table_index: raw.iproute2_table_index,
            iproute2_rule_index: raw.iproute2_rule_index,
            auto_redirect: raw.auto_redirect,
            auto_redirect_input_mark: raw.auto_redirect_input_mark,
            auto_redirect_output_mark: raw.auto_redirect_output_mark,
            auto_redirect_iproute2_fallback_rule_index: raw
                .auto_redirect_iproute2_fallback_rule_index,
            loopback_address,
            strict_route: raw.strict_route,
            route_address,
            route_address_set: raw.route_address_set.clone(),
            route_exclude_address,
            route_exclude_action,
            route_exclude_address_set: raw.route_exclude_address_set.clone(),
            include_interface: raw.include_interface.clone(),
            exclude_interface: raw.exclude_interface.clone(),
            include_uid: raw.include_uid.clone(),
            include_uid_range,
            exclude_uid: raw.exclude_uid.clone(),
            exclude_uid_range,
            exclude_src_port: raw.exclude_src_port.clone(),
            exclude_src_port_range,
            exclude_dst_port: raw.exclude_dst_port.clone(),
            exclude_dst_port_range,
            include_android_user: raw.include_android_user.clone(),
            include_package: raw.include_package.clone(),
            exclude_package: raw.exclude_package.clone(),
            include_mac_address: raw.include_mac_address.clone(),
            exclude_mac_address: raw.exclude_mac_address.clone(),
            endpoint_independent_nat: raw.endpoint_independent_nat,
            udp_timeout: raw.udp_timeout,
            icmp_timeout: raw.icmp_timeout,
            disable_icmp_forwarding: raw.disable_icmp_forwarding,
            congestion_algorithm,
            congestion_parse_note,
            file_descriptor: raw.file_descriptor,
            inet4_route_address,
            inet6_route_address,
            inet4_route_exclude_address,
            inet6_route_exclude_address,
            recvmsgx: raw.recvmsgx,
            sendmsgx: raw.sendmsgx,
            processors_per_channel: raw.processors_per_channel,
        })
    }

    /// Effective MTU consumed by the device layer: the explicit
    /// `tun.mtu` or the documented default (C.7b internal decision:
    /// Xray reference default 1500 — journal 25.12; the reference
    /// schema leaves the field optional and unchecked).
    #[must_use]
    pub fn effective_mtu(&self) -> u32 {
        self.mtu.unwrap_or(DEFAULT_TUN_MTU)
    }

    /// Derived addressing view (device layer / routing integration).
    ///
    /// [`Self::inet4_address`] always holds exactly one prefix (the
    /// derivation guarantees it), so the view exposes it directly.
    /// The mixed-family `route-address`/`route-exclude-address` lists
    /// are split by family here — the reference cut point (mihomo
    /// `listener/sing_tun/server.go` `Filter(Is4)`/`Filter(Is6)`),
    /// order preserved within each family. The resolved
    /// `route_exclude_action` (D-58) rides the same snapshot — the
    /// forwarder consumes the action and the lists from one wiring.
    pub fn wiring(&self) -> TunWiring {
        let inet4_address = self
            .inet4_address
            .first()
            .copied()
            .expect("derivation guarantees exactly one IPv4 prefix");
        let mut route_addresses_v4 = Vec::new();
        let mut route_addresses_v6 = Vec::new();
        let mut route_exclude_addresses_v4 = Vec::new();
        let mut route_exclude_addresses_v6 = Vec::new();
        for item in &self.route_address {
            match *item {
                IpCidr::V4(cidr) => route_addresses_v4.push(cidr),
                IpCidr::V6(cidr) => route_addresses_v6.push(cidr),
            }
        }
        for item in &self.route_exclude_address {
            match *item {
                IpCidr::V4(cidr) => route_exclude_addresses_v4.push(cidr),
                IpCidr::V6(cidr) => route_exclude_addresses_v6.push(cidr),
            }
        }
        TunWiring {
            inet4_address,
            inet6_addresses: self.inet6_address.clone(),
            loopback_addresses: self.loopback_address.clone(),
            route_addresses_v4,
            route_addresses_v6,
            route_exclude_addresses_v4,
            route_exclude_addresses_v6,
            route_exclude_action: self.route_exclude_action,
            inet4_route_addresses: self.inet4_route_address.clone(),
            inet4_route_exclude_addresses: self.inet4_route_exclude_address.clone(),
            inet6_route_addresses: self.inet6_route_address.clone(),
            inet6_route_exclude_addresses: self.inet6_route_exclude_address.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(value: &str) -> Ipv4Cidr {
        parse_ipv4_cidr(value, "tun.test").expect("valid v4 cidr")
    }

    fn v6(value: &str) -> Ipv6Cidr {
        parse_ipv6_cidr(value, "tun.test").expect("valid v6 cidr")
    }

    fn raw_with(stack: &str) -> RawTunConfig {
        RawTunConfig {
            stack: stack.to_owned(),
            ..RawTunConfig::default()
        }
    }

    #[test]
    fn ipv4_cidr_parses_and_enforces_bounds() {
        assert_eq!(
            v4("10.0.0.0/8"),
            Ipv4Cidr {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                bits: 8
            }
        );
        assert_eq!(v4("0.0.0.0/0").bits, 0);
        assert_eq!(v4("192.168.1.1/32").bits, 32);
        // Address kept verbatim (no masking — netip parity).
        assert_eq!(v4("198.18.0.1/16").addr, Ipv4Addr::new(198, 18, 0, 1));
        for bad in [
            "10.0.0.0",                      // no slash
            "10.0.0.0/",                     // empty length
            "10.0.0.0/8/8",                  // two slashes
            "10.0.0.256/8",                  // octet overflow
            "10.0.0/8",                      // short address
            "10.0.0.0/33",                   // length overflow
            "10.0.0.0/+8",                   // sign spelling (fail-closed divergence)
            "10.0.0.0/024",                  // leading zero (B3 — netip "bad bits after slash")
            "10.0.0.0/00",                   // leading zero, double
            "10.0.0.0/ 8",                   // whitespace
            "10.0.0.0/8 ",                   // trailing whitespace
            "10.0.0.0/08x",                  // trailing junk
            "fe80::1/64",                    // v6 address in v4 field
            "10.0.0.0/99999999999999999999", // length overflow beyond u32
        ] {
            let err =
                parse_ipv4_cidr(bad, "tun.inet4-route-address").expect_err("invalid cidr rejected");
            assert!(
                matches!(err, TunError::InvalidField { field, .. } if field == "tun.inet4-route-address"),
                "{bad}: {err:?}"
            );
        }
    }

    #[test]
    fn ipv6_cidr_parses_and_enforces_bounds() {
        assert_eq!(
            v6("fdfe:dcba:9876::1/126"),
            Ipv6Cidr {
                addr: "fdfe:dcba:9876::1".parse().unwrap(),
                bits: 126
            }
        );
        assert_eq!(v6("::/0").bits, 0);
        assert_eq!(v6("2001:db8::1/128").bits, 128);
        // A legitimate short length parses.
        assert_eq!(v6("fdfe:dcba:9876::1/12").bits, 12);
        for bad in [
            "fdfe:dcba:9876::1",         // no slash
            "fdfe:dcba:9876::1/129",     // length overflow
            "fdfe:dcba:9876::1%eth0/64", // zone rejected (stricter, documented)
            "10.0.0.0/64",               // v4 address in v6 field
            "fdfe:dcba:9876::1/-1",      // sign spelling
            "fdfe:dcba:9876::1/064",     // leading zero (B3 — netip-exact)
        ] {
            let err = parse_ipv6_cidr(bad, "tun.inet6-address").expect_err("invalid cidr rejected");
            assert!(
                matches!(err, TunError::InvalidField { field, .. } if field == "tun.inet6-address"),
                "{bad}: {err:?}"
            );
        }
    }

    #[test]
    fn ip_addr_parses_v4_and_v6_only() {
        assert_eq!(
            parse_ip_addr("127.0.0.1", "tun.loopback-address").unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            parse_ip_addr("::1", "tun.loopback-address").unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        let err = parse_ip_addr("127.0.0.1/32", "tun.loopback-address")
            .expect_err("prefix rejected in addr field");
        assert!(
            matches!(err, TunError::InvalidField { field, .. } if field == "tun.loopback-address")
        );
        let err =
            parse_ip_addr("localhost", "tun.loopback-address").expect_err("hostname rejected");
        assert!(matches!(err, TunError::InvalidField { .. }));
    }

    #[test]
    fn range_grammar_matches_reference() {
        // Single value, pair, inverted pair swap (NewRange parity).
        let one = parse_unsigned_range("200", u16::MAX as u64, "tun.r").unwrap();
        assert_eq!(
            one,
            UnsignedRange {
                start: 200,
                end: 200
            }
        );
        let pair = parse_unsigned_range("200-400", u16::MAX as u64, "tun.r").unwrap();
        assert_eq!(
            pair,
            UnsignedRange {
                start: 200,
                end: 400
            }
        );
        let inverted = parse_unsigned_range("400-200", u16::MAX as u64, "tun.r").unwrap();
        assert_eq!(
            inverted,
            UnsignedRange {
                start: 200,
                end: 400
            }
        );
        // Bracket/space cutset trim parity (strings.Trim(part, "[ ]")).
        let trimmed = parse_unsigned_range(" [200 ] - [ 400 ] ", u16::MAX as u64, "tun.r").unwrap();
        assert_eq!(
            trimmed,
            UnsignedRange {
                start: 200,
                end: 400
            }
        );
        // Boundary endpoints at the target width.
        assert_eq!(
            parse_unsigned_range("65535", u16::MAX as u64, "tun.r").unwrap(),
            UnsignedRange {
                start: 65535,
                end: 65535
            }
        );
        // Fail-closed divergences: width overflow and sign spellings.
        for bad in [
            "65536",
            "+200",
            "-200",
            "2o0",
            "200-400-600",
            "200-",
            "-400",
            "2 0 0",
        ] {
            let err = parse_unsigned_range(bad, u16::MAX as u64, "tun.exclude-src-port-range")
                .expect_err("invalid range rejected");
            assert!(
                matches!(err, TunError::InvalidField { field, .. } if field == "tun.exclude-src-port-range"),
                "{bad}: {err:?}"
            );
        }
    }

    #[test]
    fn range_list_skips_empty_and_enforces_width() {
        let list = vec![
            "80".to_owned(),
            String::new(),
            "   ".to_owned(), // whitespace-only skipped (documented divergence)
            "443-843".to_owned(),
        ];
        let ranges = parse_unsigned_ranges(&list, PORT_MAX, "tun.exclude-dst-port-range").unwrap();
        assert_eq!(
            ranges,
            vec![
                UnsignedRange { start: 80, end: 80 },
                UnsignedRange {
                    start: 443,
                    end: 843
                },
            ]
        );
        // u32-bounded UID list accepts the full width.
        let uid_list = vec!["4294967295".to_owned()];
        let uid_ranges =
            parse_unsigned_ranges(&uid_list, UID_MAX, "tun.include-uid-range").unwrap();
        assert_eq!(uid_ranges[0].end, u32::MAX as u64);
    }

    #[test]
    fn unsigned_range_contains_is_inclusive() {
        let range = UnsignedRange { start: 10, end: 20 };
        assert!(range.contains(10));
        assert!(range.contains(15));
        assert!(range.contains(20));
        assert!(!range.contains(9));
        assert!(!range.contains(21));
    }

    #[test]
    fn default_raw_matches_reference_defaults() {
        let raw = RawTunConfig::default();
        assert!(!raw.enable);
        assert!(raw.device.is_empty());
        // Documented divergence: absent spelling (reference: explicit
        // `mips`) so resolution goes through auto with diagnostics.
        assert!(raw.stack.is_empty());
        assert_eq!(raw.dns_hijack, vec!["0.0.0.0:53".to_owned()]);
        assert!(raw.auto_route);
        assert!(raw.auto_detect_interface);
        assert_eq!(raw.inet6_address, vec![DEFAULT_INET6_ADDRESS.to_owned()]);
        assert!(raw.recvmsgx);
        assert!(!raw.sendmsgx);
        assert_eq!(raw.processors_per_channel, Some(1));
        assert!(raw.route_address.is_empty());
        assert!(raw.include_uid.is_empty());
    }

    #[test]
    fn from_raw_default_derives_v30_and_default_v6() {
        let config = TunConfig::from_raw(&RawTunConfig::default(), &TunBuildOptions::default())
            .expect("default builds");
        // parseTun parity: 198.18.0.1 (default fake-ip address) /30,
        // address NOT masked.
        assert_eq!(
            config.inet4_address,
            vec![Ipv4Cidr {
                addr: Ipv4Addr::new(198, 18, 0, 1),
                bits: 30
            }]
        );
        assert_eq!(config.inet6_address, vec![v6(DEFAULT_INET6_ADDRESS)]);
        assert_eq!(config.stack, TunStack::Auto);
        assert_eq!(config.stack_parse_note, ParseNote::AbsentResolvedToAuto);
        assert_eq!(config.dns_hijack, vec!["0.0.0.0:53".to_owned()]);
    }

    #[test]
    fn from_raw_derives_v30_from_fake_ip_range_without_masking() {
        let opts = TunBuildOptions {
            fake_ip_range: Some(Ipv4Cidr {
                addr: Ipv4Addr::new(10, 20, 30, 40),
                bits: 16,
            }),
            ..TunBuildOptions::default()
        };
        let config =
            TunConfig::from_raw(&RawTunConfig::default(), &opts).expect("builds with fake-ip");
        // Address verbatim, prefix replaced by /30 (netip.PrefixFrom parity).
        assert_eq!(
            config.inet4_address,
            vec![Ipv4Cidr {
                addr: Ipv4Addr::new(10, 20, 30, 40),
                bits: 30
            }]
        );
    }

    #[test]
    fn from_raw_ipv6_gate_clears_addresses() {
        let raw = RawTunConfig::default();
        // Gate input 1: top-level ipv6 flag off.
        let opts = TunBuildOptions {
            ipv6: false,
            ..TunBuildOptions::default()
        };
        let config = TunConfig::from_raw(&raw, &opts).expect("builds");
        assert!(config.inet6_address.is_empty());
        // Gate input 2: host lacks IPv6.
        let opts = TunBuildOptions {
            ipv6_capable: false,
            ..TunBuildOptions::default()
        };
        let config = TunConfig::from_raw(&raw, &opts).expect("builds");
        assert!(config.inet6_address.is_empty());
        // Both on: addresses kept.
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        assert_eq!(config.inet6_address.len(), 1);
    }

    #[test]
    fn from_raw_validates_inet6_before_gate_discards() {
        // Parity direction: the reference type-errors invalid raw values
        // before parseIPV6 nils them, so an invalid spelling fails even
        // with the gate closed.
        let raw = RawTunConfig {
            inet6_address: vec!["not-a-cidr".to_owned()],
            ..RawTunConfig::default()
        };
        let opts = TunBuildOptions {
            ipv6: false,
            ..TunBuildOptions::default()
        };
        let err = TunConfig::from_raw(&raw, &opts).expect_err("invalid inet6 rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. } if field == "tun.inet6-address"),
            "{err:?}"
        );
    }

    #[test]
    fn from_raw_rejects_negative_timeouts() {
        let raw = RawTunConfig {
            udp_timeout: Some(-1),
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("negative udp timeout rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. } if field == "tun.udp-timeout"),
            "{err:?}"
        );
        let raw = RawTunConfig {
            icmp_timeout: Some(-5),
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("negative icmp timeout rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. } if field == "tun.icmp-timeout"),
            "{err:?}"
        );
        // Zero is accepted (pass-through semantics decided by the stack).
        let raw = RawTunConfig {
            udp_timeout: Some(0),
            icmp_timeout: Some(0),
            ..RawTunConfig::default()
        };
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("zero ok");
        assert_eq!(config.udp_timeout, Some(0));
        assert_eq!(config.icmp_timeout, Some(0));
    }

    #[test]
    fn from_raw_parses_range_fields_with_widths() {
        let raw = RawTunConfig {
            include_uid_range: vec!["1000-2000".to_owned(), "5000".to_owned()],
            exclude_src_port_range: vec!["80".to_owned()],
            exclude_dst_port_range: vec!["443-843".to_owned()],
            ..RawTunConfig::default()
        };
        let config =
            TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds with ranges");
        assert_eq!(
            config.include_uid_range,
            vec![
                UnsignedRange {
                    start: 1000,
                    end: 2000
                },
                UnsignedRange {
                    start: 5000,
                    end: 5000
                },
            ]
        );
        assert_eq!(
            config.exclude_src_port_range,
            vec![UnsignedRange { start: 80, end: 80 }]
        );
        assert_eq!(
            config.exclude_dst_port_range,
            vec![UnsignedRange {
                start: 443,
                end: 843
            }]
        );
        // Port width enforced: 70000 would silently wrap through the
        // reference u64 cast; Aeris fails closed.
        let raw = RawTunConfig {
            exclude_dst_port_range: vec!["70000".to_owned()],
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("port width overflow rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. } if field == "tun.exclude-dst-port-range"),
            "{err:?}"
        );
    }

    #[test]
    fn from_raw_stack_spelling_and_unknown() {
        let config =
            TunConfig::from_raw(&raw_with("system"), &TunBuildOptions::default()).expect("builds");
        assert_eq!(config.stack, TunStack::System);
        assert_eq!(config.stack_parse_note, ParseNote::Exact);

        let config =
            TunConfig::from_raw(&raw_with("mips"), &TunBuildOptions::default()).expect("builds");
        assert_eq!(config.stack, TunStack::Rips);
        assert_eq!(config.stack_parse_note, ParseNote::MipsMappedToRips);

        let err = TunConfig::from_raw(&raw_with("gvisor"), &TunBuildOptions::default())
            .expect_err("gvisor rejected (D-04 replacement)");
        assert!(matches!(err, TunError::UnknownStack(v) if v == "gvisor"));
    }

    // ===== 11-3c: route-exclude-action (D-58) =====

    #[test]
    fn route_exclude_action_parses_case_insensitively() {
        // The house enum precedent (TunStack/KillSwitchMode grammar
        // shape): the approved set matches without regard to case.
        for (value, expected) in [
            ("drop", RouteExcludeAction::Drop),
            ("direct", RouteExcludeAction::Direct),
            ("pipeline", RouteExcludeAction::Pipeline),
            ("DROP", RouteExcludeAction::Drop),
            ("Direct", RouteExcludeAction::Direct),
            ("PIPELINE", RouteExcludeAction::Pipeline),
            ("DiReCt", RouteExcludeAction::Direct),
        ] {
            assert_eq!(
                RouteExcludeAction::parse(value).expect("parses"),
                expected,
                "{value}"
            );
        }
    }

    #[test]
    fn route_exclude_action_absent_resolves_to_drop() {
        // The builder convention: the empty string is an absent key →
        // the current fail-closed behavior (D-58; the structural gate
        // rejects an explicit "" earlier).
        assert_eq!(
            RouteExcludeAction::parse("").expect("absent parses"),
            RouteExcludeAction::Drop
        );
        let config = TunConfig::from_raw(&RawTunConfig::default(), &TunBuildOptions::default())
            .expect("builds");
        assert_eq!(config.route_exclude_action, RouteExcludeAction::Drop);
    }

    #[test]
    fn route_exclude_action_unknown_fails_closed_without_the_value() {
        // D-35: the rejection carries the YAML key path — NEVER the
        // input value (the reason never renders it either).
        for value in ["bogus", "directly", "0", "drop pipeline", "dropx"] {
            let err = RouteExcludeAction::parse(value).expect_err("unknown rejected");
            assert!(
                matches!(err, TunError::InvalidField { field, ref reason }
                    if field == "tun.route-exclude-action" && !reason.contains(value)),
                "{value}: {err:?}"
            );
        }
        // Whitespace-padded valid spellings refuse too (the house
        // no-trim grammar — the structural `nonempty` precedent); the
        // reason legitimately LISTS the valid values, so the
        // value-free substring check would false-positive on " drop"
        // — only the field path rides here.
        for value in [" drop", "drop ", "\tdirect"] {
            let err = RouteExcludeAction::parse(value).expect_err("padded refuses");
            assert!(
                matches!(err, TunError::InvalidField { field, .. }
                    if field == "tun.route-exclude-action"),
                "{value:?}: {err:?}"
            );
        }
        // The same refusal rides the model boundary.
        let raw = RawTunConfig {
            route_exclude_action: "bogus".to_owned(),
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect_err("refuses");
        assert!(
            matches!(err, TunError::InvalidField { field, .. }
                if field == "tun.route-exclude-action"),
            "{err:?}"
        );
        assert!(
            !err.to_string().contains("bogus"),
            "the value never renders: {err}"
        );
    }

    #[test]
    fn route_exclude_action_rides_the_wiring() {
        // The forwarder reads the action and the exclusion lists from
        // ONE wiring snapshot (the composition installs the pipeline
        // exclusion plan from the same view).
        let raw = RawTunConfig {
            route_exclude_action: "PIPELINE".to_owned(),
            route_exclude_address: vec!["192.168.0.0/16".to_owned()],
            ..RawTunConfig::default()
        };
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        assert_eq!(config.route_exclude_action, RouteExcludeAction::Pipeline);
        let wiring = config.wiring();
        assert_eq!(wiring.route_exclude_action, RouteExcludeAction::Pipeline);
        assert_eq!(wiring.route_exclude_addresses_v4.len(), 1);
    }

    #[test]
    fn route_exclude_action_display_round_trips_through_parse() {
        for action in [
            RouteExcludeAction::Drop,
            RouteExcludeAction::Direct,
            RouteExcludeAction::Pipeline,
        ] {
            let text = action.to_string();
            assert_eq!(text, action.as_str());
            assert_eq!(
                RouteExcludeAction::parse(&text).expect("canonical parses"),
                action,
                "{text}"
            );
        }
    }

    #[test]
    fn cidr_containment_matches_the_house_grammar() {
        // The shared predicate (the forwarder exception lists delegate
        // to it; the pipeline exclusion plan consumes it): odd widths,
        // /0 and the v6 mirror ride the one grammar.
        let cidr = Ipv4Cidr {
            addr: Ipv4Addr::new(192, 168, 5, 0),
            bits: 16,
        };
        assert!(cidr_contains_v4(cidr, Ipv4Addr::new(192, 168, 5, 7)));
        // /16 covers the WHOLE 192.168.0.0/16 — the negative case
        // differs in the second octet.
        assert!(!cidr_contains_v4(cidr, Ipv4Addr::new(192, 169, 5, 7)));
        assert!(cidr_contains_v4(
            Ipv4Cidr {
                addr: Ipv4Addr::UNSPECIFIED,
                bits: 0
            },
            Ipv4Addr::new(203, 0, 113, 2)
        ));
        let odd = Ipv4Cidr {
            addr: Ipv4Addr::new(198, 51, 100, 0),
            bits: 10,
        };
        assert!(cidr_contains_v4(odd, Ipv4Addr::new(198, 51, 100, 1)));
        let v6 = Ipv6Cidr {
            addr: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
            bits: 64,
        };
        assert!(cidr_contains_v6(
            v6,
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)
        ));
        // /64 covers the first four groups — the negative case
        // differs inside them.
        assert!(!cidr_contains_v6(
            v6,
            Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 1)
        ));
    }

    #[test]
    fn from_raw_mtu_domain_validation_and_default() {
        use crate::device::{DEFAULT_TUN_MTU, MAX_TUN_MTU, MIN_TUN_MTU};

        // Boundaries and interior values build; the value passes
        // through verbatim (C.1 parity shape).
        for mtu in [MIN_TUN_MTU, 1500, 9000, MAX_TUN_MTU] {
            let raw = RawTunConfig {
                mtu: Some(mtu),
                ..RawTunConfig::default()
            };
            let config = TunConfig::from_raw(&raw, &TunBuildOptions::default())
                .expect("in-domain mtu builds");
            assert_eq!(config.mtu, Some(mtu));
            assert_eq!(config.effective_mtu(), mtu);
        }
        // Out-of-domain values fail closed with the config field path
        // (below-min, above-max; zero is below-min).
        for mtu in [0, MIN_TUN_MTU - 1, MAX_TUN_MTU + 1, u32::MAX] {
            let raw = RawTunConfig {
                mtu: Some(mtu),
                ..RawTunConfig::default()
            };
            let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
                .expect_err("out-of-domain mtu rejected");
            assert!(
                matches!(err, TunError::InvalidField { field, .. } if field == "tun.mtu"),
                "{err:?}"
            );
        }
        // Absent mtu builds; the effective view applies the documented
        // stack default (C.7b internal decision).
        let config = TunConfig::from_raw(&RawTunConfig::default(), &TunBuildOptions::default())
            .expect("absent mtu builds");
        assert_eq!(config.mtu, None);
        assert_eq!(config.effective_mtu(), DEFAULT_TUN_MTU);
        assert_eq!(DEFAULT_TUN_MTU, 1500);
    }

    #[test]
    fn from_raw_carries_passthrough_fields() {
        let raw = RawTunConfig {
            enable: true,
            device: "aeris0".to_owned(),
            stack: "mixed".to_owned(),
            dns_mode: "fake-ip".to_owned(),
            mtu: Some(9000),
            gso: true,
            gso_max_size: Some(65535),
            loopback_address: vec!["127.0.0.1".to_owned(), "::1".to_owned()],
            strict_route: true,
            route_address: vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()],
            route_address_set: vec!["aeris-lan".to_owned()],
            route_exclude_address: vec!["192.168.0.0/16".to_owned()],
            route_exclude_address_set: vec!["aeris-excl".to_owned()],
            include_interface: vec!["Ethernet".to_owned()],
            exclude_interface: vec!["Wi-Fi".to_owned()],
            include_uid: vec![1000, 1001],
            exclude_uid: vec![1002],
            exclude_src_port: vec![0],
            exclude_dst_port: vec![53, 123],
            include_mac_address: vec!["aa:bb:cc:dd:ee:ff".to_owned()],
            exclude_mac_address: vec!["00:11:22:33:44:55".to_owned()],
            endpoint_independent_nat: true,
            udp_timeout: Some(300_000_000),
            icmp_timeout: Some(60_000_000_000),
            disable_icmp_forwarding: true,
            congestion_controller: "bbr".to_owned(),
            file_descriptor: Some(7),
            inet4_route_address: vec!["10.0.0.0/8".to_owned()],
            inet6_route_address: vec!["fd00::/8".to_owned()],
            inet4_route_exclude_address: vec!["10.1.0.0/16".to_owned()],
            inet6_route_exclude_address: vec!["fd00:1::/16".to_owned()],
            ..RawTunConfig::default()
        };
        let config =
            TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds full raw");
        assert!(config.enable);
        assert_eq!(config.device, "aeris0");
        assert_eq!(config.stack, TunStack::Mixed);
        assert_eq!(config.dns_mode, "fake-ip");
        assert_eq!(config.mtu, Some(9000));
        assert!(config.gso);
        assert_eq!(config.gso_max_size, Some(65535));
        assert_eq!(
            config.loopback_address,
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
        );
        assert!(config.strict_route);
        assert_eq!(config.route_address.len(), 2);
        assert_eq!(config.route_address_set, vec!["aeris-lan".to_owned()]);
        assert_eq!(config.route_exclude_address.len(), 1);
        assert_eq!(
            config.route_exclude_address_set,
            vec!["aeris-excl".to_owned()]
        );
        assert_eq!(config.include_interface, vec!["Ethernet".to_owned()]);
        assert_eq!(config.exclude_interface, vec!["Wi-Fi".to_owned()]);
        assert_eq!(config.include_uid, vec![1000, 1001]);
        assert_eq!(config.exclude_uid, vec![1002]);
        assert_eq!(config.exclude_src_port, vec![0]);
        assert_eq!(config.exclude_dst_port, vec![53, 123]);
        assert_eq!(config.include_mac_address.len(), 1);
        assert_eq!(config.exclude_mac_address.len(), 1);
        assert!(config.endpoint_independent_nat);
        assert_eq!(config.udp_timeout, Some(300_000_000));
        assert_eq!(config.icmp_timeout, Some(60_000_000_000));
        assert!(config.disable_icmp_forwarding);
        assert_eq!(config.congestion_algorithm, CongestionAlgorithm::Bbr);
        assert_eq!(config.congestion_parse_note, CongestionParseNote::Exact);
        assert_eq!(config.file_descriptor, Some(7));
        assert_eq!(config.inet4_route_address, vec![v4("10.0.0.0/8")]);
        assert_eq!(config.inet6_route_address, vec![v6("fd00::/8")]);
        assert_eq!(config.inet4_route_exclude_address, vec![v4("10.1.0.0/16")]);
        assert_eq!(config.inet6_route_exclude_address, vec![v6("fd00:1::/16")]);
        // Platform-inert parity fields carried through.
        assert!(config.recvmsgx);
        assert!(!config.sendmsgx);
        assert_eq!(config.processors_per_channel, Some(1));
    }

    #[test]
    fn wiring_exposes_derived_addressing() {
        let raw = RawTunConfig {
            route_address: vec!["0.0.0.0/1".to_owned()],
            route_exclude_address: vec!["192.168.0.0/16".to_owned()],
            inet4_route_address: vec!["10.0.0.0/8".to_owned()],
            inet6_route_address: vec!["fd00::/8".to_owned()],
            ..RawTunConfig::default()
        };
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        let wiring = config.wiring();
        assert_eq!(
            wiring.inet4_address,
            Ipv4Cidr {
                addr: Ipv4Addr::new(198, 18, 0, 1),
                bits: 30
            }
        );
        assert_eq!(wiring.inet6_addresses, config.inet6_address);
        assert_eq!(wiring.route_addresses_v4, vec![v4("0.0.0.0/1")]);
        assert!(wiring.route_addresses_v6.is_empty());
        assert_eq!(
            wiring.route_exclude_addresses_v4,
            vec![v4("192.168.0.0/16")]
        );
        assert!(wiring.route_exclude_addresses_v6.is_empty());
        assert_eq!(wiring.inet4_route_addresses, vec![v4("10.0.0.0/8")]);
        assert_eq!(wiring.inet6_route_addresses, vec![v6("fd00::/8")]);
        assert!(wiring.inet4_route_exclude_addresses.is_empty());
        assert!(wiring.inet6_route_exclude_addresses.is_empty());
        assert!(wiring.loopback_addresses.is_empty());
    }

    #[test]
    fn mixed_route_address_splits_by_family_order_preserved() {
        // Parity with the reference `[]netip.Prefix` fields: mixed
        // spellings are accepted and split family-wise at the wiring
        // boundary (mihomo server.go Filter(Is4)/Filter(Is6)).
        let raw = RawTunConfig {
            route_address: vec![
                "fd00::/8".to_owned(),
                "10.0.0.0/8".to_owned(),
                "192.168.0.0/16".to_owned(),
                "fc00::/7".to_owned(),
            ],
            route_exclude_address: vec![
                "10.1.0.0/16".to_owned(),
                "fd00:1::/16".to_owned(),
                "172.16.0.0/12".to_owned(),
            ],
            ..RawTunConfig::default()
        };
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        assert_eq!(
            config.route_address,
            vec![
                IpCidr::V6(v6("fd00::/8")),
                IpCidr::V4(v4("10.0.0.0/8")),
                IpCidr::V4(v4("192.168.0.0/16")),
                IpCidr::V6(v6("fc00::/7")),
            ]
        );
        let wiring = config.wiring();
        // Order preserved within each family.
        assert_eq!(
            wiring.route_addresses_v4,
            vec![v4("10.0.0.0/8"), v4("192.168.0.0/16")]
        );
        assert_eq!(
            wiring.route_addresses_v6,
            vec![v6("fd00::/8"), v6("fc00::/7")]
        );
        assert_eq!(
            wiring.route_exclude_addresses_v4,
            vec![v4("10.1.0.0/16"), v4("172.16.0.0/12")]
        );
        assert_eq!(wiring.route_exclude_addresses_v6, vec![v6("fd00:1::/16")]);
    }

    #[test]
    fn v4_mapped_v6_spelling_resolves_to_v6_family() {
        // netip.Is4() rejects v4-in-v6 spellings; parity: "::ffff:..."
        // lands in the IPv6 family.
        let raw = RawTunConfig {
            route_address: vec!["::ffff:1.2.3.4/128".to_owned()],
            ..RawTunConfig::default()
        };
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        assert_eq!(
            config.route_address,
            vec![IpCidr::V6(Ipv6Cidr {
                addr: "::ffff:1.2.3.4".parse().expect("valid v6"),
                bits: 128,
            })]
        );
        assert!(config.wiring().route_addresses_v4.is_empty());
        assert_eq!(config.wiring().route_addresses_v6.len(), 1);
    }

    #[test]
    fn mixed_route_address_rejects_invalid_spellings() {
        // Missing slash.
        let raw = RawTunConfig {
            route_address: vec!["10.0.0.1".to_owned()],
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("missing slash rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. } if field == "tun.route-address"),
            "unexpected error: {err:?}"
        );
        // Neither family parses.
        let raw = RawTunConfig {
            route_address: vec!["10.0.0.256/8".to_owned()],
            ..RawTunConfig::default()
        };
        assert!(TunConfig::from_raw(&raw, &TunBuildOptions::default()).is_err());
        // v4 address with an over-long prefix.
        let raw = RawTunConfig {
            route_address: vec!["10.0.0.0/33".to_owned()],
            ..RawTunConfig::default()
        };
        assert!(TunConfig::from_raw(&raw, &TunBuildOptions::default()).is_err());
        // v6 address with an over-long prefix.
        let raw = RawTunConfig {
            route_address: vec!["fd00::/129".to_owned()],
            ..RawTunConfig::default()
        };
        assert!(TunConfig::from_raw(&raw, &TunBuildOptions::default()).is_err());
        // Exclude list uses the same grammar.
        let raw = RawTunConfig {
            route_exclude_address: vec!["not-an-ip/8".to_owned()],
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("invalid exclude rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. }
                if field == "tun.route-exclude-address"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn width_overflow_branches_and_loopback_propagation() {
        // Prefix length within u32 but beyond u8 (the try_from branch).
        let raw = RawTunConfig {
            route_address: vec!["10.0.0.0/300".to_owned()],
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("u8-overflowing prefix rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. } if field == "tun.route-address"),
            "unexpected error: {err:?}"
        );
        // Range endpoint beyond u64 width (the parse map_err branch).
        let raw = RawTunConfig {
            exclude_uid_range: vec!["99999999999999999999999".to_owned()],
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("u64-overflowing endpoint rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. }
                if field == "tun.exclude-uid-range"),
            "unexpected error: {err:?}"
        );
        // Invalid loopback address propagates through the collect.
        let raw = RawTunConfig {
            loopback_address: vec!["not-an-ip".to_owned()],
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("invalid loopback rejected");
        assert!(
            matches!(err, TunError::InvalidField { field, .. }
                if field == "tun.loopback-address"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn congestion_controller_resolves_with_deterministic_notes() {
        let raw = RawTunConfig {
            congestion_controller: "bbr".to_owned(),
            ..RawTunConfig::default()
        };
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        assert_eq!(config.congestion_algorithm, CongestionAlgorithm::Bbr);
        assert_eq!(config.congestion_parse_note, CongestionParseNote::Exact);

        // Absent spelling: documented default cubic + absent note.
        let raw = RawTunConfig::default();
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        assert_eq!(config.congestion_algorithm, CongestionAlgorithm::Cubic);
        assert_eq!(
            config.congestion_parse_note,
            CongestionParseNote::AbsentResolvedToCubic
        );

        // reno spelling (any case): maps to cubic with a mapping note.
        let raw = RawTunConfig {
            congestion_controller: "RENO".to_owned(),
            ..RawTunConfig::default()
        };
        let config = TunConfig::from_raw(&raw, &TunBuildOptions::default()).expect("builds");
        assert_eq!(config.congestion_algorithm, CongestionAlgorithm::Cubic);
        assert_eq!(
            config.congestion_parse_note,
            CongestionParseNote::RenoMappedToCubic
        );

        // Unknown spelling: fails closed with the typed error.
        let raw = RawTunConfig {
            congestion_controller: "westwood".to_owned(),
            ..RawTunConfig::default()
        };
        let err = TunConfig::from_raw(&raw, &TunBuildOptions::default())
            .expect_err("unknown controller rejected");
        assert!(
            matches!(err, TunError::UnknownCongestionController(ref v) if v == "westwood"),
            "{err:?}"
        );
    }
}
