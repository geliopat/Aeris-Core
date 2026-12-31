//! C.7d3: the TUN command layer — `YAML → RawTunConfig → TunConfig →
//! wiring → политика` (contract decisions 1-4).
//!
//! The structural gate ([`aeris_config::ConfigDocument::check`]) types
//! the `tun` section; THIS layer turns the decoded values into the
//! typed reference mirror ([`RawTunConfig`]) and derives the resolved
//! model ([`TunConfig`]) with its wiring view, route plan and the
//! kill-switch mode. The mapping is fail-closed ON ITS OWN (it never
//! assumes `check` ran): an absent key keeps the reference default, a
//! present wrong-typed value refuses with the YAML key path. Null
//! discipline (D-66 п.1, owner 30.12): list fields accept explicit
//! null as empty (the FlClashX emission parity of `string_list`) and
//! null list ELEMENTS skip; scalar fields read null as NOT SET (the
//! reference no-ops on null scalars — the default survives).
//!
//! The plan command (`aeris tun plan FILE`) is a DIAGNOSTIC derivation:
//! it never touches a device, never opens a socket for traffic and
//! carries no paths or secrets in its output (the house diagnostics
//! posture). The availability resolution and the device plan are the
//! runtime slice (d4) — the plan reports the parse-level stack notes.
//!
//! The IPv6 capability probe is a plain `std::net` bind on the
//! unspecified v6 address (contract decision 4): success means the
//! host stack accepts v6; iphlpapi-grade interface enumeration is
//! d4 territory. The probe result is INJECTABLE for tests.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::Path;
use std::process::ExitCode;

use aeris_config::{ConfigDocument, UserRules};
use aeris_tun::{
    Ipv4Cidr, KillSwitchMode, RawTunConfig, RoutePlan, TunBuildOptions, TunConfig, TunError,
    TunWiring,
};
use serde_json::{Map, Value};

/// The TUN command error surface: the structural config gate or the
/// typed TUN model (fail-closed, deterministic messages).
#[derive(Debug)]
pub enum TunCommandError {
    /// The config document read/check failed (aeris-config errors carry
    /// no paths or content by construction).
    Config(aeris_config::Error),
    /// The TUN mapping or model build failed (YAML key path inside).
    Tun(TunError),
}

impl fmt::Display for TunCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "{error}"),
            Self::Tun(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for TunCommandError {}

fn invalid(field: &'static str, reason: impl Into<String>) -> TunError {
    TunError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// A boolean field: absent keeps the reference default; an explicit
/// null ALSO keeps the default (D-66 п.1 — owner 30.12 «паритет:
/// мягко»: the reference no-ops on null scalars, structure.go:54-59);
/// a present non-boolean refuses. `key` is the bare section key;
/// `path` is the full YAML key path for the error message.
fn want_bool(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: bool,
) -> Result<bool, TunError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(invalid(path, "expected a boolean")),
    }
}

/// A string field: absent keeps the reference default; an explicit
/// null ALSO keeps the default (D-66 п.1 — the reference no-ops on
/// null scalars); a present non-string refuses. The empty string is a
/// valid value where the reference semantics allow it (the device
/// name: empty = auto).
fn want_string(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: &str,
) -> Result<String, TunError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(default.to_owned()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(invalid(path, "expected a string")),
    }
}

/// A string-list field: absent keeps the reference default; explicit
/// null reads as empty (the FlClashX `string_list` parity); a present
/// non-list refuses; list items must be non-empty strings — a null
/// ELEMENT skips silently (D-66 п.1, D4: the reference drops null
/// elements). Non-DNS lists keep the established string-only shape
/// (integers refuse — the `route-address: [42]` precedent).
fn want_string_list(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: &[String],
) -> Result<Vec<String>, TunError> {
    match section.get(key) {
        None => Ok(default.to_vec()),
        Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| {
                if item.is_null() {
                    return None;
                }
                Some(match item {
                    Value::String(text) if !text.trim().is_empty() => Ok(text.clone()),
                    _ => Err(invalid(path, "expected a list of non-empty strings")),
                })
            })
            .collect(),
        Some(_) => Err(invalid(path, "expected a list of strings")),
    }
}

/// An optional i64 field: absent/null reads as `None`; a present
/// non-integer refuses (the range validation rides the semantic
/// layer — `TunConfig::from_raw` rejects the negative timeouts,
/// the reference unmarshals before validating).
fn want_optional_i64(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<Option<i64>, TunError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(path, "expected an integer")),
    }
}

/// An optional u32 field: absent reads as `None`; a present
/// non-integer or out-of-range value refuses.
fn want_optional_u32(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<Option<u32>, TunError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or_else(|| invalid(path, "expected a non-negative integer"))?;
            u32::try_from(raw)
                .map(Some)
                .map_err(|_| invalid(path, "value outside the u32 range"))
        }
    }
}

/// Map the decoded `tun` section onto the typed reference mirror
/// (contract decision 2). The mapped field set: the `check`-validated
/// keys plus `device`/`mtu`/`route-address` (the wiring consumers),
/// `route-exclude-action` (the Aeris extension key, D-58) and the
/// 12-48C System-stack keys (`udp-timeout`/`loopback-address` — the
/// complete consumption chain); every other [`RawTunConfig`] field
/// keeps its reference default (the parity field set stays documented
/// in the model).
pub fn map_raw_tun(section: &Map<String, Value>) -> Result<RawTunConfig, TunError> {
    let mut raw = RawTunConfig::default();
    raw.enable = want_bool(section, "enable", "tun.enable", raw.enable)?;
    raw.device = want_string(section, "device", "tun.device", raw.device.as_str())?;
    raw.stack = want_string(section, "stack", "tun.stack", raw.stack.as_str())?;
    let dns_hijack = want_string_list(section, "dns-hijack", "tun.dns-hijack", &raw.dns_hijack)?;
    raw.dns_hijack = dns_hijack;
    raw.auto_route = want_bool(section, "auto-route", "tun.auto-route", raw.auto_route)?;
    raw.auto_detect_interface = want_bool(
        section,
        "auto-detect-interface",
        "tun.auto-detect-interface",
        raw.auto_detect_interface,
    )?;
    raw.mtu = want_optional_u32(section, "mtu", "tun.mtu")?;
    raw.strict_route = want_bool(
        section,
        "strict-route",
        "tun.strict-route",
        raw.strict_route,
    )?;
    let route_address = want_string_list(
        section,
        "route-address",
        "tun.route-address",
        &raw.route_address,
    )?;
    raw.route_address = route_address;
    let route_exclude = want_string_list(
        section,
        "route-exclude-address",
        "tun.route-exclude-address",
        &raw.route_exclude_address,
    )?;
    raw.route_exclude_address = route_exclude;
    // 11-3c (D-58): the exclusion action — the raw spelling rides
    // through (the semantic layer resolves it case-insensitively; the
    // absent key keeps the reference-default empty string → Drop).
    raw.route_exclude_action = want_string(
        section,
        "route-exclude-action",
        "tun.route-exclude-action",
        raw.route_exclude_action.as_str(),
    )?;
    raw.congestion_controller = want_string(
        section,
        "congestion-controller",
        "tun.congestion-controller",
        raw.congestion_controller.as_str(),
    )?;
    // 12-48C (V6, TUN-D3 продолжение): два ключа System-стека с
    // ПОЛНОЙ цепочкой консумпции теперь едут YAML-чтением —
    // `udp-timeout` (паритет mihomo `server.go:197-200`: сырые
    // секунды; отрицательное отказывает в `from_raw`; консумпция —
    // NAT-горизонт System-плоскости) и `loopback-address` (ветвь
    // loopback диспатча, паритет `stack_system.go:431-440`;
    // консумпция — wiring- view плоскости). Остальные ключи
    // эталонного RawTun сохраняют инертный отчёт (Q14a).
    raw.udp_timeout = want_optional_i64(section, "udp-timeout", "tun.udp-timeout")?;
    let loopback_address = want_string_list(
        section,
        "loopback-address",
        "tun.loopback-address",
        &raw.loopback_address,
    )?;
    raw.loopback_address = loopback_address;
    // TUN-D3 (срез 12-42, owner Q14a «внутренние аналоги там, где
    // есть»): the five keys whose consumption chain is COMPLETE in
    // Aeris ride the YAML read — parse (aeris-tun `from_raw`) + derive
    // (`TunConfig`/`TunWiring`) + consumption (evidence: `routes.rs`
    // inet4/6-route tables, `iface_config.rs` the gated v6 device
    // addresses + the v6 gateway). The reference defaults survive
    // absence; explicit null reads as empty (the slice zeroing —
    // D-66 п.1, the same discipline as the lists above). The remaining
    // reference RawTun keys carry NO consumption yet — they ride the
    // inert-key report (`general_config`), Q14a «остальное —
    // REPORTED-предупреждение».
    raw.inet6_address = want_string_list(
        section,
        "inet6-address",
        "tun.inet6-address",
        &raw.inet6_address,
    )?;
    raw.inet4_route_address = want_string_list(
        section,
        "inet4-route-address",
        "tun.inet4-route-address",
        &raw.inet4_route_address,
    )?;
    raw.inet4_route_exclude_address = want_string_list(
        section,
        "inet4-route-exclude-address",
        "tun.inet4-route-exclude-address",
        &raw.inet4_route_exclude_address,
    )?;
    raw.inet6_route_address = want_string_list(
        section,
        "inet6-route-address",
        "tun.inet6-route-address",
        &raw.inet6_route_address,
    )?;
    raw.inet6_route_exclude_address = want_string_list(
        section,
        "inet6-route-exclude-address",
        "tun.inet6-route-exclude-address",
        &raw.inet6_route_exclude_address,
    )?;
    Ok(raw)
}

/// The host IPv6 capability probe (contract decision 4): the stack
/// accepts a bind on the unspecified v6 address. iphlpapi-grade
/// enumeration is d4 territory; the injectable result keeps tests
/// deterministic.
#[must_use]
pub fn probe_ipv6() -> bool {
    UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).is_ok()
}

/// Parse a `dns.fake-ip-range` CIDR spelling (`addr/bits`).
///
/// Prefix grammar (B3 fix, owner Q13 — netip-exact): pure ASCII digits,
/// no sign, no leading zeros (the reference `netip.ParsePrefix` refuses
/// "024"/"+24" — go1.27.1-confirmed); the two layers never disagree —
/// the gate (`aeris-config::check_ip_prefix`) carries the identical
/// check.
fn parse_fake_ip_range(value: &str) -> Result<Ipv4Cidr, TunError> {
    let (addr, bits) = value
        .split_once('/')
        .ok_or_else(|| invalid("dns.fake-ip-range", "expected an addr/bits CIDR"))?;
    let addr: Ipv4Addr = addr
        .parse()
        .map_err(|_| invalid("dns.fake-ip-range", "invalid IPv4 address"))?;
    if bits.is_empty()
        || !bits.bytes().all(|b| b.is_ascii_digit())
        || (bits.len() > 1 && bits.starts_with('0'))
    {
        return Err(invalid("dns.fake-ip-range", "invalid prefix length"));
    }
    let bits: u8 = bits
        .parse()
        .map_err(|_| invalid("dns.fake-ip-range", "invalid prefix length"))?;
    if bits > 32 {
        return Err(invalid("dns.fake-ip-range", "prefix length above 32"));
    }
    Ok(Ipv4Cidr { addr, bits })
}

/// Build the TUN model options from the document root (the top-level
/// `ipv6` flag with the reference default true; the `dns.fake-ip-range`
/// CIDR; the injected IPv6 capability probe result).
pub fn build_options(
    document: &ConfigDocument,
    ipv6_capable: bool,
) -> Result<TunBuildOptions, TunError> {
    let ipv6 = document.ipv6_enabled().unwrap_or(true);
    let fake_ip_range = match document
        .dns_section()
        .and_then(|dns| dns.get("fake-ip-range"))
    {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(parse_fake_ip_range(value)?),
        Some(_) => return Err(invalid("dns.fake-ip-range", "expected a string")),
    };
    Ok(TunBuildOptions {
        fake_ip_range,
        ipv6,
        ipv6_capable,
    })
}

/// The derived TUN plan: the resolved model with its wiring view, the
/// route plan and the kill-switch mode (contract decision 3).
#[derive(Clone, Debug)]
pub struct TunPlan {
    /// The resolved TUN model.
    pub config: TunConfig,
    /// The derived addressing view.
    pub wiring: TunWiring,
    /// The route plan (covers/gateways/strict flag).
    pub routes: RoutePlan,
    /// The kill-switch mode (absent key resolves to the DEFAULTS
    /// default inside the semantic layer).
    pub kill_switch: KillSwitchMode,
}

/// Derive the full plan from a checked document and its `tun` section
/// (the contract chain YAML → RawTunConfig → TunConfig → wiring →
/// политика).
pub fn plan_tun(
    document: &ConfigDocument,
    section: &Map<String, Value>,
) -> Result<TunPlan, TunCommandError> {
    let raw = map_raw_tun(section).map_err(TunCommandError::Tun)?;
    let options = build_options(document, probe_ipv6()).map_err(TunCommandError::Tun)?;
    let config = TunConfig::from_raw(&raw, &options).map_err(TunCommandError::Tun)?;
    let wiring = config.wiring();
    let routes = RoutePlan::build(&wiring, config.auto_route, config.strict_route);
    let kill_switch = KillSwitchMode::parse(document.kill_switch_mode().unwrap_or(""))
        .map(|(mode, _note)| mode)
        .map_err(TunCommandError::Tun)?;
    Ok(TunPlan {
        config,
        wiring,
        routes,
        kill_switch,
    })
}

/// Render the plan report (deterministic; no paths, no secrets). Pure
/// function — the tests assert the exact shape.
#[must_use]
pub fn format_plan(plan: &TunPlan) -> String {
    let config = &plan.config;
    let wiring = &plan.wiring;
    let mut out = String::new();
    out.push_str("tun plan (derived from the validated config):\n");
    out.push_str(&format!("  enable: {}\n", config.enable));
    out.push_str(&format!(
        "  stack: {:?} ({:?})\n",
        config.stack, config.stack_parse_note
    ));
    out.push_str(&format!(
        "  congestion-controller: {:?} ({:?})\n",
        config.congestion_algorithm, config.congestion_parse_note
    ));
    out.push_str(&format!(
        "  route-exclude-action: {:?}\n",
        config.route_exclude_action
    ));
    out.push_str(&format!("  effective mtu: {}\n", config.effective_mtu()));
    out.push_str(&format!(
        "  addressing: ipv4 {}/{} (derived); ipv6 prefixes: {}\n",
        wiring.inet4_address.addr,
        wiring.inet4_address.bits,
        wiring.inet6_addresses.len()
    ));
    out.push_str(&format!(
        "  routes: auto-route={} strict-route={} strict-wfp={}\n",
        config.auto_route, config.strict_route, plan.routes.strict_wfp
    ));
    out.push_str(&format!(
        "  route covers: ipv4 {} prefixes, ipv6 {} prefixes\n",
        plan.routes.v4.len(),
        plan.routes.v6.len()
    ));
    match plan.routes.gateway_v4 {
        Some(gateway) => out.push_str(&format!("  gateway: ipv4 {gateway}\n")),
        None => out.push_str("  gateway: ipv4 none\n"),
    }
    out.push_str(&format!("  kill-switch: {:?}\n", plan.kill_switch));
    out
}

/// `aeris tun plan FILE [--user-rules FILE]` — the diagnostic
/// derivation command (contract decision 3). Exit codes: 0 = the
/// derivation succeeded (an absent `tun` section reports and succeeds
/// — TUN is optional), 1 = read/check/map/build failure, 2 = argument
/// usage (the dispatcher in `main` owns usage errors).
pub fn run_tun_plan(path: &Path, user_rules_path: Option<&Path>) -> ExitCode {
    let document = match ConfigDocument::read(path) {
        Ok(document) => document,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    let user_rules = match user_rules_path {
        Some(rules_path) => match UserRules::read(rules_path) {
            Ok(rules) => Some(rules),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    // The structural gate runs first (fail-closed; the mapping trusts
    // its type checks by construction but never depends on them).
    if let Err(error) = document.check_with_user_rules(user_rules.as_ref()) {
        eprintln!("config check failed: {error}");
        return ExitCode::from(1);
    }
    let Some(section) = document.tun_section() else {
        println!("tun section absent; nothing to derive");
        return ExitCode::SUCCESS;
    };
    match plan_tun(&document, section) {
        Ok(plan) => {
            print!("{}", format_plan(&plan));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("tun plan failed: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section_of(yaml: &str) -> Map<String, Value> {
        let document = ConfigDocument::parse(yaml.to_owned()).expect("parse");
        document.tun_section().expect("tun section").clone()
    }

    fn document_of(yaml: &str) -> ConfigDocument {
        ConfigDocument::parse(yaml.to_owned()).expect("parse")
    }

    #[test]
    fn empty_section_keeps_every_reference_default() {
        let section = section_of("mode: rule\n\ntun: {}\n");
        let raw = map_raw_tun(&section).expect("map");
        assert_eq!(raw, RawTunConfig::default());
    }

    #[test]
    fn full_override_maps_every_field() {
        let section = section_of(
            "mode: rule\n\ntun:\n  enable: true\n  device: AerisTun\n  stack: RIPS\n\
             \x20 dns-hijack: [any:53]\n  auto-route: false\n\
             \x20 auto-detect-interface: false\n  mtu: 9000\n  strict-route: true\n\
             \x20 route-address: [10.0.0.0/8]\n  route-exclude-address: [192.168.1.0/24]\n\
             \x20 route-exclude-action: PIPELINE\n  congestion-controller: BBR3\n",
        );
        let raw = map_raw_tun(&section).expect("map");
        assert!(raw.enable);
        assert_eq!(raw.device, "AerisTun");
        assert_eq!(raw.stack, "RIPS");
        assert_eq!(raw.dns_hijack, vec!["any:53".to_owned()]);
        assert!(!raw.auto_route);
        assert!(!raw.auto_detect_interface);
        assert_eq!(raw.mtu, Some(9000));
        assert!(raw.strict_route);
        assert_eq!(raw.route_address, vec!["10.0.0.0/8".to_owned()]);
        assert_eq!(raw.route_exclude_address, vec!["192.168.1.0/24".to_owned()]);
        // The raw spelling rides verbatim (the semantic layer resolves
        // it case-insensitively — D-58).
        assert_eq!(raw.route_exclude_action, "PIPELINE");
        assert_eq!(raw.congestion_controller, "BBR3");
        // Unmapped fields keep the reference defaults.
        assert_eq!(raw.inet6_address, RawTunConfig::default().inet6_address);
    }

    #[test]
    fn route_exclude_action_maps_absent_present_and_wrong_types() {
        // Absent: the reference-default empty string (the semantic
        // layer resolves it to Drop — the absent-key convention).
        let section = section_of("mode: rule\n\ntun: {}\n");
        let raw = map_raw_tun(&section).expect("map");
        assert!(raw.route_exclude_action.is_empty());

        // Present spelling: verbatim (case-insensitive resolution is
        // the semantic layer's job).
        let section = section_of("mode: rule\n\ntun:\n  route-exclude-action: Direct\n");
        assert_eq!(
            map_raw_tun(&section).expect("map").route_exclude_action,
            "Direct"
        );

        // A wrong-typed value refuses standalone with the key path —
        // and the rendered form carries the path, NEVER the value
        // (D-35; the scalar-null parity of the other string fields).
        let section = section_of("mode: rule\n\ntun:\n  route-exclude-action: 42\n");
        let error = map_raw_tun(&section).expect_err("42 must refuse");
        assert!(
            error.to_string().contains("tun.route-exclude-action"),
            "{error}"
        );
        assert!(!error.to_string().contains("42"), "the value never renders");

        // D-66 п.1: null в скаляр-поле — НЕ задано (дефолт;
        // эталонный но-op на null-скалярах).
        let section = section_of("mode: rule\n\ntun:\n  route-exclude-action: null\n");
        assert!(
            map_raw_tun(&section)
                .expect("maps")
                .route_exclude_action
                .is_empty()
        );
    }

    #[test]
    fn plan_tun_resolves_the_route_exclude_action() {
        // The full chain carries the action through (D-58): the
        // explicit spelling resolves; the absent key resolves to the
        // fail-closed default Drop.
        let document = document_of(
            "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n\
             \x20 route-exclude-action: DIRECT\n",
        );
        let section = document.tun_section().expect("section").clone();
        let plan = plan_tun(&document, &section).expect("plan");
        assert_eq!(
            plan.config.route_exclude_action,
            aeris_tun::RouteExcludeAction::Direct
        );
        assert_eq!(
            plan.wiring.route_exclude_action,
            aeris_tun::RouteExcludeAction::Direct
        );

        let document = document_of("mode: rule\n\ntun:\n  enable: true\n  stack: rips\n");
        let section = document.tun_section().expect("section").clone();
        let plan = plan_tun(&document, &section).expect("plan");
        assert_eq!(
            plan.config.route_exclude_action,
            aeris_tun::RouteExcludeAction::Drop
        );
    }

    #[test]
    fn plan_tun_refuses_an_unknown_route_exclude_action() {
        // Fail-closed (D-35): the unknown spelling refuses with the
        // key path — the value never renders.
        let document = document_of(
            "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n\
             \x20 route-exclude-action: bogus\n",
        );
        let section = document.tun_section().expect("section").clone();
        let error = plan_tun(&document, &section).expect_err("refuses");
        let rendered = error.to_string();
        assert!(rendered.contains("tun.route-exclude-action"), "{rendered}");
        assert!(!rendered.contains("bogus"), "the value never renders");
    }

    #[test]
    fn scalar_type_errors_refuse_with_the_key_path() {
        // enable: 1 / stack: 42 / mtu: "x" — each refuses standalone.
        let section = section_of("mode: rule\n\ntun:\n  enable: 1\n");
        let error = map_raw_tun(&section).expect_err("enable must refuse");
        assert!(error.to_string().contains("tun.enable"), "{error}");

        let section = section_of("mode: rule\n\ntun:\n  stack: 42\n");
        assert!(map_raw_tun(&section).is_err());

        let section = section_of("mode: rule\n\ntun:\n  mtu: 'x'\n");
        assert!(map_raw_tun(&section).is_err());

        // D-66 п.1: скаляр-нулл — НЕ задано (дефолт), а не отказ
        // (эталонный но-op на null-скалярах); ОТКАЗ — только
        // неверный ТИП (enable: 1 выше).
        let section = section_of("mode: rule\n\ntun:\n  enable: null\n");
        assert!(!map_raw_tun(&section).expect("maps").enable);
    }

    #[test]
    fn mtu_out_of_u32_range_refuses() {
        let section = section_of("mode: rule\n\ntun:\n  mtu: 5000000000\n");
        assert!(map_raw_tun(&section).is_err());
        // The domain bound (MIN/MAX_TUN_MTU) is the model's job; the
        // mapping only guards the scalar range.
        let section = section_of("mode: rule\n\ntun:\n  mtu: 1500\n");
        assert_eq!(map_raw_tun(&section).expect("map").mtu, Some(1500));
    }

    #[test]
    fn list_fields_accept_null_and_refuse_wrong_shapes() {
        // Explicit null reads as empty (the FlClashX emission parity).
        let section = section_of("mode: rule\n\ntun:\n  dns-hijack: null\n");
        assert!(map_raw_tun(&section).expect("map").dns_hijack.is_empty());

        // A non-list refuses.
        let section = section_of("mode: rule\n\ntun:\n  dns-hijack: 'x'\n");
        assert!(map_raw_tun(&section).is_err());

        // A non-string item refuses.
        let section = section_of("mode: rule\n\ntun:\n  route-address: [42]\n");
        assert!(map_raw_tun(&section).is_err());

        // An empty-string item refuses.
        let section = section_of("mode: rule\n\ntun:\n  route-address: ['  ']\n");
        assert!(map_raw_tun(&section).is_err());
    }

    #[test]
    fn device_empty_string_is_valid_auto() {
        let section = section_of("mode: rule\n\ntun:\n  device: ''\n");
        assert!(map_raw_tun(&section).expect("map").device.is_empty());
    }

    #[test]
    fn build_options_read_the_document_root() {
        // Absent ipv6 → the reference default true; absent fake-ip-range
        // → None (the model derives the default address).
        let document = document_of("mode: rule\n");
        let options = build_options(&document, true).expect("options");
        assert!(options.ipv6);
        assert!(options.fake_ip_range.is_none());

        // Present flag + CIDR spelling map through.
        let document = document_of("mode: rule\n\ndns:\n  fake-ip-range: 198.18.0.1/16\n");
        let options = build_options(&document, false).expect("options");
        assert!(options.ipv6);
        assert!(!options.ipv6_capable);
        let range = options.fake_ip_range.expect("range");
        assert_eq!(range.addr, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(range.bits, 16);

        // ipv6: false maps through (the parseIPV6 gate input).
        let document = document_of("mode: rule\n\nipv6: false\n");
        assert!(!build_options(&document, true).expect("options").ipv6);
    }

    #[test]
    fn fake_ip_range_bad_spellings_refuse() {
        for bad in ["198.18.0.1", "198.18.0.1/33", "x/16", "198.18.0.1/x"] {
            let document = document_of(&format!("mode: rule\n\ndns:\n  fake-ip-range: '{bad}'\n"));
            assert!(build_options(&document, true).is_err(), "{bad} must refuse");
        }
    }

    #[test]
    fn plan_tun_derives_the_full_chain() {
        let document = document_of(
            "mode: rule\n\nipv6: true\n\ndns:\n  fake-ip-range: 198.18.0.1/16\n\n\
             tun:\n  enable: true\n  stack: rips\n  congestion-controller: cubic\n",
        );
        let section = document.tun_section().expect("section").clone();
        let plan = plan_tun(&document, &section).expect("plan");
        assert!(plan.config.enable);
        assert_eq!(plan.wiring.inet4_address.addr, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(plan.wiring.inet4_address.bits, 30);
        // The kill-switch default resolves inside the semantic layer.
        assert_eq!(plan.kill_switch, KillSwitchMode::ProxyOnly);
    }

    #[test]
    fn plan_tun_reports_an_explicit_kill_switch_mode() {
        let document =
            document_of("mode: rule\n\nkill-switch:\n  mode: strict\n\ntun:\n  enable: true\n");
        let section = document.tun_section().expect("section").clone();
        let plan = plan_tun(&document, &section).expect("plan");
        assert_eq!(plan.kill_switch, KillSwitchMode::Strict);
    }

    #[test]
    fn format_plan_is_deterministic_and_complete() {
        let document = document_of(
            "mode: rule\n\nipv6: false\n\ntun:\n  enable: true\n  stack: rips\n\
             \x20 congestion-controller: bbr\n  mtu: 1400\n  auto-route: true\n",
        );
        let section = document.tun_section().expect("section").clone();
        let plan = plan_tun(&document, &section).expect("plan");
        let report = format_plan(&plan);
        // Deterministic shape: the keys render in a fixed order, the
        // derived /30 shows, the effective MTU the explicit value.
        assert!(
            report.starts_with("tun plan (derived from the validated config):"),
            "{report}"
        );
        assert!(report.contains("  enable: true\n"), "{report}");
        assert!(report.contains("effective mtu: 1400"), "{report}");
        assert!(report.contains("ipv4 198.18.0.1/30 (derived)"), "{report}");
        // The resolved exclusion action rides the report (D-58 — the
        // absent key resolves to the fail-closed default).
        assert!(
            report.contains("  route-exclude-action: Drop\n"),
            "{report}"
        );
        // ipv6: false gates the v6 prefixes away.
        assert!(report.contains("ipv6 prefixes: 0"), "{report}");
        assert_eq!(format_plan(&plan), report);
    }

    #[test]
    fn probe_ipv6_returns_a_plain_bool() {
        // The environment decides the value; the contract only pins
        // the shape (a successful bind = capable). Tests inject the
        // result everywhere else.
        let _ = probe_ipv6();
    }

    // ===== C.7d3 coverage: error display + the command entry =====

    /// A unique temporary config file, removed when the guard drops
    /// (the config_workflow TempRoot precedent, file-granular).
    struct TempConfig(std::path::PathBuf);

    impl TempConfig {
        fn new(tag: &str, content: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("aeris-tun-plan-{}-{tag}.yaml", std::process::id()));
            std::fs::write(&path, content).expect("temp config written");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempConfig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn display_renders_both_error_variants() {
        // The Config arm: a read failure carries no path/content (the
        // aeris-config discipline); Display forwards the message.
        // (ConfigDocument is not Debug, so the error rides a match.)
        let config_err = match ConfigDocument::read(Path::new("aeris-missing-file-77.yaml")) {
            Ok(_) => panic!("a missing file must refuse"),
            Err(error) => error,
        };
        let rendered = TunCommandError::Config(config_err).to_string();
        assert!(!rendered.is_empty());
        // The Tun arm: the mapping error carries the YAML key path.
        let section = section_of("mode: rule\n\ntun:\n  enable: 1\n");
        let tun_err = map_raw_tun(&section).unwrap_err();
        let rendered = TunCommandError::Tun(tun_err).to_string();
        assert!(rendered.contains("tun.enable"), "{rendered}");
    }

    #[test]
    fn fake_ip_range_wrong_type_refuses() {
        // A non-string, non-null fake-ip-range refuses at the options
        // layer (the check gate only shapes it under fake-ip mode).
        let document = document_of("mode: rule\n\ndns:\n  fake-ip-range: 42\n");
        assert!(build_options(&document, true).is_err());
    }

    #[test]
    fn format_plan_reports_no_gateway_without_auto_route() {
        let document = document_of(
            "mode: rule\n\nipv6: false\n\ntun:\n  enable: true\n  stack: rips\n  auto-route: false\n",
        );
        let section = document.tun_section().expect("section").clone();
        let plan = plan_tun(&document, &section).expect("plan");
        let report = format_plan(&plan);
        // auto-route off: no derived gateway (the None arm).
        assert!(report.contains("gateway: ipv4 none"), "{report}");
    }

    #[test]
    fn run_tun_plan_derives_a_valid_tun_config() {
        let config = TempConfig::new(
            "success",
            "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n",
        );
        assert_eq!(run_tun_plan(config.path(), None), ExitCode::SUCCESS);
    }

    #[test]
    fn run_tun_plan_reports_a_missing_file() {
        let missing = std::env::temp_dir().join("aeris-tun-plan-missing-77.yaml");
        assert_eq!(run_tun_plan(&missing, None), ExitCode::from(1));
    }

    #[test]
    fn run_tun_plan_reports_an_absent_tun_section() {
        let config = TempConfig::new("notun", "mode: rule\n");
        assert_eq!(run_tun_plan(config.path(), None), ExitCode::SUCCESS);
    }

    #[test]
    fn run_tun_plan_reports_a_check_failure() {
        // An invalid mode refuses at the structural gate (exit 1).
        let config = TempConfig::new("checkfail", "mode: bogus\n");
        assert_eq!(run_tun_plan(config.path(), None), ExitCode::from(1));
    }

    #[test]
    fn run_tun_plan_reports_a_plan_failure() {
        // check skips the fake-ip-range shape unless fake-ip mode is
        // active, but the options layer parses it always: a bogus range
        // passes the gate and fails the plan (the Tun error display).
        let config = TempConfig::new(
            "planfail",
            "mode: rule\n\ndns:\n  fake-ip-range: 'bogus'\n\ntun:\n  enable: true\n",
        );
        assert_eq!(run_tun_plan(config.path(), None), ExitCode::from(1));
    }

    #[test]
    fn run_tun_plan_reads_the_user_rules_path() {
        let config = TempConfig::new(
            "userules-cfg",
            "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n",
        );
        let rules = TempConfig::new("userules-rules", "- DOMAIN,example.org,DIRECT\n");
        assert_eq!(
            run_tun_plan(config.path(), Some(rules.path())),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn run_tun_plan_reports_a_bad_user_rules_file() {
        let config = TempConfig::new(
            "badrules-cfg",
            "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n",
        );
        // A rule without a comma refuses to parse (the UserRules::read
        // error branch of the command, ahead of the structural gate).
        let rules = TempConfig::new("badrules-rules", "- justtext\n");
        assert_eq!(
            run_tun_plan(config.path(), Some(rules.path())),
            ExitCode::from(1)
        );
    }

    #[test]
    fn tun_d3_five_keys_ride_the_yaml_read() {
        // TUN-D3 (срез 12-42, владелец Q14a «внутренние аналоги там,
        // где есть»): 5 ключей с ПОЛНОЙ цепочкой консумпции (парсинг
        // `from_raw` + вывод `TunConfig`/`TunWiring` + консумпция
        // `routes.rs`/`iface_config.rs`) читаются из YAML.
        let section = section_of(
            "mode: rule\n\ntun:\n  inet6-address: [fd00::1/120]\n\
             \x20 inet4-route-address: [10.10.0.0/16]\n\
             \x20 inet4-route-exclude-address: [10.10.1.0/24]\n\
             \x20 inet6-route-address: [fd00:1::/64]\n\
             \x20 inet6-route-exclude-address: [fd00:2::/64]\n",
        );
        let raw = map_raw_tun(&section).expect("map");
        assert_eq!(raw.inet6_address, vec!["fd00::1/120".to_owned()]);
        assert_eq!(raw.inet4_route_address, vec!["10.10.0.0/16".to_owned()]);
        assert_eq!(
            raw.inet4_route_exclude_address,
            vec!["10.10.1.0/24".to_owned()]
        );
        assert_eq!(raw.inet6_route_address, vec!["fd00:1::/64".to_owned()]);
        assert_eq!(
            raw.inet6_route_exclude_address,
            vec!["fd00:2::/64".to_owned()]
        );

        // Absent: дефолт эталона переживает (`inet6-address` —
        // модельный дефолт; списки маршрутов — пусты).
        let section = section_of("mode: rule\n\ntun: {}\n");
        let raw = map_raw_tun(&section).expect("map");
        assert_eq!(raw.inet6_address, RawTunConfig::default().inet6_address);
        assert!(raw.inet4_route_address.is_empty());
        assert!(raw.inet4_route_exclude_address.is_empty());
        assert!(raw.inet6_route_address.is_empty());
        assert!(raw.inet6_route_exclude_address.is_empty());

        // Explicit null: срез ОБНУЛЯЕТСЯ до пустого (D-66 п.1 —
        // FlClashX `string_list`-паритет; та же дисциплина, что у
        // route-address/route-exclude-address выше).
        let section = section_of("mode: rule\n\ntun:\n  inet6-address: null\n");
        let raw = map_raw_tun(&section).expect("map");
        assert!(raw.inet6_address.is_empty());
    }

    #[test]
    fn system_stack_keys_ride_the_yaml_read() {
        // 12-48C (V6, TUN-D3 продолжение): два ключа System-стека с
        // ПОЛНОЙ цепочкой консумпции (`udp-timeout` — NAT-горизонт
        // плоскости; `loopback-address` — loopback-ветвь диспатча)
        // читаются из YAML.
        let section = section_of(
            "mode: rule\n\ntun:\n  udp-timeout: 60\n\
             \x20 loopback-address: [127.0.0.1, 198.18.0.1]\n",
        );
        let raw = map_raw_tun(&section).expect("map");
        assert_eq!(raw.udp_timeout, Some(60));
        assert_eq!(
            raw.loopback_address,
            vec!["127.0.0.1".to_owned(), "198.18.0.1".to_owned()]
        );

        // Absent: дефолт эталона переживает (скаляр — None; список пуст).
        let section = section_of("mode: rule\n\ntun: {}\n");
        let raw = map_raw_tun(&section).expect("map");
        assert_eq!(raw.udp_timeout, None);
        assert!(raw.loopback_address.is_empty());

        // Explicit null: скаляр — «не задано» (D-66 п.1); список
        // ОБНУЛЯЕТСЯ (D-66 п.1 — `string_list`-паритет).
        let section = section_of(
            "mode: rule\n\ntun:\n  udp-timeout: null\n\
             \x20 loopback-address: null\n",
        );
        let raw = map_raw_tun(&section).expect("map");
        assert_eq!(raw.udp_timeout, None);
        assert!(raw.loopback_address.is_empty());

        // Не-целый `udp-timeout` отказывает с путём ключа — значение
        // НЕ рендерится (D-35).
        let section = section_of("mode: rule\n\ntun:\n  udp-timeout: 60000.5\n");
        let error = map_raw_tun(&section).expect_err("fractional must refuse");
        assert!(error.to_string().contains("tun.udp-timeout"), "{error}");
        assert!(
            !error.to_string().contains("60000"),
            "the value never renders"
        );
    }

    #[test]
    fn b3_fake_ip_range_grammar_refuses_leading_zeros_and_signs() {
        // B3 (срез 12-42, владелец Q13 «отказ ведущих нулей префикса
        // (netip-точная)»): «024»/«+24» отказывают (у эталона
        // `netip.ParsePrefix` — «bad bits after slash»,
        // go1.27.1-confirmed); голый «0» — принимается; дом-правило
        // 0..=32 переживает.
        assert!(parse_fake_ip_range("198.18.0.1/16").is_ok());
        assert!(parse_fake_ip_range("198.18.0.1/024").is_err());
        assert!(parse_fake_ip_range("198.18.0.1/+24").is_err());
        assert!(parse_fake_ip_range("198.18.0.1/0").is_ok());
        assert!(parse_fake_ip_range("198.18.0.1/32").is_ok());
        assert!(parse_fake_ip_range("198.18.0.1/33").is_err());
        // Ведущие нули октета — отказ (std `Ipv4Addr`, как netip).
        assert!(parse_fake_ip_range("198.018.0.1/16").is_err());
        // Голый адрес без префикса — отказ.
        assert!(parse_fake_ip_range("198.18.0.1").is_err());
    }
}
