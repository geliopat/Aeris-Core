//! 11-1c live gates: the production VPN session assembly
//! ([`aeris_core::vpn_session_builder`]) gated from BOTH sides.
//!
//! # Shape
//!
//! - The UNIT part runs on fixture YAML WITHOUT the OS (the pure
//!   assembly is platform-neutral, D-54): the rule order (user rules
//!   lead), the exclusion difference (the excluded CIDR never rides
//!   the covers), the WFP plan per kill-switch mode and the
//!   warnings/deferred reports.
//! - The LIVE part (Windows gate + the env gates) rides the FULL
//!   real-host path through the assembled surfaces: device start →
//!   the runtime probe resolution (`resolve_vpn_host_probes`) → the
//!   pure assembly → the interface configuration → the WFP
//!   application → the loop over the real adapter with a fake dialer
//!   — plus the module-level synchronous startup confirmation
//!   (`WindowsVpnModule::start` through the 11-1c startup channel).
//!
//! # Drain order (FACT D7-2 / D8-1 — the tun_session_live_gates mirror)
//!
//! The `Adapter` Drop removes the adapter: the forwarder (the device
//! owner) rides the GATE scope and the loop closure borrows it — the
//! adapter removal is the LAST act (after `compose_session` returns),
//! the flush runs while the interface lives. The device-carrying
//! composition runs FOREGROUND (the wintun handles are `!Send`,
//! D-g21 — the module thread carries Send-compatible loop drivers).
//!
//! # Honest traffic claim (D-36)
//!
//! "Real traffic" here = real adapter FFI in both directions (the
//! receive path reads the explicit empty-ring state; the send path
//! writes a real frame); a network peer is out of scope (the same
//! boundary as the d4c gates).
//!
//! # Env gates (explicit skip, never panic/hang — D-35 fail-closed)
//!
//! - `AERIS_WFP_LIVE` — the engine administration precedent.
//! - `AERIS_WINTUN_DLL` — the official wintun.dll (UPSTREAM-LICENSES).
//!
//! Run manually on an elevated shell:
//! `$env:AERIS_WFP_LIVE = "1"; $env:AERIS_WINTUN_DLL = "C:\path\wintun.dll"; cargo test -p aeris-core --test vpn_session_builder_live_gates -- --nocapture`

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use aeris_config::{ConfigDocument, UserRule, UserRules};
use aeris_core::assembly::{AssemblyWarning, DeferredField};
use aeris_core::vpn_session_builder::{
    DEFAULT_ROUTE_METRIC, VpnSessionBuildError, VpnSessionProbes, assemble_vpn_session,
    derive_tun_plan,
};
use aeris_routing::{Metadata, RuleSource, WarningKind};
use aeris_tun::{Ipv4Cidr, KillSwitchMode};

/// Transport app identity for the plans (the live-gate mirror — an
/// arbitrary blob; in a dynamic session it matches nothing).
static TRANSPORT_APP: [u8; 8] = [0xA5; 8];

// ---------------------------------------------------------------------------
// fixture helpers (the tests/assembly.rs YAML pattern)
// ---------------------------------------------------------------------------

/// The base fixture document: one proxy, one select group, one
/// document rule and an enabled TUN section (the derivation floor).
fn base_doc() -> ConfigDocument {
    doc("mode: rule\n\n\
         proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
         proxy-groups:\n  - {name: Final, type: select, proxies: [node-a]}\n\n\
         rules:\n  - DOMAIN-SUFFIX,example.com,Final\n\n\
         tun:\n  enable: true\n  stack: rips\n")
}

/// Parse a fixture YAML (every fixture is house-made; a parse failure
/// here is a fixture bug, never a product path).
fn doc(yaml: &str) -> ConfigDocument {
    ConfigDocument::parse(yaml.to_owned()).expect("the fixture document parses")
}

/// The injected probe inputs (the pure assembly takes them as DATA —
/// no host dependency in the unit part).
fn probes() -> VpnSessionProbes<'static> {
    VpnSessionProbes {
        if_index: 42,
        transport_app_id: &TRANSPORT_APP,
        excluded_app_ids: &[],
        ipv6_capable: false,
    }
}

/// A v4 CIDR fixture value.
fn v4(addr: &str, bits: u8) -> Ipv4Cidr {
    Ipv4Cidr {
        addr: addr.parse().expect("the fixture address parses"),
        bits,
    }
}

/// Mask an IPv4 address down to `bits` network bits (the local mirror
/// of the routes.rs primitive — `Ipv4Cidr` carries no containment API).
fn mask(addr: Ipv4Addr, bits: u8) -> Ipv4Addr {
    if bits == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let mask = u32::MAX << (32 - u32::from(bits));
    Ipv4Addr::from(u32::from(addr) & mask)
}

/// Whether two prefixes overlap (the less-specific one contains the
/// network of the more-specific one — the routes.rs mirror).
fn overlaps(range: Ipv4Cidr, exclude: Ipv4Cidr) -> bool {
    let bits = range.bits.min(exclude.bits);
    mask(range.addr, bits) == mask(exclude.addr, bits)
}

// ---------------------------------------------------------------------------
// the unit part (fixture YAML, no OS)
// ---------------------------------------------------------------------------

/// The rule order: the enabled user rules LEAD the chain (editor
/// order), the document rules follow — the `preview_rules` contract
/// the assembly reuses (11-1a); the session assembly rides the same
/// chain through its routing surfaces.
#[test]
fn the_user_rules_lead_the_chain() {
    let document = doc("mode: rule\n\n\
         proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
         proxy-groups:\n  - {name: Final, type: select, proxies: [node-a]}\n\n\
         rules:\n  - DOMAIN-SUFFIX,example.com,Final\n\n\
         tun:\n  enable: true\n  stack: rips\n");
    let user = UserRules::from_entries(vec![
        UserRule::new("DOMAIN,user.example,DIRECT".to_owned(), true)
            .expect("the fixture user rule"),
    ])
    .expect("the fixture user rules");

    let assembly = assemble_vpn_session(&document, Some(&user), &probes()).expect("assembles");
    let chain = assembly.routing().chain();
    assert_eq!(chain.len(), 2, "the user rule + the document rule");

    // The user rule fires FIRST for its domain (index 0, User
    // provenance) — it leads the chain.
    let mut md = Metadata::new().with_domain("user.example");
    let decision = chain
        .first_match(&mut md, None)
        .expect("the user rule matches");
    assert_eq!(decision.index, 0, "the user rule leads the chain");
    assert_eq!(decision.source, RuleSource::User);
    assert_eq!(decision.target, "DIRECT");

    // The document rule fires for its suffix (index 1, Provider
    // provenance) — the scan order is the assembly order.
    let mut md = Metadata::new().with_domain("sub.example.com");
    let decision = chain
        .first_match(&mut md, None)
        .expect("the document rule matches");
    assert_eq!(decision.index, 1, "the document rule follows");
    assert_eq!(decision.source, RuleSource::Provider);
    assert_eq!(decision.target, "Final");
}

/// The exclusion difference: the `route-exclude-address` list rides
/// the C.5a set difference over the covers — the excluded CIDR never
/// appears in the covers, no fragment overlaps it and the coverage
/// sums to the difference (the hand-traced ladder around 10.1.0.0/16
/// — the routes.rs fixture mirror). The interface plan mirrors the
/// same covers through the derived gateway.
#[test]
fn the_exclusion_difference_never_covers_the_excluded_prefix() {
    let document = doc("mode: rule\n\n\
         tun:\n  enable: true\n  stack: rips\n\
         \x20 route-address: [10.0.0.0/8]\n\
         \x20 route-exclude-address: [10.1.0.0/16]\n");

    let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
    let routes = &assembly.tun().routes;

    // The explicit cover 10.0.0.0/8 minus 10.1.0.0/16 — the canonical
    // ladder around the consumed /16 (the routes.rs hand trace).
    assert_eq!(
        routes.v4,
        vec![
            v4("10.0.0.0", 16),
            v4("10.2.0.0", 15),
            v4("10.4.0.0", 14),
            v4("10.8.0.0", 13),
            v4("10.16.0.0", 12),
            v4("10.32.0.0", 11),
            v4("10.64.0.0", 10),
            v4("10.128.0.0", 9),
        ],
        "the canonical remainder cover"
    );
    // The excluded CIDR itself is NOT a cover…
    assert!(!routes.v4.contains(&v4("10.1.0.0", 16)));
    // …and no fragment overlaps it.
    let excluded = v4("10.1.0.0", 16);
    for fragment in &routes.v4 {
        assert!(
            !overlaps(*fragment, excluded),
            "fragment overlaps the exclusion"
        );
    }
    // The coverage sums to 2^24 - 2^16 (the difference discipline).
    let covered: u128 = routes
        .v4
        .iter()
        .map(|p| 1u128 << (32 - u32::from(p.bits)))
        .sum();
    assert_eq!(covered, (1u128 << 24) - (1u128 << 16));

    // The interface plan mirrors the covers through the derived v4
    // gateway with the honest default metric.
    let gateway = routes.gateway_v4.expect("auto-route derives the gateway");
    let iface = assembly.iface_plan();
    assert_eq!(iface.if_index, probes().if_index);
    assert_eq!(iface.routes.len(), routes.v4.len());
    for (route, cover) in iface.routes.iter().zip(&routes.v4) {
        assert_eq!(route.dest, IpAddr::V4(cover.addr));
        assert_eq!(route.prefix_len, cover.bits);
        assert_eq!(route.next_hop, IpAddr::V4(gateway));
        assert_eq!(route.metric, DEFAULT_ROUTE_METRIC);
    }
    // The honest defaults: no adapter DNS, no NLMTU (the module
    // Boundaries — the derivation carries no field for them).
    assert!(iface.dns.is_empty());
    assert_eq!(iface.nlmtu, None);
}

/// The WFP plan per kill-switch mode: the SINGLE resolved mode
/// drives the phase (CONFIGURATION §kill-switch / DEFAULTS — one
/// resolution for the session and the derivation): the key ABSENT or
/// a `null` section resolves to `proxy-only` — the plan rides; only
/// the explicit `off` skips the WFP phase (the only path without
/// filters); `proxy-only`/`strict`/`persistent` ride their plans. An
/// unknown spelling refuses (fail-closed).
#[test]
fn the_wfp_plan_follows_the_kill_switch_mode() {
    // (а) Absent key: the semantic default proxy-only — the plan
    // rides (the unified resolution).
    let assembly = assemble_vpn_session(&base_doc(), None, &probes()).expect("assembles");
    assert!(
        assembly.wfp_plan().is_some(),
        "absent key → the proxy-only plan rides"
    );
    assert_eq!(
        assembly.kill_switch_mode(),
        KillSwitchMode::ProxyOnly,
        "the absent key resolves to the semantic default"
    );

    // (б) A null section reads as absent — the same resolution.
    let document = doc("mode: rule\n\nkill-switch:\n\ntun:\n  enable: true\n  stack: rips\n");
    let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
    assert!(
        assembly.wfp_plan().is_some(),
        "null section → the proxy-only plan rides"
    );
    assert_eq!(assembly.kill_switch_mode(), KillSwitchMode::ProxyOnly);

    // (в) Explicit off: the ONLY path without the WFP phase.
    let document =
        doc("mode: rule\n\nkill-switch:\n  mode: off\n\ntun:\n  enable: true\n  stack: rips\n");
    let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
    assert!(assembly.wfp_plan().is_none(), "off → no WFP phase");
    assert_eq!(assembly.kill_switch_mode(), KillSwitchMode::Off);

    // (г) proxy-only / strict: the plans ride (filters present).
    for (mode, expected) in [
        ("proxy-only", KillSwitchMode::ProxyOnly),
        ("strict", KillSwitchMode::Strict),
    ] {
        let document = doc(&format!(
            "mode: rule\n\nkill-switch:\n  mode: {mode}\n\ntun:\n  enable: true\n  stack: rips\n"
        ));
        let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        let plan = assembly.wfp_plan().expect("the plan rides");
        assert_eq!(assembly.kill_switch_mode(), expected);
        assert!(!plan.filters.is_empty(), "{mode} builds filters");
        assert!(!plan.persistent, "{mode} is not persistent");
    }

    // persistent: the plan carries the persistent flag.
    let document = doc(
        "mode: rule\n\nkill-switch:\n  mode: persistent\n\ntun:\n  enable: true\n  stack: rips\n",
    );
    let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
    assert!(assembly.wfp_plan().expect("the plan rides").persistent);

    // (д) An unknown spelling refuses (fail-closed — the mode never
    // weakens silently).
    let document =
        doc("mode: rule\n\nkill-switch:\n  mode: bogus\n\ntun:\n  enable: true\n  stack: rips\n");
    let error = assemble_vpn_session(&document, None, &probes()).expect_err("bogus refuses");
    assert!(
        matches!(error, VpnSessionBuildError::Tun(_)),
        "the unknown mode rides the TUN surface: {error}"
    );
}

/// The warnings/deferred reports ride the assembly: the vehicle
/// deferral (a `file` provider), the chain compilation warnings
/// (the inert geo rule) and the group field deferral — in the
/// documented deterministic order.
#[test]
fn the_warnings_and_deferred_reports_ride_the_assembly() {
    let document = doc("mode: rule\n\n\
         proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
         proxy-groups:\n  - {name: Final, type: select, proxies: [node-a], dialer-proxy: node-a}\n\n\
         rule-providers:\n  delayed:\n    type: file\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,delayed.example,Final\n\n\
         rules:\n  - RULE-SET,delayed,Final\n  - GEOIP,CN,Final\n\n\
         tun:\n  enable: true\n  stack: rips\n");

    let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
    let warnings = assembly.warnings();
    assert_eq!(warnings.len(), 3, "exactly three reports: {warnings:?}");
    // The documented order: vehicle deferrals, chain warnings, group
    // field deferrals.
    assert_eq!(warnings[0], AssemblyWarning::ProviderVehicleDeferred);
    match &warnings[1] {
        AssemblyWarning::Rule(warning) => {
            assert_eq!(warning.kind, WarningKind::RequiresResource);
            assert_eq!(warning.rule_type, "GEOIP");
        }
        other => panic!("the chain warning expected, got {other:?}"),
    }
    assert_eq!(
        warnings[2],
        AssemblyWarning::GroupFieldDeferred(DeferredField::DialerProxy)
    );

    // The deferred group field rides the result (the value is DATA —
    // it never rides the warnings).
    let deferred = assembly.deferred_group_fields();
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].group, "Final");
    assert_eq!(deferred[0].field, DeferredField::DialerProxy);
    assert_eq!(deferred[0].value, "node-a");
}

/// The fail-closed shapes: the absent TUN section, the disabled TUN
/// (the reference default) and the malformed rule line each refuse
/// with their own typed variant (the session requires the TUN
/// derivation; the routing surface rides the 11-1a error shape).
#[test]
fn the_fail_closed_shapes_refuse() {
    // Absent tun section.
    let error = assemble_vpn_session(&doc("mode: rule\n"), None, &probes())
        .expect_err("the absent tun section refuses");
    assert!(
        matches!(error, VpnSessionBuildError::TunSectionAbsent),
        "{error}"
    );

    // The TUN enable absent (the reference default false).
    let error = assemble_vpn_session(&doc("mode: rule\n\ntun:\n  stack: rips\n"), None, &probes())
        .expect_err("the disabled tun refuses");
    assert!(
        matches!(error, VpnSessionBuildError::TunDisabled),
        "{error}"
    );

    // The TUN enable explicit false.
    let error = assemble_vpn_session(
        &doc("mode: rule\n\ntun:\n  enable: false\n  stack: rips\n"),
        None,
        &probes(),
    )
    .expect_err("the disabled tun refuses");
    assert!(
        matches!(error, VpnSessionBuildError::TunDisabled),
        "{error}"
    );

    // A malformed rule line refuses through the routing surface.
    let error = assemble_vpn_session(
        &doc("mode: rule\n\nrules:\n  - justtext\n\ntun:\n  enable: true\n  stack: rips\n"),
        None,
        &probes(),
    )
    .expect_err("the malformed rule refuses");
    assert!(matches!(error, VpnSessionBuildError::Routing(_)), "{error}");
}

/// The derivation slice standalone: the semantic defaults resolve
/// inside it (the absent kill-switch key → ProxyOnly — CONFIGURATION
/// §kill-switch / DEFAULTS) and the session assembly shares the SAME
/// resolution (absent key → the proxy-only plan rides); the injected
/// IPv6 probe gates the v6 side deterministically (D-54 — the host
/// probe never rides the pure path).
#[test]
fn the_derivation_slice_resolves_semantic_defaults() {
    // The injected probe false: no v6 addresses, no v6 covers.
    let plan = derive_tun_plan(&base_doc(), false).expect("derives");
    assert_eq!(
        plan.wiring.inet4_address.addr,
        Ipv4Addr::new(198, 18, 0, 1),
        "the derived /30 address"
    );
    assert!(plan.wiring.inet6_addresses.is_empty());
    assert!(plan.routes.v6.is_empty());
    assert_eq!(plan.routes.v4, vec![v4("0.0.0.0", 0)], "the default cover");
    assert_eq!(plan.kill_switch, KillSwitchMode::ProxyOnly);

    // The injected probe true: the default v6 prefix rides.
    let plan = derive_tun_plan(&base_doc(), true).expect("derives");
    assert_eq!(plan.wiring.inet6_addresses.len(), 1);
    assert_eq!(plan.routes.v6.len(), 1);
    assert!(plan.routes.gateway_v6.is_some());

    // The unity pinned: the absent key resolves to ProxyOnly inside
    // the derivation AND the session assembly rides the proxy-only
    // plan (CONFIGURATION §kill-switch / DEFAULTS — one resolution
    // for the session and the `tun plan` diagnostic).
    let assembly = assemble_vpn_session(&base_doc(), None, &probes()).expect("assembles");
    assert_eq!(assembly.tun().kill_switch, KillSwitchMode::ProxyOnly);
    assert!(assembly.wfp_plan().is_some());
}

/// The module-inputs feed (contract decision 1): the assembled plan
/// data clones into `VpnStartInputs` (once per start); the loop
/// driver rides through unchanged.
#[test]
fn the_start_inputs_carry_the_assembled_plans() {
    let document =
        doc("mode: rule\n\nkill-switch:\n  mode: strict\n\ntun:\n  enable: true\n  stack: rips\n");
    let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");

    let expected_plan = assembly.iface_plan().clone();
    let expected_wfp = assembly.wfp_plan().cloned();
    let inputs = assembly.start_inputs(Box::new(|_stop| {}));
    assert_eq!(inputs.iface_plan, expected_plan);
    assert_eq!(inputs.wfp_plan, expected_wfp);
    assert!(
        inputs.wfp_plan.is_some(),
        "the strict plan rides the inputs"
    );
}

// ---------------------------------------------------------------------------
// the live part (Windows gate + the env gates — the full real-host path)
// ---------------------------------------------------------------------------

/// Both env gates present, else `None` (explicit skip — the
/// tun_session_live_gates mirror).
#[cfg(windows)]
fn live_gates() -> Option<aeris_wintun::WintunLibrary> {
    if std::env::var_os("AERIS_WFP_LIVE").is_none() {
        eprintln!("skip: no AERIS_WFP_LIVE");
        return None;
    }
    let path = std::env::var_os("AERIS_WINTUN_DLL")?;
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINTUN_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    match aeris_wintun::WintunLibrary::load_from(&path) {
        Ok(library) => Some(library),
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            None
        }
    }
}

/// The never-called dialer (the fresh adapter carries no payloads —
/// the tun_session_live_gates mirror; the gate routes no payload
/// through it).
#[cfg(windows)]
struct NeverDialer;

/// The never-used session product (both bridge roles; every call
/// refuses — the gate never routes a payload through it).
#[cfg(windows)]
struct NeverSession;

#[cfg(windows)]
impl aeris_core::tun_pipeline::TcpProxySession for NeverSession {
    fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

#[cfg(windows)]
impl aeris_core::tun_pipeline::UdpProxySession for NeverSession {
    fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

#[cfg(windows)]
impl aeris_core::tun_pipeline::ProxyDialer for NeverDialer {
    type Tcp = NeverSession;
    type Udp = NeverSession;

    fn dial_tcp(
        &mut self,
        _proxy: &str,
        _target: &aeris_core::tun_pipeline::ProxyDialTarget,
        _dst_port: u16,
    ) -> io::Result<Self::Tcp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn dial_udp(
        &mut self,
        _proxy: &str,
        _target: &aeris_core::tun_pipeline::ProxyDialTarget,
        _dst_port: u16,
    ) -> io::Result<Self::Udp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

/// The never-called DIRECT leg dialer (11-3a): the gate never routes
/// payloads through ANY leg (the fresh adapter carries no flows).
#[cfg(windows)]
struct NeverDirectDialer;

#[cfg(windows)]
impl aeris_core::direct_leg::DirectTcpSession for NeverSession {
    fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

#[cfg(windows)]
impl aeris_core::direct_leg::DirectUdpSession for NeverSession {
    fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

#[cfg(windows)]
impl aeris_core::direct_leg::DirectDialer for NeverDirectDialer {
    type Tcp = NeverSession;
    type Udp = NeverSession;

    fn connect_tcp(&mut self, _dst_ip: std::net::IpAddr, _dst_port: u16) -> io::Result<Self::Tcp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
    fn connect_udp(&mut self, _dst_ip: std::net::IpAddr, _dst_port: u16) -> io::Result<Self::Udp> {
        Err(io::Error::other("the gate never routes payloads"))
    }
}

/// The bounded pause: the empty-ring iterations stop the loop after
/// the bound (the PauseGate mirror — the gate owns the iteration
/// budget).
#[cfg(windows)]
struct BoundedPause {
    remaining: usize,
    stop: aeris_core::tun_runtime::StopHandle,
}

#[cfg(windows)]
impl aeris_core::tun_runtime::IdlePause for BoundedPause {
    fn pause(&mut self) {
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining == 0 {
            self.stop.stop();
        }
    }
}

/// The live fixture document: the pid-scoped device name, the
/// documentation-range cover with an exclusion split (never hijacks
/// real traffic on a shared host), IPv6 OFF (the default cover ::/0
/// would hijack the host v6 traffic) and the optional kill-switch
/// mode (absent → the proxy-only default rides — CONFIGURATION
/// §kill-switch / DEFAULTS; the explicit off is the only phase-free
/// path — the module-level test rides it).
#[cfg(windows)]
fn live_doc(device_name: &str, kill_switch_mode: Option<&str>) -> ConfigDocument {
    let kill_switch = match kill_switch_mode {
        Some(mode) => format!("kill-switch:\n  mode: {mode}\n\n"),
        None => String::new(),
    };
    doc(&format!(
        "mode: rule\n\n\
         ipv6: false\n\n\
         proxies:\n  - {{name: node-a, type: socks5, server: 192.0.2.10, port: 1080}}\n\
         proxy-groups:\n  - {{name: Final, type: select, proxies: [node-a]}}\n\n\
         rules:\n  - DOMAIN-SUFFIX,example.com,Final\n\n\
         {kill_switch}\
         tun:\n  enable: true\n  stack: rips\n  device: {device_name}\n\
         \x20 route-address: [203.0.113.0/24]\n  route-exclude-address: [203.0.113.128/25]\n"
    ))
}

/// The FULL assembled path on the real host, SEQUENTIALLY (the
/// elevated phases never run concurrently):
///
/// 1. the foreground composition: device start → the runtime probe
///    resolution → the pure assembly → the interface configuration →
///    the WFP application (strict) → the loop over the real adapter
///    (the assembly chain/groups + the fake dialer) → the flush →
///    the adapter removal LAST;
/// 2. the module-level synchronous startup: a second device + the
///    explicit-off assembly feed `WindowsVpnModule::start` (the
///    no-WFP arm — the only phase-free path; the absent key would
///    resolve to proxy-only and ride the WFP phase) — the start
///    confirms the phases applied SYNCHRONOUSLY (Running), the stop
///    rides the session report.
#[cfg(windows)]
#[test]
fn full_assembled_path_on_real_host() {
    use aeris_core::core_root::{VpnModule, WindowsVpnModule};
    use aeris_core::tun_runtime::{RuntimeConfig, StopHandle, SystemClock, run};
    use aeris_core::tun_session::{PhaseOutcome, compose_session};
    use aeris_core::vpn_session_builder::resolve_vpn_host_probes;
    use aeris_tun::{
        DEFAULT_RING_CAPACITY, DeviceStartRequest, ForwardPolicy, Forwarder, IphlpapiInterfaceOps,
        RandomIss, TcpTerminationProfile, TcpTerminator, UdpTerminator, WfpRuntimeSession,
        WintunTunDevice,
    };

    let Some(library) = live_gates() else { return };

    // ===== Phase 1: the foreground composition (strict kill switch)
    let device_name = format!("AerisBuilderGate{}", std::process::id());
    let document = live_doc(&device_name, Some("strict"));

    // (0) The real adapter (the pid-scoped name avoids collisions).
    let request = DeviceStartRequest {
        device: device_name.clone(),
        occupied_names: Vec::new(),
        ring_capacity: Some(DEFAULT_RING_CAPACITY),
    };
    let device = match WintunTunDevice::start(&library, &request, 1500) {
        Ok(device) => device,
        // Without admin rights / driver the retry policy exhausts
        // into the typed error; the gate skips explicitly (D-35).
        Err(aeris_tun::TunError::RetryExhausted { attempts, .. }) => {
            eprintln!(
                "skip: the device start exhausted after {attempts} attempts (no driver/admin)"
            );
            return;
        }
        Err(other) => panic!("unexpected device start error: {other}"),
    };

    // (1) The runtime probe resolution (the 11-1c Windows wrapper:
    // the enumeration + the AppId + the IPv6 capability).
    let resolved = resolve_vpn_host_probes(&device_name).expect("the host probes resolve");
    eprintln!(
        "the started adapter resolved to index {}",
        resolved.if_index
    );
    let probes = resolved.as_probes();

    // (2) The pure assembly over the real probes.
    let assembly = assemble_vpn_session(&document, None, &probes)
        .expect("the assembled session builds over the real probes");

    // The assembly facts over the fixture: the documentation cover
    // minus the exclusion split (203.0.113.0/24 - 203.0.113.128/25
    // → 203.0.113.0/25), the probed index baked into the interface
    // plan, the strict WFP plan riding.
    assert_eq!(assembly.tun().routes.v4, vec![v4("203.0.113.0", 25)]);
    assert!(assembly.tun().routes.gateway_v4.is_some());
    assert_eq!(assembly.iface_plan().if_index, resolved.if_index);
    assert!(assembly.wfp_plan().is_some(), "the strict plan rides");

    // The composition inputs clone OUT before the routing surfaces
    // are consumed (the borrow-then-consume order: the plans ride the
    // composition, the chain/groups ride the pipeline).
    let iface_plan = assembly.iface_plan().clone();
    let wfp_plan = assembly.wfp_plan().cloned();
    let wiring = assembly.tun().wiring.clone();

    // The forwarder owns the device — the GATE scope (the drain
    // order: the adapter removal is the LAST act).
    let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), wiring);

    // (3) The loop furniture: the terminator over the production
    // clock, the pipeline over the ASSEMBLED chain + groups (the
    // 11-1c consumption surface) and the fake dialer, the bounded
    // pause.
    let parts = assembly.into_routing().into_parts();
    let mut pipeline = aeris_core::tun_pipeline::Pipeline::new(
        parts.chain,
        parts.groups,
        NeverDialer,
        NeverDirectDialer,
    );
    let mut terminator = TcpTerminator::new(
        RandomIss,
        TcpTerminationProfile::default(),
        SystemClock::new(),
        RandomIss,
    );
    // D-71 срез 2: единый путь — UDP-сторона отдельным параметром
    // лупа (терминатор поверх rips-транспорта).
    let mut udp = UdpTerminator::new(SystemClock::new());
    let stop = StopHandle::new();
    let mut pause = BoundedPause {
        remaining: 3,
        stop: stop.clone(),
    };
    let config = RuntimeConfig::default();
    let mut wfp_session = WfpRuntimeSession::new(&format!("{device_name}-wfp"));

    // (4) The composition: phases (a) → (б) → (в) → (г); the loop
    // closure borrows the forwarder (the device outlives the flush).
    let report = compose_session(
        &mut IphlpapiInterfaceOps,
        &iface_plan,
        Some(&mut wfp_session),
        wfp_plan.as_ref(),
        &mut |delay: Duration| std::thread::sleep(delay),
        || {
            let stats = run(
                &mut forwarder,
                &mut terminator,
                &mut udp,
                &mut pipeline,
                &mut pause,
                &config,
                &stop,
                None,
                None,
            );
            // The honest traffic record (D-36): environment-dependent
            // — recorded, never asserted.
            eprintln!(
                "the loop ran: iterations={} frames_read={} replies_written={}",
                stats.iterations, stats.frames_read, stats.replies_written
            );
        },
    );

    // (5) The typed report: every phase ran and succeeded on the real
    // host (the elevation granted the driver calls).
    eprintln!("the composition report: {report:?}");
    assert_eq!(report.iface_apply, PhaseOutcome::Ok, "phase (a) applied");
    assert_eq!(
        report.firewall_apply,
        PhaseOutcome::Ok,
        "phase (б) applied: {:?}",
        report.firewall_apply_error
    );
    assert!(report.loop_ran, "phase (в) ran the loop");
    assert_eq!(
        report.firewall_teardown,
        PhaseOutcome::Ok,
        "phase (г) WFP teardown: {:?}",
        report.firewall_teardown_error
    );
    assert_eq!(
        report.iface_teardown,
        PhaseOutcome::Ok,
        "phase (г) interface reversal: {:?}",
        report.iface_teardown_error
    );
    assert!(report.succeeded(), "the full composition succeeded");

    // (6) The adapter removal LAST (the forwarder drop closes the
    // session handle + removes the adapter — FACT D8-1). The flush
    // already ran while the interface lived.
    drop(forwarder);
    eprintln!("the foreground assembled path completed");

    // ===== Phase 2: the module-level synchronous startup (the
    // explicit-off assembly rides the no-WFP module arm — the only
    // phase-free path; the absent key would resolve to proxy-only
    // and ride the WFP phase, CONFIGURATION §kill-switch / DEFAULTS).
    let module_device_name = format!("AerisBuilderModGate{}", std::process::id());
    let module_document = live_doc(&module_device_name, Some("off"));
    let module_request = DeviceStartRequest {
        device: module_device_name.clone(),
        occupied_names: Vec::new(),
        ring_capacity: Some(DEFAULT_RING_CAPACITY),
    };
    let module_device = match WintunTunDevice::start(&library, &module_request, 1500) {
        Ok(device) => device,
        Err(aeris_tun::TunError::RetryExhausted { attempts, .. }) => {
            eprintln!(
                "skip: the module device start exhausted after {attempts} attempts (no driver/admin)"
            );
            return;
        }
        Err(other) => panic!("unexpected module device start error: {other}"),
    };

    let module_probes = resolve_vpn_host_probes(&module_device_name).expect("the probes resolve");
    let module_assembly = assemble_vpn_session(&module_document, None, &module_probes.as_probes())
        .expect("the module assembly builds");
    assert!(
        module_assembly.wfp_plan().is_none(),
        "explicit off → no WFP phase"
    );

    // The idle loop driver (the Send-compatible shape — the module
    // thread discipline): it waits for the stop request.
    let inputs = module_assembly.start_inputs(Box::new(|stop: StopHandle| {
        while !stop.is_stopped() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }));

    let mut module = WindowsVpnModule::new(format!("{module_device_name}-wfp"));
    // The SYNCHRONOUS startup confirmation (11-1c): the start lands
    // Running only after the phases applied (the real drivers on the
    // session thread).
    let start_report = module
        .start(inputs)
        .expect("the module start confirms the phases synchronously");
    assert!(
        !start_report.firewall_planned,
        "the explicit off skips the firewall phases"
    );
    eprintln!("the module start confirmed synchronously: {start_report:?}");

    let session_report = module.stop().expect("the module stop joins");
    eprintln!("the module session report: {session_report:?}");
    assert_eq!(session_report.iface_apply, PhaseOutcome::Ok);
    assert!(session_report.loop_ran, "the idle loop ran");
    assert_eq!(session_report.iface_teardown, PhaseOutcome::Ok);
    assert!(session_report.succeeded(), "the module cycle succeeded");

    // The adapter removal LAST (the device drop removes it — the
    // module teardown already reversed the interface while it lived).
    drop(module_device);
    eprintln!("the module-level assembled path completed");
}
