//! 11-1c (P3-E) — `vpn_session_builder`: the production VPN session
//! assembly (этап 11; путь «конфиг → RoutePlan → устройство → WFP →
//! рантайм» — контракт 11-1, под-срез 11-1c).
//!
//! # Shape
//!
//! The PURE assembly ([`assemble_vpn_session`]) maps one
//! [`ConfigDocument`] (+ the optional user rule set) plus the injected
//! host-probe inputs ([`VpnSessionProbes`]) onto the assembled session
//! surfaces — every closed puzzle is COMBINED here, never rebuilt:
//!
//! 1. **the TUN derivation** — the `tun_command` chain reuses its
//!    public building blocks ([`map_raw_tun`](crate::tun_command::map_raw_tun)
//!    → [`build_options`](crate::tun_command::build_options) →
//!    [`TunConfig::from_raw`] → wiring → [`RoutePlan::build`] — the
//!    exclusion set difference stays the C.5a algorithm). The
//!    derivation slice alone rides [`derive_tun_plan`] (the device
//!    layer needs the resolved model — name/MTU — BEFORE the device
//!    start that produces the `if_index` probe).
//! 2. **the Kill Switch plan** — the document `kill-switch:` mode
//!    through the killswitch builder ([`WfpPlan::build`]); the mode
//!    resolution is SINGLE for the session and the derivation
//!    (CONFIGURATION §kill-switch / DEFAULTS): an absent key or a
//!    null section resolves to `proxy-only` — the plan rides; only
//!    an explicit `off` skips the WFP phase (`None` — the
//!    compose_session pairing discipline: the composition decides
//!    whether the plan rides the WFP phase at all — contract
//!    decision 4).
//! 3. **the interface plan** — [`build_interface_config_plan`] over
//!    the derivation with the probed `if_index` (the pure builder is
//!    infallible; the probe is the runtime step — see Boundaries).
//! 4. **the routing surfaces** — [`assemble`](crate::assembly::assemble)
//!    (the 11-1a adapter: chain + groups; warnings/deferred reports
//!    ride the assembly result).
//!
//! The resolved model rides [`TunPlan`] (the `tun_command` shape:
//! config + wiring + routes + the kill-switch resolution); the WFP
//! plan decision rides [`VpnSessionAssembly::wfp_plan`] and the
//! resolved mode diagnostic [`VpnSessionAssembly::kill_switch_mode`]
//! (the SAME resolution as the derivation — one default for the
//! session and the `tun plan` diagnostic).
//!
//! # Boundaries
//!
//! - **The `if_index` probe is a RUNTIME step, not a pure function**:
//!   the live-gate pattern resolves the index from the adapter
//!   enumeration AFTER the device start (the device layer owns the
//!   start — the wintun handles are thread-affine, D-g21). The pure
//!   assembly receives the probe inputs as DATA
//!   ([`VpnSessionProbes`]); the Windows runtime wrapper
//!   ([`resolve_vpn_host_probes`]) resolves them from the host (the
//!   enumeration + the AppId probe + the IPv6 capability probe).
//! - **Honest defaults** (the `tun_command` derivation carries NO
//!   field for them — documented, never invented): the adapter DNS
//!   servers stay EMPTY (`tun.dns-hijack` is the hijack SPECIFICATION,
//!   not the adapter DNS — its runtime application is the 11-2 DNS
//!   slice; empty → no DNS operation), the route metric is
//!   [`DEFAULT_ROUTE_METRIC`] (the house session-shape value the d4c
//!   fixtures/gates ride), NLMTU stays `None` (no NLMTU operation).
//! - The structural gate (`ConfigDocument::check_with_user_rules`)
//!   stays the caller's (the assembly/tun_command precedent: the
//!   builder is fail-closed ON ITS OWN for every section it maps and
//!   never assumes the gate ran).
//! - The device start / the runtime loop wiring ride the composition
//!   caller (the stage-12 service or the live gates): the wintun
//!   handles are `!Send` (D-g21 owning-thread discipline), so the
//!   device birth and the loop share one thread — the module thread
//!   of [`WindowsVpnModule`](crate::core_root::WindowsVpnModule)
//!   carries Send-compatible loop drivers; the device-carrying
//!   composition runs foreground (the `tun_session_live_gates`
//!   precedent). [`VpnSessionAssembly::start_inputs`] feeds the module
//!   inputs either way.
//! - The production proxy dialer wiring (document → node templates →
//!   [`VlessTunDialer`](crate::tun_bridge::VlessTunDialer)) is the
//!   composition concern (the tun_bridge boundary note); the loop
//!   driver injects any [`ProxyDialer`](crate::tun_pipeline::ProxyDialer).
//!
//! # Failure discipline
//!
//! - Typed errors only, never panics on input data; the builder's own
//!   variants carry no input values (the [`VpnSessionBuildError`]
//!   shape); upstream errors ride as structured sources (the tun_command
//!   / assembly diagnostics policies are their crates' domain).
//! - Fail-closed ordering (deterministic): the `tun` section presence
//!   → the mapping → the enable gate → the model build → the kill-switch
//!   spelling → the routing assembly. An absent/disabled TUN refuses —
//!   a VPN session without a TUN derivation carries no device.
//! - Determinism (D-54): no I/O, no clock, no randomness in the pure
//!   path — every host-dependent input rides [`VpnSessionProbes`].

use std::fmt;
use std::net::IpAddr;

use aeris_config::{ConfigDocument, UserRules};
use aeris_tun::{
    InterfaceConfigInput, InterfaceConfigPlan, KillSwitchMode, RoutePlan, TunConfig, TunError,
    WfpPlan, WfpPlanInput, build_interface_config_plan,
};

use crate::assembly::{self, AssembledRouting, AssemblyError, AssemblyWarning, DeferredGroupField};
use crate::core_root::{RunLoopProvider, VpnStartInputs};
use crate::tun_command::{self, TunCommandError, TunPlan};

/// Wrap a typed TUN error into the session-build surface (the
/// upstream diagnostics policy is the aeris-tun crate's).
fn tun_build_error(error: TunError) -> VpnSessionBuildError {
    VpnSessionBuildError::Tun(TunCommandError::Tun(error))
}

/// The route metric for the interface-plan routes (honest default —
/// the `tun_command` derivation carries NO metric field; the value is
/// the house session-shape metric the d4c fixtures and the live gates
/// ride — documented, not invented from a document field).
pub const DEFAULT_ROUTE_METRIC: u32 = 25;

// ---------------------------------------------------------------------------
// the probe inputs (the runtime step results — pure data)
// ---------------------------------------------------------------------------

/// The host-probe inputs the pure assembly consumes (D-54: the runtime
/// resolves them from the host — [`resolve_vpn_host_probes`] on
/// Windows; the tests set them explicitly — the house injection shape
/// parallel to `WfpPlanInput`/`InterfaceConfigInput`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VpnSessionProbes<'a> {
    /// The started adapter's interface index (the enumeration probe —
    /// the device layer resolves it AFTER the start; every interface
    /// operation and the WFP tunnel permit bind to it).
    pub if_index: u32,
    /// The resolved AppId blob of the VPN transport process (the
    /// invariant permit — [`resolve_app_id`](aeris_tun::resolve_app_id)
    /// over the executable path).
    pub transport_app_id: &'a [u8],
    /// The resolved AppId blobs of the exclusion apps (the independent
    /// TUN/DPI/core exclusion lists of TUN-02 — empty until the lists
    /// are wired; documented boundary).
    pub excluded_app_ids: &'a [Vec<u8>],
    /// The host IPv6 capability (the plain bind probe —
    /// [`tun_command::probe_ipv6`]; gates the derived v6 addresses).
    pub ipv6_capable: bool,
}

// ---------------------------------------------------------------------------
// the error surface
// ---------------------------------------------------------------------------

/// The session-build error surface: typed and value-free on its own
/// variants (field identities / fixed diagnostics only — never profile
/// values); the upstream errors ride as structured sources (their
/// crates own their diagnostics policies — the assembly precedent).
#[derive(Debug)]
pub enum VpnSessionBuildError {
    /// The `tun` section is absent — a VPN session requires it (the
    /// `tun plan` diagnostic reports an absent section and succeeds;
    /// the session refuses: without the TUN derivation there is no
    /// device, no addressing, no routes).
    TunSectionAbsent,
    /// `tun.enable` is false (the reference default) — a VPN session
    /// over a disabled TUN contradicts its intent (fail-closed; the
    /// explicit enable is the caller's decision).
    TunDisabled,
    /// The TUN mapping/derivation failed (the YAML key path rides the
    /// `tun_command` surface; the upstream diagnostics policy is the
    /// aeris-tun crate's).
    Tun(TunCommandError),
    /// The routing assembly failed (the 11-1a typed surface — field
    /// paths/positions only).
    Routing(AssemblyError),
    /// The started adapter does not resolve in the interface
    /// enumeration (the runtime probe step — the device name matches
    /// no adapter: the enumeration race lost or the adapter never
    /// started; the probe never conflates this with the enumeration
    /// failure — the `resolve_tun_if_index` contract).
    TunAdapterNotEnumerated,
    /// A host probe failed (the rendered boundary diagnostic — the
    /// SessionReport precedent: safe text, never input values).
    HostProbe(String),
}

impl fmt::Display for VpnSessionBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TunSectionAbsent => {
                f.write_str("the tun section is absent (a vpn session requires it)")
            }
            Self::TunDisabled => f.write_str(
                "tun.enable is false (a vpn session requires an enabled tun — the reference default is false)",
            ),
            Self::Tun(error) => write!(f, "{error}"),
            Self::Routing(error) => write!(f, "{error}"),
            Self::TunAdapterNotEnumerated => f.write_str(
                "the started tun adapter does not resolve in the interface enumeration",
            ),
            Self::HostProbe(reason) => write!(f, "the vpn host probe failed: {reason}"),
        }
    }
}

impl std::error::Error for VpnSessionBuildError {}

// ---------------------------------------------------------------------------
// the assembled session result
// ---------------------------------------------------------------------------

/// The assembled VPN session surfaces: the derived TUN plan, the
/// compiled routing, the interface plan (probed index), the Kill
/// Switch plan (the explicit off → `None`; an absent key or a null
/// section resolves to proxy-only — the plan rides) and the
/// warnings/deferred reports (delegated to the routing assembly).
#[derive(Debug)]
pub struct VpnSessionAssembly {
    tun: TunPlan,
    routing: AssembledRouting,
    iface_plan: InterfaceConfigPlan,
    wfp_plan: Option<WfpPlan>,
}

impl VpnSessionAssembly {
    /// The derived TUN plan (the resolved model, wiring, route plan
    /// and the semantic kill-switch resolution — the `tun plan`
    /// diagnostic shape).
    #[must_use]
    pub fn tun(&self) -> &TunPlan {
        &self.tun
    }

    /// The compiled routing surfaces (the 11-1a adapter result —
    /// chain/groups accessors + the warnings/deferred reports).
    #[must_use]
    pub fn routing(&self) -> &AssembledRouting {
        &self.routing
    }

    /// The assembled interface configuration plan (the probed index
    /// baked in — the pure builder output).
    #[must_use]
    pub fn iface_plan(&self) -> &InterfaceConfigPlan {
        &self.iface_plan
    }

    /// The Kill Switch plan (`None` — the EXPLICIT off mode, the
    /// only path without filters: the WFP phases stay skipped inside
    /// the session; an absent key or a null section resolves to
    /// proxy-only — the plan rides).
    #[must_use]
    pub fn wfp_plan(&self) -> Option<&WfpPlan> {
        self.wfp_plan.as_ref()
    }

    /// The resolved kill-switch mode (diagnostics): the SINGLE
    /// resolution shared with the derivation — [`Self::tun`]
    /// (CONFIGURATION §kill-switch / DEFAULTS): an absent key or a
    /// null section resolves to `proxy-only`; only the explicit
    /// [`KillSwitchMode::Off`] skips the WFP phase (see
    /// [`Self::wfp_plan`]).
    #[must_use]
    pub fn kill_switch_mode(&self) -> KillSwitchMode {
        self.tun.kill_switch
    }

    /// The build report: the compilation warnings in deterministic
    /// order (delegated to the routing assembly — the same list).
    #[must_use]
    pub fn warnings(&self) -> &[AssemblyWarning] {
        self.routing.warnings()
    }

    /// The deferred group fields (delegated to the routing assembly).
    #[must_use]
    pub fn deferred_group_fields(&self) -> &[DeferredGroupField] {
        self.routing.deferred_group_fields()
    }

    /// Consume the routing surfaces (11-1c composition): the owned
    /// chain + group set ride the pipeline construction
    /// (`AssembledRouting::into_parts`). The borrow-then-consume order
    /// stays free: the borrowing accessors above run first.
    #[must_use]
    pub fn into_routing(self) -> AssembledRouting {
        self.routing
    }

    /// Feed the module inputs (11-1c integration — contract decision
    /// 1: the inputs carry the assembled plan data + the loop driver):
    /// the plan data clones into [`VpnStartInputs`] (once per start —
    /// the clone is the conversion cost; the types are the module's
    /// own). The `if_index` probe and the device start stay the
    /// caller's runtime steps (Boundaries).
    #[must_use]
    pub fn start_inputs(&self, run_loop: RunLoopProvider) -> VpnStartInputs {
        VpnStartInputs {
            iface_plan: self.iface_plan.clone(),
            wfp_plan: self.wfp_plan.clone(),
            run_loop,
        }
    }
}

// ---------------------------------------------------------------------------
// the pure assembly entry points
// ---------------------------------------------------------------------------

/// Derive the TUN plan from the document (the derivation slice of the
/// session assembly: the section gate → the mapping → the enable gate
/// → the model build → the wiring → the route plan → the semantic
/// kill-switch resolution — the `tun_command` chain, reused at the
/// function level with the injected IPv6 capability probe).
///
/// The device layer consumes the resolved model BEFORE the device
/// start (the name + the effective MTU); `ipv6_capable` rides the
/// injected probe (D-54 — [`tun_command::probe_ipv6`] is the runtime
/// source). The kill-switch resolution is the `tun plan` parity
/// (CONFIGURATION §kill-switch / DEFAULTS): an absent key or a null
/// section resolves to `proxy-only` inside the semantic layer (the
/// `TunPlan::kill_switch` field) — the session assembly shares this
/// SINGLE resolution ([`assemble_vpn_session`]: only the explicit
/// off skips the WFP phase).
pub fn derive_tun_plan(
    document: &ConfigDocument,
    ipv6_capable: bool,
) -> Result<TunPlan, VpnSessionBuildError> {
    let Some(section) = document.tun_section() else {
        return Err(VpnSessionBuildError::TunSectionAbsent);
    };
    let raw = tun_command::map_raw_tun(section).map_err(tun_build_error)?;
    if !raw.enable {
        return Err(VpnSessionBuildError::TunDisabled);
    }
    let options = tun_command::build_options(document, ipv6_capable).map_err(tun_build_error)?;
    let config = TunConfig::from_raw(&raw, &options).map_err(tun_build_error)?;
    let wiring = config.wiring();
    let routes = RoutePlan::build(&wiring, config.auto_route, config.strict_route);
    // The semantic resolution (the `tun plan` parity: an absent key
    // resolves inside the semantic layer — the builder convention).
    let (kill_switch, _note) = KillSwitchMode::parse(document.kill_switch_mode().unwrap_or(""))
        .map_err(tun_build_error)?;
    Ok(TunPlan {
        config,
        wiring,
        routes,
        kill_switch,
    })
}

/// Assemble the production VPN session surfaces (the pure entry —
/// every host-dependent input rides [`VpnSessionProbes`]). See the
/// module docs for the combination map, the boundaries and the
/// fail-closed ordering.
pub fn assemble_vpn_session(
    document: &ConfigDocument,
    user_rules: Option<&UserRules>,
    probes: &VpnSessionProbes<'_>,
) -> Result<VpnSessionAssembly, VpnSessionBuildError> {
    // (1) The TUN derivation (the section gate + the enable gate ride
    // the derivation slice — the deterministic order above).
    let tun = derive_tun_plan(document, probes.ipv6_capable)?;

    // (2) The Kill Switch plan: the SINGLE resolved mode drives the
    // phase (CONFIGURATION §kill-switch / DEFAULTS — the session and
    // the derivation share one resolution): an absent key or a null
    // section resolves to proxy-only — the plan rides; only the
    // explicit off skips the WFP phase (`None` — the compose_session
    // pairing discipline: the composition decides whether the plan
    // rides the WFP phase at all — contract decision 4).
    let mode = tun.kill_switch;
    let wfp_plan = if mode != KillSwitchMode::Off {
        Some(WfpPlan::build(&WfpPlanInput {
            mode,
            tun_if_index: probes.if_index,
            has_v6: !tun.wiring.inet6_addresses.is_empty(),
            transport_app_id: probes.transport_app_id,
            excluded_app_ids: probes.excluded_app_ids,
            // 12-43b V4: референсный гейт `auto-route && strict-route`
            // едет в лестницу (OR с режимом — никогда не ослабляет).
            strict_wfp: tun.routes.strict_wfp,
        }))
    } else {
        None
    };

    // (3) The interface plan (the pure infallible builder over the
    // derivation; the honest defaults — the module Boundaries).
    let dns_servers: Vec<IpAddr> = Vec::new();
    let iface_plan = build_interface_config_plan(&InterfaceConfigInput {
        if_index: probes.if_index,
        wiring: &tun.wiring,
        routes: &tun.routes,
        dns_servers: &dns_servers,
        // 12-43b V2 (вопрос nlmtu — решение оркестратора): `None`
        // ОСОЗНАННО. Эталон NLMTU НЕ трогает (ноль упоминаний NlMtu/
        // SetInterfaceNlMtu в mihomo-src pinned rev): MTU живёт на
        // уровне УСТРОЙСТВА (`WintunTunDevice::start` —
        // tun_direction.rs) и консумируется терминатором (профиль
        // 12-43b V2); дублирующий `SetInterfaceNlMtu` был бы
        // отклонением от паритета, а не его частью. Механизм плана
        // (`iface_config` фаза 4) остаётся — для будущих срезов.
        nlmtu: None,
        route_metric: DEFAULT_ROUTE_METRIC,
    });

    // (4) The routing surfaces (the 11-1a adapter — the warnings/
    // deferred reports ride the assembly result).
    let routing =
        assembly::assemble(document, user_rules).map_err(VpnSessionBuildError::Routing)?;

    Ok(VpnSessionAssembly {
        tun,
        routing,
        iface_plan,
        wfp_plan,
    })
}

// ---------------------------------------------------------------------------
// the runtime probe resolution (Windows gate — the host step behind
// the pure assembly; the crate precedent: the production
// implementations gate on Windows inside the module)
// ---------------------------------------------------------------------------

/// The host-resolved probe inputs (the runtime step results — the pure
/// assembly consumes them through [`ResolvedVpnHostProbes::as_probes`]).
#[cfg(windows)]
#[derive(Clone, Debug)]
pub struct ResolvedVpnHostProbes {
    /// The started adapter's interface index (the enumeration probe).
    pub if_index: u32,
    /// The VPN transport AppId blob (the current executable identity —
    /// the invariant permit of the Kill Switch plan).
    pub transport_app_id: Vec<u8>,
    /// The host IPv6 capability (the plain bind probe).
    pub ipv6_capable: bool,
}

#[cfg(windows)]
impl ResolvedVpnHostProbes {
    /// Borrow the probe inputs for the pure assembly. The exclusion
    /// app list stays empty (documented boundary — the app exclusion
    /// lists are not wired from the document yet; TUN-02).
    #[must_use]
    pub fn as_probes(&self) -> VpnSessionProbes<'_> {
        VpnSessionProbes {
            if_index: self.if_index,
            transport_app_id: &self.transport_app_id,
            excluded_app_ids: &[],
            ipv6_capable: self.ipv6_capable,
        }
    }
}

/// Resolve the host probes behind the pure assembly (11-1c — the
/// runtime step): the started adapter's interface index (the
/// enumeration by device name — the live-gate pattern; the device
/// layer owns the start), the transport AppId (the current executable
/// identity) and the IPv6 capability probe.
///
/// Fail-closed: the enumeration failure, an unresolvable adapter and
/// the AppId resolution failure all refuse with typed diagnostics
/// (the rendered boundary text — never input values). Call AFTER the
/// device start (the enumeration finds the started adapter).
#[cfg(windows)]
pub fn resolve_vpn_host_probes(
    device_name: &str,
) -> Result<ResolvedVpnHostProbes, VpnSessionBuildError> {
    let if_index = aeris_tun::resolve_tun_if_index(device_name)
        .map_err(|err| VpnSessionBuildError::HostProbe(err.to_string()))?
        .ok_or(VpnSessionBuildError::TunAdapterNotEnumerated)?;
    let exe =
        std::env::current_exe().map_err(|err| VpnSessionBuildError::HostProbe(err.to_string()))?;
    let transport_app_id = aeris_tun::resolve_app_id(&exe)
        .map_err(|err| VpnSessionBuildError::HostProbe(err.to_string()))?;
    Ok(ResolvedVpnHostProbes {
        if_index,
        transport_app_id,
        ipv6_capable: tun_command::probe_ipv6(),
    })
}

// ---------------------------------------------------------------------------
// module tests (the deep coverage — the integration smoke rides
// tests/vpn_session_builder_live_gates.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The arbitrary transport blob (the live-gate mirror — in a
    /// dynamic session it matches nothing).
    static APP: [u8; 8] = [0xA5; 8];

    /// The minimal valid document: the enabled TUN floor.
    const MIN_TUN: &str = "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n";

    fn doc(yaml: &str) -> ConfigDocument {
        ConfigDocument::parse(yaml.to_owned()).expect("the fixture document parses")
    }

    /// The injected probe inputs (the pure path takes them as DATA —
    /// D-54: no host dependency in the tests).
    fn probes() -> VpnSessionProbes<'static> {
        VpnSessionProbes {
            if_index: 11,
            transport_app_id: &APP,
            excluded_app_ids: &[],
            ipv6_capable: false,
        }
    }

    #[test]
    fn derive_requires_an_enabled_tun_section() {
        // The absent section refuses (the session requires the
        // derivation — no device, no addressing, no routes).
        assert!(matches!(
            derive_tun_plan(&doc("mode: rule\n"), false),
            Err(VpnSessionBuildError::TunSectionAbsent)
        ));
        // The enable absent (the reference default false) refuses…
        assert!(matches!(
            derive_tun_plan(&doc("mode: rule\n\ntun:\n  stack: rips\n"), false),
            Err(VpnSessionBuildError::TunDisabled)
        ));
        // …and so does the explicit false.
        assert!(matches!(
            derive_tun_plan(&doc("mode: rule\n\ntun:\n  enable: false\n"), false),
            Err(VpnSessionBuildError::TunDisabled)
        ));
    }

    #[test]
    fn derive_maps_the_document_onto_the_plan() {
        let document = doc(
            "mode: rule\n\nipv6: true\n\ndns:\n  fake-ip-range: 198.18.0.1/16\n\
             tun:\n  enable: true\n  stack: rips\n  mtu: 1400\n",
        );
        let plan = derive_tun_plan(&document, false).expect("derives");
        assert!(plan.config.enable);
        // The fake-ip range address re-prefixes to the derived /30.
        assert_eq!(plan.wiring.inet4_address.addr, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(plan.wiring.inet4_address.bits, 30);
        assert_eq!(plan.config.effective_mtu(), 1400);
        // The absent kill-switch key resolves inside the semantic
        // layer (the `tun plan` parity — the session assembly's WFP
        // decision stays separate).
        assert_eq!(plan.kill_switch, KillSwitchMode::ProxyOnly);
    }

    #[test]
    fn the_probe_gates_the_v6_side() {
        let document = doc(MIN_TUN);
        // Capable: the default v6 prefix rides (the document default
        // ipv6 true × the injected capability).
        let plan = derive_tun_plan(&document, true).expect("derives");
        assert_eq!(plan.wiring.inet6_addresses.len(), 1);
        assert_eq!(plan.routes.v6.len(), 1);
        // Not capable: the gate drops the side (the deterministic
        // injection — the host never decides the test outcome).
        let plan = derive_tun_plan(&document, false).expect("derives");
        assert!(plan.wiring.inet6_addresses.is_empty());
        assert!(plan.routes.v6.is_empty());
    }

    #[test]
    fn the_wfp_phase_follows_the_single_resolved_mode() {
        // (а) Absent key: the semantic default proxy-only rides —
        // the SINGLE resolution shared with the derivation
        // (CONFIGURATION §kill-switch / DEFAULTS).
        let assembly = assemble_vpn_session(&doc(MIN_TUN), None, &probes()).expect("assembles");
        assert!(
            assembly.wfp_plan().is_some(),
            "absent key → the proxy-only plan rides"
        );
        assert_eq!(assembly.kill_switch_mode(), KillSwitchMode::ProxyOnly);

        // (б) A null section reads as absent — the same resolution.
        let document = doc("mode: rule\n\nkill-switch:\n\ntun:\n  enable: true\n  stack: rips\n");
        let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        assert!(
            assembly.wfp_plan().is_some(),
            "null section → the proxy-only plan rides"
        );
        assert_eq!(assembly.kill_switch_mode(), KillSwitchMode::ProxyOnly);

        // (в) Explicit off: the ONLY path without the WFP phase.
        let document = doc("mode: rule\n\nkill-switch:\n  mode: off\n\ntun:\n  enable: true\n");
        let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        assert!(assembly.wfp_plan().is_none());
        assert_eq!(assembly.kill_switch_mode(), KillSwitchMode::Off);

        // (г) Explicit strict / persistent: their plans ride.
        let document = doc("mode: rule\n\nkill-switch:\n  mode: strict\n\ntun:\n  enable: true\n");
        let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        assert!(assembly.wfp_plan().is_some());
        assert_eq!(assembly.kill_switch_mode(), KillSwitchMode::Strict);

        let document =
            doc("mode: rule\n\nkill-switch:\n  mode: persistent\n\ntun:\n  enable: true\n");
        let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        assert!(assembly.wfp_plan().expect("the plan rides").persistent);
        assert_eq!(assembly.kill_switch_mode(), KillSwitchMode::Persistent);

        // (д) An unknown spelling refuses (fail-closed — the mode
        // never weakens silently).
        let document = doc("mode: rule\n\nkill-switch:\n  mode: bogus\n\ntun:\n  enable: true\n");
        assert!(assemble_vpn_session(&document, None, &probes()).is_err());
    }

    #[test]
    fn the_route_exclude_action_never_touches_the_wfp_plan() {
        // The Kill-Switch priority is STRUCTURAL (ARCHITECTURE §5;
        // 11-3c — D-58): the WFP plan rides the mode alone — the
        // exclusion action (`drop`/`direct`/`pipeline`) and the
        // exclusion lists never weaken or extend the filter set. The
        // `direct` leg rides ORDINARY system sockets (the strict/
        // persistent 53/853 DNS blocks apply to it by construction;
        // the hijack classification precedes routing in the payload
        // plane — the pipeline pins it).
        // The strict baseline (no exclusion keys at all).
        let base_yaml =
            "mode: rule\n\nkill-switch:\n  mode: strict\n\ntun:\n  enable: true\n  stack: rips\n";
        let base = assemble_vpn_session(&doc(base_yaml), None, &probes()).expect("assembles");
        let reference = base.wfp_plan().expect("the strict plan rides").clone();

        // Every action spelling resolves identically — the plan is
        // mode-determined data, never action-determined.
        for action in ["drop", "direct", "PIPELINE"] {
            let yaml = format!(
                "{base_yaml}  route-exclude-address: [203.0.113.0/24]\n  route-exclude-action: {action}\n"
            );
            let assembly =
                assemble_vpn_session(&doc(&yaml), None, &probes()).expect("the action resolves");
            assert_eq!(
                assembly.wfp_plan().expect("the strict plan rides"),
                &reference,
                "the action must never touch the plan: {action}"
            );
            // The structural form stays honest: the strict plan
            // carries the 53/853 DNS blocks (v4+v6) regardless of the
            // exclusion action.
            let plan = assembly.wfp_plan().expect("the strict plan rides");
            for name in [
                "Aeris: block dns leak 53 v4",
                "Aeris: block dns leak 53 v6",
                "Aeris: block dns leak 853 v4",
                "Aeris: block dns leak 853 v6",
            ] {
                assert!(
                    plan.filters
                        .iter()
                        .any(|filter| filter.display_name == name),
                    "the DNS block must never weaken: {name} / {action}"
                );
            }
        }
    }

    #[test]
    fn the_iface_plan_carries_the_honest_defaults() {
        let assembly = assemble_vpn_session(&doc(MIN_TUN), None, &probes()).expect("assembles");
        let plan = assembly.iface_plan();
        // The probed index rides the plan (the runtime step result).
        assert_eq!(plan.if_index, 11);
        // The derived v4 address leads; no v6 (the probe false).
        assert_eq!(plan.addresses.len(), 1);
        assert_eq!(
            plan.addresses[0].addr,
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))
        );
        // The honest defaults: no adapter DNS, no NLMTU, the house
        // route metric (the module Boundaries).
        assert!(plan.dns.is_empty());
        assert_eq!(plan.nlmtu, None);
        for route in &plan.routes {
            assert_eq!(route.metric, DEFAULT_ROUTE_METRIC);
        }
    }

    #[test]
    fn the_routing_errors_ride_the_assembly_surface() {
        // A malformed rule line refuses through the routing variant
        // (the 11-1a typed surface).
        let document = doc("mode: rule\n\nrules:\n  - justtext\n\ntun:\n  enable: true\n");
        let error = assemble_vpn_session(&document, None, &probes()).expect_err("refuses");
        assert!(matches!(error, VpnSessionBuildError::Routing(_)), "{error}");
    }

    #[test]
    fn the_error_renders_carry_fixed_diagnostics() {
        // Every variant renders its fixed diagnostic (the rendered
        // boundary text — never input values).
        let cases: Vec<(VpnSessionBuildError, &str)> = vec![
            (
                VpnSessionBuildError::TunSectionAbsent,
                "tun section is absent",
            ),
            (VpnSessionBuildError::TunDisabled, "tun.enable is false"),
            (
                VpnSessionBuildError::TunAdapterNotEnumerated,
                "interface enumeration",
            ),
            (
                VpnSessionBuildError::HostProbe("the probe refused".to_owned()),
                "vpn host probe failed",
            ),
        ];
        for (error, needle) in cases {
            let rendered = error.to_string();
            assert!(rendered.contains(needle), "{needle} missing in: {rendered}");
        }
    }

    #[test]
    fn the_start_inputs_carry_the_plan_data() {
        // The absent key resolves to the proxy-only plan (the unified
        // resolution — CONFIGURATION §kill-switch / DEFAULTS).
        let assembly = assemble_vpn_session(&doc(MIN_TUN), None, &probes()).expect("assembles");
        let expected = assembly.iface_plan().clone();
        let inputs = assembly.start_inputs(Box::new(|_stop| {}));
        assert_eq!(inputs.iface_plan, expected);
        assert!(inputs.wfp_plan.is_some());

        // The explicit off rides no plan (the only phase-free path).
        let document = doc("mode: rule\n\nkill-switch:\n  mode: off\n\ntun:\n  enable: true\n");
        let assembly = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        let inputs = assembly.start_inputs(Box::new(|_stop| {}));
        assert!(inputs.wfp_plan.is_none());
    }

    #[test]
    fn the_assembly_is_deterministic() {
        // The same document + probes assemble the same plans twice
        // (D-54: no I/O, no clock, no randomness in the pure path).
        let document = doc(
            "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n  route-address: [10.0.0.0/8]\n",
        );
        let first = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        let second = assemble_vpn_session(&document, None, &probes()).expect("assembles");
        assert_eq!(first.tun().routes, second.tun().routes);
        assert_eq!(first.iface_plan(), second.iface_plan());
        assert_eq!(first.warnings(), second.warnings());
        assert_eq!(
            first.deferred_group_fields(),
            second.deferred_group_fields()
        );
        assert_eq!(first.kill_switch_mode(), second.kill_switch_mode());
    }
}
