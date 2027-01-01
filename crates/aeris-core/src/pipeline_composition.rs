//! 11-3a — `pipeline_composition`: the production binding of the
//! hostname feed into the payload pipeline (этап 11, 11-3; закрывает
//! обещание компоновки 11-2c — «the parsed hijack plan (ready for the
//! pipeline injection)»).
//!
//! # Shape
//!
//! The module owns the production composition bindings of the payload
//! plane. 11-3a landed the hostname-feed wiring — ONE total wiring
//! function, [`bind_host_feed`]: the DNS assembly report
//! ([`DnsAssembly`](crate::dns_pipeline::DnsAssembly) — the resolver
//! handle + the hijack plan + the enable-gate report) rides INTO the
//! pipeline construction:
//!
//! - the resolver handle feeds [`ResolverHostLookup`]
//!   ([`DnsHostLookup`](crate::dns_pipeline::DnsHostLookup) injection —
//!   a fake-IP destination recovers its name into `Metadata.domain`
//!   before the route);
//! - the hijack plan rides [`Pipeline::with_dns_hijack`] — the
//!   classification PRECEDES the routing, so a hijacked destination
//!   never reaches ANY dialer (the proxy leg OR the DIRECT leg).
//!
//! The binding consumes the FULL assembly report on purpose: the two
//! DNS surfaces are one composition unit (the feed answers names, the
//! plan refuses destinations — splitting them across call sites would
//! leave the Kill-Switch payload-plane priority to caller discipline
//! instead of construction).
//!
//! 11-3b adds the DPI binding surfaces (the ZAPRET-leg composition —
//! the two ends of the same snapshot discipline):
//!
//! - [`zapret_start_inputs`] binds the document `zapret:` section onto
//!   the DPI start form ([`DpiStartInputs`](crate::core_root::
//!   DpiStartInputs) — the D-55 semantic mapping rides
//!   [`ZapretSettings::from_document`]; an absent/null section
//!   installs NO module — the kill-switch precedent);
//! - [`dpi_plane_from_states`] maps the composition root's module-state
//!   snapshot onto the pipeline injection
//!   ([`DpiPlane`](crate::tun_pipeline::DpiPlane) — the ZAPRET-leg
//!   attribution gate: ONLY a RUNNING DPI module counts as an active
//!   plane; CONFIGURATION:81 — «ZAPRET при выключенном DPI → DIRECT»).
//!
//! 11-3c adds the exclusion binding surface ([`bind_excluded_direct`] —
//! the D-58 action gate: the excluded-direct plan installs ONLY for
//! `tun.route-exclude-action: direct`; the `drop`/`pipeline` actions
//! keep the pipeline untouched — `drop` never passes an excluded frame
//! this far (the forwarder drops it), `pipeline` rides the ordinary
//! rule evaluation — the exact reference parity).
//!
//! The FULL strategy binding (per-route strategy selection, runtime
//! hot-swap) stays the рантайм-граница (этап 10g/12 — задокументировано,
//! НЕ выдумано): the ZAPRET rule spelling carries NO strategy identity
//! (CONFIGURATION §6 — a reserved target, not a parameter carrier); the
//! engine applies the declared strategies per its OWN capture filter
//! and lists on the packet plane (D-55 — the `zapret:` section owns the
//! strategy surface, the rule chain does not).
//!
//! # The borrowing form (safe-Rust boundary)
//!
//! [`ResolverHostLookup`] BORROWS the resolver (`fake_reverse` is a
//! read-only borrow); a self-referential OWNED bundle (resolver +
//! borrowing pipeline in one return value) is impossible in safe Rust.
//! The honest shape: the CALLER owns the [`DnsAssembly`] (via
//! [`assemble_dns`](crate::dns_pipeline::assemble_dns) — the 11-2c
//! binding) and keeps it alive for the pipeline's lifetime; the
//! binding returns the BORROWING pipeline. The этап-12 runtime wiring
//! owns the composition scope (the resolver handle and the loop live
//! in one scope — the natural shape).
//!
//! The caller's recipe (document → session + resolver → pipeline):
//!
//! ```text
//! let dns = assemble_dns(doc, injections, &lan)?;            // 11-2c
//! let vpn = assemble_vpn_session(doc, subs, probes)?;        // 11-1c
//! let parts = vpn.into_routing().into_parts();
//! let pipeline = bind_host_feed(&dns, parts.chain, parts.groups, dialer, direct);
//! ```
//!
//! # Kill-Switch priority (ARCHITECTURE §5, CONFIGURATION §85)
//!
//! The binding carries the payload-plane half of the priority by
//! construction: the hijack plan rides INTO the pipeline at assembly
//! time (the classification precedes the routing — a :53 destination
//! never reaches a dialer), and the DIRECT leg dials through the
//! system stack only (the WFP strict/persistent filters apply — the
//! [`direct_leg`](crate::direct_leg) module docs). The `dns.enable`
//! gate REPORTs ([`DnsAssembly::enabled`]) AND gates the relay
//! SERVICE (AUD-T2-04 — паритет `executor.go:238-246`: при `false`
//! эталон обнуляет `DefaultService` → реле эхоит `ServerFailure`);
//! установка шва (классификация) безусловна — решение rides этап 12.
//!
//! # Boundaries (documented, not silently missing)
//!
//! - **No CLI/service surface**: этап 12 (the binding is the
//!   composition function only — the dns_pipeline precedent).
//! - **No failure modes**: the wiring is TOTAL (owned inputs + a valid
//!   borrow + a cloned plan) — no error vocabulary to add; the
//!   assembly failures already rode the two closed bindings (11-1c /
//!   11-2c).
//! - **The chain/groups ride as owned inputs**: the binding does not
//!   consume the assembly REPORT surfaces (warnings / deferred group
//!   fields stay with the caller — the live-gate consumption pattern).
//! - **The health phase does not read the leg counters** (the direct
//!   leg boundary — the `direct_leg` module docs).
//!
//! # Failure discipline
//!
//! - Determinism (D-54): the binding holds no clock/randomness; the
//!   composed pipeline behavior is reproducible (the tests pin it).
//! - The binding adds NO diagnostics of its own: the runtime
//!   observability rides the pipeline counters (value-free — the
//!   DIAGNOSTICS discipline).

use aeris_config::ConfigDocument;
use aeris_routing::{GroupSet, RuleChain};
use aeris_tun::{RouteExcludeAction, TunWiring};

use crate::core_root::{DpiStartInputs, ModuleState, ModuleStates};
use crate::direct_leg::DirectDialer;
use crate::dns_pipeline::{DnsAssembly, ResolverHostLookup};
use crate::tun_pipeline::{DpiPlane, ExcludedDirectPlan, Pipeline, ProxyDialer};
use crate::zapret_outbound::{ZapretError, ZapretSettings};

/// The production binding of the hostname feed (11-3a; стадия 4,
/// срез 12-14-ii — слот): builds the payload pipeline over the owned
/// chain/group set and the two dialers, with the DNS assembly report
/// bound in — the host feed rides [`ResolverHostLookup`] over the
/// SHARED relay slot (тот же инстанс резолвера, что обслуживает
/// реле-шов живого объёма) and the parsed plan rides
/// [`Pipeline::with_dns_hijack`] (the pre-routing classification).
///
/// The returned pipeline HOLDS CLONES of the assembly's slot handles
/// (стадия 4: [`DnsRelaySlot::clone`] клонирует ОБЩЕГО владельца —
/// второй машины не возникает): прежняя BORROWING-форма по резолверу
/// жизни не требует (вызывающая сторона владеет `DnsAssembly` —
/// слот-хендлы самодостаточны).
pub fn bind_host_feed<D, X>(
    dns: &DnsAssembly,
    chain: RuleChain,
    groups: GroupSet,
    dialer: D,
    direct: X,
) -> Pipeline<D, X, ResolverHostLookup>
where
    D: ProxyDialer,
    X: DirectDialer,
{
    Pipeline::new(chain, groups, dialer, direct)
        .with_host_lookup(ResolverHostLookup::new(dns.relay.clone()))
        .with_dns_hijack(dns.hijack.clone())
}

/// The exclusion-plan binding (11-3c — D-58): installs the
/// excluded-direct plan onto the pipeline ONLY when the resolved
/// `tun.route-exclude-action` is `direct` (the wiring snapshot carries
/// the resolved action + the family-split exclusion lists — the same
/// snapshot the forwarder consumes).
///
/// The action gate rides the binding BY CONSTRUCTION (the caller
/// cannot install the plan for the wrong action): `drop` never passes
/// an excluded frame this far (the forwarder drops it — the no-leak
/// posture), `pipeline` rides the ordinary rule evaluation (the exact
/// reference parity — the rules decide). The Kill-Switch priority
/// holds structurally: the plan unlocks the closed 11-3a leg (the
/// system-stack sockets — the WFP filters apply; the leg never
/// resolves names — D-36/D-38), and the pipeline's hijack
/// classification precedes the exclusion check (11-2c ordering — the
/// pipeline pins it).
pub fn bind_excluded_direct<D, X, H>(
    pipeline: Pipeline<D, X, H>,
    wiring: &TunWiring,
) -> Pipeline<D, X, H>
where
    D: ProxyDialer,
    X: DirectDialer,
    H: crate::dns_pipeline::DnsHostLookup,
{
    match excluded_plan_for(wiring) {
        Some(plan) => pipeline.with_excluded_direct(plan),
        None => pipeline,
    }
}

/// The plan FORM for the resolved exclusion action (12-43b V1 —
/// D-58): `Some(plan)` ONLY for `tun.route-exclude-action: direct`
/// (the wiring snapshot carries the resolved action + the family-split
/// exclusion lists); `drop`/`pipeline` yield `None` (the action gate
/// rides the form BY CONSTRUCTION — [`bind_excluded_direct`] and the
/// live-session path [`WorkerSession::bind_excluded_direct`]
/// (crate::worker_session) consume the SAME shape — один гейт, одна
/// форма плана, две точки установки).
#[must_use]
pub fn excluded_plan_for(wiring: &TunWiring) -> Option<ExcludedDirectPlan> {
    match wiring.route_exclude_action {
        RouteExcludeAction::Direct => Some(ExcludedDirectPlan::new(
            wiring.route_exclude_addresses_v4.clone(),
            wiring.route_exclude_addresses_v6.clone(),
        )),
        RouteExcludeAction::Drop | RouteExcludeAction::Pipeline => None,
    }
}

/// The document→DPI-start binding (11-3b): the `zapret:` section
/// resolves onto the DPI start form ([`DpiStartInputs`] — the D-55
/// semantic mapping rides [`ZapretSettings::from_document`],
/// fail-closed with the field-path diagnostics). An absent/null
/// section installs NO module (`Ok(None)` — the kill-switch
/// precedent): the caller keeps the DPI handle absent and the
/// pipeline reads the plane Inactive ([`dpi_plane_from_states`]).
///
/// The FULL strategy binding is the рантайм-граница (этап 10g/12 —
/// задокументировано в the module docs): this binding carries the
/// settings surface only; the engine applies the strategies on the
/// packet plane per its own capture filter and lists (D-55).
pub fn zapret_start_inputs(
    document: &ConfigDocument,
) -> Result<Option<DpiStartInputs>, ZapretError> {
    ZapretSettings::from_document(document)
        .map(|settings| settings.map(|settings| DpiStartInputs { settings }))
}

/// The module-states→pipeline-injection mapping (11-3b): ONLY a
/// RUNNING DPI module counts as an active plane (CONFIGURATION:81 —
/// «ZAPRET при выключенном DPI → DIRECT»: the transient
/// `Starting`/`Stopping`, the `Failed` and the absent states all read
/// as off — the pipeline cannot confirm a running capture). The
/// mapping is pure/deterministic (D-54); the snapshot form is the
/// minimal honest shape (a monitoring service would re-read the state
/// per route — the этап-12 wiring boundary owns the runtime re-sync).
pub fn dpi_plane_from_states(states: ModuleStates) -> DpiPlane {
    match states.dpi {
        Some(ModuleState::Running) => DpiPlane::Active,
        // The absent module (the `zapret:` section absent — the
        // kill-switch precedent) and every non-running state read as
        // off (CONFIGURATION:81).
        Some(
            ModuleState::Stopped
            | ModuleState::Starting
            | ModuleState::Stopping
            | ModuleState::Failed,
        )
        | None => DpiPlane::Inactive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zapret_outbound::ZapretMode;
    use aeris_dns::{BootstrapResolver, DnsCache, Qtype, RawDnsConfig, RecordData};
    use aeris_rips::udp_transport::{EnqueueOutcome, UdpAddr, UdpDatagram, UdpFlowRegistry};
    use aeris_routing::{ChainRule, GroupKind, GroupSet, GroupSpec, RuleProviderSet, RuleSource};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io;
    use std::net::IpAddr;
    use std::rc::Rc;
    use std::sync::Arc;

    use crate::dns_pipeline::{DnsHijackPlan, parse_dns_hijack};
    use crate::dns_relay::RelayResolver;
    use crate::dns_runtime::{DnsRelaySlot, ResolverInjections, build_relay_resolver};

    const LOCAL: [u8; 4] = [198, 51, 100, 1];

    // ===== The unit-test injection bundle (D-54 — the dns_pipeline
    // precedent: an empty bootstrap chain, a refusing TLS provider, a
    // fresh cache — NO sockets anywhere) =====

    fn injections() -> ResolverInjections {
        ResolverInjections {
            bootstrap: BootstrapResolver::new(vec![]),
            tls: Arc::new(|| Err("no tls in unit test".to_owned())),
            cache: DnsCache::new(),
            system_hosts: None,
            endpoint_router: None,
        }
    }

    // ===== The recording doubles (D-54: the binding tests observe
    // WHICH leg received the flow — the silent sessions answer
    // "nothing pending" per the C.7d4b decision 3 discipline) =====

    /// The shared recording log of the leg connects/dials.
    type Log = Rc<RefCell<Vec<String>>>;

    /// The silent proxy session (both bridge roles): writes land, reads
    /// answer nothing pending.
    struct SilentProxySession;

    impl crate::tun_pipeline::TcpProxySession for SilentProxySession {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl crate::tun_pipeline::UdpProxySession for SilentProxySession {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    /// The recording proxy dialer: every dial rides the log as
    /// `proxy:<name>:<ip>:<port>` (the value-free diagnostic shape —
    /// the log carries the fixture values the test itself injected).
    #[derive(Clone)]
    struct RecordingProxyDialer {
        log: Log,
    }

    impl crate::tun_pipeline::ProxyDialer for RecordingProxyDialer {
        type Tcp = SilentProxySession;
        type Udp = SilentProxySession;

        fn dial_tcp(
            &mut self,
            proxy: &str,
            target: &crate::tun_pipeline::ProxyDialTarget,
            dst_port: u16,
        ) -> io::Result<Self::Tcp> {
            self.log
                .borrow_mut()
                .push(format!("proxy:{proxy}:{}:{dst_port}", target.target_host()));
            Ok(SilentProxySession)
        }

        fn dial_udp(
            &mut self,
            proxy: &str,
            target: &crate::tun_pipeline::ProxyDialTarget,
            dst_port: u16,
        ) -> io::Result<Self::Udp> {
            self.log
                .borrow_mut()
                .push(format!("proxy:{proxy}:{}:{dst_port}", target.target_host()));
            Ok(SilentProxySession)
        }
    }

    /// The silent DIRECT session (both leg roles).
    struct SilentDirectSession;

    impl crate::direct_leg::DirectTcpSession for SilentDirectSession {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl crate::direct_leg::DirectUdpSession for SilentDirectSession {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    /// The recording DIRECT dialer: every connect rides the log as
    /// `direct:<ip>:<port>` (the leg carries NO proxy identity).
    #[derive(Clone)]
    struct RecordingDirectDialer {
        log: Log,
    }

    impl DirectDialer for RecordingDirectDialer {
        type Tcp = SilentDirectSession;
        type Udp = SilentDirectSession;

        fn connect_tcp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Tcp> {
            self.log
                .borrow_mut()
                .push(format!("direct:{dst_ip}:{dst_port}"));
            Ok(SilentDirectSession)
        }

        fn connect_udp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Udp> {
            self.log
                .borrow_mut()
                .push(format!("direct:{dst_ip}:{dst_port}"));
            Ok(SilentDirectSession)
        }
    }

    // ===== The assembly fixtures =====

    /// The reference-default hijack plan (the absent-section default —
    /// hijack every :53; the parse pins ride dns_pipeline).
    fn reference_hijack() -> DnsHijackPlan {
        parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse")
    }

    /// The fake-ip assembly with ONE allocated binding
    /// (`www.example.org`): returns the report + the synthetic address.
    fn fake_ip_assembly() -> (DnsAssembly, IpAddr) {
        let raw = RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            fake_ip_range: "198.18.0.1/16".to_owned(),
            ..RawDnsConfig::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("build");
        // Allocate through the adapter's FULL order (план политики →
        // fake-ip front — пустая цепь нетронута: синтетика первой).
        let resp = adapter
            .resolve("www.example.org", Qtype::A)
            .expect("synthetic answer");
        let RecordData::A(ip) = resp.answers[0].data else {
            panic!("expected an A record");
        };
        (
            DnsAssembly {
                relay: DnsRelaySlot::new(adapter),
                enabled: true,
                warnings: vec![],
                hijack: reference_hijack(),
            },
            IpAddr::V4(ip),
        )
    }

    /// The redir-host assembly (the reference default — NO fake-ip
    /// table: the feed answers `None` for every address).
    fn redir_host_assembly() -> DnsAssembly {
        let adapter = build_relay_resolver(&RawDnsConfig::default(), injections()).expect("build");
        DnsAssembly {
            relay: DnsRelaySlot::new(adapter),
            enabled: false,
            warnings: vec![],
            hijack: reference_hijack(),
        }
    }

    /// A chain matching the DOMAIN suffix with the given target (the
    /// tun_pipeline precedent: the matched DOMAIN rule observes the
    /// feed THROUGH the route).
    fn domain_chain(target: &str) -> RuleChain {
        RuleChain::compile(
            &[ChainRule::new(
                format!("DOMAIN-SUFFIX,example.org,{target}"),
                RuleSource::Provider,
            )],
            &BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("chain compiles")
    }

    fn unused_groups() -> GroupSet {
        GroupSet::compile(&[GroupSpec::new(
            "unused-group",
            GroupKind::Select,
            vec!["member-a".to_owned()],
        )])
        .expect("groups compile")
    }

    /// The test datagram toward `dst:dst_port` (the local source pins
    /// port 4000 — the tun_pipeline fixture precedent).
    fn datagram_to(dst: [u8; 4], dst_port: u16, payload: &[u8]) -> UdpDatagram {
        UdpDatagram {
            src: UdpAddr::V4(LOCAL),
            src_port: 4000,
            dst: UdpAddr::V4(dst),
            dst_port,
            payload: payload.to_vec(),
        }
    }

    /// The v4 octets of an allocated fake address (the fixture range
    /// is v4-only — the assertion fails the fixture, never the test).
    fn v4_octets(ip: IpAddr) -> [u8; 4] {
        match ip {
            IpAddr::V4(v4) => v4.octets(),
            IpAddr::V6(_) => panic!("the fixture range is v4-only"),
        }
    }

    // ===== The composition pins (D-54 items 5-7) =====

    #[test]
    fn the_composed_feed_puts_the_table_domain_into_the_route() {
        // The composition test item (5): the fake-IP destination rides
        // the composed feed — the DOMAIN rule matches (the metadata
        // domain reached the route) and the flow dials the PROXY leg.
        // AUD-T2-01 (паритет закрыт): диал несёт ВОССТАНОВЛЕННОЕ ИМЯ —
        // эталон `preHandleMetadata` гасит DstIP подтверждённого
        // фейкового IP (`Metadata.String()` отдаёт Host приоритетом);
        // прежнее «Aeris divergence: адрес STAYS» ОТМЕНЁН находкой
        // T2-01 — `198.18.0.x` больше НЕ становится конечной целью
        // прокси-ноги (нога диалится по имени: удалённое разрешение).
        let (dns, ip) = fake_ip_assembly();
        let log: Log = Rc::new(RefCell::new(Vec::new()));
        let mut registry = UdpFlowRegistry::new();
        assert_eq!(
            registry.enqueue(datagram_to(v4_octets(ip), 443, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = bind_host_feed(
            &dns,
            domain_chain("testproxy"),
            unused_groups(),
            RecordingProxyDialer {
                log: Rc::clone(&log),
            },
            RecordingDirectDialer {
                log: Rc::clone(&log),
            },
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut registry, 10, &mut replies);
        assert_eq!(
            *log.borrow(),
            vec!["proxy:testproxy:www.example.org:443"],
            "the DOMAIN rule matched through the composed feed"
        );
        assert_eq!(pipeline.stats().udp_sessions_opened, 1);
        assert_eq!(pipeline.stats().udp_direct_relayed, 0);
    }

    #[test]
    fn the_composed_feed_never_invents_a_domain() {
        // The redir-host pin across the composition (test item 6 —
        // no invention): WITHOUT a fake-ip table the feed answers
        // `None`, the DOMAIN rule never matches, and the nameless flow
        // rides the DIRECT leg (11-3a — the Direct outcome dials
        // through the system stack instead of dropping).
        let dns = redir_host_assembly();
        let log: Log = Rc::new(RefCell::new(Vec::new()));
        let mut registry = UdpFlowRegistry::new();
        assert_eq!(
            registry.enqueue(datagram_to([203, 0, 113, 2], 443, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = bind_host_feed(
            &dns,
            domain_chain("testproxy"),
            unused_groups(),
            RecordingProxyDialer {
                log: Rc::clone(&log),
            },
            RecordingDirectDialer {
                log: Rc::clone(&log),
            },
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut registry, 10, &mut replies);
        assert_eq!(
            *log.borrow(),
            vec!["direct:203.0.113.2:443".to_owned()],
            "the nameless flow rode the DIRECT leg (no proxy dial)"
        );
        assert_eq!(pipeline.stats().udp_direct_relayed, 1);
        assert_eq!(pipeline.stats().udp_sessions_opened, 0);
    }

    #[test]
    fn the_composition_binds_the_hijack_plan_before_routing() {
        // The Kill-Switch payload-plane priority through the
        // composition: the bound plan classifies the :53 destination
        // BEFORE the routing — NEITHER dialer sees it (the WFP blocks
        // stay the primary mechanism; this is the payload-plane half —
        // ARCHITECTURE §5).
        let (dns, ip) = fake_ip_assembly();
        let log: Log = Rc::new(RefCell::new(Vec::new()));
        let mut registry = UdpFlowRegistry::new();
        // A :53 destination (the allocated fake address — the feed
        // could answer a name for it, the hijack classification rides
        // FIRST and refuses regardless).
        assert_eq!(
            registry.enqueue(datagram_to(v4_octets(ip), 53, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = bind_host_feed(
            &dns,
            domain_chain("testproxy"),
            unused_groups(),
            RecordingProxyDialer {
                log: Rc::clone(&log),
            },
            RecordingDirectDialer {
                log: Rc::clone(&log),
            },
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut registry, 10, &mut replies);
        assert!(log.borrow().is_empty(), "no dialer saw the hijacked flow");
        assert_eq!(pipeline.stats().udp_dns_hijack_drops, 1);
        assert_eq!(pipeline.stats().udp_datagrams_routed, 1);
    }

    #[test]
    fn the_composition_is_deterministic() {
        // Test item (7): two independently composed pipelines over
        // identical inputs ride IDENTICAL behavior — the binding holds
        // no clock/randomness (the two fake-ip allocations answer the
        // same synthetic address; the pumps ride the same counters).
        let observe = || {
            let (dns, ip) = fake_ip_assembly();
            let log: Log = Rc::new(RefCell::new(Vec::new()));
            let mut registry = UdpFlowRegistry::new();
            registry.enqueue(datagram_to(v4_octets(ip), 443, b"query"), 0);
            let mut pipeline = bind_host_feed(
                &dns,
                domain_chain("testproxy"),
                unused_groups(),
                RecordingProxyDialer {
                    log: Rc::clone(&log),
                },
                RecordingDirectDialer {
                    log: Rc::clone(&log),
                },
            );
            let mut replies = Vec::new();
            pipeline.pump_udp(&mut registry, 10, &mut replies);
            (*pipeline.stats(), log.borrow().clone())
        };
        let first = observe();
        let second = observe();
        assert_eq!(first.0, second.0, "the stats ride identical values");
        assert_eq!(first.1, second.1, "the leg logs ride identical entries");
        assert_eq!(first.0.udp_sessions_opened, 1);
        assert_eq!(first.1.len(), 1);
    }

    // ===== 11-3b: the DPI binding surfaces =====

    #[test]
    fn dpi_plane_from_states_maps_only_the_running_module_to_active() {
        // 11-3b: ONLY a RUNNING DPI module counts as an active plane
        // (CONFIGURATION:81 — «ZAPRET при выключенном DPI → DIRECT»);
        // every other state reads as off.
        assert_eq!(
            dpi_plane_from_states(ModuleStates {
                dpi: Some(ModuleState::Running),
                ..ModuleStates::default()
            }),
            DpiPlane::Active
        );
        for state in [
            ModuleState::Stopped,
            ModuleState::Starting,
            ModuleState::Stopping,
            ModuleState::Failed,
        ] {
            assert_eq!(
                dpi_plane_from_states(ModuleStates {
                    dpi: Some(state),
                    ..ModuleStates::default()
                }),
                DpiPlane::Inactive,
                "{state:?}"
            );
        }
        // The absent module (the `zapret:` section absent — the
        // kill-switch precedent) reads as off.
        assert_eq!(
            dpi_plane_from_states(ModuleStates::default()),
            DpiPlane::Inactive
        );
        // The VPN/DNS states never leak into the DPI mapping.
        assert_eq!(
            dpi_plane_from_states(ModuleStates {
                vpn: Some(ModuleState::Running),
                dns: Some(ModuleState::Running),
                ..ModuleStates::default()
            }),
            DpiPlane::Inactive
        );
    }

    #[test]
    fn zapret_start_inputs_bind_the_document_section() {
        // The absent section installs NO module (the kill-switch
        // precedent); an explicit null section reads the same.
        let doc = ConfigDocument::parse("mode: rule\n".to_owned()).expect("parse");
        assert!(zapret_start_inputs(&doc).expect("ok").is_none());
        let doc = ConfigDocument::parse("mode: rule\n\nzapret: null\n".to_owned()).expect("parse");
        assert!(zapret_start_inputs(&doc).expect("ok").is_none());
    }

    #[test]
    fn zapret_start_inputs_echo_the_resolved_settings() {
        // The present section resolves onto the start form (the D-55
        // semantic mapping rides through): the settings echo (the mode
        // + the strategy count — the start-report surface).
        let source = concat!(
            "mode: rule\n",
            "\n",
            "zapret:\n",
            "  mode: list-based\n",
            "  strategies:\n",
            "    - id: youtube\n",
            "      args: [\"--filter-tcp=443\"]\n",
            "    - id: custom-1\n",
        );
        let doc = ConfigDocument::parse(source.to_owned()).expect("parse");
        let inputs = zapret_start_inputs(&doc).expect("ok").expect("present");
        assert_eq!(inputs.settings.mode, ZapretMode::ListBased);
        assert_eq!(inputs.settings.strategies.len(), 2);
    }

    #[test]
    fn zapret_start_inputs_refuse_a_bad_section_without_values() {
        // Fail-closed (D-55): the wrong-typed value refuses with the
        // field path — the rendered form carries the path, NEVER the
        // value (the house diagnostics discipline).
        let doc =
            ConfigDocument::parse("mode: rule\n\nzapret:\n  mode: 42\n".to_owned()).expect("parse");
        let err = zapret_start_inputs(&doc).expect_err("the wrong type refuses");
        let rendered = err.to_string();
        assert!(rendered.contains("zapret.mode"), "{rendered}");
        assert!(!rendered.contains("42"), "the value never renders");
    }

    // ===== 11-3c: the exclusion binding surface (D-58) =====

    /// An IP-CIDR chain matching the test remote with the given target
    /// (the tun_pipeline fixture precedent: the matched rule observes
    /// the plan THROUGH the route — without the plan the chain wins).
    fn ip_chain(target: &str) -> RuleChain {
        RuleChain::compile(
            &[ChainRule::new(
                format!("IP-CIDR,203.0.113.0/24,{target}"),
                RuleSource::Provider,
            )],
            &BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("chain compiles")
    }

    /// The wiring fixture: the test remote's /24 exclusion + the given
    /// resolved action (the family split already applied — the
    /// `wiring()` cut).
    fn wiring_with_exclusions(action: RouteExcludeAction) -> TunWiring {
        TunWiring {
            inet4_address: aeris_tun::Ipv4Cidr {
                addr: std::net::Ipv4Addr::new(198, 18, 0, 1),
                bits: 30,
            },
            inet6_addresses: Vec::new(),
            loopback_addresses: Vec::new(),
            route_addresses_v4: Vec::new(),
            route_addresses_v6: Vec::new(),
            route_exclude_addresses_v4: vec![aeris_tun::Ipv4Cidr {
                addr: std::net::Ipv4Addr::new(203, 0, 113, 0),
                bits: 24,
            }],
            route_exclude_addresses_v6: Vec::new(),
            route_exclude_action: action,
            inet4_route_addresses: Vec::new(),
            inet4_route_exclude_addresses: Vec::new(),
            inet6_route_addresses: Vec::new(),
            inet6_route_exclude_addresses: Vec::new(),
        }
    }

    /// The composed pipeline over the IP chain + the recording doubles.
    fn composed_pipeline(log: &Log) -> Pipeline<RecordingProxyDialer, RecordingDirectDialer> {
        Pipeline::new(
            ip_chain("testproxy"),
            unused_groups(),
            RecordingProxyDialer {
                log: Rc::clone(log),
            },
            RecordingDirectDialer {
                log: Rc::clone(log),
            },
        )
    }

    #[test]
    fn the_binding_installs_the_plan_only_for_the_direct_action() {
        // (a) `direct`: the excluded destination rides the DIRECT leg
        // BEFORE the rules (the chain would PROXY the same flow — the
        // dedicated counter attributes the exclusion cause).
        let log: Log = Rc::new(RefCell::new(Vec::new()));
        let mut pipeline = bind_excluded_direct(
            composed_pipeline(&log),
            &wiring_with_exclusions(RouteExcludeAction::Direct),
        );
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram_to([203, 0, 113, 2], 443, b"query"), 0);
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut registry, 10, &mut replies);
        assert_eq!(*log.borrow(), vec!["direct:203.0.113.2:443".to_owned()]);
        assert_eq!(pipeline.stats().udp_excluded_direct_relayed, 1);

        // (b) `pipeline` (the exact reference parity): the plan stays
        // INERT — the ordinary rule evaluation decides (the chain
        // proxies the flow; the rules see it like any other).
        let log: Log = Rc::new(RefCell::new(Vec::new()));
        let mut pipeline = bind_excluded_direct(
            composed_pipeline(&log),
            &wiring_with_exclusions(RouteExcludeAction::Pipeline),
        );
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram_to([203, 0, 113, 2], 443, b"query"), 0);
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut registry, 10, &mut replies);
        assert_eq!(
            *log.borrow(),
            vec!["proxy:testproxy:203.0.113.2:443".to_owned()],
            "the rules decided"
        );
        assert_eq!(pipeline.stats().udp_excluded_direct_relayed, 0);

        // (c) `drop`: the binding stays TOTAL (the same pipeline
        // shape) — the excluded frame never rides this far (the
        // forwarder drops it upstream — the no-leak posture); the
        // inert plan keeps the behavior unchanged.
        let log: Log = Rc::new(RefCell::new(Vec::new()));
        let pipeline = bind_excluded_direct(
            composed_pipeline(&log),
            &wiring_with_exclusions(RouteExcludeAction::Drop),
        );
        assert_eq!(
            pipeline.stats().udp_excluded_direct_relayed,
            0,
            "nothing installed, nothing counted"
        );
    }
}
