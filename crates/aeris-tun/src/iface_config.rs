//! Interface configuration (C.7d4c, d4c.1): the domain composition
//! that applies the derived TUN addressing ([`TunWiring`]) and the
//! route plan ([`RoutePlan`]) to the OS adapter interface through the
//! `aeris-iphlpapi` boundary.
//!
//! # Shape (contract decision 3)
//!
//! The plan builder ([`build_interface_config_plan`]) is a PURE,
//! infallible function (the inputs ride the validated [`TunConfig`]
//! derivation — the `RoutePlan::build` precedent); the apply/teardown
//! drivers run the operations through an injected [`InterfaceOps`]
//! (D-54 — the tests gate the full cycle without the driver; the
//! production wrapper [`IphlpapiInterfaceOps`] calls the boundary).
//! The retry policy mirrors the device start (FACT D6-6: up to 15
//! attempts spaced 1 s, injected scheduler — the shared
//! `with_retry_policy` grammar).
//!
//! # Ordering discipline (contract decision 3)
//!
//! Apply order: **addresses → routes → DNS → NLMTU** (the interface
//! needs its addresses before the routes can reference them). Teardown
//! order: **routes (reverse) → addresses (reverse)** — the reverse of
//! the apply order. DNS/NLMTU ride the adapter lifetime (no teardown
//! operation: the adapter is destroyed with the device, so their
//! settings die with it).
//!
//! # Safety model
//!
//! This module is safe code (the domain crate keeps
//! `#![forbid(unsafe_code)]`); every raw Win32 call is confined to the
//! `aeris-iphlpapi` boundary (C.2a precedent).

use std::net::IpAddr;
use std::time::Duration;

use crate::config::TunWiring;
use crate::device::with_retry_policy;
use crate::error::TunError;
use crate::routes::RoutePlan;

/// Interface configuration retry policy — attempt count (FACT D6-6:
/// the same policy as the device start, [`crate::device::
/// DEVICE_START_RETRY_ATTEMPTS`]).
pub const INTERFACE_CONFIG_RETRY_ATTEMPTS: usize = 15;
/// Interface configuration retry policy — spacing between attempts
/// (FACT D6-6: the same policy as the device start).
pub const INTERFACE_CONFIG_RETRY_DELAY: Duration = Duration::from_secs(1);

/// One interface address to assign (or remove) on the adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    /// The address value.
    pub addr: IpAddr,
    /// The on-link prefix length.
    pub prefix_len: u8,
}

/// One route to add (or remove) on the adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceRoute {
    /// The destination prefix address.
    pub dest: IpAddr,
    /// The destination prefix length.
    pub prefix_len: u8,
    /// The next-hop gateway (the [`RoutePlan`] derived gateway).
    pub next_hop: IpAddr,
    /// The route metric.
    pub metric: u32,
}

/// The resolved interface configuration plan (pure data, C.7d4c).
///
/// Apply order: addresses → routes → DNS → NLMTU; teardown order:
/// routes (reverse) → addresses (reverse) — the module docs.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct InterfaceConfigPlan {
    /// The adapter interface index every operation binds to (the host
    /// probe — d4c.2/d4c.3 resolves it from the enumeration; the tests
    /// set it explicitly).
    pub if_index: u32,
    /// The adapter addresses (v4 first, then the gated v6).
    pub addresses: Vec<InterfaceAddress>,
    /// The route covers (v4 first, then v6), each via its derived
    /// gateway.
    pub routes: Vec<InterfaceRoute>,
    /// The DNS servers to set on the adapter (empty → no DNS operation).
    pub dns: Vec<IpAddr>,
    /// The NLMTU to set (`None` → no NLMTU operation).
    pub nlmtu: Option<u32>,
}

/// External inputs the plan builder needs (the runtime resolves them
/// from the device/probes; tests set them explicitly — the house
/// injection shape, parallel to `WfpPlanInput`).
#[derive(Clone, Debug)]
pub struct InterfaceConfigInput<'a> {
    /// The adapter interface index (the host probe).
    pub if_index: u32,
    /// The derived addressing (the addresses to assign).
    pub wiring: &'a TunWiring,
    /// The route plan (the covers + gateways to add).
    pub routes: &'a RoutePlan,
    /// The DNS servers to set on the adapter (empty → no DNS op).
    pub dns_servers: &'a [IpAddr],
    /// The NLMTU to set (`None` → no NLMTU op).
    pub nlmtu: Option<u32>,
    /// The metric for the added routes.
    pub route_metric: u32,
}

/// Build the interface configuration plan from the derived wiring and
/// the route plan.
///
/// Deterministic and infallible: the inputs ride the validated
/// [`TunConfig`] derivation (prefix lengths are family-bounded by the
/// config layer; the boundary re-checks fail-closed — defence in
/// depth). The v4 address leads, then the gated v6 addresses; the v4
/// covers lead, then the v6 covers (each via its derived gateway — the
/// [`RoutePlan`] invariant: covers exist only under auto-route, where
/// the gateway is `Some`).
#[must_use]
pub fn build_interface_config_plan(input: &InterfaceConfigInput) -> InterfaceConfigPlan {
    let mut addresses = Vec::new();
    // The derived IPv4 prefix always exists (C.1 derivation) — it leads.
    addresses.push(InterfaceAddress {
        addr: IpAddr::V4(input.wiring.inet4_address.addr),
        prefix_len: input.wiring.inet4_address.bits,
    });
    // The gated IPv6 addresses follow (may be empty).
    for cidr in &input.wiring.inet6_addresses {
        addresses.push(InterfaceAddress {
            addr: IpAddr::V6(cidr.addr),
            prefix_len: cidr.bits,
        });
    }

    let mut routes = Vec::new();
    // The v4 covers via the derived v4 gateway. The RoutePlan invariant
    // pairs non-empty covers with a Some gateway (auto-route); the
    // `if let` keeps the derivation total regardless.
    if let Some(gateway) = input.routes.gateway_v4 {
        for cover in &input.routes.v4 {
            routes.push(InterfaceRoute {
                dest: IpAddr::V4(cover.addr),
                prefix_len: cover.bits,
                next_hop: IpAddr::V4(gateway),
                metric: input.route_metric,
            });
        }
    }
    // The v6 covers via the derived v6 gateway (only when the IPv6
    // gate let addresses through).
    if let Some(gateway) = input.routes.gateway_v6 {
        for cover in &input.routes.v6 {
            routes.push(InterfaceRoute {
                dest: IpAddr::V6(cover.addr),
                prefix_len: cover.bits,
                next_hop: IpAddr::V6(gateway),
                metric: input.route_metric,
            });
        }
    }

    InterfaceConfigPlan {
        if_index: input.if_index,
        addresses,
        routes,
        dns: input.dns_servers.to_vec(),
        nlmtu: input.nlmtu,
    }
}

/// The OS interface operations the configuration drivers consume (the
/// injection point, D-54). The production implementation
/// ([`IphlpapiInterfaceOps`], Windows) calls the `aeris-iphlpapi`
/// boundary; the tests gate the full cycle through a fake without the
/// driver. Errors ride deterministic diagnostics (no address content
/// beyond the boundary's Win32 codes / fixed strings — D-35).
pub trait InterfaceOps {
    /// Assign a unicast address to the adapter interface.
    fn set_address(&mut self, if_index: u32, addr: IpAddr, prefix_len: u8) -> Result<(), String>;
    /// Remove a unicast address from the adapter interface.
    fn delete_address(&mut self, if_index: u32, addr: IpAddr, prefix_len: u8)
    -> Result<(), String>;
    /// Add a route on the adapter interface.
    fn add_route(
        &mut self,
        if_index: u32,
        dest: IpAddr,
        prefix_len: u8,
        next_hop: IpAddr,
        metric: u32,
    ) -> Result<(), String>;
    /// Remove a route from the adapter interface.
    fn delete_route(
        &mut self,
        if_index: u32,
        dest: IpAddr,
        prefix_len: u8,
        next_hop: IpAddr,
    ) -> Result<(), String>;
    /// Set the DNS servers of the adapter interface.
    fn set_dns(&mut self, if_index: u32, servers: &[IpAddr]) -> Result<(), String>;
    /// Set the link MTU (NLMTU) of the adapter interface.
    fn set_nlmtu(&mut self, if_index: u32, nlmtu: u32) -> Result<(), String>;
}

/// Build the typed exhaustion error for the configuration retry policy.
fn config_exhausted(attempts: usize, last_reason: String) -> TunError {
    TunError::ConfigRetryExhausted {
        attempts,
        last_reason,
    }
}

/// How far a tracked interface apply got (AUD-T1-01): the number of
/// entries applied per reversible phase BEFORE the failure. The
/// composition rolls back EXACTLY the applied prefix — a whole-plan
/// teardown is NOT an option: the driver deletes are not idempotent
/// (`delete_route` fails on a route that was never added — the
/// iphlpapi discipline), so a whole-plan rollback would abort on the
/// first never-applied entry and leave the applied ones behind.
/// DNS/NLMTU have no progress field: they ride the adapter lifetime
/// (no teardown operation — the module docs), so the rollback surface
/// is exactly routes + addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceApplyProgress {
    /// Addresses applied (the phase-1 prefix).
    pub addresses_applied: usize,
    /// Routes applied (the phase-2 prefix).
    pub routes_applied: usize,
}

/// The failure of a tracked interface apply (AUD-T1-01): the typed
/// exhaustion diagnostics PLUS the progress reached — the composition
/// owns the partial rollback of the applied prefix (C.7d4c decision
/// 5: the drivers never silently roll back; the caller decides the
/// teardown of the partial application).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceApplyFailure {
    /// The typed exhaustion diagnostics of the failed op.
    pub error: TunError,
    /// How far the apply got (the rollback targets exactly this prefix).
    pub progress: InterfaceApplyProgress,
}

/// Apply the interface configuration plan (addresses → routes → DNS →
/// NLMTU) through the injected operations, each through the retry
/// policy (FACT D6-6). On exhaustion the typed diagnostics AND the
/// progress reached surface: the caller decides the teardown of the
/// partial application through [`teardown_interface_config_prefix`]
/// (the drivers never silently roll back — the runtime composition
/// owns the discipline, C.7d4c decision 5; AUD-T1-01: a failure after
/// partially applied entries leaves those entries applied until the
/// caller rolls back the prefix).
pub fn apply_interface_config(
    ops: &mut impl InterfaceOps,
    plan: &InterfaceConfigPlan,
    attempts: usize,
    delay: Duration,
    scheduler: &mut impl FnMut(Duration),
) -> Result<(), InterfaceApplyFailure> {
    // The progress rides every exit (AUD-T1-01): the failure arms
    // carry the applied prefix for the partial rollback.
    let mut progress = InterfaceApplyProgress::default();
    // Phase 1: the addresses (the interface needs them before the
    // routes can reference them).
    for address in &plan.addresses {
        let mut op = |_| ops.set_address(plan.if_index, address.addr, address.prefix_len);
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)
            .map_err(|error| InterfaceApplyFailure { error, progress })?;
        progress.addresses_applied += 1;
    }
    // Phase 2: the routes (via the derived gateways).
    for route in &plan.routes {
        let mut op = |_| {
            ops.add_route(
                plan.if_index,
                route.dest,
                route.prefix_len,
                route.next_hop,
                route.metric,
            )
        };
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)
            .map_err(|error| InterfaceApplyFailure { error, progress })?;
        progress.routes_applied += 1;
    }
    // Phase 3: DNS (only when servers are present — the empty policy
    // skips the call). A DNS failure carries the same progress (the
    // reversible surface is routes + addresses — the DNS phase itself
    // has no teardown).
    if !plan.dns.is_empty() {
        let mut op = |_| ops.set_dns(plan.if_index, &plan.dns);
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)
            .map_err(|error| InterfaceApplyFailure { error, progress })?;
    }
    // Phase 4: NLMTU (only when present).
    if let Some(nlmtu) = plan.nlmtu {
        let mut op = |_| ops.set_nlmtu(plan.if_index, nlmtu);
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)
            .map_err(|error| InterfaceApplyFailure { error, progress })?;
    }
    Ok(())
}

/// Teardown the interface configuration (routes in reverse, then
/// addresses in reverse — the reverse of the apply order). DNS/NLMTU
/// ride the adapter lifetime (no teardown operation — the module docs).
pub fn teardown_interface_config(
    ops: &mut impl InterfaceOps,
    plan: &InterfaceConfigPlan,
    attempts: usize,
    delay: Duration,
    scheduler: &mut impl FnMut(Duration),
) -> Result<(), TunError> {
    // The routes in reverse (a route depends on its next-hop address).
    for route in plan.routes.iter().rev() {
        let mut op =
            |_| ops.delete_route(plan.if_index, route.dest, route.prefix_len, route.next_hop);
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)?;
    }
    // The addresses in reverse.
    for address in plan.addresses.iter().rev() {
        let mut op = |_| ops.delete_address(plan.if_index, address.addr, address.prefix_len);
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)?;
    }
    Ok(())
}

/// Teardown EXACTLY the applied prefix of the plan (AUD-T1-01 — the
/// composition's partial rollback of a failed [`apply_interface_config`]):
/// the first `progress.routes_applied` routes in reverse, then the
/// first `progress.addresses_applied` addresses in reverse. Never
/// touches entries the apply did not reach — the driver deletes are
/// NOT idempotent (a never-added route delete would fail the whole
/// rollback and strand the applied entries). Same retry grammar as
/// [`teardown_interface_config`]; DNS/NLMTU ride the adapter lifetime
/// (no teardown operation — the module docs).
pub fn teardown_interface_config_prefix(
    ops: &mut impl InterfaceOps,
    plan: &InterfaceConfigPlan,
    progress: InterfaceApplyProgress,
    attempts: usize,
    delay: Duration,
    scheduler: &mut impl FnMut(Duration),
) -> Result<(), TunError> {
    // The routes in reverse (a route depends on its next-hop address).
    // `take` clamps defensively (progress never exceeds the plan
    // through the tracked apply — the counts ride the same loops).
    for route in plan.routes.iter().take(progress.routes_applied).rev() {
        let mut op =
            |_| ops.delete_route(plan.if_index, route.dest, route.prefix_len, route.next_hop);
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)?;
    }
    // The addresses in reverse.
    for address in plan.addresses.iter().take(progress.addresses_applied).rev() {
        let mut op = |_| ops.delete_address(plan.if_index, address.addr, address.prefix_len);
        with_retry_policy(attempts, delay, scheduler, &mut op, config_exhausted)?;
    }
    Ok(())
}

/// The production [`InterfaceOps`] wrapper over the `aeris-iphlpapi`
/// boundary (C.7d4c). Boundary errors map to their deterministic
/// diagnostics (the Win32 codes / fixed strings — no address content
/// leaked, D-35).
#[cfg(windows)]
pub struct IphlpapiInterfaceOps;

#[cfg(windows)]
impl InterfaceOps for IphlpapiInterfaceOps {
    fn set_address(&mut self, if_index: u32, addr: IpAddr, prefix_len: u8) -> Result<(), String> {
        aeris_iphlpapi::set_unicast_address(if_index, addr, prefix_len).map_err(|e| e.to_string())
    }
    fn delete_address(
        &mut self,
        if_index: u32,
        addr: IpAddr,
        prefix_len: u8,
    ) -> Result<(), String> {
        aeris_iphlpapi::delete_unicast_address(if_index, addr, prefix_len)
            .map_err(|e| e.to_string())
    }
    fn add_route(
        &mut self,
        if_index: u32,
        dest: IpAddr,
        prefix_len: u8,
        next_hop: IpAddr,
        metric: u32,
    ) -> Result<(), String> {
        aeris_iphlpapi::add_route(dest, prefix_len, next_hop, if_index, metric)
            .map_err(|e| e.to_string())
    }
    fn delete_route(
        &mut self,
        if_index: u32,
        dest: IpAddr,
        prefix_len: u8,
        next_hop: IpAddr,
    ) -> Result<(), String> {
        aeris_iphlpapi::delete_route(dest, prefix_len, next_hop, if_index)
            .map_err(|e| e.to_string())
    }
    fn set_dns(&mut self, if_index: u32, servers: &[IpAddr]) -> Result<(), String> {
        aeris_iphlpapi::set_interface_dns(if_index, servers).map_err(|e| e.to_string())
    }
    fn set_nlmtu(&mut self, if_index: u32, nlmtu: u32) -> Result<(), String> {
        aeris_iphlpapi::set_interface_nlmtu(if_index, nlmtu).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Ipv4Cidr, Ipv6Cidr, RouteExcludeAction};
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// The fake operations recorder (D-54 injection): every call is
    /// recorded (deterministic ordering assertions); the scripted
    /// failures drive the retry grammar without the driver.
    #[derive(Default)]
    struct FakeOps {
        /// The recorded operations (ordering assertions).
        calls: Vec<String>,
        /// `(prefix, remaining failures)`: a matching op fails while
        /// `remaining > 0` (decremented each attempt), then succeeds.
        scripted: Vec<(String, usize)>,
    }

    impl FakeOps {
        fn record(&mut self, op: &str) -> Result<(), String> {
            self.calls.push(op.to_owned());
            for (prefix, remaining) in &mut self.scripted {
                if op.starts_with(prefix.as_str()) && *remaining > 0 {
                    *remaining -= 1;
                    return Err(format!("{op} failed (scripted)"));
                }
            }
            Ok(())
        }
    }

    impl InterfaceOps for FakeOps {
        fn set_address(
            &mut self,
            if_index: u32,
            addr: IpAddr,
            prefix_len: u8,
        ) -> Result<(), String> {
            self.record(&format!("set_address {if_index} {addr}/{prefix_len}"))
        }
        fn delete_address(
            &mut self,
            if_index: u32,
            addr: IpAddr,
            prefix_len: u8,
        ) -> Result<(), String> {
            self.record(&format!("delete_address {if_index} {addr}/{prefix_len}"))
        }
        fn add_route(
            &mut self,
            if_index: u32,
            dest: IpAddr,
            prefix_len: u8,
            next_hop: IpAddr,
            metric: u32,
        ) -> Result<(), String> {
            self.record(&format!(
                "add_route {if_index} {dest}/{prefix_len} via {next_hop} metric {metric}"
            ))
        }
        fn delete_route(
            &mut self,
            if_index: u32,
            dest: IpAddr,
            prefix_len: u8,
            next_hop: IpAddr,
        ) -> Result<(), String> {
            self.record(&format!(
                "delete_route {if_index} {dest}/{prefix_len} via {next_hop}"
            ))
        }
        fn set_dns(&mut self, if_index: u32, servers: &[IpAddr]) -> Result<(), String> {
            let joined = servers
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            self.record(&format!("set_dns {if_index} [{joined}]"))
        }
        fn set_nlmtu(&mut self, if_index: u32, nlmtu: u32) -> Result<(), String> {
            self.record(&format!("set_nlmtu {if_index} {nlmtu}"))
        }
    }

    /// A deterministic wiring fixture (the derived /30 + a gated /126).
    fn test_wiring() -> TunWiring {
        TunWiring {
            inet4_address: Ipv4Cidr {
                addr: Ipv4Addr::new(10, 0, 0, 1),
                bits: 30,
            },
            inet6_addresses: vec![Ipv6Cidr {
                addr: Ipv6Addr::new(0xfdfe, 0, 0, 0, 0, 0, 0, 1),
                bits: 126,
            }],
            loopback_addresses: vec![],
            route_addresses_v4: vec![],
            route_addresses_v6: vec![],
            route_exclude_addresses_v4: vec![],
            route_exclude_addresses_v6: vec![],
            route_exclude_action: RouteExcludeAction::Drop,
            inet4_route_addresses: vec![],
            inet4_route_exclude_addresses: vec![],
            inet6_route_addresses: vec![],
            inet6_route_exclude_addresses: vec![],
        }
    }

    /// A deterministic route plan fixture (default covers + gateways).
    fn test_routes() -> RoutePlan {
        RoutePlan {
            v4: vec![Ipv4Cidr {
                addr: Ipv4Addr::UNSPECIFIED,
                bits: 0,
            }],
            v6: vec![Ipv6Cidr {
                addr: Ipv6Addr::UNSPECIFIED,
                bits: 0,
            }],
            gateway_v4: Some(Ipv4Addr::new(10, 0, 0, 2)),
            gateway_v6: Some(Ipv6Addr::new(0xfdfe, 0, 0, 0, 0, 0, 0, 2)),
            strict_wfp: true,
        }
    }

    /// An empty route plan (no auto-route covers / gateways).
    fn empty_routes() -> RoutePlan {
        RoutePlan {
            v4: vec![],
            v6: vec![],
            gateway_v4: None,
            gateway_v6: None,
            strict_wfp: false,
        }
    }

    /// The delay recorder (the tests count delays, never sleep).
    #[derive(Default)]
    struct DelayLog {
        delays: Vec<Duration>,
    }

    #[test]
    fn plan_builder_derives_addresses_and_routes() {
        // The v4 address leads, then the v6; the v4 covers lead, then
        // the v6 (each via its derived gateway).
        let wiring = test_wiring();
        let routes = test_routes();
        let dns: Vec<IpAddr> = vec![];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: None,
            route_metric: 25,
        });
        assert_eq!(plan.if_index, 7);
        assert_eq!(
            plan.addresses,
            vec![
                InterfaceAddress {
                    addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    prefix_len: 30
                },
                InterfaceAddress {
                    addr: IpAddr::V6(Ipv6Addr::new(0xfdfe, 0, 0, 0, 0, 0, 0, 1)),
                    prefix_len: 126
                },
            ]
        );
        assert_eq!(
            plan.routes,
            vec![
                InterfaceRoute {
                    dest: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    prefix_len: 0,
                    next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    metric: 25,
                },
                InterfaceRoute {
                    dest: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    prefix_len: 0,
                    next_hop: IpAddr::V6(Ipv6Addr::new(0xfdfe, 0, 0, 0, 0, 0, 0, 2)),
                    metric: 25,
                },
            ]
        );
        assert!(plan.dns.is_empty());
        assert_eq!(plan.nlmtu, None);
    }

    #[test]
    fn plan_builder_carries_dns_and_nlmtu() {
        let wiring = test_wiring();
        let routes = empty_routes();
        let dns = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 3,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: Some(1400),
            route_metric: 5,
        });
        assert_eq!(plan.dns, dns);
        assert_eq!(plan.nlmtu, Some(1400));
        // The empty route plan yields no routes (no auto-route covers).
        assert!(plan.routes.is_empty());
    }

    #[test]
    fn apply_runs_the_documented_order() {
        // addresses → routes → DNS → NLMTU.
        let wiring = test_wiring();
        let routes = test_routes();
        let dns = vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: Some(1400),
            route_metric: 25,
        });
        let mut ops = FakeOps::default();
        let mut pause = DelayLog::default();
        apply_interface_config(
            &mut ops,
            &plan,
            INTERFACE_CONFIG_RETRY_ATTEMPTS,
            INTERFACE_CONFIG_RETRY_DELAY,
            &mut |d| pause.delays.push(d),
        )
        .expect("apply succeeds");
        assert_eq!(
            ops.calls,
            vec![
                "set_address 7 10.0.0.1/30".to_owned(),
                "set_address 7 fdfe::1/126".to_owned(),
                "add_route 7 0.0.0.0/0 via 10.0.0.2 metric 25".to_owned(),
                "add_route 7 ::/0 via fdfe::2 metric 25".to_owned(),
                "set_dns 7 [10.0.0.1,10.0.0.2]".to_owned(),
                "set_nlmtu 7 1400".to_owned(),
            ]
        );
        // The success path never waits.
        assert!(pause.delays.is_empty());
    }

    #[test]
    fn teardown_runs_the_reverse_order() {
        // routes (reverse) → addresses (reverse); DNS/NLMTU ride the
        // adapter lifetime (no teardown calls).
        let wiring = test_wiring();
        let routes = test_routes();
        let dns: Vec<IpAddr> = vec![];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: Some(1400),
            route_metric: 25,
        });
        let mut ops = FakeOps::default();
        let mut pause = DelayLog::default();
        teardown_interface_config(
            &mut ops,
            &plan,
            INTERFACE_CONFIG_RETRY_ATTEMPTS,
            INTERFACE_CONFIG_RETRY_DELAY,
            &mut |d| pause.delays.push(d),
        )
        .expect("teardown succeeds");
        assert_eq!(
            ops.calls,
            vec![
                "delete_route 7 ::/0 via fdfe::2".to_owned(),
                "delete_route 7 0.0.0.0/0 via 10.0.0.2".to_owned(),
                "delete_address 7 fdfe::1/126".to_owned(),
                "delete_address 7 10.0.0.1/30".to_owned(),
            ]
        );
    }

    #[test]
    fn apply_retry_succeeds_on_nth_attempt() {
        // The v4 address op fails twice, then succeeds: the retry
        // grammar waits between attempts (2 delays) and the sequence
        // completes (the v6 op + the rest run after the retry).
        let wiring = test_wiring();
        let routes = empty_routes();
        let dns: Vec<IpAddr> = vec![];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: None,
            route_metric: 25,
        });
        let mut ops = FakeOps::default();
        // Fail ONLY the v4 address op twice (the prefix is the exact
        // recorded spelling, so the v6 op never matches).
        ops.scripted
            .push(("set_address 7 10.0.0.1/30".to_owned(), 2));
        let mut pause = DelayLog::default();
        apply_interface_config(
            &mut ops,
            &plan,
            INTERFACE_CONFIG_RETRY_ATTEMPTS,
            INTERFACE_CONFIG_RETRY_DELAY,
            &mut |d| pause.delays.push(d),
        )
        .expect("apply succeeds after retries");
        // The v4 op ran 3 times (2 failures + 1 success); the v6 op ran
        // once (the sequence continued past the retried op).
        let v4_calls = ops
            .calls
            .iter()
            .filter(|c| *c == "set_address 7 10.0.0.1/30")
            .count();
        let v6_calls = ops
            .calls
            .iter()
            .filter(|c| *c == "set_address 7 fdfe::1/126")
            .count();
        assert_eq!(v4_calls, 3, "the retry grammar re-ran the failing op");
        assert_eq!(v6_calls, 1, "the sequence continued after the retry");
        assert_eq!(pause.delays.len(), 2, "two waits between three attempts");
        assert!(
            pause
                .delays
                .iter()
                .all(|d| *d == INTERFACE_CONFIG_RETRY_DELAY)
        );
    }

    #[test]
    fn apply_retry_exhaustion_reports_typed_diagnostics() {
        // A permanently failing op exhausts the policy: the typed
        // ConfigRetryExhausted surfaces with the attempt count and the
        // last message; the later ops never run.
        let wiring = test_wiring();
        let routes = empty_routes();
        let dns: Vec<IpAddr> = vec![];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: None,
            route_metric: 25,
        });
        let mut ops = FakeOps::default();
        ops.scripted.push(("set_address".to_owned(), usize::MAX));
        let mut pause = DelayLog::default();
        let failure =
            apply_interface_config(&mut ops, &plan, 3, Duration::from_millis(10), &mut |d| {
                pause.delays.push(d)
            })
            .expect_err("the policy exhausts");
        match &failure.error {
            TunError::ConfigRetryExhausted {
                attempts,
                last_reason,
            } => {
                assert_eq!(*attempts, 3);
                assert!(last_reason.contains("set_address"), "{last_reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        // AUD-T1-01: прогресс — ДО первого адреса (отказ на самой
        // первой операции): откатывать нечего.
        assert_eq!(
            failure.progress,
            InterfaceApplyProgress::default(),
            "the failure arms carry the applied prefix"
        );
        // The exhaustion waits attempts-1 times (no wait after the last).
        assert_eq!(pause.delays.len(), 2);
        // Only the failing op ran (the v6 address never started).
        assert!(ops.calls.iter().all(|c| c.starts_with("set_address")));
    }

    #[test]
    fn zero_attempts_fails_closed_without_waiting() {
        // A misconfigured policy never runs silently (the shared
        // grammar's zero-attempts guard).
        let wiring = test_wiring();
        let routes = empty_routes();
        let dns: Vec<IpAddr> = vec![];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: None,
            route_metric: 25,
        });
        let mut ops = FakeOps::default();
        let mut pause = DelayLog::default();
        let err = apply_interface_config(&mut ops, &plan, 0, Duration::from_secs(1), &mut |d| {
            pause.delays.push(d)
        })
        .expect_err("zero attempts fails closed");
        assert!(matches!(
            err.error,
            TunError::ConfigRetryExhausted { attempts: 0, .. }
        ));
        assert!(ops.calls.is_empty());
        assert!(pause.delays.is_empty());
    }

    // ----- AUD-T1-01: отслеживаемый прогресс + откат префикса -----

    /// The failure arms carry the applied prefix: an exhaustion AFTER
    /// applied entries reports exactly how far the apply got (the
    /// composition rolls back that prefix — AUD-T1-01).
    #[test]
    fn tracked_apply_reports_the_progress_reached() {
        let wiring = test_wiring();
        let routes = test_routes();
        let dns: Vec<IpAddr> = vec![];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: Some(1400),
            route_metric: 25,
        });
        let mut ops = FakeOps::default();
        // Fail EVERY route attempt (the address phase completes).
        ops.scripted.push((
            "add_route 7 0.0.0.0/0 via 10.0.0.2 metric 25".to_owned(),
            usize::MAX,
        ));
        let failure = apply_interface_config(&mut ops, &plan, 2, Duration::ZERO, &mut |_| {})
            .expect_err("the route policy exhausts");
        // Прогресс: оба адреса применены, ноль маршрутов.
        assert_eq!(
            failure.progress,
            InterfaceApplyProgress {
                addresses_applied: 2,
                routes_applied: 0,
            }
        );
        // Откат ТОЧНО применённого префикса: адреса в обратном
        // порядке, неиспользованные записи НЕ трогаются.
        let mut rollback_ops = FakeOps::default();
        teardown_interface_config_prefix(
            &mut rollback_ops,
            &plan,
            failure.progress,
            2,
            Duration::ZERO,
            &mut |_| {},
        )
        .expect("the prefix rollback succeeds");
        assert_eq!(
            rollback_ops.calls,
            vec![
                "delete_address 7 fdfe::1/126".to_owned(),
                "delete_address 7 10.0.0.1/30".to_owned(),
            ],
            "the rollback targets exactly the applied prefix"
        );
    }

    /// A mid-route exhaustion rolls back the routes applied BEFORE the
    /// failure (in reverse) plus all addresses.
    #[test]
    fn prefix_rollback_targets_the_routes_applied_before_the_failure() {
        let wiring = test_wiring();
        let routes = test_routes();
        let dns: Vec<IpAddr> = vec![];
        let plan = build_interface_config_plan(&InterfaceConfigInput {
            if_index: 7,
            wiring: &wiring,
            routes: &routes,
            dns_servers: &dns,
            nlmtu: None,
            route_metric: 25,
        });
        let mut ops = FakeOps::default();
        // Fail only the SECOND route (v6) — the first rides through.
        ops.scripted.push((
            "add_route 7 ::/0 via fdfe::2 metric 25".to_owned(),
            usize::MAX,
        ));
        let failure = apply_interface_config(&mut ops, &plan, 2, Duration::ZERO, &mut |_| {})
            .expect_err("the second route exhausts");
        assert_eq!(
            failure.progress,
            InterfaceApplyProgress {
                addresses_applied: 2,
                routes_applied: 1,
            }
        );
        let mut rollback_ops = FakeOps::default();
        teardown_interface_config_prefix(
            &mut rollback_ops,
            &plan,
            failure.progress,
            2,
            Duration::ZERO,
            &mut |_| {},
        )
        .expect("the prefix rollback succeeds");
        assert_eq!(
            rollback_ops.calls,
            vec![
                "delete_route 7 0.0.0.0/0 via 10.0.0.2".to_owned(),
                "delete_address 7 fdfe::1/126".to_owned(),
                "delete_address 7 10.0.0.1/30".to_owned(),
            ],
            "the applied route rolls back first (reverse), the second \
             route was never applied"
        );
    }

    // -------------------------------------------------------------------------
    // The production wrapper (IphlpapiInterfaceOps): deterministic error
    // mapping through the boundary WITHOUT admin rights. Every method of
    // the boundary fails before its privileged call on the inputs below
    // (prefix re-check; interface-identifier conversion / MIB-row lookup
    // on the nonexistent index 0), so the mapping paths are dev-host safe.
    // -------------------------------------------------------------------------

    #[test]
    fn wrapper_maps_boundary_errors_deterministically() {
        // Index 0 never exists: the boundary fails at the identifier
        // conversion (address/route methods) or the MIB-row lookup
        // (NLMTU), never at the privileged configuration call. The
        // wrapper surfaces the deterministic diagnostic (Win32 code /
        // fixed string — no address content leaked, D-35).
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mut ops = IphlpapiInterfaceOps;
        for result in [
            ops.set_address(0, addr, 30),
            ops.delete_address(0, addr, 30),
            ops.add_route(0, unspecified, 0, addr, 25),
            ops.delete_route(0, unspecified, 0, addr),
            ops.set_dns(0, &[addr]),
            ops.set_nlmtu(0, 1400),
        ] {
            let err = result.expect_err("index 0 must fail before the privileged call");
            // The deterministic diagnostics carry either the fixed
            // identifier-conversion string or a Win32 code — never an
            // address value.
            assert!(
                err.contains("Win32 code") || err.contains("identifier conversion"),
                "non-deterministic diagnostic: {err}"
            );
        }
    }

    #[test]
    fn wrapper_rejects_out_of_family_prefix_before_ffi() {
        // The boundary re-checks the prefix fail-closed (defence in
        // depth): a v4 address with a v6-range prefix fails at the
        // validation — no FFI call at all, no admin rights involved.
        let mut ops = IphlpapiInterfaceOps;
        let err = ops
            .set_address(0, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 33)
            .expect_err("prefix re-check must reject /33 on v4");
        assert!(
            err.contains("prefix length out of range"),
            "unexpected diagnostic: {err}"
        );
    }
}
