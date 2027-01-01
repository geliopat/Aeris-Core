//! C.7d3: the payload pipeline — the synchronous bridge between the
//! TUN session layer and the proxy dialer (contract decisions 5-8).
//!
//! The pipeline sits between the session layer (the TCP terminator's
//! payload shelf and the UDP flow registry, fed by the forwarder pump)
//! and the proxy side: it drains the received payloads, routes each
//! flow through the injected [`RuleChain`] / [`GroupSet`], dials the
//! winning proxy through the injected [`ProxyDialer`], and writes the
//! proxy responses back through the session layer (`write_to_session`
//! for TCP, [`aeris_tun::build_udp_reply_frame`] for UDP).
//!
//! Boundaries (C.7d3 contract, C.7d4b amendments, 11-3a):
//! - The chain and the group set are INJECTED structures — assembling
//!   them from the config document is P3-E (the document exposes no
//!   compiled chains yet).
//! - The dialer is INJECTED: the trait is synchronous and the runtime
//!   slice (d4) bridges it to the async VLESS sessions; the tests use
//!   fakes (D-54 determinism).
//! - [`RouteOutcome::Direct`] rides the DIRECT leg (11-3a closes the
//!   contract decision 6): the flow leaves through the injected
//!   [`DirectDialer`](crate::direct_leg::DirectDialer) — an own
//!   outbound connection through the system stack (NEVER through the
//!   tunnel; the pre-11-3a drop counter retires — the failures ride
//!   the dedicated leg error counters, AGENTS §2 no silent drops).
//!   [`RouteOutcome::Reject`] closes the TCP session (the engine emits
//!   the owed FIN/reset) and drops UDP datagrams.
//! - Sessions cache by flow key; a read ERROR (EOF or failure) closes
//!   the local TCP session / evicts the UDP path and its cache entry
//!   (contract decision 7). C.7d4b decision 3 aligned the TCP read
//!   semantics with the UDP side: `Ok(0)` on either read means
//!   "nothing pending right now" — never a close signal.
//! - C.7d4b decision 4 — the POLL PHASE: after the forwards, every
//!   pump drains every cached entry once per step with a bounded
//!   cycle (TCP_POLL_CAP / UDP_RESPONSE_CAP — the same discipline),
//!   so a response arriving while a flow is idle no longer waits for
//!   the next forward. The UDP reply frames reverse the STORED
//!   addressing record of the path (the last forwarded datagram — the
//!   source half rides the full-cone flow key).
//! - The pump grid advances each session once per step (the
//!   synchronous discipline): the forward read per forwarded payload
//!   plus the bounded poll cycle per cached entry keep the step finite
//!   (the d4 async bridge replaces the discipline with real event
//!   loops).
//! - The frame builders own the reply grammar: the UDP reply rides
//!   [`aeris_tun::build_udp_reply_frame`] (aeris-tun d3); the TCP
//!   replies ride the session engine's outbox.
//! - 11-2c DNS integration (the `dns_pipeline` module owns the
//!   surfaces): the injectable host feed ([`DnsHostLookup`] — a
//!   fake-IP destination recovers its name into `Metadata.domain`
//!   before the route) and the dns-hijack classification
//!   ([`DnsHijackPlan`] — a hijacked destination never reaches ANY
//!   dialer — the proxy leg OR the DIRECT leg; the dedicated counters
//!   ride [`PipelineStats`]). Both stay inert without the injection
//!   (the default pipeline behavior is unchanged — the existing pins
//!   hold).
//! - стадия 4, срез 12-14-ii — RELAY seam ([`Pipeline::with_dns_relay`]):
//!   перехваченный :53 UDP-путь ОБСЛУЖИВАЕТСЯ ин-процессным резолвером
//!   (паритет `relayDnsPacket` — mihomo `sing_tun/dns.go`; объект-шов
//!   [`DnsRelaySlot`] — НЕ дженерик-расширение `Pipeline<D,X,H>`):
//!   ответ пишется обратно во фрейм обратной адресации; формы БЕЗ
//!   шва не меняются (честный дроп со счётчиками).
//! - стадия 4, срез 12-14-iii — TCP-фрейминг в pump-гриде: при
//!   установленном шве перехваченный :53 TCP-путь ОБСЛУЖИВАЕТСЯ
//!   локальной TCP DNS-сессией (паритет `RelayDnsConn` — mihomo
//!   `component/resolver/relay.go`): пер-коннект фрейминг-состояние
//!   ([`TcpFraming`] — ЕДИНСТВЕННАЯ грамматика с сокет-петлёй
//!   `serve_tcp`), ответы — длина-префикс-фреймы через сессийный
//!   реестр; форма БЕЗ шва не меняется. Границы (задокументированы):
//!   сокет-слушатель и таймауты 10с/5с — внутренняя территория
//!   транспортов (граница применения закреплена в `dns_relay`);
//!   PTR из fake-IP таблицы — паритет эталона (обслуживаются
//!   ТОЛЬКО метаданные соединения — хост-фид 11-2c).
//! - 11-3a DIRECT leg integration: the pipeline OWNS the leg caches
//!   (the direct TCP sessions / the direct UDP paths — keyed like the
//!   proxy caches) and the same pump-grid discipline (dial-on-miss,
//!   one response read per forwarded payload, the bounded poll cycle,
//!   the sweep/EOF eviction). The Kill Switch priority holds by
//!   construction: the hijack classification precedes the routing
//!   (a :53 destination never reaches the leg) and the leg dials
//!   through the system stack only (the WFP filters apply — the
//!   `direct_leg` module docs).
//! - 11-3b ZAPRET payload leg integration: `RouteOutcome::Zapret`
//!   resolves to the DIRECT-leg carry with the DPI-state attribution
//!   (the injected [`DpiPlane`] snapshot — `Active`: the ZAPRET-leg
//!   counter; `Inactive`: the CONFIGURATION:81 DIRECT fallback
//!   counter). The desync half of the ZAPRET-outbound rides the
//!   INDEPENDENT DPI packet plane (D-g15 — the `zapret_outbound`
//!   bridge owns the packet plane and the payload pipeline owns the
//!   dialer half: «the ZAPRET target dials directly, the DPI
//!   desynchronizes the connection's packets»; the payload plane
//!   carries NO desync mechanism and invents NONE). The Kill
//!   Switch/REJECT priority holds by construction: the REJECT arm
//!   and the hijack classification never hand a flow to the ZAPRET
//!   leg (the tests pin it), and the direct carry rides the system
//!   stack only (the WFP filters apply — the `direct_leg` module
//!   docs).
//! - 11-3c route-exclude-action integration (D-58): the injected
//!   [`ExcludedDirectPlan`] ([`Pipeline::with_excluded_direct`] — the
//!   composition installs it ONLY for `tun.route-exclude-action:
//!   direct`): an excluded destination rides the closed DIRECT leg
//!   BEFORE the rules (the check rides after the hijack
//!   classification — the Kill-Switch priority holds by construction;
//!   the dedicated counters attribute the exclusion cause). `drop`
//!   (the default) never passes an excluded frame this far (the
//!   forwarder drops it — the no-leak posture); `pipeline` rides the
//!   ordinary rule evaluation (the exact reference parity — the rules
//!   decide).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aeris_rips::udp_transport::{
    DequeueOutcome, UdpAddr, UdpDatagram, UdpFlowKey, UdpFlowRegistry,
};
use aeris_routing::{GroupSet, MemberHealthTable, Metadata, Network, RuleChain, SelectionContext};
use aeris_tun::{
    FrameDispatch, Ipv4Cidr, Ipv6Cidr, TcpAddr, TcpSessionKey, TcpTerminator,
    build_udp_reply_frame, cidr_contains_v4, cidr_contains_v6,
};

use crate::direct_leg::{DirectDialer, DirectTcpSession, DirectUdpSession};
use crate::dns_pipeline::{DnsHijackPlan, DnsHostLookup, NoHostLookup};
use crate::dns_relay::{DnsRelayCounters, TcpFraming, TcpFramingError};
use crate::dns_runtime::DnsRelaySlot;
use crate::process_lookup::{FindProcessMode, ProcessLookup};
use crate::sniffer_config::{SnifferCounters, SnifferSeam};
use crate::udp_support::UdpSupportIndex;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

/// The routing outcome of a flow (contract decision 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteOutcome {
    /// DIRECT built-in (11-3a — contract decision 6 CLOSED): the flow
    /// rides the DIRECT leg — an own outbound connection through the
    /// system stack via the injected
    /// [`DirectDialer`](crate::direct_leg::DirectDialer) (NEVER through
    /// the tunnel; the pre-11-3a drop counter retires — the failures
    /// ride the dedicated leg error counters, AGENTS §2 no silent
    /// drops).
    Direct,
    /// REJECT built-in: the TCP session closes (the engine emits the
    /// owed FIN/reset); UDP datagrams drop.
    Reject,
    /// ZAPRET built-in (CONFIGURATION §6, D-31/D-55): the full
    /// ZAPRET-outbound. The PACKET half rides the `zapret_outbound`
    /// bridge on the independent DPI thread (D-g15 — the desync
    /// machinery is packet-level; the payload plane carries the
    /// dialer half and invents NO mechanism). The PAYLOAD half (11-3b)
    /// rides the DIRECT leg (the dialer half: «the ZAPRET target dials
    /// directly» — the `zapret_outbound` architecture). The injected
    /// [`DpiPlane`] snapshot picks the observable attribution:
    /// `Active` → the ZAPRET-leg counters; `Inactive` → the DIRECT
    /// fallback (CONFIGURATION:81 — «ZAPRET при выключенном DPI →
    /// DIRECT»). The DPI-with/without distinction (the
    /// DIRECT-NO-ZAPRET counterpart) is the packet-plane policy —
    /// 10g-3.
    Zapret,
    /// The named proxy carries the flow (a group member name after
    /// the RECURSIVE expansion — 12-22 A1: nested groups resolve
    /// through to the node level; a selected built-in spelling maps
    /// to its outcome instead — 12-22 A2; or a plain proxy name).
    Proxy(String),
}

/// The DPI plane state snapshot (11-3b injection — D-54): whether the
/// DPI packet plane (the independent WinDivert thread, D-g15) is
/// confirmed RUNNING when the pipeline routes a ZAPRET flow.
///
/// The form is a SNAPSHOT, never a monitoring service: the pipeline
/// reads one bit at construction time (the composition maps the module
/// state via [`crate::pipeline_composition::dpi_plane_from_states`];
/// the transition source — [`crate::dpi_runtime`](crate::dpi_runtime)
/// (срез 12-10-i, событийный шов), live-потребление — стадия 4). BOTH plane
/// states ride the SAME payload leg (the DIRECT dial — the desync half
/// lives on the packet plane either way — D-g15); the state picks the
/// observable attribution only (the counters are the diagnostics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DpiPlane {
    /// The DPI module runs (`ModuleState::Running` — the capture is
    /// open): the ZAPRET-route flows ride the DIRECT leg with the
    /// ZAPRET-leg attribution; the packet plane desynchronizes the
    /// connection's packets independently (the K3 intersection report
    /// rides the composition — [`crate::zapret_alignment`]).
    Active,
    /// The DPI plane is not confirmed running (the module absent —
    /// the `zapret:` section absent; `Stopped`/`Failed`; the
    /// transient `Starting`/`Stopping`): the ZAPRET-route flows fall
    /// back to the DIRECT leg (CONFIGURATION:81 — «ZAPRET при
    /// выключенном DPI → DIRECT»). The DEFAULT reads the plane as off
    /// without the injection: the policy-aligned conservative reading
    /// (the absent section never installs the DPI module — the
    /// kill-switch precedent; both arms ride the same leg, so the
    /// conservatism is diagnostic-only — no functional leak shape).
    #[default]
    Inactive,
}

/// The excluded-direct routing plan (11-3c injection — D-58): the
/// `tun.route-exclude-address` CIDR lists the pipeline checks BEFORE
/// the rules when the resolved `tun.route-exclude-action` is `direct`.
///
/// # Shape
///
/// The plan is the minimal honest form (the [`DpiPlane`] snapshot
/// precedent): the composition installs it ONLY for the `direct`
/// action (from the wiring snapshot — [`Pipeline::with_excluded_direct`]);
/// the `drop` action never passes an excluded frame this far (the
/// forwarder drops it) and the `pipeline` action rides the ordinary
/// rule evaluation (the exact reference parity — the rules decide).
///
/// # Kill-Switch priority (ARCHITECTURE §5)
///
/// The check rides AFTER the dns-hijack classification and BEFORE the
/// rules (the 11-2c ordering holds by construction): a hijacked
/// destination never reaches the DIRECT leg this plan unlocks. The
/// leg itself rides the closed 11-3a machinery — the system-stack
/// sockets (the WFP strict/persistent filters apply; the leg never
/// resolves names — D-36/D-38).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExcludedDirectPlan {
    /// The `tun.route-exclude-address` IPv4 entries (the wiring
    /// family split already applied).
    v4: Vec<Ipv4Cidr>,
    /// The `tun.route-exclude-address` IPv6 entries.
    v6: Vec<Ipv6Cidr>,
}

impl ExcludedDirectPlan {
    /// Build the plan from the exclusion CIDR lists (the wiring
    /// snapshot carries the family-split lists — the `wiring()` cut).
    #[must_use]
    pub fn new(v4: Vec<Ipv4Cidr>, v6: Vec<Ipv6Cidr>) -> Self {
        Self { v4, v6 }
    }

    /// Whether `dst_ip` lies inside one of the exclusion prefixes (the
    /// shared house containment grammar — `aeris_tun::cidr_contains_*`).
    #[must_use]
    pub fn covers(&self, dst_ip: IpAddr) -> bool {
        match dst_ip {
            IpAddr::V4(addr) => self.v4.iter().any(|cidr| cidr_contains_v4(*cidr, addr)),
            IpAddr::V6(addr) => self.v6.iter().any(|cidr| cidr_contains_v6(*cidr, addr)),
        }
    }
}

/// The read buffer of one TCP pump step (the pump-grid discipline).
const TCP_READ_BUF: usize = 64 * 1024;
/// The response-read bound per UDP drain cycle per pump step (the
/// post-send drain AND the poll phase — keeps the synchronous step
/// finite; the d4 event loops replace it).
const UDP_RESPONSE_CAP: usize = 64;
/// The poll-drain bound per TCP session per pump step (C.7d4b
/// decision 4): mirrors `UDP_RESPONSE_CAP` — the same cap discipline
/// keeps the synchronous step finite.
const TCP_POLL_CAP: usize = 64;

fn tcp_addr_to_ip(addr: &TcpAddr) -> IpAddr {
    match addr {
        TcpAddr::V4(bytes) => IpAddr::V4(Ipv4Addr::from(*bytes)),
        TcpAddr::V6(bytes) => IpAddr::V6(Ipv6Addr::from(*bytes)),
    }
}

fn udp_addr_to_ip(addr: &UdpAddr) -> IpAddr {
    match addr {
        UdpAddr::V4(bytes) => IpAddr::V4(Ipv4Addr::from(*bytes)),
        UdpAddr::V6(bytes) => IpAddr::V6(Ipv6Addr::from(*bytes)),
    }
}

/// Build the routing metadata of a TCP session key (the directed
/// flow: src = the local side, dst = the remote side).
#[must_use]
pub fn tcp_frame_meta(key: &TcpSessionKey) -> Metadata {
    Metadata::new()
        .with_network(Network::Tcp)
        .with_src_ip(tcp_addr_to_ip(&key.src))
        // 12-26 (D1): the source port rides the metadata — the
        // process-lookup key material (reference FindProcessName).
        .with_src_port(key.src_port)
        .with_dst_ip(tcp_addr_to_ip(&key.dst))
        .with_dst_port(key.dst_port)
}

/// Build the routing metadata of a UDP datagram (the full-cone flow:
/// the key is source-only, the destination rides per-packet).
#[must_use]
pub fn udp_frame_meta(dg: &UdpDatagram) -> Metadata {
    Metadata::new()
        .with_network(Network::Udp)
        .with_src_ip(udp_addr_to_ip(&dg.src))
        // 12-26 (D1): the source port rides the metadata (the
        // process-lookup key material — the TCP mirror).
        .with_src_port(dg.src_port)
        .with_dst_ip(udp_addr_to_ip(&dg.dst))
        .with_dst_port(dg.dst_port)
}

/// Resolve the first-match decision of the chain into a route outcome
/// (contract decision 6). The built-in spellings map directly; any
/// other target expands through the group set when the name is a
/// group (the member selection rides the injected health table), else
/// it is a plain proxy name. `None` from the chain (no rule matched)
/// falls through as [`RouteOutcome::Direct`] (the DIRECT leg rides it
/// — 11-3a) — the document-level fallback (the MATCH default) lands
/// with the P3-E assembly.
///
/// The expansion is RECURSIVE (срез 12-22, находки A1/A2 паритета
/// 30.12): a selected member may itself be a group (the reference
/// mihomo resolves the selection chain through the adapter tree —
/// a nested select inside a select is the norm, every FlClashX
/// `include-all` profile is nested) or a reserved built-in spelling
/// (A2 — the member resolution maps DIRECT/REJECT/REJECT-DROP/
/// ZAPRET/DIRECT-NO-ZAPRET exactly like the rule-TARGET arm). The
/// membership cycle fails CLOSED ([`RouteOutcome::Reject`] — the
/// reference rejects cycles at load time; the runtime guard keeps
/// the pump deterministic instead of recursing forever).
pub fn route_target(
    chain: &RuleChain,
    groups: &mut GroupSet,
    health: &MemberHealthTable,
    now_ms: u64,
    md: &mut Metadata,
) -> RouteOutcome {
    // 12-45 P8: форма БЕЗ UDP-гейта — инертный индекс (все имена
    // разрешены; поведение среза 12-44 и раньше). Гейтованный путь —
    // [`route_target_with`] (прямой путь пайплайна); DNS-путь
    // эндпоинт-роутера консумирует инертную форму сознательно
    // (граница «DNS собственный lifecycle» — AGENTS §2, консумпция —
    // кандидат отдельного трека).
    route_target_with(chain, groups, health, now_ms, md, &UdpSupportIndex::new())
}

/// [`route_target`] с UDP-гейтом приёмника (срез 12-45 P8 — паритет
/// mihomo `tunnel.go:691-694`: `UDP && !SupportUDP()` → правило
/// ПРОПУСКАЕТСЯ, разбор ПРОДОЛЖАЕТСЯ СЛЕДУЮЩИМ — НЕ отказ).
///
/// Builtin-спеллинги проверяются ДО индекса (карта ROUTE-02
/// приоритетна — [`is_reserved_spelling`]): эталонные DIRECT/REJECT-
/// адаптеры несут `UDP: true`, пропуск для них недостижим.
/// Не-UDP-поток разрешает КАЖДУЮ цель (гейт — только UDP-ветки).
pub fn route_target_with(
    chain: &RuleChain,
    groups: &mut GroupSet,
    health: &MemberHealthTable,
    now_ms: u64,
    md: &mut Metadata,
    udp_support: &UdpSupportIndex,
) -> RouteOutcome {
    // Снимок сети ДО матча: замыкание приёмника НЕ захватывает `md`
    // (его мутабельно консумирует `first_match_with_accept`).
    let is_udp = md.network() == Some(Network::Udp);
    let Some(decision) = chain.first_match_with_accept(md, None, &|target| {
        !is_udp || is_reserved_spelling(target) || udp_support.supports(target)
    }) else {
        return RouteOutcome::Direct;
    };
    let mut visited = Vec::new();
    // 12-43b P11 (паритет mihomo `loadbalance.go:199/:227`
    // `keyOf(metadata)`): метаданные маршрута ЕДУТ в контекст выборки
    // каждого уровня — пустой `SelectionContext` хешировал `""`
    // (константа) и все потоки липли к ОДНОМУ участнику.
    resolve_route_target_inner(
        groups,
        health,
        now_ms,
        decision.target,
        &mut visited,
        Some(md),
    )
}

/// The named-target resolution core (срез 12-38b, D13 — public
/// surface): resolves ONE routing name (a `#Группа` fragment target)
/// through the same expansion the rule-target arm rides — reserved
/// spellings first, membership-cycle fail-closed, group selection per
/// level. The DNS endpoint router (`aeris-core::dns_endpoint_router`)
/// consumes it for the grouped-endpoint dial path.
pub fn resolve_route_target(
    groups: &mut GroupSet,
    health: &MemberHealthTable,
    now_ms: u64,
    target: &str,
) -> RouteOutcome {
    let mut visited = Vec::new();
    // 12-43b P11: именованный путь (DNS-эндпоинт-роутер) — без
    // метаданных соединения: контекст выборки остаётся пустым
    // (решение владельца 31.12: `None` для этого пути).
    resolve_route_target_inner(groups, health, now_ms, target, &mut visited, None)
}

/// The reserved-spelling membership check (срез 12-38b, D13): the DNS
/// endpoint router distinguishes a KNOWN adapter name (group / proxy /
/// reserved spelling — parity the reference `Proxies()` lookup) from
/// an interface name; the reserved spellings are known (the reference
/// registers DIRECT/REJECT/ZAPRET as built-in adapters).
pub fn is_reserved_spelling(name: &str) -> bool {
    builtin_outcome(name).is_some()
}

/// The reserved-spelling map (CONFIGURATION §6, D-31; the ROUTE-02
/// fail-closed fix): ZAPRET is a full outbound; DIRECT-NO-ZAPRET is
/// DIRECT WITHOUT DPI (the packet-plane distinction — 10g-3). The
/// spellings are reserved — a proxy literally named "ZAPRET" is no
/// longer dialable — so BOTH the rule-target arm and the selected
/// MEMBER resolution (12-22 A2) ride this one map, and the map wins
/// EVEN over a group/proxy named the same.
fn builtin_outcome(name: &str) -> Option<RouteOutcome> {
    match name {
        "DIRECT" => Some(RouteOutcome::Direct),
        "REJECT" | "REJECT-DROP" => Some(RouteOutcome::Reject),
        "ZAPRET" => Some(RouteOutcome::Zapret),
        "DIRECT-NO-ZAPRET" => Some(RouteOutcome::Direct),
        _ => None,
    }
}

/// The recursive resolution core (срез 12-22, A1/A2). `visited` is
/// the CURRENT PATH of group names (push on descent, pop on return):
/// a repeat means a membership cycle → fail closed with
/// [`RouteOutcome::Reject`]. The selection itself is unchanged — the
/// same [`Group::select`] contract per level (the health table and
/// the `now_ms` context ride every level; `touch=true` because the
/// resolution serves a real dial).
fn resolve_route_target_inner(
    groups: &mut GroupSet,
    health: &MemberHealthTable,
    now_ms: u64,
    target: &str,
    visited: &mut Vec<String>,
    md: Option<&Metadata>,
) -> RouteOutcome {
    // The reserved spellings precede every expansion (ROUTE-02).
    if let Some(outcome) = builtin_outcome(target) {
        return outcome;
    }
    if visited.iter().any(|seen| seen == target) {
        // The membership cycle fails CLOSED (a deterministic Reject
        // beats an unbounded recursion; the reference surfaces the
        // cycle at load time — the structural gate owns that half).
        return RouteOutcome::Reject;
    }
    if groups.get(target).is_none() {
        // Not a group: a plain proxy name.
        return RouteOutcome::Proxy(target.to_owned());
    }
    visited.push(target.to_owned());
    // The existence check above holds the same set immutable (no
    // concurrent mutation path between the two calls).
    let selected = {
        let group = groups
            .get_mut(target)
            .expect("the existence check holds the same set");
        // 12-43b P11: контекст выборки несёт метаданные маршрута
        // (рекурсия — тот же контекст на каждом уровне).
        let ctx = selection_context(now_ms, md);
        group.select(health, &ctx, true).name
    };
    let outcome = resolve_route_target_inner(groups, health, now_ms, &selected, visited, md);
    visited.pop();
    outcome
}

/// The selection context of one resolution level (12-43b P11 —
/// паритет mihomo `loadbalance.go:199/:227` `keyOf(metadata)` /
/// `getKeyWithSrcAndDst`): the routing metadata rides the context —
/// `Host` (домен или IP-литерал), `SrcIP`, `DstIP`. `None` — путь без
/// метаданных соединения (именованный DNS-эндпоинт-резолв): контекст
/// остаётся пустым (ключ выборки — дефолт-форма).
fn selection_context<'a>(now_ms: u64, md: Option<&'a Metadata>) -> SelectionContext<'a> {
    let mut ctx = SelectionContext::new(now_ms);
    if let Some(md) = md {
        if let Some(host) = md.domain() {
            ctx = ctx.with_host(host);
        }
        if let Some(ip) = md.src_ip() {
            ctx = ctx.with_src_ip(ip);
        }
        if let Some(ip) = md.dst_ip() {
            ctx = ctx.with_dst_ip(ip);
        }
    }
    ctx
}

/// A dialled TCP proxy session (the injectable dialer's product).
pub trait TcpProxySession {
    /// Write payload bytes toward the remote side through the proxy.
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Read response bytes from the remote side; `Ok(0)` signals
    /// nothing pending right now (the session stays cached — C.7d4b
    /// decision 3 aligned this with the UDP side), `Err` signals the
    /// path closed (EOF or failure — the local session closes and the
    /// cache entry evicts).
    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

/// A dialled UDP proxy path.
pub trait UdpProxySession {
    /// Send one datagram toward the remote side through the proxy.
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Read one response datagram; `Ok(0)` signals nothing pending,
    /// `Err` signals the path closed (the cache entry evicts).
    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

/// The dial target of a proxy leg (AUD-T2-01 — паритет
/// `preHandleMetadata` @ tunnel.go:296-315 + `Metadata.String()` @
/// constant/metadata.go:306-309): a CONFIRMED fake-IP destination
/// (host-feed hit — the fake-ip table) rides the recovered DOMAIN —
/// the reference clears DstIP and the node dials by name (ATYP
/// domain, удалённое разрешение; `198.18.0.2` никогда не становится
/// конечной целью на прокси-ноге); every other destination rides
/// its literal address (форма прежняя — WG-привязка резолвит домен
/// ДО диала, D-73 срез 2в).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyDialTarget {
    /// Literal address (адрес датаграммы / резолв WG-привязки).
    Ip(IpAddr),
    /// Domain name (подтверждённый фейковый IP — имя хост-фида).
    Domain(String),
}

impl ProxyDialTarget {
    /// The host string for the node `TargetSpec` (IP-литерал —
    /// round-trip `to_string`; домен — как есть; `TargetSpec.host`
    /// принимает обе формы — док типа в aeris-connect).
    #[must_use]
    pub fn target_host(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Domain(name) => name.clone(),
        }
    }
}

/// The injectable dialer boundary (contract decision 5): the runtime
/// slice (d4) implements it over the async VLESS sessions; the tests
/// use fakes.
pub trait ProxyDialer {
    /// The dialled TCP session product.
    type Tcp: TcpProxySession;
    /// The dialled UDP path product.
    type Udp: UdpProxySession;
    /// Dial the named proxy for the destination (fail-closed on any
    /// error — the payload drops with a counter). `target` — цель
    /// потока (AUD-T2-01): IP-литерал ИЛИ домен подтверждённого
    /// фейкового IP (нога диалится по имени — удалённое разрешение);
    /// IP-ONLY ноги (WG-туннель) на доменную цель отказывают честно.
    fn dial_tcp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<Self::Tcp>;
    /// Dial the named proxy UDP path (цель — [`ProxyDialer::dial_tcp`]).
    fn dial_udp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<Self::Udp>;
}

/// The TCP carry seam (срез 12-48B — V6): the CLIENT-side payload
/// source and response sink of the TCP pump, abstracted from the
/// session layer so the same routing/caching discipline serves both
/// stacks:
/// - the RIPS path — [`TcpTerminator`] (the user-space engine: frames
///   in, out-segments out);
/// - the System path (12-48C) — the accepted kernel sessions of the
///   header relay (sing-tun `stack_system.go` parity: the host kernel
///   runs the client-facing TCP session; the pipeline carries the
///   byte stream of the accepted socket).
///
/// The names ride the `carry_` prefix deliberately: the terminator's
/// inherent methods share the plain names, and the seam must never
/// resolve to itself by accident (method resolution keeps inherent
/// methods first — the distinct spelling removes the ambiguity for
/// the reader).
pub trait TcpCarry {
    /// Drain the pending client payloads (the terminator: the engine
    /// shelf; the System carry: the non-blocking accepted-socket
    /// reads). `Ok(0)`-style "nothing pending" simply yields no
    /// entries (C.7d4b decision 3 semantics).
    fn carry_drain_payloads(&mut self, now_ns: u64, out: &mut Vec<(TcpSessionKey, Vec<u8>)>);
    /// Flush the carry-internal reply obligations (the terminator:
    /// the read ACKs precede the proxy responses on the wire; the
    /// System carry: nothing — the kernel owns the segment
    /// generation).
    fn carry_flush_replies(&mut self, replies: &mut Vec<Vec<u8>>);
    /// Write response bytes toward the client session; `false` means
    /// the session is gone (the honest drop — AGENTS §2 counters
    /// attribute at the call sites).
    fn carry_write_to_session(
        &mut self,
        key: &TcpSessionKey,
        buf: &[u8],
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> bool;
    /// Close the client session (the terminator: the engine emits the
    /// owed FIN/reset; the System carry: the socket shutdown).
    fn carry_close_session(&mut self, key: &TcpSessionKey, now_ns: u64, replies: &mut Vec<Vec<u8>>);
}

impl TcpCarry for TcpTerminator {
    fn carry_drain_payloads(&mut self, now_ns: u64, out: &mut Vec<(TcpSessionKey, Vec<u8>)>) {
        // The inherent `drain_payloads` (the engine shelf) — inherent
        // methods resolve first, no recursion.
        self.drain_payloads(now_ns, out);
    }

    fn carry_flush_replies(&mut self, replies: &mut Vec<Vec<u8>>) {
        FrameDispatch::drain_replies(self, replies);
    }

    fn carry_write_to_session(
        &mut self,
        key: &TcpSessionKey,
        buf: &[u8],
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> bool {
        self.registry_mut()
            .write_to_session(key, buf, now_ns, replies)
    }

    fn carry_close_session(
        &mut self,
        key: &TcpSessionKey,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        self.registry_mut().close_session(key, now_ns, replies);
    }
}

/// Cumulative pipeline diagnostics (every drop rides a counter —
/// contract decision 6 + AGENTS §2 no silent drops; the DIRECT leg
/// counters landed with 11-3a — the pre-11-3a drop counters retired
/// with the drop behaviour itself).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipelineStats {
    /// TCP payloads routed through the bridge.
    pub tcp_payloads_routed: u64,
    /// TCP payloads relayed through the DIRECT leg (11-3a: the own
    /// outbound connection carried the flow through the system stack;
    /// the failures ride the dedicated leg error counters below).
    pub tcp_direct_relayed: u64,
    /// TCP direct-leg dial failures (the payload drops — AGENTS §2).
    pub tcp_direct_dial_errors: u64,
    /// TCP direct-leg DNS-резолв отказал при АКТИВНОМ шве
    /// (срез 12-43d DNS-1 — паритет `DirectHostResolver`): payload
    /// дропается fail-closed (тихого фолбэка на адрес датаграммы
    /// НЕТ — [`DirectTargetResolver`]-контракт).
    pub tcp_direct_dns_errors: u64,
    /// TCP direct-leg write failures (the session closes).
    pub tcp_direct_write_errors: u64,
    /// TCP direct-leg read failures (the session closes).
    pub tcp_direct_read_errors: u64,
    /// TCP direct-leg sessions evicted (EOF/error/sweep).
    pub tcp_direct_sessions_closed: u64,
    /// TCP sessions closed by a REJECT decision.
    pub tcp_reject_closes: u64,
    /// TCP payloads on a ZAPRET route that rode the DIRECT leg with
    /// the DPI plane ACTIVE (11-3b — the dialer half of the
    /// ZAPRET-outbound; the desync half rides the independent packet
    /// plane, D-g15 — the counters attribute the routing cause, the
    /// leg volumes ride the relay counters above).
    pub tcp_zapret_leg_relayed: u64,
    /// TCP payloads on a ZAPRET route that fell back to the DIRECT leg
    /// because the DPI plane is INACTIVE (11-3b — CONFIGURATION:81:
    /// «ZAPRET при выключенном DPI → DIRECT»).
    pub tcp_zapret_dpi_off_direct: u64,
    /// TCP payloads on an EXCLUDED destination that rode the DIRECT
    /// leg (11-3c — `tun.route-exclude-action: direct`, D-58: the
    /// exclusion check precedes the rules, so the flow attributes to
    /// the exclusion cause; the leg volumes ride the relay counters
    /// above — the zapret-counter precedent).
    pub tcp_excluded_direct_relayed: u64,
    /// TCP payloads classified as dns-hijack (11-2c) WITHOUT the
    /// relay seam: the flow never reaches ANY dialer — the local
    /// session closes with this counter (стадия 4, срез 12-14-iii:
    /// WITH the seam the hijacked :53 TCP path is SERVED — локальная
    /// TCP DNS-сессия; объёмы — на
    /// [`PipelineStats::tcp_dns_relayed`] и friends; AGENTS §2 no
    /// silent drops).
    pub tcp_dns_hijack_drops: u64,
    /// TCP-сообщения перехваченного :53-пути, ОБСЛУЖЕННЫЕ реле-швом
    /// (стадия 4, срез 12-14-iii — паритет `RelayDnsConn`: ответ
    /// записан длина-префикс-фреймом через сессийный реестр;
    /// машинные счётчики реле — [`Pipeline::dns_relay_counters`]).
    pub tcp_dns_relayed: u64,
    /// TCP-сообщения перехваченного :53-пути, которые НЕ доехали до
    /// клиента: машина ЧЕСТНО дропнула (unparseable/oversized —
    /// машинные счётчики атрибутируют) ИЛИ сессия снята между
    /// приёмом и записью (гонка со sweep — честный дроп,
    /// [`TcpSessionRegistry::write_to_session`] вернул `false`).
    pub tcp_dns_relay_dropped: u64,
    /// TCP DNS-сессии, закрытые за длина-префикс сверх
    /// [`aeris_core::dns_relay::SAFE_DNS_PACKET_SIZE`] (паритет
    /// `break` — mihomo `RelayDnsConn:45-47`).
    pub tcp_dns_frame_oversized: u64,
    /// TCP proxy sessions dialled and cached.
    pub tcp_sessions_opened: u64,
    /// TCP proxy sessions evicted (EOF/error).
    pub tcp_sessions_closed: u64,
    /// TCP dial failures (the payload drops).
    pub tcp_dial_errors: u64,
    /// TCP-резолв WG-цели отказал при АКТИВНОЙ привязке WG-ноги
    /// (D-73 срез 2в — паритет `DialContext` @ wireguard.go:817-841):
    /// нога привязана (гейт ON + непустой `dns`), домен в metadata —
    /// резолв нодным резолвером привязки ПЕРЕД диалом прокси-ноги;
    /// провал — payload дропается fail-closed (тихого фолбэка на
    /// адрес датаграммы НЕТ — дисциплина
    /// [`WgTargetResolver`](crate::wg_dns_binding::WgTargetResolver),
    /// зеркало счётчика DNS-1
    /// [`PipelineStats::tcp_direct_dns_errors`]).
    pub tcp_wg_dns_errors: u64,
    /// TCP proxy write failures (the session closes).
    pub tcp_write_errors: u64,
    /// TCP proxy read failures (the session closes).
    pub tcp_read_errors: u64,
    /// TCP responses written into the session layer (the proxy leg OR
    /// the DIRECT leg — the leg-agnostic write-back counter; the leg
    /// volumes ride the relay counters above).
    pub tcp_responses_written: u64,
    /// TCP poll-phase reads stopped by the per-step cap (C.7d4b
    /// decision 4).
    pub tcp_poll_cap_hits: u64,
    /// UDP datagrams routed through the bridge.
    pub udp_datagrams_routed: u64,
    /// UDP datagrams relayed through the DIRECT leg (11-3a: the
    /// stateless relay carried the datagram; the reply frames ride
    /// the leg-agnostic build counter below).
    pub udp_direct_relayed: u64,
    /// UDP direct-leg dial failures (the datagram drops — AGENTS §2).
    pub udp_direct_dial_errors: u64,
    /// UDP direct-leg DNS-резолв отказал при АКТИВНОМ шве (срез
    /// 12-43d DNS-1 — TCP-зеркало
    /// [`PipelineStats::tcp_direct_dns_errors`]).
    pub udp_direct_dns_errors: u64,
    /// UDP direct-leg send failures (the path closes).
    pub udp_direct_send_errors: u64,
    /// UDP direct-leg response read failures (the path closes).
    pub udp_direct_recv_errors: u64,
    /// UDP direct-leg paths evicted (EOF/error).
    pub udp_direct_sessions_closed: u64,
    /// UDP datagrams dropped as REJECT.
    pub udp_reject_drops: u64,
    /// UDP datagrams on a ZAPRET route that rode the DIRECT leg with
    /// the DPI plane ACTIVE (11-3b — the UDP mirror of
    /// [`PipelineStats::tcp_zapret_leg_relayed`]).
    pub udp_zapret_leg_relayed: u64,
    /// UDP datagrams on a ZAPRET route that fell back to the DIRECT
    /// leg because the DPI plane is INACTIVE (11-3b — CONFIGURATION:81
    /// mirror of [`PipelineStats::tcp_zapret_dpi_off_direct`]).
    pub udp_zapret_dpi_off_direct: u64,
    /// UDP datagrams on an EXCLUDED destination that rode the DIRECT
    /// leg (11-3c — mirror of
    /// [`PipelineStats::tcp_excluded_direct_relayed`]).
    pub udp_excluded_direct_relayed: u64,
    /// UDP datagrams classified as dns-hijack (11-2c) WITHOUT the
    /// relay seam: the datagram never reaches ANY dialer — it drops
    /// with this counter (стадия 4, срез 12-14-ii: WITH the seam the
    /// hijacked :53 path is SERVED — the volumes ride
    /// [`PipelineStats::udp_dns_relayed`] и friends; AGENTS §2 no
    /// silent drops).
    pub udp_dns_hijack_drops: u64,
    /// UDP datagrams on a hijacked :53 destination SERVED by the
    /// relay seam (стадия 4, срез 12-14-ii — паритет `relayDnsPacket`:
    /// ин-процессный резолвер ответил, ответ записан во фрейм
    /// обратной адресации; машинные счётчики реле —
    /// [`Pipeline::dns_relay_counters`]).
    pub udp_dns_relayed: u64,
    /// UDP hijack :53 answers the frame grammar refused (u16 length
    /// bounds — честно: даттограмма дропается, причина видна).
    pub udp_dns_relay_frame_failures: u64,
    /// UDP hijack :53 datagrams the relay machine dropped honestly
    /// (unparseable/oversized — машинные счётчики атрибутируют;
    /// даттограмма дропается — AGENTS §2).
    pub udp_dns_relay_dropped: u64,
    /// UDP proxy paths dialled and cached.
    pub udp_sessions_opened: u64,
    /// UDP proxy paths evicted (EOF/error).
    pub udp_sessions_closed: u64,
    /// UDP dial failures (the datagram drops).
    pub udp_dial_errors: u64,
    /// UDP-резолв WG-цели отказал при АКТИВНОЙ привязке WG-ноги
    /// (D-73 срез 2в — TCP-зеркало
    /// [`PipelineStats::tcp_wg_dns_errors`]; паритет `ResolveUDP` @
    /// wireguard.go:862-875): привязанная нога, домен в metadata —
    /// резолв ПЕРЕД диалом; провал — даттограмма дропается
    /// fail-closed (AGENTS §2 — no silent drops).
    pub udp_wg_dns_errors: u64,
    /// UDP proxy send failures (the path closes).
    pub udp_send_errors: u64,
    /// UDP response read failures (the path closes).
    pub udp_recv_errors: u64,
    /// UDP response frames built for the write-back (the proxy leg OR
    /// the DIRECT leg — the leg-agnostic build counter; the leg volume
    /// rides the relay counter above).
    pub udp_responses_built: u64,
    /// UDP response frames the reply builder refused (u16 length
    /// overflow — the v4 total length refuses earlier than the UDP
    /// field; the response datagram is lost with the counter).
    pub udp_responses_refused: u64,
    /// UDP response reads stopped by the per-step cap (the post-send
    /// drain AND the poll phase — C.7d4b decision 4).
    pub udp_response_cap_hits: u64,
    /// LIVE-снимки провайдера, применённые в живой сессии (12-12-i —
    /// аддитивное поле, d4a-контракт цел: коалесцирующий свап
    /// маршрутизации на tick-гриде; накопительно).
    pub seam_swaps: u64,
    /// DpiPlane-переходы, применённые в живой сессии (12-12-i —
    /// аддитивное поле: событийный ресинк плоскости; накопительно).
    pub seam_plane_swaps: u64,
    /// Домены, ВСРЫНУТЫЕ в metadata сниффер-швом (12-16-ii — честная
    /// атрибуция: TCP SNI/Host + QUIC SNI; пер-протокольная разбивка
    /// и гейт-пропуски — счётчики шва
    /// [`SnifferCounters`](crate::sniffer_config::SnifferCounters),
    /// [`Pipeline::sniffer_counters`]).
    pub sniffer_domains_applied: u64,
    /// Process-identity lookups that RESOLVED an identity (12-26, D1 —
    /// честная атрибуция шва [`ProcessLookup`]: накопительно; промахи
    /// — [`PipelineStats::process_lookup_misses`]).
    pub process_lookup_hits: u64,
    /// Process-identity lookups that found NOTHING (12-26, D1: нет
    /// сокета-владельца / отказ доступа — процесс-правила этого потока
    /// не сработают; накопительно).
    pub process_lookup_misses: u64,
}

/// The live-seams consumption report (12-12-i — честная атрибуция:
/// знамёна про ЭТОТ проход, счётчики накопительные; скрытых применений
/// нет, AGENTS §2). Потребитель — [`Pipeline::consume_runtime_seams`]
/// (tick-грид `tun_runtime`); оркестрация —
/// [`crate::worker_session`](crate::worker_session) (прежнее имя
/// формы `WorkerSessionReport` — 12-11).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeSeamReport {
    /// Снимок применён в этом проходе (свап цепь/группы).
    pub snapshot_swapped: bool,
    /// Плоскость применена в этом проходе (изменение DpiPlane).
    pub plane_swapped: bool,
    /// Сколько снимков drained в этом проходе (коалесинг: N → 1 свап).
    pub snapshots_drained: usize,
    /// Накопительные свапы снимков.
    pub total_swaps: u64,
    /// Накопительные свапы плоскости.
    pub total_plane_swaps: u64,
}

/// The destination half of the addressing record of one cached UDP
/// path (C.7d4b decision 4). The source half rides the full-cone flow
/// key (`UdpFlowKey` is source-only).
#[derive(Clone, Copy)]
struct UdpDest {
    /// The destination address of the last forwarded datagram.
    dst: UdpAddr,
    /// The destination port of the last forwarded datagram.
    dst_port: u16,
}

/// One cached UDP proxy path (C.7d4b decision 4): the session plus
/// the destination addressing of the datagram it last forwarded. The
/// poll phase reads responses without a datagram in hand and reverses
/// the stored record into the reply frame — the same reversal the
/// post-send drain performs with the in-hand datagram.
struct UdpPath<S> {
    /// The dialled proxy path.
    session: S,
    /// The addressing record of the LAST forwarded datagram (the poll
    /// phase replies through it; C.7d4b decision 6 keeps the d3
    /// first-destination binding — the record tracks the last
    /// datagram, not the bound destination).
    last_dest: UdpDest,
}

/// The synchronous payload pipeline (contract decisions 5-8).
///
/// C.7d4 ownership change (documented API deviation d3→d4): the
/// pipeline OWNS the routing structures (chain, groups) and NO
/// LONGER borrows the session layer — the runtime loop borrows the
/// terminator/registry per phase (the sequential borrows resolve the
/// Forwarder-registry ownership conflict; journal FACT D4-1). The
/// session caches live here and survive across loop iterations.
///
/// 11-2c: the third generic parameter `H` is the injectable DNS host
/// feed ([`DnsHostLookup`] — the fake-IP destination recovers its
/// name before the route); the default [`NoHostLookup`] answers
/// `None`, so `Pipeline<D, X>` (the two-parameter spelling the
/// runtime uses) keeps the pre-11-2c behavior exactly.
///
/// 11-3a: the second generic parameter `X` is the injectable DIRECT
/// leg dialer ([`DirectDialer`](crate::direct_leg::DirectDialer)) —
/// REQUIRED at construction (the contract decision 6 closes: every
/// pipeline dials DIRECT flows through the system stack; there is no
/// drop-fallback shape — the pre-11-3a default would hide the leg).
/// The leg caches live here (keyed like the proxy caches) and ride
/// the same pump-grid discipline.
pub struct Pipeline<D: ProxyDialer, X: DirectDialer, H: DnsHostLookup = NoHostLookup> {
    chain: RuleChain,
    groups: GroupSet,
    health: MemberHealthTable,
    dialer: D,
    /// The DIRECT leg dialer (11-3a): the own outbound connections
    /// through the system stack (NEVER through the tunnel).
    direct: X,
    /// The TCP proxy session cache (contract decision 7): keyed by the
    /// directed flow key.
    tcp_sessions: HashMap<TcpSessionKey, D::Tcp>,
    /// The DIRECT TCP session cache (11-3a): keyed by the directed
    /// flow key — the own connections of the direct leg (the same
    /// eviction discipline: the sweep keys feed BOTH caches).
    direct_tcp_sessions: HashMap<TcpSessionKey, X::Tcp>,
    /// The UDP proxy path cache: keyed by the full-cone flow key; the
    /// entries carry the stored addressing record (C.7d4b decision
    /// 4 — the poll phase replies without a datagram in hand).
    udp_sessions: HashMap<UdpFlowKey, UdpPath<D::Udp>>,
    /// The DIRECT UDP path cache (11-3a): keyed by the full-cone flow
    /// key; the entries carry the stored addressing record (the poll
    /// phase mirror of the proxy side).
    direct_udp_sessions: HashMap<UdpFlowKey, UdpPath<X::Udp>>,
    stats: PipelineStats,
    /// The DNS host feed (11-2c injection): recovers the original
    /// name of a fake-IP destination; the default answers `None`
    /// (the behavior without the injection is unchanged).
    host_lookup: H,
    /// The dns-hijack classification plan (11-2c): empty = inert (the
    /// composition builds it from `tun.dns-hijack` via
    /// [`crate::dns_pipeline::parse_dns_hijack`]).
    hijack: DnsHijackPlan,
    /// The relay seam (стадия 4, срез 12-14-ii): перехваченный :53-путь
    /// UDP ОБСЛУЖИВАЕТСЯ ин-процессным резолвером (паритет
    /// `relayDnsPacket` — mihomo `sing_tun/dns.go`); `None` — шов не
    /// инъецирован, форма честно дропает со счётчиками
    /// ([`PipelineStats::udp_dns_hijack_drops`]). Слот — ОБЩИЙ
    /// владелец резолвера ([`DnsRelaySlot`]): хост-фид и реле читают
    /// одну таблицу fake-IP.
    dns_relay: Option<DnsRelaySlot>,
    /// Пер-коннект фрейминг-состояние локальных TCP DNS-сессий
    /// (стадия 4, срез 12-14-iii): ключ — направленный квадрепл
    /// сессии; значение — грамматика длина-префикса
    /// ([`TcpFraming`] — ЕДИНСТВЕННЫЙ источник грамматики с сокет-
    /// петлёй `serve_tcp`). Lifecycle: запись при первом payload
    /// перехваченного :53-пути; удаление — при закрытии сессии
    /// ([`Pipeline::close_tcp_session`]) и при sweep-вытеснении
    /// ([`Pipeline::evict_tcp_sessions`] — дисциплина C.7d4:
    /// «swept session never leaves a stale cache entry»).
    dns_tcp_framing: HashMap<TcpSessionKey, TcpFraming>,
    /// The DPI plane state snapshot (11-3b injection — D-54): the
    /// ZAPRET-leg attribution gate ([`DpiPlane`]). The default reads
    /// the plane as INACTIVE (CONFIGURATION:81 — without the injection
    /// the pipeline cannot confirm a running DPI plane); the
    /// composition maps the module state via
    /// [`crate::pipeline_composition::dpi_plane_from_states`]; the
    /// live transitions ride [`Pipeline::set_dpi_plane`] (12-11 —
    /// событийный наблюдатель `dpi_runtime`).
    dpi_plane: DpiPlane,
    /// The excluded-direct plan (11-3c injection — D-58): empty (the
    /// default) = inert — the `drop`/`pipeline` actions install
    /// nothing and the pipeline behavior is unchanged; the
    /// composition installs the plan ONLY for the `direct` action.
    excluded_direct: ExcludedDirectPlan,
    /// The provider-snapshot consumer seam (12-12-i — срез стадии 4):
    /// приёмник канала снимков провайдер-потока (шов 12-9a). `None` —
    /// источник отсутствует честно (публикации остаются внутри
    /// владельца). Потребление — [`Pipeline::consume_runtime_seams`]
    /// на tick-гриде живого лупа (`tun_runtime`): коалесцирующий
    /// свап [`Pipeline::swap_routing`].
    runtime_rx: Option<std::sync::mpsc::Receiver<Arc<crate::provider_runtime::BoundRouting>>>,
    /// The DpiPlane consumer cell (12-12-i): разделяемая ячейка
    /// коалесинга — наблюдатель [`DpiPlaneObserver`]
    /// (`dpi_runtime`, шов 12-10-i) пишет ПОСЛЕДНЕЕ значение,
    /// [`Pipeline::consume_runtime_seams`] забирает и применяет при
    /// ИЗМЕНЕНИИ (`set_dpi_plane`). `None` — шов не подключён.
    plane_cell: Option<Arc<Mutex<Option<DpiPlane>>>>,
    /// The DNS endpoint-router swap hook (срез 12-38b, D13): the
    /// provider-snapshot coalescing swaps the pipeline routing AND
    /// the DNS router surface together (горячее применение без
    /// разрыва — паритет [`Pipeline::swap_routing`]); `None` — шов
    /// не подключён (DNS-роутер живёт на исходной поверхности).
    dns_router_hook: Option<Arc<dyn Fn(RuleChain, GroupSet) + Send + Sync>>,
    /// The sniffer inspection seam (стадия 4, срез 12-16-ii):
    /// инспекция пэйлоадов ДО маршрутизации — TLS SNI / HTTP Host
    /// (TCP-накопление) и QUIC клиентский Initial (UDP); обнаруженный
    /// домен перезаливает metadata (`with_domain` — паритет
    /// `SniffHost`-преимущества, D-38-ссылка → PARITY §Sniffer +
    /// DNS-07). `None` — шов не инъецирован, форма НЕ меняется
    /// (регрессионная дисциплина 12-14: хост-фид/маршрутизация
    /// инертны без инъекции); серверный QUIC Initial (D-46) —
    /// ОТЛОЖЕН до закрытия этапа 12.
    sniffer: Option<SnifferSeam>,
    /// The process-identity lookup seam (12-26, паритет-фикс D1 30.12):
    /// `None` — шов не инъецирован, процесс-правила инертны честно
    /// (прежняя форма — регрессионная дисциплина 12-14/12-16). Потребление —
    /// [`Pipeline::route`] (обогащение metadata ПЕРЕД матчем), гейты —
    /// [`RuleChain::requires_process`] + [`FindProcessMode`].
    process_lookup: Option<Arc<dyn ProcessLookup>>,
    /// The `find-process-mode` spelling (12-26): the reference default
    /// [`FindProcessMode::Strict`] (tunnel.go:65); `Off` отключает
    /// обогащение точно (паритет), `Always` схлопнут в ленивую форму
    /// (документированная дивергенция — модуль `process_lookup`).
    find_process: FindProcessMode,
    /// Шов резолва DIRECT-цели (срез 12-43d DNS-1 — паритет
    /// `DirectHostResolver`): `None` — шов не инъецирован, форма НЕ
    /// меняется (нога едет адресом датаграммы — регрессионная
    /// дисциплина 12-14). `Some` — при вердикте DIRECT и домене в
    /// metadata имя резолвится швом ПЕРЕД ногой (дизайн ноги
    /// IP-ONLY сохраняется); провал резолва — fail-closed со
    /// счётчиком ([`PipelineStats::tcp_direct_dns_errors`] /
    /// `udp_direct_dns_errors`).
    direct_resolver: Option<Arc<dyn crate::dns_pipeline::DirectTargetResolver>>,
    /// Шов резолва WG-цели (D-73 срез 2в — паритет
    /// `ResolveUDP`/`DialContext` @ wireguard.go:817-875): `None` —
    /// шов не инъецирован, форма НЕ меняется (нога едет адресом
    /// датаграммы — регрессионная дисциплина 12-14). `Some` — если
    /// прокси-нога ПРИВЯЗАНА (WG-нога: гейт ON + непустой `dns`) и в
    /// metadata есть домен, имя резолвится нодным резолвером привязки
    /// ПЕРЕД диалом прокси-ноги (диал остаётся IP-based — D-65 п.5:
    /// резолв-ПЕРЕД-диалом, НЕ re-dial); нога НЕ привязана — форма
    /// НЕ меняется; провал резолва — fail-closed со счётчиком
    /// ([`PipelineStats::tcp_wg_dns_errors`] / `udp_wg_dns_errors`).
    wg_target_resolver: Option<Arc<dyn crate::wg_dns_binding::WgTargetResolver>>,
    /// Индекс UDP-способности имён (срез 12-45 P8 — паритет mihomo
    /// `tunnel.go:691-694`): UDP-поток, чья цель не способна нести
    /// UDP, ПРОПУСКАЕТ правило (разбор продолжается — НЕ отказ).
    /// Пустая форма (дефолт) — гейт инертен (регрессионная дисциплина
    /// 12-14); установка — [`Pipeline::with_udp_support`] /
    /// [`Pipeline::set_udp_support`] (шов живого пути — прод-
    /// проводка `tun_direction` после композиции).
    udp_support: UdpSupportIndex,
}

impl<D: ProxyDialer, X: DirectDialer> Pipeline<D, X, NoHostLookup> {
    /// Build the pipeline over the owned chain, group set, proxy dialer
    /// and DIRECT leg dialer (the session layer rides the pump calls as
    /// parameters). The DNS surfaces stay inert: the default host feed
    /// answers `None` and the hijack plan empty (11-2c — the injections
    /// ride the builders on the generic impl below). The DPI plane
    /// stays inert too (11-3b — the default snapshot reads INACTIVE,
    /// the CONFIGURATION:81 policy; the injection rides the builder).
    pub fn new(chain: RuleChain, groups: GroupSet, dialer: D, direct: X) -> Self {
        Self {
            chain,
            groups,
            health: MemberHealthTable::new(),
            dialer,
            direct,
            tcp_sessions: HashMap::new(),
            direct_tcp_sessions: HashMap::new(),
            udp_sessions: HashMap::new(),
            direct_udp_sessions: HashMap::new(),
            stats: PipelineStats::default(),
            host_lookup: NoHostLookup,
            hijack: DnsHijackPlan::default(),
            dns_relay: None,
            dns_tcp_framing: HashMap::new(),
            dpi_plane: DpiPlane::default(),
            excluded_direct: ExcludedDirectPlan::default(),
            runtime_rx: None,
            plane_cell: None,
            dns_router_hook: None,
            sniffer: None,
            process_lookup: None,
            find_process: FindProcessMode::default(),
            direct_resolver: None,
            wg_target_resolver: None,
            udp_support: UdpSupportIndex::new(),
        }
    }
}

impl<D: ProxyDialer, X: DirectDialer, H: DnsHostLookup> Pipeline<D, X, H> {
    /// Replace the DNS host feed (11-2c injection — the production
    /// adapter rides [`crate::dns_pipeline::ResolverHostLookup`] over
    /// the resolver handle; the 11-3a composition binding rides
    /// [`crate::pipeline_composition`]).
    pub fn with_host_lookup<H2: DnsHostLookup>(self, host_lookup: H2) -> Pipeline<D, X, H2> {
        Pipeline {
            chain: self.chain,
            groups: self.groups,
            health: self.health,
            dialer: self.dialer,
            direct: self.direct,
            tcp_sessions: self.tcp_sessions,
            direct_tcp_sessions: self.direct_tcp_sessions,
            udp_sessions: self.udp_sessions,
            direct_udp_sessions: self.direct_udp_sessions,
            stats: self.stats,
            host_lookup,
            hijack: self.hijack,
            dns_relay: self.dns_relay,
            dns_tcp_framing: self.dns_tcp_framing,
            dpi_plane: self.dpi_plane,
            excluded_direct: self.excluded_direct,
            runtime_rx: self.runtime_rx,
            plane_cell: self.plane_cell,
            sniffer: self.sniffer,
            process_lookup: self.process_lookup,
            find_process: self.find_process,
            dns_router_hook: self.dns_router_hook,
            direct_resolver: self.direct_resolver,
            wg_target_resolver: self.wg_target_resolver,
            udp_support: self.udp_support,
        }
    }

    /// Install the dns-hijack classification plan (11-2c — the
    /// composition builds it via
    /// [`crate::dns_pipeline::parse_dns_hijack`]).
    pub fn with_dns_hijack(mut self, hijack: DnsHijackPlan) -> Self {
        self.hijack = hijack;
        self
    }

    /// Install the relay seam (стадия 4, срез 12-14-ii — объект-шов,
    /// НЕ дженерик-расширение `Pipeline<D,X,H>`: слот
    /// [`DnsRelaySlot`] — клон ОБЩЕГО владельца резолвера; живая
    /// привязка — [`crate::worker_session::WorkerSession::compose`],
    /// офлайн-тесты — напрямую). `None`-форма (шов не инъецирован)
    /// НЕ меняется: перехваченный :53-путь честно дропается со
    /// счётчиками (AGENTS §2).
    #[must_use]
    pub fn with_dns_relay(mut self, relay: DnsRelaySlot) -> Self {
        self.dns_relay = Some(relay);
        self
    }

    /// The relay counters snapshot (стадия 4, срез 12-14-ii — честная
    /// атрибуция: драйвер/диагностика читают машинные счётчики реле
    /// после цикла; `None` — шов не инъецирован).
    #[must_use]
    pub fn dns_relay_counters(&self) -> Option<DnsRelayCounters> {
        self.dns_relay.as_ref().map(DnsRelaySlot::counters)
    }

    /// Install the sniffer inspection seam (стадия 4, срез 12-16-ii —
    /// объект-шов, НЕ дженерик-расширение `Pipeline<D,X,H>` —
    /// дисциплина слота 12-14-ii): инспекция пэйлоадов ДО
    /// маршрутизации (TLS SNI / HTTP Host — TCP-накопление; QUIC
    /// клиентский Initial — UDP); обнаруженный домен перезаливает
    /// metadata (`SniffHost`-преимущество). `None`-форма (шов не
    /// инъецирован) НЕ меняется: хост-фид/маршрутизация инертны
    /// (регрессионная дисциплина 12-14). LIVE-привязка —
    /// композиция 12-16-iii (`tun_direction`); офлайн-тесты —
    /// напрямую.
    #[must_use]
    pub fn with_sniffer(mut self, seam: SnifferSeam) -> Self {
        self.sniffer = Some(seam);
        self
    }

    /// The sniffer counters snapshot (стадия 4, срез 12-16-ii — честная
    /// атрибуция: пер-протокольные обнаружения + гейт-пропуски +
    /// капитуляции бюджета читаются после цикла; `None` — шов не
    /// инъецирован).
    #[must_use]
    pub fn sniffer_counters(&self) -> Option<SnifferCounters> {
        self.sniffer.as_ref().map(SnifferSeam::counters)
    }

    /// Set the sniffer seam in place (стадия 4, срез 12-16-iii —
    /// прод-проводка `tun_direction`: сессия-оркестратор ставит шов
    /// ПОСЛЕ композиции, драйвер ещё не запущен — мутабельная форма
    /// вместо билдер-формы `with_sniffer`; замена — честная
    /// перезапись слота, старый шов с счётчиками НЕ коалесцируется).
    pub fn set_sniffer(&mut self, seam: SnifferSeam) {
        self.sniffer = Some(seam);
    }

    /// Install the process-identity lookup seam (12-26, паритет-фикс
    /// D1 30.12): объект-шов (слот [`ProcessLookup`] через `Arc` — НЕ
    /// дженерик-расширение `Pipeline<D,X,H>`, дисциплина слота
    /// 12-14-ii). `mode` — семантика `find-process-mode` документа
    /// (по умолчанию [`FindProcessMode::Strict`] — дефолт эталона
    /// tunnel.go:65). Потребление — [`Pipeline::route`]: обогащение
    /// metadata ПЕРЕД матчем, гейты — [`RuleChain::requires_process`]
    /// + режим (цепь без процесс-правил не платит лупап никогда).
    #[must_use]
    pub fn with_process_lookup(
        mut self,
        lookup: Arc<dyn ProcessLookup>,
        mode: FindProcessMode,
    ) -> Self {
        self.process_lookup = Some(lookup);
        self.find_process = mode;
        self
    }

    /// Set the process-lookup seam in place (прод-проводка
    /// `tun_direction` — мутабельная форма после композиции, прецедент
    /// [`Pipeline::set_sniffer`]).
    pub fn set_process_lookup(&mut self, lookup: Arc<dyn ProcessLookup>, mode: FindProcessMode) {
        self.process_lookup = Some(lookup);
        self.find_process = mode;
    }

    /// Install the DIRECT-target resolution seam (срез 12-43d DNS-1 —
    /// паритет `DirectHostResolver`; слот через `Arc` — дисциплина
    /// слота 12-14-ii, НЕ дженерик-расширение `Pipeline<D,X,H>`).
    /// LIVE-проводка — `WorkerSession::install_direct_resolver`
    /// (`tun_direction`, после композиции); офлайн-тесты — напрямую.
    #[must_use]
    pub fn with_direct_resolver(
        mut self,
        resolver: Arc<dyn crate::dns_pipeline::DirectTargetResolver>,
    ) -> Self {
        self.direct_resolver = Some(resolver);
        self
    }

    /// Set the DIRECT-target resolution seam in place (прод-проводка —
    /// мутабельная форма после композиции, прецедент
    /// [`Pipeline::set_sniffer`]).
    pub fn set_direct_resolver(
        &mut self,
        resolver: Arc<dyn crate::dns_pipeline::DirectTargetResolver>,
    ) {
        self.direct_resolver = Some(resolver);
    }

    /// Install the WG-target resolution seam (D-73 срез 2в — паритет
    /// `ResolveUDP`/`DialContext` @ wireguard.go:817-875; слот через
    /// `Arc` — дисциплина слота 12-14-ii, НЕ дженерик-расширение
    /// `Pipeline<D,X,H>`). LIVE-проводка —
    /// `WorkerSession::install_wg_target_resolver` (`tun_direction`,
    /// после композиции); офлайн-тесты — напрямую.
    #[must_use]
    pub fn with_wg_target_resolver(
        mut self,
        resolver: Arc<dyn crate::wg_dns_binding::WgTargetResolver>,
    ) -> Self {
        self.wg_target_resolver = Some(resolver);
        self
    }

    /// Set the WG-target resolution seam in place (прод-проводка —
    /// мутабельная форма после композиции, прецедент
    /// [`Pipeline::set_direct_resolver`]).
    pub fn set_wg_target_resolver(
        &mut self,
        resolver: Arc<dyn crate::wg_dns_binding::WgTargetResolver>,
    ) {
        self.wg_target_resolver = Some(resolver);
    }

    /// Адрес диала DIRECT-ноги (срез 12-43d DNS-1): шов АКТИВЕН и в
    /// metadata есть домен → имя резолвится швом (паритет
    /// `DirectHostResolver` — direct.go:70-71); иначе — адрес
    /// датаграммы как прежде (нулевое изменение формы). `None` —
    /// резолв ОТКАЗАЛ (fail-closed на вызывающей стороне: счётчик +
    /// дроп; тихого фолбэка НЕТ при активном шве).
    ///
    /// Документированная аппроксимация паритета: эталон
    /// перерезолвляет при `!Resolved || DirectResolver !=
    /// DefaultResolver`; Aeris не моделирует «resolved»-флаг — при
    /// АКТИВНОМ шве и домене перерезолв ВСЕГДА (шов ставится
    /// композицией осознанно).
    fn direct_dst(&self, domain: Option<&str>, fallback: IpAddr) -> Option<IpAddr> {
        match (self.direct_resolver.as_ref(), domain) {
            (Some(resolver), Some(host)) => resolver.resolve_direct(host).ok(),
            _ => Some(fallback),
        }
    }

    /// Цель диала прокси-ноги (D-73 срез 2в + AUD-T2-01 — паритет
    /// `DialContext`/`ResolveUDP` @ wireguard.go:817-875 и
    /// `preHandleMetadata` @ tunnel.go:296-315):
    ///
    /// 1. шов АКТИВЕН и в metadata есть домен → имя резолвится
    ///    нодным резолвером ПРИВЯЗКИ WG-ноги ПЕРЕД диалом прокси-ноги;
    ///    `Err` — привязанная нога: резолв ОТКАЗАЛ (fail-closed на
    ///    вызывающей стороне: счётчик + дроп; тихого фолбэка на
    ///    адрес датаграммы при активном шве НЕТ — дисциплина
    ///    [`WgTargetResolver`]); `Ok(None)` — нога НЕ привязана
    ///    (гейт OFF / пустой `dns` / не-WG-нода) → правила 2/3.
    /// 2. AUD-T2-01: `fake_ip_name` — имя ХОСТ-ФИДА (подтверждённый
    ///    фейковый IP): цель = ДОМЕН (эталон гасит DstIP —
    ///    `Metadata.String()` отдаёт Host приоритетом, нога диалится
    ///    по имени: ATYP domain, удалённое разрешение). Фейковый IP
    ///    НЕ становится конечной целью прокси-ноги (офлайн-доказательство
    ///    аудита: `198.18.0.2 → x.example`, цель оставалась
    ///    `198.18.0.2:443`).
    /// 3. иначе — адрес датаграммы (форма прежняя).
    ///
    /// Документированная аппроксимация паритета WG-привязки: эталон
    /// перерезолвляет при `!metadata.Resolved() || w.resolver !=
    /// nil`; Aeris не моделирует «resolved»-флаг — при АКТИВНОЙ
    /// привязке и домене перерезолв ВСЕГДА (зеркало дисциплины
    /// DNS-1 [`direct_dst`]).
    fn proxy_dial_target(
        &self,
        proxy: &str,
        domain: Option<&str>,
        fake_ip_name: Option<&str>,
        fallback: IpAddr,
    ) -> io::Result<ProxyDialTarget> {
        // 1) WG-привязка (D-73 срез 2в — форма прежняя).
        if let (Some(resolver), Some(host)) = (self.wg_target_resolver.as_ref(), domain) {
            match resolver.resolve_wg_target(proxy, host) {
                // Привязанная нога — адрес резолва привязки.
                Ok(Some(ip)) => return Ok(ProxyDialTarget::Ip(ip)),
                // Прокси НЕ привязан — правила 2/3.
                Ok(None) => {}
                // Привязанная нога — резолв отказал (fail-closed).
                Err(_) => {
                    return Err(io::Error::other(format!(
                        "the wg-bound target resolution failed for {proxy:?}"
                    )));
                }
            }
        }
        // 2) AUD-T2-01: подтверждённый фейковый IP — доменная цель.
        //    (Хост-фид — фейковая таблица по контракту [`DnsHostLookup`];
        //    СНИФФЕР-домен здесь НЕ участвует: эталон гасит DstIP
        //    только для подтверждённого фейкового IP.)
        if let Some(name) = fake_ip_name {
            return Ok(ProxyDialTarget::Domain(name.to_owned()));
        }
        // 3) Адрес датаграммы как прежде.
        Ok(ProxyDialTarget::Ip(fallback))
    }

    /// Install the DNS endpoint-router swap hook (срез 12-38b, D13 —
    /// прод-проводка `tun_direction` после композиции, прецедент
    /// [`Pipeline::set_sniffer`]): коалесинг провайдер-снимков
    /// ([`Pipeline::consume_runtime_seams`]) свапает поверхность
    /// пайплайна И роутера DNS-эндпоинтов одной парой (горячее
    /// применение без разрыва — паритет [`Pipeline::swap_routing`]).
    pub fn set_dns_router_hook(&mut self, hook: Arc<dyn Fn(RuleChain, GroupSet) + Send + Sync>) {
        self.dns_router_hook = Some(hook);
    }

    /// Install the DPI plane state snapshot (11-3b injection — D-54):
    /// the ZAPRET-leg attribution gate ([`DpiPlane`]). The snapshot
    /// form is the minimal honest shape (a flag/snapshot — NEVER a
    /// monitoring service): the transition source rides
    /// [`crate::dpi_runtime`](crate::dpi_runtime) (срез 12-10-i —
    /// событийный наблюдатель-шов `DpiPlaneObserver` на машине
    /// DPI-владельца); live-потребление (ресинхронизация пайплайна) —
    /// стадия 4 (привязка устройств). The composition maps the module
    /// state via [`crate::pipeline_composition::dpi_plane_from_states`].
    pub fn with_dpi_plane(mut self, dpi_plane: DpiPlane) -> Self {
        self.dpi_plane = dpi_plane;
        self
    }

    /// Install the excluded-direct plan (11-3c injection — D-58): the
    /// composition builds it from the wiring snapshot ONLY when the
    /// resolved `tun.route-exclude-action` is `direct`
    /// ([`crate::pipeline_composition::bind_excluded_direct`]). The
    /// check rides after the hijack classification and before the
    /// rules: an excluded destination rides the closed DIRECT leg
    /// (the `drop`/`pipeline` actions install nothing — the inert
    /// default keeps the behavior unchanged).
    pub fn with_excluded_direct(mut self, plan: ExcludedDirectPlan) -> Self {
        self.set_excluded_direct(plan);
        self
    }

    /// Install the excluded-direct plan MUTABLY (12-43b V1 — D-58
    /// шов живого пути): сессия-оркестратор ([`WorkerSession::
    /// bind_excluded_direct`]) ставит план ПОСЛЕ композиции — тот же
    /// гейт действия (только `direct`), та же форма плана; билдер
    /// [`Pipeline::with_excluded_direct`] делегирует сюда.
    pub fn set_excluded_direct(&mut self, plan: ExcludedDirectPlan) {
        self.excluded_direct = plan;
    }

    /// Install the UDP-support index at construction (срез 12-45 P8 —
    /// паритет mihomo `tunnel.go:691-694`): UDP-поток, чья цель не
    /// способна нести UDP, ПРОПУСКАЕТ правило (разбор продолжается —
    /// НЕ отказ сессии). Пустая форма (дефолт) — гейт инертен
    /// (регрессионная дисциплина 12-14); шов живого пути —
    /// [`Pipeline::set_udp_support`] (`WorkerSession::bind_udp_support`
    /// — прод-проводка `tun_direction` после композиции).
    pub fn with_udp_support(mut self, udp_support: UdpSupportIndex) -> Self {
        self.udp_support = udp_support;
        self
    }

    /// Install the UDP-support index MUTABLY (срез 12-45 P8 — шов
    /// живого пути: сессия-оркестратор ставит индекс ПОСЛЕ
    /// композиции — прецедент [`Pipeline::set_excluded_direct`]).
    pub fn set_udp_support(&mut self, udp_support: UdpSupportIndex) {
        self.udp_support = udp_support;
    }

    /// The installed excluded-direct plan (диагностический аксессор
    /// — прецедент [`Pipeline::dpi_plane`]): тесты и отчётность
    /// читают форму плана (инертный дефолт ничего не покрывает).
    #[must_use]
    pub fn excluded_direct(&self) -> &ExcludedDirectPlan {
        &self.excluded_direct
    }

    /// Install the live consumption seams (12-12-i — срез стадии 4):
    /// приёмник снимков провайдера (шов 12-9a) + ячейка DpiPlane
    /// (шов 12-10-i). Both `None` — честное отсутствие швов (сборка
    /// 12-11 без живого драйвера). Потребление —
    /// [`Pipeline::consume_runtime_seams`] (tick-грид `tun_runtime`).
    #[must_use]
    pub fn with_runtime_seams(
        self,
        runtime_rx: Option<Receiver<Arc<crate::provider_runtime::BoundRouting>>>,
        plane_cell: Option<Arc<Mutex<Option<DpiPlane>>>>,
    ) -> Self {
        Self {
            runtime_rx,
            plane_cell,
            ..self
        }
    }

    /// One consumption pass of the live seams (12-12-i): drain
    /// снимков (коалесинг — последний победитель; прецедент пинга
    /// 12-9b) → [`Pipeline::swap_routing`] (сессии/счётчики НЕ
    /// трогаются — SPECIFICATION:55 «горячее применение без разрыва»);
    /// забрать ячейку плоскости → [`Pipeline::set_dpi_plane`] при
    /// ИЗМЕНЕНИИ (наблюдатель сам пингует только при изменении —
    /// двойная защита честна). Вызывается с tick-грида живого лупа
    /// ([`crate::tun_runtime`](crate::tun_runtime) — аддитивный
    /// вызов, d4a-контракт цел); накопители —
    /// [`PipelineStats::seam_swaps`]/[`PipelineStats::seam_plane_swaps`].
    pub fn consume_runtime_seams(&mut self) -> RuntimeSeamReport {
        // 1. Снимки: дренируем весь канал, последний — победитель.
        let mut drained = 0usize;
        let mut latest: Option<Arc<crate::provider_runtime::BoundRouting>> = None;
        if let Some(rx) = self.runtime_rx.as_ref() {
            while let Ok(snapshot) = rx.try_recv() {
                latest = Some(snapshot);
                drained += 1;
            }
        }
        let mut snapshot_swapped = false;
        if let Some(snapshot) = latest {
            // 12-38b (D13): the DNS endpoint-router surface swaps
            // WITH the pipeline routing (one pair, one tick pass —
            // горячее применение без разрыва).
            let chain = snapshot.chain().clone();
            let groups = snapshot.groups().clone();
            if let Some(hook) = self.dns_router_hook.as_ref() {
                hook(chain.clone(), groups.clone());
            }
            self.swap_routing(chain, groups);
            snapshot_swapped = true;
            self.stats.seam_swaps += 1;
        }
        // 2. Плоскость: ячейка → применить при ИЗМЕНЕНИИ.
        let pending = self
            .plane_cell
            .as_ref()
            .and_then(|cell| cell.lock().expect("plane cell lock").take());
        let mut plane_swapped = false;
        if let Some(plane) = pending
            && plane != self.dpi_plane
        {
            self.set_dpi_plane(plane);
            plane_swapped = true;
            self.stats.seam_plane_swaps += 1;
        }
        RuntimeSeamReport {
            snapshot_swapped,
            plane_swapped,
            snapshots_drained: drained,
            total_swaps: self.stats.seam_swaps,
            total_plane_swaps: self.stats.seam_plane_swaps,
        }
    }

    /// Evict cached TCP sessions whose session-layer entries the
    /// terminator sweep reclaimed (C.7d4: the runtime feeds the sweep
    /// keys — a swept session never leaves a stale cache entry). The
    /// sweep keys feed BOTH caches (11-3a): the proxy sessions AND the
    /// DIRECT leg sessions share the flow-key space. The LOCAL TCP DNS
    /// framing state (стадия 4, срез 12-14-iii) rides the same
    /// eviction (ключ мог отсутствовать — non-DNS сессии).
    pub fn evict_tcp_sessions(&mut self, keys: &[TcpSessionKey]) {
        for key in keys {
            if self.tcp_sessions.remove(key).is_some() {
                self.stats.tcp_sessions_closed += 1;
            }
            if self.direct_tcp_sessions.remove(key).is_some() {
                self.stats.tcp_direct_sessions_closed += 1;
            }
            self.dns_tcp_framing.remove(key);
            // 12-16-ii: накопление сниффера — та же дисциплина
            // (swept session never leaves a stale cache entry).
            if let Some(seam) = self.sniffer.as_mut() {
                seam.evict_tcp(key);
            }
        }
    }

    /// The cumulative diagnostics.
    #[must_use]
    pub fn stats(&self) -> &PipelineStats {
        &self.stats
    }

    /// The number of cached TCP proxy sessions.
    #[must_use]
    pub fn tcp_session_count(&self) -> usize {
        self.tcp_sessions.len()
    }

    /// The number of cached DIRECT TCP sessions (11-3a).
    #[must_use]
    pub fn direct_tcp_session_count(&self) -> usize {
        self.direct_tcp_sessions.len()
    }

    /// The number of cached UDP proxy paths.
    #[must_use]
    pub fn udp_session_count(&self) -> usize {
        self.udp_sessions.len()
    }

    /// The number of cached DIRECT UDP paths (11-3a).
    #[must_use]
    pub fn direct_udp_session_count(&self) -> usize {
        self.direct_udp_sessions.len()
    }

    /// Replace the routing chain + group set (срез 12-11 — the
    /// provider-snapshot consumption): the hot-swap surface of the
    /// live session. The session caches and the counters stay
    /// UNTOUCHED (established sessions survive the swap —
    /// SPECIFICATION:55 «горячее применение без разрыва»; паритет:
    /// mihomo потребляет обновлённую цепь на следующем диле без
    /// разрыва установленных соединений). The values ride owned
    /// inputs (the `BoundRouting` snapshot clones — срез 12-11
    /// `Clone`-производные `aeris-routing`).
    pub fn swap_routing(&mut self, chain: RuleChain, groups: GroupSet) {
        self.chain = chain;
        self.groups = groups;
    }

    /// Update the DPI plane snapshot (срез 12-11 — the
    /// `DpiPlaneObserver` consumer; the transition source rides
    /// [`crate::dpi_runtime`](crate::dpi_runtime) — событийный шов,
    /// НЕ поллинг). The builder form ([`Pipeline::with_dpi_plane`])
    /// stays the construction-time injection; this setter is the
    /// live transition path (11-3b «runtime re-sync rides этап 12»).
    pub fn set_dpi_plane(&mut self, dpi_plane: DpiPlane) {
        self.dpi_plane = dpi_plane;
    }

    /// The current DPI plane snapshot (12-11 diagnostics — the driver
    /// и тесты читают состояние без поведения).
    #[must_use]
    pub fn dpi_plane(&self) -> DpiPlane {
        self.dpi_plane
    }

    /// The compiled rule chain read (12-11 diagnostics/tests — the
    /// routing decision rides the public [`route_target`] over these
    /// surfaces).
    #[must_use]
    pub fn chain(&self) -> &RuleChain {
        &self.chain
    }

    /// The compiled group set (mutable borrow — the [`route_target`]
    /// parity: the group selection mutates the set's runtime state).
    pub fn groups_mut(&mut self) -> &mut GroupSet {
        &mut self.groups
    }

    /// The routing resolution of one flow (the shared decision core
    /// of both pumps). 12-26 (D1): the process enrichment precedes the
    /// match (the reference `FindProcess` closure fires BEFORE the rule
    /// match — tunnel.go:343-406).
    fn route(&mut self, now_ns: u64, md: &mut Metadata) -> RouteOutcome {
        self.enrich_process(md);
        // 12-45 P8: гейтованный путь — UDP-цели без способности
        // пропускаются на разборе правил (tunnel.go:691-694);
        // пустой индекс (дефолт) — инертная форма.
        route_target_with(
            &self.chain,
            &mut self.groups,
            &self.health,
            now_ns / 1_000_000,
            md,
            &self.udp_support,
        )
    }

    /// The process-identity enrichment (12-26, паритет-фикс D1):
    /// fills `process_name`/`process_path` from the injected
    /// [`ProcessLookup`] keyed on `(network, src_ip, src_port)`.
    ///
    /// Gates (every one skips the lookup — the default shape pays
    /// nothing):
    /// - [`FindProcessMode::Off`] — точный паритет эталона;
    /// - metadata уже несёт процесс (сниффер/инъекция — не затираем);
    /// - [`RuleChain::requires_process`] — цепь без процесс-правил
    ///   (скан включает логику/SUB-RULE/провайдер-классику);
    /// - шов не инъецирован;
    /// - нет ключевых полей metadata (сеть/src-IP/src-порт).
    ///
    /// Промах шва — честный (счётчик
    /// [`PipelineStats::process_lookup_misses`]): процесс-правила
    /// потока не срабатывают, маршрут определяется остальными
    /// правилами (AGENTS §2 — скрытых пропусков нет).
    fn enrich_process(&mut self, md: &mut Metadata) {
        if self.find_process == FindProcessMode::Off || md.process_name().is_some() {
            return;
        }
        if !self.chain.requires_process() {
            return;
        }
        let Some(lookup) = self.process_lookup.as_ref() else {
            return;
        };
        let (Some(network), Some(src_ip), Some(src_port)) =
            (md.network(), md.src_ip(), md.src_port())
        else {
            return;
        };
        match lookup.find(network, src_ip, src_port) {
            Some(info) => {
                self.stats.process_lookup_hits += 1;
                *md = std::mem::take(md)
                    .with_process_name(info.name)
                    .with_process_path(info.path);
            }
            None => {
                self.stats.process_lookup_misses += 1;
            }
        }
    }

    /// The TCP bridge step (contract decision 5): drain the payload
    /// shelf, route each flow, forward through the proxy cache and
    /// write the responses back through the session engine.
    ///
    /// The carry rides as a parameter (the C.7d4 phase borrow —
    /// the runtime calls the pumps sequentially, never nested;
    /// срез 12-48B: [`TcpCarry`] — терминатор ИЛИ System-перенос).
    pub fn pump_tcp<C: TcpCarry>(
        &mut self,
        carry: &mut C,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        let mut payloads: Vec<(TcpSessionKey, Vec<u8>)> = Vec::new();
        carry.carry_drain_payloads(now_ns, &mut payloads);
        // The read's ACK obligations ride the carry-internal buffer:
        // flush first so the local-side frames precede the proxy
        // responses on the wire (the terminator: the engine shelf;
        // the System carry: nothing — срез 12-48B шов).
        carry.carry_flush_replies(replies);
        for (key, payload) in payloads {
            self.stats.tcp_payloads_routed += 1;
            // 11-2c: the dns-hijack classification PRECEDES the
            // routing — a hijacked destination never reaches the
            // dialer (reference parity: sing_tun/dns.go gates
            // NewConnection/NewPacket on ShouldHijackDns). стадия 4,
            // срез 12-14-iii: при установленном шве перехваченный
            // :53 TCP-путь ОБСЛУЖИВАЕТСЯ локальной TCP DNS-сессией
            // (паритет `RelayDnsConn` — mihomo
            // `component/resolver/relay.go`): пер-коннект
            // фрейминг-состояние ([`TcpFraming`]), сообщения
            // релеятся, ответы едут длина-префикс-фреймами через
            // сессийный реестр. Форма БЕЗ шва НЕ меняется (честный
            // дроп + закрытие, AGENTS §2 — no silent drop).
            let dst_ip = tcp_addr_to_ip(&key.dst);
            if self.hijack.covers(dst_ip, key.dst_port) {
                // Хендл слота клонируется (дешёвый Arc-клон —
                // слот-хендлы самодостаточны): обход borrow-
                // конфликта с `close_tcp_session(&mut self)`.
                match self.dns_relay.clone() {
                    Some(slot) => {
                        let framing = self.dns_tcp_framing.entry(key).or_default();
                        match framing.push(&payload) {
                            Ok(messages) => {
                                for message in messages {
                                    match slot.accept_datagram(&message) {
                                        Some(response) => {
                                            let mut frame = Vec::with_capacity(2 + response.len());
                                            frame.extend_from_slice(
                                                &(response.len() as u16).to_be_bytes(),
                                            );
                                            frame.extend_from_slice(&response);
                                            if carry.carry_write_to_session(
                                                &key, &frame, now_ns, replies,
                                            ) {
                                                self.stats.tcp_dns_relayed += 1;
                                            } else {
                                                // Сессия снята (гонка со
                                                // sweep) — честный дроп.
                                                self.stats.tcp_dns_relay_dropped += 1;
                                            }
                                        }
                                        None => {
                                            // Машинные счётчики атрибутируют
                                            // (unparseable/oversized) — поток
                                            // жив (семантика машины: одно
                                            // сообщение-провал НЕ рвёт
                                            // соединение).
                                            self.stats.tcp_dns_relay_dropped += 1;
                                        }
                                    }
                                }
                            }
                            Err(TcpFramingError::Oversized) => {
                                // Паритет `break` (mihomo
                                // `RelayDnsConn:45-47`): длина-
                                // префикс сверх границы — сессия
                                // закрывается.
                                self.dns_tcp_framing.remove(&key);
                                self.stats.tcp_dns_frame_oversized += 1;
                                self.close_tcp_session(&key, carry, now_ns, replies);
                            }
                        }
                    }
                    None => {
                        self.stats.tcp_dns_hijack_drops += 1;
                        self.close_tcp_session(&key, carry, now_ns, replies);
                    }
                }
                continue;
            }
            // 11-3c: the excluded-direct plan (D-58 —
            // `tun.route-exclude-action: direct`): an excluded
            // destination rides the closed DIRECT leg BEFORE the
            // rules. The hijack classification still precedes (a :53
            // destination never reaches the leg — the Kill-Switch
            // payload-plane priority holds by construction, 11-2c).
            if self.excluded_direct.covers(dst_ip) {
                self.stats.tcp_excluded_direct_relayed += 1;
                // Домена ЕЩЁ нет (исключение ПЕРЕД правилами —
                // metadata/forms ещё не собраны): DNS-1-шов
                // инертен (форма прежняя).
                self.forward_tcp_direct(&key, &payload, carry, now_ns, replies, None);
                continue;
            }
            // 12-16-ii: сниффер-шов — инспеция пэйлоада ДО
            // маршрутизации (D-38-ссылка → PARITY §Sniffer + DNS-07):
            // хост-фид даёт известный домен (гейты шва —
            // skip-domain/порог), обнаруженный домен ПЕРЕКРЫВАЕТ
            // известный (SniffHost-преимущество — разрыв
            // metadata.rs:16-18 закрыт швом). Форма БЕЗ шва НЕ
            // меняется (хост-фид — прежняя ветвь; регрессионный пин
            // `pump_tcp_default_lookup_keeps_the_domain_none`).
            let known_domain = self.host_lookup.host_for(dst_ip);
            let mut sniffed = None;
            if let Some(seam) = self.sniffer.as_mut() {
                sniffed = seam.inspect_tcp(
                    &key,
                    tcp_addr_to_ip(&key.src),
                    dst_ip,
                    key.dst_port,
                    known_domain.as_deref(),
                    &payload,
                );
            }
            let mut md = tcp_frame_meta(&key);
            // 11-2c: the host feed — the injected lookup recovers the
            // original name of a fake-IP destination (reference
            // parity: tunnel.go preHandleMetadata FindHostByIP); the
            // default lookup answers None (the behavior without the
            // injection is unchanged).
            // AUD-T2-01: имя хост-фида копией — подтверждённый
            // фейковый IP: цель диала прокси-ноги (правило 2
            // [`Pipeline::proxy_dial_target`]; домен маршрутизации —
            // прежняя ветвь ниже).
            let fake_ip_name = known_domain.clone();
            if let Some(domain) = known_domain {
                md = md.with_domain(domain);
            }
            if let Some(outcome) = sniffed {
                self.stats.sniffer_domains_applied += 1;
                md = md.with_domain(outcome.domain);
                if outcome.override_destination {
                    // D-65 п.5 (паритет replaceDomain,
                    // dispatcher.go:172-184): подмена назначения —
                    // домен правит маршрутизацией, адрес гаснет из
                    // metadata (IP-матчеры слепнут — паритет
                    // DstIP = {}). Payload-нога едет к исходному
                    // пиру потока (граница задокументирована:
                    // re-dial по имени — дело слоя диала, вне
                    // payload-плоскости).
                    md.clear_dst_ip();
                }
            }
            match self.route(now_ns, &mut md) {
                RouteOutcome::Direct => {
                    // 11-3a: the DIRECT leg carries the flow (the
                    // contract decision 6 closes — the pre-11-3a drop
                    // retires; the own connection rides the system
                    // stack, the failures count on the leg counters).
                    // Срез 12-43d DNS-1: домен metadata (хост-фид/
                    // сниффер) — шов резолвит ПЕРЕД ногой при
                    // АКТИВНОМ шве (паритет `DirectHostResolver`).
                    self.forward_tcp_direct(&key, &payload, carry, now_ns, replies, md.domain());
                }
                RouteOutcome::Reject => {
                    self.stats.tcp_reject_closes += 1;
                    carry.carry_close_session(&key, now_ns, replies);
                    self.tcp_sessions.remove(&key);
                }
                RouteOutcome::Zapret => {
                    // 11-3b: the ZAPRET payload leg — the dialer half
                    // of the ZAPRET-outbound rides the DIRECT leg (the
                    // zapret_outbound architecture: the bridge OWNS
                    // the packet plane on the independent DPI thread,
                    // D-g15 — «the ZAPRET target dials directly, the
                    // DPI desynchronizes the connection's packets»;
                    // the payload plane carries NO desync mechanism
                    // and invents NONE). The DPI-state snapshot picks
                    // the attribution; BOTH arms ride the closed
                    // 11-3a leg (the system-stack sockets — the WFP
                    // filters apply, the Kill-Switch priority holds
                    // structurally).
                    match self.dpi_plane {
                        DpiPlane::Active => {
                            // The packet plane desynchronizes the
                            // connection independently (the K3
                            // intersection report rides the
                            // composition — zapret_alignment).
                            self.stats.tcp_zapret_leg_relayed += 1;
                            // DNS-1: домен metadata — шов резолвит
                            // ПЕРЕД ногой (ZAPRET-нога — DIRECT-плоскость).
                            self.forward_tcp_direct(
                                &key,
                                &payload,
                                carry,
                                now_ns,
                                replies,
                                md.domain(),
                            );
                        }
                        DpiPlane::Inactive => {
                            // CONFIGURATION:81: ZAPRET при выключенном
                            // DPI → DIRECT (the policy fallback).
                            self.stats.tcp_zapret_dpi_off_direct += 1;
                            // DNS-1: домен metadata — шов резолвит
                            // ПЕРЕД ногой (фолбэк-нога — DIRECT-плоскость).
                            self.forward_tcp_direct(
                                &key,
                                &payload,
                                carry,
                                now_ns,
                                replies,
                                md.domain(),
                            );
                        }
                    }
                }
                RouteOutcome::Proxy(name) => {
                    // D-73 срез 2в: домен metadata — WG-привязка
                    // резолвит ПЕРЕД диалом ноги при АКТИВНОЙ
                    // привязке (паритет `DialContext`).
                    // AUD-T2-01: имя хост-фида — цель диала
                    // (подтверждённый фейковый IP → домен).
                    self.forward_tcp(
                        &key,
                        &payload,
                        name,
                        carry,
                        now_ns,
                        replies,
                        md.domain(),
                        fake_ip_name.as_deref(),
                    );
                }
            }
        }
        // C.7d4b decision 4 — the poll phase: a response arriving
        // while the flow is idle would otherwise wait for the NEXT
        // forward of this session. Every cached session gets ONE
        // bounded drain cycle per step (the same cap discipline as
        // the UDP post-send drain). The DIRECT leg sessions ride the
        // same cycle (11-3a — the caches drain in a deterministic
        // order: proxy first, direct second).
        let cached: Vec<TcpSessionKey> = self.tcp_sessions.keys().cloned().collect();
        for key in cached {
            self.poll_tcp_session(&key, carry, now_ns, replies);
        }
        let direct_cached: Vec<TcpSessionKey> = self.direct_tcp_sessions.keys().cloned().collect();
        for key in direct_cached {
            self.poll_tcp_direct_session(&key, carry, now_ns, replies);
        }
    }

    /// Forward one TCP payload through the proxy cache (contract
    /// decision 7): dial on miss, write, then ONE response read per
    /// forwarded payload (the pump-grid discipline). A read ERROR
    /// (EOF or failure — C.7d4b decision 3) closes the local session
    /// and evicts the cache entry; `Ok(0)` means nothing pending right
    /// now (the session stays cached — the poll phase drives idle
    /// responses).
    ///
    /// `too_many_arguments` — сигнатура памп-форварда выросла на один
    /// аргумент (D-73 срез 2в: домен metadata — WG-привязка резолвит
    /// ПЕРЕД диалом; зеркало DNS-1-профиля `forward_tcp_direct`;
    /// AUD-T2-01: имя хост-фида — доменная цель фейкового IP);
    /// прецедент дома — `worker_runtime.rs:86` (тот же профиль:
    /// сессионная мебель + доменный шов, а не «интерфейс с раздутым
    /// списком»).
    #[allow(clippy::too_many_arguments)]
    fn forward_tcp<C: TcpCarry>(
        &mut self,
        key: &TcpSessionKey,
        payload: &[u8],
        proxy: String,
        carry: &mut C,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
        // D-73 срез 2в: домен из metadata (хост-фид/QUIC-сниффер) —
        // при АКТИВНОЙ привязке WG-ноги резолвится ПЕРЕД диалом
        // прокси-ноги (паритет `DialContext`); `None` — домена нет
        // (форма прежняя).
        domain: Option<&str>,
        // AUD-T2-01: имя ХОСТ-ФИДА (подтверждённый фейковый IP) —
        // цель диала прокси-ноги (правило 2 [`Pipeline::proxy_dial_target`]);
        // `None` — фейкового IP нет (форма прежняя).
        fake_ip_name: Option<&str>,
    ) {
        // Dial on cache miss.
        if !self.tcp_sessions.contains_key(key) {
            // D-73 срез 2в: WG-привязка резолвит домен ПЕРЕД диалом
            // (паритет `DialContext` @ wireguard.go:817-841);
            // AUD-T2-01: подтверждённый фейковый IP — доменная цель
            // (эталон `preHandleMetadata` гасит DstIP).
            let target = match self.proxy_dial_target(
                &proxy,
                domain,
                fake_ip_name,
                tcp_addr_to_ip(&key.dst),
            ) {
                Ok(target) => target,
                Err(_) => {
                    // Fail-closed: привязанная WG-нога — резолв
                    // отказал; payload дропается со счётчиком
                    // (AGENTS §2 — no silent drops).
                    self.stats.tcp_wg_dns_errors += 1;
                    return;
                }
            };
            match self.dialer.dial_tcp(&proxy, &target, key.dst_port) {
                Ok(session) => {
                    self.tcp_sessions.insert(*key, session);
                    self.stats.tcp_sessions_opened += 1;
                }
                Err(_) => {
                    // Fail-closed: the payload drops with the counter;
                    // the session engine keeps the read obligation.
                    self.stats.tcp_dial_errors += 1;
                    return;
                }
            }
        }
        // Write the payload. The entry exists: the miss path above
        // inserted it (a dial failure returned already).
        let session = self
            .tcp_sessions
            .get_mut(key)
            .expect("the dial path inserted the entry");
        if session.write_payload(payload).is_err() {
            self.stats.tcp_write_errors += 1;
            self.close_tcp_session(key, carry, now_ns, replies);
            return;
        }
        // One response read per pump step.
        let mut buf = vec![0u8; TCP_READ_BUF];
        let session = self
            .tcp_sessions
            .get_mut(key)
            .expect("the write above proved the entry exists");
        match session.read_response(&mut buf) {
            Ok(0) => {
                // Nothing pending right now (C.7d4b decision 3 — the
                // TCP semantics aligned with the UDP side): the
                // session stays cached.
            }
            Ok(n) => {
                carry.carry_write_to_session(key, &buf[..n], now_ns, replies);
                self.stats.tcp_responses_written += 1;
            }
            Err(_) => {
                self.stats.tcp_read_errors += 1;
                self.close_tcp_session(key, carry, now_ns, replies);
            }
        }
    }

    /// Close a TCP proxy session: evict the cache entry and let the
    /// session engine emit the owed FIN/reset. The LOCAL TCP DNS
    /// framing state (стадия 4, срез 12-14-iii) rides the same
    /// eviction (ключ мог отсутствовать — non-DNS сессии).
    fn close_tcp_session<C: TcpCarry>(
        &mut self,
        key: &TcpSessionKey,
        carry: &mut C,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        self.tcp_sessions.remove(key);
        self.dns_tcp_framing.remove(key);
        // 12-16-ii: накопление сниффера — жизненный цикл сессии.
        if let Some(seam) = self.sniffer.as_mut() {
            seam.evict_tcp(key);
        }
        self.stats.tcp_sessions_closed += 1;
        carry.carry_close_session(key, now_ns, replies);
    }

    /// The TCP poll cycle (C.7d4b decision 4): ONE bounded drain of a
    /// cached session per pump step. Responses ride
    /// `write_to_session`; a read ERROR (EOF or failure) closes the
    /// local session and evicts the entry; the cap keeps the step
    /// finite (the same discipline as the UDP post-send drain).
    fn poll_tcp_session<C: TcpCarry>(
        &mut self,
        key: &TcpSessionKey,
        carry: &mut C,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        let mut buf = vec![0u8; TCP_READ_BUF];
        let mut reads = 0usize;
        loop {
            let session = self
                .tcp_sessions
                .get_mut(key)
                .expect("the key came from the cache enumeration");
            match session.read_response(&mut buf) {
                Ok(0) => break, // nothing pending right now
                Ok(n) => {
                    carry.carry_write_to_session(key, &buf[..n], now_ns, replies);
                    self.stats.tcp_responses_written += 1;
                }
                Err(_) => {
                    self.stats.tcp_read_errors += 1;
                    self.close_tcp_session(key, carry, now_ns, replies);
                    break;
                }
            }
            reads += 1;
            if reads >= TCP_POLL_CAP {
                self.stats.tcp_poll_cap_hits += 1;
                break;
            }
        }
    }

    // ===== The DIRECT leg (11-3a — the TCP mirror of the proxy
    // discipline above: dial-on-miss, one response read per forwarded
    // payload, the bounded poll cycle, the close-on-error eviction) =====

    /// Forward one TCP payload through the DIRECT leg (11-3a): the own
    /// outbound connection rides the system stack (NEVER through the
    /// tunnel — the contract decision 6 closure). Dial on miss, write,
    /// then ONE response read per forwarded payload (the pump-grid
    /// discipline — the same shape as [`Self::forward_tcp`]). A read
    /// ERROR (EOF or failure — C.7d4b decision 3) closes the local
    /// session and evicts the cache entry; `Ok(0)` means nothing
    /// pending right now (the session stays cached — the poll phase
    /// drives idle responses).
    fn forward_tcp_direct<C: TcpCarry>(
        &mut self,
        key: &TcpSessionKey,
        payload: &[u8],
        carry: &mut C,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
        // Срез 12-43d DNS-1: домен из metadata (хост-фид/сниффер) —
        // при АКТИВНОМ шве резолвится ПЕРЕД диалом ноги; `None` —
        // домена нет (форма прежняя).
        domain: Option<&str>,
    ) {
        // Dial on cache miss. The direct leg carries NO proxy identity —
        // only the raw flow destination.
        if !self.direct_tcp_sessions.contains_key(key) {
            let dst_ip = match self.direct_dst(domain, tcp_addr_to_ip(&key.dst)) {
                Some(ip) => ip,
                None => {
                    // Fail-closed (контракт [`DirectTargetResolver`]):
                    // резолв отказал — payload дропается со
                    // счётчиком; тихого фолбэка НЕТ.
                    self.stats.tcp_direct_dns_errors += 1;
                    return;
                }
            };
            match self.direct.connect_tcp(dst_ip, key.dst_port) {
                Ok(session) => {
                    self.direct_tcp_sessions.insert(*key, session);
                }
                Err(_) => {
                    // Fail-closed: the payload drops with the dedicated
                    // counter; the session engine keeps the read
                    // obligation (the same discipline as the proxy dial
                    // failure — a module failure never takes the
                    // pipeline down, ARCHITECTURE §1).
                    self.stats.tcp_direct_dial_errors += 1;
                    return;
                }
            }
        }
        // Write the payload. The entry exists: the miss path above
        // inserted it (a dial failure returned already).
        let session = self
            .direct_tcp_sessions
            .get_mut(key)
            .expect("the dial path inserted the entry");
        if session.write_payload(payload).is_err() {
            self.stats.tcp_direct_write_errors += 1;
            self.close_tcp_direct_session(key, carry, now_ns, replies);
            return;
        }
        self.stats.tcp_direct_relayed += 1;
        // One response read per pump step.
        let mut buf = vec![0u8; TCP_READ_BUF];
        let session = self
            .direct_tcp_sessions
            .get_mut(key)
            .expect("the write above proved the entry exists");
        match session.read_response(&mut buf) {
            Ok(0) => {
                // Nothing pending right now (C.7d4b decision 3 — the
                // session stays cached).
            }
            Ok(n) => {
                carry.carry_write_to_session(key, &buf[..n], now_ns, replies);
                self.stats.tcp_responses_written += 1;
            }
            Err(_) => {
                self.stats.tcp_direct_read_errors += 1;
                self.close_tcp_direct_session(key, carry, now_ns, replies);
            }
        }
    }

    /// Close a DIRECT TCP session: evict the cache entry and let the
    /// session engine emit the owed FIN/reset (the mirror of
    /// [`Self::close_tcp_session`] — the leg counters stay separate).
    fn close_tcp_direct_session<C: TcpCarry>(
        &mut self,
        key: &TcpSessionKey,
        carry: &mut C,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        self.direct_tcp_sessions.remove(key);
        self.stats.tcp_direct_sessions_closed += 1;
        carry.carry_close_session(key, now_ns, replies);
    }

    /// The DIRECT leg TCP poll cycle (11-3a — the mirror of
    /// [`Self::poll_tcp_session`]): ONE bounded drain of a cached direct
    /// session per pump step. Responses ride `write_to_session`; a read
    /// ERROR (EOF or failure) closes the local session and evicts the
    /// entry; the cap keeps the step finite.
    fn poll_tcp_direct_session<C: TcpCarry>(
        &mut self,
        key: &TcpSessionKey,
        carry: &mut C,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        let mut buf = vec![0u8; TCP_READ_BUF];
        let mut reads = 0usize;
        loop {
            let session = self
                .direct_tcp_sessions
                .get_mut(key)
                .expect("the key came from the cache enumeration");
            match session.read_response(&mut buf) {
                Ok(0) => break, // nothing pending right now
                Ok(n) => {
                    carry.carry_write_to_session(key, &buf[..n], now_ns, replies);
                    self.stats.tcp_responses_written += 1;
                }
                Err(_) => {
                    self.stats.tcp_direct_read_errors += 1;
                    self.close_tcp_direct_session(key, carry, now_ns, replies);
                    break;
                }
            }
            reads += 1;
            if reads >= TCP_POLL_CAP {
                self.stats.tcp_poll_cap_hits += 1;
                break;
            }
        }
    }

    /// The UDP bridge step (contract decision 5): dequeue every flow's
    /// pending datagrams, route, forward through the UDP path cache
    /// and build the response frames for the write-back.
    ///
    /// The registry rides as a parameter (the C.7d4 phase borrow).
    /// The dequeue refreshes the flow activity (the idle sweep
    /// horizon — C.7d4).
    pub fn pump_udp(
        &mut self,
        registry: &mut UdpFlowRegistry,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        // Collect the flow keys first: the dequeue needs the registry
        // mutably (the borrow discipline).
        let keys: Vec<UdpFlowKey> = registry.flow_keys().cloned().collect();
        for key in keys {
            loop {
                match registry.dequeue(&key, now_ns) {
                    DequeueOutcome::Datagram(dg) => {
                        self.forward_udp(dg, now_ns, replies);
                    }
                    DequeueOutcome::Eof => {
                        // The handler side closed the flow: evict the
                        // proxy path AND the direct leg path (journal
                        // closeAll discipline — 11-3a: both caches
                        // share the flow-key space).
                        if self.udp_sessions.remove(&key).is_some() {
                            self.stats.udp_sessions_closed += 1;
                        }
                        if self.direct_udp_sessions.remove(&key).is_some() {
                            self.stats.udp_direct_sessions_closed += 1;
                        }
                        break;
                    }
                    DequeueOutcome::Empty | DequeueOutcome::UnknownFlow => break,
                }
            }
        }
        // C.7d4b decision 4 — the poll phase (the TCP mirror): every
        // cached path gets ONE bounded drain cycle per step; the reply
        // frames reverse the STORED addressing record of the path. The
        // DIRECT leg paths ride the same cycle (11-3a — the caches
        // drain in a deterministic order: proxy first, direct second).
        let cached: Vec<UdpFlowKey> = self.udp_sessions.keys().cloned().collect();
        for key in cached {
            self.poll_udp_path(&key, replies);
        }
        let direct_cached: Vec<UdpFlowKey> = self.direct_udp_sessions.keys().cloned().collect();
        for key in direct_cached {
            self.poll_udp_direct_path(&key, replies);
        }
    }

    /// Forward one UDP datagram through the path cache and pump the
    /// bounded response reads (contract decision 7 + the per-step cap).
    fn forward_udp(&mut self, dg: UdpDatagram, now_ns: u64, replies: &mut Vec<Vec<u8>>) {
        self.stats.udp_datagrams_routed += 1;
        let flow_key = dg.flow_key();
        // 11-2c: the dns-hijack classification (the TCP mirror — a
        // hijacked destination never reaches the dialer). стадия 4,
        // срез 12-14-ii: С реле-швом перехваченный :53-путь
        // ОБСЛУЖИВАЕТСЯ ин-процессным резолвером (паритет
        // `relayDnsPacket` — mihomo `sing_tun/dns.go`): ответ
        // записывается во фрейм обратной адресации
        // ([`build_udp_reply_frame`] — общая грамматика write-back).
        // БЕЗ шва форма честно дропает со счётчиками (AGENTS §2 —
        // замена дропа на реле НЕ тихая: объёмы атрибутированы).
        let dst_ip = udp_addr_to_ip(&dg.dst);
        if self.hijack.covers(dst_ip, dg.dst_port) {
            match self.dns_relay.as_ref() {
                Some(relay) => {
                    if let Some(response) = relay.accept_datagram(&dg.payload) {
                        match build_udp_reply_frame(
                            dg.dst,
                            dg.src,
                            dg.dst_port,
                            dg.src_port,
                            &response,
                        ) {
                            Some(frame) => {
                                self.stats.udp_dns_relayed += 1;
                                replies.push(frame);
                            }
                            None => {
                                // Грамматика фрейма отказала (u16-границы
                                // длины) — честный дроп.
                                self.stats.udp_dns_relay_frame_failures += 1;
                            }
                        }
                    } else {
                        // Машина дропнула честно (unparseable/
                        // oversized — её счётчики атрибутируют).
                        self.stats.udp_dns_relay_dropped += 1;
                    }
                }
                None => {
                    self.stats.udp_dns_hijack_drops += 1;
                }
            }
            return;
        }
        // 11-3c: the excluded-direct plan (D-58 — the TCP mirror: an
        // excluded destination rides the closed DIRECT leg BEFORE the
        // rules; the hijack classification still precedes).
        if self.excluded_direct.covers(dst_ip) {
            self.stats.udp_excluded_direct_relayed += 1;
            // Домена ЕЩЁ нет (исключение ПЕРЕД правилами): DNS-1-шов
            // инертен (форма прежняя).
            self.forward_udp_direct(&flow_key, &dg, replies, None);
            return;
        }
        // 12-16-ii: сниффер-шов (UDP-половина — QUIC клиентский
        // Initial; D-46 серверный хвост ОТЛОЖЕН до закрытия этапа
        // 12): инспеция датаграммы ДО маршрутизации, обнаруженный
        // домен ПЕРЕКРЫВАЕТ известный (та же дом-семантика, что и
        // TCP-половина). Форма БЕЗ шва НЕ меняется.
        let known_domain = self.host_lookup.host_for(dst_ip);
        let mut sniffed = None;
        if let Some(seam) = self.sniffer.as_mut() {
            sniffed = seam.inspect_udp(
                udp_addr_to_ip(&dg.src),
                dst_ip,
                dg.dst_port,
                known_domain.as_deref(),
                &dg.payload,
            );
        }
        let mut md = udp_frame_meta(&dg);
        // 11-2c: the host feed (the TCP mirror — the default lookup
        // answers None; the behavior without the injection is
        // unchanged).
        // AUD-T2-01: имя хост-фида копией — цель диала прокси-ноги
        // (TCP-зеркало: правило 2 [`Pipeline::proxy_dial_target`]).
        let fake_ip_name = known_domain.clone();
        if let Some(domain) = known_domain {
            md = md.with_domain(domain);
        }
        if let Some(outcome) = sniffed {
            self.stats.sniffer_domains_applied += 1;
            md = md.with_domain(outcome.domain);
            if outcome.override_destination {
                // D-65 п.5 (TCP-зеркало): подмена назначения —
                // адрес гаснет из metadata маршрутизации.
                md.clear_dst_ip();
            }
        }
        // The outcome owns the routing decision; the proxy arm carries
        // the whole forward sequence (the name binding stays in scope).
        match self.route(now_ns, &mut md) {
            RouteOutcome::Direct => {
                // 11-3a: the DIRECT leg carries the datagram (the
                // contract decision 6 closes — the stateless relay
                // shape: the reply frames reverse the datagram
                // addressing through the shared grammar).
                // Срез 12-43d DNS-1: домен metadata — шов резолвит
                // ПЕРЕД ногой при АКТИВНОМ шве (паритет
                // `DirectHostResolver`).
                self.forward_udp_direct(&flow_key, &dg, replies, md.domain());
            }
            RouteOutcome::Reject => {
                self.stats.udp_reject_drops += 1;
            }
            RouteOutcome::Zapret => {
                // 11-3b: the ZAPRET payload leg (the UDP mirror of the
                // TCP arm): the dialer half rides the DIRECT leg (the
                // stateless relay shape — the reply frames reverse the
                // datagram addressing through the shared grammar); the
                // desync half rides the independent packet plane
                // (D-g15). The DPI-state snapshot picks the
                // attribution (CONFIGURATION:81 for the Inactive arm).
                match self.dpi_plane {
                    DpiPlane::Active => {
                        self.stats.udp_zapret_leg_relayed += 1;
                        // DNS-1: домен metadata — шов резолвит ПЕРЕД
                        // ногой (ZAPRET-нога — DIRECT-плоскость).
                        self.forward_udp_direct(&flow_key, &dg, replies, md.domain());
                    }
                    DpiPlane::Inactive => {
                        self.stats.udp_zapret_dpi_off_direct += 1;
                        // DNS-1: домен metadata — шов резолвит ПЕРЕД
                        // ногой (фолбэк-нога — DIRECT-плоскость).
                        self.forward_udp_direct(&flow_key, &dg, replies, md.domain());
                    }
                }
            }
            RouteOutcome::Proxy(name) => {
                // D-73 срез 2в: домен metadata — WG-привязка
                // резолвит ПЕРЕД диалом ноги при АКТИВНОЙ привязке
                // (паритет `ResolveUDP` @ wireguard.go:862-875).
                // AUD-T2-01: имя хост-фида — цель диала
                // (подтверждённый фейковый IP → домен; TCP-зеркало).
                self.forward_udp_proxy(
                    &flow_key,
                    &dg,
                    name,
                    replies,
                    md.domain(),
                    fake_ip_name.as_deref(),
                );
            }
        }
    }

    /// The proxy-side UDP sequence: dial on miss, send, then the
    /// bounded response reads. The stored addressing record tracks
    /// every forwarded datagram (C.7d4b decision 4 — the poll phase
    /// replies through it).
    fn forward_udp_proxy(
        &mut self,
        flow_key: &UdpFlowKey,
        dg: &UdpDatagram,
        proxy: String,
        replies: &mut Vec<Vec<u8>>,
        // D-73 срез 2в: домен из metadata (хост-фид/QUIC-сниффер) —
        // при АКТИВНОЙ привязке WG-ноги резолвится ПЕРЕД диалом
        // прокси-ноги (паритет `ResolveUDP`); `None` — домена нет
        // (форма прежняя).
        domain: Option<&str>,
        // AUD-T2-01: имя ХОСТ-ФИДА (подтверждённый фейковый IP) —
        // цель диала прокси-ноги (TCP-зеркало); `None` — формы нет.
        fake_ip_name: Option<&str>,
    ) {
        // Dial on cache miss.
        if !self.udp_sessions.contains_key(flow_key) {
            // D-73 срез 2в: WG-привязка резолвит домен ПЕРЕД диалом
            // (паритет `ResolveUDP` @ wireguard.go:862-875);
            // AUD-T2-01: подтверждённый фейковый IP — доменная цель
            // (TCP-зеркало).
            let target =
                match self.proxy_dial_target(&proxy, domain, fake_ip_name, udp_addr_to_ip(&dg.dst))
                {
                    Ok(target) => target,
                    Err(_) => {
                        // Fail-closed: привязанная WG-нога — резолв
                        // отказал; даттограмма дропается со счётчиком
                        // (AGENTS §2 — no silent drops).
                        self.stats.udp_wg_dns_errors += 1;
                        return;
                    }
                };
            match self.dialer.dial_udp(&proxy, &target, dg.dst_port) {
                Ok(session) => {
                    self.udp_sessions.insert(
                        flow_key.clone(),
                        UdpPath {
                            session,
                            // The record starts at the FIRST datagram
                            // (the dial binds its destination — the d3
                            // first-destination binding).
                            last_dest: UdpDest {
                                dst: dg.dst,
                                dst_port: dg.dst_port,
                            },
                        },
                    );
                    self.stats.udp_sessions_opened += 1;
                }
                Err(_) => {
                    self.stats.udp_dial_errors += 1;
                    return;
                }
            }
        }
        // Send the datagram. The entry exists: the miss path above
        // inserted it (a dial failure returned already).
        let path = self
            .udp_sessions
            .get_mut(flow_key)
            .expect("the dial path inserted the entry");
        if path.session.send_payload(&dg.payload).is_err() {
            self.stats.udp_send_errors += 1;
            self.udp_sessions.remove(flow_key);
            self.stats.udp_sessions_closed += 1;
            return;
        }
        // The record tracks the LAST forwarded datagram (UdpAddr is
        // Copy): the poll phase reverses it into the reply frames.
        self.udp_sessions
            .get_mut(flow_key)
            .expect("the send above proved the entry exists")
            .last_dest = UdpDest {
            dst: dg.dst,
            dst_port: dg.dst_port,
        };
        // The bounded response read (the per-step cap keeps the
        // synchronous step finite; the bound itself is the detection
        // — no hidden state).
        let mut buf = vec![0u8; TCP_READ_BUF];
        let mut reads = 0usize;
        loop {
            let path = self
                .udp_sessions
                .get_mut(flow_key)
                .expect("the send above proved the entry exists");
            match path.session.recv_response(&mut buf) {
                Ok(0) => break, // nothing pending right now
                Ok(n) => {
                    // The reply frame reverses the datagram addressing
                    // (aeris-tun udp_reply builder owns the grammar).
                    match build_udp_reply_frame(dg.dst, dg.src, dg.dst_port, dg.src_port, &buf[..n])
                    {
                        Some(frame) => {
                            replies.push(frame);
                            self.stats.udp_responses_built += 1;
                        }
                        // Refused grammar (the u16 length overflow):
                        // the response datagram is lost — counted, no
                        // silent drop (AGENTS §2).
                        None => self.stats.udp_responses_refused += 1,
                    }
                }
                Err(_) => {
                    // The path closed: evict the cache entry.
                    self.udp_sessions.remove(flow_key);
                    self.stats.udp_sessions_closed += 1;
                    self.stats.udp_recv_errors += 1;
                    break;
                }
            }
            reads += 1;
            if reads >= UDP_RESPONSE_CAP {
                self.stats.udp_response_cap_hits += 1;
                break;
            }
        }
    }

    /// The UDP poll cycle (C.7d4b decision 4): ONE bounded drain of a
    /// cached path per pump step. The reply frames reverse the STORED
    /// addressing record (the poll phase has no datagram in hand); a
    /// read error evicts the path; the cap keeps the step finite.
    fn poll_udp_path(&mut self, flow_key: &UdpFlowKey, replies: &mut Vec<Vec<u8>>) {
        // The record is Copy; read it before the drain loop borrows
        // the entry mutably.
        let dest = self
            .udp_sessions
            .get(flow_key)
            .expect("the key came from the cache enumeration")
            .last_dest;
        let mut buf = vec![0u8; TCP_READ_BUF];
        let mut reads = 0usize;
        loop {
            let path = self
                .udp_sessions
                .get_mut(flow_key)
                .expect("the key came from the cache enumeration");
            match path.session.recv_response(&mut buf) {
                Ok(0) => break, // nothing pending right now
                Ok(n) => {
                    // The reply frame reverses the STORED record: the
                    // source half rides the full-cone flow key, the
                    // destination half the record (the same grammar
                    // the post-send drain owns).
                    match build_udp_reply_frame(
                        dest.dst,
                        flow_key.src,
                        dest.dst_port,
                        flow_key.src_port,
                        &buf[..n],
                    ) {
                        Some(frame) => {
                            replies.push(frame);
                            self.stats.udp_responses_built += 1;
                        }
                        None => self.stats.udp_responses_refused += 1,
                    }
                }
                Err(_) => {
                    // The path closed: evict the cache entry.
                    self.udp_sessions.remove(flow_key);
                    self.stats.udp_sessions_closed += 1;
                    self.stats.udp_recv_errors += 1;
                    break;
                }
            }
            reads += 1;
            if reads >= UDP_RESPONSE_CAP {
                self.stats.udp_response_cap_hits += 1;
                break;
            }
        }
    }

    // ===== The DIRECT leg (11-3a — the UDP mirror of the proxy
    // discipline above; the stateless relay: every reply frame reverses
    // the datagram addressing through the shared grammar) =====

    /// Forward one UDP datagram through the DIRECT leg (11-3a): dial on
    /// miss (the first-destination binding — the d3 discipline the
    /// proxy side rides), send, then the bounded response reads. The
    /// stored addressing record tracks every forwarded datagram (the
    /// poll phase mirror). The relay is STATELESS at the frame level:
    /// the reply grammar ([`build_udp_reply_frame`]) owns the framing —
    /// no persistent path semantics beyond the socket facade.
    fn forward_udp_direct(
        &mut self,
        flow_key: &UdpFlowKey,
        dg: &UdpDatagram,
        replies: &mut Vec<Vec<u8>>,
        // Срез 12-43d DNS-1: домен из metadata (хост-фид/QUIC-сниффер)
        // — при АКТИВНОМ шве резолвится ПЕРЕД диалом ноги; `None` —
        // домена нет (форма прежняя).
        domain: Option<&str>,
    ) {
        // Dial on cache miss (the direct leg carries NO proxy identity
        // — only the raw flow destination).
        if !self.direct_udp_sessions.contains_key(flow_key) {
            let dst_ip = match self.direct_dst(domain, udp_addr_to_ip(&dg.dst)) {
                Some(ip) => ip,
                None => {
                    // Fail-closed (контракт
                    // [`DirectTargetResolver`]): резолв отказал —
                    // датаграмма дропается со счётчиком.
                    self.stats.udp_direct_dns_errors += 1;
                    return;
                }
            };
            match self.direct.connect_udp(dst_ip, dg.dst_port) {
                Ok(session) => {
                    self.direct_udp_sessions.insert(
                        flow_key.clone(),
                        UdpPath {
                            session,
                            // The record starts at the FIRST datagram
                            // (the connect binds its destination — the
                            // d3 first-destination binding mirror).
                            last_dest: UdpDest {
                                dst: dg.dst,
                                dst_port: dg.dst_port,
                            },
                        },
                    );
                }
                Err(_) => {
                    // Fail-closed: the datagram drops with the
                    // dedicated counter (AGENTS §2 — no silent drops;
                    // a module failure never takes the pipeline down,
                    // ARCHITECTURE §1).
                    self.stats.udp_direct_dial_errors += 1;
                    return;
                }
            }
        }
        // Send the datagram. The entry exists: the miss path above
        // inserted it (a dial failure returned already).
        let path = self
            .direct_udp_sessions
            .get_mut(flow_key)
            .expect("the dial path inserted the entry");
        if path.session.send_payload(&dg.payload).is_err() {
            self.stats.udp_direct_send_errors += 1;
            self.direct_udp_sessions.remove(flow_key);
            self.stats.udp_direct_sessions_closed += 1;
            return;
        }
        self.stats.udp_direct_relayed += 1;
        // The record tracks the LAST forwarded datagram (UdpAddr is
        // Copy): the poll phase reverses it into the reply frames.
        self.direct_udp_sessions
            .get_mut(flow_key)
            .expect("the send above proved the entry exists")
            .last_dest = UdpDest {
            dst: dg.dst,
            dst_port: dg.dst_port,
        };
        // The bounded response read (the per-step cap keeps the
        // synchronous step finite; the bound itself is the detection —
        // no hidden state). The reply frames reverse the datagram
        // addressing (the shared grammar owns it — 11-3a stateless
        // relay).
        let mut buf = vec![0u8; TCP_READ_BUF];
        let mut reads = 0usize;
        loop {
            let path = self
                .direct_udp_sessions
                .get_mut(flow_key)
                .expect("the send above proved the entry exists");
            match path.session.recv_response(&mut buf) {
                Ok(0) => break, // nothing pending right now
                Ok(n) => {
                    match build_udp_reply_frame(dg.dst, dg.src, dg.dst_port, dg.src_port, &buf[..n])
                    {
                        Some(frame) => {
                            replies.push(frame);
                            self.stats.udp_responses_built += 1;
                        }
                        // Refused grammar (the u16 length overflow):
                        // the response datagram is lost — counted, no
                        // silent drop (AGENTS §2).
                        None => self.stats.udp_responses_refused += 1,
                    }
                }
                Err(_) => {
                    // The path closed: evict the cache entry.
                    self.direct_udp_sessions.remove(flow_key);
                    self.stats.udp_direct_sessions_closed += 1;
                    self.stats.udp_direct_recv_errors += 1;
                    break;
                }
            }
            reads += 1;
            if reads >= UDP_RESPONSE_CAP {
                self.stats.udp_response_cap_hits += 1;
                break;
            }
        }
    }

    /// The DIRECT leg UDP poll cycle (11-3a — the mirror of
    /// [`Self::poll_udp_path`]): ONE bounded drain of a cached direct
    /// path per step. The reply frames reverse the STORED addressing
    /// record (the poll phase has no datagram in hand); a read error
    /// evicts the path; the cap keeps the step finite.
    fn poll_udp_direct_path(&mut self, flow_key: &UdpFlowKey, replies: &mut Vec<Vec<u8>>) {
        // The record is Copy; read it before the drain loop borrows
        // the entry mutably.
        let dest = self
            .direct_udp_sessions
            .get(flow_key)
            .expect("the key came from the cache enumeration")
            .last_dest;
        let mut buf = vec![0u8; TCP_READ_BUF];
        let mut reads = 0usize;
        loop {
            let path = self
                .direct_udp_sessions
                .get_mut(flow_key)
                .expect("the key came from the cache enumeration");
            match path.session.recv_response(&mut buf) {
                Ok(0) => break, // nothing pending right now
                Ok(n) => {
                    // The reply frame reverses the STORED record: the
                    // source half rides the full-cone flow key, the
                    // destination half the record (the same grammar
                    // the post-send drain owns).
                    match build_udp_reply_frame(
                        dest.dst,
                        flow_key.src,
                        dest.dst_port,
                        flow_key.src_port,
                        &buf[..n],
                    ) {
                        Some(frame) => {
                            replies.push(frame);
                            self.stats.udp_responses_built += 1;
                        }
                        None => self.stats.udp_responses_refused += 1,
                    }
                }
                Err(_) => {
                    // The path closed: evict the cache entry.
                    self.direct_udp_sessions.remove(flow_key);
                    self.stats.udp_direct_sessions_closed += 1;
                    self.stats.udp_direct_recv_errors += 1;
                    break;
                }
            }
            reads += 1;
            if reads >= UDP_RESPONSE_CAP {
                self.stats.udp_response_cap_hits += 1;
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_rips::udp_transport::EnqueueOutcome;
    use aeris_routing::{
        ChainRule, GroupKind, GroupSet, GroupSpec, LoadBalanceStrategy, RuleProviderSet, RuleSource,
    };
    use aeris_tun::{IssError, IssSource, TcpTerminationProfile, TimeSource};
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::rc::Rc;

    // ===== Test doubles (D-54 determinism) =====

    /// The deterministic ISS source (the tcp_session test precedent).
    struct FixedIss(u32);

    impl IssSource for FixedIss {
        fn next_u32(&mut self) -> Result<u32, IssError> {
            let value = self.0;
            self.0 = self.0.wrapping_add(0x9e37_79b9);
            Ok(value)
        }
    }

    /// The deterministic clock.
    struct FixedClock(u64);

    impl TimeSource for FixedClock {
        fn now_ns(&mut self) -> u64 {
            self.0
        }
    }

    // ===== Frame builders (test-local grammars) =====

    const LOCAL: [u8; 4] = [198, 51, 100, 1];
    const REMOTE: [u8; 4] = [203, 0, 113, 2];
    const PEER_SEQ: u32 = 1000;
    const ISS: u32 = 1234;
    const FRAG_ID_SEED: u32 = 0x5100_0000;

    /// RFC 1071 one's complement sum over the 20-byte v4 header.
    fn ipv4_checksum(header: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in header.chunks(2) {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !sum as u16
    }

    /// A v4 frame carrying the TCP segment (the inbound posture does
    /// not verify the checksum; computed for grammar completeness).
    fn v4_tcp_frame(segment: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00];
        frame.extend_from_slice(&[0, 0]); // total_len placeholder
        frame.extend_from_slice(&[0, 1]); // id
        frame.extend_from_slice(&[0, 0]); // flags/fragment
        frame.push(64); // TTL
        frame.push(6); // TCP
        frame.extend_from_slice(&[0, 0]); // checksum placeholder
        frame.extend_from_slice(&LOCAL);
        frame.extend_from_slice(&REMOTE);
        frame.extend_from_slice(segment);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = ipv4_checksum(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// A raw TCP segment (the eight arguments mirror the wire grammar
    /// one-to-one — the tcp_session test-helper precedent).
    #[allow(clippy::too_many_arguments)]
    fn tcp_segment(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let doff = 20 + options.len();
        let mut seg = vec![0u8; doff + payload.len()];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = u8::try_from((doff / 4) << 4).unwrap();
        seg[13] = flags;
        seg[14..16].copy_from_slice(&window.to_be_bytes());
        seg[20..doff].copy_from_slice(options);
        seg[doff..].copy_from_slice(payload);
        seg
    }

    /// The bare SYN frame (with the MSS option).
    fn syn_frame(src_port: u16) -> Vec<u8> {
        let mut opts = [0u8; 4];
        opts[0] = 2; // MSS
        opts[1] = 4;
        opts[2..4].copy_from_slice(&1460u16.to_be_bytes());
        v4_tcp_frame(&tcp_segment(
            src_port, 80, PEER_SEQ, 0, 0x02, 64240, &opts, b"",
        ))
    }

    /// The handshake's final ACK frame.
    fn final_ack_frame(src_port: u16) -> Vec<u8> {
        v4_tcp_frame(&tcp_segment(
            src_port,
            80,
            PEER_SEQ + 1,
            ISS + 1,
            0x10,
            64240,
            &[],
            b"",
        ))
    }

    /// The data frame (PSH|ACK).
    fn data_frame(src_port: u16, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        v4_tcp_frame(&tcp_segment(
            src_port,
            80,
            seq,
            ack,
            0x18,
            64240,
            &[],
            payload,
        ))
    }

    /// The directed test key (port 4000 -> 80).
    fn test_key(src_port: u16) -> TcpSessionKey {
        TcpSessionKey {
            src: TcpAddr::V4(LOCAL),
            src_port,
            dst: TcpAddr::V4(REMOTE),
            dst_port: 80,
        }
    }

    // ===== Harness fixtures =====

    /// Feed the terminator the full handshake plus one data frame.
    fn feed_handshake_and_data(terminator: &mut TcpTerminator, payload: &[u8]) {
        FrameDispatch::on_tcp(terminator, &syn_frame(4000));
        FrameDispatch::on_tcp(terminator, &final_ack_frame(4000));
        FrameDispatch::on_tcp(
            terminator,
            &data_frame(4000, PEER_SEQ + 1, ISS + 1, payload),
        );
    }

    /// Feed the terminator the bare handshake (SYN + final ACK): the
    /// session lands in the registry, the payload shelf stays empty
    /// (the white-box forward test drives the payload explicitly).
    fn feed_handshake(terminator: &mut TcpTerminator) {
        FrameDispatch::on_tcp(terminator, &syn_frame(4000));
        FrameDispatch::on_tcp(terminator, &final_ack_frame(4000));
    }

    /// A chain matching the test remote with the given target.
    fn chain_with(target: &str) -> RuleChain {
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

    /// An empty chain (nothing can match).
    fn empty_chain() -> RuleChain {
        RuleChain::compile(&[], &BTreeMap::new(), &RuleProviderSet::new())
            .expect("empty chain compiles")
    }

    /// A select group with two members (no pin -> the first member).
    fn groups_with_select() -> GroupSet {
        GroupSet::compile(&[GroupSpec::new(
            "proxy-group",
            GroupKind::Select,
            vec!["member-a".to_owned(), "member-b".to_owned()],
        )])
        .expect("groups compile")
    }

    // ===== 12-43b P11: метаданные маршрута едут в контекст выборки =====

    /// A consistent-hashing load-balance group with four members (the
    /// default strategy — `GroupSpec::new` без явного strategy).
    fn groups_with_consistent_hashing() -> GroupSet {
        GroupSet::compile(&[GroupSpec::new(
            "balance-group",
            GroupKind::LoadBalance,
            vec![
                "member-a".to_owned(),
                "member-b".to_owned(),
                "member-c".to_owned(),
                "member-d".to_owned(),
            ],
        )])
        .expect("groups compile")
    }

    /// One resolution pass of the balance group (the inner resolver —
    /// тот же шов, что прод-путь `route_target`).
    fn resolve_balance_once(
        groups: &mut GroupSet,
        health: &MemberHealthTable,
        md: Option<&Metadata>,
    ) -> RouteOutcome {
        let mut visited = Vec::new();
        resolve_route_target_inner(groups, health, 0, "balance-group", &mut visited, md)
    }

    #[test]
    fn consistent_hashing_spreads_over_distinct_routing_metadata() {
        // P11 до фикса: пустой контекст хешировал константу (`""`) —
        // ВСЕ потоки липли к ОДНОМУ участнику. После фикса: ключ
        // выводится из метаданных (DstIP) — разные назначения
        // РАСПРЕДЕЛЯЮТСЯ по членам группы (паритет mihomo
        // `loadbalance.go` `keyOf(metadata)`).
        let health = MemberHealthTable::new();
        let mut groups = groups_with_consistent_hashing();
        let mut seen = std::collections::BTreeSet::new();
        for last in 1u8..=32 {
            let md = Metadata::new().with_dst_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)));
            match resolve_balance_once(&mut groups, &health, Some(&md)) {
                RouteOutcome::Proxy(name) => {
                    seen.insert(name);
                }
                other => panic!("the member resolves to a proxy: {other:?}"),
            }
        }
        assert!(
            seen.len() >= 2,
            "distinct destinations must spread over members: {seen:?}"
        );
    }

    #[test]
    fn consistent_hashing_is_sticky_per_routing_metadata() {
        // Тот же ключ (метаданные) — тот же участник (консистентный
        // хеш: повторный резолв детерминирован).
        let health = MemberHealthTable::new();
        let mut groups = groups_with_consistent_hashing();
        let md = Metadata::new().with_dst_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        let first = resolve_balance_once(&mut groups, &health, Some(&md));
        for _ in 0..8 {
            assert_eq!(
                resolve_balance_once(&mut groups, &health, Some(&md)),
                first,
                "the same metadata must keep the same member"
            );
        }
    }

    #[test]
    fn sticky_sessions_spread_over_distinct_sources() {
        // sticky-sessions ключ — `getKeyWithSrcAndDst` (src+dst):
        // разные источники при одном назначении РАСПРЕДЕЛЯЮТСЯ
        // (P11 — контекст несёт SrcIP/DstIP).
        let health = MemberHealthTable::new();
        let mut groups = GroupSet::compile(&[GroupSpec::new(
            "balance-group",
            GroupKind::LoadBalance,
            vec![
                "member-a".to_owned(),
                "member-b".to_owned(),
                "member-c".to_owned(),
                "member-d".to_owned(),
            ],
        )
        .with_strategy(LoadBalanceStrategy::StickySessions)])
        .expect("groups compile");
        let mut seen = std::collections::BTreeSet::new();
        for last in 1u8..=32 {
            let md = Metadata::new()
                .with_src_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
                .with_dst_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
            match resolve_balance_once(&mut groups, &health, Some(&md)) {
                RouteOutcome::Proxy(name) => {
                    seen.insert(name);
                }
                other => panic!("the member resolves to a proxy: {other:?}"),
            }
        }
        assert!(
            seen.len() >= 2,
            "distinct sources must spread over members: {seen:?}"
        );
    }

    #[test]
    fn the_named_dns_path_keeps_the_empty_context() {
        // Решение владельца 31.12: `resolve_route_target` (DNS-
        // эндпоинт-роутер) — путь БЕЗ метаданных соединения: контекст
        // пуст, ключ выборки — дефолт-форма (константа → один и тот
        // же участник на все вызовы; распределения НЕТ — это и есть
        // задокументированная форма пути).
        let health = MemberHealthTable::new();
        let mut groups = groups_with_consistent_hashing();
        let first = resolve_route_target(&mut groups, &health, 0, "balance-group");
        for _ in 0..8 {
            assert_eq!(
                resolve_route_target(&mut groups, &health, 0, "balance-group"),
                first,
                "the metadata-free path stays deterministic"
            );
        }
    }

    // ===== Fake dialer =====

    /// A scripted TCP session profile.
    #[derive(Default)]
    struct TcpScript {
        fail_write: bool,
        fail_read: bool,
        /// C.7d4b decision 3: the proxy-side EOF rides the read ERROR
        /// (an exhausted queue alone means "nothing pending right
        /// now").
        eof: bool,
        /// Greedy mode: every read returns one byte forever (the
        /// poll-cap test — the `UdpScript::greedy` mirror).
        greedy: bool,
        /// The responses served per read (moved into the shared queue
        /// at dial time).
        responses: Vec<Vec<u8>>,
    }

    /// A scripted UDP path profile.
    #[derive(Default)]
    struct UdpScript {
        fail_send: bool,
        fail_recv: bool,
        /// Greedy mode: every read returns one byte forever (the cap
        /// test).
        greedy: bool,
        /// The responses served per read (moved into the shared queue
        /// at dial time).
        responses: Vec<Vec<u8>>,
    }

    /// The shared observation log (the sessions push into it; the test
    /// reads it after the pump — the pipeline owns the sessions).
    #[derive(Default)]
    struct FakeState {
        fail_tcp_dial: bool,
        fail_udp_dial: bool,
        tcp_scripts: VecDeque<TcpScript>,
        udp_scripts: VecDeque<UdpScript>,
        /// The dial log rides the FULL target (AUD-T2-01):
        /// `ProxyDialTarget::Ip` (литерал) или `::Domain` (домен
        /// подтверждённого фейкового IP).
        tcp_dials: Vec<(String, ProxyDialTarget, u16)>,
        udp_dials: Vec<(String, ProxyDialTarget, u16)>,
        tcp_writes: Vec<Vec<u8>>,
        udp_sends: Vec<Vec<u8>>,
        /// Per-dial response queues (C.7d4b): the queue index rides
        /// the session, so a test can inject responses BETWEEN pumps —
        /// the idle-pickup scenarios the poll phase exists for.
        tcp_queues: Vec<VecDeque<Vec<u8>>>,
        udp_queues: Vec<VecDeque<Vec<u8>>>,
        /// Runtime knob (C.7d4b): flip it BETWEEN pumps to refuse a
        /// cached path's recv — the poll-phase eviction pickup (the
        /// dial-time `UdpScript::fail_recv` fires during the first
        /// pump only).
        udp_recv_refused: bool,
        // ===== 11-3a: the DIRECT leg doubles (the same recording
        // discipline — the connects carry the RAW destination). =====
        fail_direct_tcp_connect: bool,
        fail_direct_udp_connect: bool,
        /// The per-connect response scripts (moved into the shared
        /// queues at connect time — the shared-queue discipline).
        direct_scripts: VecDeque<DirectScript>,
        direct_tcp_connects: Vec<(IpAddr, u16)>,
        direct_udp_connects: Vec<(IpAddr, u16)>,
        direct_tcp_writes: Vec<Vec<u8>>,
        direct_udp_sends: Vec<Vec<u8>>,
        direct_tcp_queues: Vec<VecDeque<Vec<u8>>>,
        direct_udp_queues: Vec<VecDeque<Vec<u8>>>,
        /// Runtime knob (the poll-phase eviction pickup mirror): refuse
        /// a CACHED direct path's recv BETWEEN pumps.
        direct_recv_refused: bool,
    }

    /// A scripted DIRECT leg profile (the TCP product rides
    /// `fail_write`/`fail_read` as the write/recv knobs; the UDP
    /// product rides them as the send/recv knobs — the shared script
    /// serves both connects).
    #[derive(Default)]
    struct DirectScript {
        fail_write: bool,
        fail_read: bool,
        /// C.7d4b decision 3 mirror: the direct-side EOF rides the read
        /// ERROR (the exhausted queue alone means "nothing pending").
        eof: bool,
        /// Greedy mode: every read returns one byte forever (the cap
        /// mirror).
        greedy: bool,
        /// The responses served per connect (moved into the shared
        /// queue at connect time).
        responses: Vec<Vec<u8>>,
    }

    struct FakeDialer {
        state: Rc<RefCell<FakeState>>,
    }

    impl FakeDialer {
        fn new(state: Rc<RefCell<FakeState>>) -> Self {
            Self { state }
        }
    }

    impl ProxyDialer for FakeDialer {
        type Tcp = FakeTcpSession;
        type Udp = FakeUdpSession;

        fn dial_tcp(
            &mut self,
            proxy: &str,
            target: &ProxyDialTarget,
            dst_port: u16,
        ) -> io::Result<FakeTcpSession> {
            let mut state = self.state.borrow_mut();
            state
                .tcp_dials
                .push((proxy.to_owned(), target.clone(), dst_port));
            if state.fail_tcp_dial {
                return Err(io::Error::other("dial refused"));
            }
            let script = state.tcp_scripts.pop_front().unwrap_or_default();
            // The responses ride a SHARED queue (C.7d4b): the index
            // rides the session, so tests can inject between pumps.
            let queue_index = state.tcp_queues.len();
            state.tcp_queues.push(VecDeque::from(script.responses));
            Ok(FakeTcpSession {
                state: Rc::clone(&self.state),
                queue_index,
                fail_write: script.fail_write,
                fail_read: script.fail_read,
                eof: script.eof,
                greedy: script.greedy,
            })
        }

        fn dial_udp(
            &mut self,
            proxy: &str,
            target: &ProxyDialTarget,
            dst_port: u16,
        ) -> io::Result<FakeUdpSession> {
            let mut state = self.state.borrow_mut();
            state
                .udp_dials
                .push((proxy.to_owned(), target.clone(), dst_port));
            if state.fail_udp_dial {
                return Err(io::Error::other("dial refused"));
            }
            let script = state.udp_scripts.pop_front().unwrap_or_default();
            // The shared-queue discipline (C.7d4b — the TCP mirror).
            let queue_index = state.udp_queues.len();
            state.udp_queues.push(VecDeque::from(script.responses));
            Ok(FakeUdpSession {
                state: Rc::clone(&self.state),
                queue_index,
                fail_send: script.fail_send,
                fail_recv: script.fail_recv,
                greedy: script.greedy,
            })
        }
    }

    struct FakeTcpSession {
        state: Rc<RefCell<FakeState>>,
        /// The shared-queue index (C.7d4b: injected between pumps).
        queue_index: usize,
        fail_write: bool,
        fail_read: bool,
        eof: bool,
        greedy: bool,
    }

    impl TcpProxySession for FakeTcpSession {
        fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            if self.fail_write {
                return Err(io::Error::other("write refused"));
            }
            self.state.borrow_mut().tcp_writes.push(buf.to_vec());
            Ok(())
        }

        fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_read {
                return Err(io::Error::other("read refused"));
            }
            if self.greedy {
                buf[0] = 0x5A;
                return Ok(1);
            }
            let response = self
                .state
                .borrow_mut()
                .tcp_queues
                .get_mut(self.queue_index)
                .and_then(|queue| queue.pop_front());
            match response {
                Some(response) => {
                    let n = response.len().min(buf.len());
                    buf[..n].copy_from_slice(&response[..n]);
                    Ok(n)
                }
                // C.7d4b decision 3: the exhausted queue surfaces the
                // proxy-side EOF as an ERROR; the queue alone means
                // "nothing pending right now".
                None if self.eof => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "proxy-side EOF",
                )),
                None => Ok(0),
            }
        }
    }

    struct FakeUdpSession {
        state: Rc<RefCell<FakeState>>,
        /// The shared-queue index (C.7d4b: injected between pumps).
        queue_index: usize,
        fail_send: bool,
        fail_recv: bool,
        greedy: bool,
    }

    impl UdpProxySession for FakeUdpSession {
        fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            if self.fail_send {
                return Err(io::Error::other("send refused"));
            }
            self.state.borrow_mut().udp_sends.push(buf.to_vec());
            Ok(())
        }

        fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // The runtime knob fires for CACHED paths too (the
            // poll-phase eviction pickup — C.7d4b).
            let refused = self.state.borrow().udp_recv_refused;
            if refused {
                return Err(io::Error::other("recv refused"));
            }
            if self.fail_recv {
                return Err(io::Error::other("recv refused"));
            }
            if self.greedy {
                buf[0] = 0x5A;
                return Ok(1);
            }
            let response = self
                .state
                .borrow_mut()
                .udp_queues
                .get_mut(self.queue_index)
                .and_then(|queue| queue.pop_front());
            match response {
                Some(response) => {
                    let n = response.len().min(buf.len());
                    buf[..n].copy_from_slice(&response[..n]);
                    Ok(n)
                }
                // Exhausted queue: nothing pending right now.
                None => Ok(0),
            }
        }
    }

    // ===== 11-3a: the DIRECT leg doubles (D-54 recording fakes) =====

    struct FakeDirectDialer {
        state: Rc<RefCell<FakeState>>,
    }

    impl FakeDirectDialer {
        fn new(state: Rc<RefCell<FakeState>>) -> Self {
            Self { state }
        }
    }

    impl DirectDialer for FakeDirectDialer {
        type Tcp = FakeDirectTcpSession;
        type Udp = FakeDirectUdpSession;

        fn connect_tcp(
            &mut self,
            dst_ip: IpAddr,
            dst_port: u16,
        ) -> io::Result<FakeDirectTcpSession> {
            let mut state = self.state.borrow_mut();
            // The connect carries the RAW destination — NO proxy name
            // (the direct leg carries no proxy identity).
            state.direct_tcp_connects.push((dst_ip, dst_port));
            if state.fail_direct_tcp_connect {
                return Err(io::Error::other("direct connect refused"));
            }
            let script = state.direct_scripts.pop_front().unwrap_or_default();
            // The shared-queue discipline (the proxy-side mirror).
            let queue_index = state.direct_tcp_queues.len();
            state
                .direct_tcp_queues
                .push(VecDeque::from(script.responses));
            Ok(FakeDirectTcpSession {
                state: Rc::clone(&self.state),
                queue_index,
                fail_write: script.fail_write,
                fail_read: script.fail_read,
                eof: script.eof,
                greedy: script.greedy,
            })
        }

        fn connect_udp(
            &mut self,
            dst_ip: IpAddr,
            dst_port: u16,
        ) -> io::Result<FakeDirectUdpSession> {
            let mut state = self.state.borrow_mut();
            state.direct_udp_connects.push((dst_ip, dst_port));
            if state.fail_direct_udp_connect {
                return Err(io::Error::other("direct connect refused"));
            }
            let script = state.direct_scripts.pop_front().unwrap_or_default();
            let queue_index = state.direct_udp_queues.len();
            state
                .direct_udp_queues
                .push(VecDeque::from(script.responses));
            Ok(FakeDirectUdpSession {
                state: Rc::clone(&self.state),
                queue_index,
                fail_write: script.fail_write,
                fail_read: script.fail_read,
                greedy: script.greedy,
            })
        }
    }

    struct FakeDirectTcpSession {
        state: Rc<RefCell<FakeState>>,
        /// The shared-queue index (the injection-between-pumps mirror).
        queue_index: usize,
        fail_write: bool,
        fail_read: bool,
        eof: bool,
        greedy: bool,
    }

    impl crate::direct_leg::DirectTcpSession for FakeDirectTcpSession {
        fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            if self.fail_write {
                return Err(io::Error::other("direct write refused"));
            }
            self.state.borrow_mut().direct_tcp_writes.push(buf.to_vec());
            Ok(())
        }

        fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_read {
                return Err(io::Error::other("direct read refused"));
            }
            if self.greedy {
                buf[0] = 0x5A;
                return Ok(1);
            }
            let response = self
                .state
                .borrow_mut()
                .direct_tcp_queues
                .get_mut(self.queue_index)
                .and_then(|queue| queue.pop_front());
            match response {
                Some(response) => {
                    let n = response.len().min(buf.len());
                    buf[..n].copy_from_slice(&response[..n]);
                    Ok(n)
                }
                // The C.7d4b decision 3 mirror: the exhausted queue
                // surfaces the direct-side EOF as an ERROR; the queue
                // alone means "nothing pending right now".
                None if self.eof => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "direct-side EOF",
                )),
                None => Ok(0),
            }
        }
    }

    struct FakeDirectUdpSession {
        state: Rc<RefCell<FakeState>>,
        /// The shared-queue index (the injection-between-pumps mirror).
        queue_index: usize,
        fail_write: bool,
        fail_read: bool,
        greedy: bool,
    }

    impl crate::direct_leg::DirectUdpSession for FakeDirectUdpSession {
        fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            if self.fail_write {
                return Err(io::Error::other("direct send refused"));
            }
            self.state.borrow_mut().direct_udp_sends.push(buf.to_vec());
            Ok(())
        }

        fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // The runtime knob fires for CACHED paths too (the
            // poll-phase eviction pickup mirror).
            if self.state.borrow().direct_recv_refused {
                return Err(io::Error::other("direct recv refused"));
            }
            if self.fail_read {
                return Err(io::Error::other("direct recv refused"));
            }
            if self.greedy {
                buf[0] = 0x5A;
                return Ok(1);
            }
            let response = self
                .state
                .borrow_mut()
                .direct_udp_queues
                .get_mut(self.queue_index)
                .and_then(|queue| queue.pop_front());
            match response {
                Some(response) => {
                    let n = response.len().min(buf.len());
                    buf[..n].copy_from_slice(&response[..n]);
                    Ok(n)
                }
                // Exhausted queue: nothing pending right now.
                None => Ok(0),
            }
        }
    }

    /// The fixture bundle: everything a pipeline test owns (C.7d4: the
    /// pipeline takes chain/groups BY VALUE and the session layer
    /// rides the pump calls as parameters — the harness keeps the
    /// ownership straight).
    struct Harness {
        state: Rc<RefCell<FakeState>>,
        terminator: TcpTerminator,
        registry: UdpFlowRegistry,
        chain: RuleChain,
        groups: GroupSet,
    }

    impl Harness {
        fn new(target: &str) -> Self {
            Self {
                state: Rc::new(RefCell::new(FakeState::default())),
                terminator: TcpTerminator::new(
                    FixedIss(ISS),
                    TcpTerminationProfile::default(),
                    FixedClock(0),
                    FixedIss(FRAG_ID_SEED),
                ),
                registry: UdpFlowRegistry::new(),
                chain: chain_with(target),
                groups: groups_with_select(),
            }
        }
    }

    // ===== Metadata builders =====

    #[test]
    fn tcp_frame_meta_maps_the_v4_quadruple() {
        let md = tcp_frame_meta(&test_key(4000));
        assert_eq!(md.network(), Some(Network::Tcp));
        assert_eq!(md.src_ip(), Some(IpAddr::V4(Ipv4Addr::from(LOCAL))));
        assert_eq!(md.dst_ip(), Some(IpAddr::V4(Ipv4Addr::from(REMOTE))));
        assert_eq!(md.dst_port(), Some(80));
    }

    #[test]
    fn tcp_frame_meta_maps_v6_addresses() {
        let key = TcpSessionKey {
            src: TcpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            src_port: 4000,
            dst: TcpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            dst_port: 443,
        };
        let md = tcp_frame_meta(&key);
        assert_eq!(md.network(), Some(Network::Tcp));
        assert_eq!(md.dst_port(), Some(443));
        assert!(matches!(md.src_ip(), Some(IpAddr::V6(_))));
        assert!(matches!(md.dst_ip(), Some(IpAddr::V6(_))));
    }

    #[test]
    fn udp_frame_meta_maps_the_v4_datagram() {
        let dg = UdpDatagram {
            src: UdpAddr::V4(LOCAL),
            src_port: 4000,
            dst: UdpAddr::V4(REMOTE),
            dst_port: 53,
            payload: vec![0u8; 4],
        };
        let md = udp_frame_meta(&dg);
        assert_eq!(md.network(), Some(Network::Udp));
        assert_eq!(md.src_ip(), Some(IpAddr::V4(Ipv4Addr::from(LOCAL))));
        assert_eq!(md.dst_ip(), Some(IpAddr::V4(Ipv4Addr::from(REMOTE))));
        assert_eq!(md.dst_port(), Some(53));
    }

    #[test]
    fn udp_frame_meta_maps_v6_addresses() {
        let dg = UdpDatagram {
            src: UdpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            src_port: 4000,
            dst: UdpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            dst_port: 5353,
            payload: vec![0u8; 4],
        };
        let md = udp_frame_meta(&dg);
        assert_eq!(md.network(), Some(Network::Udp));
        assert!(matches!(md.src_ip(), Some(IpAddr::V6(_))));
        assert!(matches!(md.dst_ip(), Some(IpAddr::V6(_))));
        assert_eq!(md.dst_port(), Some(5353));
    }

    // ===== Process enrichment (срез 12-26, паритет-фикс D1) =====

    /// The scripted process-lookup double (D1 seam — D-54
    /// determinism: the call counter rides an AtomicUsize — the trait
    /// is &-based and the seam rides `Arc` (Send + Sync)).
    struct FakeProcessLookup {
        info: Option<crate::process_lookup::ProcessInfo>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl ProcessLookup for FakeProcessLookup {
        fn find(
            &self,
            _network: Network,
            _src_ip: IpAddr,
            _src_port: u16,
        ) -> Option<crate::process_lookup::ProcessInfo> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.info.clone()
        }
    }

    /// A chain matching ONLY the process name (the D1 fixture).
    fn process_chain(target: &str) -> RuleChain {
        RuleChain::compile(
            &[ChainRule::new(
                format!("PROCESS-NAME,app.exe,{target}"),
                RuleSource::Provider,
            )],
            &BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("chain compiles")
    }

    #[test]
    fn frame_meta_rides_the_source_port() {
        // 12-26 (D1): the source port rides the metadata — the
        // process-lookup key material (reference FindProcessName).
        let md = tcp_frame_meta(&test_key(4000));
        assert_eq!(md.src_port(), Some(4000));
        let dg = UdpDatagram {
            src: UdpAddr::V4(LOCAL),
            src_port: 5353,
            dst: UdpAddr::V4(REMOTE),
            dst_port: 53,
            payload: vec![0u8; 4],
        };
        assert_eq!(udp_frame_meta(&dg).src_port(), Some(5353));
    }

    #[test]
    fn process_enrichment_fires_and_the_rule_matches() {
        let lookup = Arc::new(FakeProcessLookup {
            info: Some(crate::process_lookup::ProcessInfo {
                name: "app.exe".to_owned(),
                path: r"C:\Apps\app.exe".to_owned(),
            }),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut pipeline = Pipeline::new(
            process_chain("REJECT"),
            GroupSet::default(),
            FakeDialer::new(Rc::new(RefCell::new(FakeState::default()))),
            FakeDirectDialer::new(Rc::new(RefCell::new(FakeState::default()))),
        )
        .with_process_lookup(
            Arc::clone(&lookup) as Arc<dyn ProcessLookup>,
            FindProcessMode::Strict,
        );
        let mut md = tcp_frame_meta(&test_key(4000));
        // WITHOUT the enrichment the PROCESS-NAME rule cannot match
        // (the pre-12-26 production shape — the honest miss).
        let outcome = pipeline.route(0, &mut md);
        assert_eq!(outcome, RouteOutcome::Reject);
        assert_eq!(md.process_name(), Some("app.exe"));
        assert_eq!(md.process_path(), Some(r"C:\Apps\app.exe"));
        assert_eq!(lookup.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(pipeline.stats().process_lookup_hits, 1);
        assert_eq!(pipeline.stats().process_lookup_misses, 0);
    }

    #[test]
    fn process_enrichment_off_mode_skips_the_lookup() {
        let lookup = Arc::new(FakeProcessLookup {
            info: Some(crate::process_lookup::ProcessInfo {
                name: "app.exe".to_owned(),
                path: r"C:\Apps\app.exe".to_owned(),
            }),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut pipeline = Pipeline::new(
            process_chain("REJECT"),
            GroupSet::default(),
            FakeDialer::new(Rc::new(RefCell::new(FakeState::default()))),
            FakeDirectDialer::new(Rc::new(RefCell::new(FakeState::default()))),
        )
        .with_process_lookup(
            Arc::clone(&lookup) as Arc<dyn ProcessLookup>,
            FindProcessMode::Off,
        );
        let mut md = tcp_frame_meta(&test_key(4000));
        // Off — точный паритет эталона: лупапа НЕТ, правило не
        // матчит, маршрут — no-match фолбэк.
        let outcome = pipeline.route(0, &mut md);
        assert_eq!(outcome, RouteOutcome::Direct);
        assert_eq!(lookup.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(md.process_name(), None);
        assert_eq!(pipeline.stats().process_lookup_hits, 0);
        assert_eq!(pipeline.stats().process_lookup_misses, 0);
    }

    #[test]
    fn dns_router_hook_swaps_with_the_pipeline_routing_pair() {
        // 12-38b (D13): хот-своп-хук — `consume_runtime_seams`
        // вызывает хук ПЕРЕД `swap_routing` ОДНОЙ парой
        // chain+groups (снимок клонируется — пайплайн получает свою
        // пару; горячее применение без разрыва).
        let (tx, rx) = std::sync::mpsc::channel();
        let mut pipeline = Pipeline::new(
            chain_with("DIRECT"),
            GroupSet::default(),
            FakeDialer::new(Rc::new(RefCell::new(FakeState::default()))),
            FakeDirectDialer::new(Rc::new(RefCell::new(FakeState::default()))),
        )
        .with_runtime_seams(Some(rx), None);
        let seen = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
        let sink = Arc::clone(&seen);
        pipeline.set_dns_router_hook(Arc::new(move |chain, groups| {
            sink.lock()
                .expect("the hook sink lock")
                .push((chain.len(), groups.len()));
        }));
        // Снимок с ОТЛИЧНОЙ от пайплайна длины цепочки (2 против 1) —
        // хук обязан получить именно пару снимка.
        let snapshot = crate::provider_runtime::BoundRouting::from_compiled(
            chain_with_rules(&[
                ("DOMAIN-SUFFIX,example.com", "DIRECT"),
                ("DOMAIN-SUFFIX,test.example", "DIRECT"),
            ]),
            GroupSet::default(),
        );
        tx.send(Arc::new(snapshot)).expect("the snapshot sends");
        let report = pipeline.consume_runtime_seams();
        assert!(report.snapshot_swapped);
        assert_eq!(
            *seen.lock().expect("the hook sink lock"),
            vec![(2, 0)],
            "хук получил пару снимка (2 правила)"
        );
        // The пайплайн-routing свапнут в том же проходе.
        assert_eq!(pipeline.stats().seam_swaps, 1);
    }

    #[test]
    fn dns_router_hook_absent_keeps_the_swap_shape() {
        // Без хука консюм свапает только routing (форма до 12-38b —
        // аддитивность шва).
        let (tx, rx) = std::sync::mpsc::channel();
        let mut pipeline = Pipeline::new(
            chain_with("DIRECT"),
            GroupSet::default(),
            FakeDialer::new(Rc::new(RefCell::new(FakeState::default()))),
            FakeDirectDialer::new(Rc::new(RefCell::new(FakeState::default()))),
        )
        .with_runtime_seams(Some(rx), None);
        let snapshot = crate::provider_runtime::BoundRouting::from_compiled(
            chain_with("DIRECT"),
            GroupSet::default(),
        );
        tx.send(Arc::new(snapshot)).expect("the snapshot sends");
        let report = pipeline.consume_runtime_seams();
        assert!(report.snapshot_swapped);
        assert_eq!(pipeline.stats().seam_swaps, 1);
    }

    #[test]
    fn process_enrichment_skips_chains_without_process_rules() {
        let lookup = Arc::new(FakeProcessLookup {
            info: None,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut pipeline = Pipeline::new(
            chain_with("DIRECT"),
            GroupSet::default(),
            FakeDialer::new(Rc::new(RefCell::new(FakeState::default()))),
            FakeDirectDialer::new(Rc::new(RefCell::new(FakeState::default()))),
        )
        .with_process_lookup(
            Arc::clone(&lookup) as Arc<dyn ProcessLookup>,
            FindProcessMode::Strict,
        );
        let mut md = tcp_frame_meta(&test_key(4000));
        pipeline.route(0, &mut md);
        // The requires_process gate: the default shape pays NOTHING.
        assert_eq!(lookup.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(pipeline.stats().process_lookup_hits, 0);
        assert_eq!(pipeline.stats().process_lookup_misses, 0);
    }

    #[test]
    fn process_enrichment_miss_is_honest() {
        let lookup = Arc::new(FakeProcessLookup {
            info: None,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut pipeline = Pipeline::new(
            process_chain("REJECT"),
            GroupSet::default(),
            FakeDialer::new(Rc::new(RefCell::new(FakeState::default()))),
            FakeDirectDialer::new(Rc::new(RefCell::new(FakeState::default()))),
        )
        .with_process_lookup(
            Arc::clone(&lookup) as Arc<dyn ProcessLookup>,
            FindProcessMode::Strict,
        );
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = pipeline.route(0, &mut md);
        // Honest miss: the counter attributes it, the route falls
        // through (AGENTS §2 — скрытых пропусков нет).
        assert_eq!(outcome, RouteOutcome::Direct);
        assert_eq!(lookup.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(md.process_name(), None);
        assert_eq!(pipeline.stats().process_lookup_misses, 1);
    }

    #[test]
    fn process_enrichment_never_overwrites_existing_identity() {
        let lookup = Arc::new(FakeProcessLookup {
            info: Some(crate::process_lookup::ProcessInfo {
                name: "app.exe".to_owned(),
                path: r"C:\Apps\app.exe".to_owned(),
            }),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut pipeline = Pipeline::new(
            process_chain("REJECT"),
            GroupSet::default(),
            FakeDialer::new(Rc::new(RefCell::new(FakeState::default()))),
            FakeDirectDialer::new(Rc::new(RefCell::new(FakeState::default()))),
        )
        .with_process_lookup(
            Arc::clone(&lookup) as Arc<dyn ProcessLookup>,
            FindProcessMode::Strict,
        );
        // The identity ALREADY rides the metadata (инъекция/сниффер)
        // — the gate skips the lookup (не затираем).
        let mut md = tcp_frame_meta(&test_key(4000)).with_process_name("other.exe");
        pipeline.route(0, &mut md);
        assert_eq!(lookup.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(md.process_name(), Some("other.exe"));
    }

    // ===== route_target =====

    #[test]
    fn route_target_no_match_maps_direct() {
        // The fall-through mapping (the no-match fallback): the Direct
        // OUTCOME rides the DIRECT leg since 11-3a (the mapping itself
        // is unchanged — the drop behaviour retired with the leg).
        let mut groups = groups_with_select();
        let health = MemberHealthTable::new();
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target(&empty_chain(), &mut groups, &health, 0, &mut md);
        assert_eq!(outcome, RouteOutcome::Direct);
    }

    #[test]
    fn route_target_maps_the_builtin_spellings() {
        let health = MemberHealthTable::new();
        for (target, expected) in [
            ("DIRECT", RouteOutcome::Direct),
            ("REJECT", RouteOutcome::Reject),
            ("REJECT-DROP", RouteOutcome::Reject),
        ] {
            let mut groups = groups_with_select();
            let chain = chain_with(target);
            let mut md = tcp_frame_meta(&test_key(4000));
            let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
            assert_eq!(outcome, expected, "{target}");
        }
    }

    #[test]
    fn route_target_maps_the_zapret_spellings() {
        // CONFIGURATION §6 (D-31): the Aeris reserved spellings.
        // ZAPRET is the full outbound; DIRECT-NO-ZAPRET is DIRECT
        // without DPI. Neither falls through to the proxy arm (the
        // ROUTE-02 fail-closed fix — a proxy literally named
        // "ZAPRET" is no longer dialable).
        let health = MemberHealthTable::new();
        let cases = [
            ("ZAPRET", RouteOutcome::Zapret),
            ("DIRECT-NO-ZAPRET", RouteOutcome::Direct),
        ];
        for (target, expected) in cases {
            let mut groups = groups_with_select();
            let chain = chain_with(target);
            let mut md = tcp_frame_meta(&test_key(4000));
            let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
            assert_eq!(outcome, expected, "{target}");
        }
        // The reserved spelling wins EVEN over a group named the same
        // (the match arms precede the group expansion).
        let mut groups = GroupSet::compile(&[GroupSpec::new(
            "ZAPRET",
            GroupKind::Select,
            vec!["member-a".to_owned()],
        )])
        .expect("groups compile");
        let chain = chain_with("ZAPRET");
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
        assert_eq!(outcome, RouteOutcome::Zapret);
    }

    #[test]
    fn route_target_plain_proxy_name_passes_through() {
        let mut groups = groups_with_select();
        let health = MemberHealthTable::new();
        let chain = chain_with("solo-proxy");
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
        assert_eq!(outcome, RouteOutcome::Proxy("solo-proxy".to_owned()));
    }

    #[test]
    fn route_target_expands_the_select_group() {
        let mut groups = groups_with_select();
        let health = MemberHealthTable::new();
        let chain = chain_with("proxy-group");
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
        // Select without a pin: the first member (reference parity).
        assert_eq!(outcome, RouteOutcome::Proxy("member-a".to_owned()));
    }

    #[test]
    fn route_target_resolves_nested_group_members() {
        // 12-22 A1: a member that is itself a group resolves
        // recursively down to the node level (the reference parity —
        // mihomo resolves the selection chain through the adapter
        // tree; every FlClashX `include-all` profile is nested).
        let mut groups = GroupSet::compile(&[
            GroupSpec::new(
                "outer",
                GroupKind::Select,
                vec!["inner".to_owned(), "member-a".to_owned()],
            )
            .with_fixed("inner"),
            GroupSpec::new("inner", GroupKind::Select, vec!["solo-proxy".to_owned()]),
        ])
        .expect("groups compile");
        let health = MemberHealthTable::new();
        let chain = chain_with("outer");
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
        assert_eq!(outcome, RouteOutcome::Proxy("solo-proxy".to_owned()));
    }

    #[test]
    fn route_target_resolves_multilevel_nesting() {
        // Three levels: outer -> middle -> inner -> node.
        let mut groups = GroupSet::compile(&[
            GroupSpec::new("outer", GroupKind::Select, vec!["middle".to_owned()]),
            GroupSpec::new("middle", GroupKind::Select, vec!["inner".to_owned()]),
            GroupSpec::new(
                "inner",
                GroupKind::Select,
                vec!["solo-proxy".to_owned(), "other".to_owned()],
            ),
        ])
        .expect("groups compile");
        let health = MemberHealthTable::new();
        let chain = chain_with("outer");
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
        assert_eq!(outcome, RouteOutcome::Proxy("solo-proxy".to_owned()));
    }

    #[test]
    fn route_target_resolves_builtin_members() {
        // 12-22 A2: a selected member that is a reserved spelling
        // maps to its outcome (DIRECT/ZAPRET members are the norm —
        // «🔓 Напрямую»/«Youtube/Discord» groups carry them).
        let cases = [
            (
                GroupSpec::new(
                    "direct-group",
                    GroupKind::Select,
                    vec!["DIRECT".to_owned(), "member-a".to_owned()],
                ),
                RouteOutcome::Direct,
            ),
            (
                GroupSpec::new(
                    "zapret-group",
                    GroupKind::Select,
                    vec!["ZAPRET".to_owned(), "member-a".to_owned()],
                ),
                RouteOutcome::Zapret,
            ),
            (
                GroupSpec::new("reject-group", GroupKind::Select, vec!["REJECT".to_owned()]),
                RouteOutcome::Reject,
            ),
        ];
        for (spec, expected) in cases {
            let mut groups = GroupSet::compile(&[spec]).expect("groups compile");
            let group_name = groups
                .names()
                .next()
                .expect("one group compiled")
                .to_owned();
            let health = MemberHealthTable::new();
            let chain = chain_with(&group_name);
            let mut md = tcp_frame_meta(&test_key(4000));
            let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
            assert_eq!(outcome, expected, "{group_name}");
        }
        // Nested: a select group whose pinned member is DIRECT.
        let mut groups = GroupSet::compile(&[GroupSpec::new(
            "outer",
            GroupKind::Select,
            vec!["DIRECT".to_owned(), "member-a".to_owned()],
        )
        .with_fixed("DIRECT")])
        .expect("groups compile");
        let health = MemberHealthTable::new();
        let chain = chain_with("outer");
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
        assert_eq!(outcome, RouteOutcome::Direct);
    }

    #[test]
    fn route_target_membership_cycle_fails_closed() {
        // The cycle guard (12-22): GroupSet::compile does NOT reject
        // cross-group membership cycles (the reference surfaces them
        // at load time; the structural gate owns that half) — the
        // runtime resolution fails CLOSED with Reject instead of
        // recursing forever.
        let mut groups = GroupSet::compile(&[
            GroupSpec::new("ga", GroupKind::Select, vec!["gb".to_owned()]),
            GroupSpec::new("gb", GroupKind::Select, vec!["ga".to_owned()]),
            GroupSpec::new("selfy", GroupKind::Select, vec!["selfy".to_owned()]),
        ])
        .expect("groups compile");
        let health = MemberHealthTable::new();
        for target in ["ga", "gb", "selfy"] {
            let chain = chain_with(target);
            let mut md = tcp_frame_meta(&test_key(4000));
            let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
            assert_eq!(outcome, RouteOutcome::Reject, "{target} cycle");
        }
    }

    // ===== route_target_with (срез 12-45 P8 — UDP-гейт приёмника) =====

    /// Цепь из НЕСКОЛЬКИХ правил на один CIDR (порядок —
    /// документальный): первое сработавшее правило побеждает;
    /// фикстура гейта (пропуск цели → СЛЕДУЮЩЕЕ правило).
    fn gated_chain(targets: &[&str]) -> RuleChain {
        RuleChain::compile(
            &targets
                .iter()
                .map(|target| {
                    ChainRule::new(
                        format!("IP-CIDR,203.0.113.0/24,{target}"),
                        RuleSource::Provider,
                    )
                })
                .collect::<Vec<_>>(),
            &BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("chain compiles")
    }

    /// UDP-метаданные фикстуры (цель в диапазоне CIDR цепей).
    fn udp_md_fixture() -> Metadata {
        udp_frame_meta(&test_datagram_to([203, 0, 113, 9], 53, b"probe"))
    }

    #[test]
    fn route_target_with_udp_gate_skips_the_rule_and_continues() {
        // Паритет mihomo tunnel.go:691-694: UDP-поток, чья цель не
        // способна нести UDP, ПРОПУСКАЕТ правило — срабатывает
        // СЛЕДУЮЩЕЕ (НЕ отказ сессии).
        let chain = gated_chain(&["tcp-node", "fallback-node"]);
        let mut groups = GroupSet::default();
        let health = MemberHealthTable::new();
        let index = UdpSupportIndex::build(
            &[],
            [
                ("tcp-node".to_owned(), false),
                ("fallback-node".to_owned(), true),
            ],
        );
        let mut md = udp_md_fixture();
        let outcome = route_target_with(&chain, &mut groups, &health, 0, &mut md, &index);
        assert_eq!(outcome, RouteOutcome::Proxy("fallback-node".to_owned()));
    }

    #[test]
    fn route_target_with_udp_gate_leaves_tcp_alone() {
        // Гейт — ТОЛЬКО UDP-ветка: TCP-поток с той же целью и тем же
        // индексом идёт ПЕРВЫМ правилом (инертность для TCP).
        let chain = gated_chain(&["tcp-node", "fallback-node"]);
        let mut groups = GroupSet::default();
        let health = MemberHealthTable::new();
        let index = UdpSupportIndex::build(&[], [("tcp-node".to_owned(), false)]);
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target_with(&chain, &mut groups, &health, 0, &mut md, &index);
        assert_eq!(outcome, RouteOutcome::Proxy("tcp-node".to_owned()));
    }

    #[test]
    fn route_target_with_empty_index_is_inert() {
        // Пустой индекс (дефолт-форма) — ВСЕ цели разрешены: UDP-поток
        // идёт ПЕРВЫМ правилом (регрессионная дисциплина 12-14).
        let chain = gated_chain(&["tcp-node", "fallback-node"]);
        let mut groups = GroupSet::default();
        let health = MemberHealthTable::new();
        let mut md = udp_md_fixture();
        let outcome = route_target_with(
            &chain,
            &mut groups,
            &health,
            0,
            &mut md,
            &UdpSupportIndex::new(),
        );
        assert_eq!(outcome, RouteOutcome::Proxy("tcp-node".to_owned()));
        // Делегат-форма (без индекса) — тот же инертный итог.
        let mut md = udp_md_fixture();
        let outcome = route_target(&chain, &mut groups, &health, 0, &mut md);
        assert_eq!(outcome, RouteOutcome::Proxy("tcp-node".to_owned()));
    }

    #[test]
    fn route_target_with_builtin_spellings_stay_admitted() {
        // Builtin-спеллинги несут UDP: true в эталоне
        // (direct.go:90/106/118, reject.go:52/62/73) — пропуск для
        // них недостижим; карта ROUTE-02 приоритетна (проверка ДО
        // индекса).
        let health = MemberHealthTable::new();
        let index = UdpSupportIndex::new();
        for (target, expected) in [
            ("DIRECT", RouteOutcome::Direct),
            ("REJECT", RouteOutcome::Reject),
            ("ZAPRET", RouteOutcome::Zapret),
            ("DIRECT-NO-ZAPRET", RouteOutcome::Direct),
        ] {
            let mut groups = GroupSet::default();
            let chain = chain_with(target);
            let mut md = udp_md_fixture();
            let outcome = route_target_with(&chain, &mut groups, &health, 0, &mut md, &index);
            assert_eq!(outcome, expected, "{target}");
        }
    }

    #[test]
    fn route_target_with_disable_udp_group_skips_to_fallthrough() {
        // Группа с `disable-udp: true`: UDP-поток пропускает
        // ЕДИНСТВЕННОЕ правило → фолбэк DIRECT (эталон: разбор
        // продолжается; правил не осталось — интеграционный слой
        // решает DIRECT). TCP-поток — та же группа БЕЗ пропуска.
        let specs = [
            GroupSpec::new("nogroup", GroupKind::Select, vec!["udp-node".to_owned()])
                .with_disable_udp(true),
        ];
        let mut groups = GroupSet::compile(&specs).expect("groups compile");
        let health = MemberHealthTable::new();
        let index = UdpSupportIndex::build(&specs, [("udp-node".to_owned(), true)]);
        let chain = gated_chain(&["nogroup"]);
        let mut md = udp_md_fixture();
        let outcome = route_target_with(&chain, &mut groups, &health, 0, &mut md, &index);
        assert_eq!(outcome, RouteOutcome::Direct);
        // TCP — гейт не консумируется: группа разворачивается.
        let mut groups = GroupSet::compile(&specs).expect("groups compile");
        let mut md = tcp_frame_meta(&test_key(4000));
        let outcome = route_target_with(&chain, &mut groups, &health, 0, &mut md, &index);
        assert_eq!(outcome, RouteOutcome::Proxy("udp-node".to_owned()));
    }

    #[test]
    fn route_target_with_load_balance_asymmetry_rides_the_gate() {
        // Точная асимметрия эталона (loadbalance.go:158-160):
        // LoadBalance БЕЗ disable-udp разрешён НАСКОЛЬКО НЕ
        // консумирует TCP-членов — UDP-поток проходит гейт; с
        // `disable-udp: true` — пропускается. (Член ОДИН —
        // детерминированная выборка.)
        let health = MemberHealthTable::new();
        let specs = [GroupSpec::new(
            "lb",
            GroupKind::LoadBalance,
            vec!["tcp-a".to_owned()],
        )];
        let index = UdpSupportIndex::build(&specs, [("tcp-a".to_owned(), false)]);
        let chain = gated_chain(&["lb"]);
        let mut groups = GroupSet::compile(&specs).expect("groups compile");
        let mut md = udp_md_fixture();
        let outcome = route_target_with(&chain, &mut groups, &health, 0, &mut md, &index);
        assert_eq!(
            outcome,
            RouteOutcome::Proxy("tcp-a".to_owned()),
            "LB без флага: члены НЕ консумируются"
        );
        // С флагом — пропуск → фолбэк.
        let specs = [
            GroupSpec::new("lb", GroupKind::LoadBalance, vec!["tcp-a".to_owned()])
                .with_disable_udp(true),
        ];
        let index = UdpSupportIndex::build(&specs, []);
        let mut groups = GroupSet::compile(&specs).expect("groups compile");
        let mut md = udp_md_fixture();
        let outcome = route_target_with(&chain, &mut groups, &health, 0, &mut md, &index);
        assert_eq!(outcome, RouteOutcome::Direct);
    }

    // ===== pump_tcp =====

    #[test]
    fn pump_tcp_forwards_payload_and_writes_response() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            responses: vec![b"world".to_vec()],
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);

        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(stats.tcp_responses_written, 1);
        assert_eq!(stats.tcp_direct_relayed, 0, "the proxy leg flow");
        assert_eq!(pipeline.tcp_session_count(), 1);
        // The dial carried the routed target and the flow destination.
        let dials = harness.state.borrow().tcp_dials.clone();
        assert_eq!(
            dials,
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::from(REMOTE))),
                80
            )]
        );
        // The payload reached the proxy session.
        assert_eq!(harness.state.borrow().tcp_writes, vec![b"hello".to_vec()]);
        // The wire owed the SYN-ACK plus the response segment.
        assert!(replies.len() >= 2, "replies: {replies:?}");
        // The last reply carries the response payload behind the
        // fixed headers (v4 20 + TCP 20).
        let last = replies.last().expect("last reply");
        assert!(last.len() > 40);
        assert_eq!(&last[40..45], b"world");
    }

    #[test]
    fn pump_tcp_direct_relays_through_the_direct_leg() {
        // 11-3a: the DIRECT flow rides the DIRECT leg (the contract
        // decision 6 closes — the pre-11-3a drop retires): the own
        // connection through the system stack carries the payload and
        // writes the response back through the session engine.
        let mut harness = Harness::new("DIRECT");
        harness
            .state
            .borrow_mut()
            .direct_scripts
            .push_back(DirectScript {
                responses: vec![b"world".to_vec()],
                ..Default::default()
            });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_direct_relayed, 1);
        assert_eq!(
            stats.tcp_sessions_opened, 0,
            "the proxy leg stays untouched"
        );
        // The connect carried the RAW flow destination (no proxy name).
        let connects = harness.state.borrow().direct_tcp_connects.clone();
        assert_eq!(connects, vec![(IpAddr::V4(Ipv4Addr::from(REMOTE)), 80)]);
        // The payload reached the direct session.
        assert_eq!(
            harness.state.borrow().direct_tcp_writes,
            vec![b"hello".to_vec()]
        );
        // The wire owed the SYN-ACK plus the response segment behind
        // the fixed headers (v4 20 + TCP 20).
        assert!(replies.len() >= 2, "replies: {replies:?}");
        let last = replies.last().expect("last reply");
        assert!(last.len() > 40);
        assert_eq!(&last[40..45], b"world");
        assert_eq!(pipeline.direct_tcp_session_count(), 1, "the session caches");
    }

    #[test]
    fn pump_tcp_direct_dial_failure_drops_with_counter_and_keeps_the_pipeline_alive() {
        // 11-3a test item (3): the failing direct dialer surfaces a
        // typed refusal — the payload drops with the dedicated counter
        // and the pipeline stays alive (a module failure never takes
        // the rest down, ARCHITECTURE §1): the proxy leg keeps
        // forwarding afterwards.
        let mut harness = Harness::new("DIRECT");
        harness.state.borrow_mut().fail_direct_tcp_connect = true;
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_direct_dial_errors, 1);
        assert_eq!(stats.tcp_direct_relayed, 0);
        assert_eq!(pipeline.direct_tcp_session_count(), 0);
        // The pipeline stays alive: the proxy leg still forwards (the
        // forward layer drives it directly — the chain keyspace stays
        // the test's point: the leg separation, not the routing).
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            responses: vec![b"alive".to_vec()],
            ..Default::default()
        });
        let key = test_key(4001);
        pipeline.forward_tcp(
            &key,
            b"second",
            "testproxy".to_owned(),
            &mut harness.terminator,
            20,
            &mut replies,
            None,
            None,
        );
        assert_eq!(pipeline.stats().tcp_sessions_opened, 1);
        assert_eq!(harness.state.borrow().tcp_writes, vec![b"second".to_vec()]);
    }

    #[test]
    fn pump_tcp_zapret_rides_the_direct_leg_with_dpi_active() {
        // 11-3b: the ZAPRET payload leg — with the DPI plane ACTIVE the
        // flow rides the DIRECT leg (the dialer half of the ZAPRET-
        // outbound); the desync rides the independent packet plane
        // (D-g15 — the payload plane invents NO mechanism). The
        // pre-11-3b drop counter retired with the drop behaviour.
        let mut harness = Harness::new("ZAPRET");
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dpi_plane(DpiPlane::Active);
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_zapret_leg_relayed, 1);
        assert_eq!(stats.tcp_zapret_dpi_off_direct, 0);
        assert_eq!(stats.tcp_direct_relayed, 1, "the leg carried the flow");
        assert_eq!(
            stats.tcp_sessions_opened, 0,
            "the proxy leg stays untouched"
        );
        // The connect carried the RAW flow destination (no proxy name).
        assert_eq!(
            harness.state.borrow().direct_tcp_connects.clone(),
            vec![(IpAddr::V4(Ipv4Addr::from(REMOTE)), 80)]
        );
        assert_eq!(
            harness.state.borrow().direct_tcp_writes,
            vec![b"hello".to_vec()]
        );
        assert!(harness.state.borrow().tcp_dials.is_empty());
        assert_eq!(pipeline.direct_tcp_session_count(), 1);
    }

    #[test]
    fn pump_tcp_zapret_falls_back_to_direct_without_dpi() {
        // CONFIGURATION:81: ZAPRET при выключенном DPI → DIRECT. The
        // default snapshot reads the plane INACTIVE (the injection
        // absent — the policy-aligned conservative reading; the
        // pre-11-3b drop counter retired with the drop behaviour).
        let mut harness = Harness::new("ZAPRET");
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_zapret_dpi_off_direct, 1);
        assert_eq!(stats.tcp_zapret_leg_relayed, 0);
        assert_eq!(stats.tcp_direct_relayed, 1, "the leg carried the flow");
        assert_eq!(
            harness.state.borrow().direct_tcp_connects.clone(),
            vec![(IpAddr::V4(Ipv4Addr::from(REMOTE)), 80)]
        );
        assert_eq!(
            harness.state.borrow().direct_tcp_writes,
            vec![b"hello".to_vec()]
        );
        assert!(harness.state.borrow().tcp_dials.is_empty());
    }

    #[test]
    fn pump_tcp_reject_closes_session() {
        let mut harness = Harness::new("REJECT");
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_reject_closes, 1);
        assert_eq!(stats.tcp_sessions_opened, 0);
        assert!(harness.state.borrow().tcp_dials.is_empty());
        // The close emits the owed FIN/reset on top of the SYN-ACK.
        assert!(replies.len() >= 2, "replies: {replies:?}");
    }

    /// The seam pin (срез 12-48B): a TCP carry that is NOT the
    /// terminator — the payload source and the response sink of the
    /// System stack shape (12-48C: the accepted kernel sessions). The
    /// pump grid must treat it identically: routing, caching and the
    /// counters unchanged; the responses ride the carry as BYTES (the
    /// kernel owns the segment generation — no frame obligations).
    #[derive(Default)]
    struct FakeCarry {
        incoming: Vec<(TcpSessionKey, Vec<u8>)>,
        written: Vec<(TcpSessionKey, Vec<u8>)>,
        closed: Vec<TcpSessionKey>,
    }

    impl TcpCarry for FakeCarry {
        fn carry_drain_payloads(&mut self, _now_ns: u64, out: &mut Vec<(TcpSessionKey, Vec<u8>)>) {
            out.append(&mut self.incoming);
        }

        fn carry_flush_replies(&mut self, _replies: &mut Vec<Vec<u8>>) {}

        fn carry_write_to_session(
            &mut self,
            key: &TcpSessionKey,
            buf: &[u8],
            _now_ns: u64,
            _replies: &mut Vec<Vec<u8>>,
        ) -> bool {
            self.written.push((*key, buf.to_vec()));
            true
        }

        fn carry_close_session(
            &mut self,
            key: &TcpSessionKey,
            _now_ns: u64,
            _replies: &mut Vec<Vec<u8>>,
        ) {
            self.closed.push(*key);
        }
    }

    #[test]
    fn pump_tcp_carries_through_an_arbitrary_tcp_carry() {
        let harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            responses: vec![b"world".to_vec()],
            ..Default::default()
        });
        let mut carry = FakeCarry::default();
        carry.incoming.push((test_key(4000), b"hello".to_vec()));
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut carry, 10, &mut replies);

        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(stats.tcp_responses_written, 1);
        // The carry owns NO frame obligations (the kernel segments).
        assert!(replies.is_empty(), "replies: {replies:?}");
        // The dial and the payload ride unchanged.
        assert_eq!(harness.state.borrow().tcp_writes, vec![b"hello".to_vec()]);
        // The response reached the carry as bytes under the key.
        assert_eq!(carry.written.len(), 1);
        assert_eq!(carry.written[0], (test_key(4000), b"world".to_vec()));
        assert!(carry.closed.is_empty());
    }

    #[test]
    fn pump_tcp_reject_closes_through_the_carry() {
        let harness = Harness::new("REJECT");
        let mut carry = FakeCarry::default();
        carry.incoming.push((test_key(4000), b"hello".to_vec()));
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut carry, 10, &mut replies);

        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_reject_closes, 1);
        assert_eq!(carry.closed, vec![test_key(4000)]);
        assert!(carry.written.is_empty());
        assert!(replies.is_empty(), "replies: {replies:?}");
    }

    #[test]
    fn pump_tcp_dial_failure_drops_payload() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().fail_tcp_dial = true;
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dial_errors, 1);
        assert_eq!(stats.tcp_sessions_opened, 0);
        assert_eq!(pipeline.tcp_session_count(), 0);
        // The payload dropped: no response written.
        assert_eq!(stats.tcp_responses_written, 0);
    }

    #[test]
    fn pump_tcp_write_error_closes_and_evicts() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            fail_write: true,
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_write_errors, 1);
        assert_eq!(stats.tcp_sessions_closed, 1);
        assert_eq!(pipeline.tcp_session_count(), 0);
    }

    #[test]
    fn pump_tcp_read_error_closes_and_evicts() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            fail_read: true,
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_read_errors, 1);
        assert_eq!(stats.tcp_sessions_closed, 1);
        assert_eq!(pipeline.tcp_session_count(), 0);
    }

    #[test]
    fn pump_tcp_proxy_eof_closes_and_evicts() {
        // C.7d4b decision 3: the proxy-side EOF rides the read ERROR —
        // the establishing forward hits it and the session closes.
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            eof: true,
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(stats.tcp_responses_written, 0);
        assert_eq!(stats.tcp_sessions_closed, 1);
        assert_eq!(pipeline.tcp_session_count(), 0);
    }

    #[test]
    fn evict_tcp_sessions_counts_the_existing_key() {
        // The sweep feed the runtime owns (C.7d4): evicting a CACHED
        // key counts the closure and drops the entry; an unknown key
        // bumps nothing (the false branch of the existence check).
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            responses: vec![b"world".to_vec()],
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        assert_eq!(pipeline.tcp_session_count(), 1, "the session is cached");

        // The cached key: counted + dropped.
        pipeline.evict_tcp_sessions(&[test_key(4000)]);
        assert_eq!(pipeline.stats().tcp_sessions_closed, 1);
        assert_eq!(pipeline.tcp_session_count(), 0);

        // The never-cached key: no phantom bump.
        pipeline.evict_tcp_sessions(&[test_key(4001)]);
        assert_eq!(pipeline.stats().tcp_sessions_closed, 1);
    }

    #[test]
    fn pump_tcp_merges_contiguous_frames_into_one_forward() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            responses: vec![b"w1".to_vec()],
            ..Default::default()
        });
        // Two CONTIGUOUS data frames on the SAME flow (the second seq
        // follows the first payload). The receive edge coalesces them
        // into ONE read (the reference `ReadMultiBuffer` parity), so
        // one pump step forwards the merged stream once.
        FrameDispatch::on_tcp(&mut harness.terminator, &syn_frame(4000));
        FrameDispatch::on_tcp(&mut harness.terminator, &final_ack_frame(4000));
        FrameDispatch::on_tcp(
            &mut harness.terminator,
            &data_frame(4000, PEER_SEQ + 1, ISS + 1, b"hello"),
        );
        FrameDispatch::on_tcp(
            &mut harness.terminator,
            &data_frame(4000, PEER_SEQ + 6, ISS + 1, b"again"),
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        // ONE merged payload, ONE dial, ONE write of the merged bytes.
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(
            harness.state.borrow().tcp_writes,
            vec![b"helloagain".to_vec()]
        );
        assert_eq!(stats.tcp_responses_written, 1);
        assert_eq!(pipeline.tcp_session_count(), 1);
    }

    #[test]
    fn forward_tcp_reuses_the_cached_session_across_calls() {
        // Decision 7's dial-once discipline, driven directly (the pump
        // coalesces contiguous frames into a single read, so the
        // cross-step reuse is exercised at the forward layer here and
        // end-to-end in the d4 integration run).
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            responses: vec![b"w1".to_vec(), b"w2".to_vec()],
            ..Default::default()
        });
        // Establish the session in the registry (handshake only; the
        // shelf stays empty - the forwards below pass the payload).
        feed_handshake(&mut harness.terminator);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let key = test_key(4000);
        let mut replies = Vec::new();
        // First forward: dial on the cache miss, write, read.
        pipeline.forward_tcp(
            &key,
            b"hello",
            "testproxy".to_owned(),
            &mut harness.terminator,
            10,
            &mut replies,
            None,
            None,
        );
        assert_eq!(pipeline.tcp_session_count(), 1);
        // Second forward: the cache hit reuses the session.
        pipeline.forward_tcp(
            &key,
            b"again",
            "testproxy".to_owned(),
            &mut harness.terminator,
            10,
            &mut replies,
            None,
            None,
        );
        // ONE dial, TWO writes (the cache discipline).
        assert_eq!(harness.state.borrow().tcp_dials.len(), 1);
        assert_eq!(harness.state.borrow().tcp_writes.len(), 2);
        assert_eq!(harness.state.borrow().tcp_writes[0], b"hello");
        assert_eq!(harness.state.borrow().tcp_writes[1], b"again");
        assert_eq!(pipeline.tcp_session_count(), 1);
    }

    #[test]
    fn pump_tcp_different_flows_get_separate_sessions() {
        let mut harness = Harness::new("testproxy");
        // Two flows: port 4000 and port 4001 (EOF scripts: both
        // closes evict — the test counts the dials, not responses).
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            eof: true,
            ..Default::default()
        });
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            eof: true,
            ..Default::default()
        });
        FrameDispatch::on_tcp(&mut harness.terminator, &syn_frame(4000));
        FrameDispatch::on_tcp(&mut harness.terminator, &final_ack_frame(4000));
        FrameDispatch::on_tcp(
            &mut harness.terminator,
            &data_frame(4000, PEER_SEQ + 1, ISS + 1, b"a"),
        );
        FrameDispatch::on_tcp(&mut harness.terminator, &syn_frame(4001));
        FrameDispatch::on_tcp(&mut harness.terminator, &final_ack_frame(4001));
        FrameDispatch::on_tcp(
            &mut harness.terminator,
            &data_frame(4001, PEER_SEQ + 1, ISS + 1, b"b"),
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 2);
        assert_eq!(stats.tcp_sessions_opened, 2);
        assert_eq!(pipeline.tcp_session_count(), 0, "both hit the EOF");
    }

    // ===== C.7d4b decision 4: the TCP poll phase =====

    #[test]
    fn pump_tcp_poll_phase_writes_a_response_without_a_forward() {
        // The idle pickup the poll phase exists for: a response
        // arriving BETWEEN the pumps no longer waits for the NEXT
        // forward of this session.
        let mut harness = Harness::new("testproxy");
        // Empty script: the establishing forward finds nothing pending.
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        assert_eq!(pipeline.tcp_session_count(), 1, "the session stays cached");
        assert_eq!(pipeline.stats().tcp_responses_written, 0);

        // The response arrives BETWEEN the pumps (the shared-queue
        // injection the C.7d4b fake redesign exists for).
        harness.state.borrow_mut().tcp_queues[0].push_back(b"late".to_vec());

        // Pump 2 carries NO new payload: only the poll phase runs.
        let mut replies2 = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 20, &mut replies2);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_responses_written, 1, "the poll wrote it");
        assert_eq!(stats.tcp_payloads_routed, 1, "no new forward");
        // The response segment rides behind the fixed headers
        // (v4 20 + TCP 20).
        let last = replies2.last().expect("the poll reply");
        assert_eq!(&last[40..44], b"late");
    }

    #[test]
    fn pump_tcp_poll_phase_picks_up_the_close_without_a_forward() {
        // Decision 3 + 4 together: the EOF rides the read ERROR, and
        // the poll phase consumes it even without a forward this
        // step. The script serves one response first, then the EOF:
        // the establishing forward takes the response, the poll
        // phase observes the close.
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            eof: true,
            responses: vec![b"w1".to_vec()],
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_responses_written, 1, "the forward served w1");
        assert_eq!(stats.tcp_read_errors, 1, "the poll hit the EOF");
        assert_eq!(stats.tcp_sessions_closed, 1);
        assert_eq!(pipeline.tcp_session_count(), 0);
    }

    #[test]
    fn pump_tcp_poll_cap_stops_the_drain() {
        // The greedy script: every read returns one byte. The
        // establishing forward consumes one, the poll phase drains up
        // to TCP_POLL_CAP and counts the bound hit (the cap is NOT
        // an error — the session stays cached).
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            greedy: true,
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        // 1 (the forward read) + TCP_POLL_CAP (the poll drain).
        assert_eq!(stats.tcp_responses_written, 1 + TCP_POLL_CAP as u64);
        assert_eq!(stats.tcp_poll_cap_hits, 1);
        assert_eq!(pipeline.tcp_session_count(), 1);
    }

    // ===== pump_udp =====

    fn test_datagram(port: u16, payload: &[u8]) -> UdpDatagram {
        UdpDatagram {
            src: UdpAddr::V4(LOCAL),
            src_port: port,
            dst: UdpAddr::V4(REMOTE),
            dst_port: 53,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn pump_udp_forwards_and_builds_the_reply_frame() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().udp_scripts.push_back(UdpScript {
            responses: vec![b"answer".to_vec()],
            ..Default::default()
        });
        assert_eq!(
            harness.registry.enqueue(test_datagram(4000, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_datagrams_routed, 1);
        assert_eq!(stats.udp_sessions_opened, 1);
        assert_eq!(stats.udp_responses_built, 1);
        // The send carried the payload; the dial the routed target.
        assert_eq!(harness.state.borrow().udp_sends, vec![b"query".to_vec()]);
        let dials = harness.state.borrow().udp_dials.clone();
        assert_eq!(
            dials,
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::from(REMOTE))),
                53
            )]
        );
        // The reply frame reverses the addressing (the builder owns
        // the grammar; the test checks the wire bytes).
        assert_eq!(replies.len(), 1);
        let frame = &replies[0];
        assert_eq!(frame[0] >> 4, 4);
        assert_eq!(frame[9], 17, "UDP protocol");
        assert_eq!(&frame[12..16], &REMOTE, "reply source");
        assert_eq!(&frame[16..20], &LOCAL, "reply destination");
        assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), 53);
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 4000);
        assert_eq!(&frame[28..], b"answer");
        assert_eq!(pipeline.udp_session_count(), 1);
    }

    #[test]
    fn pump_udp_direct_relays_and_reject_drops_with_counters() {
        {
            // 11-3a: the DIRECT datagram rides the DIRECT leg (the
            // contract decision 6 closes — the pre-11-3a drop retires):
            // the stateless relay connects the RAW destination and
            // sends the payload through the system stack.
            let mut harness = Harness::new("DIRECT");
            harness.registry.enqueue(test_datagram(4000, b"q"), 0);
            let mut pipeline = Pipeline::new(
                harness.chain,
                harness.groups,
                FakeDialer::new(Rc::clone(&harness.state)),
                FakeDirectDialer::new(Rc::clone(&harness.state)),
            );
            let mut replies = Vec::new();
            pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
            assert_eq!(pipeline.stats().udp_direct_relayed, 1);
            assert!(harness.state.borrow().udp_dials.is_empty());
            // The connect carried the RAW flow destination (no proxy
            // name); the payload reached the direct path.
            assert_eq!(
                harness.state.borrow().direct_udp_connects.clone(),
                vec![(IpAddr::V4(Ipv4Addr::from(REMOTE)), 53)]
            );
            assert_eq!(harness.state.borrow().direct_udp_sends, vec![b"q".to_vec()]);
        }
        {
            let mut harness = Harness::new("REJECT");
            harness.registry.enqueue(test_datagram(4000, b"q"), 0);
            let mut pipeline = Pipeline::new(
                harness.chain,
                harness.groups,
                FakeDialer::new(Rc::clone(&harness.state)),
                FakeDirectDialer::new(Rc::clone(&harness.state)),
            );
            let mut replies = Vec::new();
            pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
            assert_eq!(pipeline.stats().udp_reject_drops, 1);
            assert!(harness.state.borrow().udp_dials.is_empty());
        }
        {
            // 11-3b: ZAPRET при выключенном DPI (the default snapshot
            // — CONFIGURATION:81) → the datagram rides the DIRECT leg
            // with the fallback counter (the pre-11-3b drop counter
            // retired with the drop behaviour).
            let mut harness = Harness::new("ZAPRET");
            harness.registry.enqueue(test_datagram(4000, b"q"), 0);
            let mut pipeline = Pipeline::new(
                harness.chain,
                harness.groups,
                FakeDialer::new(Rc::clone(&harness.state)),
                FakeDirectDialer::new(Rc::clone(&harness.state)),
            );
            let mut replies = Vec::new();
            pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
            assert_eq!(pipeline.stats().udp_zapret_dpi_off_direct, 1);
            assert_eq!(pipeline.stats().udp_zapret_leg_relayed, 0);
            assert_eq!(pipeline.stats().udp_direct_relayed, 1);
            assert!(harness.state.borrow().udp_dials.is_empty());
            // The connect carried the RAW flow destination (no proxy
            // identity); the payload reached the direct path.
            assert_eq!(
                harness.state.borrow().direct_udp_connects.clone(),
                vec![(IpAddr::V4(Ipv4Addr::from(REMOTE)), 53)]
            );
            assert_eq!(harness.state.borrow().direct_udp_sends, vec![b"q".to_vec()]);
        }
    }

    #[test]
    fn pump_udp_direct_reply_frame_reverses_the_addressing() {
        // 11-3a test item (2): the stateless relay reply frame on the
        // DIRECT leg — the response datagram rides the SHARED grammar
        // (build_udp_reply_frame) with the RECEIVED datagram addressing
        // reversed (the wire bytes pin the reversal — the proxy-side
        // frame test mirror).
        let mut harness = Harness::new("DIRECT");
        harness
            .state
            .borrow_mut()
            .direct_scripts
            .push_back(DirectScript {
                responses: vec![b"answer".to_vec()],
                ..Default::default()
            });
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        assert_eq!(pipeline.stats().udp_direct_relayed, 1);
        // The reply frame reverses the addressing (the builder owns
        // the grammar; the test checks the wire bytes).
        assert_eq!(replies.len(), 1);
        let frame = &replies[0];
        assert_eq!(frame[0] >> 4, 4);
        assert_eq!(frame[9], 17, "UDP protocol");
        assert_eq!(&frame[12..16], &REMOTE, "reply source");
        assert_eq!(&frame[16..20], &LOCAL, "reply destination");
        assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), 53);
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 4000);
        assert_eq!(&frame[28..], b"answer");
        assert_eq!(pipeline.stats().udp_responses_built, 1);
    }

    #[test]
    fn pump_udp_direct_dial_failure_drops_datagram_with_counter() {
        // The UDP mirror of the typed-refusal item (3): the failing
        // direct dialer drops the datagram with the dedicated counter
        // and the pipeline stays alive (the NEXT datagram rides the
        // leg once the failure clears — ARCHITECTURE §1).
        let mut harness = Harness::new("DIRECT");
        harness.state.borrow_mut().fail_direct_udp_connect = true;
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        assert_eq!(pipeline.stats().udp_direct_dial_errors, 1);
        assert_eq!(pipeline.stats().udp_direct_relayed, 0);
        assert_eq!(pipeline.direct_udp_session_count(), 0);
        assert!(replies.is_empty());
        // The pipeline stays alive: a SECOND datagram (fresh flow key —
        // port 4001) rides the direct leg once the failure clears.
        harness.state.borrow_mut().fail_direct_udp_connect = false;
        harness.registry.enqueue(test_datagram(4001, b"q2"), 0);
        let mut replies2 = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 20, &mut replies2);
        assert_eq!(pipeline.stats().udp_direct_relayed, 1);
        assert_eq!(pipeline.direct_udp_session_count(), 1);
    }

    #[test]
    fn pump_udp_dial_failure_drops_datagram() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().fail_udp_dial = true;
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        assert_eq!(pipeline.stats().udp_dial_errors, 1);
        assert_eq!(pipeline.udp_session_count(), 0);
        assert!(replies.is_empty());
    }

    #[test]
    fn pump_udp_send_error_evicts_path() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().udp_scripts.push_back(UdpScript {
            fail_send: true,
            ..Default::default()
        });
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_send_errors, 1);
        assert_eq!(stats.udp_sessions_closed, 1);
        assert_eq!(pipeline.udp_session_count(), 0);
    }

    #[test]
    fn pump_udp_recv_error_evicts_path() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().udp_scripts.push_back(UdpScript {
            fail_recv: true,
            ..Default::default()
        });
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_send_errors, 0, "the send succeeded");
        assert_eq!(stats.udp_recv_errors, 1);
        assert_eq!(stats.udp_sessions_closed, 1);
        assert_eq!(pipeline.udp_session_count(), 0);
    }

    #[test]
    fn pump_udp_response_cap_stops_the_reads() {
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().udp_scripts.push_back(UdpScript {
            greedy: true,
            ..Default::default()
        });
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        // The cap bounds EACH drain cycle: the post-send drain AND
        // the poll phase (C.7d4b decision 4) each stop at
        // UDP_RESPONSE_CAP one-byte responses.
        assert_eq!(stats.udp_responses_built, 2 * UDP_RESPONSE_CAP as u64);
        assert_eq!(stats.udp_response_cap_hits, 2);
        assert_eq!(replies.len(), 2 * UDP_RESPONSE_CAP);
    }

    #[test]
    fn pump_udp_refused_reply_grammar_counts() {
        // A response filling the whole read buffer overflows the v4
        // total length (20 + 8 + 65536 > 65535): the builder refuses.
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().udp_scripts.push_back(UdpScript {
            responses: vec![vec![0xAB; TCP_READ_BUF]],
            ..Default::default()
        });
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_responses_refused, 1);
        assert_eq!(stats.udp_responses_built, 0);
        assert!(replies.is_empty());
    }

    #[test]
    fn pump_udp_poll_phase_refused_reply_grammar_counts() {
        // The poll-phase mirror of the post-send refusal: the
        // oversized response is injected BETWEEN pumps (no datagram
        // in hand — the poll phase reads it from the cached path)
        // and the builder refuses the v4 total-length overflow
        // (20 + 8 + 65536 > 65535) the same way.
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().udp_scripts.push_back(UdpScript {
            responses: vec![vec![0x01; 8]], // a normal small first response
            ..Default::default()
        });
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_responses_built, 1, "the post-send reply built");
        assert_eq!(pipeline.udp_session_count(), 1, "the path stays cached");

        // Inject the oversized response BETWEEN pumps: the NEXT step
        // has no datagram for the flow — only the poll phase reads it.
        harness.state.borrow_mut().udp_queues[0].push_back(vec![0xAB; TCP_READ_BUF]);
        pipeline.pump_udp(&mut harness.registry, 11, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(
            stats.udp_responses_refused, 1,
            "the poll-phase refusal counted"
        );
        assert_eq!(stats.udp_responses_built, 1, "no second reply built");
        assert_eq!(replies.len(), 1, "only the first reply reached the wire");
    }

    #[test]
    fn pump_udp_flow_eof_evicts_the_path() {
        let mut harness = Harness::new("testproxy");
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        // The handler closes the flow BEFORE the consumer observes it:
        // the drain-first discipline delivers the datagram, then the
        // EOF evicts the cached path (one pump step covers both).
        let key = UdpFlowKey {
            src: UdpAddr::V4(LOCAL),
            src_port: 4000,
        };
        harness.registry.close(&key);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_datagrams_routed, 1);
        assert_eq!(stats.udp_sessions_opened, 1);
        assert_eq!(stats.udp_sessions_closed, 1);
        assert_eq!(pipeline.udp_session_count(), 0);
    }

    #[test]
    fn pump_udp_two_datagrams_one_dial() {
        let mut harness = Harness::new("testproxy");
        harness.registry.enqueue(test_datagram(4000, b"q1"), 0);
        harness.registry.enqueue(test_datagram(4000, b"q2"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_datagrams_routed, 2);
        // ONE dial, TWO sends (the full-cone flow key).
        assert_eq!(stats.udp_sessions_opened, 1);
        assert_eq!(harness.state.borrow().udp_dials.len(), 1);
        assert_eq!(harness.state.borrow().udp_sends.len(), 2);
    }

    #[test]
    fn pump_udp_eof_without_cached_path_is_inert() {
        // The false branch of the EOF eviction: a flow whose datagram
        // all dropped leaves NO cached path, so the EOF after the
        // drain removes nothing and bumps no counter. 11-3a: the
        // DIRECT leg now CACHES its path, so the drop-without-cache
        // shape rides REJECT (the datagram drops without a cache
        // entry on either leg).
        let mut harness = Harness::new("REJECT");
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let key = UdpFlowKey {
            src: UdpAddr::V4(LOCAL),
            src_port: 4000,
        };
        harness.registry.close(&key);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        // The datagram dropped (REJECT); the EOF found no cached path.
        assert_eq!(stats.udp_reject_drops, 1);
        assert_eq!(stats.udp_sessions_closed, 0);
        assert_eq!(stats.udp_direct_sessions_closed, 0);
        assert_eq!(pipeline.udp_session_count(), 0);
        assert_eq!(pipeline.direct_udp_session_count(), 0);
    }

    // ===== C.7d4b decision 4: the UDP poll phase =====

    #[test]
    fn pump_udp_poll_phase_writes_a_response_without_a_datagram() {
        // The idle pickup: the response arriving BETWEEN the pumps
        // rides the STORED addressing record (the last datagram) into
        // the reply frame — no datagram in hand.
        let mut harness = Harness::new("testproxy");
        assert_eq!(
            harness.registry.enqueue(test_datagram(4000, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        assert_eq!(pipeline.udp_session_count(), 1);
        assert!(replies.is_empty(), "nothing pending at the send");

        // The response arrives BETWEEN the pumps.
        harness.state.borrow_mut().udp_queues[0].push_back(b"answer".to_vec());

        // Pump 2 carries NO datagram: only the poll phase runs.
        let mut replies2 = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 20, &mut replies2);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_responses_built, 1);
        assert_eq!(stats.udp_datagrams_routed, 1, "no new datagram");
        // The frame reverses the stored record (REMOTE:53 <-
        // LOCAL:4000) — the same wire grammar the post-send test
        // checks.
        assert_eq!(replies2.len(), 1);
        let frame = &replies2[0];
        assert_eq!(frame[0] >> 4, 4);
        assert_eq!(frame[9], 17, "UDP protocol");
        assert_eq!(&frame[12..16], &REMOTE, "reply source");
        assert_eq!(&frame[16..20], &LOCAL, "reply destination");
        assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), 53);
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 4000);
        assert_eq!(&frame[28..], b"answer");
    }

    #[test]
    fn pump_udp_poll_phase_evicts_on_read_error() {
        // The poll phase consumes a path close as an eviction: the
        // runtime knob refuses the CACHED path's recv without a new
        // datagram (the dial-time fail_recv fires during the first
        // pump only).
        let mut harness = Harness::new("testproxy");
        harness.registry.enqueue(test_datagram(4000, b"query"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        assert_eq!(pipeline.udp_session_count(), 1, "the path stays cached");

        // The path close happens BETWEEN the pumps.
        harness.state.borrow_mut().udp_recv_refused = true;

        let mut replies2 = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 20, &mut replies2);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_recv_errors, 1);
        assert_eq!(stats.udp_sessions_closed, 1);
        assert_eq!(pipeline.udp_session_count(), 0);
        assert!(replies2.is_empty());
    }

    #[test]
    fn pump_udp_poll_reply_uses_the_last_datagram_addressing() {
        // Decision 4 + decision 6 together: the stored record tracks
        // the LAST forwarded datagram's destination even when the
        // flow's datagrams carry different destinations (the
        // full-cone key is source-only; the d3 first-destination
        // binding stays — the dial carries the FIRST port).
        let mut harness = Harness::new("testproxy");
        harness.registry.enqueue(
            UdpDatagram {
                src: UdpAddr::V4(LOCAL),
                src_port: 4000,
                dst: UdpAddr::V4(REMOTE),
                dst_port: 53,
                payload: b"q1".to_vec(),
            },
            0,
        );
        harness.registry.enqueue(
            UdpDatagram {
                src: UdpAddr::V4(LOCAL),
                src_port: 4000,
                dst: UdpAddr::V4(REMOTE),
                dst_port: 5353,
                payload: b"q2".to_vec(),
            },
            0,
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        // ONE dial binding the FIRST destination (d3); BOTH payloads
        // ride it (the documented multi-destination limitation).
        let state = harness.state.borrow();
        assert_eq!(state.udp_dials.len(), 1);
        assert_eq!(state.udp_dials[0].2, 53);
        assert_eq!(state.udp_sends, vec![b"q1".to_vec(), b"q2".to_vec()]);
        drop(state);

        // The response arrives BETWEEN the pumps.
        harness.state.borrow_mut().udp_queues[0].push_back(b"answer".to_vec());

        let mut replies2 = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 20, &mut replies2);
        assert_eq!(pipeline.stats().udp_responses_built, 1);
        // The reply reverses the LAST datagram's addressing (:5353).
        assert_eq!(replies2.len(), 1);
        let frame = &replies2[0];
        assert_eq!(
            u16::from_be_bytes([frame[20], frame[21]]),
            5353,
            "the stored record's dest port"
        );
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 4000);
        assert_eq!(&frame[28..], b"answer");
    }

    // ===== 11-2c: the DNS host feed + the dns-hijack classification =====

    /// The fake-IP destination fixture (the 198.18.0.0/16 range the
    /// fake-ip engine allocates from).
    const FAKE_DST: [u8; 4] = [198, 18, 0, 7];

    /// A chain matching the DOMAIN suffix with the given target (the
    /// host-feed tests observe the feed THROUGH the chain — a matched
    /// DOMAIN rule proves the metadata domain reached the route).
    fn chain_with_domain(target: &str) -> RuleChain {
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

    /// The v4 frame carrying the TCP segment toward `dst` (the
    /// 11-2c tests address fake-IP destinations; the builders above
    /// pin the test remote).
    fn v4_tcp_frame_to(dst: [u8; 4], segment: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00];
        frame.extend_from_slice(&[0, 0]); // total_len placeholder
        frame.extend_from_slice(&[0, 1]); // id
        frame.extend_from_slice(&[0, 0]); // flags/fragment
        frame.push(64); // TTL
        frame.push(6); // TCP
        frame.extend_from_slice(&[0, 0]); // checksum placeholder
        frame.extend_from_slice(&LOCAL);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(segment);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = ipv4_checksum(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// Feed the terminator the full handshake plus one data frame
    /// addressed to `dst:dst_port` (the 11-2c feed/hijack tests; the
    /// helper above pins port 80 toward the test remote).
    fn feed_handshake_and_data_to(
        terminator: &mut TcpTerminator,
        dst: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) {
        let mut opts = [0u8; 4];
        opts[0] = 2; // MSS
        opts[1] = 4;
        opts[2..4].copy_from_slice(&1460u16.to_be_bytes());
        FrameDispatch::on_tcp(
            terminator,
            &v4_tcp_frame_to(
                dst,
                &tcp_segment(4000, dst_port, PEER_SEQ, 0, 0x02, 64240, &opts, b""),
            ),
        );
        FrameDispatch::on_tcp(
            terminator,
            &v4_tcp_frame_to(
                dst,
                &tcp_segment(4000, dst_port, PEER_SEQ + 1, ISS + 1, 0x10, 64240, &[], b""),
            ),
        );
        FrameDispatch::on_tcp(
            terminator,
            &v4_tcp_frame_to(
                dst,
                &tcp_segment(
                    4000,
                    dst_port,
                    PEER_SEQ + 1,
                    ISS + 1,
                    0x18,
                    64240,
                    &[],
                    payload,
                ),
            ),
        );
    }

    /// The test datagram toward `dst:dst_port` (the `test_datagram`
    /// above pins the test remote).
    fn test_datagram_to(dst: [u8; 4], dst_port: u16, payload: &[u8]) -> UdpDatagram {
        UdpDatagram {
            src: UdpAddr::V4(LOCAL),
            src_port: 4000,
            dst: UdpAddr::V4(dst),
            dst_port,
            payload: payload.to_vec(),
        }
    }

    /// The injected host-feed double (D-54): maps ONE fixture address
    /// to its name; every other address answers `None` (no invention).
    struct FakeHostLookup {
        ip: IpAddr,
        host: String,
    }

    impl DnsHostLookup for FakeHostLookup {
        fn host_for(&self, ip: IpAddr) -> Option<String> {
            (ip == self.ip).then(|| self.host.clone())
        }
    }

    /// WG-резолвер-фикстура шва потребления (D-73 срез 2в): скрипт
    /// ответа формы `WgTargetResolver` (три значения шва — Some/None/
    /// Err; известность WG-цели фиксируется прод-проводкой — здесь
    /// форма шва пайплайна).
    struct FakeWgResolver {
        /// Привязанная нога (нода вне карты — форма прежняя).
        bound: &'static str,
        /// Some(ip) — привязка+резольвлено; None — не привязан;
        /// Err — привязан+провал.
        answer: Result<Option<IpAddr>, ()>,
    }

    impl crate::wg_dns_binding::WgTargetResolver for FakeWgResolver {
        fn resolve_wg_target(&self, proxy: &str, _host: &str) -> io::Result<Option<IpAddr>> {
            if proxy != self.bound {
                // Непривязанная нога — форма НЕ меняется.
                return Ok(None);
            }
            match &self.answer {
                Ok(value) => Ok(*value),
                Err(_) => Err(io::Error::other("binding resolution failed (test)")),
            }
        }
    }

    #[test]
    fn pump_tcp_fake_ip_feed_reaches_the_chain() {
        // The fake-IP destination recovers its name through the
        // injected lookup; the DOMAIN rule matches (the feed is
        // observable through the chain) and the flow dials.
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(FAKE_DST)),
            host: "www.example.org".to_owned(),
        });
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(stats.tcp_direct_relayed, 0, "the proxy leg flow");
        let dials = harness.state.borrow().tcp_dials.clone();
        // AUD-T2-01: подтверждённый фейковый IP — диал несёт ВОССТАНОВЛЕННОЕ
        // ИМЯ (эталон `preHandleMetadata` гасит DstIP; `198.18.0.x`
        // НЕ становится конечной целью прокси-ноги).
        assert_eq!(
            dials,
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Domain("www.example.org".to_owned()),
                443
            )]
        );
    }

    /// Двой шва DNS-1 (срез 12-43d): литерал-ответ или отказ (без сети).
    struct FakeDirectResolver(Option<IpAddr>);

    impl crate::dns_pipeline::DirectTargetResolver for FakeDirectResolver {
        fn resolve_direct(&self, _host: &str) -> io::Result<IpAddr> {
            self.0.ok_or_else(|| io::Error::other("fake refusal"))
        }
    }

    #[test]
    fn dns1_tcp_seam_resolves_the_domain_before_the_direct_leg() {
        // Паритет `DirectHostResolver`: вердикт DIRECT + домен в
        // metadata → нога диалит РАЗРЕШЁННЫЙ адрес (шов активен), а
        // НЕ адрес датаграммы.
        let mut harness = Harness::new("DIRECT");
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(REMOTE)),
            host: "www.example.org".to_owned(),
        })
        .with_direct_resolver(Arc::new(FakeDirectResolver(Some(IpAddr::V4(
            Ipv4Addr::new(198, 51, 100, 7),
        )))));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        assert_eq!(pipeline.stats().tcp_direct_relayed, 1);
        assert_eq!(pipeline.stats().tcp_direct_dns_errors, 0);
        assert_eq!(
            harness.state.borrow().direct_tcp_connects.clone(),
            vec![(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 80)]
        );
    }

    #[test]
    fn dns1_tcp_resolver_failure_fails_closed_with_counter() {
        // Контракт шва: резолв отказал → payload дропается со
        // счётчиком (тихого фолбэка на адрес датаграммы НЕТ).
        let mut harness = Harness::new("DIRECT");
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(REMOTE)),
            host: "www.example.org".to_owned(),
        })
        .with_direct_resolver(Arc::new(FakeDirectResolver(None)));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        assert_eq!(pipeline.stats().tcp_direct_dns_errors, 1);
        assert!(
            harness.state.borrow().direct_tcp_connects.is_empty(),
            "нога НЕ диалится при отказе резолва"
        );
    }

    #[test]
    fn dns1_udp_seam_resolves_before_the_leg() {
        let mut harness = Harness::new("DIRECT");
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(REMOTE)),
            host: "www.example.org".to_owned(),
        })
        .with_direct_resolver(Arc::new(FakeDirectResolver(Some(IpAddr::V4(
            Ipv4Addr::new(198, 51, 100, 9),
        )))));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        assert_eq!(pipeline.stats().udp_direct_relayed, 1);
        assert_eq!(pipeline.stats().udp_direct_dns_errors, 0);
        assert_eq!(
            harness.state.borrow().direct_udp_connects.clone(),
            vec![(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 53)]
        );
    }

    #[test]
    fn dns1_udp_resolver_failure_fails_closed_with_counter() {
        let mut harness = Harness::new("DIRECT");
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(REMOTE)),
            host: "www.example.org".to_owned(),
        })
        .with_direct_resolver(Arc::new(FakeDirectResolver(None)));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        assert_eq!(pipeline.stats().udp_direct_dns_errors, 1);
        assert!(
            harness.state.borrow().direct_udp_connects.is_empty(),
            "нога НЕ диалится при отказе резолва"
        );
    }

    #[test]
    fn pump_tcp_default_lookup_keeps_the_domain_none() {
        // The regression pin: WITHOUT the injection the pipeline
        // behavior is unchanged — the DOMAIN rule never matches (the
        // metadata domain stays None). 11-3a: the unmatched flow rides
        // the DIRECT leg (the Direct outcome dials through the system
        // stack instead of dropping) — the PROXY leg stays untouched.
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_direct_relayed, 1);
        assert_eq!(stats.tcp_sessions_opened, 0);
        assert!(harness.state.borrow().tcp_dials.is_empty());
    }

    #[test]
    fn pump_tcp_feed_of_another_address_stays_nameless() {
        // The lookup answers ONLY its fixture address: a flow to a
        // different destination gets no domain (no invention — the
        // redir-host parity holds across the injection).
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
            host: "www.example.org".to_owned(),
        });
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        // 11-3a: the nameless unmatched flow rides the DIRECT leg
        // (the Direct outcome dials instead of dropping); the PROXY
        // leg never sees the flow.
        assert_eq!(stats.tcp_direct_relayed, 1);
        assert!(harness.state.borrow().tcp_dials.is_empty());
    }

    // -- сниффер-шов (12-16-ii): интеграционные пины ----------------------
    //
    // QUIC-позитив (расшифровка Initial) покрыт в `aeris-dns` +
    // интероп-гейтом с quinn — здесь UDP-пин фиксирует ЧЕСТНЫЙ промах
    // (инерция формы без обнаружения); дублирование 1200-байтного
    // RFC-вектора в этом crate — шум без новой информации.

    /// Настройки шва для тестов (мастер-гейт истинен, прочее —
    /// дефолты: пустой `sniffing` = все закреплённые протоколы).
    fn test_seam_settings() -> crate::sniffer_config::SnifferSettings {
        // D-65 п.3 (срез 12-34): пустой `sniffing` + пустая карта =
        // НИЧЕГО — тестовый шов объявляет протоколы явно.
        crate::sniffer_config::SnifferSettings {
            enabled: true,
            sniffing: vec![
                crate::sniffer_config::SnifferProtocol::Tls,
                crate::sniffer_config::SnifferProtocol::Http,
            ],
            ..Default::default()
        }
    }

    /// HTTP/1.x-голова с Host (форма фикстуры `aeris-dns::sniffer` —
    /// байтовая грамматика чистых функций сниффинга).
    const HTTP_HEAD: &[u8] = b"GET /path HTTP/1.1\r\nHost: mail.example.org\r\nAccept: */*\r\n\r\n";

    #[test]
    fn pump_tcp_sniffer_seam_feeds_the_sniffed_domain_to_routing() {
        // Шов инъецирован: HTTP Host обнаружен в пэйлоаде, домен
        // перезалит в metadata (SniffHost-преимущество) — DOMAIN-
        // правило сматчится, поток уйдёт в прокси-ногу.
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, HTTP_HEAD);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_sniffer(crate::sniffer_config::SnifferSeam::new(test_seam_settings()));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_sessions_opened, 1, "the proxy leg flow");
        assert_eq!(stats.sniffer_domains_applied, 1);
        let counters = pipeline.sniffer_counters().expect("the seam is injected");
        assert_eq!(counters.sniffed_http, 1);
        let dials = harness.state.borrow().tcp_dials.clone();
        // AUD-T2-01: домен СНИФФЕРА цели диала НЕ подменяет —
        // эталон гасит DstIP только для подтверждённого фейкового IP
        // (хост-фид); цель остаётся адресом датаграммы.
        assert_eq!(
            dials,
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::from(FAKE_DST))),
                443
            )]
        );
    }

    #[test]
    fn pump_tcp_without_the_seam_stays_nameless_on_the_same_payload() {
        // Регрессионный пин: БЕЗ шва тот же пэйлоад НЕ даёт домена —
        // DOMAIN-правило не сматчится, поток едет DIRECT-ногой
        // (форма 12-16-ii не изменила поведение инерта).
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, HTTP_HEAD);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_direct_relayed, 1);
        assert_eq!(stats.tcp_sessions_opened, 0);
        assert!(harness.state.borrow().tcp_dials.is_empty());
        assert!(pipeline.sniffer_counters().is_none());
    }

    #[test]
    fn pump_tcp_sniffer_disabled_is_inert() {
        // Мастер-гейт ложен — шов инертен: тот же пэйлоад НЕ даёт
        // домена (инерция = форма без шва; счётчики целы).
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, HTTP_HEAD);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_sniffer(crate::sniffer_config::SnifferSeam::new(
            crate::sniffer_config::SnifferSettings::default(),
        ));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_direct_relayed, 1);
        assert_eq!(stats.sniffer_domains_applied, 0);
        assert_eq!(
            pipeline.sniffer_counters(),
            Some(crate::sniffer_config::SnifferCounters::default())
        );
    }

    #[test]
    fn pump_udp_sniffer_seam_honest_miss_keeps_the_shape() {
        // UDP-пин: не-Initial датаграмма — ЧЕСТНЫЙ промах (домен не
        // выдумывается); форма без обнаружения не меняется (поток
        // DIRECT-ногой при DOMAIN-цепи).
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(FAKE_DST, 443, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_sniffer(crate::sniffer_config::SnifferSeam::new(test_seam_settings()));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_direct_relayed, 1);
        assert_eq!(stats.sniffer_domains_applied, 0);
        let counters = pipeline.sniffer_counters().expect("the seam is injected");
        assert_eq!(counters.sniffed_quic, 0);
    }

    #[test]
    fn pump_udp_fake_ip_feed_reaches_the_chain() {
        // The UDP mirror of the feed: the fake-IP destination
        // recovers its name, the DOMAIN rule matches, the path dials.
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(FAKE_DST, 443, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(FAKE_DST)),
            host: "www.example.org".to_owned(),
        });
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_sessions_opened, 1);
        assert_eq!(stats.udp_direct_relayed, 0, "the proxy leg flow");
        let dials = harness.state.borrow().udp_dials.clone();
        // AUD-T2-01: подтверждённый фейковый IP — доменная цель
        // (UDP-зеркало `pump_tcp_fake_ip_feed_reaches_the_chain`).
        assert_eq!(
            dials,
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Domain("www.example.org".to_owned()),
                443
            )]
        );
    }

    #[test]
    fn pump_tcp_dns_hijack_never_dials() {
        // The hijack classification PRECEDES the routing (the
        // reference gate): a :53 destination never reaches the dialer
        // even though the chain would PROXY it. This slice owns no
        // DNS listener — the local session closes with the counter
        // (no silent drop, AGENTS §2).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, REMOTE, 53, b"\x00\x01query");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan);
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_dns_hijack_drops, 1);
        assert_eq!(stats.tcp_sessions_opened, 0);
        assert!(harness.state.borrow().tcp_dials.is_empty(), "never dialed");
        // The local session closes (no leak): the engine emits the
        // owed FIN/reset through the registry.
        assert_eq!(stats.tcp_sessions_closed, 1);
    }

    #[test]
    fn pump_udp_dns_hijack_never_dials() {
        // The UDP mirror: the :53 datagram drops with the dedicated
        // counter — never dialed (the reference NewPacket gate).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 53, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan);
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_datagrams_routed, 1);
        assert_eq!(stats.udp_dns_hijack_drops, 1);
        assert_eq!(stats.udp_sessions_opened, 0);
        assert!(harness.state.borrow().udp_dials.is_empty(), "never dialed");
    }

    #[test]
    fn dns_hijack_exact_arm_leaves_other_destinations_alone() {
        // The exact (addr, port) arm hijacks ONLY the configured
        // pair; the same address on another port routes normally (the
        // dns.go:21-28 match semantics through the pipeline).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["203.0.113.2:5353".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        // The :5353 datagram (the exact target) first, then the :53
        // datagram (routes normally — the chain matches the remote).
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 5353, b"q1"), 0),
            EnqueueOutcome::Queued
        );
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 53, b"q2"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan);
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_dns_hijack_drops, 1, "only the exact pair");
        assert_eq!(stats.udp_sessions_opened, 1, "the other port routes");
        let dials = harness.state.borrow().udp_dials.clone();
        assert_eq!(
            dials,
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::from(REMOTE))),
                53
            )]
        );
    }

    // ===== D-73 срез 2в — шов WG-привязки (корпус потребления) =====

    #[test]
    fn pump_tcp_wg_binding_resolves_before_the_leg() {
        // Привязанная WG-нога + домен в metadata → диал ПО RESOLVED-
        // адрессу привязки (паритет `DialContext` @ wireguard.go:
        // 817-841; диал остаётся IP-based — D-65 п.5: резолв-ПЕРЕД-
        // диалом, НЕ re-dial).
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(FAKE_DST)),
            host: "www.example.org".to_owned(),
        })
        .with_wg_target_resolver(Arc::new(FakeWgResolver {
            bound: "testproxy",
            answer: Ok(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
        }));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(stats.tcp_wg_dns_errors, 0);
        // Диал НЕСЁТ resolved-адрес привязки (НЕ адрес датаграммы).
        assert_eq!(
            harness.state.borrow().tcp_dials.clone(),
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
                443
            )]
        );
    }

    #[test]
    fn pump_udp_wg_binding_resolves_before_the_leg() {
        // UDP-зеркало привязки (`ResolveUDP` @ wireguard.go:862-875):
        // привязанная нога + домен → диал ПО RESOLVED-адрессу.
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        harness.state.borrow_mut().udp_scripts.push_back(UdpScript {
            responses: vec![b"answer".to_vec()],
            ..Default::default()
        });
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(FAKE_DST, 443, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(FAKE_DST)),
            host: "www.example.org".to_owned(),
        })
        .with_wg_target_resolver(Arc::new(FakeWgResolver {
            bound: "testproxy",
            answer: Ok(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
        }));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_sessions_opened, 1);
        assert_eq!(stats.udp_wg_dns_errors, 0);
        assert_eq!(
            harness.state.borrow().udp_dials.clone(),
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
                443
            )]
        );
    }

    #[test]
    fn wg_binding_unbound_leg_keeps_the_packet_shape() {
        // Непривязанная нога (гейт OFF / не-WG-нода) — форма НЕ
        // меняется: диал по адрессу датаграммы (нулевое изменение
        // формы — дисциплина трёхзначного шва).
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(FAKE_DST)),
            host: "www.example.org".to_owned(),
        })
        .with_wg_target_resolver(Arc::new(FakeWgResolver {
            bound: "some-other-leg",
            answer: Ok(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
        }));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(stats.tcp_wg_dns_errors, 0);
        // AUD-T2-01: привязка НЕ консумирована (резолва нет, ошибок
        // нет) — но подтверждённый фейковый IP даёт ДОМЕННУЮ цель
        // (правило 2 [`Pipeline::proxy_dial_target`] приоритетнее
        // адреса датаграммы; форма диала — прежняя для не-фейковых).
        assert_eq!(
            harness.state.borrow().tcp_dials.clone(),
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Domain("www.example.org".to_owned()),
                443
            )]
        );
    }

    #[test]
    fn wg_binding_resolution_failure_fails_closed_tcp() {
        // Привязанная нога + резолв ОТКАЗАЛ → fail-closed: payload
        // дропается со счётчиком; диала НЕТ (тихого фолбэка на адрес
        // датаграммы нет при активном шве — дисциплина `direct_dst`).
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, FAKE_DST, 443, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(FAKE_DST)),
            host: "www.example.org".to_owned(),
        })
        .with_wg_target_resolver(Arc::new(FakeWgResolver {
            bound: "testproxy",
            answer: Err(()),
        }));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_wg_dns_errors, 1);
        assert_eq!(stats.tcp_sessions_opened, 0);
        assert!(harness.state.borrow().tcp_dials.is_empty());
    }

    #[test]
    fn wg_binding_resolution_failure_fails_closed_udp() {
        // UDP-зеркало провала привязки: даттограмма дропается со
        // счётчиком; диала НЕТ.
        let mut harness = Harness::new("testproxy");
        harness.chain = chain_with_domain("testproxy");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(FAKE_DST, 443, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_host_lookup(FakeHostLookup {
            ip: IpAddr::V4(Ipv4Addr::from(FAKE_DST)),
            host: "www.example.org".to_owned(),
        })
        .with_wg_target_resolver(Arc::new(FakeWgResolver {
            bound: "testproxy",
            answer: Err(()),
        }));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_wg_dns_errors, 1);
        assert_eq!(stats.udp_sessions_opened, 0);
        assert!(harness.state.borrow().udp_dials.is_empty());
    }

    #[test]
    fn wg_binding_without_domain_keeps_the_packet_shape() {
        // Шов АКТИВЕН, но домена в metadata НЕТ (нет хост-фида/
        // сниффера) — форма НЕ меняется: диал по адрессу датаграммы
        // (зеркало дисциплины DNS-1 — домен в шве НЕ консумируется).
        let mut harness = Harness::new("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, REMOTE, 80, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_wg_target_resolver(Arc::new(FakeWgResolver {
            bound: "testproxy",
            answer: Ok(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))),
        }));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(stats.tcp_wg_dns_errors, 0);
        // REMOTE в метаданных есть (пакетный адрес) — но домена НЕТ:
        // шов НЕ консумируется, диал по адрессу датаграммы.
        assert_eq!(
            harness.state.borrow().tcp_dials.clone(),
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::from(REMOTE))),
                80
            )]
        );
    }

    // ===== стадия 4, срез 12-14-ii — реле-шов (UDP hijack :53) =====

    /// The relay slot из фабрики (D-54 — БЕЗ сети): hosts-запись
    /// «dns.test» → 10.0.0.1 (синтетический ответ; `hosts: false` —
    /// пустая политика: честный провал резолва).
    fn relay_slot(hosts: bool) -> DnsRelaySlot {
        relay_slot_with_service(hosts, true)
    }

    /// The relay slot с SERVICE-гейтом `dns.enable: false` (AUD-T2-04 —
    /// паритет `executor.go:238-246` → `service.go:16-21` →
    /// `relay.go:94-98`): классификация жива, резолвер НЕ
    /// консумируется — честный SERVFAIL-эхо (hosts-запись «dns.test»
    /// НЕ срабатывает: гейт обслуживания, а не политика).
    fn disabled_relay_slot() -> DnsRelaySlot {
        relay_slot_with_service(true, false)
    }

    fn relay_slot_with_service(hosts: bool, enabled: bool) -> DnsRelaySlot {
        use crate::dns_runtime::{ResolverInjections, build_relay_resolver};
        use aeris_dns::{BootstrapResolver, DnsCache, RawDnsConfig};
        let injections = ResolverInjections {
            bootstrap: BootstrapResolver::new(vec![]),
            tls: std::sync::Arc::new(|| Err("no tls in unit test".to_owned())),
            cache: DnsCache::new(),
            system_hosts: None,
            endpoint_router: None,
        };
        let raw = if hosts {
            let mut hosts_table = std::collections::HashMap::new();
            hosts_table.insert(
                "dns.test".to_owned(),
                aeris_dns::HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
            );
            RawDnsConfig {
                hosts: hosts_table,
                ..RawDnsConfig::default()
            }
        } else {
            RawDnsConfig::default()
        };
        DnsRelaySlot::new_with_service(
            build_relay_resolver(&raw, injections).expect("build"),
            enabled,
        )
    }

    #[test]
    fn pump_udp_dns_hijack_relays_when_the_seam_is_installed() {
        // Паритет `relayDnsPacket` (mihomo sing_tun/dns.go):
        // перехваченный :53-путь ОБСЛУЖИВАЕТСЯ ин-процессным
        // резолвером — ответ пишется обратно во фрейм обратной
        // адресации; диалер НЕ трогается (гейт NewPacket эталона
        // сохраняется: :53-назначение никогда не достигает ноги).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        let query =
            aeris_dns::encode_query(0xABCD, "dns.test", aeris_dns::Qtype::A).expect("encode");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 53, &query), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(relay_slot(true));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_dns_relayed, 1);
        assert_eq!(stats.udp_dns_hijack_drops, 0, "the seam served it");
        assert_eq!(stats.udp_sessions_opened, 0);
        assert!(harness.state.borrow().udp_dials.is_empty(), "never dialed");
        // Фрейм: обратная адресация + DNS-ответ с ЭХО transaction-id.
        assert_eq!(replies.len(), 1);
        let frame = &replies[0];
        assert_eq!(&frame[12..16], &REMOTE, "reply source");
        assert_eq!(&frame[16..20], &LOCAL, "reply destination");
        assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), 53);
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 4000);
        let parsed = aeris_dns::parse_response(&frame[28..]).expect("parse response");
        assert_eq!(parsed.id, 0xABCD, "the transaction id echoes the query");
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.answers.len(), 1);
        // Машинные счётчики — честная атрибуция (AGENTS §2).
        let counters = pipeline.dns_relay_counters().expect("the seam installed");
        assert_eq!(counters.relayed, 1);
        assert_eq!(counters.failed, 0);
    }

    #[test]
    fn pump_udp_dns_hijack_relay_failure_rides_server_failure() {
        // Паритет `SetRcode(msg, ServerFailure)` (relay.go:96-98):
        // провал резолва НЕ дроп тишина — клиент получает честный
        // rcode 2 (пустая политика: цепь пуста).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        let query =
            aeris_dns::encode_query(0x0002, "nowhere.test", aeris_dns::Qtype::A).expect("encode");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 53, &query), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(relay_slot(false));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_dns_relayed, 1, "the failure rides as a response");
        assert!(harness.state.borrow().udp_dials.is_empty());
        assert_eq!(replies.len(), 1);
        let parsed = aeris_dns::parse_response(&replies[0][28..]).expect("parse response");
        assert_eq!(parsed.rcode, 2, "ServerFailure");
        assert_eq!(parsed.id, 0x0002);
        let counters = pipeline.dns_relay_counters().expect("the seam installed");
        assert_eq!(counters.failed, 1);
    }

    #[test]
    fn pump_udp_dns_hijack_disabled_service_echoes_server_failure() {
        // AUD-T2-04 паритет (executor.go:238-246 → service.go:16-21
        // → relay.go:94-98): `dns.enable: false` — классификация
        // hijack ЖИВА (:53-перехват сохраняется, нога НЕ трогается),
        // но резолвер НЕ консумируется: клиент получает честный
        // SERVFAIL-эхо; машинный счётчик `disabled` атрибутирует.
        // Контраст с relay_slot(true): тот же запрос «dns.test» при
        // включённом сервисе разрешился бы из hosts УСПЕШНО.
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        let query =
            aeris_dns::encode_query(0xABCD, "dns.test", aeris_dns::Qtype::A).expect("encode");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 53, &query), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(disabled_relay_slot());
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_dns_relayed, 1, "SERVFAIL rides as a response");
        assert_eq!(stats.udp_dns_hijack_drops, 0, "the seam stayed installed");
        assert_eq!(stats.udp_sessions_opened, 0);
        assert!(harness.state.borrow().udp_dials.is_empty(), "never dialed");
        assert_eq!(replies.len(), 1);
        let parsed = aeris_dns::parse_response(&replies[0][28..]).expect("parse response");
        assert_eq!(parsed.rcode, 2, "the service is off — SERVFAIL");
        assert_eq!(parsed.id, 0xABCD, "the transaction id echoes the query");
        assert!(parsed.answers.is_empty(), "the resolver never ran");
        // Машинные счётчики — честная атрибуция (AGENTS §2).
        let counters = pipeline.dns_relay_counters().expect("the seam installed");
        assert_eq!(counters.disabled, 1);
        assert_eq!(counters.relayed, 0);
        assert_eq!(counters.failed, 0, "не провал резолва — гейт");
    }

    #[test]
    fn pump_udp_dns_hijack_unparseable_drops_honestly() {
        // Неразбираемое сообщение при установленном шве — ЧЕСТНЫЙ
        // дроп: машинный счётчик атрибутирует, пайплайн-счётчик
        // фиксирует объём (скрытые дропы недопустимы, AGENTS §2).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 53, b"\x00\x01query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(relay_slot(true));
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_dns_relay_dropped, 1);
        assert_eq!(stats.udp_dns_relayed, 0);
        assert!(replies.is_empty());
        let counters = pipeline.dns_relay_counters().expect("the seam installed");
        assert_eq!(counters.unparseable, 1);
    }

    #[test]
    fn dns_relay_counters_are_absent_without_the_seam() {
        // Честная граница: без шва счётчиков реле нет (`None`),
        // форма дропает прежним счётчиком (регрессия инертности).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let harness = Harness::new("testproxy");
        let pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan);
        assert!(pipeline.dns_relay_counters().is_none());
    }

    // ===== стадия 4, срез 12-14-iii — TCP-реле в pump-гриде =====

    /// Длина-префикс-фрейм запроса (грамматика RFC 1035 §4.2.2 —
    /// общая с [`TcpFraming`]).
    fn framed_query(id: u16, name: &str) -> Vec<u8> {
        let query = aeris_dns::encode_query(id, name, aeris_dns::Qtype::A).expect("encode");
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        framed
    }

    /// Последний ответный фрейм — длина-префикс DNS-ответ (фикс.
    /// заголовки: IPv4 20 + TCP 20 — прецедент
    /// `pump_tcp_forwards_payload_and_writes_response`).
    fn parse_framed_reply(replies: &[Vec<u8>]) -> aeris_dns::DnsResponse {
        let last = replies.last().expect("the response segment");
        assert!(last.len() > 40, "the segment carries the payload");
        let payload = &last[40..];
        let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        assert_eq!(payload.len(), 2 + len, "the frame is whole");
        aeris_dns::parse_response(&payload[2..2 + len]).expect("parse response")
    }

    #[test]
    fn pump_tcp_dns_hijack_relays_when_the_seam_is_installed() {
        // Паритет `RelayDnsConn` (mihomo `component/resolver/relay.go`):
        // перехваченный :53 TCP-путь ОБСЛУЖИВАЕТСЯ ин-процессным
        // резолвером; ответ — длина-префикс-фрейм через сессийный
        // реестр; диалер НЕ трогается (гейт NewConnection эталона:
        // :53-назначение никогда не достигает ноги).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        feed_handshake_and_data_to(
            &mut harness.terminator,
            REMOTE,
            53,
            &framed_query(0xABCD, "dns.test"),
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(relay_slot(true));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_relayed, 1);
        assert_eq!(stats.tcp_dns_hijack_drops, 0, "the seam served it");
        assert_eq!(stats.tcp_sessions_opened, 0, "no proxy leg");
        assert!(harness.state.borrow().tcp_dials.is_empty(), "never dialed");
        // Ответ: ЭХО transaction-id + rcode 0 + одна A-запись.
        let parsed = parse_framed_reply(&replies);
        assert_eq!(parsed.id, 0xABCD, "the transaction id echoes the query");
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.answers.len(), 1);
        // Машинные счётчики — честная атрибуция (AGENTS §2).
        let counters = pipeline.dns_relay_counters().expect("the seam installed");
        assert_eq!(counters.relayed, 1);
        assert_eq!(counters.failed, 0);
    }

    #[test]
    fn pump_tcp_dns_hijack_partial_frame_waits_for_the_tail() {
        // Пер-коннект фрейминг-состояние: неполный фрейм ждёт
        // продолжения (сессия живёт, реле молчит); второй кусок
        // собирает сообщение — ответ едет.
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        let framed = framed_query(0xABCD, "dns.test");
        let split = framed.len() / 2;
        feed_handshake_and_data_to(&mut harness.terminator, REMOTE, 53, &framed[..split]);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(relay_slot(true));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_relayed, 0, "the frame is incomplete");
        assert_eq!(stats.tcp_sessions_closed, 0, "the session lives");
        // Второй кусок — следующий ожидаемый seq после первого.
        FrameDispatch::on_tcp(
            &mut harness.terminator,
            &v4_tcp_frame_to(
                REMOTE,
                &tcp_segment(
                    4000,
                    53,
                    PEER_SEQ + 1 + split as u32,
                    ISS + 1,
                    0x18,
                    64240,
                    &[],
                    &framed[split..],
                ),
            ),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 20, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_relayed, 1, "the tail completed it");
        assert_eq!(stats.tcp_sessions_closed, 0);
        let parsed = parse_framed_reply(&replies);
        assert_eq!(parsed.id, 0xABCD);
        assert_eq!(parsed.rcode, 0);
    }

    #[test]
    fn pump_tcp_dns_hijack_oversized_frame_closes_the_session() {
        // Паритет `break` (mihomo `RelayDnsConn:45-47`): длина-
        // префикс сверх SAFE_DNS_PACKET_SIZE — сессия закрывается
        // со счётчиком (тихого дропа нет, AGENTS §2).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        let mut oversized = vec![0x10, 0x00]; // 4096 > 2048
        oversized.extend_from_slice(&[0u8; 32]);
        feed_handshake_and_data_to(&mut harness.terminator, REMOTE, 53, &oversized);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(relay_slot(true));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_frame_oversized, 1);
        assert_eq!(stats.tcp_sessions_closed, 1, "the session closed");
        assert_eq!(stats.tcp_dns_relayed, 0);
        assert!(harness.state.borrow().tcp_dials.is_empty());
    }

    #[test]
    fn pump_tcp_dns_hijack_machine_drop_keeps_the_stream() {
        // Семантика машины: провал ОДНОГО сообщения (неразобранное)
        // НЕ рвёт TCP-соединение — честная атрибуция счётчиками
        // (пайплайн-счётчик + машинный).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        let mut garbage = vec![0x00, 0x07];
        garbage.extend_from_slice(b"\x00\x01query"); // 7 байт — не DNS
        feed_handshake_and_data_to(&mut harness.terminator, REMOTE, 53, &garbage);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dns_relay(relay_slot(true));
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_relay_dropped, 1);
        assert_eq!(stats.tcp_sessions_closed, 0, "the stream lives");
        let counters = pipeline.dns_relay_counters().expect("the seam installed");
        assert_eq!(counters.unparseable, 1);
    }

    #[test]
    fn pump_tcp_dns_hijack_without_the_seam_keeps_the_drop_form() {
        // Регрессия инертности: форма БЕЗ шва НЕ меняется — прежний
        // честный дроп + закрытие сессии (пины 11-2c целы).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        feed_handshake_and_data_to(
            &mut harness.terminator,
            REMOTE,
            53,
            &framed_query(0xABCD, "dns.test"),
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan);
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_hijack_drops, 1);
        assert_eq!(stats.tcp_sessions_closed, 1);
        assert_eq!(stats.tcp_dns_relayed, 0);
        assert!(harness.state.borrow().tcp_dials.is_empty());
    }

    // ===== 11-3b: the ZAPRET payload leg =====

    /// A chain over the ORDERED rules (the first-match discipline — the
    /// REJECT-priority test pins the order: the earlier REJECT rule
    /// wins over the later ZAPRET rule on the same CIDR).
    fn chain_with_rules(rules: &[(&str, &str)]) -> RuleChain {
        RuleChain::compile(
            &rules
                .iter()
                .map(|(payload, target)| {
                    ChainRule::new(format!("{payload},{target}"), RuleSource::Provider)
                })
                .collect::<Vec<_>>(),
            &BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("chain compiles")
    }

    #[test]
    fn the_zapret_tcp_matrix_maps_dpi_state_x_spelling() {
        // 11-3b test item: the матрица (DPI вкл/выкл) × (ZAPRET /
        // DIRECT-NO-ZAPRET). The ZAPRET spelling attributes by the
        // plane state; DIRECT-NO-ZAPRET is UNCONDITIONALLY DIRECT (the
        // packet-plane distinction is the DPI plane's own policy —
        // 10g-3), so its attribution counters stay zero in both
        // states. EVERY cell rides the DIRECT leg (the payload plane
        // is identical in both states — the desync half rides the
        // packet plane, D-g15).
        for (dpi_plane, target, leg, off) in [
            (DpiPlane::Active, "ZAPRET", 1, 0),
            (DpiPlane::Inactive, "ZAPRET", 0, 1),
            (DpiPlane::Active, "DIRECT-NO-ZAPRET", 0, 0),
            (DpiPlane::Inactive, "DIRECT-NO-ZAPRET", 0, 0),
        ] {
            let mut harness = Harness::new(target);
            feed_handshake_and_data(&mut harness.terminator, b"hello");
            let mut pipeline = Pipeline::new(
                harness.chain,
                harness.groups,
                FakeDialer::new(Rc::clone(&harness.state)),
                FakeDirectDialer::new(Rc::clone(&harness.state)),
            )
            .with_dpi_plane(dpi_plane);
            let mut replies = Vec::new();
            pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
            let stats = *pipeline.stats();
            let label = format!("{dpi_plane:?}/{target}");
            assert_eq!(stats.tcp_zapret_leg_relayed, leg, "{label}");
            assert_eq!(stats.tcp_zapret_dpi_off_direct, off, "{label}");
            assert_eq!(stats.tcp_direct_relayed, 1, "{label}");
            assert_eq!(stats.tcp_sessions_opened, 0, "{label}");
            assert_eq!(
                harness.state.borrow().direct_tcp_connects.len(),
                1,
                "{label}"
            );
        }
    }

    #[test]
    fn the_zapret_udp_matrix_maps_dpi_state_x_spelling() {
        // The UDP mirror of the матрица (the stateless relay rides the
        // same attribution discipline).
        for (dpi_plane, target, leg, off) in [
            (DpiPlane::Active, "ZAPRET", 1, 0),
            (DpiPlane::Inactive, "ZAPRET", 0, 1),
            (DpiPlane::Active, "DIRECT-NO-ZAPRET", 0, 0),
            (DpiPlane::Inactive, "DIRECT-NO-ZAPRET", 0, 0),
        ] {
            let mut harness = Harness::new(target);
            harness.registry.enqueue(test_datagram(4000, b"q"), 0);
            let mut pipeline = Pipeline::new(
                harness.chain,
                harness.groups,
                FakeDialer::new(Rc::clone(&harness.state)),
                FakeDirectDialer::new(Rc::clone(&harness.state)),
            )
            .with_dpi_plane(dpi_plane);
            let mut replies = Vec::new();
            pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
            let stats = *pipeline.stats();
            let label = format!("{dpi_plane:?}/{target}");
            assert_eq!(stats.udp_zapret_leg_relayed, leg, "{label}");
            assert_eq!(stats.udp_zapret_dpi_off_direct, off, "{label}");
            assert_eq!(stats.udp_direct_relayed, 1, "{label}");
            assert_eq!(stats.udp_sessions_opened, 0, "{label}");
            assert_eq!(
                harness.state.borrow().direct_udp_connects.len(),
                1,
                "{label}"
            );
        }
    }

    #[test]
    fn pump_tcp_reject_outweighs_zapret_the_leg_never_sees_the_flow() {
        // 11-3b test item: the Kill Switch/REJECT приоритет над ZAPRET —
        // a REJECT route is NEVER processed by the ZAPRET leg. The
        // ordered chain pins the first match: the REJECT rule wins and
        // the ZAPRET arm never fires (the attribution counters stay
        // zero; the leg never sees the flow).
        let mut harness = Harness::new("ZAPRET");
        harness.chain = chain_with_rules(&[
            ("IP-CIDR,203.0.113.0/24", "REJECT"),
            ("IP-CIDR,203.0.113.0/24", "ZAPRET"),
        ]);
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dpi_plane(DpiPlane::Active);
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_reject_closes, 1);
        assert_eq!(stats.tcp_zapret_leg_relayed, 0, "the leg never saw it");
        assert_eq!(stats.tcp_zapret_dpi_off_direct, 0);
        assert_eq!(stats.tcp_direct_relayed, 0);
        assert!(harness.state.borrow().direct_tcp_connects.is_empty());
        assert!(harness.state.borrow().tcp_dials.is_empty());
        assert_eq!(pipeline.direct_tcp_session_count(), 0);
    }

    #[test]
    fn pump_udp_reject_outweighs_zapret_the_leg_never_sees_the_flow() {
        // The UDP mirror: the REJECT datagram drops with the REJECT
        // counter — the ZAPRET leg never sees it.
        let mut harness = Harness::new("ZAPRET");
        harness.chain = chain_with_rules(&[
            ("IP-CIDR,203.0.113.0/24", "REJECT"),
            ("IP-CIDR,203.0.113.0/24", "ZAPRET"),
        ]);
        harness.registry.enqueue(test_datagram(4000, b"q"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dpi_plane(DpiPlane::Active);
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_reject_drops, 1);
        assert_eq!(stats.udp_zapret_leg_relayed, 0, "the leg never saw it");
        assert_eq!(stats.udp_zapret_dpi_off_direct, 0);
        assert!(harness.state.borrow().direct_udp_connects.is_empty());
    }

    #[test]
    fn pump_tcp_dns_hijack_outweighs_zapret_the_leg_never_sees_the_flow() {
        // The Kill-Switch payload-plane half of the priority
        // (CONFIGURATION:81 — «кроме запретов Kill Switch/REJECT»): the
        // hijack classification PRECEDES the routing, so a :53
        // destination never reaches the ZAPRET leg even though the
        // chain matches it (the 11-2c ordering through the 11-3b leg).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["203.0.113.2:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("ZAPRET");
        feed_handshake_and_data_to(&mut harness.terminator, REMOTE, 53, b"\x00\x01query");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dpi_plane(DpiPlane::Active);
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_hijack_drops, 1);
        assert_eq!(stats.tcp_zapret_leg_relayed, 0, "the leg never saw it");
        assert_eq!(stats.tcp_zapret_dpi_off_direct, 0);
        assert_eq!(stats.tcp_direct_relayed, 0);
        assert!(harness.state.borrow().direct_tcp_connects.is_empty());
        // The local session closes (no leak — the engine emits the owed
        // FIN/reset through the registry).
        assert_eq!(stats.tcp_sessions_closed, 1);
    }

    #[test]
    fn pump_udp_dns_hijack_outweighs_zapret_the_leg_never_sees_the_flow() {
        // The UDP mirror: the :53 datagram drops with the hijack
        // counter — the ZAPRET leg never sees it.
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["203.0.113.2:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("ZAPRET");
        harness
            .registry
            .enqueue(test_datagram_to(REMOTE, 53, b"query"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_dpi_plane(DpiPlane::Active);
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_dns_hijack_drops, 1);
        assert_eq!(stats.udp_zapret_leg_relayed, 0, "the leg never saw it");
        assert_eq!(stats.udp_zapret_dpi_off_direct, 0);
        assert!(harness.state.borrow().direct_udp_connects.is_empty());
    }

    #[test]
    fn the_zapret_leg_is_deterministic() {
        // D-54: two independently composed pipelines over identical
        // inputs ride IDENTICAL behavior — the injection holds no
        // clock/randomness; the counters are the value-free
        // observability surface (диагностика без значений).
        let observe = || {
            let mut harness = Harness::new("ZAPRET");
            feed_handshake_and_data(&mut harness.terminator, b"hello");
            let mut pipeline = Pipeline::new(
                harness.chain,
                harness.groups,
                FakeDialer::new(Rc::clone(&harness.state)),
                FakeDirectDialer::new(Rc::clone(&harness.state)),
            )
            .with_dpi_plane(DpiPlane::Active);
            let mut replies = Vec::new();
            pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
            (
                *pipeline.stats(),
                harness.state.borrow().direct_tcp_connects.clone(),
            )
        };
        let first = observe();
        let second = observe();
        assert_eq!(first.0, second.0, "the stats ride identical values");
        assert_eq!(first.1, second.1, "the leg connects ride identical entries");
        assert_eq!(first.0.tcp_zapret_leg_relayed, 1);
    }

    #[test]
    fn the_dpi_plane_default_and_surface_are_value_free() {
        // CONFIGURATION:81 default: WITHOUT the injection the pipeline
        // reads the plane INACTIVE (the policy-aligned reading — the
        // absent `zapret:` section never installs the DPI module, the
        // kill-switch precedent).
        assert_eq!(DpiPlane::default(), DpiPlane::Inactive);
        // The diagnostic surface carries NO flow values (the unit
        // variants render the type names only — the value-free
        // diagnostics discipline).
        assert_eq!(format!("{:?}", DpiPlane::Active), "Active");
        assert_eq!(format!("{:?}", DpiPlane::Inactive), "Inactive");
    }

    // ===== 11-3c: the excluded-direct plan (D-58) =====

    /// The plan fixture: the test remote's /24 exclusion (the wiring
    /// family split already applied — the v4 side only).
    fn excluded_plan_203() -> ExcludedDirectPlan {
        ExcludedDirectPlan::new(
            vec![Ipv4Cidr {
                addr: Ipv4Addr::new(203, 0, 113, 0),
                bits: 24,
            }],
            Vec::new(),
        )
    }

    #[test]
    fn excluded_direct_plan_covers_the_configured_prefixes() {
        // The plan shape: the configured prefixes cover; everything
        // else rides the ordinary evaluation; the DEFAULT plan is
        // inert (the Drop/Pipeline actions install nothing).
        let plan = excluded_plan_203();
        assert!(plan.covers(IpAddr::V4(Ipv4Addr::from(REMOTE))));
        assert!(plan.covers(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 255))));
        assert!(!plan.covers(IpAddr::V4(Ipv4Addr::new(203, 0, 112, 1))));
        assert!(!plan.covers(IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0, 1, 0, 0, 0, 1))));
        // The v6 side rides the same grammar.
        let v6_plan = ExcludedDirectPlan::new(
            Vec::new(),
            vec![Ipv6Cidr {
                addr: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
                bits: 64,
            }],
        );
        assert!(v6_plan.covers(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5))));
        assert!(!v6_plan.covers(IpAddr::V4(Ipv4Addr::from(REMOTE))));
        // The inert default.
        assert!(!ExcludedDirectPlan::default().covers(IpAddr::V4(Ipv4Addr::from(REMOTE))));
    }

    #[test]
    fn pump_tcp_excluded_destination_rides_the_direct_leg_before_the_rules() {
        // 11-3c (D-58 — `route-exclude-action: direct`): the excluded
        // destination rides the closed DIRECT leg BEFORE the rules —
        // the chain would PROXY the same flow (the check precedes the
        // route; the dedicated counter attributes the cause).
        let mut harness = Harness::new("testproxy");
        harness
            .state
            .borrow_mut()
            .direct_scripts
            .push_back(DirectScript {
                responses: vec![b"world".to_vec()],
                ..Default::default()
            });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_excluded_direct(excluded_plan_203());
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_excluded_direct_relayed, 1);
        assert_eq!(stats.tcp_direct_relayed, 1, "the leg carried the flow");
        assert_eq!(
            stats.tcp_sessions_opened, 0,
            "the rules never decided — the proxy leg stays untouched"
        );
        // The connect carried the RAW flow destination (the leg never
        // resolves names — D-36/D-38).
        assert_eq!(
            harness.state.borrow().direct_tcp_connects.clone(),
            vec![(IpAddr::V4(Ipv4Addr::from(REMOTE)), 80)]
        );
        assert!(harness.state.borrow().tcp_dials.is_empty());
        assert_eq!(
            harness.state.borrow().direct_tcp_writes,
            vec![b"hello".to_vec()]
        );
        assert_eq!(pipeline.direct_tcp_session_count(), 1);
    }

    #[test]
    fn pump_tcp_without_the_plan_the_rules_decide() {
        // The inert default (the Drop/Pipeline actions install
        // nothing): the SAME flow the plan above reroutes rides the
        // ordinary rule evaluation — the proxy leg (the pipeline
        // behavior without the injection is unchanged).
        let mut harness = Harness::new("testproxy");
        harness.state.borrow_mut().tcp_scripts.push_back(TcpScript {
            responses: vec![b"world".to_vec()],
            ..Default::default()
        });
        feed_handshake_and_data(&mut harness.terminator, b"hello");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        );
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_excluded_direct_relayed, 0, "the plan stays inert");
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert_eq!(
            harness.state.borrow().tcp_dials.clone(),
            vec![(
                "testproxy".to_owned(),
                ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::from(REMOTE))),
                80
            )]
        );
        assert!(harness.state.borrow().direct_tcp_connects.is_empty());
    }

    #[test]
    fn pump_udp_excluded_destination_rides_the_direct_leg() {
        // The UDP mirror (D-58): the excluded datagram rides the
        // stateless relay BEFORE the rules (the chain would PROXY it).
        let mut harness = Harness::new("testproxy");
        harness
            .state
            .borrow_mut()
            .direct_scripts
            .push_back(DirectScript {
                responses: vec![b"reply".to_vec()],
                ..Default::default()
            });
        assert_eq!(
            harness
                .registry
                .enqueue(test_datagram_to(REMOTE, 443, b"query"), 0),
            EnqueueOutcome::Queued
        );
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_excluded_direct(excluded_plan_203());
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_datagrams_routed, 1);
        assert_eq!(stats.udp_excluded_direct_relayed, 1);
        assert_eq!(stats.udp_direct_relayed, 1, "the leg carried it");
        assert_eq!(
            stats.udp_sessions_opened, 0,
            "the rules never decided — the proxy leg stays untouched"
        );
        assert_eq!(
            harness.state.borrow().direct_udp_connects.clone(),
            vec![(IpAddr::V4(Ipv4Addr::from(REMOTE)), 443)]
        );
        assert!(harness.state.borrow().udp_dials.is_empty());
    }

    #[test]
    fn the_hijack_classification_still_outweighs_the_excluded_direct_plan() {
        // The Kill-Switch payload-plane priority through the 11-3c
        // plan (ARCHITECTURE §5): the hijack classification PRECEDES
        // the exclusion check — a :53 destination inside the exclusion
        // list never reaches the DIRECT leg (the WFP blocks stay the
        // primary mechanism; this is the payload-plane half).
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["203.0.113.2:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        feed_handshake_and_data_to(&mut harness.terminator, REMOTE, 53, b"\x00\x01query");
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_excluded_direct(excluded_plan_203());
        let mut replies = Vec::new();
        pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.tcp_dns_hijack_drops, 1, "the hijack won");
        assert_eq!(stats.tcp_excluded_direct_relayed, 0, "the leg never saw it");
        assert!(harness.state.borrow().direct_tcp_connects.is_empty());
    }

    #[test]
    fn the_udp_hijack_still_outweighs_the_excluded_direct_plan() {
        // The UDP mirror of the priority pin.
        let plan =
            crate::dns_pipeline::parse_dns_hijack(&["203.0.113.2:53".to_owned()]).expect("parse");
        let mut harness = Harness::new("testproxy");
        harness
            .registry
            .enqueue(test_datagram_to(REMOTE, 53, b"query"), 0);
        let mut pipeline = Pipeline::new(
            harness.chain,
            harness.groups,
            FakeDialer::new(Rc::clone(&harness.state)),
            FakeDirectDialer::new(Rc::clone(&harness.state)),
        )
        .with_dns_hijack(plan)
        .with_excluded_direct(excluded_plan_203());
        let mut replies = Vec::new();
        pipeline.pump_udp(&mut harness.registry, 10, &mut replies);
        let stats = *pipeline.stats();
        assert_eq!(stats.udp_dns_hijack_drops, 1, "the hijack won");
        assert_eq!(stats.udp_excluded_direct_relayed, 0, "the leg never saw it");
        assert!(harness.state.borrow().direct_udp_connects.is_empty());
    }

    #[test]
    fn the_excluded_direct_injection_is_deterministic() {
        // D-54: two independently composed pipelines over identical
        // inputs ride IDENTICAL behavior — the plan holds no
        // clock/randomness; the counters are the value-free
        // observability surface.
        let observe = || {
            let mut harness = Harness::new("testproxy");
            feed_handshake_and_data(&mut harness.terminator, b"hello");
            let mut pipeline = Pipeline::new(
                harness.chain,
                harness.groups,
                FakeDialer::new(Rc::clone(&harness.state)),
                FakeDirectDialer::new(Rc::clone(&harness.state)),
            )
            .with_excluded_direct(excluded_plan_203());
            let mut replies = Vec::new();
            pipeline.pump_tcp(&mut harness.terminator, 10, &mut replies);
            (
                *pipeline.stats(),
                harness.state.borrow().direct_tcp_connects.clone(),
            )
        };
        let first = observe();
        let second = observe();
        assert_eq!(first.0, second.0, "the stats ride identical values");
        assert_eq!(first.1, second.1, "the leg connects ride identical entries");
        assert_eq!(first.0.tcp_excluded_direct_relayed, 1);
    }
}
