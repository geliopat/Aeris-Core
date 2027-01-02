//! `aeris-tun` — TUN slice (TUN-01/TUN-02, ROADMAP stage 9).
//!
//! Slice C.1 (25.12): typed configuration model, stack enum with the
//! reference mapping, deterministic stack resolution with explicit
//! diagnostics. The Wintun device layer (C.2) and the native user-space
//! RIPS stack (C.3+) build on this foundation.
//!
//! Slice C.4b (25.12): the `tun.congestion-controller` value set
//! {cubic, bbr, bbr3} with the reference mapping (`reno` -> cubic plus
//! an explicit diagnostic; owner decision 25.12, PARITY §8).
//!
//! Slice C.5a (25.12): route planning (TUN-02) — the `routes` module
//! builds the OS route plan (auto-route covers, exclusion set
//! difference, gateway derivation, strict-route WFP flag) from the
//! derived wiring; the mixed-family `route-address`/`route-exclude-
//! address` lists split by family at the wiring boundary (reference
//! `[]netip.Prefix` parity).
//!
//! Slice C.5b (25.12): Kill Switch (TUN-02) — the `killswitch` module
//! carries the mode grammar {off, proxy-only, strict, persistent}
//! (contract fixed before code, ARCHITECTURE §5) and the WFP plan
//! builder (pure data: sublayer/filters/conditions; the runtime
//! marshalling is C.5c).
//!
//! Reference basis (clean-room semantics research, pinned revisions):
//! - Mihomo `af0c8cd6` (v1.19.35) `config.RawTun`/`parseTun`/`parseIPV6`
//!   — field set, TUN IPv4 address derivation (fake-ip range -> /30),
//!   IPv6 gate.
//! - sing-tun `v0.4.30` `stack.NewStack` — stack value mapping
//!   (`""`/`"mips"` -> mipstack, `"gvisor"` -> gVisor, `"mixed"`,
//!   `"system"`; unknown -> error; availability is NOT checked here).
//!
//! Aeris mapping per D-04 (as amended): the gvisor/mips lineage is
//! replaced by the own native user-space Rust stack (RIPS); a MIPS port
//! is no longer mandatory, but the comparison against MIPS and suitable
//! alternatives stays obligatory at stage 9 (C.6).
//!
//! Slice C.7b (25.12): device layer — naming (AVTO scan over occupied
//! names), deterministic adapter identity derivation (BLAKE3 preimage;
//! documented divergence from the reference MD5 — identity-only),
//! ring/MTU/frame policies, the retry-driven start contract (15 × 1 s)
//! and the safe [`TunDevice`] abstraction with a public test double
//! ([`FakeTunDevice`]). The Windows backend ([`WintunTunDevice`]) builds
//! on the `aeris-wintun` FFI boundary: reuse-open → create fallback,
//! one adapter — one session, ring-full send drops with diagnostics.
//!
//! Slice C.7c (25.12): forwarder semantics — frame classification
//! (length threshold, grammar validation, 4in6 policy), destination
//! filtering (broadcast/non-forwardable silent drops), exception-list
//! diagnostics (no-leak posture), loopback UDP reflection with
//! checksum maintenance, the per-flow UDP queue registry (full-cone
//! source-only keys, 1024-per-flow capacity, NIC pending cap, closeAll
//! discipline) and the synchronous pump step.
//!
//! Slice C.7d1 (25.12): TCP termination — the engine passive open +
//! window-scaling wiring (aeris-rips), the additive IPv4/IPv6 header
//! builders (aeris-rips), the wire serialization ([`tcp_wire`]: frame
//! parsing, segment framing, the reference `refuse()` RST), the
//! directed-flow session registry ([`tcp_session`]: Xray `handleTCP`
//! admission parity, 1024-session cap, injected ISS, lazy + explicit
//! reclamation) and the terminator dispatch integration
//! ([`FrameDispatch`] drain/write-back).
//!
//! Slice C.7d2 (25.12): ICMP handlers + UDP consumption surfaces +
//! 4in6 reflection + fragmentation/v6-ext bypass. PMTUD on the rips
//! side (engine shrink/unreachable — reference parity), the fragment
//! writer ([`frag_write`]: reference `writeFragments` parity), the
//! ICMP handler ([`IcmpHandler`]: echo answers + PMTUD reports into
//! the session registry), the forwarder reassembly table (reference
//! `add()` parity: guards before the table, per-step expiry,
//! depth-1 synthetic re-entry), the IPv6 extension-chain walk with
//! the bounded synthetic unwrap budget, the per-flow UDP close and
//! key-iteration surfaces ([`UdpFlowRegistry`]) and the 4in6
//! loopback reflection. The explicit pump clock lands with the same
//! slice (documented signature change). The aeris-core wiring and
//! the loop lifetime land with C.7d3-d4.
//!
//! Slice C.7d3 (26.12): the payload pipeline's write-back surfaces in
//! aeris-tun. The UDP reply frame builder ([`udp_reply`] /
//! [`build_udp_reply_frame`]: the reversed datagram addressing plus
//! the u16 total-length guard that refuses an overflowing reply —
//! the pipeline in aeris-core feeds it the proxy responses) and the
//! forwarder's fragmenting write-back (`write_back_reply`: the atomic
//! <= MTU fast path, the oversize family split through
//! [`FragmentFamily`] / [`fragment_frames`], the per-forwarder
//! identification counter). The TUN command derivation and the
//! synchronous payload pipeline itself live in aeris-core (C.7d3);
//! the threaded loop lifetime lands with C.7d4.
//!
//! # Security posture
//!
//! `#![forbid(unsafe_code)]` (D-35). Fail-closed validation at the config
//! boundary; stack resolution never changes the security policy silently
//! — every selection away from the requested mode carries an explicit
//! diagnostic (SPECIFICATION §4: "при недоступности режимов — явная
//! диагностика, без скрытой смены политики безопасности").

#![forbid(unsafe_code)]

mod config;
mod congestion;
mod device;
mod device_test;
#[cfg(windows)]
mod device_wintun;
mod error;
mod forwarder;
mod frag_write;
mod icmp_handler;
mod iface_config;
mod killswitch;
mod resolve;
mod routes;
mod stack;
mod system_gate;
mod system_nat;
mod system_rewrite;
mod tcp_session;
mod tcp_wire;
mod udp_reply;
mod udp_terminator;
#[cfg(windows)]
mod wfp_bridge;
#[cfg(windows)]
mod wfp_runtime;
mod wfp_session;

pub use config::{
    IpCidr, Ipv4Cidr, Ipv6Cidr, RawTunConfig, RouteExcludeAction, TunBuildOptions, TunConfig,
    TunWiring, UnsignedRange, cidr_contains_v4, cidr_contains_v6,
};
pub use congestion::{CongestionAlgorithm, CongestionParseNote};
pub use device::{
    AVTO_NAME_BASE, AdapterSource, DEFAULT_RING_CAPACITY, DEFAULT_TUN_MTU,
    DEVICE_START_RETRY_ATTEMPTS, DEVICE_START_RETRY_DELAY, DeviceStartRequest, FrameWrite,
    GUID_PREIMAGE_PREFIX, MAX_RING_CAPACITY, MAX_TUN_MTU, MIN_RING_CAPACITY, MIN_TUN_MTU,
    TUNNEL_TYPE, TunDevice, derive_guid, open_or_create_adapter, resolve_device_name,
    validate_device_name, validate_frame_size, validate_mtu, validate_ring_capacity,
    with_device_start_retry,
};
pub use device_test::FakeTunDevice;
#[cfg(windows)]
pub use device_wintun::WintunTunDevice;
pub use error::TunError;
pub use forwarder::{
    ForwardPolicy, ForwardStats, Forwarder, FrameClass, FrameDispatch, MIN_FRAME_LEN, StepOutcome,
    classify_frame, is_forwardable_v4, is_forwardable_v6,
};
pub use frag_write::{FragmentFamily, fragment_frames};
pub use icmp_handler::{IcmpHandler, IcmpOutcome};
#[cfg(windows)]
pub use iface_config::IphlpapiInterfaceOps;
pub use iface_config::{
    INTERFACE_CONFIG_RETRY_ATTEMPTS, INTERFACE_CONFIG_RETRY_DELAY, InterfaceAddress,
    InterfaceApplyFailure, InterfaceApplyProgress, InterfaceConfigInput, InterfaceConfigPlan,
    InterfaceOps, InterfaceRoute, apply_interface_config, build_interface_config_plan,
    teardown_interface_config, teardown_interface_config_prefix,
};
pub use killswitch::{
    Condition, ConditionField, ConditionValue, FILTER_DISPLAY_PREFIX, FilterDescriptor,
    KillSwitchMode, KillSwitchParseNote, MatchType, SUBLAYER_DISPLAY_NAME, SublayerDescriptor,
    WfpAction, WfpLayer, WfpPlan, WfpPlanInput, is_killswitch_display_name,
};
pub use resolve::{
    DiagnosticKind, StackAvailability, StackDiagnostic, StackResolution,
    congestion_note_diagnostic, resolve_stack,
};
pub use routes::{
    RoutePlan, broadcast_addr_v4, derive_gateway_v4, derive_gateway_v6, has_next_address_v4,
    has_next_address_v6, subtract_v4, subtract_v6,
};
pub use stack::{ParseNote, TunStack};
pub use system_gate::{frame_destination, is_global_unicast};
pub use system_nat::{NAT_FIRST_PORT, NAT_PORT_COUNT, NatError, NatSession, TcpNat};
pub use system_rewrite::{
    SystemRewriteError, TcpFrameView, build_tcp_rst, build_tcp_rst_v6, rewrite_tcp,
    rewrite_tcp_addresses_only, rewrite_tcp_addresses_only_v6, rewrite_tcp_v6, view_tcp_frame,
};
pub use tcp_session::{
    AdmissionOutcome, IssError, IssSource, PmtudOutcome, RandomIss, TCP_SESSION_CAP,
    TCP_SESSION_IDLE_HORIZON_NS, TcpSessionKey, TcpSessionRegistry, TcpSessionStats,
    TcpTerminationProfile, TcpTerminator, TimeSource,
};
// 12-17-i: `encode_reply_frame` — направление-агностик сериализатор
// OutSegment → IP-кадр (WG-нога `aeris-core::wg_leg` использует его
// для исходящей адресации; паритет C.7d1 — дом-грамматика).
pub use tcp_wire::{
    ParsedTcpFrame, ReplyTarget, TcpAddr, TcpWireFamily, encode_reply_frame, parse_tcp_frame,
};
pub use udp_reply::build_udp_reply_frame;
// D-71 срез 2: UDP-типы транспорта канонически живут в
// `aeris_rips::udp_transport` (срез 1 перенёс домен; transitional
// ре-экспорт `udp_flow` удалён — консюмеры импортируют rips-путь
// напрямую).
pub use udp_terminator::UdpTerminator;
#[cfg(windows)]
pub use wfp_bridge::{filter_spec, plan_specs, sublayer_spec};
#[cfg(windows)]
pub use wfp_runtime::WfpRuntimeSession;
#[cfg(windows)]
pub use wfp_runtime::{
    TeardownStep, WfpApplication, apply_wfp_plan, open_wfp_engine, resolve_app_id, resolve_app_ids,
    resolve_tun_if_index,
};
pub use wfp_session::WfpSessionOps;
