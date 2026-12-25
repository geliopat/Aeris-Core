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
mod error;
mod killswitch;
mod resolve;
mod routes;
mod stack;
#[cfg(windows)]
mod wfp_bridge;

pub use config::{
    IpCidr, Ipv4Cidr, Ipv6Cidr, RawTunConfig, TunBuildOptions, TunConfig, TunWiring, UnsignedRange,
};
pub use congestion::{CongestionAlgorithm, CongestionParseNote};
pub use error::TunError;
pub use killswitch::{
    Condition, ConditionField, ConditionValue, FilterDescriptor, KillSwitchMode,
    KillSwitchParseNote, MatchType, SublayerDescriptor, WfpAction, WfpLayer, WfpPlan, WfpPlanInput,
};
pub use resolve::{
    DiagnosticKind, StackAvailability, StackDiagnostic, StackResolution,
    congestion_note_diagnostic, resolve_stack,
};
pub use routes::{RoutePlan, derive_gateway_v4, derive_gateway_v6, subtract_v4, subtract_v6};
pub use stack::{ParseNote, TunStack};
#[cfg(windows)]
pub use wfp_bridge::{filter_spec, plan_specs, sublayer_spec};
