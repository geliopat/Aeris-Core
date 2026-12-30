//! Stage 12 (slice 12-1a) — the runtime status seam for `status.get`.
//!
//! The server reports the lifecycle states of the real modules through an
//! injected [`RuntimeStatus`] source owned by the host process (the
//! standalone core or the hosted service). Without a source the status
//! keeps its honest skeleton behaviour: every module reports
//! `"unavailable"` (contract §8 — real modules report honest
//! `ModuleUnavailable` until their roadmap stages land).
//!
//! The seam is deliberately value-free: it carries lifecycle states only,
//! never configuration values, subscription URLs, or keys, so the
//! redaction rules (contract §5.2) hold structurally — there is nothing
//! sensitive to redact.

/// One module's runtime state in the `status.get` shape (the wire form
/// is the lowercase string; `None` on the host side maps to the honest
/// `"unavailable"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuntimeModuleState {
    /// The module is not installed / not wired yet (the skeleton class).
    #[default]
    Unavailable,
    /// The start operation is in flight.
    Starting,
    /// The module runs (its resources are held).
    Running,
    /// The stop operation is in flight.
    Stopping,
    /// The module stopped (the idempotent post-stop state).
    Stopped,
    /// The last operation failed (restart from this state is allowed).
    Failed,
}

impl RuntimeModuleState {
    /// The wire name (contract §8 `status.get` module states).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// The per-module snapshot handed to `status.get` (`Unavailable` marks a
/// module the host does not own — the honest skeleton answer).
#[derive(Clone, Copy, Debug, Default)]
pub struct RuntimeModules {
    /// The VPN lifecycle state.
    pub vpn: RuntimeModuleState,
    /// The transport lifecycle state.
    pub transport: RuntimeModuleState,
    /// The DNS lifecycle state.
    pub dns: RuntimeModuleState,
    /// The DPI lifecycle state.
    pub dpi: RuntimeModuleState,
    /// The TUN lifecycle state.
    pub tun: RuntimeModuleState,
}

/// One WG leg's transport state in the `wg.status` shape (slice
/// 12-17-iii; the wire form is the lowercase string).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WgTransportState {
    /// The session is performing/awaiting the handshake.
    #[default]
    Handshaking,
    /// The latest handshake succeeded (data flows).
    Established,
    /// The last handshake/transport operation failed.
    Failed,
}

impl WgTransportState {
    /// The wire name (`wg.status` transport states).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Handshaking => "handshaking",
            Self::Established => "established",
            Self::Failed => "failed",
        }
    }
}

/// One WG leg's status snapshot handed to `wg.status` (slice 12-17-iii).
/// Value-free by construction: addressing/declaration/counters only —
/// NEVER keys (the redaction discipline holds structurally, contract
/// §5.2 / WG-SEC-1): there is nothing sensitive to redact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgLegInfo {
    /// The leg's proxy name (the `dialer` routing name).
    pub name: String,
    /// The leg's local (virtual) IPv4 address (dotted quad).
    pub local_ipv4: String,
    /// The declared allowed-ips (CIDR strings; the declaration slice
    /// 12-17-ii).
    pub allowed_ips: Vec<String>,
    /// The transport (handshake) state.
    pub transport: WgTransportState,
    /// The peer endpoint (`ip:port`); `None` — not pinned yet.
    pub endpoint: Option<String>,
    /// Outbound IP frames sent through the session.
    pub tx_frames: u64,
    /// Inbound IP frames received from the session.
    pub rx_frames: u64,
}

/// The runtime status source, owned by the host process. Implementations
/// must be non-blocking (a slow source stalls the dispatch worker) and
/// value-free (lifecycle states only — the redaction discipline).
pub trait RuntimeStatus: Send + Sync + 'static {
    /// The current per-module snapshot (one atomic read on the host side).
    fn modules(&self) -> RuntimeModules;

    /// Whether the runtime loops are owned by a hosted service
    /// (`status.get` `service.hosted`; the service slice lands with 12-3).
    fn service_hosted(&self) -> bool {
        false
    }

    /// The current WG legs snapshot (`wg.status`, slice 12-17-iii). The
    /// default is the honest skeleton answer: no legs wired yet (the
    /// live wiring lands with 12-17-iv) — the method reports an empty
    /// list, never a fabricated state.
    fn wg_legs(&self) -> Vec<WgLegInfo> {
        Vec::new()
    }
}
