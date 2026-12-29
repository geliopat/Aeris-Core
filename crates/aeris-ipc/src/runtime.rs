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
}
