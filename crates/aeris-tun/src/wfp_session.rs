//! The WFP session seam of the runtime composition (C.7d4c.3a).
//!
//! The composition lives in the upper-layer crate (aeris-core
//! `tun_session`) and
//! must stay platform-neutral, while the real driver rides the
//! windows-only `wfp_runtime` module (the engine lifecycle). This
//! neutral module carries the seam TRAIT so both sides meet without a
//! dependency inversion: the trait speaks only [`WfpPlan`] (data,
//! killswitch module) and the house driver-seam error grammar
//! (`Result<(), String>` — parallel to [`InterfaceOps`]); the typed
//! phase diagnostics ride the composition report, never the boundary
//! errors (D-35).
//!
//! [`InterfaceOps`]: crate::iface_config::InterfaceOps

use crate::killswitch::WfpPlan;

/// The firewall phase of the runtime composition, as an injectable
/// seam (D-54): the composition drives apply/teardown through this
/// trait; the real driver (`WfpRuntimeSession`, windows — `wfp_runtime`
/// module) implements it over the engine lifecycle, the tests inject
/// recorders without elevation.
pub trait WfpSessionOps {
    /// Apply the firewall plan (fail-closed: an error aborts the
    /// composition and rolls the interface phase back — the guard
    /// discipline of `tun_session`).
    fn apply_wfp(&mut self, plan: &WfpPlan) -> Result<(), String>;

    /// Tear down the applied plan (best-effort inside the flush: an
    /// error is recorded and the flush continues — the killswitch
    /// teardown failure must not hide the interface rollback;
    /// idempotent: nothing recorded means nothing to tear down — the
    /// `close()` precedent of `WintunTunDevice`).
    fn teardown_wfp(&mut self) -> Result<(), String>;
}
