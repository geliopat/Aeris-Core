//! WFP runtime application (C.7d4c, d4c.2): the host probes and the
//! engine lifecycle driver that the runtime composition (d4c.3) uses
//! to bind the Kill Switch plan to the real host.
//!
//! # Shape (contract decision 4)
//!
//! - **Probes** resolve the external inputs of [`WfpPlanInput`] on the
//!   real host: the tunnel interface index (adapter-name enumeration
//!   after device start — the A8.3 gate shape) and the app identities
//!   (path → AppId through the boundary, engine-independent).
//! - **Lifecycle**: [`open_wfp_engine`] selects the session model from
//!   the plan (`persistent` rides [`WfpPlan::persistent`]);
//!   [`apply_wfp_plan`] runs the deterministic sequence transaction →
//!   sublayer → filters (plan order) → commit; any failure before the
//!   commit aborts the transaction on guard drop (fail-closed — an
//!   abandoned transaction never holds the BFE write lock).
//! - **Teardown discipline**: [`WfpApplication`] records the generated
//!   keys; the teardown order (filters → sublayer) is pure data
//!   ([`WfpApplication::teardown_sequence`], unit-testable without the
//!   driver) and the driver consumes it.
//!
//! Mode `off` is NOT applied here: the runtime composition decides
//! whether the plan rides the WFP phase at all (the plan stays data —
//! contract decision 4). This module is faithful to whatever plan it
//! receives.
//!
//! # Safety model
//!
//! This module is safe code (the domain crate keeps
//! `#![forbid(unsafe_code)]`); every raw Win32/Fwpm call is confined to
//! the `aeris-wfp` / `aeris-iphlpapi` boundaries (C.2a precedent).

use std::path::{Path, PathBuf};

use aeris_wfp::{Engine, Guid, WfpError};

use crate::killswitch::WfpPlan;
use crate::wfp_bridge::{plan_specs, sublayer_spec};
use crate::wfp_session::WfpSessionOps;

/// Resolve the interface index of the started adapter by its device
/// name (the host probe, contract decision 4). The enumeration shape
/// is the A8.3 gate precedent: the device-name spelling is checked
/// against BOTH name fields, so a FriendlyName fallback (the
/// aeris-iphlpapi shape rule) cannot hide the adapter.
///
/// `Ok(None)` — the name does not match any enumerated adapter (the
/// adapter was never started, or the enumeration race lost); the
/// enumeration failure itself surfaces as [`IphlpapiError`] — the
/// probe never conflates the two (fail-closed, D-35).
///
/// [`IphlpapiError`]: aeris_iphlpapi::IphlpapiError
pub fn resolve_tun_if_index(
    device_name: &str,
) -> Result<Option<u32>, aeris_iphlpapi::IphlpapiError> {
    let list = aeris_iphlpapi::adapters()?;
    Ok(list
        .iter()
        .find(|a| a.name == device_name || a.adapter_name.contains(device_name))
        .map(|a| a.if_index))
}

/// Resolve one executable path to its WFP AppId blob (the host probe,
/// contract decision 4; engine-independent — the boundary associated
/// function). The blob is the identity the plan's transport/exclusion
/// permits carry.
pub fn resolve_app_id(path: &Path) -> Result<Vec<u8>, WfpError> {
    Engine::get_app_id(path)
}

/// Resolve a list of executable paths (the exclusion apps of the plan
/// input — the independent TUN/DPI/core exclusion lists of TUN-02).
/// Fail-closed on the first unresolvable path (a partial exclusion set
/// would silently weaken the plan).
pub fn resolve_app_ids(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>, WfpError> {
    paths.iter().map(|path| resolve_app_id(path)).collect()
}

/// One teardown step of the recorded application (pure data — the
/// discipline is unit-testable without the driver, D-54).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownStep {
    /// Delete a filter by its recorded key.
    Filter(Guid),
    /// Delete the sublayer by its recorded key (always last — a
    /// filter references its sublayer).
    Sublayer(Guid),
}

/// The recorded WFP application: the generated keys the teardown
/// discipline consumes (contract decision 4: teardown — обратный
/// порядок: фильтры → сублейер).
#[derive(Clone, Debug)]
pub struct WfpApplication {
    /// The sublayer key (recorded at apply).
    pub sublayer_key: Guid,
    /// The filter keys in the plan's deterministic build order.
    pub filter_keys: Vec<Guid>,
}

impl WfpApplication {
    /// The number of applied filters (diagnostics).
    #[must_use]
    pub fn filter_count(&self) -> usize {
        self.filter_keys.len()
    }

    /// The teardown sequence as pure data: every filter key (in the
    /// recorded order), then the sublayer key last.
    #[must_use]
    pub fn teardown_sequence(&self) -> Vec<TeardownStep> {
        let mut steps: Vec<TeardownStep> = self
            .filter_keys
            .iter()
            .map(|key| TeardownStep::Filter(*key))
            .collect();
        steps.push(TeardownStep::Sublayer(self.sublayer_key));
        steps
    }

    /// Execute the teardown discipline through the engine (filters →
    /// sublayer). Fail-closed on the first failure with the typed
    /// boundary diagnostics; the caller decides whether to continue
    /// (the dynamic session's drop reclaims everything the engine
    /// created — the documented recovery path).
    pub fn teardown(self, engine: &Engine) -> Result<(), WfpError> {
        for step in self.teardown_sequence() {
            match step {
                TeardownStep::Filter(key) => engine.delete_filter(key)?,
                TeardownStep::Sublayer(key) => engine.delete_sublayer(key)?,
            }
        }
        Ok(())
    }
}

/// Open the engine session for the plan (contract decision 4:
/// `persistent = mode == Persistent` — the plan records the session
/// model, the driver stays faithful to it). Without admin rights the
/// open fails with the typed [`WfpError::EngineOpen`] diagnostic
/// (`E_ACCESSDENIED`) — fail-closed: the caller must NOT treat the
/// policy as activated.
pub fn open_wfp_engine(display_name: &str, plan: &WfpPlan) -> Result<Engine, WfpError> {
    Engine::open(display_name, plan.persistent)
}

/// Apply the plan through the engine lifecycle: transaction →
/// sublayer → filters (the plan's deterministic order) → commit.
///
/// Any failure before the commit drops the transaction guard, which
/// aborts the transaction (fail-closed — an abandoned transaction
/// never holds the BFE write lock); the typed boundary diagnostics
/// surface unchanged. On success the recorded keys ride
/// [`WfpApplication`] for the teardown discipline.
pub fn apply_wfp_plan(engine: &Engine, plan: &WfpPlan) -> Result<WfpApplication, WfpError> {
    let txn = engine.begin_transaction()?;
    let sublayer_key = engine.add_sublayer(&sublayer_spec(&plan.sublayer))?;
    let (_sublayer, filter_specs) = plan_specs(plan, sublayer_key);
    let mut filter_keys = Vec::with_capacity(filter_specs.len());
    for spec in &filter_specs {
        let receipt = engine.add_filter(spec)?;
        filter_keys.push(receipt.key);
    }
    txn.commit()?;
    Ok(WfpApplication {
        sublayer_key,
        filter_keys,
    })
}

/// The real [`WfpSessionOps`] driver (C.7d4c.3a): owns the engine
/// session and the recorded application between apply and teardown —
/// the composition seam of the upper layer (`tun_session`), faithful
/// to the lifecycle discipline of this module.
///
/// State machine (fail-closed):
/// - `apply` on a live session → deterministic error (a double apply
///   would leak the first plan's objects);
/// - `teardown` with nothing recorded → `Ok` (idempotent — the
///   `close()` precedent of `WintunTunDevice`);
/// - a failed `teardown` leaves the engine to drop: the dynamic
///   session's reclaim is the documented recovery path (the
///   [`WfpApplication::teardown`] doc).
pub struct WfpRuntimeSession {
    /// The WFP session display name (the caller — the CLI/service
    /// wiring — supplies it; the composition does not know it).
    display_name: String,
    /// The live engine session (present between apply and teardown).
    engine: Option<Engine>,
    /// The recorded application (the teardown keys ride it).
    app: Option<WfpApplication>,
}

impl WfpRuntimeSession {
    /// The empty session: nothing applied, nothing to tear down.
    pub fn new(display_name: &str) -> Self {
        Self {
            display_name: display_name.to_string(),
            engine: None,
            app: None,
        }
    }
}

impl WfpSessionOps for WfpRuntimeSession {
    fn apply_wfp(&mut self, plan: &WfpPlan) -> Result<(), String> {
        if self.engine.is_some() {
            return Err("the wfp session is already applied".to_string());
        }
        // The session model rides the plan (contract decision 4:
        // persistent = plan.persistent); the transaction discipline of
        // apply_wfp_plan aborts on any failure before the commit — the
        // engine drops with the session unheld.
        let engine = open_wfp_engine(&self.display_name, plan).map_err(|e| e.to_string())?;
        let app = apply_wfp_plan(&engine, plan).map_err(|e| e.to_string())?;
        self.engine = Some(engine);
        self.app = Some(app);
        Ok(())
    }

    fn teardown_wfp(&mut self) -> Result<(), String> {
        // Idempotent: nothing recorded → nothing to tear down. The
        // recorded application consumes the engine (filters →
        // sublayer — the module's teardown discipline); a failure
        // leaves both to drop (the documented recovery path above).
        let (Some(engine), Some(app)) = (self.engine.take(), self.app.take()) else {
            return Ok(());
        };
        app.teardown(&engine).map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The enumeration probe resolves a REAL adapter by its exact
    /// name (read-only — no admin rights needed; the aeris-iphlpapi
    /// enumeration precedent runs ungated on the dev host). Every
    /// enumerated adapter must resolve to its own index; a name that
    /// matches nothing resolves to `Ok(None)` (the probe never
    /// conflates the two outcomes).
    #[test]
    fn if_index_probe_matches_enumerated_adapters() {
        let list = aeris_iphlpapi::adapters().expect("GetAdaptersAddresses must succeed");
        for adapter in &list {
            let resolved =
                resolve_tun_if_index(&adapter.name).expect("enumeration already succeeded");
            assert_eq!(
                resolved,
                Some(adapter.if_index),
                "the exact name must resolve to the adapter's own index"
            );
        }
        // A name no adapter carries resolves to None (the started-
        // adapter probe's miss shape — never an error).
        let missing = resolve_tun_if_index("AerisNoSuchAdapter9f3k1").expect("read-only probe");
        assert_eq!(missing, None, "an unmatched name resolves to None");
    }

    /// The app-id probe rejects an empty path BEFORE any DLL call
    /// (the boundary validation precedes the Fwpm call — deterministic
    /// on any host, no admin rights involved).
    #[test]
    fn app_id_probe_rejects_empty_path_before_ffi() {
        let err = resolve_app_id(Path::new("")).expect_err("empty path must fail validation");
        assert!(
            matches!(err, WfpError::InvalidPath(_)),
            "unexpected diagnostic: {err}"
        );
        // The batch shape fails closed on the first bad path (the
        // partial exclusion set never reaches the plan).
        let batch = resolve_app_ids(&[PathBuf::new()]);
        assert!(batch.is_err(), "the batch must fail closed");
    }

    /// The teardown discipline is pure data: every filter key first
    /// (in the recorded order), the sublayer key LAST (a filter
    /// references its sublayer). Testable without the driver/engine
    /// (D-54 — the ordering assertion needs no elevation).
    #[test]
    fn teardown_sequence_is_filters_then_sublayer() {
        let sublayer = Guid::random().expect("UuidCreate");
        let filters: Vec<Guid> = (0..3)
            .map(|_| Guid::random().expect("UuidCreate"))
            .collect();
        let app = WfpApplication {
            sublayer_key: sublayer,
            filter_keys: filters.clone(),
        };
        assert_eq!(app.filter_count(), 3);
        assert_eq!(
            app.teardown_sequence(),
            vec![
                TeardownStep::Filter(filters[0]),
                TeardownStep::Filter(filters[1]),
                TeardownStep::Filter(filters[2]),
                TeardownStep::Sublayer(sublayer),
            ],
            "filters in the recorded order, the sublayer last"
        );
        // The empty application still tears its sublayer down (the
        // off-mode shape: zero filters, one sublayer).
        let empty = WfpApplication {
            sublayer_key: sublayer,
            filter_keys: vec![],
        };
        assert_eq!(
            empty.teardown_sequence(),
            vec![TeardownStep::Sublayer(sublayer)]
        );
    }

    /// The composition driver's empty-state discipline: teardown with
    /// nothing recorded is `Ok` and touches no driver (idempotent —
    /// the `close()` precedent; testable without elevation).
    #[test]
    fn session_teardown_without_apply_is_idempotent() {
        let mut session = WfpRuntimeSession::new("aeris-session-test");
        assert!(
            session.teardown_wfp().is_ok(),
            "teardown on the empty session succeeds"
        );
        // Twice — still clean (idempotent, not a double-free shape).
        assert!(
            session.teardown_wfp().is_ok(),
            "the repeated teardown stays clean"
        );
    }
}
