//! 12-4 — `killswitch_startup`: the production driver of the Kill
//! Switch startup sequence (the `network_recovery::WfpStartupOps`
//! seam mapped onto the real host surfaces).
//!
//! # Shape
//!
//! 1. **the pure teardown plan** ([`orphan_teardown_plan`]): the
//!    enumeration records (the slice-12-4 `aeris-wfp` surface) mapped
//!    onto the deletion order — the Kill Switch display-name
//!    namespace ([`is_killswitch_display_name`]: the sublayer by its
//!    exact name, the filters by the `"Aeris: "` prefix), filters
//!    first, sublayers last (a filter references its sublayer — the
//!    [`WfpApplication::teardown_sequence`] discipline). Pure data,
//!    deterministic — unit-testable without WFP (D-54).
//! 2. **the driver** ([`WfpStartupDriver`]): owns the engine session +
//!    the recorded application between the sequence steps (the
//!    `WfpRuntimeSession` fail-closed state-machine precedent: a
//!    double open / a double apply are deterministic errors). A failed
//!    cleanup fails closed (the boundary diagnostic rides; the plan is
//!    NEVER applied over uncleaned orphans); the executor's retry
//!    re-enumerates, which makes the retry idempotent (already
//!    deleted objects are simply gone).
//!
//! # Lifetime ownership (honest boundary)
//!
//! The caller owns the driver's lifetime: the engine session lives as
//! long as the driver. A DYNAMIC session's drop tears every object it
//! created down (the reclaim semantics) — the caller must hold the
//! driver while the policy rides. A PERSISTENT session's objects
//! survive the drop BY DESIGN (the `persistent` mode semantics) — the
//! next startup reaps them through this same cleanup (the STATUS:3746
//! перезапуск-переприменение дисциплина). The session-lifetime policy
//! teardown stays with the runtime composition (`WfpRuntimeSession` —
//! C.7d4c); this module covers the startup frame ONLY.
//!
//! # Safety model
//!
//! This module is safe code; every raw Fwpm call stays confined to the
//! `aeris-wfp` boundary (the C.2a precedent — the driver composes the
//! boundary's typed surface only, no FFI of its own).

use aeris_tun::{WfpApplication, WfpPlan, apply_wfp_plan, is_killswitch_display_name};
use aeris_wfp::{Engine, FilterRecord, Guid, SublayerRecord};

use crate::network_recovery::WfpStartupOps;

/// The orphan teardown plan (pure data — the deletion order the
/// startup cleanup consumes; unit-testable without WFP, D-54).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrphanTeardownPlan {
    /// The filter keys to delete (filters FIRST — a sublayer with
    /// filters on it cannot be deleted before they are gone).
    pub filter_keys: Vec<Guid>,
    /// The sublayer keys to delete (always LAST).
    pub sublayer_keys: Vec<Guid>,
}

/// Compute the orphan teardown plan from the enumeration records
/// (pure, deterministic). The scan scope is the Kill Switch display
/// name namespace ([`is_killswitch_display_name`]): foreign WFP
/// objects (Windows Firewall per-app rules, third parties, other
/// Aeris subsystem namespaces) never carry the namespace and stay
/// untouched. The deletion order: every matching filter key first
/// (the enumeration order), then every matching sublayer key — the
/// [`WfpApplication::teardown_sequence`] discipline.
#[must_use]
pub fn orphan_teardown_plan(
    filters: &[FilterRecord],
    sublayers: &[SublayerRecord],
) -> OrphanTeardownPlan {
    let mut plan = OrphanTeardownPlan::default();
    for record in filters {
        if is_killswitch_display_name(&record.display_name) {
            plan.filter_keys.push(record.key);
        }
    }
    for record in sublayers {
        if is_killswitch_display_name(&record.display_name) {
            plan.sublayer_keys.push(record.key);
        }
    }
    plan
}

/// The production startup driver: owns the engine session and the
/// recorded application between the sequence steps (the
/// `WfpRuntimeSession` discipline — fail-closed state machine, the
/// composition seam of the upper layer carries the phase, не данные).
pub struct WfpStartupDriver {
    /// The WFP session display name (the caller — the service/CLI
    /// wiring — supplies it; the composition does not know it — the
    /// `WfpRuntimeSession` precedent).
    display_name: String,
    /// The Kill Switch plan the apply step rides (pure data — the
    /// builder produced it; the driver stays faithful to it).
    plan: WfpPlan,
    /// The live engine session (present between open and the driver
    /// drop — the lifetime ownership doc above).
    engine: Option<Engine>,
    /// The recorded application (the double-apply guard; the
    /// startup frame has NO teardown step — the reaping discipline
    /// lives in the cleanup of the NEXT startup).
    app: Option<WfpApplication>,
}

impl WfpStartupDriver {
    /// Construct the driver for the session display name + plan.
    /// Touches no WFP surface (the session opens through the sequence
    /// step).
    #[must_use]
    pub fn new(display_name: &str, plan: WfpPlan) -> Self {
        Self {
            display_name: display_name.to_owned(),
            plan,
            engine: None,
            app: None,
        }
    }
}

impl WfpStartupOps for WfpStartupDriver {
    fn open_wfp_session(&mut self, persistent: bool) -> Result<(), String> {
        if self.engine.is_some() {
            return Err("the wfp startup session is already open".to_string());
        }
        // The session model rides the SEQUENCE step (the executor
        // decides persistent vs dynamic from the mode), NOT the plan
        // flag — the driver stays faithful to the caller (the
        // `open_wfp_engine` discipline reads `plan.persistent`; here
        // the sequence owns the decision and the two agree by
        // construction: both derive from the same mode).
        let engine = Engine::open(&self.display_name, persistent).map_err(|err| err.to_string())?;
        self.engine = Some(engine);
        Ok(())
    }

    fn cleanup_orphan_filters(&mut self) -> Result<usize, String> {
        let engine = self
            .engine
            .as_ref()
            .ok_or("the wfp startup session is not open")?;
        // Enumeration failures are typed boundary diagnostics —
        // fail-closed (the executor retries within the budget; the
        // retry re-enumerates, so the cleanup is idempotent).
        let filters = engine.enumerate_filters().map_err(|err| err.to_string())?;
        let sublayers = engine
            .enumerate_sublayers()
            .map_err(|err| err.to_string())?;
        let plan = orphan_teardown_plan(&filters, &sublayers);
        let mut removed = 0usize;
        // Filters first, sublayers last (a filter references its
        // sublayer — the teardown_sequence discipline). A deletion
        // failure fails closed with the boundary diagnostic: the
        // objects already deleted are gone for the retry's
        // re-enumeration; the remaining ones stay for it.
        for key in &plan.filter_keys {
            engine.delete_filter(*key).map_err(|err| err.to_string())?;
            removed += 1;
        }
        for key in &plan.sublayer_keys {
            engine
                .delete_sublayer(*key)
                .map_err(|err| err.to_string())?;
            removed += 1;
        }
        Ok(removed)
    }

    fn apply_kill_switch_plan(&mut self) -> Result<(), String> {
        if self.app.is_some() {
            return Err("the wfp plan is already applied".to_string());
        }
        let engine = self
            .engine
            .as_ref()
            .ok_or("the wfp startup session is not open")?;
        // The apply discipline (transaction → sublayer → filters →
        // commit; an abandoned transaction aborts on guard drop) is
        // the `apply_wfp_plan` surface — live-verified by the
        // `AERIS_WFP_LIVE` gates; the driver adds the session/state
        // glue only.
        let app = apply_wfp_plan(engine, &self.plan).map_err(|err| err.to_string())?;
        self.app = Some(app);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_tun::{KillSwitchMode, WfpPlanInput};

    fn filter_record(name: &str) -> FilterRecord {
        FilterRecord {
            key: Guid::random().expect("UuidCreate"),
            id: 0,
            display_name: name.to_owned(),
            layer_key: Guid::random().expect("UuidCreate"),
            sublayer_key: Guid::random().expect("UuidCreate"),
            action_type: 0x1001,
            flags: 0,
        }
    }

    fn sublayer_record(name: &str) -> SublayerRecord {
        SublayerRecord {
            key: Guid::random().expect("UuidCreate"),
            display_name: name.to_owned(),
            weight: u16::MAX,
            flags: 0,
        }
    }

    // ===== (1) чистый план удаления — скоуп и порядок =====

    #[test]
    fn the_teardown_plan_scopes_to_the_killswitch_namespace() {
        // Foreign objects (Windows Firewall, third parties, other
        // Aeris namespaces) NEVER enter the plan — the cleanup must
        // not touch them (the host carries real MPSSVC objects).
        let filters = vec![
            filter_record("Aeris: block default outbound v4"),
            filter_record("Windows Defender Firewall rule"),
            filter_record("AerisProbe"),
        ];
        let sublayers = vec![
            sublayer_record("Aeris Kill Switch"),
            sublayer_record("Some Third-Party Sublayer"),
        ];
        let expected_filter = filters[0].key;
        let expected_sublayer = sublayers[0].key;

        let plan = orphan_teardown_plan(&filters, &sublayers);
        // Filters first (the namespace ones only), sublayer last.
        assert_eq!(plan.filter_keys, vec![expected_filter]);
        assert_eq!(plan.sublayer_keys, vec![expected_sublayer]);
    }

    #[test]
    fn an_empty_enumeration_yields_an_empty_plan() {
        let plan = orphan_teardown_plan(&[], &[]);
        assert_eq!(plan, OrphanTeardownPlan::default());
        assert!(plan.filter_keys.is_empty());
        assert!(plan.sublayer_keys.is_empty());
    }

    #[test]
    fn the_plan_keeps_the_enumeration_order() {
        // Deterministic order: the enumeration order rides unchanged
        // (the same host state composes the same deletion plan).
        let filters = vec![
            filter_record("Aeris: protect transport v4"),
            filter_record("Aeris: block dns leak 53 v4"),
        ];
        let expected: Vec<Guid> = filters.iter().map(|f| f.key).collect();
        let plan = orphan_teardown_plan(&filters, &[]);
        assert_eq!(plan.filter_keys, expected);
    }

    // ===== (2) отказные пути драйвера БЕЗ сессии (без WFP-вызовов) =====

    #[test]
    fn the_driver_refuses_steps_without_a_session() {
        // The refusal paths touch NO WFP surface — deterministic on
        // any host, no elevation involved.
        let plan = WfpPlan::build(&WfpPlanInput {
            mode: KillSwitchMode::Persistent,
            tun_if_index: 1,
            has_v6: false,
            transport_app_id: &[0xA1; 8],
            excluded_app_ids: &[],
            strict_wfp: false,
        });
        let mut driver = WfpStartupDriver::new("AerisStartupUnitProbe", plan);
        let err = driver
            .cleanup_orphan_filters()
            .expect_err("cleanup without a session refuses");
        assert!(err.contains("session"), "the diagnostic rides: {err}");
        let err = driver
            .apply_kill_switch_plan()
            .expect_err("apply without a session refuses");
        assert!(err.contains("session"), "the diagnostic rides: {err}");
    }
}
