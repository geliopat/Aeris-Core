//! C.7d4c.3a — `tun_session`: the runtime composition of the elevated
//! session (d4c.3 journal, decisions 5-6).
//!
//! # Shape
//!
//! The composition binds the three d4c layers into one lifecycle —
//! the elevated runtime the CLI/service wiring (d4c.3c) drives:
//!
//! 1. **(a) interface configuration** — [`apply_interface_config`]
//!    over the injected [`InterfaceOps`] seam, through the d4c.1
//!    retry grammar (the constants are the defaults; the scheduler is
//!    injected — tests pass a no-op, production the thread sleep).
//! 2. **(б) firewall application** — when the composition inputs
//!    carry the Kill Switch phase (ops + plan BOTH present):
//!    [`WfpSessionOps::apply_wfp`]. Mode `off` / inputs absent → the
//!    phase is skipped (contract decision 4: the composition decides
//!    whether the plan rides the WFP phase at all — the plan stays
//!    data). A mismatched pair (ops without plan or vice versa) is an
//!    input error: the report fails BEFORE anything runs (fail-closed).
//! 3. **(в) the d4a loop** — the caller's closure (the `tun_runtime`
//!    discipline stays untouched — the d4c.3 decision: `run()` НЕ
//!    менять; the composition wraps it, never modifies it).
//! 4. **(г) flush** — WFP teardown → interface reversal
//!    ([`teardown_interface_config`], routes/addresses in reverse),
//!    best-effort per step: an error is recorded and the flush
//!    continues — the killswitch teardown failure must not hide the
//!    interface rollback (FACT D7-2: the interface stays alive until
//!    the device value drops, so both steps are valid after the loop).
//!
//! # Failure discipline
//!
//! - Phase (a) fails → the composition rolls back EXACTLY the applied
//!   prefix through [`teardown_interface_config_prefix`] (AUD-T1-01:
//!   the apply is phase-sequential, so an exhaustion AFTER applied
//!   entries leaves them applied until the caller rolls back — the
//!   drivers never silently roll back, the composition owns the
//!   discipline, C.7d4c decision 5). The firewall phase and the loop
//!   never run; the rollback outcome rides the report (`iface_teardown`
//!   — the same field the flush records: a partial rollback IS an
//!   interface reversal).
//! - Phase (б) fails → the interface phase rolls back through the
//!   drain guard, the loop never runs (fail-closed — a half-composed
//!   session never carries traffic; AGENTS.md §2: no Kill Switch
//!   bypass).
//! - The loop panics → the drain guard still runs during the unwind:
//!   the firewall filters never leak past a dead session (AGENTS.md
//!   §2); the report diagnostics of the panicking frame are lost with
//!   it (documented minimal form — the SIDE-EFFECT discipline is
//!   intact, the Transaction-guard precedent of `aeris-wfp`).
//!
//! # Safety model
//!
//! Safe code only; every privileged call lives behind the injected
//! seams (the real drivers ride `aeris-tun`: `IphlpapiInterfaceOps` /
//! `WfpRuntimeSession`, C.2a precedent). No new graph dependencies —
//! the `aeris-tun` / `aeris-iphlpapi` edges predate this module.

use std::time::Duration;

use aeris_tun::{
    INTERFACE_CONFIG_RETRY_ATTEMPTS, INTERFACE_CONFIG_RETRY_DELAY, InterfaceConfigPlan,
    InterfaceOps, WfpPlan, WfpSessionOps, apply_interface_config, teardown_interface_config,
    teardown_interface_config_prefix,
};

/// The outcome of one composition phase (the typed diagnostics
/// grammar of the d4c.3 journal: the outcome carries the decision
/// value, the boundary texts ride the report as diagnostics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PhaseOutcome {
    /// The phase did not run (mode off, inputs absent, or the
    /// composition never reached it).
    #[default]
    Skipped,
    /// The phase ran and succeeded.
    Ok,
    /// The phase ran and failed (the error text rides the report).
    Failed,
}

/// The composition report: the typed outcome of every phase plus the
/// boundary error texts. Every field is set explicitly on every exit
/// path of [`compose_session`] — the default marks the phases the
/// composition never reached.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionReport {
    /// Phase (a): the interface configuration apply outcome.
    pub iface_apply: PhaseOutcome,
    /// Phase (a) error text (when `Failed`).
    pub iface_apply_error: Option<String>,
    /// Phase (б): the firewall apply outcome (`Skipped` — mode off /
    /// inputs absent).
    pub firewall_apply: PhaseOutcome,
    /// Phase (б) error text (when `Failed`).
    pub firewall_apply_error: Option<String>,
    /// Whether phase (в) (the loop closure) ran to completion.
    pub loop_ran: bool,
    /// Phase (г): the firewall teardown outcome (`Skipped` — nothing
    /// was applied).
    pub firewall_teardown: PhaseOutcome,
    /// Phase (г) firewall teardown error text (when `Failed`).
    pub firewall_teardown_error: Option<String>,
    /// Phase (г): the interface reversal outcome — OR the partial
    /// rollback of a failed phase (a) (AUD-T1-01: the same field,
    /// the same reversal discipline over the applied prefix).
    pub iface_teardown: PhaseOutcome,
    /// Phase (г) interface reversal error text (when `Failed`).
    pub iface_teardown_error: Option<String>,
}

impl SessionReport {
    /// The session succeeded: every executed phase ended `Ok`, the
    /// loop ran, and the flush left nothing failed behind.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.iface_apply == PhaseOutcome::Ok
            && self.loop_ran
            && self.firewall_apply != PhaseOutcome::Failed
            && self.firewall_teardown != PhaseOutcome::Failed
            && self.iface_teardown == PhaseOutcome::Ok
    }
}

/// The composition entry point: phases (a) → (б) → (в) → (г) in the
/// contract order, every driver injected (D-54).
///
/// # Arguments
///
/// - `iface_ops` / `iface_plan` — the phase (a) inputs (the retry
///   grammar rides the d4c.1 constants; the scheduler is injected).
/// - `wfp_ops` / `wfp_plan` — the phase (б) inputs; BOTH present →
///   the firewall phase runs; BOTH absent → skipped (mode off). A
///   mismatch fails the report before anything runs (fail-closed).
/// - `scheduler` — the retry delay sink (the production wiring passes
///   the thread sleep; the tests a no-op).
/// - `run_loop` — phase (в): the caller's loop closure (the d4a
///   discipline stays inside it; the composition never modifies it).
#[must_use]
pub fn compose_session<O, W, S>(
    iface_ops: &mut O,
    iface_plan: &InterfaceConfigPlan,
    wfp_ops: Option<&mut W>,
    wfp_plan: Option<&WfpPlan>,
    scheduler: &mut S,
    run_loop: impl FnOnce(),
) -> SessionReport
where
    O: InterfaceOps,
    W: WfpSessionOps + ?Sized,
    S: FnMut(Duration),
{
    let mut report = SessionReport::default();
    let mut outcomes = DrainOutcomes::default();

    // Input validation: the firewall inputs pair up or neither runs.
    match (wfp_ops.is_some(), wfp_plan.is_some()) {
        (true, true) | (false, false) => {}
        _ => {
            report.firewall_apply = PhaseOutcome::Failed;
            report.firewall_apply_error =
                Some("the firewall inputs must pair up (ops + plan)".to_string());
            return report;
        }
    }

    // Phase (a): the interface configuration (the retry grammar).
    match apply_interface_config(
        iface_ops,
        iface_plan,
        INTERFACE_CONFIG_RETRY_ATTEMPTS,
        INTERFACE_CONFIG_RETRY_DELAY,
        scheduler,
    ) {
        Ok(()) => report.iface_apply = PhaseOutcome::Ok,
        Err(failure) => {
            report.iface_apply = PhaseOutcome::Failed;
            report.iface_apply_error = Some(failure.error.to_string());
            // AUD-T1-01: partial rollback of the APPLIED prefix — the
            // apply is phase-sequential, so an exhaustion after
            // applied entries leaves them applied until the caller
            // rolls back (decision 5: the composition owns the
            // discipline). A whole-plan teardown is NOT the tool: the
            // driver deletes are not idempotent (a never-added route
            // delete would abort the rollback), so the prefix targets
            // exactly what the apply reached.
            match teardown_interface_config_prefix(
                iface_ops,
                iface_plan,
                failure.progress,
                INTERFACE_CONFIG_RETRY_ATTEMPTS,
                INTERFACE_CONFIG_RETRY_DELAY,
                scheduler,
            ) {
                Ok(()) => report.iface_teardown = PhaseOutcome::Ok,
                Err(err) => {
                    report.iface_teardown = PhaseOutcome::Failed;
                    report.iface_teardown_error = Some(err.to_string());
                }
            }
            return report;
        }
    }

    // Arm the drain guard BEFORE phase (б): a firewall failure (the
    // rollback path) or a loop panic still reverses the interface
    // phase — the guard is the only drain discipline (no silent
    // rollback in the drivers, decision 5).
    let mut guard = DrainGuard {
        iface_ops,
        iface_plan,
        iface_applied: true,
        wfp_ops,
        wfp_applied: false,
        scheduler,
        outcomes: &mut outcomes,
    };

    // Phase (б): the firewall application (when the plan carries it —
    // the pairing validation ran above).
    if let Some(plan) = wfp_plan {
        guard.apply_firewall(plan);
    }

    // Phase (в) runs under the guard; phase (г) rides its drop.
    if guard.outcomes.firewall_apply != PhaseOutcome::Failed {
        run_loop();
        report.loop_ran = true;
    }
    drop(guard);

    // The flush outcomes merge into the report (the guard recorded
    // them through the shared sink; a loop panic unwinds past this
    // point — the documented minimal form above).
    report.firewall_apply = outcomes.firewall_apply;
    report.firewall_apply_error = outcomes.firewall_apply_error;
    report.firewall_teardown = outcomes.firewall_teardown;
    report.firewall_teardown_error = outcomes.firewall_teardown_error;
    report.iface_teardown = outcomes.iface_teardown;
    report.iface_teardown_error = outcomes.iface_teardown_error;
    report
}

/// The flush outcomes the drain guard records (a separate sink so the
/// guard can write them while the composition keeps ownership of the
/// report).
#[derive(Default)]
struct DrainOutcomes {
    firewall_apply: PhaseOutcome,
    firewall_apply_error: Option<String>,
    firewall_teardown: PhaseOutcome,
    firewall_teardown_error: Option<String>,
    iface_teardown: PhaseOutcome,
    iface_teardown_error: Option<String>,
}

/// The drain guard (C.7d4c.3a): runs the flush on drop — the WFP
/// teardown first (the policy releases before the interface state),
/// then the interface reversal. Best-effort per step: an error is
/// recorded, the flush continues. The guard is the panic-safe drain:
/// a loop panic unwinds through it and the killswitch filters never
/// leak past a dead session (AGENTS.md §2).
///
/// Panic-in-drop caveat (documented, Transaction-guard precedent):
/// every seam call returns `Result` — a seam that panics DURING an
/// unwind would abort the process. The driver contracts (the house
/// seam grammar) promise no panics.
struct DrainGuard<'a, O, W, S>
where
    O: InterfaceOps,
    W: WfpSessionOps + ?Sized,
    S: FnMut(Duration),
{
    iface_ops: &'a mut O,
    iface_plan: &'a InterfaceConfigPlan,
    /// Whether phase (a) succeeded (the rollback rides it).
    iface_applied: bool,
    wfp_ops: Option<&'a mut W>,
    /// Whether phase (б) succeeded (the teardown rides it).
    wfp_applied: bool,
    scheduler: &'a mut S,
    outcomes: &'a mut DrainOutcomes,
}

impl<O, W, S> DrainGuard<'_, O, W, S>
where
    O: InterfaceOps,
    W: WfpSessionOps + ?Sized,
    S: FnMut(Duration),
{
    /// Phase (б): apply the firewall plan through the seam; the
    /// outcome rides the shared sink (the composition reads it after
    /// the flush).
    fn apply_firewall(&mut self, plan: &WfpPlan) {
        let ops = match self.wfp_ops.as_deref_mut() {
            Some(ops) => ops,
            None => {
                // Unreachable: the pairing validation ran first.
                self.outcomes.firewall_apply = PhaseOutcome::Failed;
                self.outcomes.firewall_apply_error =
                    Some("the firewall ops are absent".to_string());
                return;
            }
        };
        match ops.apply_wfp(plan) {
            Ok(()) => {
                self.wfp_applied = true;
                self.outcomes.firewall_apply = PhaseOutcome::Ok;
            }
            Err(err) => {
                self.outcomes.firewall_apply = PhaseOutcome::Failed;
                self.outcomes.firewall_apply_error = Some(err);
            }
        }
    }
}

impl<O, W, S> Drop for DrainGuard<'_, O, W, S>
where
    O: InterfaceOps,
    W: WfpSessionOps + ?Sized,
    S: FnMut(Duration),
{
    fn drop(&mut self) {
        // The flush order (contract decision 5 / FACT D7-2): the WFP
        // teardown first, then the interface reversal.
        if self.wfp_applied
            && let Some(ops) = self.wfp_ops.as_deref_mut()
        {
            match ops.teardown_wfp() {
                Ok(()) => self.outcomes.firewall_teardown = PhaseOutcome::Ok,
                Err(err) => {
                    self.outcomes.firewall_teardown = PhaseOutcome::Failed;
                    self.outcomes.firewall_teardown_error = Some(err);
                }
            }
        }
        if self.iface_applied {
            match teardown_interface_config(
                self.iface_ops,
                self.iface_plan,
                INTERFACE_CONFIG_RETRY_ATTEMPTS,
                INTERFACE_CONFIG_RETRY_DELAY,
                self.scheduler,
            ) {
                Ok(()) => self.outcomes.iface_teardown = PhaseOutcome::Ok,
                Err(err) => {
                    self.outcomes.iface_teardown = PhaseOutcome::Failed;
                    self.outcomes.iface_teardown_error = Some(err.to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::{IpAddr, Ipv4Addr};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;
    use std::time::Duration;

    use aeris_tun::{InterfaceAddress, InterfaceConfigPlan, InterfaceRoute, SublayerDescriptor};

    use super::*;

    // ===== Fixtures (the injection shapes — D-54) =====

    /// The recording interface seam: every call rides the shared log;
    /// the injected failure fails the named method (every retry
    /// attempt — the exhaustion shape of phase (a)).
    struct RecordingIface {
        log: Rc<RefCell<Vec<String>>>,
        fail_method: Option<String>,
    }

    impl RecordingIface {
        fn step(&self, name: &str) -> Result<(), String> {
            self.log.borrow_mut().push(name.to_string());
            if self.fail_method.as_deref() == Some(name) {
                Err(format!("the {name} operation failed (injected)"))
            } else {
                Ok(())
            }
        }
    }

    impl InterfaceOps for RecordingIface {
        fn set_address(
            &mut self,
            _if_index: u32,
            _addr: IpAddr,
            _prefix_len: u8,
        ) -> Result<(), String> {
            self.step("set_address")
        }
        fn delete_address(
            &mut self,
            _if_index: u32,
            _addr: IpAddr,
            _prefix_len: u8,
        ) -> Result<(), String> {
            self.step("delete_address")
        }
        fn add_route(
            &mut self,
            _if_index: u32,
            _dest: IpAddr,
            _prefix_len: u8,
            _next_hop: IpAddr,
            _metric: u32,
        ) -> Result<(), String> {
            self.step("add_route")
        }
        fn delete_route(
            &mut self,
            _if_index: u32,
            _dest: IpAddr,
            _prefix_len: u8,
            _next_hop: IpAddr,
        ) -> Result<(), String> {
            self.step("delete_route")
        }
        fn set_dns(&mut self, _if_index: u32, _servers: &[IpAddr]) -> Result<(), String> {
            self.step("set_dns")
        }
        fn set_nlmtu(&mut self, _if_index: u32, _nlmtu: u32) -> Result<(), String> {
            self.step("set_nlmtu")
        }
    }

    /// The recording firewall seam: apply/teardown ride the shared
    /// log; the failure flags inject the (б)/(г) error shapes.
    #[derive(Default)]
    struct RecordingWfp {
        log: Rc<RefCell<Vec<String>>>,
        fail_apply: bool,
        fail_teardown: bool,
    }

    impl WfpSessionOps for RecordingWfp {
        fn apply_wfp(&mut self, _plan: &WfpPlan) -> Result<(), String> {
            self.log.borrow_mut().push("wfp_apply".to_string());
            if self.fail_apply {
                Err("the wfp apply failed (injected)".to_string())
            } else {
                Ok(())
            }
        }
        fn teardown_wfp(&mut self) -> Result<(), String> {
            self.log.borrow_mut().push("wfp_teardown".to_string());
            if self.fail_teardown {
                Err("the wfp teardown failed (injected)".to_string())
            } else {
                Ok(())
            }
        }
    }

    /// The interface plan fixture: one address + one route (the
    /// apply order exercises both phases; the teardown reverses
    /// them).
    fn iface_plan() -> InterfaceConfigPlan {
        InterfaceConfigPlan {
            if_index: 7,
            addresses: vec![InterfaceAddress {
                addr: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)),
                prefix_len: 24,
            }],
            routes: vec![InterfaceRoute {
                dest: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                prefix_len: 0,
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
                metric: 25,
            }],
            dns: vec![],
            nlmtu: None,
        }
    }

    /// The firewall plan fixture (pure data — the recording seams
    /// never read it; the shape rides the killswitch types).
    fn wfp_plan() -> WfpPlan {
        WfpPlan {
            persistent: false,
            sublayer: SublayerDescriptor {
                display_name: "aeris-session-test".to_string(),
                weight: 1,
            },
            filters: vec![],
        }
    }

    /// The no-op scheduler (the retry delays never sleep in tests).
    fn no_op_scheduler(_: Duration) {}

    fn log_of(log: &Rc<RefCell<Vec<String>>>) -> Vec<String> {
        log.borrow().clone()
    }

    // ===== The phase-order tests =====

    /// The full cycle with the firewall: (a) → (б) → (в) → (г) in the
    /// contract order — apply addresses/routes, wfp apply, loop, wfp
    /// teardown, routes/addresses reversed.
    #[test]
    fn full_cycle_with_firewall() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut iface = RecordingIface {
            log: Rc::clone(&log),
            fail_method: None,
        };
        let mut wfp = RecordingWfp {
            log: Rc::clone(&log),
            ..RecordingWfp::default()
        };
        let plan = iface_plan();
        let fw_plan = wfp_plan();
        let loop_log = Rc::clone(&log);
        let report = compose_session(
            &mut iface,
            &plan,
            Some(&mut wfp),
            Some(&fw_plan),
            &mut no_op_scheduler,
            || loop_log.borrow_mut().push("loop_run".to_string()),
        );
        assert_eq!(
            log_of(&log),
            vec![
                "set_address",
                "add_route",
                "wfp_apply",
                "loop_run",
                "wfp_teardown",
                "delete_route",
                "delete_address",
            ],
            "the contract phase order"
        );
        assert!(report.succeeded(), "the full cycle succeeds: {report:?}");
        assert_eq!(report.iface_apply, PhaseOutcome::Ok);
        assert_eq!(report.firewall_apply, PhaseOutcome::Ok);
        assert!(report.loop_ran);
        assert_eq!(report.firewall_teardown, PhaseOutcome::Ok);
        assert_eq!(report.iface_teardown, PhaseOutcome::Ok);
    }

    /// Mode off (inputs absent): the firewall phases stay Skipped,
    /// the loop runs, the interface reversal rides the flush.
    #[test]
    fn firewall_off_skips_the_phase() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut iface = RecordingIface {
            log: Rc::clone(&log),
            fail_method: None,
        };
        let plan = iface_plan();
        let loop_log = Rc::clone(&log);
        let report = compose_session(
            &mut iface,
            &plan,
            None::<&mut RecordingWfp>,
            None,
            &mut no_op_scheduler,
            || loop_log.borrow_mut().push("loop_run".to_string()),
        );
        assert_eq!(
            log_of(&log),
            vec![
                "set_address",
                "add_route",
                "loop_run",
                "delete_route",
                "delete_address"
            ],
            "no firewall calls at all"
        );
        assert!(
            report.succeeded(),
            "the off-mode cycle succeeds: {report:?}"
        );
        assert_eq!(report.firewall_apply, PhaseOutcome::Skipped);
        assert_eq!(report.firewall_teardown, PhaseOutcome::Skipped);
    }

    /// A mismatched firewall pair (ops without plan) fails the report
    /// BEFORE anything runs — fail-closed input validation.
    #[test]
    fn mismatched_firewall_inputs_fail_closed() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut iface = RecordingIface {
            log: Rc::clone(&log),
            fail_method: None,
        };
        let mut wfp = RecordingWfp::default();
        let plan = iface_plan();
        let report = compose_session(
            &mut iface,
            &plan,
            Some(&mut wfp),
            None,
            &mut no_op_scheduler,
            || panic!("the loop must never run on a mismatched input"),
        );
        assert!(log_of(&log).is_empty(), "nothing ran at all");
        assert_eq!(report.firewall_apply, PhaseOutcome::Failed);
        assert!(report.firewall_apply_error.is_some());
        assert!(!report.succeeded());
    }

    /// Phase (a) failure (AUD-T1-01 shape): the retry grammar exhausts
    /// (every attempt rides the injected failure), the firewall phase
    /// never runs, the loop never runs — AND the applied prefix is
    /// rolled back: the address phase succeeded before the route
    /// exhaustion, so the composition deletes exactly that address
    /// (the whole-plan teardown would be wrong: the driver deletes are
    /// not idempotent).
    #[test]
    fn iface_failure_aborts_before_firewall_and_rolls_back_the_prefix() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut iface = RecordingIface {
            log: Rc::clone(&log),
            fail_method: Some("add_route".to_string()),
        };
        let mut wfp = RecordingWfp::default();
        let plan = iface_plan();
        let fw_plan = wfp_plan();
        let report = compose_session(
            &mut iface,
            &plan,
            Some(&mut wfp),
            Some(&fw_plan),
            &mut no_op_scheduler,
            || panic!("the loop must never run after a phase (a) failure"),
        );
        let attempts = log_of(&log)
            .iter()
            .filter(|call| *call == "add_route")
            .count();
        assert_eq!(
            attempts, INTERFACE_CONFIG_RETRY_ATTEMPTS,
            "the retry grammar exhausts on the injected failure"
        );
        // The exact sequence: the applied address, the exhausted
        // route attempts, the partial rollback of the applied prefix
        // (the address — reversed apply order; the never-applied
        // route is NEVER touched).
        let mut expected = vec!["set_address".to_string()];
        expected.extend(std::iter::repeat_n(
            "add_route".to_string(),
            INTERFACE_CONFIG_RETRY_ATTEMPTS,
        ));
        expected.push("delete_address".to_string());
        assert_eq!(log_of(&log), expected, "the partial rollback discipline");
        assert_eq!(report.iface_apply, PhaseOutcome::Failed);
        assert!(report.iface_apply_error.is_some());
        // The rollback outcome rides the report (the same field the
        // flush records — a partial rollback IS an interface reversal).
        assert_eq!(report.iface_teardown, PhaseOutcome::Ok);
        assert_eq!(report.firewall_apply, PhaseOutcome::Skipped);
        assert!(!report.loop_ran);
        assert!(!report.succeeded());
    }

    /// Phase (б) failure: the interface phase rolls back through the
    /// guard (routes/addresses reversed), the loop never runs.
    #[test]
    fn firewall_failure_rolls_back_the_interface() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut iface = RecordingIface {
            log: Rc::clone(&log),
            fail_method: None,
        };
        let mut wfp = RecordingWfp {
            log: Rc::clone(&log),
            fail_apply: true,
            ..RecordingWfp::default()
        };
        let plan = iface_plan();
        let fw_plan = wfp_plan();
        let report = compose_session(
            &mut iface,
            &plan,
            Some(&mut wfp),
            Some(&fw_plan),
            &mut no_op_scheduler,
            || panic!("the loop must never run after a phase (б) failure"),
        );
        assert_eq!(
            log_of(&log),
            vec![
                "set_address",
                "add_route",
                "wfp_apply",
                "delete_route",
                "delete_address",
            ],
            "the rollback reverses the interface phase; no loop"
        );
        assert_eq!(report.iface_apply, PhaseOutcome::Ok);
        assert_eq!(report.firewall_apply, PhaseOutcome::Failed);
        assert!(report.firewall_apply_error.is_some());
        assert!(!report.loop_ran);
        assert_eq!(
            report.iface_teardown,
            PhaseOutcome::Ok,
            "the rollback succeeded"
        );
        assert!(!report.succeeded());
    }

    /// The flush failures record and continue: a firewall teardown
    /// failure does NOT hide the interface reversal (the best-effort
    /// discipline of the flush).
    #[test]
    fn flush_failures_record_and_continue() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut iface = RecordingIface {
            log: Rc::clone(&log),
            fail_method: None,
        };
        let mut wfp = RecordingWfp {
            log: Rc::clone(&log),
            fail_teardown: true,
            ..RecordingWfp::default()
        };
        let plan = iface_plan();
        let fw_plan = wfp_plan();
        let loop_log = Rc::clone(&log);
        let report = compose_session(
            &mut iface,
            &plan,
            Some(&mut wfp),
            Some(&fw_plan),
            &mut no_op_scheduler,
            || loop_log.borrow_mut().push("loop_run".to_string()),
        );
        assert_eq!(
            log_of(&log),
            vec![
                "set_address",
                "add_route",
                "wfp_apply",
                "loop_run",
                "wfp_teardown",
                "delete_route",
                "delete_address",
            ],
            "the interface reversal runs despite the firewall teardown failure"
        );
        assert_eq!(report.firewall_teardown, PhaseOutcome::Failed);
        assert!(report.firewall_teardown_error.is_some());
        assert_eq!(report.iface_teardown, PhaseOutcome::Ok);
        assert!(report.loop_ran);
        assert!(!report.succeeded(), "a failed flush step fails the session");
    }

    /// The loop panic: the drain guard still runs during the unwind —
    /// the killswitch filters never leak past a dead session
    /// (AGENTS.md §2). The report of the panicking frame is lost
    /// (documented minimal form); the side-effect discipline is
    /// asserted through the shared log.
    #[test]
    fn loop_panic_still_flushes() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut iface = RecordingIface {
            log: Rc::clone(&log),
            fail_method: None,
        };
        let mut wfp = RecordingWfp {
            log: Rc::clone(&log),
            ..RecordingWfp::default()
        };
        let plan = iface_plan();
        let fw_plan = wfp_plan();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            compose_session(
                &mut iface,
                &plan,
                Some(&mut wfp),
                Some(&fw_plan),
                &mut no_op_scheduler,
                || panic!("the loop failed (injected)"),
            )
        }));
        assert!(outcome.is_err(), "the loop panic propagates");
        assert_eq!(
            log_of(&log),
            vec![
                "set_address",
                "add_route",
                "wfp_apply",
                "wfp_teardown",
                "delete_route",
                "delete_address",
            ],
            "the guard flushed despite the panic — no killswitch leak"
        );
    }
}
