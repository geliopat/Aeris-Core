//! 11-1b (P3-E) — `core_root`: the lifecycle composition root of the
//! core (the independent VPN/DNS/DPI cycles).
//!
//! # Shape
//!
//! The root owns the three independent lifecycles (SPEC §4:43 — VPN
//! and Zapret2 switch/restart independently; DNS carries its own
//! lifecycle) behind three seams (D-54): [`VpnModule`], [`DpiModule`]
//! and [`DnsModule`]. [`CoreRoot`] holds the optional module handles
//! (an absent section is the caller's `None` — the kill-switch
//! precedent), serializes EVERY operation through one mutex
//! (ARCHITECTURE §1 «операции сериализуются» — the stage-12 service
//! dispatch may hold the root behind a shared handle; the single
//! mutex + the no-nested-public-call discipline keep the blocking
//! joins deadlock-free) and reports the per-module state machine
//! ([`ModuleState`]) as a snapshot ([`ModuleStates`] — the stage-12
//! `status.get` shape).
//!
//! The production implementations ride the Windows gate INSIDE this
//! module: [`WindowsVpnModule`] wraps the elevated session
//! composition ([`compose_session`](crate::tun_session::compose_session)
//! over the real drivers on a dedicated thread — the `!Send` WFP
//! engine handle is born there, the D-g21 owning-thread discipline);
//! [`WindowsDpiModule`] wraps [`ZapretRuntime`](crate::
//! zapret_runtime::ZapretRuntime) (the standalone DPI runtime,
//! D-g15). The DNS module stays a skeleton until the 11-2 wiring
//! ([`SkeletonDnsModule`]).
//!
//! # Shutdown discipline
//!
//! [`CoreRoot::shutdown_all`] stops in the order VPN → DPI → DNS,
//! best-effort per module: a failing stop records into the report and
//! the other modules still stop (ARCHITECTURE §1 «сбой модуля не
//! роняет остальные»); the repeated call is the no-op class on
//! stopped modules (contract decision 4). The cleanup order INSIDE a
//! VPN session is NOT duplicated here: `compose_session`/DrainGuard
//! already owns it (WFP teardown → interface reversal — the d4c.3
//! decision 5); the root only calls and carries the report.
//!
//! # Failure discipline
//!
//! - A module failure lands [`ModuleState::Failed`] and surfaces as
//!   [`CoreError::Failed`] (the rendered seam diagnostic rides —
//!   never input values, the SessionReport/ZapretRuntimeError
//!   precedent); the other modules stay untouched.
//! - A double start refuses ([`CoreError::Busy`] — the module is
//!   already running, SPEC §4:43 independent cycles); a stop on a
//!   stopped module is the idempotent no-op class.
//! - The operation mutex recovers from poisoning (the
//!   zapret_runtime publish/read precedent: the state machines are
//!   the truth, never the lock) — a panicking operation never
//!   strands the root.
//!
//! # Boundaries (documented, not silently missing)
//!
//! - The full production VPN path (config → RoutePlan → device →
//!   WFP plan → runtime wiring) rides slice 11-1c: the assembly lives
//!   in [`vpn_session_builder`](crate::vpn_session_builder) (the pure
//!   config→surfaces mapping behind the injected host probes); the
//!   wrapper below takes the assembled plan data + the loop driver
//!   (contract decision 1 — testable without the OS) and confirms the
//!   startup phases SYNCHRONOUSLY (11-1c — the ZapretRuntime
//!   startup-channel pattern: a phase (a)/(б) failure surfaces from
//!   `start`, not from the stop report).
//! - The DNS resolver wiring is slice 11-2 (the skeleton tracks the
//!   lifecycle states only — no OS effects).
//! - The CLI/service/IPC dispatch is stage 12 (the root is the
//!   internal composition point — AGENTS §2).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use aeris_tun::{InterfaceConfigPlan, WfpPlan};

use crate::tun_runtime::StopHandle;
use crate::tun_session::SessionReport;
use crate::zapret_outbound::ZapretSettings;

// ---------------------------------------------------------------------------
// the state machine
// ---------------------------------------------------------------------------

/// The per-module lifecycle state (contract 11-1b).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ModuleState {
    /// Nothing running — the initial state (and the post-stop state:
    /// the stop is idempotent here).
    #[default]
    Stopped,
    /// The start operation is in flight (the transient class — the
    /// synchronous seams land the final state within the operation).
    Starting,
    /// The module runs (its resources are held).
    Running,
    /// The stop operation is in flight (the transient class — e.g.
    /// the DPI stop request while the owning thread drains).
    Stopping,
    /// The last operation failed (the diagnostic rides the error
    /// surface; the restart from `Failed` is allowed — SPEC §4:43).
    Failed,
}

/// Which module an error/outcome belongs to (the typed identification
/// — the error carries the module, never input values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleKind {
    /// The VPN lifecycle (TUN session + runtime).
    Vpn,
    /// The DPI lifecycle (ZAPRET runtime).
    Dpi,
    /// The DNS lifecycle.
    Dns,
}

impl fmt::Display for ModuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Vpn => "vpn",
            Self::Dpi => "dpi",
            Self::Dns => "dns",
        })
    }
}

/// The lifecycle operation error surface (typed; the module
/// diagnostics ride as rendered text — the SessionReport /
/// ZapretRuntimeError house precedent: safe diagnostics, never input
/// values, AGENTS §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    /// The operation targeted a module that is not installed (the
    /// optional handle is absent — e.g. the `zapret:` section absent,
    /// the kill-switch precedent).
    ModuleAbsent(ModuleKind),
    /// The module is in a state that refuses the operation (a double
    /// start while running — the independent cycles of SPEC §4:43).
    Busy(ModuleKind),
    /// The module operation failed (the seam diagnostic text rides —
    /// the rendered surface of the module's own error class).
    Failed {
        /// Which module failed.
        module: ModuleKind,
        /// The rendered diagnostic (never input values).
        reason: String,
    },
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModuleAbsent(kind) => write!(f, "the {kind} module is not installed"),
            Self::Busy(kind) => write!(f, "the {kind} module is busy (the operation refused)"),
            Self::Failed { module, reason } => {
                write!(f, "the {module} module failed: {reason}")
            }
        }
    }
}

impl std::error::Error for CoreError {}

/// The lifecycle snapshot (the stage-12 `status.get` shape; additive
/// surface — `None` marks the module as not installed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleStates {
    /// The VPN module state (`None` — not installed).
    pub vpn: Option<ModuleState>,
    /// The DPI module state (`None` — not installed).
    pub dpi: Option<ModuleState>,
    /// The DNS module state (`None` — not installed).
    pub dns: Option<ModuleState>,
}

// ---------------------------------------------------------------------------
// the shutdown report
// ---------------------------------------------------------------------------

/// One module's outcome inside [`ShutdownReport`] (the best-effort
/// discipline: every module gets its own outcome).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// The module is absent or already stopped (the no-op class —
    /// the shutdown idempotency, contract decision 4).
    #[default]
    Skipped,
    /// The module stopped cleanly.
    Stopped,
    /// The module stop failed (the rendered diagnostic rides; the
    /// other modules stopped anyway — ARCHITECTURE §1).
    Failed(String),
}

/// The [`CoreRoot::shutdown_all`] report: the per-module outcomes in
/// the VPN → DPI → DNS order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    /// The VPN module outcome.
    pub vpn: ShutdownOutcome,
    /// The DPI module outcome.
    pub dpi: ShutdownOutcome,
    /// The DNS module outcome.
    pub dns: ShutdownOutcome,
}

// ---------------------------------------------------------------------------
// the VPN seam
// ---------------------------------------------------------------------------

/// The phase (в) loop driver: the production composition wires the
/// `tun_runtime` discipline over it (the 11-1c assembly
/// [`vpn_session_builder`](crate::vpn_session_builder) feeds the plan
/// data; the device-carrying loop shares the device thread — the
/// wintun handles are `!Send`, D-g21, so the device birth and the
/// loop ride one thread: the module thread carries Send-compatible
/// drivers, the foreground composition borrows the device — the
/// `tun_session_live_gates` precedent); the provider receives the
/// stop handle so `vpn_stop` can request the loop exit (the
/// DrainGuard teardown discipline stays inside `compose_session` —
/// the root never duplicates it).
pub type RunLoopProvider = Box<dyn FnOnce(StopHandle) + Send>;

/// The VPN start inputs (contract decision 1: the device/WFP objects
/// are NOT raised by the root — the inputs carry the assembled plan
/// data + the loop driver; the production path 11-1c assembles them
/// from the config).
pub struct VpnStartInputs {
    /// The assembled interface configuration plan (pure data — the
    /// apply/teardown phases ride `compose_session`).
    pub iface_plan: InterfaceConfigPlan,
    /// The Kill Switch plan (`None` — mode off: the firewall phases
    /// stay skipped inside the session).
    pub wfp_plan: Option<WfpPlan>,
    /// The loop driver (phase (в)).
    pub run_loop: RunLoopProvider,
}

// The manual Debug keeps the closure out of the rendered form (the
// plan data rides; the driver is an implementation detail).
impl fmt::Debug for VpnStartInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpnStartInputs")
            .field("iface_plan", &self.iface_plan)
            .field("wfp_plan", &self.wfp_plan)
            .field("run_loop", &"<the loop driver>")
            .finish()
    }
}

/// The VPN start report (the start confirmation + the input-shape
/// echo). 11-1c: the startup confirmation is SYNCHRONOUS — the
/// production module reports the phase (a)/(б) outcome through the
/// startup channel BEFORE `start` returns (a startup-phase failure
/// refuses HERE with the phase diagnostic; the session report of the
/// run itself rides `vpn_stop` as before).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpnStartReport {
    /// Whether the inputs carried the Kill Switch plan (the firewall
    /// phases run inside the session).
    pub firewall_planned: bool,
}

/// The VPN lifecycle seam (D-54): the root knows the lifecycle, NOT
/// the OS. The production implementation (the Windows gate below)
/// wraps the elevated session composition over the real drivers; the
/// tests inject fakes.
///
/// # State contract (implementations)
///
/// - [`VpnModule::start`] runs from `Stopped`/`Failed` only (a double
///   start while running refuses); the outcome lands `Running` (Ok)
///   or `Failed` (Err).
/// - [`VpnModule::stop`] from `Stopped` is the idempotent no-op (Ok);
///   from any other state it stops the module — Ok lands `Stopped`,
///   Err lands `Failed`. A stop with nothing running is the no-op
///   class (the `WfpRuntimeSession` teardown precedent: nothing
///   recorded, nothing to tear down, Ok).
pub trait VpnModule {
    /// Start the module over the injected inputs (the report echoes
    /// the input shape; the session diagnostics ride the stop).
    fn start(&mut self, inputs: VpnStartInputs) -> Result<VpnStartReport, String>;
    /// Stop the module and return the session report (the cleanup
    /// discipline rides the implementation — `compose_session`/
    /// DrainGuard for the production shape: WFP teardown → interface;
    /// the root does NOT duplicate it).
    fn stop(&mut self) -> Result<SessionReport, String>;
    /// The current lifecycle state.
    fn state(&self) -> ModuleState;
}

// ---------------------------------------------------------------------------
// the DPI seam
// ---------------------------------------------------------------------------

/// The DPI start inputs (the engine settings — the `zapret:` section
/// mapping is the caller's [`ZapretSettings::from_section`]; the
/// WinDivert boundary + the diagnostics sink ride the production
/// module's constructor — the trait stays platform-neutral).
#[derive(Clone, Debug)]
pub struct DpiStartInputs {
    /// The resolved ZAPRET settings (the D-55 semantic layer).
    pub settings: ZapretSettings,
}

/// The DPI start report (the simplified 11-1b shape: the start
/// confirmation echo; the runtime diagnostics ride the runtime stats
/// surface — the stage-12 `status.get` concern).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DpiStartReport {
    /// The declared strategy count (the settings echo — confirms the
    /// settings reached the module).
    pub strategies_declared: usize,
}

/// The DPI lifecycle seam (D-54): the stop/join split mirrors the
/// [`ZapretRuntime`](crate::zapret_runtime::ZapretRuntime) shape —
/// [`DpiModule::stop`] requests the stop (infallible; the slice
/// cadence bounds the latency, D-g19), [`DpiModule::join`] waits for
/// the owning thread (the RAII capture teardown rides THAT thread —
/// D-g21). The root composes the two inside the serialized
/// `dpi_stop` operation.
///
/// # State contract (implementations)
///
/// - [`DpiModule::start`] runs from `Stopped`/`Failed` only; the
///   outcome lands `Running` (Ok) or `Failed` (Err).
/// - [`DpiModule::stop`] from `Stopped` is the idempotent no-op (Ok);
///   from any other state it requests the stop — Ok lands `Stopping`,
///   Err lands `Failed`.
/// - [`DpiModule::join`] from `Stopped` is the no-op (Ok); otherwise
///   it waits for the runtime thread — Ok lands `Stopped`, Err lands
///   `Failed`.
pub trait DpiModule {
    /// Start the module over the injected settings.
    fn start(&mut self, inputs: DpiStartInputs) -> Result<DpiStartReport, String>;
    /// Request the stop (the owning thread drains within the slice
    /// cadence; the join waits for it).
    fn stop(&mut self) -> Result<(), String>;
    /// Wait for the owning thread (the blocking terminal act — the
    /// operations mutex serializes it, no deadlock).
    fn join(&mut self) -> Result<(), String>;
    /// The current lifecycle state.
    fn state(&self) -> ModuleState;
}

// ---------------------------------------------------------------------------
// the DNS seam (skeleton — the wiring is slice 11-2)
// ---------------------------------------------------------------------------

/// The DNS lifecycle seam (D-54): the skeleton shape of 11-1b — the
/// states without OS effects. The resolver wiring (YAML `dns:` →
/// `OrchestratedResolver` into the pipeline: policies/groups/
/// nameserver-policy/hosts/`#route`/bootstrap, Fake-IP, DNSSEC,
/// `dns-hijack`, `redir-host`) is slice 11-2; the trait carries the
/// lifecycle contract so the root ships complete from day one.
///
/// # State contract (implementations)
///
/// Identical to [`VpnModule`] (start from `Stopped`/`Failed`, stop
/// idempotent on `Stopped`) — the skeleton implementation is
/// infallible (nothing to fail); a wired implementation follows the
/// same rules.
pub trait DnsModule {
    /// Start the module (the skeleton: the state lands `Running`
    /// without OS effects).
    fn start(&mut self) -> Result<(), String>;
    /// Stop the module (the skeleton: the state lands `Stopped`
    /// without OS effects; idempotent).
    fn stop(&mut self) -> Result<(), String>;
    /// The current lifecycle state.
    fn state(&self) -> ModuleState;
}

/// The DNS lifecycle skeleton (11-1b): the state machine WITHOUT OS
/// effects — start/stop are infallible (nothing to fail) and the
/// states ride the trait contract. The resolver wiring is slice 11-2
/// (the honest placeholder: the root ships the complete lifecycle
/// surface; the DNS module fills in without touching the root).
pub struct SkeletonDnsModule {
    state: ModuleState,
}

impl SkeletonDnsModule {
    /// A fresh skeleton (Stopped).
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: ModuleState::Stopped,
        }
    }
}

impl Default for SkeletonDnsModule {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsModule for SkeletonDnsModule {
    fn start(&mut self) -> Result<(), String> {
        match self.state {
            ModuleState::Running | ModuleState::Starting | ModuleState::Stopping => {
                return Err("the dns module is already running (no double start)".to_owned());
            }
            ModuleState::Stopped | ModuleState::Failed => {}
        }
        // No OS effects: the state lands directly (the transient
        // states ride implementations with asynchronous boundaries).
        self.state = ModuleState::Running;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), String> {
        // The idempotent no-op class: nothing to clean, nothing to
        // fail — the state lands Stopped from every state.
        self.state = ModuleState::Stopped;
        Ok(())
    }

    fn state(&self) -> ModuleState {
        self.state
    }
}

// ---------------------------------------------------------------------------
// the root
// ---------------------------------------------------------------------------

/// Lock the operation mutex with the poison recovery (the
/// zapret_runtime publish/read precedent: a poisoned lock still
/// carries consistent data — the module state machines are the
/// truth, never the lock; a panicking operation must not strand the
/// root).
fn lock_ops(ops: &Mutex<()>) -> MutexGuard<'_, ()> {
    ops.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The lifecycle composition root (11-1b): the three independent
/// module cycles (SPEC §4:43) behind optional handles, every
/// operation serialized through one mutex (ARCHITECTURE §1). The
/// root knows the lifecycle grammar (states, orders, reports) —
/// NEVER the OS (the modules ride the D-54 seams).
pub struct CoreRoot {
    /// The operation serialization mutex (ARCHITECTURE §1 «операции
    /// сериализуются»: one lock, no nested public calls — the
    /// blocking joins (`dpi_stop` = stop + join, `vpn_stop` = join)
    /// stay deadlock-free; the stage-12 dispatch shape may hold the
    /// root behind a shared handle).
    ops: Mutex<()>,
    /// The VPN module handle (`None` — not installed).
    vpn: Option<Box<dyn VpnModule + Send>>,
    /// The DPI module handle (`None` — not installed; e.g. the
    /// `zapret:` section absent — the kill-switch precedent).
    dpi: Option<Box<dyn DpiModule + Send>>,
    /// The DNS module handle (`None` — not installed; the skeleton
    /// until the 11-2 wiring).
    dns: Option<Box<dyn DnsModule + Send>>,
}

impl CoreRoot {
    /// A fresh root over the optional module handles (the absent
    /// module refuses its operations with
    /// [`CoreError::ModuleAbsent`](CoreError::ModuleAbsent) and skips
    /// inside the shutdown).
    #[must_use]
    pub fn new(
        vpn: Option<Box<dyn VpnModule + Send>>,
        dpi: Option<Box<dyn DpiModule + Send>>,
        dns: Option<Box<dyn DnsModule + Send>>,
    ) -> Self {
        Self {
            ops: Mutex::new(()),
            vpn,
            dpi,
            dns,
        }
    }

    /// Start the VPN module (independent cycle — SPEC §4:43: the
    /// operation touches no other module). The double start refuses
    /// ([`CoreError::Busy`](CoreError::Busy)); the restart after
    /// [`ModuleState::Failed`] is allowed (the independent restarts
    /// of SPEC §4:43).
    pub fn vpn_start(&mut self, inputs: VpnStartInputs) -> Result<VpnStartReport, CoreError> {
        let _ops = lock_ops(&self.ops);
        let vpn = self
            .vpn
            .as_mut()
            .ok_or(CoreError::ModuleAbsent(ModuleKind::Vpn))?;
        match vpn.state() {
            ModuleState::Stopped | ModuleState::Failed => {}
            ModuleState::Running | ModuleState::Starting | ModuleState::Stopping => {
                return Err(CoreError::Busy(ModuleKind::Vpn));
            }
        }
        vpn.start(inputs).map_err(|reason| CoreError::Failed {
            module: ModuleKind::Vpn,
            reason,
        })
    }

    /// Stop the VPN module and carry the session report (the cleanup
    /// order rides the module — `compose_session`/DrainGuard: WFP
    /// teardown → interface; the root does NOT duplicate it). The
    /// stop on a stopped module is the idempotent no-op class — the
    /// empty report states exactly that (nothing ran, nothing
    /// failed).
    pub fn vpn_stop(&mut self) -> Result<SessionReport, CoreError> {
        let _ops = lock_ops(&self.ops);
        let vpn = self
            .vpn
            .as_mut()
            .ok_or(CoreError::ModuleAbsent(ModuleKind::Vpn))?;
        if vpn.state() == ModuleState::Stopped {
            return Ok(SessionReport::default());
        }
        vpn.stop().map_err(|reason| CoreError::Failed {
            module: ModuleKind::Vpn,
            reason,
        })
    }

    /// Start the DPI module (independent cycle — the DPI runs without
    /// the VPN, SPEC §4:43; D-g15).
    pub fn dpi_start(&mut self, inputs: DpiStartInputs) -> Result<DpiStartReport, CoreError> {
        let _ops = lock_ops(&self.ops);
        let dpi = self
            .dpi
            .as_mut()
            .ok_or(CoreError::ModuleAbsent(ModuleKind::Dpi))?;
        match dpi.state() {
            ModuleState::Stopped | ModuleState::Failed => {}
            ModuleState::Running | ModuleState::Starting | ModuleState::Stopping => {
                return Err(CoreError::Busy(ModuleKind::Dpi));
            }
        }
        dpi.start(inputs).map_err(|reason| CoreError::Failed {
            module: ModuleKind::Dpi,
            reason,
        })
    }

    /// Stop the DPI module (stop request + join — the blocking wait
    /// rides the owning thread's RAII teardown, D-g21; the operations
    /// mutex serializes it, no nested public calls, no deadlock —
    /// contract decision 3).
    pub fn dpi_stop(&mut self) -> Result<(), CoreError> {
        let _ops = lock_ops(&self.ops);
        let dpi = self
            .dpi
            .as_mut()
            .ok_or(CoreError::ModuleAbsent(ModuleKind::Dpi))?;
        if dpi.state() == ModuleState::Stopped {
            return Ok(());
        }
        dpi.stop()
            .and_then(|()| dpi.join())
            .map_err(|reason| CoreError::Failed {
                module: ModuleKind::Dpi,
                reason,
            })
    }

    /// Start the DNS module (independent lifecycle; the skeleton
    /// until the 11-2 wiring — no OS effects).
    pub fn dns_start(&mut self) -> Result<(), CoreError> {
        let _ops = lock_ops(&self.ops);
        let dns = self
            .dns
            .as_mut()
            .ok_or(CoreError::ModuleAbsent(ModuleKind::Dns))?;
        match dns.state() {
            ModuleState::Stopped | ModuleState::Failed => {}
            ModuleState::Running | ModuleState::Starting | ModuleState::Stopping => {
                return Err(CoreError::Busy(ModuleKind::Dns));
            }
        }
        dns.start().map_err(|reason| CoreError::Failed {
            module: ModuleKind::Dns,
            reason,
        })
    }

    /// Stop the DNS module (the idempotent no-op class on stopped).
    pub fn dns_stop(&mut self) -> Result<(), CoreError> {
        let _ops = lock_ops(&self.ops);
        let dns = self
            .dns
            .as_mut()
            .ok_or(CoreError::ModuleAbsent(ModuleKind::Dns))?;
        if dns.state() == ModuleState::Stopped {
            return Ok(());
        }
        dns.stop().map_err(|reason| CoreError::Failed {
            module: ModuleKind::Dns,
            reason,
        })
    }

    /// Stop every installed module in the order VPN → DPI → DNS
    /// (contract 11-1b), best-effort per module: a failing stop
    /// records into the report and the next module still stops
    /// (ARCHITECTURE §1). Idempotent: the repeated call is the no-op
    /// class on stopped modules (contract decision 4) — a failed
    /// module retries its cleanup (the best-effort discipline stays
    /// honest across calls).
    pub fn shutdown_all(&mut self) -> ShutdownReport {
        let _ops = lock_ops(&self.ops);
        let mut report = ShutdownReport::default();
        if let Some(vpn) = self.vpn.as_mut() {
            report.vpn = match vpn.state() {
                ModuleState::Stopped => ShutdownOutcome::Skipped,
                _ => match vpn.stop() {
                    Ok(_) => ShutdownOutcome::Stopped,
                    Err(reason) => ShutdownOutcome::Failed(reason),
                },
            };
        }
        if let Some(dpi) = self.dpi.as_mut() {
            report.dpi = match dpi.state() {
                ModuleState::Stopped => ShutdownOutcome::Skipped,
                _ => match dpi.stop().and_then(|()| dpi.join()) {
                    Ok(()) => ShutdownOutcome::Stopped,
                    Err(reason) => ShutdownOutcome::Failed(reason),
                },
            };
        }
        if let Some(dns) = self.dns.as_mut() {
            report.dns = match dns.state() {
                ModuleState::Stopped => ShutdownOutcome::Skipped,
                _ => match dns.stop() {
                    Ok(_) => ShutdownOutcome::Stopped,
                    Err(reason) => ShutdownOutcome::Failed(reason),
                },
            };
        }
        report
    }

    /// The lifecycle snapshot (the stage-12 `status.get` shape;
    /// `None` — the module is not installed).
    #[must_use]
    pub fn states(&self) -> ModuleStates {
        let _ops = lock_ops(&self.ops);
        ModuleStates {
            vpn: self.vpn.as_ref().map(|module| module.state()),
            dpi: self.dpi.as_ref().map(|module| module.state()),
            dns: self.dns.as_ref().map(|module| module.state()),
        }
    }
}

// ---------------------------------------------------------------------------
// the production implementations (Windows gate — the crate precedent:
// the OS-facing modules gate INSIDE their neutral surface)
// ---------------------------------------------------------------------------

/// The running VPN session (the stop handle + the session thread —
/// the thread carries the whole elevated composition; the report
/// rides the join).
#[cfg(windows)]
struct RunningSession {
    /// The cancellation handle (the loop driver checks it — the
    /// tun_runtime discipline).
    stop: StopHandle,
    /// The session thread (the final report rides the join).
    handle: std::thread::JoinHandle<SessionReport>,
}

/// The startup-phase outcome the session thread reports through the
/// startup channel (11-1c — the ZapretRuntime startup-channel
/// pattern): the confirmation rides the loop entry (phases (a)+(б)
/// already applied — the composition contract); a startup-phase
/// failure rides the rendered diagnostic instead.
#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum VpnStartupOutcome {
    /// Phases (a)+(б) applied; the thread enters the loop (в).
    PhasesApplied,
    /// A startup phase failed (the rendered diagnostic — the
    /// SessionReport error-text precedent: safe text, never input
    /// values).
    PhaseFailed(String),
}

/// The startup-reporting composition wrapper (11-1c):
/// [`compose_session`](crate::tun_session::compose_session) over the
/// injected drivers with the synchronous startup confirmation — the
/// loop wrapper sends [`VpnStartupOutcome::PhasesApplied`] when phase
/// (в) is entered (phases (a)+(б) applied — the composition runs them
/// before the loop); when the composition returns BEFORE the loop (a
/// phase (a)/(б) failure — nothing applied, or the DrainGuard already
/// rolled the interface back), the failure diagnostic rides the
/// channel instead. The drivers are injected (D-54 — the unit tests
/// gate the reporting discipline with the recording fakes; the
/// production path rides the real drivers born on the session thread,
/// D-g21). The composition discipline itself stays untouched (the
/// d4c.3 decision: `compose_session` НЕ менять — the wrapper rides
/// it, never modifies it).
#[cfg(windows)]
fn compose_with_startup_report<O, W, S>(
    iface_ops: &mut O,
    iface_plan: &InterfaceConfigPlan,
    wfp_ops: Option<&mut W>,
    wfp_plan: Option<&WfpPlan>,
    scheduler: &mut S,
    run_loop: impl FnOnce(),
    startup_tx: &std::sync::mpsc::Sender<VpnStartupOutcome>,
) -> SessionReport
where
    O: aeris_tun::InterfaceOps,
    W: aeris_tun::WfpSessionOps + ?Sized,
    S: FnMut(std::time::Duration),
{
    use crate::tun_session::{PhaseOutcome, compose_session};
    let tx_for_loop = startup_tx.clone();
    let run_loop = move || {
        // The startup confirmation rides the loop entry: by the time
        // the composition calls the loop, phases (a)+(б) applied.
        let _ = tx_for_loop.send(VpnStartupOutcome::PhasesApplied);
        run_loop();
    };
    let report = compose_session(
        iface_ops, iface_plan, wfp_ops, wfp_plan, scheduler, run_loop,
    );
    // The startup failure report: the composition returned before the
    // loop ran (the loop-entry confirmation covers the success path).
    // iface first, then firewall (the pairing-mismatch class — the
    // composition's own fail-closed validation).
    if report.iface_apply == PhaseOutcome::Failed || report.firewall_apply == PhaseOutcome::Failed {
        let diagnostic = report
            .iface_apply_error
            .as_deref()
            .or(report.firewall_apply_error.as_deref())
            .unwrap_or("the startup phase failed");
        let _ = startup_tx.send(VpnStartupOutcome::PhaseFailed(diagnostic.to_owned()));
    }
    report
}

/// The production VPN module (Windows gate): the elevated session
/// composition ([`compose_session`](crate::tun_session::compose_session))
/// over the real drivers (`IphlpapiInterfaceOps` +
/// `WfpRuntimeSession`) on a dedicated thread.
///
/// The drivers are BORN on that thread: the WFP engine handle is
/// `!Send` (the D-g21 owning-thread discipline — nothing `!Send`
/// crosses the spawn boundary; the zapret_runtime precedent). The
/// loop driver rides the inputs (contract decision 1 — the 11-1c
/// assembly [`vpn_session_builder`](crate::vpn_session_builder) feeds
/// the plan data; the device-carrying loop shares the device thread
/// — the wintun handles are `!Send`).
///
/// # Startup reporting (11-1c — the ZapretRuntime pattern)
///
/// - The startup phase is SYNCHRONOUS: the spawned thread reports the
///   phase (a)/(б) outcome through the startup channel — the loop
///   entry confirms [`VpnStartupOutcome::PhasesApplied`] (start lands
///   `Running`), a phase failure rides the rendered diagnostic
///   (start refuses, the module lands `Failed`; the composition's
///   drain discipline already ran — a phase (a) failure applied
///   nothing, a phase (б) failure rolled the interface back through
///   the DrainGuard). The session report of the RUN itself rides
///   `stop` (the join) as before.
/// - The thread spawn failure refuses with a typed error (the root
///   discipline: errors, never panics — the zapret_runtime
///   `ZapretRuntimeError::Thread` precedent over the tun_runtime
///   panic precedent).
#[cfg(windows)]
pub struct WindowsVpnModule {
    /// The WFP session display name (the engine session identity —
    /// the caller supplies it; the composition does not know it —
    /// the `WfpRuntimeSession::new` contract).
    wfp_display_name: String,
    state: ModuleState,
    /// The running session (`None` — stopped/failed without one).
    running: Option<RunningSession>,
}

#[cfg(windows)]
impl WindowsVpnModule {
    /// A fresh module over the WFP session display name (the name
    /// rides the Kill Switch phase — `Engine::open` validates it).
    #[must_use]
    pub fn new(wfp_display_name: impl Into<String>) -> Self {
        Self {
            wfp_display_name: wfp_display_name.into(),
            state: ModuleState::Stopped,
            running: None,
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsVpnModule {
    fn drop(&mut self) {
        // A dropped module must NOT hold the elevated session forever:
        // request the stop (the loop exits through the cancellation
        // discipline; the DrainGuard teardown rides the thread — WFP
        // teardown → interface, so the killswitch filters never leak
        // past a dropped root). `join` stays explicit — the Drop must
        // not block (the ZapretRuntime precedent).
        if let Some(running) = self.running.as_ref() {
            running.stop.stop();
        }
    }
}

#[cfg(windows)]
impl VpnModule for WindowsVpnModule {
    fn start(&mut self, inputs: VpnStartInputs) -> Result<VpnStartReport, String> {
        match self.state {
            ModuleState::Running | ModuleState::Starting | ModuleState::Stopping => {
                return Err("the vpn module is already running (no double start)".to_owned());
            }
            ModuleState::Stopped | ModuleState::Failed => {}
        }
        let firewall_planned = inputs.wfp_plan.is_some();
        self.state = ModuleState::Starting;
        let display_name = self.wfp_display_name.clone();
        let stop = StopHandle::new();
        let stop_for_thread = stop.clone();
        // The startup channel (11-1c — the ZapretRuntime pattern):
        // the thread reports the phase (a)/(б) outcome through it
        // BEFORE the loop runs; start() confirms the phases applied
        // synchronously (Running) or refuses with the phase
        // diagnostic (Failed).
        let (startup_tx, startup_rx) = std::sync::mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("aeris-vpn-session".to_owned())
            .spawn(move || {
                // The drivers are born on THIS thread (the !Send WFP
                // engine handle — the D-g21 discipline).
                let mut iface_ops = aeris_tun::IphlpapiInterfaceOps;
                let mut wfp_session = aeris_tun::WfpRuntimeSession::new(&display_name);
                // The production scheduler: the thread sleep (the
                // compose_session contract — the tests a no-op).
                let mut scheduler = |delay: std::time::Duration| std::thread::sleep(delay);
                let run_loop = move || (inputs.run_loop)(stop_for_thread);
                // The firewall inputs pair up or neither rides (the
                // compose_session validation — the pairing stays
                // honest at the call site); the startup reporting
                // rides the wrapper (11-1c).
                match &inputs.wfp_plan {
                    Some(plan) => compose_with_startup_report(
                        &mut iface_ops,
                        &inputs.iface_plan,
                        Some(&mut wfp_session),
                        Some(plan),
                        &mut scheduler,
                        run_loop,
                        &startup_tx,
                    ),
                    None => compose_with_startup_report(
                        &mut iface_ops,
                        &inputs.iface_plan,
                        None::<&mut aeris_tun::WfpRuntimeSession>,
                        None,
                        &mut scheduler,
                        run_loop,
                        &startup_tx,
                    ),
                }
            })
            .map_err(|err| format!("the vpn session thread spawn failed: {err}"));
        match handle {
            Ok(handle) => {
                // The synchronous startup confirmation (11-1c): the
                // thread reports through the startup channel — a
                // phase (a)/(б) failure surfaces HERE (the module
                // lands Failed; the composition drain discipline
                // already ran inside the thread), the success lands
                // Running (the thread keeps driving the loop; the
                // stop/join discipline is unchanged).
                match startup_rx.recv() {
                    Ok(VpnStartupOutcome::PhasesApplied) => {
                        self.running = Some(RunningSession { stop, handle });
                        self.state = ModuleState::Running;
                        Ok(VpnStartReport { firewall_planned })
                    }
                    Ok(VpnStartupOutcome::PhaseFailed(reason)) => {
                        // The startup failed: nothing carries the
                        // session (the thread ended with the report —
                        // the diagnostic rides the error); the stop
                        // stays the idempotent no-op class.
                        self.state = ModuleState::Failed;
                        Err(reason)
                    }
                    Err(_) => {
                        // The thread death class (the ZapretRuntime
                        // precedent): the startup phase ended without
                        // reporting (a panic during (a)/(б) — the
                        // seams promise no panics; the DrainGuard
                        // rode any unwind — no killswitch leak).
                        self.state = ModuleState::Failed;
                        Err(
                            "the startup phase ended without reporting (thread death class)"
                                .to_owned(),
                        )
                    }
                }
            }
            Err(reason) => {
                self.state = ModuleState::Failed;
                Err(reason)
            }
        }
    }

    fn stop(&mut self) -> Result<SessionReport, String> {
        if self.state == ModuleState::Stopped {
            // The idempotent no-op class: the empty report states
            // exactly that (nothing ran, nothing failed).
            return Ok(SessionReport::default());
        }
        self.state = ModuleState::Stopping;
        let Some(running) = self.running.take() else {
            // Nothing running (a failed start left no session): the
            // no-op class (the WfpRuntimeSession teardown precedent).
            self.state = ModuleState::Stopped;
            return Ok(SessionReport::default());
        };
        // The stop request (idempotent flag flip — the loop driver
        // checks it at the iteration top); the join waits for the
        // whole composition (the DrainGuard teardown rides the
        // thread — WFP teardown → interface).
        running.stop.stop();
        match running.handle.join() {
            Ok(report) => {
                self.state = ModuleState::Stopped;
                Ok(report)
            }
            Err(_) => {
                // The session thread panicked: the DrainGuard still
                // ran during the unwind (the tun_session panic
                // discipline — no killswitch leak); the report died
                // with the frame (the documented minimal form).
                self.state = ModuleState::Failed;
                Err(
                    "the vpn session thread panicked (the report is lost with it — the tun_session panic discipline)"
                        .to_owned(),
                )
            }
        }
    }

    fn state(&self) -> ModuleState {
        self.state
    }
}

/// The production DPI module (Windows gate): the
/// [`ZapretRuntime`](crate::zapret_runtime::ZapretRuntime) wrapper
/// (the standalone DPI runtime, D-g15 — the WinDivert capture on its
/// owning thread).
///
/// The boundary resources ride the constructor (the WinDivert
/// library — cloned per start, the module handle shared, the
/// zapret_lifecycle precedent; the diagnostics sink — `Arc` cloned
/// per start); the trait seam stays platform-neutral (the settings
/// only). The `--wf-save` early-exit class (10g-6а D-g32) refuses as
/// a start failure: a lifecycle start must produce a RUNNING runtime
/// (the zapret_lifecycle `engine_start` precedent).
#[cfg(windows)]
pub struct WindowsDpiModule {
    /// The loaded WinDivert boundary (cloned per start).
    library: aeris_windivert::WinDivertLibrary,
    /// The diagnostics sink (cloned per start — `Send + Sync`).
    dlog: Arc<dyn aeris_dpi::lua_runtime::DlogSink>,
    state: ModuleState,
    /// The running runtime (`None` — stopped/failed without one).
    runtime: Option<crate::zapret_runtime::ZapretRuntime>,
}

#[cfg(windows)]
impl WindowsDpiModule {
    /// A fresh module over the injected boundary (the production
    /// path loads the library at the composition point — the R10-D3
    /// precedent).
    #[must_use]
    pub fn new(
        library: aeris_windivert::WinDivertLibrary,
        dlog: Arc<dyn aeris_dpi::lua_runtime::DlogSink>,
    ) -> Self {
        Self {
            library,
            dlog,
            state: ModuleState::Stopped,
            runtime: None,
        }
    }
}

#[cfg(windows)]
impl DpiModule for WindowsDpiModule {
    fn start(&mut self, inputs: DpiStartInputs) -> Result<DpiStartReport, String> {
        match self.state {
            ModuleState::Running | ModuleState::Starting | ModuleState::Stopping => {
                return Err("the dpi module is already running (no double start)".to_owned());
            }
            ModuleState::Stopped | ModuleState::Failed => {}
        }
        let declared = inputs.settings.strategies.len();
        self.state = ModuleState::Starting;
        // The library is CLONED per start (the module handle is
        // shared — one load, many restarts, the zapret_lifecycle
        // precedent).
        match crate::zapret_runtime::ZapretRuntime::start(
            self.library.clone(),
            inputs.settings,
            Arc::clone(&self.dlog),
        ) {
            Ok(crate::zapret_runtime::ZapretStart::Running(runtime)) => {
                self.runtime = Some(runtime);
                self.state = ModuleState::Running;
                Ok(DpiStartReport {
                    strategies_declared: declared,
                })
            }
            // The wf-save diagnostic mode saved the filter instead of
            // opening the capture (D-g32): a lifecycle start must
            // produce a RUNNING runtime — the honest refusal (the
            // zapret_lifecycle engine_start precedent).
            Ok(crate::zapret_runtime::ZapretStart::FilterSaved { path }) => {
                self.state = ModuleState::Failed;
                Err(format!(
                    "wf-save mode: the dpi start saved the filter to {path} instead of opening the capture (the diagnostic mode — the lifecycle requires a running runtime)"
                ))
            }
            // AUD-T5-11: the dry-run validation mode validated
            // without opening — the SAME lifecycle requirement as
            // wf-save (a start must produce a RUNNING runtime): the
            // honest refusal (the FilterSaved precedent).
            Ok(crate::zapret_runtime::ZapretStart::DryRun) => {
                self.state = ModuleState::Failed;
                Err("dry-run mode: the dpi start validated the settings without opening the capture (the validation mode — the lifecycle requires a running runtime)".to_owned())
            }
            Err(err) => {
                self.state = ModuleState::Failed;
                Err(err.to_string())
            }
        }
    }

    fn stop(&mut self) -> Result<(), String> {
        if self.state == ModuleState::Stopped {
            return Ok(());
        }
        match self.runtime.as_ref() {
            Some(runtime) => {
                // The stop REQUEST (infallible — the loop checks the
                // flag at the step top; the slice cadence bounds the
                // latency, D-g19). The join waits separately.
                runtime.stop();
                self.state = ModuleState::Stopping;
                Ok(())
            }
            None => {
                // Nothing running: the idempotent no-op class.
                self.state = ModuleState::Stopped;
                Ok(())
            }
        }
    }

    fn join(&mut self) -> Result<(), String> {
        if self.state == ModuleState::Stopped {
            return Ok(());
        }
        if let Some(runtime) = self.runtime.take() {
            // The blocking wait: the RAII capture teardown rides the
            // OWNING thread (D-g21) — the thread ends after the close.
            runtime.join();
        }
        self.state = ModuleState::Stopped;
        Ok(())
    }

    fn state(&self) -> ModuleState {
        // AUD-T5-04: честный статус — записанный `Running`
        // проверяется по классу жизни трека цикла (см.
        // `honest_dpi_state`). Потребители: `DpiOwner::
        // apply_document` (NO-OP-гейт равной конфигурации не
        // считает мёртвый движок живым) и тик-наблюдатель сессии.
        match &self.runtime {
            Some(runtime) => honest_dpi_state(self.state, runtime.liveness()),
            None => self.state,
        }
    }
}

/// AUD-T5-04: честный вывод состояния DPI — записанный `Running`
/// проверяется по классу жизни трека цикла: спонтанный выход
/// (bQuit-щит движка / закрытие транспорта) или паник-класс —
/// честно `Failed` (SPEC §4:43 — рестарт из `Failed` разрешён;
/// сервисная семантика — «failed»). Чистая функция — тестируемая
/// без DLL/драйвера.
#[cfg(windows)]
fn honest_dpi_state(
    recorded: ModuleState,
    liveness: crate::zapret_runtime::RuntimeLiveness,
) -> ModuleState {
    if recorded == ModuleState::Running && liveness == crate::zapret_runtime::RuntimeLiveness::Died
    {
        ModuleState::Failed
    } else {
        recorded
    }
}

// ---------------------------------------------------------------------------
// the WinDivert delivery resolution (стадия 4, срез 12-13)
// ---------------------------------------------------------------------------

/// The WinDivert.dll resolution source (diagnostics label only —
/// never the full path in the summary posture; the boundary errors
/// carry it when they refuse — the wintun precedent
/// [`WintunSource`](crate::tun_wg_command::WintunSource)).
#[cfg(windows)]
pub(crate) enum WindDivertSource {
    /// The `AERIS_WINDIVERT_DLL` diagnostic override (the live-gate
    /// precedent).
    Env,
    /// The deployment shape: `WinDivert.dll` beside the executable
    /// (the R10-D3 distribution form).
    BesideExe,
    /// The loader default (restricted search: application directory,
    /// system32 — anti DLL-hijack).
    SystemDefault,
}

#[cfg(windows)]
impl WindDivertSource {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Env => "AERIS_WINDIVERT_DLL",
            Self::BesideExe => "executable directory",
            Self::SystemDefault => "system search path",
        }
    }
}

/// TOFU pin store root (R10-D2, wintun precedent WINTUN-SEC-1):
/// `%LOCALAPPDATA%\Aeris\windivert`. One pin per load source — the
/// beside-exe and system-default DLLs may legitimately differ
/// (versions), and each source pins what it sees. `None` when
/// LOCALAPPDATA is missing: the pinned load paths then refuse
/// (fail-closed, no silent degradation to an unpinned load).
#[cfg(windows)]
fn windivert_pin_file(source: &str) -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    if base.is_empty() {
        return None;
    }
    Some(
        std::path::PathBuf::from(base)
            .join("Aeris")
            .join("windivert")
            .join(format!("{source}.sha256")),
    )
}

/// Resolve the WinDivert library: env override → beside-exe → loader
/// default (the first hit wins; every miss falls through — a missing
/// beside-exe DLL is not an error, the deployment simply is not
/// there). The chain mirrors [`resolve_wintun_library`] (the wintun
/// precedent, WINTUN-SEC-1 / R10-D2).
///
/// File-based paths are TOFU-pinned: the SHA-256 of the DLL file is
/// recorded on first trusted use and compared on every subsequent
/// load; a mismatch or an unavailable pin store refuses
/// (fail-closed). The `AERIS_WINDIVERT_DLL` env override stays
/// unpinned by design — it is the documented diagnostics/live-gate
/// precedent (the operator explicitly names the file).
#[cfg(windows)]
pub(crate) fn resolve_windivert_library()
-> Result<(aeris_windivert::WinDivertLibrary, WindDivertSource), String> {
    if let Some(path) = std::env::var_os("AERIS_WINDIVERT_DLL") {
        let library = aeris_windivert::WinDivertLibrary::load_from(std::path::Path::new(&path))
            .map_err(|err| format!("AERIS_WINDIVERT_DLL: {err}"))?;
        return Ok((library, WindDivertSource::Env));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join("WinDivert.dll");
        if candidate.exists() {
            // The file IS there: it must pass the TOFU pin (or record
            // it on first trusted use). A refusal does NOT fall
            // through to the system path — masking a
            // broken/substituted beside-exe DLL with a different
            // version would be surprising (the wintun precedent).
            let pin = windivert_pin_file("beside-exe")
                .ok_or("WinDivert.dll TOFU pin store unavailable (LOCALAPPDATA missing)")?;
            let library = aeris_windivert::WinDivertLibrary::load_pinned(&candidate, &pin)
                .map_err(|err| format!("WinDivert.dll (executable directory): {err}"))?;
            return Ok((library, WindDivertSource::BesideExe));
        }
    }
    let pin = windivert_pin_file("system-default")
        .ok_or("WinDivert.dll TOFU pin store unavailable (LOCALAPPDATA missing)")?;
    let library = aeris_windivert::WinDivertLibrary::load_default_with_tofu(&pin)
        .map_err(|err| format!("WinDivert.dll unavailable: {err}"))?;
    Ok((library, WindDivertSource::SystemDefault))
}

// ---------------------------------------------------------------------------
// tests (D-54: the recording fakes drive the lifecycle without the
// OS; the production shapes ride the Windows gate below)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun_session::PhaseOutcome;
    use aeris_tun::{InterfaceAddress, InterfaceRoute, SublayerDescriptor};
    use std::net::{IpAddr, Ipv4Addr};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Barrier;

    // ===== The injection controls (the tests flip them between the
    // operations — the fakes read them per call; the shared Arc lets
    // the root stay constructed once per scenario) =====

    #[derive(Clone, Copy, Debug, Default)]
    struct VpnControls {
        fail_start: bool,
        fail_stop: bool,
        panic_on_start: bool,
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct DpiControls {
        fail_start: bool,
        fail_stop: bool,
        fail_join: bool,
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct DnsControls {
        fail_start: bool,
        fail_stop: bool,
    }

    // ===== The recording fakes (the trait contract rides — the
    // fakes ARE implementations; every call rides the shared log) =====

    struct FakeVpn {
        log: Arc<Mutex<Vec<String>>>,
        controls: Arc<Mutex<VpnControls>>,
        state: ModuleState,
    }

    impl FakeVpn {
        fn controls_of(&self) -> VpnControls {
            *self
                .controls
                .lock()
                .expect("the controls mutex is uncontended in the tests")
        }

        fn note(&self, call: &str) {
            self.log
                .lock()
                .expect("the log mutex is uncontended in the tests")
                .push(call.to_owned());
        }
    }

    impl VpnModule for FakeVpn {
        fn start(&mut self, inputs: VpnStartInputs) -> Result<VpnStartReport, String> {
            self.note("vpn.start");
            // The transient state (the honest lattice — the panic
            // below leaves it observable).
            self.state = ModuleState::Starting;
            let controls = self.controls_of();
            if controls.panic_on_start {
                panic!("the injected start panic");
            }
            if controls.fail_start {
                self.state = ModuleState::Failed;
                return Err("the injected vpn start failure".to_owned());
            }
            self.state = ModuleState::Running;
            Ok(VpnStartReport {
                firewall_planned: inputs.wfp_plan.is_some(),
            })
        }

        fn stop(&mut self) -> Result<SessionReport, String> {
            self.note("vpn.stop");
            if self.state == ModuleState::Stopped {
                // The idempotent no-op class (the root gates it too).
                return Ok(SessionReport::default());
            }
            if self.controls_of().fail_stop {
                self.state = ModuleState::Failed;
                return Err("the injected vpn stop failure".to_owned());
            }
            self.state = ModuleState::Stopped;
            // The successful session report shape (every phase ran
            // clean — the root carries it through).
            Ok(SessionReport {
                iface_apply: PhaseOutcome::Ok,
                firewall_apply: PhaseOutcome::Ok,
                loop_ran: true,
                firewall_teardown: PhaseOutcome::Ok,
                iface_teardown: PhaseOutcome::Ok,
                ..SessionReport::default()
            })
        }

        fn state(&self) -> ModuleState {
            self.state
        }
    }

    struct FakeDpi {
        log: Arc<Mutex<Vec<String>>>,
        controls: Arc<Mutex<DpiControls>>,
        state: ModuleState,
    }

    impl FakeDpi {
        fn controls_of(&self) -> DpiControls {
            *self
                .controls
                .lock()
                .expect("the controls mutex is uncontended in the tests")
        }

        fn note(&self, call: &str) {
            self.log
                .lock()
                .expect("the log mutex is uncontended in the tests")
                .push(call.to_owned());
        }
    }

    impl DpiModule for FakeDpi {
        fn start(&mut self, inputs: DpiStartInputs) -> Result<DpiStartReport, String> {
            self.note("dpi.start");
            self.state = ModuleState::Starting;
            if self.controls_of().fail_start {
                self.state = ModuleState::Failed;
                return Err("the injected dpi start failure".to_owned());
            }
            self.state = ModuleState::Running;
            Ok(DpiStartReport {
                strategies_declared: inputs.settings.strategies.len(),
            })
        }

        fn stop(&mut self) -> Result<(), String> {
            self.note("dpi.stop");
            if self.state == ModuleState::Stopped {
                return Ok(());
            }
            if self.controls_of().fail_stop {
                self.state = ModuleState::Failed;
                return Err("the injected dpi stop failure".to_owned());
            }
            // The stop REQUEST lands the transient state; the join
            // waits (the ZapretRuntime shape).
            self.state = ModuleState::Stopping;
            Ok(())
        }

        fn join(&mut self) -> Result<(), String> {
            self.note("dpi.join");
            if self.state == ModuleState::Stopped {
                return Ok(());
            }
            if self.controls_of().fail_join {
                self.state = ModuleState::Failed;
                return Err("the injected dpi join failure".to_owned());
            }
            self.state = ModuleState::Stopped;
            Ok(())
        }

        fn state(&self) -> ModuleState {
            self.state
        }
    }

    struct FakeDns {
        log: Arc<Mutex<Vec<String>>>,
        controls: Arc<Mutex<DnsControls>>,
        state: ModuleState,
    }

    impl FakeDns {
        fn controls_of(&self) -> DnsControls {
            *self
                .controls
                .lock()
                .expect("the controls mutex is uncontended in the tests")
        }

        fn note(&self, call: &str) {
            self.log
                .lock()
                .expect("the log mutex is uncontended in the tests")
                .push(call.to_owned());
        }
    }

    impl DnsModule for FakeDns {
        fn start(&mut self) -> Result<(), String> {
            self.note("dns.start");
            self.state = ModuleState::Starting;
            if self.controls_of().fail_start {
                self.state = ModuleState::Failed;
                return Err("the injected dns start failure".to_owned());
            }
            self.state = ModuleState::Running;
            Ok(())
        }

        fn stop(&mut self) -> Result<(), String> {
            self.note("dns.stop");
            if self.state == ModuleState::Stopped {
                return Ok(());
            }
            if self.controls_of().fail_stop {
                self.state = ModuleState::Failed;
                return Err("the injected dns stop failure".to_owned());
            }
            self.state = ModuleState::Stopped;
            Ok(())
        }

        fn state(&self) -> ModuleState {
            self.state
        }
    }

    // ===== Fixtures (the plan data — pure, the tun_session shapes) =====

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

    fn wfp_plan() -> WfpPlan {
        WfpPlan {
            persistent: false,
            sublayer: SublayerDescriptor {
                display_name: "aeris-core-root-test".to_owned(),
                weight: 1,
            },
            filters: vec![],
        }
    }

    fn no_op_loop(_: StopHandle) {}

    fn vpn_inputs(with_wfp: bool) -> VpnStartInputs {
        VpnStartInputs {
            iface_plan: iface_plan(),
            wfp_plan: with_wfp.then(wfp_plan),
            run_loop: Box::new(no_op_loop),
        }
    }

    fn dpi_inputs() -> DpiStartInputs {
        DpiStartInputs {
            settings: ZapretSettings::default(),
        }
    }

    // ===== The harness (the three fakes over one shared log; the
    // controls stay reachable for the between-operation flips) =====

    struct Harness {
        root: CoreRoot,
        log: Arc<Mutex<Vec<String>>>,
        vpn: Arc<Mutex<VpnControls>>,
        dpi: Arc<Mutex<DpiControls>>,
        dns: Arc<Mutex<DnsControls>>,
    }

    fn harness() -> Harness {
        let log = Arc::new(Mutex::new(Vec::new()));
        let vpn = Arc::new(Mutex::new(VpnControls::default()));
        let dpi = Arc::new(Mutex::new(DpiControls::default()));
        let dns = Arc::new(Mutex::new(DnsControls::default()));
        let root = CoreRoot::new(
            Some(Box::new(FakeVpn {
                log: Arc::clone(&log),
                controls: Arc::clone(&vpn),
                state: ModuleState::Stopped,
            })),
            Some(Box::new(FakeDpi {
                log: Arc::clone(&log),
                controls: Arc::clone(&dpi),
                state: ModuleState::Stopped,
            })),
            Some(Box::new(FakeDns {
                log: Arc::clone(&log),
                controls: Arc::clone(&dns),
                state: ModuleState::Stopped,
            })),
        );
        Harness {
            root,
            log,
            vpn,
            dpi,
            dns,
        }
    }

    fn log_of(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        log.lock()
            .expect("the log mutex is uncontended in the tests")
            .clone()
    }

    fn set_vpn_controls(h: &Harness, controls: VpnControls) {
        *h.vpn.lock().expect("the controls mutex is uncontended") = controls;
    }

    // ===== (1) The independence (SPEC §4:43) =====

    /// Starting one module leaves the other lifecycles untouched: no
    /// calls, no state changes (the independent cycles).
    #[test]
    fn starting_one_module_leaves_the_other_lifecycles_untouched() {
        let mut h = harness();
        h.root.vpn_start(vpn_inputs(false)).expect("the vpn starts");
        assert_eq!(log_of(&h.log), vec!["vpn.start"], "only the vpn ran");
        let states = h.root.states();
        assert_eq!(states.vpn, Some(ModuleState::Running));
        assert_eq!(states.dpi, Some(ModuleState::Stopped));
        assert_eq!(states.dns, Some(ModuleState::Stopped));

        h.root.dpi_start(dpi_inputs()).expect("the dpi starts");
        h.root.dns_start().expect("the dns starts");
        assert_eq!(
            log_of(&h.log),
            vec!["vpn.start", "dpi.start", "dns.start"],
            "every start touched only its own module"
        );
        // The DPI/DNS operations left the VPN state untouched.
        let states = h.root.states();
        assert_eq!(states.vpn, Some(ModuleState::Running));
        assert_eq!(states.dpi, Some(ModuleState::Running));
        assert_eq!(states.dns, Some(ModuleState::Running));

        // The stop side stays independent too.
        h.root.dns_stop().expect("the dns stops");
        let states = h.root.states();
        assert_eq!(states.dns, Some(ModuleState::Stopped));
        assert_eq!(states.vpn, Some(ModuleState::Running));
        assert_eq!(states.dpi, Some(ModuleState::Running));
    }

    // ===== (2) The state transitions (incl. the injected failures) =====

    /// The VPN lattice: start failure → Failed; the restart from
    /// Failed succeeds (SPEC §4:43); stop failure → Failed; the
    /// cleanup retry lands Stopped.
    #[test]
    fn the_vpn_transitions_cover_the_state_lattice_with_injected_failures() {
        let mut h = harness();
        // The start failure lands Failed (the diagnostic rides).
        set_vpn_controls(
            &h,
            VpnControls {
                fail_start: true,
                ..VpnControls::default()
            },
        );
        let err = h
            .root
            .vpn_start(vpn_inputs(true))
            .expect_err("the injected start failure refuses");
        match err {
            CoreError::Failed { module, reason } => {
                assert_eq!(module, ModuleKind::Vpn);
                assert!(
                    reason.contains("injected"),
                    "the diagnostic rides: {reason}"
                );
            }
            other => panic!("the typed failure expected, got {other:?}"),
        }
        assert_eq!(h.root.states().vpn, Some(ModuleState::Failed));
        // The restart after the failure (the independent restarts).
        set_vpn_controls(&h, VpnControls::default());
        let report = h
            .root
            .vpn_start(vpn_inputs(true))
            .expect("the restart succeeds");
        assert!(
            report.firewall_planned,
            "the input-shape echo rides the report"
        );
        assert_eq!(h.root.states().vpn, Some(ModuleState::Running));
        // The stop failure lands Failed (the error keeps the reason).
        set_vpn_controls(
            &h,
            VpnControls {
                fail_stop: true,
                ..VpnControls::default()
            },
        );
        let err = h.root.vpn_stop().expect_err("the injected stop failure");
        assert!(
            matches!(
                err,
                CoreError::Failed {
                    module: ModuleKind::Vpn,
                    ..
                }
            ),
            "the typed stop failure: {err:?}"
        );
        assert_eq!(h.root.states().vpn, Some(ModuleState::Failed));
        // The cleanup retry (the stop on Failed attempts again).
        set_vpn_controls(&h, VpnControls::default());
        let report = h.root.vpn_stop().expect("the cleanup retry stops");
        assert!(
            report.succeeded(),
            "the retried stop carries the session report: {report:?}"
        );
        assert_eq!(h.root.states().vpn, Some(ModuleState::Stopped));
    }

    /// The DPI transitions: the root-level stop+join lands Stopped;
    /// the join failure lands Failed; the module-level stop/join
    /// split observes the transient Stopping (the ZapretRuntime
    /// shape).
    #[test]
    fn the_dpi_transitions_ride_the_stop_join_split() {
        let mut h = harness();
        // The module-level split: stop lands Stopping, join lands
        // Stopped (the transient state observable on the fake).
        let log = Arc::new(Mutex::new(Vec::new()));
        let controls = Arc::new(Mutex::new(DpiControls::default()));
        let mut fake = FakeDpi {
            log: Arc::clone(&log),
            controls,
            state: ModuleState::Stopped,
        };
        fake.start(dpi_inputs()).expect("the fake starts");
        assert_eq!(fake.state(), ModuleState::Running);
        fake.stop().expect("the stop request succeeds");
        assert_eq!(
            fake.state(),
            ModuleState::Stopping,
            "the request lands the transient state"
        );
        fake.join().expect("the join succeeds");
        assert_eq!(fake.state(), ModuleState::Stopped);
        // The idempotent no-ops on Stopped.
        fake.stop().expect("the no-op stop");
        assert_eq!(fake.state(), ModuleState::Stopped);
        fake.join().expect("the no-op join");
        assert_eq!(fake.state(), ModuleState::Stopped);

        // The root-level flow: stop+join atomic (Stopping not
        // observable through the root API).
        h.root.dpi_start(dpi_inputs()).expect("the dpi starts");
        h.root.dpi_stop().expect("the dpi stops");
        assert_eq!(h.root.states().dpi, Some(ModuleState::Stopped));
        // The join failure lands Failed (the error keeps the reason).
        h.root.dpi_start(dpi_inputs()).expect("the dpi restarts");
        *h.dpi.lock().expect("the controls mutex is uncontended") = DpiControls {
            fail_join: true,
            ..DpiControls::default()
        };
        let err = h.root.dpi_stop().expect_err("the injected join failure");
        assert!(
            matches!(
                err,
                CoreError::Failed {
                    module: ModuleKind::Dpi,
                    ..
                }
            ),
            "the typed join failure: {err:?}"
        );
        assert_eq!(h.root.states().dpi, Some(ModuleState::Failed));
        // The start failure lands Failed; the stop cleanup retry
        // lands Stopped.
        *h.dpi.lock().expect("the controls mutex is uncontended") = DpiControls {
            fail_start: true,
            ..DpiControls::default()
        };
        let err = h
            .root
            .dpi_start(dpi_inputs())
            .expect_err("the injected start failure");
        assert!(matches!(
            err,
            CoreError::Failed {
                module: ModuleKind::Dpi,
                ..
            }
        ));
        assert_eq!(h.root.states().dpi, Some(ModuleState::Failed));
        *h.dpi.lock().expect("the controls mutex is uncontended") = DpiControls::default();
        h.root.dpi_stop().expect("the cleanup stop succeeds");
        assert_eq!(h.root.states().dpi, Some(ModuleState::Stopped));
    }

    /// The DNS skeleton transitions: start → Running, stop →
    /// Stopped, the injected failure → Failed, the restart allowed.
    #[test]
    fn the_dns_skeleton_tracks_the_states_without_os_effects() {
        let mut h = harness();
        h.root.dns_start().expect("the dns starts");
        assert_eq!(h.root.states().dns, Some(ModuleState::Running));
        *h.dns.lock().expect("the controls mutex is uncontended") = DnsControls {
            fail_stop: true,
            ..DnsControls::default()
        };
        let err = h.root.dns_stop().expect_err("the injected stop failure");
        assert!(matches!(
            err,
            CoreError::Failed {
                module: ModuleKind::Dns,
                ..
            }
        ));
        assert_eq!(h.root.states().dns, Some(ModuleState::Failed));
        // The skeleton start/stop are infallible — the failure only
        // rides the injected fake.
        *h.dns.lock().expect("the controls mutex is uncontended") = DnsControls {
            fail_start: true,
            ..DnsControls::default()
        };
        let err = h.root.dns_start().expect_err("the injected start failure");
        assert!(matches!(
            err,
            CoreError::Failed {
                module: ModuleKind::Dns,
                ..
            }
        ));
        assert_eq!(h.root.states().dns, Some(ModuleState::Failed));
    }

    // ===== (3) The shutdown order + idempotency =====

    /// shutdown_all stops VPN → DPI → DNS (the log proves the order;
    /// the DPI rides the stop+join pair) and the repeated call is the
    /// no-op class on stopped modules.
    #[test]
    fn shutdown_all_stops_in_contract_order_and_is_idempotent() {
        let mut h = harness();
        h.root.vpn_start(vpn_inputs(true)).expect("the vpn starts");
        h.root.dpi_start(dpi_inputs()).expect("the dpi starts");
        h.root.dns_start().expect("the dns starts");
        let report = h.root.shutdown_all();
        assert_eq!(
            log_of(&h.log),
            vec![
                "vpn.start",
                "dpi.start",
                "dns.start",
                "vpn.stop",
                "dpi.stop",
                "dpi.join",
                "dns.stop",
            ],
            "the shutdown order (VPN → DPI → DNS; the DPI stop+join pair)"
        );
        assert_eq!(
            report,
            ShutdownReport {
                vpn: ShutdownOutcome::Stopped,
                dpi: ShutdownOutcome::Stopped,
                dns: ShutdownOutcome::Stopped,
            }
        );
        assert_eq!(
            h.root.states(),
            ModuleStates {
                vpn: Some(ModuleState::Stopped),
                dpi: Some(ModuleState::Stopped),
                dns: Some(ModuleState::Stopped),
            }
        );
        // The idempotent repeat: the no-op class on Stopped — no
        // module calls, every outcome Skipped.
        let again = h.root.shutdown_all();
        assert_eq!(again, ShutdownReport::default(), "every outcome Skipped");
        assert_eq!(
            log_of(&h.log).len(),
            7,
            "the second shutdown made no module calls"
        );
    }

    // ===== (4) The best-effort shutdown =====

    /// A failing stop does not block the other modules: the failure
    /// records into the report, the other modules still stop.
    #[test]
    fn a_failing_stop_does_not_block_the_other_modules() {
        let mut h = harness();
        h.root.vpn_start(vpn_inputs(false)).expect("the vpn starts");
        h.root.dpi_start(dpi_inputs()).expect("the dpi starts");
        h.root.dns_start().expect("the dns starts");
        set_vpn_controls(
            &h,
            VpnControls {
                fail_stop: true,
                ..VpnControls::default()
            },
        );
        let report = h.root.shutdown_all();
        match report.vpn {
            ShutdownOutcome::Failed(reason) => {
                assert!(
                    reason.contains("injected"),
                    "the report keeps the error: {reason}"
                );
            }
            other => panic!("the vpn failure expected, got {other:?}"),
        }
        assert_eq!(report.dpi, ShutdownOutcome::Stopped);
        assert_eq!(report.dns, ShutdownOutcome::Stopped);
        // The other modules stopped despite the VPN failure.
        let log = log_of(&h.log);
        assert!(
            log.contains(&"dpi.stop".to_owned()),
            "the dpi still stopped: {log:?}"
        );
        assert!(
            log.contains(&"dns.stop".to_owned()),
            "the dns still stopped: {log:?}"
        );
        let states = h.root.states();
        assert_eq!(states.vpn, Some(ModuleState::Failed));
        assert_eq!(states.dpi, Some(ModuleState::Stopped));
        assert_eq!(states.dns, Some(ModuleState::Stopped));
    }

    // ===== (5) The double start refusal =====

    /// A double start refuses WITHOUT a second module call (the root
    /// gates on the state; the module stays untouched).
    #[test]
    fn a_double_start_refuses_without_a_second_module_call() {
        let mut h = harness();
        h.root
            .vpn_start(vpn_inputs(false))
            .expect("the first start");
        let err = h
            .root
            .vpn_start(vpn_inputs(false))
            .expect_err("the double start refuses");
        assert_eq!(err, CoreError::Busy(ModuleKind::Vpn));
        let starts = log_of(&h.log)
            .iter()
            .filter(|call| *call == "vpn.start")
            .count();
        assert_eq!(starts, 1, "the module saw ONE start call");
        assert_eq!(h.root.states().vpn, Some(ModuleState::Running));
        // The same grammar on the DPI and the DNS.
        h.root.dpi_start(dpi_inputs()).expect("the dpi starts");
        assert_eq!(
            h.root.dpi_start(dpi_inputs()),
            Err(CoreError::Busy(ModuleKind::Dpi))
        );
        h.root.dns_start().expect("the dns starts");
        assert_eq!(h.root.dns_start(), Err(CoreError::Busy(ModuleKind::Dns)));
    }

    // ===== (6) The stop-on-stopped no-op =====

    /// Stopping a stopped module is the no-op class: the root gates
    /// (no module call), the repeat stays idempotent, the VPN stop
    /// carries the empty report.
    #[test]
    fn stopping_a_stopped_module_is_the_noop_class() {
        let mut h = harness();
        let report = h.root.vpn_stop().expect("the no-op vpn stop");
        assert_eq!(
            report,
            SessionReport::default(),
            "the empty report states the no-op"
        );
        h.root.dpi_stop().expect("the no-op dpi stop");
        h.root.dns_stop().expect("the no-op dns stop");
        assert!(log_of(&h.log).is_empty(), "the root gated the no-ops");
        // The idempotent repeat.
        h.root.vpn_stop().expect("the repeat no-op");
        h.root.dpi_stop().expect("the repeat no-op");
        h.root.dns_stop().expect("the repeat no-op");
        assert!(log_of(&h.log).is_empty(), "the repeat made no module calls");
    }

    // ===== The absent modules =====

    /// The absent module refuses its operations (ModuleAbsent) and
    /// skips inside the shutdown (the no-op class).
    #[test]
    fn absent_modules_refuse_operations_and_shutdown_noops() {
        let mut root = CoreRoot::new(None, None, None);
        assert_eq!(
            root.states(),
            ModuleStates::default(),
            "every module absent"
        );
        assert_eq!(
            root.vpn_start(vpn_inputs(false)),
            Err(CoreError::ModuleAbsent(ModuleKind::Vpn))
        );
        assert_eq!(
            root.vpn_stop(),
            Err(CoreError::ModuleAbsent(ModuleKind::Vpn))
        );
        assert_eq!(
            root.dpi_start(dpi_inputs()),
            Err(CoreError::ModuleAbsent(ModuleKind::Dpi))
        );
        assert_eq!(
            root.dpi_stop(),
            Err(CoreError::ModuleAbsent(ModuleKind::Dpi))
        );
        assert_eq!(
            root.dns_start(),
            Err(CoreError::ModuleAbsent(ModuleKind::Dns))
        );
        assert_eq!(
            root.dns_stop(),
            Err(CoreError::ModuleAbsent(ModuleKind::Dns))
        );
        // The shutdown over absent modules: every outcome Skipped.
        assert_eq!(root.shutdown_all(), ShutdownReport::default());
    }

    // ===== (7) The serialization robustness =====

    /// A panicking operation poisons the mutex but never strands the
    /// root: the next operations recover (the state machines are the
    /// truth, never the lock) and the lifecycle continues.
    #[test]
    fn a_panicking_operation_poisons_but_never_strands_the_root() {
        let mut h = harness();
        set_vpn_controls(
            &h,
            VpnControls {
                panic_on_start: true,
                ..VpnControls::default()
            },
        );
        let outcome = catch_unwind(AssertUnwindSafe(|| h.root.vpn_start(vpn_inputs(false))));
        assert!(outcome.is_err(), "the panic propagates to the caller");
        // The mutex poisoned: the snapshot recovers (the panic
        // landed mid-start — the transient state stays observable).
        assert_eq!(h.root.states().vpn, Some(ModuleState::Starting));
        // The stop recovers the module (Starting ≠ Stopped → the
        // attempt lands Stopped).
        h.root.vpn_stop().expect("the poison recovery stop");
        assert_eq!(h.root.states().vpn, Some(ModuleState::Stopped));
        // The lifecycle continues after the recovery.
        set_vpn_controls(&h, VpnControls::default());
        h.root
            .vpn_start(vpn_inputs(false))
            .expect("the restart after the recovery");
        assert_eq!(h.root.states().vpn, Some(ModuleState::Running));
        h.root.vpn_stop().expect("the clean stop");
        assert_eq!(h.root.states().vpn, Some(ModuleState::Stopped));
    }

    /// The concurrent operations serialize: the outer shared handle +
    /// the barrier race four threads over the same [start, stop]
    /// sequence — the module calls strictly alternate (start lands
    /// only from Stopped, stop only from non-Stopped), the final
    /// state stays consistent and the mutex never strands.
    #[test]
    fn concurrent_operations_serialize_and_leave_a_consistent_root() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let root = Arc::new(Mutex::new(CoreRoot::new(
            Some(Box::new(FakeVpn {
                log: Arc::clone(&log),
                controls: Arc::new(Mutex::new(VpnControls::default())),
                state: ModuleState::Stopped,
            })),
            None,
            None,
        )));
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let root = Arc::clone(&root);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                // The same sequence from every thread (the result
                // shapes vary — the invariants below do not).
                let _ = root
                    .lock()
                    .expect("the outer mutex recovers from any panic")
                    .vpn_start(vpn_inputs(false));
                let _ = root
                    .lock()
                    .expect("the outer mutex recovers from any panic")
                    .vpn_stop();
            }));
        }
        for handle in handles {
            handle.join().expect("the worker threads complete");
        }
        let calls = log_of(&log);
        let starts = calls.iter().filter(|call| *call == "vpn.start").count();
        let stops = calls.iter().filter(|call| *call == "vpn.stop").count();
        // The module start lands only from Stopped, the module stop
        // only from non-Stopped — the logged calls strictly
        // alternate and the count stays balanced (every start is
        // followed by a stop before the next start; the global last
        // operation is a stop).
        assert_eq!(starts, stops, "the calls alternate: {calls:?}");
        assert!(starts >= 1, "at least one start landed: {calls:?}");
        // The final state: Stopped (the global last operation is a
        // stop) and the root still answers.
        assert_eq!(
            root.lock()
                .expect("the outer mutex recovers from any panic")
                .states()
                .vpn,
            Some(ModuleState::Stopped)
        );
    }

    // ===== The production shapes (Windows gate — the deterministic
    // half: the empty plan rides ZERO OS calls, no privileges) =====

    /// The production VPN wrapper runs the minimal session through
    /// the REAL composition: the empty plan touches nothing (the
    /// apply/teardown loops stay empty), the firewall skips (no
    /// plan), the loop driver is a no-op — the full lifecycle rides
    /// a dedicated thread without privileges.
    #[cfg(windows)]
    #[test]
    fn the_production_vpn_wrapper_runs_a_minimal_session_without_privileges() {
        let mut module = WindowsVpnModule::new("aeris-core-root-test");
        assert_eq!(module.state(), ModuleState::Stopped);
        let minimal = || VpnStartInputs {
            iface_plan: InterfaceConfigPlan::default(),
            wfp_plan: None,
            run_loop: Box::new(|_: StopHandle| {}),
        };
        let report = module
            .start(minimal())
            .expect("the minimal session starts (the empty plan touches nothing)");
        assert!(!report.firewall_planned);
        assert_eq!(module.state(), ModuleState::Running);
        // The double start refuses (the module-level gate).
        assert!(module.start(minimal()).is_err(), "no double start");
        let session = module.stop().expect("the session stops");
        assert!(
            session.succeeded(),
            "the minimal session report: {session:?}"
        );
        assert_eq!(module.state(), ModuleState::Stopped);
        // The idempotent no-op stop.
        assert_eq!(
            module.stop().expect("the no-op stop"),
            SessionReport::default()
        );
        // The restart after the clean stop.
        module.start(minimal()).expect("the restart succeeds");
        assert!(module.stop().expect("the restart stops").succeeded());
    }

    // ===== The startup reporting discipline (11-1c — the recording
    // fakes gate the channel outcomes without the OS; the production
    // path rides the real drivers on the session thread) =====

    /// The recording interface fake (the tun_session fixture shape —
    /// every call rides the shared log; the failure flag injects the
    /// phase (a) exhaustion shape).
    #[cfg(windows)]
    struct StartupIface {
        log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        fail: bool,
    }

    #[cfg(windows)]
    impl aeris_tun::InterfaceOps for StartupIface {
        fn set_address(
            &mut self,
            _if_index: u32,
            _addr: std::net::IpAddr,
            _prefix_len: u8,
        ) -> Result<(), String> {
            self.step("set_address")
        }
        fn delete_address(
            &mut self,
            _if_index: u32,
            _addr: std::net::IpAddr,
            _prefix_len: u8,
        ) -> Result<(), String> {
            self.step("delete_address")
        }
        fn add_route(
            &mut self,
            _if_index: u32,
            _dest: std::net::IpAddr,
            _prefix_len: u8,
            _next_hop: std::net::IpAddr,
            _metric: u32,
        ) -> Result<(), String> {
            self.step("add_route")
        }
        fn delete_route(
            &mut self,
            _if_index: u32,
            _dest: std::net::IpAddr,
            _prefix_len: u8,
            _next_hop: std::net::IpAddr,
        ) -> Result<(), String> {
            self.step("delete_route")
        }
        fn set_dns(&mut self, _if_index: u32, _servers: &[std::net::IpAddr]) -> Result<(), String> {
            self.step("set_dns")
        }
        fn set_nlmtu(&mut self, _if_index: u32, _nlmtu: u32) -> Result<(), String> {
            self.step("set_nlmtu")
        }
    }

    #[cfg(windows)]
    impl StartupIface {
        fn step(&self, name: &str) -> Result<(), String> {
            self.log.borrow_mut().push(name.to_owned());
            if self.fail {
                Err(format!("the {name} operation failed (injected)"))
            } else {
                Ok(())
            }
        }
    }

    /// The recording firewall fake (apply/teardown ride the shared
    /// log; the failure flags inject the (б)/(г) error shapes).
    #[cfg(windows)]
    struct StartupWfp {
        log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        fail_apply: bool,
    }

    #[cfg(windows)]
    impl aeris_tun::WfpSessionOps for StartupWfp {
        fn apply_wfp(&mut self, _plan: &WfpPlan) -> Result<(), String> {
            self.log.borrow_mut().push("wfp_apply".to_owned());
            if self.fail_apply {
                Err("the wfp apply failed (injected)".to_owned())
            } else {
                Ok(())
            }
        }
        fn teardown_wfp(&mut self) -> Result<(), String> {
            self.log.borrow_mut().push("wfp_teardown".to_owned());
            Ok(())
        }
    }

    /// The one-address/one-route interface plan (the tun_session
    /// fixture shape — the apply order exercises both phases).
    #[cfg(windows)]
    fn startup_iface_plan() -> InterfaceConfigPlan {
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

    #[cfg(windows)]
    fn no_op_startup_scheduler(_: std::time::Duration) {}

    /// The success path: the loop-entry confirmation rides the
    /// channel — the loop body observes it ALREADY buffered (the
    /// confirmation was sent BEFORE the loop entry: the order the
    /// synchronous start relies on).
    #[cfg(windows)]
    #[test]
    fn the_startup_confirmation_rides_the_loop_entry() {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut iface = StartupIface {
            log: std::rc::Rc::clone(&log),
            fail: false,
        };
        let plan = startup_iface_plan();
        let (tx, rx) = std::sync::mpsc::channel();
        let loop_log = std::rc::Rc::clone(&log);
        let report = compose_with_startup_report(
            &mut iface,
            &plan,
            None::<&mut StartupWfp>,
            None,
            &mut no_op_startup_scheduler,
            // The loop body consumes the confirmation from the channel
            // — it must already be buffered when the loop runs.
            move || {
                let observed = rx.try_recv();
                loop_log.borrow_mut().push(format!("loop_saw_{observed:?}"));
            },
            &tx,
        );
        assert!(report.succeeded(), "the minimal cycle succeeds: {report:?}");
        assert_eq!(
            *log.borrow(),
            vec![
                "set_address",
                "add_route",
                "loop_saw_Ok(PhasesApplied)",
                // The success path still rides the phase (г) flush:
                // the interface reversal (routes/addresses reverse).
                "delete_route",
                "delete_address",
            ],
            "the phases applied, then the confirmation preceded the loop body"
        );
    }

    /// The phase (a) failure surfaces through the startup channel —
    /// the loop never runs, nothing was applied (no teardown).
    #[cfg(windows)]
    #[test]
    fn the_phase_a_failure_surfaces_through_the_startup_channel() {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut iface = StartupIface {
            log: std::rc::Rc::clone(&log),
            fail: true,
        };
        let plan = startup_iface_plan();
        let (tx, rx) = std::sync::mpsc::channel();
        let report = compose_with_startup_report(
            &mut iface,
            &plan,
            None::<&mut StartupWfp>,
            None,
            &mut no_op_startup_scheduler,
            || panic!("the loop must never run after a phase (a) failure"),
            &tx,
        );
        assert_eq!(report.iface_apply, crate::tun_session::PhaseOutcome::Failed);
        match rx.recv().expect("the failure rides the channel") {
            VpnStartupOutcome::PhaseFailed(reason) => {
                assert!(
                    reason.contains("set_address"),
                    "the phase diagnostic rides: {reason}"
                );
            }
            other => panic!("the phase failure expected, got {other:?}"),
        }
    }

    /// The phase (б) failure surfaces through the startup channel —
    /// the interface phase rolled back through the DrainGuard (the
    /// composition discipline untouched), the loop never runs.
    #[cfg(windows)]
    #[test]
    fn the_phase_b_failure_surfaces_and_the_rollback_rides() {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut iface = StartupIface {
            log: std::rc::Rc::clone(&log),
            fail: false,
        };
        let mut wfp = StartupWfp {
            log: std::rc::Rc::clone(&log),
            fail_apply: true,
        };
        let plan = startup_iface_plan();
        let fw_plan = wfp_plan();
        let (tx, rx) = std::sync::mpsc::channel();
        let report = compose_with_startup_report(
            &mut iface,
            &plan,
            Some(&mut wfp),
            Some(&fw_plan),
            &mut no_op_startup_scheduler,
            || panic!("the loop must never run after a phase (б) failure"),
            &tx,
        );
        assert_eq!(
            report.firewall_apply,
            crate::tun_session::PhaseOutcome::Failed
        );
        match rx.recv().expect("the failure rides the channel") {
            VpnStartupOutcome::PhaseFailed(reason) => {
                assert!(
                    reason.contains("wfp"),
                    "the phase diagnostic rides: {reason}"
                );
            }
            other => panic!("the phase failure expected, got {other:?}"),
        }
        assert_eq!(
            *log.borrow(),
            vec![
                "set_address",
                "add_route",
                "wfp_apply",
                "delete_route",
                "delete_address",
            ],
            "the rollback reversed the interface phase; no loop"
        );
    }

    /// The mismatched firewall pair (ops without plan) fails closed
    /// BEFORE anything runs — the failure rides the startup channel
    /// too (the composition's own validation class).
    #[cfg(windows)]
    #[test]
    fn the_mismatched_firewall_inputs_surface_through_the_startup_channel() {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut iface = StartupIface {
            log: std::rc::Rc::clone(&log),
            fail: false,
        };
        let mut wfp = StartupWfp {
            log: std::rc::Rc::clone(&log),
            fail_apply: false,
        };
        let plan = startup_iface_plan();
        let (tx, rx) = std::sync::mpsc::channel();
        let report = compose_with_startup_report(
            &mut iface,
            &plan,
            Some(&mut wfp),
            None,
            &mut no_op_startup_scheduler,
            || panic!("the loop must never run on a mismatched input"),
            &tx,
        );
        assert!(!report.succeeded());
        assert!(log.borrow().is_empty(), "nothing ran at all");
        match rx.recv().expect("the failure rides the channel") {
            VpnStartupOutcome::PhaseFailed(_) => {}
            other => panic!("the phase failure expected, got {other:?}"),
        }
    }

    // ===== The WinDivert delivery resolution (стадия 4, срез 12-13:
    // labels/pin-store shape — без OS-эффектов; сам загрузчик жив
    // за live-гейтом AERIS_WINDIVERT_DLL) =====

    /// The diagnostics labels stay stable (the summary posture —
    /// never the full path).
    #[cfg(windows)]
    #[test]
    fn the_windivert_source_labels_are_stable() {
        assert_eq!(WindDivertSource::Env.label(), "AERIS_WINDIVERT_DLL");
        assert_eq!(WindDivertSource::BesideExe.label(), "executable directory");
        assert_eq!(
            WindDivertSource::SystemDefault.label(),
            "system search path"
        );
    }

    /// The pin-store shape rides the wintun precedent (D-28
    /// per-user): `%LOCALAPPDATA%\Aeris\windivert\<source>.sha256`.
    #[cfg(windows)]
    #[test]
    fn the_windivert_pin_file_rides_the_per_user_store() {
        if std::env::var_os("LOCALAPPDATA").is_none() {
            eprintln!("skip: LOCALAPPDATA missing (the pin store refuses — fail-closed)");
            return;
        }
        let pin = windivert_pin_file("beside-exe").expect("the store resolves");
        assert!(
            pin.ends_with(r"Aeris\windivert\beside-exe.sha256"),
            "{}",
            pin.display()
        );
    }

    /// A missing DLL path refuses (the loader grammar - the same
    /// call the env leg of the resolver makes; no env mutation, no
    /// OS effects beyond the failed load).
    #[cfg(windows)]
    #[test]
    fn a_missing_windivert_path_refuses() {
        let missing = std::env::temp_dir().join("aeris-core-test-absent-WinDivert.dll");
        assert!(
            aeris_windivert::WinDivertLibrary::load_from(&missing).is_err(),
            "the absent DLL refuses"
        );
    }

    /// AUD-T5-04: честный вывод состояния DPI — спонтанная смерть
    /// цикла (класс `Died`) поверх записанного `Running` читается
    /// `Failed`; остальные пары — записанное состояние как есть.
    #[cfg(windows)]
    #[test]
    fn honest_dpi_state_maps_spontaneous_death_to_failed() {
        use crate::zapret_runtime::RuntimeLiveness;
        // Спонтанная смерть поверх `Running` — честно `Failed`.
        assert_eq!(
            honest_dpi_state(ModuleState::Running, RuntimeLiveness::Died),
            ModuleState::Failed
        );
        // Покой по стоп-запросу / живой тред — записанное состояние.
        assert_eq!(
            honest_dpi_state(ModuleState::Running, RuntimeLiveness::Stopped),
            ModuleState::Running
        );
        assert_eq!(
            honest_dpi_state(ModuleState::Running, RuntimeLiveness::Running),
            ModuleState::Running
        );
        // Переходные/терминальные классы — как записаны (вывод
        // трогает ТОЛЬКО `Running`).
        for recorded in [
            ModuleState::Stopped,
            ModuleState::Starting,
            ModuleState::Stopping,
            ModuleState::Failed,
        ] {
            assert_eq!(honest_dpi_state(recorded, RuntimeLiveness::Died), recorded);
        }
    }
}
