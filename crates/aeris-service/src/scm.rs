//! SCM glue for `AerisSvc` (Windows only; D-62 naming, SYS-01 lifecycle).
//!
//! ServiceMain pattern: `StartServiceCtrlDispatcherW` on the main thread,
//! `RegisterServiceCtrlHandlerExW` for STOP/PRESHUTDOWN/SHUTDOWN/
//! INTERROGATE, `SetServiceStatus` transitions START_PENDING → RUNNING →
//! STOPPED. The control handler only sets the stop flag; the supervisor
//! loop owns child termination (single-threaded ownership, no races).
//!
//! Honest skeleton status (slice 12-3c-i): endpoint-B hosting landed
//! (the service hosts `\\.\pipe\aeris.core.v1` with a SYSTEM-only DACL,
//! launches `aeris-core.exe service`) and endpoint-A hosting landed
//! with the service-mode split (lifecycle methods route to the core
//! through B; config/profile/rules are served locally — the service
//! hosts the `ProfileStore`). Slice 12-3c-i adds the service
//! observability/recovery cluster: the Event Log channel
//! ([`crate::eventlog`]), the `core.unavailable` session close on
//! endpoint-B registration loss (IPC-CONTRACT §6) and the safe-cycle
//! wiring for the §7 version incompatibility; slice 12-3c-ii adds the
//! console-session DACL watcher ([`crate::dacl_watch`], `session.reset`
//! — IPC-CONTRACT §2); slice 12-3c-iii landed the live ELEVATED gate
//! (`AERIS_SVC_LIVE`) and the DACL-application fix; slices 12-6a/12-6a-1/12-6a-2
//! land the config-snapshot flow to the worker over endpoint B
//! (`core.config.sync` — IPC-CONTRACT §4), its Event Log
//! observability (1009/1010) and the testable sync seam (`sync_once`,
//! D-54).

#![allow(unsafe_code)] // M-06: boundary-модуль — SAFETY на каждый сайт
use crate::dacl_watch::DaclWatcher;
use crate::eventlog::{ServiceEvent, report};
use crate::policy::{RestartPolicy, SupervisorAction};
use crate::supervisor::{RealLauncher, SupervisorHooks, SupervisorOutcome, run};
use aeris_config::{ConfigDocument, ConfigSnapshot, ProfileStore, StoreError, UserRules};
use aeris_ipc::contract::RunMode;
use aeris_ipc::contract::{CORE_CONFIG_SYNC_METHOD, streams};
use aeris_ipc::core_channel::{CoreChannelOptions, CoreChannelServer, CoreRegistration};
use aeris_ipc::dispatch::CoreForward;
use aeris_ipc::server::{IpcServer, ServerOptions};
use aeris_ipc::winpipe::{api_dacl_sddl_for, console_user_sid};
use serde_json::json;
use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

/// Set by the control handler; polled by the supervisor loop.
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Latest control channel (set in `service_main`, read by [`set_status`]).
static SERVICE_STATUS_HANDLE_REF: AtomicPtr<std::ffi::c_void> =
    AtomicPtr::new(std::ptr::null_mut());

/// Wide SCM name (D-62: ASCII `AerisSvc`), NUL-terminated.
const SERVICE_NAME_W: [u16; 9] = {
    let bytes = b"AerisSvc";
    let mut buf = [0u16; 9];
    let mut i = 0;
    while i < bytes.len() {
        buf[i] = bytes[i] as u16;
        i += 1;
    }
    buf
};

/// Skeleton service-specific exit codes (Event Log channel lands in 12-3c).
const EXIT_SAFE_MODE: u32 = 31;

/// Skeleton initial profile (slice 12-3b-ii): synthetic minimal document —
/// the service must host a VALID initial snapshot for its A-side config
/// surface (`config.snapshot.get`/`profile.*`/user rules) until real
/// config-file loading lands (CONFIGURATION — a later stage). No real
/// credentials or endpoints (the aeris-ipc demo-server precedent).
const SKELETON_CONFIG: &str = "mode: rule\nmixed-port: 7890\n";

/// Console-session observation cadence for the DACL watcher (slice
/// 12-3c-ii; the stability threshold in [`DaclWatcher`] decides when a
/// change is real — ~2 s worst case, the contract pins no latency).
const DACL_WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// Config-sync observation cadence + push deadline (slice 12-6a): the
/// same 250 ms cadence as the core watch; the deadline bounds a hung
/// worker (the session survives — the `issue_command` Timeout contract).
const CONFIG_SYNC_POLL: Duration = Duration::from_millis(250);
const CONFIG_SYNC_TIMEOUT: Duration = Duration::from_secs(5);

/// Builds the service's local [`ProfileStore`] (slice 12-3b-ii): the
/// skeleton initial profile. Errors are diagnostic strings (no secrets —
/// the document is synthetic; the same redaction discipline as dispatch).
fn skeleton_store() -> Result<Arc<ProfileStore>, String> {
    let document = ConfigDocument::parse(SKELETON_CONFIG.to_owned())
        .map_err(|error| format!("skeleton config: {error}"))?;
    ProfileStore::new(document, UserRules::default())
        .map(Arc::new)
        .map_err(|error| format!("profile store: {error}"))
}

/// Runs the service dispatcher (blocks until the service stops). Returns
/// the process exit code.
pub fn run_as_service() -> u32 {
    unsafe {
        let entries: [SERVICE_TABLE_ENTRYW; 2] = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: SERVICE_NAME_W.as_ptr() as *mut u16,
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        if StartServiceCtrlDispatcherW(entries.as_ptr()) == 0 {
            return windows_sys::Win32::Foundation::GetLastError();
        }
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    unsafe {
        let handle = RegisterServiceCtrlHandlerExW(
            SERVICE_NAME_W.as_ptr() as *mut u16,
            Some(ctrl_handler),
            std::ptr::null_mut(),
        );
        if handle.is_null() {
            // Without a control channel the SCM kills us on timeout anyway;
            // exit immediately.
            return;
        }
        SERVICE_STATUS_HANDLE_REF.store(handle, Ordering::Relaxed);
        set_status(SERVICE_START_PENDING, 0, 0, Some(10_000));

        // Endpoint B (slice 12-3b): host the service↔core control
        // channel BEFORE the first core launch — the worker connects as
        // soon as it starts (`aeris-core.exe service`). The channel is
        // SYSTEM-only by DACL (contract §4); the SCM service mode is
        // its only host (the foreground mode supervises plain core
        // runs — decision 12-3b).
        let core_channel = match CoreChannelServer::start(CoreChannelOptions::default()) {
            Ok(channel) => Arc::new(channel),
            Err(err) => {
                eprintln!("aeris-svc: cannot host endpoint B: {err}");
                // 1083 = ERROR_SERVICE_NOT_ACTIVE: without the control
                // channel the service cannot supervise (the same
                // startup-failure class as a missing core launcher).
                set_status(SERVICE_STOPPED, 1083, 0, None);
                return;
            }
        };
        // Endpoint A (slice 12-3b-ii): host the client API in service
        // mode — the contract surface clients see (contract §2: the
        // service IS the trusted front door). The service-mode split:
        // lifecycle methods (§8.1) route to the core through endpoint
        // B; config/profile/rules are served locally (the service
        // hosts the ProfileStore). The default DACL applies (SYSTEM +
        // Administrators + console session — contract §2); capability
        // gates run BEFORE dispatch, so forwarding never bypasses
        // them (§1 п.4 — same gates, no bypass).
        let store = match skeleton_store() {
            Ok(store) => store,
            Err(err) => {
                eprintln!("aeris-svc: skeleton profile store unavailable: {err}");
                // 1083 = ERROR_SERVICE_NOT_ACTIVE: the config surface
                // cannot bootstrap (the same startup-failure class).
                set_status(SERVICE_STOPPED, 1083, 0, None);
                return;
            }
        };
        // The config-sync thread (slice 12-6a) reads the SAME store the
        // A-side surface serves (one authority — owner decision (a)).
        let store_for_sync = Arc::clone(&store);
        let api_server = match IpcServer::start(
            store,
            ServerOptions {
                mode: RunMode::Service,
                core_forward: Some(Arc::clone(&core_channel) as Arc<dyn CoreForward>),
                ..Default::default()
            },
        ) {
            Ok(server) => Arc::new(server),
            Err(err) => {
                eprintln!("aeris-svc: cannot host endpoint A: {err}");
                // 1083 = ERROR_SERVICE_NOT_ACTIVE: without the client
                // endpoint the service cannot serve (same class).
                set_status(SERVICE_STOPPED, 1083, 0, None);
                return;
            }
        };
        // The bootstrap is complete: both endpoints are hosted (slice
        // 12-3c-i — Event Log; the skeleton also keeps the stderr
        // diagnostics). The core watch starts HERE — after both
        // endpoints exist (it needs B and A) and before the first core
        // launch (it must see the first registration).
        report(&ServiceEvent::ServiceStarted);
        spawn_core_watch(Arc::clone(&core_channel), Arc::clone(&api_server));
        // The config-sync thread (slice 12-6a; owner decision (a)):
        // pushes the service's current snapshot to the registered
        // worker on registration and on every generation change.
        spawn_config_sync(Arc::clone(&core_channel), Arc::clone(&store_for_sync));
        // The DACL watcher starts with the bootstrap (slice 12-3c-ii):
        // it observes the console-session source and re-derives endpoint
        // A on a stabilized change (contract §2).
        spawn_dacl_watch(Arc::clone(&api_server));

        let mut launcher = match RealLauncher::beside_self() {
            // Slice 12-3b: the core child runs in endpoint-B worker
            // mode; the control channel above hosts its registration.
            Ok(l) => l.with_args(vec![OsString::from("service")]),
            Err(err) => {
                eprintln!("aeris-svc: core launcher unavailable: {err}");
                // 1083 = ERROR_SERVICE_NOT_ACTIVE (no valid core beside us).
                set_status(SERVICE_STOPPED, 1083, 0, None);
                return;
            }
        };

        let mut hooks = ScmHooks {
            reported_running: false,
            channel: Arc::clone(&core_channel),
        };
        let outcome = run(
            &mut launcher,
            &RestartPolicy::default(),
            &STOP_REQUESTED,
            &mut hooks,
        );
        // The client surfaces end AFTER supervision (slice 12-3b-ii):
        // endpoint A stops accepting sessions, then endpoint B's
        // session ends (the worker observes the disconnect; the Drop
        // impls are the backstop). Semantics of a forwarded
        // core.shutdown: it EXITS THE WORKER, and the supervisor
        // restarts the core per its policy — the service keeps the
        // core alive (SYS-01); the service-level stop is the SCM
        // lifecycle (STOP/PRESHUTDOWN above), never the client method.
        api_server.shutdown();
        match outcome {
            SupervisorOutcome::Stopped => {
                eprintln!("aeris-svc: stopped");
                report(&ServiceEvent::ServiceStopped);
                set_status(SERVICE_STOPPED, 0, 0, None);
            }
            SupervisorOutcome::SafeMode { .. } => {
                // ARCHITECTURE §8: the reason must be logged — slice
                // 12-3c-i lands the Event Log channel; the reason was
                // already reported (Event Log + stderr) by the
                // `on_safe_mode` hook before the outcome.
                set_status(SERVICE_STOPPED, 0, EXIT_SAFE_MODE, None);
            }
        }
    }
}

unsafe extern "system" fn ctrl_handler(
    control: u32,
    _event: u32,
    _data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            STOP_REQUESTED.store(true, Ordering::Relaxed);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        // Skeleton: other controls are ignored, not fatal.
        _ => NO_ERROR,
    }
}

/// Reports a status transition to the SCM.
///
/// # Safety
/// Must only be called after `RegisterServiceCtrlHandlerExW` succeeded
/// (handle stored in [`SERVICE_STATUS_HANDLE_REF`]); a null handle makes
/// `SetServiceStatus` fail silently — the skeleton never crashes on it.
unsafe fn set_status(state: u32, win32_exit: u32, specific_exit: u32, wait_hint_ms: Option<u32>) {
    unsafe {
        let status = SERVICE_STATUS {
            dwServiceType: 0x10, // SERVICE_WIN32_OWN_PROCESS
            dwCurrentState: state,
            dwControlsAccepted: (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN),
            dwWin32ExitCode: win32_exit,
            dwServiceSpecificExitCode: specific_exit,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint_ms.unwrap_or(0),
        };
        let handle = SERVICE_STATUS_HANDLE_REF.load(Ordering::Relaxed) as SERVICE_STATUS_HANDLE;
        SetServiceStatus(handle, &status);
    }
}

/// Hooks (slice 12-3c-i): SCM RUNNING transition on the first launch,
/// the Event Log channel for the lifecycle events and the §7 fatal
/// signal (endpoint-B version incompatibility — a deterministic
/// condition the restart loop cannot heal).
struct ScmHooks {
    reported_running: bool,
    channel: Arc<CoreChannelServer>,
}

impl SupervisorHooks for ScmHooks {
    fn on_action(&mut self, action: &SupervisorAction) {
        if !self.reported_running && *action == SupervisorAction::StartCore {
            self.reported_running = true;
            // SAFETY: called from the service thread after the control
            // channel is registered (service_main stores the handle before
            // the loop starts).
            unsafe { set_status(SERVICE_RUNNING, 0, 0, None) };
        }
        match action {
            SupervisorAction::StartCore => report(&ServiceEvent::CoreStarted),
            SupervisorAction::WaitBackoff { attempt, delay } => {
                report(&ServiceEvent::RestartScheduled {
                    attempt: *attempt,
                    delay_ms: delay.as_millis() as u64,
                })
            }
            _ => {}
        }
    }
    fn on_core_exited(&mut self, uptime: Duration) {
        report(&ServiceEvent::CoreExited {
            uptime_ms: uptime.as_millis() as u64,
        });
    }
    fn on_safe_mode(&mut self, reason: &str) {
        eprintln!("aeris-svc: SAFE MODE — {reason}");
        report(&ServiceEvent::SafeMode {
            reason: reason.to_owned(),
        });
    }
    fn fatal_reason(&mut self) -> Option<String> {
        // §7: version incompatibility is deterministic — relaunching
        // cannot heal it, so the safe cycle halts immediately instead
        // of spending the restart budget (slice 12-3c-i). A successful
        // registration CLEARS the recorded reason (the channel pins
        // that), so the signal reflects the LATEST session outcome.
        self.channel.version_mismatch_reason()
    }
}

/// What one core-watch poll observed (pure transitions — unit-tested
/// without threads/pipes).
#[derive(Debug, Clone, PartialEq, Eq)]
enum WatchEvent {
    /// A new (or changed) worker registration landed on endpoint B.
    Registered { key: String },
    /// The registered worker is GONE (crash or graceful exit — §6
    /// detects by endpoint B): client sessions close with the
    /// `core.unavailable` event (slice 12-3c-i).
    Lost,
    /// Endpoint B recorded a version incompatibility (§7); the
    /// supervisor's fatal wiring reads the recorded reason itself.
    Mismatch(String),
}

/// Pure observation state of the core watch: the last registration
/// key and the last mismatch reason (dedupe anchors).
#[derive(Debug, Default)]
struct CoreWatch {
    last_registration: Option<String>,
    last_mismatch: Option<String>,
}

/// The dedupe/identity key of a registration: the `CoreWatch` announce
/// dedupe and the 12-6a config-sync push decisions share ONE shape.
fn registration_key(registration: &CoreRegistration) -> String {
    format!(
        "worker={} contract=v{} core={}",
        registration.worker_id, registration.contract_version, registration.core_version
    )
}

impl CoreWatch {
    /// Observes one poll; returns the state TRANSITIONS worth acting
    /// on (dedupe: an unchanged registration/mismatch is quiet).
    fn observe(
        &mut self,
        registration: Option<&CoreRegistration>,
        mismatch: Option<&str>,
    ) -> Vec<WatchEvent> {
        let mut events = Vec::new();
        match registration {
            Some(registration) => {
                let key = registration_key(registration);
                if self.last_registration.as_deref() != Some(key.as_str()) {
                    self.last_registration = Some(key.clone());
                    events.push(WatchEvent::Registered { key });
                }
            }
            None => {
                // Some→None fires the loss ONCE. None→None stays quiet:
                // the core was NEVER registered — sessions get honest
                // channel errors on lifecycle calls, not a "was
                // available, now gone" claim.
                if self.last_registration.take().is_some() {
                    events.push(WatchEvent::Lost);
                }
            }
        }
        match mismatch {
            Some(reason) => {
                if self.last_mismatch.as_deref() != Some(reason) {
                    events.push(WatchEvent::Mismatch(reason.to_owned()));
                    self.last_mismatch = Some(reason.to_owned());
                }
            }
            None => {
                // A successful registration clears the recorded reason
                // (the channel pins that): reset the dedupe anchor so
                // a later identical reason still fires.
                self.last_mismatch = None;
            }
        }
        events
    }
}

/// Watches endpoint B and reacts (slice 12-3c-i): registration loss →
/// close the client sessions with the `core.unavailable` event
/// (IPC-CONTRACT §6 — the service detects by endpoint B) + Event Log;
/// version mismatch → Event Log (the supervisor's fatal wiring reads
/// the recorded reason through [`ScmHooks::fatal_reason`]). The
/// registration-log stderr diagnostics keep their 12-3b shape. The
/// thread is detached by design: the service process owns its
/// lifetime (it ends at process exit — the 12-3b monitor precedent).
fn spawn_core_watch(channel: Arc<CoreChannelServer>, api_server: Arc<IpcServer>) {
    std::thread::spawn(move || {
        let mut watch = CoreWatch::default();
        loop {
            let registration = channel.registration();
            let events = watch.observe(
                registration.as_ref(),
                channel.version_mismatch_reason().as_deref(),
            );
            for event in events {
                match event {
                    WatchEvent::Registered { key } => {
                        eprintln!("aeris-svc: core registered on endpoint B ({key})");
                    }
                    WatchEvent::Lost => {
                        eprintln!(
                            "aeris-svc: core worker is gone — closing client sessions with \
                             core.unavailable"
                        );
                        report(&ServiceEvent::CoreUnavailable);
                        api_server.close_sessions_with_event(
                            streams::CORE_UNAVAILABLE,
                            &json!({
                                "reason": "the core worker disconnected from endpoint B"
                            }),
                        );
                    }
                    WatchEvent::Mismatch(reason) => {
                        eprintln!("aeris-svc: endpoint B rejected the core — {reason}");
                        report(&ServiceEvent::VersionMismatch { reason });
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
}

/// Pure config-sync decision state (slice 12-6a; owner decision (a)):
/// decides WHEN the service pushes its current snapshot to the
/// registered core worker over endpoint B (`core.config.sync`).
///
/// Push decisions (the `CoreWatch` dedupe precedent — quiet while
/// nothing changed):
/// - a NEW registration key (the supervisor restarted the core): push,
///   EVEN at the same generation — a fresh process owns no snapshot;
/// - a changed generation while the worker lives: push (the parity
///   `updateNTP` ReCreate trigger);
/// - nothing registered: quiet, anchors cleared — a later registration
///   pushes the current state again (the `CoreWatch` None→None quiet
///   precedent).
///
/// The anchor lands at the DECISION (the push attempt follows right
/// away): a failed attempt does NOT retry until the next change — the
/// skeleton limitation, documented (the core keeps its last applied
/// state; the next mutation/registration re-pushes).
#[derive(Debug, Default)]
struct ConfigSyncWatch {
    last_key: Option<String>,
    last_generation: Option<u64>,
}

impl ConfigSyncWatch {
    /// Observes one poll; returns the generation to push (`None` —
    /// nothing changed worth acting on).
    fn observe(&mut self, registration_key: Option<&str>, generation: u64) -> Option<u64> {
        let Some(key) = registration_key else {
            // Not registered: clear the anchors (a later registration
            // pushes again).
            self.last_key = None;
            self.last_generation = None;
            return None;
        };
        let changed =
            self.last_key.as_deref() != Some(key) || self.last_generation != Some(generation);
        if !changed {
            return None;
        }
        self.last_key = Some(key.to_owned());
        self.last_generation = Some(generation);
        Some(generation)
    }
}

/// One poll iteration of the config-sync thread (slice 12-6a-2: the
/// seam keeps the thread body testable — the D-54 injection
/// discipline; production passes the Event Log reporter and the
/// pinned deadline, the unit test injects a capture reporter over a
/// REAL loopback channel with a silent fake worker). Slice 12-6a-3
/// widens the seam: the snapshot read is a closure — the store is a
/// CONCRETE type whose `current()` only fails on a poisoned lock (no
/// public injection point), so the fault branch of the read is tested
/// with an always-`Err` closure (D-54, no production hooks).
fn sync_once(
    watch: &mut ConfigSyncWatch,
    store_error_reported: &mut bool,
    channel: &CoreChannelServer,
    read: &dyn Fn() -> Result<Arc<ConfigSnapshot>, StoreError>,
    report: &dyn Fn(&ServiceEvent),
    timeout: Duration,
) {
    let key = channel.registration().as_ref().map(registration_key);
    let snapshot = match read() {
        Ok(snapshot) => {
            *store_error_reported = false;
            snapshot
        }
        Err(error) => {
            eprintln!("aeris-svc: config snapshot unreadable for the endpoint-B sync: {error}");
            if !*store_error_reported {
                *store_error_reported = true;
                report(&ServiceEvent::ConfigSyncFailed {
                    reason: format!("config snapshot unreadable: {error}"),
                });
            }
            return;
        }
    };
    if let Some(generation) = watch.observe(key.as_deref(), snapshot.generation()) {
        let params = json!({
            "generation": generation,
            "config": snapshot.original(),
        });
        match channel.issue_command(CORE_CONFIG_SYNC_METHOD, params, timeout) {
            // The Event Log is the service-mode observability
            // channel (the stderr diagnostics die with the SCM
            // process — decision 12-3c-i): the success fact
            // lands there too (slice 12-6a-1 — the live gate
            // reads it back).
            Ok(_) => report(&ServiceEvent::ConfigSynced { generation }),
            Err(error) => {
                eprintln!(
                    "aeris-svc: config sync to the core worker failed (generation {generation}): {error}"
                );
                report(&ServiceEvent::ConfigSyncFailed {
                    reason: error.to_string(),
                });
            }
        }
    }
}

/// Pushes the current config snapshot to the registered core worker
/// (slice 12-6a; owner decision (a)): on every registration and on
/// every generation change (the pure [`ConfigSyncWatch`] decides; the
/// ONE snapshot read feeds both the decision and the push — the
/// generation and the text stay consistent). The push rides the SAME
/// serialization as the lifecycle commands (`issue_command` — one in
/// flight). A failed attempt is honest diagnostics WITHOUT values (the
/// YAML profile may carry subscription URLs/keys — the DIAGNOSTICS
/// discipline) + the Event Log report (slice 12-6a-1). Detached like
/// the core watch, honoring the stop flag like the dacl watch (a sync
/// after the service stopped is noise).
fn spawn_config_sync(channel: Arc<CoreChannelServer>, store: Arc<ProfileStore>) {
    std::thread::spawn(move || {
        let mut watch = ConfigSyncWatch::default();
        // Store-fault dedupe anchor: the Event Log carries the fault
        // ONCE per episode (the poll cadence would otherwise spam it);
        // the stderr diagnostics keep their per-poll shape.
        let mut store_error_reported = false;
        while !STOP_REQUESTED.load(Ordering::Relaxed) {
            std::thread::sleep(CONFIG_SYNC_POLL);
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                break;
            }
            sync_once(
                &mut watch,
                &mut store_error_reported,
                &channel,
                &|| store.current(),
                &|event| report(event),
                CONFIG_SYNC_TIMEOUT,
            );
        }
    });
}

/// Watches the console-session DACL source and re-derives endpoint A
/// (contract §2, slice 12-3c-ii): on a STABILIZED change of the
/// console-session SDDL (the pure [`DaclWatcher`] machine) the server
/// re-derives its DACL — idle instances recreate with the new SDDL,
/// client sessions close with the `session.reset` event — and the
/// change goes to the Event Log. Detached like the core watch (the
/// service process owns its lifetime), but it honors the stop flag: a
/// re-derivation after the service stopped would be noise.
fn spawn_dacl_watch(api_server: Arc<IpcServer>) {
    std::thread::spawn(move || {
        let observe = || api_dacl_sddl_for(console_user_sid().as_deref());
        // The machine starts from the CURRENT observation: if the console
        // session changed between the server bootstrap and this thread
        // start, the first stabilized observations re-derive correctly.
        let mut watch = DaclWatcher::new(observe());
        while !STOP_REQUESTED.load(Ordering::Relaxed) {
            std::thread::sleep(DACL_WATCH_INTERVAL);
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                break;
            }
            if let Some(sddl) = watch.observe(&observe()) {
                eprintln!(
                    "aeris-svc: console session changed — endpoint A DACL re-derived, \
                     client sessions closed with session.reset"
                );
                report(&ServiceEvent::DaclRederived);
                api_server.rederive_dacl(&sddl);
            }
        }
    });
}

/// Foreground (debug) run: the same supervision loop without the SCM
/// and WITHOUT endpoint-B hosting (decision 12-3b: the control channel
/// lives in the SCM service mode only — the foreground mode supervises
/// plain core runs; `core_args` are passed to the core child as a
/// development aid).
pub fn run_foreground(core_args: Vec<OsString>) -> std::process::ExitCode {
    let mut launcher = match RealLauncher::beside_self() {
        Ok(l) => l.with_args(core_args),
        Err(err) => {
            eprintln!("aeris-svc: core launcher unavailable: {err}");
            return std::process::ExitCode::from(1);
        }
    };
    let stop = AtomicBool::new(false);
    let outcome = run(
        &mut launcher,
        &RestartPolicy::default(),
        &stop,
        &mut crate::supervisor::NullHooks,
    );
    match outcome {
        SupervisorOutcome::Stopped => {
            eprintln!("aeris-svc: stopped");
            std::process::ExitCode::SUCCESS
        }
        SupervisorOutcome::SafeMode { reason } => {
            eprintln!("aeris-svc: SAFE MODE — {reason}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The skeleton bootstrap must yield a valid store (slice 12-3b-ii):
    /// the A-side config surface serves it; a broken skeleton config
    /// would fail the whole service startup (the same failure class as
    /// a missing core launcher — 1083).
    #[test]
    fn skeleton_store_bootstraps_a_valid_snapshot() {
        let store = skeleton_store().expect("store builds");
        let snapshot = store.current().expect("snapshot");
        // ProfileStore::new seeds generation 1 (the aeris-config contract).
        assert_eq!(snapshot.generation(), 1);
        // The skeleton document is rule-mode without user rules: the
        // surface stays honest (no fabricated profiles/rules).
        assert!(snapshot.user_rules().entries().is_empty());
    }

    fn registration(worker_id: &str) -> CoreRegistration {
        CoreRegistration {
            contract_version: 1,
            core_version: "0.1.0-test".to_owned(),
            worker_id: worker_id.to_owned(),
            client_version: "0.1.0-test".to_owned(),
        }
    }

    #[test]
    fn watch_registration_lands_once_per_key() {
        let mut watch = CoreWatch::default();
        // Quiet before anyone registered.
        assert!(watch.observe(None, None).is_empty());
        // The first registration lands.
        let events = watch.observe(Some(&registration("pid:1")), None);
        assert_eq!(
            events,
            vec![WatchEvent::Registered {
                key: "worker=pid:1 contract=v1 core=0.1.0-test".to_owned()
            }]
        );
        // The SAME key again: quiet (no re-announce per poll).
        assert!(watch.observe(Some(&registration("pid:1")), None).is_empty());
        // A changed worker: lands again.
        assert_eq!(
            watch.observe(Some(&registration("pid:2")), None),
            vec![WatchEvent::Registered {
                key: "worker=pid:2 contract=v1 core=0.1.0-test".to_owned()
            }]
        );
    }

    #[test]
    fn watch_loss_fires_only_after_a_registration() {
        let mut watch = CoreWatch::default();
        // None→None: quiet (never registered — no "was available"
        // claim; the sessions get honest channel errors instead).
        assert!(watch.observe(None, None).is_empty());
        watch.observe(Some(&registration("pid:1")), None);
        // Some→None: the loss fires ONCE.
        assert_eq!(watch.observe(None, None), vec![WatchEvent::Lost]);
        // None→None again: quiet.
        assert!(watch.observe(None, None).is_empty());
    }

    #[test]
    fn watch_mismatch_dedupe_and_clear() {
        let mut watch = CoreWatch::default();
        let reason = "contract version 9 vs 1".to_owned();
        // The mismatch lands.
        assert_eq!(
            watch.observe(None, Some(&reason)),
            vec![WatchEvent::Mismatch(reason.clone())]
        );
        // The same reason again: quiet (dedupe anchor).
        assert!(watch.observe(None, Some(&reason)).is_empty());
        // Cleared (a successful registration resets the anchor): the
        // same reason later fires again.
        assert!(watch.observe(None, None).is_empty());
        assert_eq!(
            watch.observe(None, Some(&reason)),
            vec![WatchEvent::Mismatch(reason)]
        );
    }

    #[test]
    fn watch_mismatch_without_registration_is_not_a_loss() {
        // The rejected worker NEVER registered: the mismatch fires,
        // the loss does NOT (the sessions were never told "available"
        // — §6 semantics: the event means "was and now is gone").
        let mut watch = CoreWatch::default();
        assert_eq!(
            watch.observe(None, Some("rejected")),
            vec![WatchEvent::Mismatch("rejected".to_owned())]
        );
        // The rejected session ends; the mismatch reason persists
        // (the channel clears it only on a SUCCESSFUL registration):
        // the dedupe keeps the surface quiet.
        assert!(watch.observe(None, Some("rejected")).is_empty());
    }

    // --- 12-6a: the config-sync push decisions (pure machine) ---

    const SYNC_KEY: &str = "worker=pid:1 contract=v1 core=0.1.0-test";

    #[test]
    fn config_sync_pushes_on_registration_and_quiet_while_unchanged() {
        let mut watch = ConfigSyncWatch::default();
        // No worker: quiet.
        assert_eq!(watch.observe(None, 1), None);
        // The first registration: push (a fresh worker owns nothing).
        assert_eq!(watch.observe(Some(SYNC_KEY), 1), Some(1));
        // Same key + generation: quiet (no per-poll re-push).
        assert_eq!(watch.observe(Some(SYNC_KEY), 1), None);
    }

    #[test]
    fn config_sync_pushes_on_generation_change() {
        let mut watch = ConfigSyncWatch::default();
        watch.observe(Some(SYNC_KEY), 1);
        // A mutation bumps the generation: the parity updateNTP trigger.
        assert_eq!(watch.observe(Some(SYNC_KEY), 2), Some(2));
        // Unchanged: quiet.
        assert_eq!(watch.observe(Some(SYNC_KEY), 2), None);
        // A rollback bumps again: push.
        assert_eq!(watch.observe(Some(SYNC_KEY), 3), Some(3));
    }

    #[test]
    fn config_sync_pushes_a_restarted_worker_at_the_same_generation() {
        let mut watch = ConfigSyncWatch::default();
        watch.observe(Some(SYNC_KEY), 5);
        // The supervisor restarted the core: a NEW key at the SAME
        // generation — the fresh process needs the snapshot.
        assert_eq!(
            watch.observe(Some("worker=pid:2 contract=v1 core=0.1.0-test"), 5),
            Some(5)
        );
    }

    #[test]
    fn config_sync_clears_anchors_on_loss_and_re_pushes_after_reconnect() {
        let mut watch = ConfigSyncWatch::default();
        watch.observe(Some(SYNC_KEY), 1);
        // Loss: quiet, anchors cleared.
        assert_eq!(watch.observe(None, 1), None);
        // The same worker reconnects at the same generation: push again
        // (the anchors were cleared — the CoreWatch None→None precedent).
        assert_eq!(watch.observe(Some(SYNC_KEY), 1), Some(1));
    }

    #[test]
    fn registration_key_covers_the_shared_shape() {
        // The CoreWatch announce dedupe and the config-sync decisions
        // share ONE key shape (the extract keeps them identical).
        let key = registration_key(&registration("pid:9"));
        assert_eq!(key, "worker=pid:9 contract=v1 core=0.1.0-test");
    }

    // --- 12-6a-2: the sync iteration seam (D-54: real channel, silent
    // fake worker, injected reporter — no production fault hooks) ---

    /// The FAILURE branch of [`sync_once`]: a registered worker that
    /// never answers the config-sync command — the push times out and
    /// the injected reporter receives `ConfigSyncFailed` (the reason
    /// is the structural IpcError text). The live gate keeps its
    /// success-only assertion; the fault branch lives HERE hermetically
    /// over a REAL endpoint-B loopback (the `fake_core` precedent of
    /// `core_channel.rs` — silent variant). The quiet path (no worker
    /// registered) is asserted in the same test — deterministic
    /// because the fake worker connects only after the first call.
    #[test]
    fn sync_once_reports_a_timed_out_push() {
        use aeris_ipc::client::{ClientOptions, IpcClient};
        use aeris_ipc::contract::{CORE_REGISTER_METHOD, ClientKind, SUPPORTED_CONTRACT_VERSIONS};
        use aeris_ipc::winpipe::test_api_dacl_sddl;
        use std::sync::Mutex;

        static SYNC_PIPE_COUNTER: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let n = SYNC_PIPE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pipe_name = format!(r"\\.\pipe\aeris.svc.sync.test.{n}");
        let options = CoreChannelOptions::new()
            .with_pipe_name(pipe_name.clone())
            .with_sddl(test_api_dacl_sddl());
        let server = Arc::new(CoreChannelServer::start(options).expect("channel starts"));

        let store = skeleton_store().expect("store builds");
        let mut watch = ConfigSyncWatch::default();
        let mut store_error_reported = false;
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let capture = |event: &ServiceEvent| {
            if let ServiceEvent::ConfigSyncFailed { reason } = event {
                seen.lock().expect("seen").push(reason.clone());
            }
        };

        // Deterministic quiet path: NO worker exists yet — the sync
        // stays silent (the machine never registered).
        sync_once(
            &mut watch,
            &mut store_error_reported,
            &server,
            &|| store.current(),
            &capture,
            Duration::from_millis(100),
        );
        assert!(
            seen.lock().expect("seen").is_empty(),
            "quiet without a registered worker"
        );

        // The fake worker: registers, then DRAINS without answering.
        let worker_pipe = pipe_name.clone();
        let worker = std::thread::spawn(move || {
            let opts = ClientOptions {
                kind: ClientKind::Core,
                version: "0.1.0-test".to_owned(),
                name: Some("fake-sync-core".to_owned()),
                capabilities: vec![],
                contract_versions: SUPPORTED_CONTRACT_VERSIONS.to_vec(),
            };
            let Ok(mut client) = IpcClient::connect(&worker_pipe, &opts) else {
                return;
            };
            if client
                .invoke(
                    CORE_REGISTER_METHOD,
                    json!({
                        "contract_version": 1,
                        "core_version": "0.1.0-test",
                        "worker_id": format!("pid:{}", std::process::id()),
                    }),
                )
                .is_err()
            {
                return;
            }
            // Drain the session without answering: the config-sync
            // command times out (the skeleton limitation documented on
            // `issue_command`: the session survives the timeout).
            while client.next_server_message().is_ok() {}
        });

        server
            .wait_registration(Duration::from_secs(5))
            .expect("the fake worker must register");

        // The push now fires (a fresh registration key) and times out:
        // the reporter receives exactly one structural failure.
        sync_once(
            &mut watch,
            &mut store_error_reported,
            &server,
            &|| store.current(),
            &capture,
            Duration::from_millis(300),
        );
        let seen = seen.lock().expect("seen");
        assert_eq!(seen.len(), 1, "exactly one failure report: {seen:?}");
        assert!(
            seen[0].contains("did not answer"),
            "the timeout reason must be structural: {}",
            seen[0]
        );

        server.shutdown();
        let _ = worker.join();
    }

    /// The STORE-fault branch of [`sync_once`] (slice 12-6a-3): the
    /// always-`Err` read closure exercises the fault path without any
    /// production hook (the D-54 seam widening). The dedupe anchor is
    /// asserted too: the fault reports ONCE per episode (the poll
    /// cadence would otherwise spam the Event Log), a successful read
    /// resets the anchor, and the NEXT fault reports again. The quiet
    /// machine (no registered worker) keeps the capture to the fault
    /// branch only — no push decisions interfere.
    #[test]
    fn sync_once_reports_and_dedupes_a_store_failure() {
        use aeris_ipc::winpipe::test_api_dacl_sddl;
        use std::sync::Mutex;

        static STORE_PIPE_COUNTER: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let n = STORE_PIPE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let options = CoreChannelOptions::new()
            .with_pipe_name(format!(r"\\.\pipe\aeris.svc.store.test.{n}"))
            .with_sddl(test_api_dacl_sddl());
        // No worker ever connects: the machine stays quiet — every
        // captured event comes from the store-fault branch.
        let server = CoreChannelServer::start(options).expect("channel starts");
        let store = skeleton_store().expect("store builds");

        let mut watch = ConfigSyncWatch::default();
        let mut store_error_reported = false;
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let capture = |event: &ServiceEvent| {
            if let ServiceEvent::ConfigSyncFailed { reason } = event {
                seen.lock().expect("seen").push(reason.clone());
            }
        };
        let fault = || Err::<Arc<ConfigSnapshot>, StoreError>(StoreError::Unavailable);
        let healthy = || store.current();

        // The FIRST fault reports (structural reason — never values).
        sync_once(
            &mut watch,
            &mut store_error_reported,
            &server,
            &fault,
            &capture,
            Duration::from_millis(100),
        );
        // The dedupe: the SAME episode stays quiet (one report).
        sync_once(
            &mut watch,
            &mut store_error_reported,
            &server,
            &fault,
            &capture,
            Duration::from_millis(100),
        );
        // A successful read resets the anchor (and stays quiet — no
        // worker registered, so no push decision fires).
        sync_once(
            &mut watch,
            &mut store_error_reported,
            &server,
            &healthy,
            &capture,
            Duration::from_millis(100),
        );
        // The NEXT fault reports again (the anchor was reset).
        sync_once(
            &mut watch,
            &mut store_error_reported,
            &server,
            &fault,
            &capture,
            Duration::from_millis(100),
        );

        let seen = seen.lock().expect("seen");
        assert_eq!(seen.len(), 2, "one report per episode: {seen:?}");
        for reason in seen.iter() {
            assert!(
                reason.contains("unreadable") && reason.contains("profile store unavailable"),
                "the store fault reason must be structural: {reason}"
            );
        }

        server.shutdown();
    }
}
