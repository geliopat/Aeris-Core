//! SCM glue for `AerisSvc` (Windows only; D-62 naming, SYS-01 lifecycle).
//!
//! ServiceMain pattern: `StartServiceCtrlDispatcherW` on the main thread,
//! `RegisterServiceCtrlHandlerExW` for STOP/PRESHUTDOWN/SHUTDOWN/
//! INTERROGATE, `SetServiceStatus` transitions START_PENDING → RUNNING →
//! STOPPED. The control handler only sets the stop flag; the supervisor
//! loop owns child termination (single-threaded ownership, no races).
//!
//! Honest skeleton status (slice 12-3b-ii): endpoint-B hosting landed
//! (the service hosts `\\.\pipe\aeris.core.v1` with a SYSTEM-only DACL,
//! launches `aeris-core.exe service`, logs registrations to stderr) and
//! endpoint-A hosting landed with the service-mode split: lifecycle
//! methods (§8.1) route to the core through B; config/profile/rules are
//! served locally (the service hosts the `ProfileStore`); still open:
//! no Event Log channel (stderr diagnostics; the writer is a 12-3c
//! item), no DACL re-derivation and no safe-mode wiring for the version
//! mismatch (12-3c).

use crate::policy::{RestartPolicy, SupervisorAction};
use crate::supervisor::{RealLauncher, SupervisorHooks, SupervisorOutcome, run};
use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::contract::RunMode;
use aeris_ipc::core_channel::{CoreChannelOptions, CoreChannelServer};
use aeris_ipc::dispatch::CoreForward;
use aeris_ipc::server::{IpcServer, ServerOptions};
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
        // Registration observability (skeleton diagnostics: stderr —
        // the Event Log writer and the safe-mode wiring for version
        // incompatibility land in 12-3c).
        spawn_registration_monitor(Arc::clone(&core_channel));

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
        let api_server = match IpcServer::start(
            store,
            ServerOptions {
                mode: RunMode::Service,
                core_forward: Some(Arc::clone(&core_channel) as Arc<dyn CoreForward>),
                ..Default::default()
            },
        ) {
            Ok(server) => server,
            Err(err) => {
                eprintln!("aeris-svc: cannot host endpoint A: {err}");
                // 1083 = ERROR_SERVICE_NOT_ACTIVE: without the client
                // endpoint the service cannot serve (same class).
                set_status(SERVICE_STOPPED, 1083, 0, None);
                return;
            }
        };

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
                set_status(SERVICE_STOPPED, 0, 0, None);
            }
            SupervisorOutcome::SafeMode { reason } => {
                // ARCHITECTURE §8: the reason must be logged. Skeleton:
                // stderr now, Event Log writer in 12-3c.
                eprintln!("aeris-svc: SAFE MODE — {reason}");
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

/// Hooks: stderr diagnostics + SCM RUNNING transition on the first launch.
struct ScmHooks {
    reported_running: bool,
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
    }
    fn on_safe_mode(&mut self, reason: &str) {
        eprintln!("aeris-svc: SAFE MODE — {reason}");
    }
}

/// Logs endpoint-B registration events until the process exits
/// (slice 12-3b skeleton diagnostics: stderr — the Event Log writer
/// lands in 12-3c together with the supervisor's safe-mode wiring for
/// version incompatibility). The thread is detached by design: the
/// service process owns its lifetime (it ends at process exit).
fn spawn_registration_monitor(channel: Arc<CoreChannelServer>) {
    std::thread::spawn(move || {
        let mut last_registration: Option<String> = None;
        let mut last_mismatch: Option<String> = None;
        loop {
            if let Some(registration) = channel.registration() {
                let key = format!(
                    "worker={} contract=v{} core={}",
                    registration.worker_id,
                    registration.contract_version,
                    registration.core_version
                );
                if last_registration.as_deref() != Some(key.as_str()) {
                    eprintln!("aeris-svc: core registered on endpoint B ({key})");
                    last_registration = Some(key);
                }
            }
            if let Some(reason) = channel.version_mismatch_reason()
                && last_mismatch.as_deref() != Some(reason.as_str())
            {
                eprintln!("aeris-svc: endpoint B rejected the core — {reason}");
                last_mismatch = Some(reason);
            }
            std::thread::sleep(Duration::from_millis(250));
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
}
