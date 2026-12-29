//! SCM glue for `AerisSvc` (Windows only; D-62 naming, SYS-01 lifecycle).
//!
//! ServiceMain pattern: `StartServiceCtrlDispatcherW` on the main thread,
//! `RegisterServiceCtrlHandlerExW` for STOP/PRESHUTDOWN/SHUTDOWN/
//! INTERROGATE, `SetServiceStatus` transitions START_PENDING → RUNNING →
//! STOPPED. The control handler only sets the stop flag; the supervisor
//! loop owns child termination (single-threaded ownership, no races).
//!
//! Honest skeleton status (slice 12-3a): no Event Log channel yet (stderr
//! diagnostics; the Event Log writer is a 12-3c item), no endpoint A/B
//! hosting (12-3b), no DACL re-derivation (12-3c).

use crate::policy::{RestartPolicy, SupervisorAction};
use crate::supervisor::{RealLauncher, SupervisorHooks, SupervisorOutcome, run};
use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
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

        let mut launcher = match RealLauncher::beside_self() {
            Ok(l) => l,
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

/// Foreground (debug) run: the same supervision loop without the SCM.
/// `core_args` are passed to the core child (development aid; the service
/// mode argument lands in 12-3b).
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
