//! Console control plumbing (A8.4): the graceful Ctrl-C/Ctrl-Break
//! stop for the foreground WG tunnel command.
//!
//! Unsafe confinement: this module is the crate's console-control
//! boundary (the aeris-dns/aeris-store `platform` precedent — the raw
//! `kernel32` call lives here, the rest of the crate stays
//! unsafe-free). The `windows-sys` pin is the existing graph node
//! (0.101.0, the aeris-iphlpapi/aeris-wfp precedent — zero new nodes);
//! only the `Win32_System_Console` metadata surface is consumed.
//!
//! Contract: ONE installation per process (the diagnostic CLI shape —
//! `aeris tun wg` runs the command once and exits). A repeated call
//! reuses the first stop handle (the console handler is
//! process-global; replacing it mid-run would lose the first owner).

#![allow(unsafe_code)]

use crate::tun_runtime::StopHandle;

/// Install the console control handler that flips `stop` on
/// Ctrl-C/Ctrl-Break and reports the event handled (the process then
/// drains through the tunnel loop's graceful shutdown instead of
/// dying mid-frame). Other control events fall through to the
/// default handler (returns FALSE).
#[cfg(windows)]
pub(crate) fn install_ctrl_c_stop(stop: &StopHandle) {
    use std::sync::OnceLock;

    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
    };

    static STOP: OnceLock<StopHandle> = OnceLock::new();
    // First owner wins (the one-installation contract above).
    let _ = STOP.set(stop.clone());

    unsafe extern "system" fn handler(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                // SAFETY: `STOP` was set before the handler registered;
                // the handle is an Arc<AtomicBool> wrapper (Send+Sync)
                // and the console handler runs on a system thread —
                // the atomic store is the whole side effect.
                if let Some(stop) = STOP.get() {
                    stop.stop();
                }
                1 // TRUE — handled; the default handler does NOT run.
            }
            _ => 0, // FALSE — the default handler decides.
        }
    }

    // SAFETY: the callback is process-global and stays valid for the
    // process lifetime (the handler body touches only the static
    // handle); registration succeeds for a console process (a
    // headless service context simply never receives console
    // events — the failure is inert).
    let registered = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    debug_assert_ne!(registered, 0, "console handler registration");
}

/// Non-Windows targets: the command surface never runs there (Aeris
/// ships Windows 10 22H2 / Windows 11 x64 only — the stub keeps the
/// crate compiling cross-target; the graceful stop rides `--duration`
/// alone).
#[cfg(not(windows))]
pub(crate) fn install_ctrl_c_stop(_stop: &StopHandle) {}
