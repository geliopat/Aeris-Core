//! Platform boundary for power suspend/resume notifications (этап 12,
//! срез 12-8b). Unsafe FFI is confined to this module with per-call
//! SAFETY documentation (the `aeris-iphlpapi::platform` precedent);
//! the rest of the crate stays unsafe-free.
//!
//! Windows implementation: `PowerRegisterSuspendResumeNotification`
//! with the `DEVICE_NOTIFY_CALLBACK` flag and a
//! `DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS` recipient (NO HWND — the
//! reference mihomo `component\power\event_windows.go:53-67`
//! grammar, clean-room); RAII cancellation through
//! `PowerUnregisterSuspendResumeNotification`. The callback runs on
//! the Windows system thread — it NEVER blocks (`try_send` + an
//! atomic overflow counter — the 12-8a bridge discipline).
//!
//! Non-Windows targets never reach this module (the lib root swaps
//! in the fail-closed stub).

#![allow(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};

use thiserror::Error;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
};

/// Win32 `ERROR_SUCCESS` (every registration call returns it on
/// success).
const ERROR_SUCCESS: u32 = 0;

/// Platform-level failure (no event details leaked into messages).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PowrprofError {
    /// The OS power API is unavailable on this target. (Unreachable
    /// on the Windows surface — the variant keeps the cross-target
    /// error shape consistent with the stub; consumers match one
    /// grammar.)
    #[error("platform: power API unsupported on this target")]
    Unsupported,
    /// `PowerRegisterSuspendResumeNotification` failed with a Win32
    /// error code (12-8b power notifications).
    #[error("platform: suspend/resume subscription failed (Win32 code {0})")]
    Subscribe(i32),
    /// The notification bridge capacity is zero (fail-closed input
    /// validation — the bounded-queue discipline needs a real
    /// bound).
    #[error("platform: power bridge capacity must be positive")]
    InvalidCapacity,
}

/// One power event class as reported by the OS (the boundary REPORTS
/// the class — domain-agnostic; the mapping into the Aeris recovery
/// vocabulary — `Resumed` / no-action-on-suspend — rides the domain
/// side, 12-8b PROJECT decision).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerEvent {
    /// `PBT_APMSUSPEND` (4) — the system is suspending.
    Suspending,
    /// `PBT_APMRESUMESUSPEND` (7) — resumed from suspend.
    ResumeSuspend,
    /// `PBT_APMRESUMEAUTOMATIC` (18) — resumed automatically.
    ResumeAutomatic,
}

/// The callback→queue bridge (12-8b): the registration hands the
/// callback a HEAP-STABLE context (the `Arc` allocation survives
/// moves of the notifier); the queue carries the typed OS classes —
/// the policy mapping never rides the boundary surface (the domain
/// consumer decides).
struct PowerBridge {
    /// The subscribe parameters handed to the registration as the
    /// recipient (lives INSIDE the bridge allocation — heap-stable
    /// for the registration's whole lifetime; the reference grammar
    /// keeps the parameters alive until AFTER the unregister —
    /// `event_windows.go:79` `runtime.KeepAlive(params)`).
    params: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    /// The bounded queue the callback pushes into (`try_send` — the
    /// callback runs on the Windows system thread and NEVER blocks).
    tx: SyncSender<PowerEvent>,
    /// The honest overflow counter (a full queue drops the event —
    /// the consumer sees the count, the drop is never silent).
    overflowed: AtomicUsize,
}

// SAFETY: the bridge is shared between the owner thread and the
// Windows system callback thread under a strict happens-before
// discipline:
//
// - `params` is written ONCE before the registration call; the OS
//   reads it synchronously during registration and keeps the pointer
//   for the registration's whole lifetime (the reference grammar
//   keeps the parameters alive until AFTER the unregister —
//   `event_windows.go:79`); the owner NEVER touches it afterwards,
//   the callback NEVER reads it (the callback receives the context
//   pointer directly);
// - `tx` is `SyncSender` (Send + Sync by contract);
// - `overflowed` is atomic (Relaxed ordering — the counter is
//   diagnostics-only, never a synchronisation edge);
// - the raw pointer fields inside `params` never dangle while the
//   registration is live (`Drop` cancels FIRST, then reclaims — the
//   struct docs carry the lifetime discipline).
unsafe impl Send for PowerBridge {}
unsafe impl Sync for PowerBridge {}

/// The RAII suspend/resume notifier (12-8b):
/// `PowerRegisterSuspendResumeNotification` registration on
/// construction, `PowerUnregisterSuspendResumeNotification` on
/// `Drop`.
///
/// # Lifetime discipline (the context pointer)
///
/// The registration holds ONE strong reference to the bridge (the raw
/// context pointer taken at construction); `Drop` cancels the
/// registration FIRST (the callback cannot fire afterwards) and THEN
/// reclaims the raw reference (the strong-count pair balances — no
/// leak, no dangling). Moving the notifier is safe: the raw pointer
/// addresses the HEAP allocation, not the struct field. The
/// subscribe parameters live INSIDE the bridge allocation — their
/// address stays valid while the registration is live.
///
/// # Safety model
///
/// - The callback dereferences the context ONLY while the registration
///   is live (cancel precedes the reclaim — the ordering above);
/// - the callback body never blocks and never panics across the FFI
///   edge (`try_send` + an atomic counter — no allocation, no locks
///   beyond the channel's internal one);
/// - an UNKNOWN event class drops honestly onto the overflow counter
///   (never silent).
pub struct SuspendResumeNotifier {
    bridge: Arc<PowerBridge>,
    /// The raw context handed to the registration (reclaimed on
    /// Drop — the strong-count pair balances).
    ctx: *const PowerBridge,
    rx: Receiver<PowerEvent>,
    handle: HANDLE,
}

/// The callback body (`PDEVICE_NOTIFY_CALLBACK_ROUTINE` grammar —
/// returns 0): map the OS class, push it, count honest drops.
unsafe extern "system" fn power_callback(
    callercontext: *const core::ffi::c_void,
    event_type: u32,
    _setting: *const core::ffi::c_void,
) -> u32 {
    if callercontext.is_null() {
        return 0;
    }
    // SAFETY: the registration holds the strong reference for the
    // callback's whole lifetime (Drop cancels FIRST — the struct
    // docs); the pointer addresses the heap bridge allocation.
    let bridge = unsafe { &*(callercontext as *const PowerBridge) };
    let event = match event_type {
        PBT_APMSUSPEND => PowerEvent::Suspending,
        PBT_APMRESUMESUSPEND => PowerEvent::ResumeSuspend,
        PBT_APMRESUMEAUTOMATIC => PowerEvent::ResumeAutomatic,
        // An unknown class drops honestly onto the counter (the
        // bounded-queue discipline — never silent).
        _ => {
            bridge.overflowed.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
    };
    // The callback NEVER blocks: a full queue drops the event + the
    // honest counter (the bounded-queue discipline).
    if bridge.tx.try_send(event).is_err() {
        bridge.overflowed.fetch_add(1, Ordering::Relaxed);
    }
    0
}

impl SuspendResumeNotifier {
    /// Registers the suspend/resume notification (`DEVICE_NOTIFY_CALLBACK`
    /// flag, subscribe-parameters recipient — NO HWND; the reference
    /// grammar, mihomo `event_windows.go:53-67`).
    ///
    /// # Errors
    ///
    /// - [`PowrprofError::InvalidCapacity`] when `capacity` is zero;
    /// - [`PowrprofError::Subscribe`] when the OS refuses the
    ///   registration (Win32 code — value-free).
    pub fn new(capacity: usize) -> Result<Self, PowrprofError> {
        if capacity == 0 {
            return Err(PowrprofError::InvalidCapacity);
        }
        let (tx, rx) = sync_channel(capacity);
        let bridge = Arc::new(PowerBridge {
            params: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(power_callback),
                // The context address is filled right after the raw
                // pointer is taken (below — the allocation address
                // comes from `Arc::into_raw`).
                Context: core::ptr::null_mut(),
            },
            tx,
            overflowed: AtomicUsize::new(0),
        });
        // SAFETY: the clone's raw pointer is heap-stable; the
        // registration holds it until `Drop` cancels + reclaims (the
        // struct docs carry the lifetime discipline).
        let ctx: *const PowerBridge = Arc::into_raw(Arc::clone(&bridge));
        // SAFETY: construction is single-threaded (no registration
        // exists yet — the callback cannot run); the pointer
        // addresses the live heap allocation.
        unsafe {
            let bridge_ref = &mut *(ctx as *mut PowerBridge);
            bridge_ref.params.Context = ctx as *mut core::ffi::c_void;
        }
        // SAFETY: `addr_of!` on the dereferenced raw pointer takes
        // the address of the `params` field INSIDE the heap bridge
        // allocation (no intermediate reference is formed — the
        // allocation stays live until `Drop` reclaims).
        // (тип параметра `recipient` — HANDLE = *mut c_void: указатель
        // НА параметры, не указатель на указатель).
        // SAFETY: `ctx` адресует живую кучевую аллокацию моста
        // (регистрация ещё не выполнена — колбэк не может работать;
        // `addr_of!` берёт адрес поля без формирования промежуточной
        // ссылки).
        let recipient = unsafe { std::ptr::addr_of!((*ctx).params) } as *mut core::ffi::c_void;
        let mut handle: HANDLE = core::ptr::null_mut();
        // SAFETY: the registration call — the flag is the documented
        // `DEVICE_NOTIFY_CALLBACK` (2); the recipient is the params
        // pointer above; the handle receives the registration handle.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, recipient, &mut handle)
        };
        if status != ERROR_SUCCESS {
            // SAFETY: the registration failed — the callback never
            // fired; the raw reference reclaims (the strong-count
            // pair balances).
            drop(unsafe { Arc::from_raw(ctx) });
            return Err(PowrprofError::Subscribe(status as i32));
        }
        Ok(Self {
            bridge,
            ctx,
            rx,
            handle,
        })
    }

    /// Tries to receive ONE pending power event (the pull-based drain
    /// discipline — the seam side loops until [`TryRecvError::Empty`]).
    pub fn try_recv(&self) -> Result<PowerEvent, TryRecvError> {
        self.rx.try_recv()
    }

    /// The honest overflow counter (events dropped on a full queue OR
    /// an unknown OS class — diagnostics; never silent).
    #[must_use]
    pub fn overflowed_events(&self) -> usize {
        self.bridge.overflowed.load(Ordering::Relaxed)
    }
}

impl Drop for SuspendResumeNotifier {
    fn drop(&mut self) {
        // Cancel FIRST: the callback must not fire after the reclaim.
        // Best-effort — the process-exit path tears the registration
        // down with the process anyway.
        // SAFETY: the handle is the registration handle from `new`
        // (the cancel grammar — the handle parameter identifies the
        // registration).
        let _ = unsafe { PowerUnregisterSuspendResumeNotification(self.handle as HPOWERNOTIFY) };
        // SAFETY: reclaim the raw context reference taken at the
        // registration (the cancel above guarantees no callback runs
        // afterwards; the strong-count pair balances).
        drop(unsafe { Arc::from_raw(self.ctx) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- 12-8b: suspend/resume notifications -----------------------------

    #[test]
    fn suspend_resume_notifier_registers_live() {
        // Live structural registration on the dev host (no admin
        // rights needed — the read-only notification class): the
        // registration succeeds, the queue starts honest-empty, the
        // overflow counter starts at zero; `Drop` cancels
        // (PowerUnregisterSuspendResumeNotification) — the clean exit
        // is the assertion.
        let notifier = SuspendResumeNotifier::new(8).expect("registration succeeds");
        assert!(
            matches!(notifier.try_recv(), Err(TryRecvError::Empty)),
            "the queue must start empty"
        );
        assert_eq!(notifier.overflowed_events(), 0);
        // The repeated registration + cancel cycle (the RAII
        // grammar): a second notifier registers independently (the
        // handles are per-registration).
        let second = SuspendResumeNotifier::new(4).expect("second registration");
        assert!(matches!(second.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn suspend_resume_notifier_rejects_zero_capacity() {
        // Fail-closed input validation (the bounded-queue discipline
        // needs a real bound — no FFI call happens).
        assert!(matches!(
            SuspendResumeNotifier::new(0),
            Err(PowrprofError::InvalidCapacity)
        ));
    }
}
