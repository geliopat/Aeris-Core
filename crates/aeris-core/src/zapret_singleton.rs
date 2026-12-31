//! Core-service singleton guard (10g-6а, D-g28..D-g31): the two
//! named-mutex primitives the composition needs around the capture
//! open, plus the `--wf-save` file writer.
//!
//! Placement (D-g28): aeris-dpi carries `#![forbid(unsafe_code)]`,
//! aeris-windivert explicitly deferred the mutex (its lib.rs:54-55 —
//! «core-service singleton concern — slice 10g, not this crate»),
//! and the D-g10 refinement (:6294-6297) puts the open serialization
//! at the SERVICE level. The module-level `#![allow(unsafe_code)]`
//! discipline rides the boot_clock/console_ctrl precedent (thin
//! windows-sys calls confined HERE); the windows-sys pin is the
//! existing graph node + the `Win32_System_Threading` feature — zero
//! new graph nodes (DEPENDENCY-POLICY).
//!
//! # Parity surface (zapret2 @ `b2be05b5b98`)
//!
//! - Dedup guard (D-g30, parity nfqws.c:3540-3553):
//!   `CreateMutexW(NULL, TRUE, name)` + `ERROR_ALREADY_EXISTS` →
//!   duplicate refusal; the handle is held for the guard's whole
//!   lifetime (the reference holds until process exit — RAII close
//!   on drop is the transcription);
//! - Open serialization (D-g31, parity darkmagic.c:1570-1588):
//!   create-or-wait(`INFINITE`) around the critical section, then
//!   `ReleaseMutex` + `CloseHandle`. The reference saves/restores
//!   `GetLastError` across the release/close pair because C carries
//!   the win32 code in thread state; Aeris carries the typed
//!   `WinDivertError` through the closure — no thread-state
//!   dependency exists (no transcription needed);
//! - `--wf-save` writer (D-g32, parity helpers.c:154-173): exact
//!   filter bytes WITHOUT the NUL (the reference writes `strlen`
//!   bytes); the fopen-failure / ferror / short-write classes map
//!   onto `std::io::Error` (`File::create` + `write_all`).
//!
//! # Documented divergences (D-36 discipline)
//!
//! 1. **Mutex NAMES are Aeris-namespaced** (D-g29): the reference
//!    uses `Global\winws2_arg_%u` / `Global\winws_windivert_mutex`.
//!    Aeris never substitutes winws2 (CONTRACT) — sharing the
//!    winws2 namespace would produce FALSE collisions with a live
//!    winws2 instance on a hash coincidence; the goal is internal
//!    consistency (same configuration → same key — the committed
//!    windivert_filter.rs:30-35 decision of slice 10d). SEMANTICS
//!    (condition/lifetime/error classes) stay full parity.
//! 2. **CreateMutexW failure is an honest error** (the reference
//!    skips the guard when `CreateMutexA` returns NULL — nfqws.c
//!    :3546-3547): running unprotected on a failed guard would be
//!    a silent degradation (AGENTS §3); Aeris fails the startup
//!    phase with the win32 code.
//! 3. **`WaitForSingleObject` result is checked** (the reference
//!    ignores it — darkmagic.c:1579): `WAIT_FAILED` means the lock
//!    was NOT acquired — proceeding would break the serialization
//!    the mutex exists for; Aeris surfaces an io error. `WAIT_OBJECT_0`
//!    and `WAIT_ABANDONED` proceed (ABANDONED = the previous owner
//!    died under the hold — the reference intent survives).
//! 4. **The dedup guard refuses on duplicate instead of exiting**
//!    (the reference `exit_clean`s the process — nfqws.c:3550-3551):
//!    the runtime is a library component; the refusal rides the
//!    typed startup surface (`ZapretRuntimeError::Duplicate`) and
//!    the caller decides (the stage-11/12 composition maps it to
//!    the process exit class).

#![allow(unsafe_code)] // M-06: boundary-модуль — SAFETY на каждый сайт
use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, INFINITE, ReleaseMutex, WaitForSingleObject,
};

/// The wait results that mean the section was entered (D-g31
/// divergence 3 — everything else fails honestly).
const WAIT_OK: [u32; 2] = [WAIT_OBJECT_0, WAIT_ABANDONED];

// ---------------------------------------------------------------------------
// the dedup guard (D-g30)
// ---------------------------------------------------------------------------

/// The dedup-guard refusal/error surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DedupError {
    /// Another instance already runs with the SAME filter key
    /// (parity the «A copy ... is already running with the same
    /// filter» class — nfqws.c:3550). Carries the key number.
    Duplicate(u32),
    /// `CreateMutexW` itself failed (divergence 2 — honest failure;
    /// the win32 code rides).
    Create(i32),
}

impl std::fmt::Display for DedupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Duplicate(key) => write!(
                f,
                "a copy of the service is already running with the same filter (key {key})"
            ),
            Self::Create(code) => write!(f, "dedup mutex creation failed (Win32 code {code})"),
        }
    }
}

impl std::error::Error for DedupError {}

/// The dedup mutex name (D-g29 — the Aeris namespace; `%u` rides the
/// [`aeris_dpi::windivert_filter::DedupKey::final_hash`] number,
/// parity the reference name shape `Global\winws2_arg_%u`).
#[must_use]
pub fn dedup_name(key: u32) -> String {
    format!("Global\\aeris_dpi_arg_{key}")
}

/// The open-serialization mutex name (D-g29/D-g31 — the Aeris
/// namespace; parity the reference shape `Global\winws_windivert_mutex`).
pub const OPEN_MUTEX_NAME: &str = "Global\\aeris_windivert_open";

/// RAII wrapper over a named Win32 mutex handle.
#[derive(PartialEq)]
struct MutexHandle(*mut core::ffi::c_void);

impl MutexHandle {
    /// Close the handle (the reference closes on the exit path —
    /// nfqws.c:3549 / darkmagic.c:1586; the abandonment releases
    /// ownership exactly like the reference's process death).
    fn close(&mut self) {
        // SAFETY: the handle came from a successful `CreateMutexW`
        // in this process and is closed exactly once (the owning
        // path consumes the handle).
        unsafe {
            CloseHandle(self.0);
        }
    }
}

// The raw handle is process-local by construction (the guard rides
// the owning runtime thread — composition discipline, D-g21); the
// raw pointer keeps it !Send/!Sync automatically.

impl Drop for DedupGuard {
    fn drop(&mut self) {
        // The RAII close (the reference holds until exit — the drop
        // is the process-exit transcription).
        self.handle.close();
    }
}

/// The duplicate-instance guard (D-g30): holds the named mutex for
/// its whole lifetime (parity the reference holds until exit). A
/// second acquisition with the SAME key — in this process or any
/// other — refuses with [`DedupError::Duplicate`].
#[derive(PartialEq)]
pub struct DedupGuard {
    handle: MutexHandle,
    /// The key number (the diagnostics/error surface).
    key: u32,
}
impl DedupGuard {
    /// The held key (the error/diagnostics surface).
    #[must_use]
    pub fn key(&self) -> u32 {
        self.key
    }
}

// The manual Debug keeps the raw handle OUT of the diagnostics (the
// key is the honest surface; the test comparisons ride it).
impl std::fmt::Debug for DedupGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DedupGuard")
            .field("key", &self.key)
            .finish()
    }
}

/// Acquire the dedup guard for the configuration key (parity
/// nfqws.c:3540-3553 — the condition `dup_check && intercept` and
/// the phase order are the composition's decision, D-g30).
///
/// # Errors
/// [`DedupError::Duplicate`] when another instance holds the same
/// key; [`DedupError::Create`] when the mutex itself could not be
/// created (divergence 2).
pub fn acquire_dedup(key: u32) -> Result<DedupGuard, DedupError> {
    let name: Vec<u16> = dedup_name(key)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `name` is a NUL-terminated wide buffer that outlives
    // the call; the attributes pointer is NULL (default security —
    // parity the reference). The initial-owner flag is TRUE (the
    // windows-sys BOOL is the raw i32 — parity nfqws.c:3546).
    let handle = unsafe { CreateMutexW(ptr::null(), 1, name.as_ptr()) };
    if handle.is_null() {
        let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(DedupError::Create(code));
    }
    // The duplicate signal rides GetLastError (parity nfqws.c:3547 —
    // read immediately: no intervening call may clobber it).
    let already = unsafe { windows_sys::Win32::Foundation::GetLastError() } == ERROR_ALREADY_EXISTS;
    if already {
        // The reference closes the duplicate handle and refuses
        // (nfqws.c:3549-3551).
        MutexHandle(handle).close();
        return Err(DedupError::Duplicate(key));
    }
    Ok(DedupGuard {
        handle: MutexHandle(handle),
        key,
    })
}

// ---------------------------------------------------------------------------
// the open serialization (D-g31)
// ---------------------------------------------------------------------------

/// Run `section` under the open-serialization mutex (parity
/// darkmagic.c:1570-1588): create-or-wait(`INFINITE`) → section →
/// release → close. The reference guards `WinDivertOpen` against
/// the driver-start race; Aeris wraps the composition's `open` call
/// (the port stays single-opener — zapret_divert.rs:155-157).
///
/// # Errors
/// io errors from the mutex creation ([`io::Error::last_os_error`])
/// or from a failed wait (divergence 3 — `WAIT_FAILED`).
pub fn with_open_serialization<T>(section: impl FnOnce() -> T) -> Result<T, io::Error> {
    let name: Vec<u16> = OPEN_MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: the same buffer discipline as [`acquire_dedup`].
    let handle = unsafe { CreateMutexW(ptr::null(), 1, name.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // The ownership/wait discipline (parity darkmagic.c:1577-1579):
    // a freshly-created mutex is OWNED by this call (initial owner
    // TRUE — no wait needed); an existing one must be waited for.
    let already = unsafe { windows_sys::Win32::Foundation::GetLastError() } == ERROR_ALREADY_EXISTS;
    if already {
        let waited = unsafe { WaitForSingleObject(handle, INFINITE) };
        if !WAIT_OK.contains(&waited) {
            MutexHandle(handle).close();
            return Err(io::Error::from_raw_os_error(waited as i32));
        }
    }
    let outcome = section();
    // Release + close (parity darkmagic.c:1585-1586). The reference
    // restores the saved win32 error afterwards — Aeris carries the
    // typed error through `outcome` (module header).
    unsafe {
        ReleaseMutex(handle);
        CloseHandle(handle);
    }
    Ok(outcome)
}

// ---------------------------------------------------------------------------
// the --wf-save writer (D-g32)
// ---------------------------------------------------------------------------

/// Write the finished filter to `path` (parity `save_file`
/// helpers.c:154-173 / the `--wf-save` phase nfqws.c:3527-3539):
/// EXACT bytes WITHOUT the NUL terminator (the reference writes
/// `strlen` bytes). The creation failure maps onto the fopen-failed
/// class; `write_all` covers the ferror + short-write classes (EIO).
///
/// # Errors
/// io errors from the file creation or the write.
pub fn save_filter(path: &std::path::Path, filter: &str) -> io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::File::create(path)?;
    file.write_all(filter.as_bytes())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// tests (D-54: deterministic — named mutexes are process-visible, so
// the guard/serialization tests are LIVE structural gates without any
// elevation or driver; verified on the dev host 28.12: Global\
// mutex creation works unprivileged, duplicate → 183)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_name_is_namespaced_and_stable() {
        assert_eq!(dedup_name(42), "Global\\aeris_dpi_arg_42");
        assert_eq!(OPEN_MUTEX_NAME, "Global\\aeris_windivert_open");
    }

    #[test]
    fn dedup_guard_detects_duplicate_and_releases_on_drop() {
        // A unique key per run (the process id spreads the tests
        // across hosts; the key space is u32 — collisions with a
        // foreign instance are the duplicate class itself).
        let key = 0x000a_0e71 ^ std::process::id();
        let first = acquire_dedup(key).expect("the first acquisition holds");
        assert_eq!(first.key(), key);
        // The SAME key in the SAME process is a duplicate (the
        // named mutex is process-visible — parity the reference's
        // cross-process semantics).
        assert_eq!(acquire_dedup(key), Err(DedupError::Duplicate(key)));
        // A DIFFERENT key never collides.
        assert!(acquire_dedup(key ^ 1).is_ok());
        // Drop releases the guard — the key becomes available again.
        drop(first);
        assert!(acquire_dedup(key).is_ok());
    }

    #[test]
    fn open_serialization_orders_critical_sections() {
        // Thread A enters the section and blocks until released.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let order_a = std::sync::Arc::clone(&order);
        let a = std::thread::spawn(move || {
            with_open_serialization(|| {
                order_a
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("A-enter");
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
                order_a
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("A-exit");
            })
            .expect("the serialization succeeds");
        });
        // Thread B must NOT enter before A exits.
        entered_rx.recv().expect("A entered the section");
        let order_b = std::sync::Arc::clone(&order);
        let b = std::thread::spawn(move || {
            with_open_serialization(|| {
                order_b
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push("B-enter");
            })
            .expect("the serialization succeeds");
        });
        // Give B a scheduling window, then release A.
        std::thread::sleep(std::time::Duration::from_millis(50));
        release_tx.send(()).expect("A released");
        a.join().expect("A finished");
        b.join().expect("B finished");
        let order = order.lock().unwrap_or_else(|e| e.into_inner());
        // B entered ONLY after A exited (the serialization held).
        assert_eq!(*order, vec!["A-enter", "A-exit", "B-enter"]);
    }

    #[test]
    fn save_filter_writes_exact_bytes_without_nul() {
        let dir = std::env::temp_dir().join(format!(
            "aeris_wf_save_{}_{:x}",
            std::process::id(),
            rand_key()
        ));
        std::fs::create_dir_all(&dir).expect("the temp dir creates");
        let path = dir.join("filter.txt");
        let filter = "((ip.DstAddr == 1.2.3.4) or (ip.DstAddr == 5.6.7.8))";
        save_filter(&path, filter).expect("the save succeeds");
        // EXACT bytes — no NUL, no trailing newline (parity strlen).
        let written = std::fs::read(&path).expect("the file reads back");
        assert_eq!(written, filter.as_bytes());
        // The creation-failure class: a path under a missing
        // directory (parity the fopen-failed → false class).
        let bad = dir.join("no_such_dir").join("filter.txt");
        assert!(save_filter(&bad, filter).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A non-cryptographic per-run spread (the test keys only).
    fn rand_key() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0)
    }
}
