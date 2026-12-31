//! Windows Wintun primitives (TUN-02 device boundary).
//!
//! This module is the FFI boundary for the Wintun adapter/session layer:
//! restricted-search DLL loading, manual symbol resolution (Wintun is not
//! a Win32 API surface), RAII handles, ring-buffer packet types and the
//! read-wait primitive. It is domain-agnostic: no tunnel, config or
//! routing knowledge lives here.
//!
//! # Safety
//!
//! Raw Win32/Wintun calls are local to this module. Each `unsafe` block
//! documents its invariants. Signatures are verified against the pinned
//! wintun revision `ec0a6b9` (`api/wintun.h` + `api/exports.def`):
//! - wide strings are NUL-terminated UTF-16 buffers that outlive the call;
//! - adapter/session handles are owned exactly once by their RAII types
//!   (Drop closes/ends); packet buffers are owned by the session ring and
//!   released exactly once (received: Drop; sent: consumed by `send`);
//! - the read-wait event handle is session-managed and is NEVER closed by
//!   this crate (pinned wintun.h contract);
//! - Win32 error codes are mapped to typed errors without echoing any
//!   input content (D-35 logging posture).
//!
//! # Deferred surface
//!
//! None left: `WintunDeleteDriver` (installer/uninstaller concern)
//! was bound in the stage-12 дистрибуция slice (решение владельца
//! 29.12 — see `delete_driver`); `WintunSetLogger` was deferred in
//! C.2 and bound in C.5d (diagnostics consolidation — see
//! `set_logger` and [`decode_logger_message`]).

#![allow(unsafe_code)] // M-06: boundary-модуль — SAFETY на каждый сайт
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::time::Duration;

use sha2::{Digest, Sha256};

use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, FARPROC,
    GetLastError, HANDLE, HMODULE, WAIT_EVENT, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

/// Minimum ring capacity (`WINTUN_MIN_RING_CAPACITY`, 128 KiB), pinned
/// wintun.h constant.
pub const MIN_RING_CAPACITY: usize = 0x20000;
/// Maximum ring capacity (`WINTUN_MAX_RING_CAPACITY`, 64 MiB), pinned
/// wintun.h constant.
pub const MAX_RING_CAPACITY: usize = 0x4000000;
/// Maximum IP packet size (`WINTUN_MAX_IP_PACKET_SIZE`, 0xFFFF), pinned
/// wintun.h constant.
pub const MAX_IP_PACKET_SIZE: usize = 0xFFFF;

/// Wintun adapter handle (opaque `WINTUN_ADAPTER_HANDLE`).
type AdapterHandle = *mut c_void;
/// Wintun session handle (opaque `WINTUN_SESSION_HANDLE`).
type SessionHandle = *mut c_void;

/// Errors of the Wintun device boundary (fail-closed; Win32 codes carry
/// no input content — D-35 logging posture).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WintunError {
    /// The library or one of its exported symbols could not be loaded.
    #[error("wintun library unavailable: {0}")]
    LibraryUnavailable(String),
    /// `WintunCreateAdapter` failed (Win32 error code).
    #[error("wintun adapter creation failed (Win32 error {0})")]
    CreateAdapterFailed(u32),
    /// `WintunOpenAdapter` failed (Win32 error code).
    #[error("wintun adapter open failed (Win32 error {0})")]
    OpenAdapterFailed(u32),
    /// `WintunStartSession` failed (Win32 error code).
    #[error("wintun session start failed (Win32 error {0})")]
    StartSessionFailed(u32),
    /// `WintunReceivePacket` failed with an unmapped error (Win32 code).
    #[error("wintun receive failed (Win32 error {0})")]
    ReceiveFailed(u32),
    /// `WintunAllocateSendPacket` failed with an unmapped error (Win32 code).
    #[error("wintun send allocation failed (Win32 error {0})")]
    AllocateSendFailed(u32),
    /// The adapter is terminating (`ERROR_HANDLE_EOF` on receive/allocate).
    #[error("wintun adapter is terminating")]
    AdapterTerminating,
    /// The receive ring is exhausted (`ERROR_NO_MORE_ITEMS`).
    #[error("wintun receive buffer exhausted")]
    BufferExhausted,
    /// The receive ring is corrupt (`ERROR_INVALID_DATA`).
    #[error("wintun receive buffer corrupt")]
    BufferCorrupt,
    /// The send ring is full (`ERROR_BUFFER_OVERFLOW`).
    #[error("wintun send buffer full")]
    BufferFull,
    /// `WintunGetRunningDriverVersion` reported zero — the driver is not
    /// loaded (pinned wintun.h: `ERROR_FILE_NOT_FOUND`).
    #[error("wintun driver is not loaded")]
    DriverNotLoaded,
    /// `WintunDeleteDriver` failed (Win32 error code; pinned contract:
    /// adapters in use / access denied).
    #[error("wintun driver deletion failed (Win32 error {0})")]
    DeleteDriverFailed(u32),
    /// Ring capacity outside the pinned contract.
    #[error(
        "invalid ring capacity {0}: must be a power of two in {MIN_RING_CAPACITY}..={MAX_RING_CAPACITY}"
    )]
    InvalidCapacity(usize),
    /// Packet size above `MAX_IP_PACKET_SIZE`.
    #[error("packet size {0} exceeds {MAX_IP_PACKET_SIZE}")]
    PacketTooLarge(usize),
    /// An input string failed boundary validation (empty / interior NUL).
    #[error("invalid {field}: {reason}")]
    InvalidInput {
        /// Field label (e.g. `adapter name`).
        field: &'static str,
        /// Deterministic failure description.
        reason: String,
    },
    /// The read-wait call failed (Win32 error code).
    #[error("wintun read-wait failed (Win32 error {0})")]
    WaitFailed(u32),
    /// TOFU pin mismatch (WINTUN-SEC-1, owner decision 27.12): the DLL
    /// file hash differs from the hash pinned on first trusted use —
    /// possible library substitution; the load is refused.
    #[error("wintun.dll TOFU pin mismatch: expected {expected}, found {actual}")]
    PinMismatch {
        /// Pinned hash (lowercase hex, recorded on first trusted use).
        expected: String,
        /// Hash of the file seen now (lowercase hex).
        actual: String,
    },
    /// The TOFU pin store (file) is unreadable or carries a malformed
    /// hash. Fail-closed: a corrupt pin must never degrade to "first use".
    #[error("wintun.dll TOFU pin store error: {0}")]
    PinStore(String),
}

/// Errors of [`Guid::parse`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GuidError {
    /// The spelling is not 8-4-4-4-12 hexadecimal digits, optionally
    /// brace-enclosed.
    #[error("GUID must be 8-4-4-4-12 hexadecimal digits, optionally brace-enclosed: {0:?}")]
    Syntax(String),
}

/// Windows GUID binary layout (matches `windows_sys` `GUID`: little-
/// endian `Data1`/`Data2`/`Data3`, verbatim `Data4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GuidNative {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// A parsed Windows GUID (requested adapter GUID for deterministic NLA
/// generation; pinned wintun.h `WintunCreateAdapter` contract).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guid {
    native: GuidNative,
}

impl Guid {
    /// Parse the canonical 8-4-4-4-12 hexadecimal spelling (optionally
    /// brace-enclosed, either case). Fail-closed on anything else —
    /// including unbalanced braces (one-sided enclosure is rejected).
    pub fn parse(text: &str) -> Result<Self, GuidError> {
        let inner = if text.starts_with('{') {
            match text.strip_suffix('}') {
                Some(rest) => &rest[1..],
                None => return Err(GuidError::Syntax(text.to_owned())),
            }
        } else {
            if text.ends_with('}') {
                return Err(GuidError::Syntax(text.to_owned()));
            }
            text
        };
        let parts: Vec<&str> = inner.split('-').collect();
        let expected_len = [8usize, 4, 4, 4, 12];
        if parts.len() != expected_len.len() {
            return Err(GuidError::Syntax(text.to_owned()));
        }
        let mut hex = String::with_capacity(32);
        for (part, expected) in parts.iter().zip(expected_len) {
            if part.len() != expected || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(GuidError::Syntax(text.to_owned()));
            }
            hex.push_str(part);
        }
        // 32 hex digits -> 16 bytes in printed (big-endian) order; the
        // integer fields take their printed value, Data4 stays verbatim.
        let byte_at = |index: usize| -> u8 {
            u8::from_str_radix(&hex[2 * index..2 * index + 2], 16)
                .expect("hex validated by the group check")
        };
        let data1 = u32::from_be_bytes([byte_at(0), byte_at(1), byte_at(2), byte_at(3)]);
        let data2 = u16::from_be_bytes([byte_at(4), byte_at(5)]);
        let data3 = u16::from_be_bytes([byte_at(6), byte_at(7)]);
        let mut data4 = [0u8; 8];
        for (slot, byte) in data4.iter_mut().enumerate() {
            *byte = byte_at(8 + slot);
        }
        Ok(Self {
            native: GuidNative {
                data1,
                data2,
                data3,
                data4,
            },
        })
    }

    /// Canonical lowercase spelling without braces (deterministic):
    /// groups 8-4-4-4-12, where the last two groups carry `Data4`
    /// verbatim (2 + 6 bytes).
    pub fn to_canonical_string(self) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.native.data1,
            self.native.data2,
            self.native.data3,
            self.native.data4[0],
            self.native.data4[1],
            self.native.data4[2],
            self.native.data4[3],
            self.native.data4[4],
            self.native.data4[5],
            self.native.data4[6],
            self.native.data4[7],
        )
    }

    // J (P3-C C.2): exercised only via create_adapter, which requires the
    // official wintun.dll + admin rights — live gate tests/wintun_live_gates.rs.
    fn native(self) -> GuidNative {
        self.native
    }
}

impl std::fmt::Display for Guid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

/// Wintun function signatures (pinned wintun.h; `WINAPI` is the system
/// ABI — stdcall on x86, C on x64/arm64).
type CreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const GuidNative) -> AdapterHandle;
type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> AdapterHandle;
type CloseAdapterFn = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuidFn = unsafe extern "system" fn(AdapterHandle, *mut u64);
type GetRunningDriverVersionFn = unsafe extern "system" fn() -> u32;
type StartSessionFn = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type EndSessionFn = unsafe extern "system" fn(SessionHandle);
type GetReadWaitEventFn = unsafe extern "system" fn(SessionHandle) -> HANDLE;
type ReceivePacketFn = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
type ReleaseReceivePacketFn = unsafe extern "system" fn(SessionHandle, *const u8);
type AllocateSendPacketFn = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
type SendPacketFn = unsafe extern "system" fn(SessionHandle, *const u8);
/// `WintunSetLogger` signature (pinned wintun.h: a single nullable
/// callback parameter — no context pointer; `None` disables).
type SetLoggerFn = unsafe extern "system" fn(Option<WintunLoggerCallback>);
/// `WintunDeleteDriver` signature (pinned exports.def + wintun.h
/// `WINTUN_DELETE_DRIVER_FUNC`: `BOOL WINAPI (VOID)` — no parameters;
/// nonzero = success, zero = failure with `GetLastError`).
type DeleteDriverFn = unsafe extern "system" fn() -> i32;

/// Wintun logger message level (pinned wintun.h `WINTUN_LOGGER_LEVEL`:
/// an anonymous enum with implicit values 0/1/2; the supported-target
/// toolchain (MSVC, Windows x64) defaults the underlying type to int —
/// `repr(i32)` matches that ABI; the driver emits only the defined
/// values).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WintunLoggerLevel {
    /// `WINTUN_LOG_INFO` (informational).
    Info = 0,
    /// `WINTUN_LOG_WARN` (warning).
    Warn = 1,
    /// `WINTUN_LOG_ERR` (error).
    Error = 2,
}

/// Wintun logger callback (pinned wintun.h `WINTUN_LOGGER_CALLBACK`;
/// `CALLBACK` is the system ABI). Pinned contract (wintun.h verbatim
/// semantics): the new logger MAY be called from various threads
/// CONCURRENTLY — a sink that requires serialization must handle it
/// inside the sink. Defensive engineering note (NOT a header quote):
/// a sink must not re-enter wintun from the callback — the logger runs
/// on driver threads, and re-entry risks deadlock against the driver's
/// own serialization.
///
/// `timestamp_100ns`: 100-nanosecond intervals since 1601-01-01 UTC
/// (the FILETIME epoch; pinned wintun.h). `message`: NUL-terminated
/// wide string (`_In_z_ LPCWSTR`) — decode with [`decode_logger_message`].
pub type WintunLoggerCallback = extern "system" fn(WintunLoggerLevel, u64, *const u16);

/// Defensive bound for the logger message scan (code units): the pinned
/// `_In_z_` contract guarantees NUL termination; a violating producer
/// must not turn the decode into an unbounded read.
const MAX_LOGGER_MESSAGE_UNITS: usize = 4096;

/// Decode a logger callback message pointer (lossy UTF-16 up to the
/// terminating NUL, bounded by [`MAX_LOGGER_MESSAGE_UNITS`]). A NULL
/// input decodes to the empty string defensively (the pinned contract
/// never sends one).
///
/// Safety of the raw pointer rests on the pinned wintun.h contract:
/// inside a logger callback `message` is a valid NUL-terminated wide
/// string for the callback's duration. The scan is total and
/// defensive (null guard + hard bound), so even a contract-violating
/// producer cannot turn the decode into an unbounded read.
// Scoped exception (AGENTS §3): the only intended call sites are
// extern sink functions receiving the contract-guaranteed pointer
// from the driver; marking the helper `unsafe` would add ceremony
// there without a safety benefit, and the defensive bound removes
// the over-read hazard the lint guards against.
#[allow(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "FFI decode helper: validity guaranteed by the pinned wintun logger callback contract; null-guarded and bounded scan cannot over-read"
)]
#[must_use]
pub fn decode_logger_message(message: *const u16) -> String {
    if message.is_null() {
        return String::new();
    }
    // SAFETY: `message` points at the driver's callback buffer, valid
    // for the duration of the callback; the scan stops at the first
    // NUL (contract-guaranteed) or at the defensive bound; the slice
    // stays within the same allocation.
    let units = unsafe {
        let mut end = 0usize;
        while end < MAX_LOGGER_MESSAGE_UNITS && *message.add(end) != 0 {
            end += 1;
        }
        std::slice::from_raw_parts(message, end)
    };
    String::from_utf16_lossy(units)
}

/// Resolved function table of one loaded wintun.dll instance.
#[derive(Clone, Copy)]
struct WintunFns {
    create_adapter: CreateAdapterFn,
    open_adapter: OpenAdapterFn,
    close_adapter: CloseAdapterFn,
    get_adapter_luid: GetAdapterLuidFn,
    get_running_driver_version: GetRunningDriverVersionFn,
    start_session: StartSessionFn,
    end_session: EndSessionFn,
    get_read_wait_event: GetReadWaitEventFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
    set_logger: SetLoggerFn,
    delete_driver: DeleteDriverFn,
}

/// A loaded wintun.dll instance with its resolved function table.
///
/// The module handle is never released (the library lives for the process
/// lifetime — standard for driver shim DLLs); cloning shares the handle
/// without an extra reference count. The table is immutable after load,
/// so instances are `Send + Sync`.
#[derive(Clone)]
pub struct WintunLibrary {
    module: HMODULE,
    fns: WintunFns,
}

// J (P3-C C.2): needs a successfully loaded library instance (official
// wintun.dll) — live gate tests/wintun_live_gates.rs.
impl std::fmt::Debug for WintunLibrary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WintunLibrary")
            .field("module", &self.module)
            .finish_non_exhaustive()
    }
}

// SAFETY: the instance owns an immutable function table and a shared
// module handle; the underlying Wintun entry points used concurrently are
// documented thread-safe by the pinned wintun.h (receive/release/
// allocate/send), and no call mutates this struct.
unsafe impl Send for WintunLibrary {}
unsafe impl Sync for WintunLibrary {}

/// Resolve one exported symbol of a loaded module into a typed fn
/// pointer. A macro (not a generic fn) because `transmute` needs a
/// concrete target type at each expansion site.
macro_rules! resolve_symbol {
    ($module:expr, $name:expr, $ty:ty) => {{
        let name_nul: Vec<u8> = $name
            .bytes()
            .map(|b| b as u8)
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `name_nul` is NUL-terminated and outlives the call;
        // `module` is a live handle from LoadLibraryExW owned by the
        // loader.
        let proc: FARPROC = unsafe { GetProcAddress($module, name_nul.as_ptr()) };
        let proc = match proc {
            Some(proc) => proc,
            None => {
                return Err(WintunError::LibraryUnavailable(format!(
                    "exported symbol \"{}\" not found in wintun.dll",
                    $name
                )));
            }
        };
        // SAFETY: GetProcAddress guarantees the symbol is an exported
        // function of the loaded module; the concrete signature is
        // verified against the pinned wintun.h declaration (function
        // pointer cast of equal size — both are thin pointers — same
        // system ABI).
        Ok(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(proc) })
    }};
}

/// Read the thread-local Win32 error code immediately after a failed FFI
/// call (no input content is echoed — D-35).
fn last_error() -> u32 {
    // SAFETY: GetLastError reads thread-local state; called directly after
    // a failed call on the same thread.
    unsafe { GetLastError() }
}

/// NUL-terminated UTF-16 form of a validated name.
fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// NUL-terminated UTF-16 form of a path component (OsStr route for
/// non-UTF-8 paths).
fn path_to_wide(path: &Path) -> Option<Vec<u16>> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // Reject interior NULs (OsStr can carry them; the API would truncate).
    if wide[..wide.len() - 1].contains(&0) {
        return None;
    }
    Some(wide)
}

fn validate_capacity(capacity: usize) -> Result<(), WintunError> {
    if !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity) || !capacity.is_power_of_two() {
        return Err(WintunError::InvalidCapacity(capacity));
    }
    Ok(())
}

fn validate_packet_size(size: usize) -> Result<(), WintunError> {
    if size > MAX_IP_PACKET_SIZE {
        return Err(WintunError::PacketTooLarge(size));
    }
    Ok(())
}

fn validate_name(value: &str, field: &'static str) -> Result<(), WintunError> {
    if value.is_empty() {
        return Err(WintunError::InvalidInput {
            field,
            reason: "must not be empty".to_owned(),
        });
    }
    if value.contains('\0') {
        return Err(WintunError::InvalidInput {
            field,
            reason: "must not contain NUL".to_owned(),
        });
    }
    Ok(())
}

/// Wait outcome of the session read-wait primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// The event became signaled (data may be available).
    Signaled,
    /// The timeout elapsed first.
    Timeout,
}

/// Map a wait timeout to the Win32 milliseconds argument (saturating at
/// `INFINITE`; documented).
fn duration_to_wait_ms(timeout: Option<Duration>) -> u32 {
    match timeout {
        None => INFINITE,
        Some(duration) => {
            let millis = duration.as_millis();
            if millis > u32::MAX as u128 {
                INFINITE
            } else {
                millis as u32
            }
        }
    }
}

/// Wait on a Win32 event handle (never closed here — the caller owns it).
fn wait_on_event(event: HANDLE, timeout: Option<Duration>) -> Result<WaitOutcome, WintunError> {
    let millis = duration_to_wait_ms(timeout);
    // SAFETY: `event` is a valid handle owned by the caller (session-managed
    // or test-created); the wait does not close it; `millis` is a plain
    // duration argument.
    let result: WAIT_EVENT = unsafe { WaitForSingleObject(event, millis) };
    match result {
        WAIT_OBJECT_0 => Ok(WaitOutcome::Signaled),
        WAIT_TIMEOUT => Ok(WaitOutcome::Timeout),
        _ => Err(WintunError::WaitFailed(last_error())),
    }
}

// ---------------------------------------------------------------------------
// TOFU hash pin (WINTUN-SEC-1; owner decision 27.12)
// ---------------------------------------------------------------------------

/// SHA-256 of `path` as lowercase hex. Reads the whole file (wintun.dll is
/// a few hundred KiB; the one-time cost on the load path is acceptable).
/// File-read failures are typed [`WintunError::PinStore`] (fail-closed: a
/// DLL that cannot be hashed cannot be pinned/verified).
fn sha256_hex_of(path: &Path) -> Result<String, WintunError> {
    let bytes = std::fs::read(path)
        .map_err(|e| WintunError::PinStore(format!("cannot read {}: {e}", path.display())))?;
    let digest = Sha256::digest(bytes);
    // `char::from_digit(_, 16)` yields lowercase nibbles — the pinned
    // normalization compared case-insensitively in `verify_tofu_pin`.
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push(char::from_digit((byte >> 4) as u32, 16).expect("nibble"));
        hex.push(char::from_digit((byte & 0xF) as u32, 16).expect("nibble"));
    }
    Ok(hex)
}

/// TOFU pin verification (owner decision 27.12, WINTUN-SEC-1): the
/// SHA-256 of `dll_path` is RECORDED in `pin_file` on first trusted use
/// and COMPARED on every subsequent load. A mismatch refuses the load
/// (the file changed since it was first trusted — possible substitution).
///
/// Threat model note: TOFU protects against substitution between loads
/// (a stale or malicious file swapped in after the trusted first use). An
/// attacker with write access to BOTH the DLL and the pin store defeats
/// any purely local pin; the pin store location follows the per-user
/// trust boundary (caller policy: `%LOCALAPPDATA%\Aeris`, D-28 precedent).
///
/// A malformed (non-hex / wrong-length) pin file is NOT "first use" —
/// fail-closed [`WintunError::PinStore`].
fn verify_tofu_pin(dll_path: &Path, pin_file: &Path) -> Result<(), WintunError> {
    let actual = sha256_hex_of(dll_path)?;
    if pin_file.exists() {
        let pinned_raw = std::fs::read_to_string(pin_file).map_err(|e| {
            WintunError::PinStore(format!("cannot read pin {}: {e}", pin_file.display()))
        })?;
        let pinned = pinned_raw.trim();
        if pinned.len() != 64 || !pinned.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(WintunError::PinStore(format!(
                "malformed pin in {}",
                pin_file.display()
            )));
        }
        if !pinned.eq_ignore_ascii_case(&actual) {
            return Err(WintunError::PinMismatch {
                expected: pinned.to_ascii_lowercase(),
                actual,
            });
        }
        Ok(())
    } else {
        // First trusted use: record the pin. Parent creation and the
        // write itself fail typed — no silent degradation to unpinned.
        if let Some(parent) = pin_file.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| WintunError::PinStore(format!("cannot create pin dir: {e}")))?;
        }
        std::fs::write(pin_file, format!("{actual}\n")).map_err(|e| {
            WintunError::PinStore(format!("cannot write pin {}: {e}", pin_file.display()))
        })
    }
}

/// Candidate file paths replicating the restricted loader search order of
/// [`WintunLibrary::load_default`] (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
/// LOAD_LIBRARY_SEARCH_SYSTEM32`): the executable directory first, then
/// `%SystemRoot%\System32`. Used to hash the exact file the loader will
/// pick BEFORE `LoadLibraryExW` maps it (verification precedes mapping —
/// a mapped DLL runs its loader code at load time).
///
/// Known approximation (documented): `%SystemRoot%` stands in for
/// `GetSystemWindowsDirectoryW` (identical in every normal Windows
/// installation); a TOCTOU swap between verification and load is outside
/// the TOFU threat model (see [`verify_tofu_pin`]).
///
/// Public since stage 12 (slice 12-2): `aeris doctor` reports the
/// restricted-search candidates EXACTLY as the loader resolves them —
/// reuse beats a duplicated (and drifting) path list (AGENTS §3).
pub fn default_candidate_paths() -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("wintun.dll"));
    }
    if let Ok(system_root) = std::env::var("SystemRoot")
        && !system_root.is_empty()
    {
        candidates.push(
            std::path::PathBuf::from(system_root)
                .join("System32")
                .join("wintun.dll"),
        );
    }
    candidates
}

impl WintunLibrary {
    /// Load from the restricted default search: application directory +
    /// system32 only (never cwd/PATH — anti DLL-hijack, see crate docs).
    pub fn load_default() -> Result<Self, WintunError> {
        let name = to_wide("wintun.dll");
        // SAFETY: `name` is NUL-terminated and outlives the call; restricted
        // search flags prevent cwd/PATH probing.
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(WintunError::LibraryUnavailable(format!(
                "LoadLibraryExW(\"wintun.dll\") failed (Win32 error {})",
                last_error()
            )));
        }
        // J (P3-C C.2): success path requires a deployed wintun.dll —
        // live gate tests/wintun_live_gates.rs (AERIS_WINTUN_DLL).
        Self::from_module(module)
    }

    /// Load from an explicit path (tests / custom deployments). The path
    /// must exist; interior NULs are rejected.
    pub fn load_from(path: &Path) -> Result<Self, WintunError> {
        let Some(name) = path_to_wide(path) else {
            return Err(WintunError::LibraryUnavailable(
                "library path contains a NUL byte".to_owned(),
            ));
        };
        // SAFETY: `name` is NUL-terminated and outlives the call; an
        // explicit path with restricted flags loads exactly that file
        // (the search-order flags do not widen an absolute path).
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(WintunError::LibraryUnavailable(format!(
                "LoadLibraryExW(\"{}\") failed (Win32 error {})",
                path.display(),
                last_error()
            )));
        }
        Self::from_module(module)
    }

    /// Load with a TOFU hash pin (WINTUN-SEC-1, owner decision 27.12):
    /// verifies/records the SHA-256 of the exact file at `dll_path`
    /// BEFORE loading it, then loads via the same restricted search as
    /// [`WintunLibrary::load_from`]. `pin_file` is the trusted pin store
    /// (created on first trusted use — see [`verify_tofu_pin`]).
    /// Production callers MUST prefer this over the unpinned [`WintunLibrary::load_from`]
    /// (kept unpinned for tests and diagnostic overrides only).
    pub fn load_pinned(dll_path: &Path, pin_file: &Path) -> Result<Self, WintunError> {
        verify_tofu_pin(dll_path, pin_file)?;
        Self::load_from(dll_path)
    }

    /// Default search with a TOFU hash pin (WINTUN-SEC-1, owner decision
    /// 27.12): resolves the same candidate order as
    /// [`WintunLibrary::load_default`] (executable directory, then
    /// `%SystemRoot%\System32` — see [`default_candidate_paths`]),
    /// verifies/records the hash of the first existing candidate BEFORE
    /// `LoadLibraryExW` maps it, then loads. No candidate exists — the
    /// same explicit refusal as `load_default` when the loader finds
    /// nothing. Production callers MUST prefer this over the unpinned
    /// [`WintunLibrary::load_default`].
    pub fn load_default_pinned(pin_file: &Path) -> Result<Self, WintunError> {
        for candidate in default_candidate_paths() {
            if candidate.is_file() {
                verify_tofu_pin(&candidate, pin_file)?;
                return Self::load_default();
            }
        }
        Err(WintunError::LibraryUnavailable(
            "LoadLibraryExW(\"wintun.dll\") failed (no candidate in the restricted search path)"
                .to_owned(),
        ))
    }

    fn from_module(module: HMODULE) -> Result<Self, WintunError> {
        // J (P3-C C.2): unit tests exercise the FIRST symbol only (via a
        // non-wintun DLL mismatch); the remaining thirteen resolve only
        // with the official wintun.dll — live gate tests/wintun_live_gates.rs.
        let fns = WintunFns {
            create_adapter: resolve_symbol!(module, "WintunCreateAdapter", CreateAdapterFn)?,
            open_adapter: resolve_symbol!(module, "WintunOpenAdapter", OpenAdapterFn)?,
            close_adapter: resolve_symbol!(module, "WintunCloseAdapter", CloseAdapterFn)?,
            get_adapter_luid: resolve_symbol!(module, "WintunGetAdapterLUID", GetAdapterLuidFn)?,
            get_running_driver_version: resolve_symbol!(
                module,
                "WintunGetRunningDriverVersion",
                GetRunningDriverVersionFn
            )?,
            start_session: resolve_symbol!(module, "WintunStartSession", StartSessionFn)?,
            end_session: resolve_symbol!(module, "WintunEndSession", EndSessionFn)?,
            get_read_wait_event: resolve_symbol!(
                module,
                "WintunGetReadWaitEvent",
                GetReadWaitEventFn
            )?,
            receive_packet: resolve_symbol!(module, "WintunReceivePacket", ReceivePacketFn)?,
            release_receive_packet: resolve_symbol!(
                module,
                "WintunReleaseReceivePacket",
                ReleaseReceivePacketFn
            )?,
            allocate_send_packet: resolve_symbol!(
                module,
                "WintunAllocateSendPacket",
                AllocateSendPacketFn
            )?,
            send_packet: resolve_symbol!(module, "WintunSendPacket", SendPacketFn)?,
            // C.5d: diagnostics wiring (deferred surface of C.2 closed).
            set_logger: resolve_symbol!(module, "WintunSetLogger", SetLoggerFn)?,
            // Stage 12 (дистрибуция, решение владельца 29.12): the
            // installer/uninstaller concern — the last deferred export.
            delete_driver: resolve_symbol!(module, "WintunDeleteDriver", DeleteDriverFn)?,
        };
        Ok(Self { module, fns })
    }

    /// Create a new adapter (pinned wintun.h contract: a NULL return with
    /// `GetLastError` means failure; Drop closes AND removes the adapter).
    ///
    /// `requested_guid` influences NLA generation deterministically;
    /// `None` lets the system pick a random GUID (reference behaviour of
    /// the pinned revision's consumers). Names are validated (non-empty,
    /// no interior NUL); no length cap is pre-applied (the reference does
    /// not pre-validate either — the DLL rejects over-long names).
    // J (P3-C C.2): the whole call path requires the official wintun.dll +
    // admin rights — live gate tests/wintun_live_gates.rs.
    pub fn create_adapter(
        &self,
        name: &str,
        tunnel_type: &str,
        requested_guid: Option<&Guid>,
    ) -> Result<Adapter, WintunError> {
        validate_name(name, "adapter name")?;
        validate_name(tunnel_type, "tunnel type")?;
        let name_wide = to_wide(name);
        let tunnel_wide = to_wide(tunnel_type);
        let handle = match requested_guid {
            Some(guid) => {
                let guid = guid.native();
                // SAFETY: wide buffers are NUL-terminated and outlive the
                // call; `guid` is a stack value whose address is passed for
                // the duration of the call only (the API does not retain it).
                unsafe {
                    (self.fns.create_adapter)(name_wide.as_ptr(), tunnel_wide.as_ptr(), &guid)
                }
            }
            None => {
                // SAFETY: wide buffers are NUL-terminated and outlive the
                // call; a NULL requested GUID is the documented contract.
                unsafe {
                    (self.fns.create_adapter)(name_wide.as_ptr(), tunnel_wide.as_ptr(), ptr::null())
                }
            }
        };
        if handle.is_null() {
            return Err(WintunError::CreateAdapterFailed(last_error()));
        }
        Ok(Adapter {
            library: self.clone(),
            handle,
        })
    }

    /// Open an existing adapter (NULL return + `GetLastError` = failure).
    // J (P3-C C.2): requires the official wintun.dll + admin rights —
    // live gate tests/wintun_live_gates.rs.
    pub fn open_adapter(&self, name: &str) -> Result<Adapter, WintunError> {
        validate_name(name, "adapter name")?;
        let name_wide = to_wide(name);
        // SAFETY: wide buffer is NUL-terminated and outlives the call.
        let handle = unsafe { (self.fns.open_adapter)(name_wide.as_ptr()) };
        if handle.is_null() {
            return Err(WintunError::OpenAdapterFailed(last_error()));
        }
        Ok(Adapter {
            library: self.clone(),
            handle,
        })
    }

    /// Loaded driver version (zero return = driver not loaded, pinned
    /// wintun.h contract).
    // J (P3-C C.2): requires the official wintun.dll + admin rights —
    // live gate tests/wintun_live_gates.rs.
    pub fn running_driver_version(&self) -> Result<u32, WintunError> {
        // SAFETY: no arguments; the function pointer is resolved and the
        // module stays loaded for the process lifetime.
        let version = unsafe { (self.fns.get_running_driver_version)() };
        if version == 0 {
            return Err(WintunError::DriverNotLoaded);
        }
        Ok(version)
    }

    /// Set the process-global wintun logger (pinned wintun.h
    /// `WintunSetLogger`); `None` disables it (the pinned contract
    /// allows a NULL callback).
    ///
    /// Concurrency contract (pinned wintun.h): the new logger MAY be
    /// called from various threads CONCURRENTLY — a sink that requires
    /// serialization handles it inside the sink. Defensive note (not a
    /// header quote): the sink must not re-enter wintun (the logger
    /// runs on driver threads; re-entry risks deadlock). The pinned
    /// header does not document thread-safety of `WintunSetLogger`
    /// itself: register early (start-up) before device activity, or
    /// treat a mid-run switch as a race inherent to the API.
    ///
    /// Infallible: a pure user-mode global setter with no failure
    /// channel; symbol presence is guaranteed by load-time resolution.
    // J (P3-C C.5d): the call itself needs the official wintun.dll —
    // live gate tests/wintun_live_gates.rs (message delivery needs
    // driver activity).
    pub fn set_logger(&self, callback: Option<WintunLoggerCallback>) {
        // SAFETY: `self.fns.set_logger` is a resolved export of the
        // loaded module (load-time resolution); the argument is
        // pointer-sized (the `Option<fn>` null niche matches the pinned
        // nullable parameter); a `Some` callback is code — a function
        // pointer valid for the process lifetime.
        unsafe { (self.fns.set_logger)(callback) };
    }

    /// Delete the Wintun driver (pinned exports.def, wintun.h
    /// `WINTUN_DELETE_DRIVER_FUNC`): «Deletes the Wintun driver if there
    /// are no more adapters in use»; nonzero = success, zero = failure
    /// (`GetLastError`).
    ///
    /// Installer/uninstaller concern (забота инсталлятора — привязка
    /// среза дистрибуции 12-18, решение владельца 29.12). **DESTRUCTIVE**:
    /// автоматических живых гейтов НЕТ (удаление драйвера на хосте —
    /// ручная операция инсталлятора/деинсталлятора, R10-D3 доставка);
    /// типизированный отказ с Win32-кодом (скрытых ветвей нет).
    pub fn delete_driver(&self) -> Result<(), WintunError> {
        // SAFETY: `self.fns.delete_driver` is a resolved export of the
        // loaded module (load-time resolution); the pinned signature
        // takes no parameters.
        let ok = unsafe { (self.fns.delete_driver)() };
        if ok != 0 {
            return Ok(());
        }
        Err(WintunError::DeleteDriverFailed(last_error()))
    }
}

/// RAII handle to a Wintun adapter.
///
/// Drop calls `WintunCloseAdapter` exactly once — which also removes an
/// adapter created with `WintunCreateAdapter` (pinned wintun.h contract).
/// Not `Clone`: handle ownership is singular.
pub struct Adapter {
    library: WintunLibrary,
    handle: AdapterHandle,
}

impl Adapter {
    /// Adapter LUID (`WintunGetAdapterLUID`; `NET_LUID` is a ULONG64 on
    /// all supported targets).
    // J (P3-C C.2): requires the official wintun.dll + admin rights —
    // live gate tests/wintun_live_gates.rs.
    pub fn luid(&self) -> Result<u64, WintunError> {
        let mut luid: u64 = 0;
        // SAFETY: the handle is a live adapter owned exclusively by this
        // value; `luid` outlives the call.
        unsafe { (self.library.fns.get_adapter_luid)(self.handle, &mut luid) };
        Ok(luid)
    }

    /// Start a session with a ring capacity that is a power of two in
    /// [`MIN_RING_CAPACITY`, `MAX_RING_CAPACITY`].
    // J (P3-C C.2): requires the official wintun.dll + admin rights —
    // live gate tests/wintun_live_gates.rs.
    pub fn start_session(&self, capacity: usize) -> Result<Session, WintunError> {
        validate_capacity(capacity)?;
        // SAFETY: live adapter handle owned by this value; capacity passed
        // validation (fits u32); the returned session handle is owned
        // exactly once by the returned Session.
        let handle = unsafe { (self.library.fns.start_session)(self.handle, capacity as u32) };
        if handle.is_null() {
            return Err(WintunError::StartSessionFailed(last_error()));
        }
        Ok(Session {
            library: self.library.clone(),
            handle,
        })
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // J (P3-C C.2): close runs only for a live adapter handle.
        // SAFETY: the handle is owned exclusively by this value; close runs
        // exactly once (no Clone).
        unsafe { (self.library.fns.close_adapter)(self.handle) };
    }
}

/// RAII handle to a Wintun session.
///
/// Drop calls `WintunEndSession` exactly once. Packet operations are
/// thread-safe per the pinned wintun.h contract; end-of-session ordering
/// is the device layer's responsibility (this crate cannot encode it).
pub struct Session {
    library: WintunLibrary,
    handle: SessionHandle,
}

impl Session {
    /// Receive one layer-3 packet from the ring.
    ///
    /// Maps the pinned contract errors: `ERROR_HANDLE_EOF` →
    /// [`WintunError::AdapterTerminating`], `ERROR_NO_MORE_ITEMS` →
    /// [`WintunError::BufferExhausted`], `ERROR_INVALID_DATA` →
    /// [`WintunError::BufferCorrupt`].
    // J (P3-C C.2): requires the official wintun.dll + admin rights —
    // live gate tests/wintun_live_gates.rs.
    pub fn receive_packet(&self) -> Result<ReceivedPacket<'_>, WintunError> {
        let mut size: u32 = 0;
        // SAFETY: live session handle owned by this value; `size` outlives
        // the call; the returned buffer is owned by the session ring and
        // released exactly once by ReceivedPacket's Drop.
        let ptr = unsafe { (self.library.fns.receive_packet)(self.handle, &mut size) };
        if ptr.is_null() {
            return Err(match last_error() {
                ERROR_HANDLE_EOF => WintunError::AdapterTerminating,
                ERROR_NO_MORE_ITEMS => WintunError::BufferExhausted,
                ERROR_INVALID_DATA => WintunError::BufferCorrupt,
                code => WintunError::ReceiveFailed(code),
            });
        }
        Ok(ReceivedPacket {
            library: self.library.clone(),
            session: self,
            ptr,
            len: size as usize,
        })
    }

    /// Allocate a send buffer of exactly `size` bytes (≤
    /// [`MAX_IP_PACKET_SIZE`]).
    ///
    /// Maps `ERROR_HANDLE_EOF` → [`WintunError::AdapterTerminating`] and
    /// `ERROR_BUFFER_OVERFLOW` → [`WintunError::BufferFull`].
    // J (P3-C C.2): requires the official wintun.dll + admin rights —
    // live gate tests/wintun_live_gates.rs.
    pub fn allocate_send_packet(&self, size: usize) -> Result<SendPacket<'_>, WintunError> {
        validate_packet_size(size)?;
        // SAFETY: live session handle; size validated (fits u32); the
        // buffer is owned by the ring until SendPacket::send consumes it.
        let ptr = unsafe { (self.library.fns.allocate_send_packet)(self.handle, size as u32) };
        if ptr.is_null() {
            return Err(match last_error() {
                ERROR_HANDLE_EOF => WintunError::AdapterTerminating,
                ERROR_BUFFER_OVERFLOW => WintunError::BufferFull,
                code => WintunError::AllocateSendFailed(code),
            });
        }
        Ok(SendPacket {
            library: self.library.clone(),
            session: self,
            ptr,
            len: size,
        })
    }

    /// Wait for the session read-wait event (pinned wintun.h: wait before
    /// retrying `receive_packet` after [`WintunError::BufferExhausted`]).
    /// The event handle is session-managed and is never closed here.
    // J (P3-C C.2): requires the official wintun.dll + admin rights —
    // live gate tests/wintun_live_gates.rs.
    pub fn wait_readable(&self, timeout: Option<Duration>) -> Result<WaitOutcome, WintunError> {
        // SAFETY: live session handle owned by this value; the returned
        // event handle is session-managed (contract: do not CloseHandle).
        let event = unsafe { (self.library.fns.get_read_wait_event)(self.handle) };
        wait_on_event(event, timeout)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // J (P3-C C.2): end runs only for a live session handle.
        // SAFETY: the handle is owned exclusively by this value; end runs
        // exactly once (no Clone).
        unsafe { (self.library.fns.end_session)(self.handle) };
    }
}

/// A received layer-3 packet borrowed from the session ring.
///
/// Deref/DerefMut yield the packet bytes (pinned wintun.h: "Client may
/// modify its content at will"); Drop releases the ring slot exactly once.
/// The borrow ties the packet to a live session.
pub struct ReceivedPacket<'s> {
    library: WintunLibrary,
    session: &'s Session,
    ptr: *mut u8,
    len: usize,
}

// J (P3-C C.2): packet accessors run only for ring buffers obtained from
// a live session — live gate tests/wintun_live_gates.rs.
impl std::ops::Deref for ReceivedPacket<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: ptr/len come from WintunReceivePacket (valid until
        // release); the slice lives for &self.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl std::ops::DerefMut for ReceivedPacket<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: ptr/len come from WintunReceivePacket (valid until
        // release, content writable per the pinned contract); the slice
        // lives for &mut self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for ReceivedPacket<'_> {
    fn drop(&mut self) {
        // J (P3-C C.2): release runs only for a live ring slot.
        // SAFETY: the ring slot is owned by the session until released;
        // release runs exactly once (no Clone).
        unsafe { (self.library.fns.release_receive_packet)(self.session.handle, self.ptr) };
    }
}

/// An allocated send buffer.
///
/// Fill via [`SendPacket::as_mut_slice`], then [`SendPacket::send`]
/// consumes it (sends AND releases the ring slot — one call, pinned
/// wintun.h contract). Wintun has no cancel API: dropping an un-sent
/// packet leaks its ring slot until session end (documented sharp edge;
/// the allocation order defines the send order).
pub struct SendPacket<'s> {
    library: WintunLibrary,
    session: &'s Session,
    ptr: *mut u8,
    len: usize,
}

impl SendPacket<'_> {
    // J (P3-C C.2): send-buffer operations run only for a live session —
    // live gate tests/wintun_live_gates.rs.
    /// Allocated packet size (immutable view of the buffer).
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr/len come from WintunAllocateSendPacket (valid until
        // send); the slice lives for &self.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Mutable view for filling the packet.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: ptr/len come from WintunAllocateSendPacket (valid until
        // send, content writable per the pinned contract); the slice lives
        // for &mut self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// Send the packet and release the ring slot (consumes the packet).
    pub fn send(self) {
        // SAFETY: the buffer is owned by the ring until send; consuming
        // self guarantees exactly one send (no Drop runs afterwards —
        // SendPacket has no Drop impl).
        unsafe { (self.library.fns.send_packet)(self.session.handle, self.ptr) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Test-only primitives (event lifecycle of the wait helper).
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

    #[test]
    fn capacity_validation_matrix() {
        // Powers of two inside the pinned range pass.
        for capacity in [MIN_RING_CAPACITY, 0x40000, 0x100000, MAX_RING_CAPACITY] {
            assert!(validate_capacity(capacity).is_ok(), "{capacity:#x}");
        }
        // Non-powers, below-min, above-max, zero fail closed.
        for capacity in [
            0,
            1,
            0x10000,
            0x1FFFF,
            0x20001,
            MAX_RING_CAPACITY + 1,
            usize::MAX,
        ] {
            assert!(
                matches!(validate_capacity(capacity), Err(WintunError::InvalidCapacity(v)) if v == capacity),
                "{capacity:#x}"
            );
        }
    }

    #[test]
    fn packet_size_validation_matrix() {
        for size in [0, 1, 1500, MAX_IP_PACKET_SIZE] {
            assert!(validate_packet_size(size).is_ok(), "{size}");
        }
        for size in [MAX_IP_PACKET_SIZE + 1, 0x10000, usize::MAX] {
            assert!(
                matches!(validate_packet_size(size), Err(WintunError::PacketTooLarge(v)) if v == size),
                "{size}"
            );
        }
    }

    #[test]
    fn name_validation_rejects_empty_and_nul() {
        assert!(validate_name("AerisTun", "adapter name").is_ok());
        // No length cap is pre-applied (reference parity — the DLL rejects
        // over-long names); a long name passes validation.
        let long = "x".repeat(512);
        assert!(validate_name(&long, "adapter name").is_ok());
        assert!(matches!(
            validate_name("", "adapter name"),
            Err(WintunError::InvalidInput {
                field: "adapter name",
                ..
            })
        ));
        assert!(matches!(
            validate_name("a\0b", "tunnel type"),
            Err(WintunError::InvalidInput { field: "tunnel type", reason })
            if reason == "must not contain NUL"
        ));
    }

    #[test]
    fn duration_to_wait_ms_maps_and_saturates() {
        assert_eq!(duration_to_wait_ms(None), INFINITE);
        assert_eq!(duration_to_wait_ms(Some(Duration::from_millis(50))), 50);
        assert_eq!(duration_to_wait_ms(Some(Duration::ZERO)), 0);
        // Saturates at INFINITE instead of wrapping through u32.
        assert_eq!(
            duration_to_wait_ms(Some(Duration::from_millis(u32::MAX as u64 + 1))),
            INFINITE
        );
    }

    #[test]
    fn guid_parse_layout_and_round_trip() {
        // Known vector: printed value groups map to the Windows binary
        // layout (Data1/2/3 by value, Data4 verbatim).
        let guid = Guid::parse("243D3F32-0C4D-4C67-9B37-1D2B5A1C5E4F").expect("valid guid");
        assert_eq!(guid.native.data1, 0x243D3F32);
        assert_eq!(guid.native.data2, 0x0C4D);
        assert_eq!(guid.native.data3, 0x4C67);
        assert_eq!(
            guid.native.data4,
            [0x9B, 0x37, 0x1D, 0x2B, 0x5A, 0x1C, 0x5E, 0x4F]
        );
        // repr(C) memory layout: little-endian integer fields, Data4 as-is.
        let bytes: [u8; 16] = unsafe { std::mem::transmute(guid.native) };
        assert_eq!(
            bytes,
            [
                0x32, 0x3F, 0x3D, 0x24, 0x4D, 0x0C, 0x67, 0x4C, 0x9B, 0x37, 0x1D, 0x2B, 0x5A, 0x1C,
                0x5E, 0x4F
            ]
        );
        // Canonical spelling: lowercase, braces optional on input.
        assert_eq!(
            guid.to_canonical_string(),
            "243d3f32-0c4d-4c67-9b37-1d2b5a1c5e4f"
        );
        assert_eq!(guid.to_string(), guid.to_canonical_string());
        let braced = Guid::parse("{243D3F32-0C4D-4C67-9B37-1D2B5A1C5E4F}").expect("braced");
        assert_eq!(braced, guid);
        let round = Guid::parse(&guid.to_canonical_string()).expect("round trip");
        assert_eq!(round, guid);
        // All-zero GUID parses (valid spelling).
        let zero = Guid::parse("00000000-0000-0000-0000-000000000000").expect("zero guid");
        assert_eq!(zero.native.data4, [0u8; 8]);
    }

    #[test]
    fn guid_parse_fails_closed() {
        for bad in [
            "",
            "243D3F3",
            "243D3F32-0C4D-4C67-9B37-1D2B5A1C5E4", // 11 digits last group
            "243D3F32-0C4D-4C67-9B37-1D2B5A1C5E4F0", // 13 digits
            "GGGGGGGG-0C4D-4C67-9B37-1D2B5A1C5E4F", // non-hex
            "243D3F320C4D4C679B371D2B5A1C5E4F",    // no dashes
            "243D3F32-0C4D-4C67-9B37-1D2B-5A1C5E4F", // six groups
            "{243D3F32-0C4D-4C67-9B37-1D2B5A1C5E4F", // unbalanced opening brace
            "243D3F32-0C4D-4C67-9B37-1D2B5A1C5E4F}", // unbalanced closing brace
            " 243D3F32-0C4D-4C67-9B37-1D2B5A1C5E4F", // leading space
        ] {
            assert!(
                matches!(Guid::parse(bad), Err(GuidError::Syntax(v)) if v == bad),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn load_from_missing_path_is_explicit() {
        // Deterministic: a path that cannot exist (unique name, never
        // created) fails with the explicit LibraryUnavailable variant.
        let missing = std::env::temp_dir().join(format!(
            "aeris-wintun-absent-{}-{:x}.dll",
            std::process::id(),
            rand_seed()
        ));
        assert!(!missing.exists());
        let err = WintunLibrary::load_from(&missing).expect_err("missing dll rejected");
        assert!(
            matches!(err, WintunError::LibraryUnavailable(ref msg) if msg.contains("LoadLibraryExW")),
            "{err:?}"
        );
    }

    #[test]
    fn load_from_wrong_dll_reports_missing_symbol() {
        // Load a real Windows DLL that is NOT wintun: the load succeeds,
        // symbol resolution fails explicitly (exercises the resolve path
        // without a wintun.dll present). kernel32.dll lives in system32.
        let system32 = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let kernel32 = system32.join("System32").join("kernel32.dll");
        if !kernel32.exists() {
            return; // exotic environment; nothing to exercise.
        }
        let lib = WintunLibrary::load_from(&kernel32);
        match lib {
            Err(WintunError::LibraryUnavailable(msg)) => {
                assert!(msg.contains("WintunCreateAdapter"), "{msg}");
            }
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("kernel32.dll must not export Wintun symbols"),
        }
    }

    #[test]
    fn load_from_nul_path_is_explicit() {
        let err = WintunLibrary::load_from(Path::new("a\0b.dll")).expect_err("NUL rejected");
        assert!(
            matches!(err, WintunError::LibraryUnavailable(ref msg) if msg.contains("NUL")),
            "{err:?}"
        );
    }

    /// Unique temp directory for the TOFU tests (never collides).
    fn tofu_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aeris-wintun-tofu-{tag}-{}-{:x}",
            std::process::id(),
            rand_seed()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn tofu_pin_first_use_records_then_compares() {
        // WINTUN-SEC-1 (owner decision 27.12): first trusted use RECORDS
        // the hash; subsequent loads COMPARE it; substitution refuses.
        let dir = tofu_temp_dir("record");
        let dll = dir.join("wintun.dll");
        let pin = dir.join("store").join("wintun.dll.sha256");
        std::fs::write(&dll, b"official wintun content").unwrap();

        // First use: pin recorded (parent dir created), verification ok.
        verify_tofu_pin(&dll, &pin).unwrap();
        assert!(pin.is_file(), "pin file created on first use");
        let recorded = std::fs::read_to_string(&pin).unwrap();
        assert_eq!(recorded.trim().len(), 64, "hex sha256 recorded");

        // Second use, same content: match.
        verify_tofu_pin(&dll, &pin).unwrap();

        // Uppercase pin: still a match (case-insensitive hex compare).
        std::fs::write(&pin, format!("{}\n", recorded.trim().to_uppercase())).unwrap();
        verify_tofu_pin(&dll, &pin).unwrap();

        // Substitution: content changed since first trusted use → refuse.
        std::fs::write(&dll, b"substituted wintun content").unwrap();
        let err = verify_tofu_pin(&dll, &pin).expect_err("substitution refused");
        assert!(matches!(err, WintunError::PinMismatch { .. }), "{err:?}");

        // Malformed pin is NOT "first use" — fail-closed.
        std::fs::write(&pin, b"not-a-hash\n").unwrap();
        let err = verify_tofu_pin(&dll, &pin).expect_err("malformed pin refused");
        assert!(matches!(err, WintunError::PinStore(_)), "{err:?}");

        // Unreadable DLL → typed PinStore (cannot hash → cannot verify).
        std::fs::remove_file(&dll).unwrap();
        let err = verify_tofu_pin(&dll, &pin).expect_err("missing dll refused");
        assert!(matches!(err, WintunError::PinStore(_)), "{err:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_candidates_follow_loader_order() {
        // The candidate list replicates the restricted loader search:
        // executable directory first, then %SystemRoot%\System32.
        let candidates = default_candidate_paths();
        assert!(!candidates.is_empty(), "at least one candidate");
        for candidate in &candidates {
            assert_eq!(candidate.file_name().unwrap(), "wintun.dll");
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            assert_eq!(
                candidates[0],
                dir.join("wintun.dll"),
                "first candidate = executable directory"
            );
        }
    }

    #[test]
    fn wait_on_event_signals_and_times_out() {
        // Exercise the wait primitive on a self-created event (no wintun
        // needed): unsignaled manual-reset event times out; SetEvent makes
        // it signal.
        // SAFETY: no security attributes, manual-reset, initial unsignaled,
        // unnamed event; the returned handle is owned by this test and
        // closed exactly once below.
        let event = unsafe {
            CreateEventW(
                ptr::null(),
                windows_sys::core::BOOL::from(1),
                windows_sys::core::BOOL::from(0),
                ptr::null(),
            )
        };
        assert!(!event.is_null(), "CreateEventW failed");
        let timeout = wait_on_event(event, Some(Duration::from_millis(30))).expect("wait succeeds");
        assert_eq!(timeout, WaitOutcome::Timeout);
        // SAFETY: event handle owned by this test.
        let set: i32 = unsafe { SetEvent(event) };
        assert_ne!(set, 0, "SetEvent failed");
        let signaled =
            wait_on_event(event, Some(Duration::from_millis(30))).expect("wait succeeds");
        assert_eq!(signaled, WaitOutcome::Signaled);
        // SAFETY: the test owns the event handle; close runs exactly once.
        unsafe { CloseHandle(event) };
    }

    #[test]
    fn wait_on_invalid_handle_reports_failure() {
        // Failure injection: WaitForSingleObject validates handles and
        // returns WAIT_FAILED for an invalid one (documented contract,
        // ERROR_INVALID_HANDLE) — deterministic, no handle reuse.
        let err = wait_on_event(ptr::null_mut(), Some(Duration::from_millis(1)))
            .expect_err("null handle must fail the wait");
        assert!(
            matches!(err, WintunError::WaitFailed(code) if code != 0),
            "{err:?}"
        );
    }

    #[test]
    fn load_default_reports_explicitly_when_wintun_absent() {
        // Restricted search (app dir + system32 only): on a host without a
        // deployed wintun.dll the failure MUST be explicit. A host with the
        // official binary deployed also passes (Ok) — the assertion is on
        // the error VARIANT, never on a panic/hang.
        match WintunLibrary::load_default() {
            Ok(_) => {} // wintun.dll deployed on this host: loaded fine.
            Err(WintunError::LibraryUnavailable(_)) => {} // expected absence.
            Err(other) => panic!("unexpected load_default error: {other}"),
        }
    }

    // ----- C.5d logger diagnostics (decode: no DLL needed) -----

    #[test]
    fn logger_level_discriminants_match_pinned_header() {
        // wintun.h WINTUN_LOGGER_LEVEL: INFO/WARN/ERR = 0/1/2.
        assert_eq!(WintunLoggerLevel::Info as i32, 0);
        assert_eq!(WintunLoggerLevel::Warn as i32, 1);
        assert_eq!(WintunLoggerLevel::Error as i32, 2);
    }

    #[test]
    fn decode_logger_message_matrix() {
        // NULL decodes defensively to empty (the contract never sends one).
        assert_eq!(decode_logger_message(ptr::null()), "");
        // Empty message: NUL immediately.
        let empty: Vec<u16> = vec![0];
        assert_eq!(decode_logger_message(empty.as_ptr()), "");
        // ASCII roundtrip up to the NUL.
        let ascii: Vec<u16> = "adapter up"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        assert_eq!(decode_logger_message(ascii.as_ptr()), "adapter up");
        // Non-ASCII roundtrips through UTF-16 code units.
        let uni: Vec<u16> = "туннель".encode_utf16().chain(std::iter::once(0)).collect();
        assert_eq!(decode_logger_message(uni.as_ptr()), "туннель");
        // A lone surrogate decodes lossily (replacement char), no panic.
        let surrogate: Vec<u16> = vec![0xD800, 0];
        assert_eq!(decode_logger_message(surrogate.as_ptr()), "\u{FFFD}");
        // A contract-violating producer (no NUL within the bound) must
        // not hang or read out of bounds: the decode stops at the bound.
        let bounded: Vec<u16> = vec![b'x' as u16; MAX_LOGGER_MESSAGE_UNITS];
        assert_eq!(
            decode_logger_message(bounded.as_ptr()).len(),
            MAX_LOGGER_MESSAGE_UNITS
        );
    }

    /// Deterministic-ish unique suffix for temp file names (no rand dep:
    /// nanos of the current time is enough for test uniqueness).
    fn rand_seed() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }
}
