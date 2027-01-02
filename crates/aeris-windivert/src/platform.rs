//! Windows WinDivert primitives (stage 10, slice 10d — capture boundary).
//!
//! This module is the FFI boundary for the packet-capture layer:
//! restricted-search DLL loading, manual symbol resolution (WinDivert is
//! not a Win32 API surface), RAII handles, the raw address type and the
//! parameter primitives. It is domain-agnostic: no DPI, filter-
//! construction or routing knowledge lives here.
//!
//! # Safety
//!
//! Raw Win32/WinDivert calls are local to this module. Each `unsafe`
//! block documents its invariants. Signatures are verified against the
//! pinned WinDivert revision `479a87f` (`include/windivert.h` +
//! `dll/windivert.def`):
//! - filter strings are NUL-terminated byte buffers that outlive the
//!   call; interior NULs are rejected at the safe boundary;
//! - handles are owned exactly once by their RAII types (`Drop` closes;
//!   [`WinDivertHandle::close`] is the error-checked path — the handle
//!   slot is taken, so a double close is impossible by construction);
//! - `Address` is a `repr(C)` 80-byte struct mirroring the pinned
//!   `WINDIVERT_ADDRESS` (INT64 timestamp + UINT32 bitfield word +
//!   UINT32 reserved + 64-byte union); the bitfield word is parsed
//!   manually (MSVC LSB-first allocation) — the Rust layout of the C
//!   bitfields is NEVER assumed;
//! - Win32 error codes are mapped to typed errors without echoing any
//!   input content (D-35 logging posture).
//!
//! # Overlapped entry points
//!
//! `recv_ex`/`send_ex` accept an optional caller-owned `OVERLAPPED`
//! pointer (raw, documented contract — the low-level surface). The
//! ergonomic sliced receive ([`WinDivertHandle::recv_sliced`],
//! 10g-3б-1 — D-g19) owns the event/OVERLAPPED discipline per call
//! (the `aeris-ipc` winpipe precedent — no operation outlives the
//! call). `ERROR_IO_PENDING` maps to the `Pending` outcome, never to
//! an error.
//!
//! AUD-T5-09 (защита времени жизни аргументов): `Pending` несёт
//! [`ExPending`] — токен, привязанный к лайфтайму аргументов
//! операции (буфер/пакет/адрес): ПОКА токен жив, заимствование
//! аргументов живо (чекер заимствований = статическая защита —
//! переиспользование/освобождение аргумента до наблюдения
//! завершения — ошибка компиляции). Дроп токена РАНЬШЕ наблюдения
//! завершения — ответственность вызывающего (сырой Win32-контракт
//! overlapped-API; типы-эргономика — 10e, док ниже).
//!
//! # Deferred surface
//!
//! - The Helper API (`WinDivertHelper*`) stays UNBOUND by requirement:
//!   the reference pipeline never calls it (10e FACT recon — see
//!   lib.rs deferred-surface note); it binds only on a future
//!   consumer demand;
//! - the duplicate-filter mutex (`Global\winws2_arg_*` parity,
//!   nfqws.c:3541-3553) is a core-service singleton concern — slice
//!   10g; the reference additionally serializes concurrent
//!   `WinDivertOpen` calls with a process mutex (darkmagic.c:1574-1588,
//!   driver-start race) — same category, slice 10g.

#![allow(unsafe_code)] // M-06: boundary-модуль — SAFETY на каждый сайт
use std::ffi::c_void;
use std::marker::PhantomData;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use sha2::{Digest, Sha256};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_IMAGE_HASH, ERROR_IO_PENDING,
    ERROR_OPERATION_ABORTED, FARPROC, GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

// ---------------------------------------------------------------------------
// constants (pinned windivert.h @479a87f)
// ---------------------------------------------------------------------------

/// `WINDIVERT_PRIORITY_HIGHEST` (pinned windivert.h).
pub const PRIORITY_HIGHEST: i16 = 30000;
/// `WINDIVERT_PRIORITY_LOWEST` (pinned windivert.h).
pub const PRIORITY_LOWEST: i16 = -30000;
/// `WINDIVERT_PARAM_QUEUE_LENGTH_DEFAULT` (pinned windivert.h).
pub const PARAM_QUEUE_LENGTH_DEFAULT: u64 = 4096;
/// `WINDIVERT_PARAM_QUEUE_LENGTH_MIN` (pinned windivert.h).
pub const PARAM_QUEUE_LENGTH_MIN: u64 = 32;
/// `WINDIVERT_PARAM_QUEUE_LENGTH_MAX` (pinned windivert.h).
pub const PARAM_QUEUE_LENGTH_MAX: u64 = 16384;
/// `WINDIVERT_PARAM_QUEUE_TIME_DEFAULT` (2 s, pinned windivert.h).
pub const PARAM_QUEUE_TIME_DEFAULT: u64 = 2000;
/// `WINDIVERT_PARAM_QUEUE_TIME_MIN` (100 ms, pinned windivert.h).
pub const PARAM_QUEUE_TIME_MIN: u64 = 100;
/// `WINDIVERT_PARAM_QUEUE_TIME_MAX` (16 s, pinned windivert.h).
pub const PARAM_QUEUE_TIME_MAX: u64 = 16000;
/// `WINDIVERT_PARAM_QUEUE_SIZE_DEFAULT` (4 MB, pinned windivert.h).
pub const PARAM_QUEUE_SIZE_DEFAULT: u64 = 4194304;
/// `WINDIVERT_PARAM_QUEUE_SIZE_MIN` (64 KB, pinned windivert.h).
pub const PARAM_QUEUE_SIZE_MIN: u64 = 65535;
/// `WINDIVERT_PARAM_QUEUE_SIZE_MAX` (32 MB, pinned windivert.h).
pub const PARAM_QUEUE_SIZE_MAX: u64 = 33554432;
/// `WINDIVERT_BATCH_MAX` (255, pinned windivert.h).
pub const BATCH_MAX: usize = 0xFF;
/// `WINDIVERT_MTU_MAX` (40 + 0xFFFF, pinned windivert.h).
pub const MTU_MAX: usize = 40 + 0xFFFF;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Errors of the WinDivert capture boundary (fail-closed; Win32 codes
/// carry no input content — D-35 logging posture).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WinDivertError {
    /// The DLL could not be loaded (missing, wrong architecture, or a
    /// restricted-search refusal). No silent fallback exists (R10-D3).
    #[error("WinDivert.dll unavailable: {0}")]
    LibraryUnavailable(String),

    /// TOFU pin mismatch (R10-D2, wintun precedent WINTUN-SEC-1): the
    /// DLL hash differs from the recorded pin.
    #[error("WinDivert.dll TOFU pin mismatch: expected {expected}, found {actual}")]
    TofuMismatch { expected: String, actual: String },

    /// The TOFU pin store (file) is unreadable or carries a malformed
    /// pin (fail-closed: an unverifiable DLL cannot be pinned/loaded).
    #[error("WinDivert.dll TOFU pin store error: {0}")]
    PinStore(String),

    /// `WinDivertOpen` failed. The reference maps `ERROR_INVALID_IMAGE_HASH`
    /// (577) to a secure-boot hint (darkmagic.c:1599-1600) — kept as a
    /// distinct variant.
    #[error("WinDivertOpen failed (Win32 error {code})")]
    OpenFailed { code: u32 },

    /// `WinDivertOpen` rejected the driver image hash (secure boot /
    /// missing OS patches — parity hint darkmagic.c:1600).
    #[error(
        "WinDivertOpen failed (Win32 error {code}): driver image hash rejected — \
         disable secure boot and install OS patches"
    )]
    DriverImageHash { code: u32 },

    /// `WinDivertRecv` failed.
    #[error("WinDivertRecv failed (Win32 error {code})")]
    RecvFailed { code: u32 },

    /// `WinDivertRecv` failed: the packet does not fit the caller buffer
    /// (`ERROR_INSUFFICIENT_BUFFER`).
    #[error("WinDivertRecv failed: buffer too small for the packet (Win32 error {code})")]
    RecvBufferTooSmall { code: u32 },

    /// `WinDivertSend` failed.
    #[error("WinDivertSend failed (Win32 error {code})")]
    SendFailed { code: u32 },

    /// `WinDivertShutdown` failed.
    #[error("WinDivertShutdown failed (Win32 error {code})")]
    ShutdownFailed { code: u32 },

    /// `WinDivertClose` failed (explicit [`WinDivertHandle::close`];
    /// the Drop path is best-effort and cannot report).
    #[error("WinDivertClose failed (Win32 error {code})")]
    CloseFailed { code: u32 },

    /// `WinDivertSetParam` failed.
    #[error("WinDivertSetParam failed (Win32 error {code})")]
    SetParamFailed { code: u32 },

    /// `WinDivertGetParam` failed.
    #[error("WinDivertGetParam failed (Win32 error {code})")]
    GetParamFailed { code: u32 },

    /// The sliced-receive event could not be created (10g-3б-1 —
    /// `CreateEventW` failure; a local resource exhaustion — the
    /// receive cannot run without its completion event).
    #[error("CreateEventW failed (Win32 error {code})")]
    EventCreate { code: u32 },

    /// An operation was attempted on a closed handle.
    #[error("WinDivert handle is closed")]
    HandleClosed,

    /// A caller-supplied overlapped pointer or buffer broke its contract.
    #[error("invalid input: {field}: {reason}")]
    InvalidInput { field: &'static str, reason: String },
}

// ---------------------------------------------------------------------------
// enums and flags (pinned windivert.h)
// ---------------------------------------------------------------------------

/// `WINDIVERT_LAYER` (pinned windivert.h; C enum ABI = 32-bit int).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Layer {
    /// `WINDIVERT_LAYER_NETWORK` — the capture layer of the reference
    /// pipeline (darkmagic.c:1580).
    Network = 0,
    /// `WINDIVERT_LAYER_NETWORK_FORWARD`.
    NetworkForward = 1,
    /// `WINDIVERT_LAYER_FLOW`.
    Flow = 2,
    /// `WINDIVERT_LAYER_SOCKET`.
    Socket = 3,
    /// `WINDIVERT_LAYER_REFLECT`.
    Reflect = 4,
}

/// `WINDIVERT_EVENT` (pinned windivert.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Event {
    /// `WINDIVERT_EVENT_NETWORK_PACKET`.
    NetworkPacket = 0,
    /// `WINDIVERT_EVENT_FLOW_ESTABLISHED`.
    FlowEstablished = 1,
    /// `WINDIVERT_EVENT_FLOW_DELETED`.
    FlowDeleted = 2,
    /// `WINDIVERT_EVENT_SOCKET_BIND`.
    SocketBind = 3,
    /// `WINDIVERT_EVENT_SOCKET_CONNECT`.
    SocketConnect = 4,
    /// `WINDIVERT_EVENT_SOCKET_LISTEN`.
    SocketListen = 5,
    /// `WINDIVERT_EVENT_SOCKET_ACCEPT`.
    SocketAccept = 6,
    /// `WINDIVERT_EVENT_SOCKET_CLOSE`.
    SocketClose = 7,
    /// `WINDIVERT_EVENT_REFLECT_OPEN`.
    ReflectOpen = 8,
    /// `WINDIVERT_EVENT_REFLECT_CLOSE`.
    ReflectClose = 9,
}

/// `WINDIVERT_PARAM` (pinned windivert.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Param {
    /// `WINDIVERT_PARAM_QUEUE_LENGTH`.
    QueueLength = 0,
    /// `WINDIVERT_PARAM_QUEUE_TIME`.
    QueueTime = 1,
    /// `WINDIVERT_PARAM_QUEUE_SIZE`.
    QueueSize = 2,
    /// `WINDIVERT_PARAM_VERSION_MAJOR` (driver version).
    VersionMajor = 3,
    /// `WINDIVERT_PARAM_VERSION_MINOR` (driver version).
    VersionMinor = 4,
}

/// `WINDIVERT_SHUTDOWN` (pinned windivert.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Shutdown {
    /// `WINDIVERT_SHUTDOWN_RECV` — unblocks pending/future receives.
    Recv = 0x1,
    /// `WINDIVERT_SHUTDOWN_SEND` — refuses future sends.
    Send = 0x2,
    /// `WINDIVERT_SHUTDOWN_BOTH`.
    Both = 0x3,
}

/// Open-time flags bitfield (`WINDIVERT_FLAG_*`, pinned windivert.h).
///
/// Deliberately a thin newtype (no `bitflags` dependency — zero new
/// graph nodes): constants + the handful of combinators the boundary
/// needs. `RECV_ONLY` doubles as `READ_ONLY`, `SEND_ONLY` as
/// `WRITE_ONLY` (pinned aliases).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HandleFlags(u64);

impl HandleFlags {
    /// `WINDIVERT_FLAG_SNIFF` (0x0001).
    pub const SNIFF: Self = Self(0x0001);
    /// `WINDIVERT_FLAG_DROP` (0x0002).
    pub const DROP: Self = Self(0x0002);
    /// `WINDIVERT_FLAG_RECV_ONLY` (0x0004; alias `READ_ONLY`).
    pub const RECV_ONLY: Self = Self(0x0004);
    /// `WINDIVERT_FLAG_SEND_ONLY` (0x0008; alias `WRITE_ONLY`).
    pub const SEND_ONLY: Self = Self(0x0008);
    /// `WINDIVERT_FLAG_NO_INSTALL` (0x0010).
    pub const NO_INSTALL: Self = Self(0x0010);
    /// `WINDIVERT_FLAG_FRAGMENTS` (0x0020).
    pub const FRAGMENTS: Self = Self(0x0020);

    /// The empty flag set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The raw bitfield.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Wraps an arbitrary bitfield without validation (parity of the
    /// C `UINT64` parameter; unknown bits are passed through — the
    /// driver validates).
    pub const fn from_bits_tricks(bits: u64) -> Self {
        Self(bits)
    }

    /// Whether every bit of `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Whether any bit of `other` is set in `self`.
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Sets every bit of `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clears every bit of `other`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl std::ops::BitOr for HandleFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for HandleFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

// ---------------------------------------------------------------------------
// address (pinned WINDIVERT_ADDRESS)
// ---------------------------------------------------------------------------

/// The raw `WINDIVERT_ADDRESS` struct (pinned windivert.h), `repr(C)`:
///
/// ```text
/// offset  0: INT64  Timestamp
/// offset  8: UINT32 bitfield word (MSVC LSB-first):
///              Layer:8  Event:8  Sniffed:1  Outbound:1  Loopback:1
///              Impostor:1  IPv6:1  IPChecksum:1  TCPChecksum:1
///              UDPChecksum:1  Reserved1:8
/// offset 12: UINT32 Reserved2
/// offset 16: union (64 bytes): Network{IfIdx,SubIfIdx} | Flow |
///              Socket | Reflect | Reserved3
/// ```
///
/// Total size 80 bytes. The bitfield word is parsed manually — the Rust
/// layout of MSVC bitfields is never assumed. Byte-exact round-trip
/// keeps send parity (a received address re-injected unmodified).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Address {
    timestamp: i64,
    flags1: u32,
    reserved2: u32,
    union_bytes: [u8; 64],
}

impl Address {
    /// Size of the pinned struct in bytes (compile-time assertion lives
    /// in the unit tests).
    pub const RAW_LEN: usize = 80;

    /// A zeroed address (timestamp 0, layer `Network`, event
    /// `NetworkPacket`, all flag bits clear).
    pub fn zeroed() -> Self {
        Self {
            timestamp: 0,
            flags1: 0,
            reserved2: 0,
            union_bytes: [0; 64],
        }
    }

    /// Packet timestamp (`INT64`, file-time units of the driver).
    pub fn timestamp(&self) -> i64 {
        self.timestamp
    }

    /// Sets the packet timestamp.
    pub fn set_timestamp(&mut self, value: i64) {
        self.timestamp = value;
    }

    /// The layer bits; `None` when the driver wrote an unknown value
    /// (future-version defense — never fabricate a layer).
    pub fn layer(&self) -> Option<Layer> {
        match self.flags1 & 0xFF {
            0 => Some(Layer::Network),
            1 => Some(Layer::NetworkForward),
            2 => Some(Layer::Flow),
            3 => Some(Layer::Socket),
            4 => Some(Layer::Reflect),
            _ => None,
        }
    }

    /// The event bits; `None` for unknown values.
    pub fn event(&self) -> Option<Event> {
        match (self.flags1 >> 8) & 0xFF {
            0 => Some(Event::NetworkPacket),
            1 => Some(Event::FlowEstablished),
            2 => Some(Event::FlowDeleted),
            3 => Some(Event::SocketBind),
            4 => Some(Event::SocketConnect),
            5 => Some(Event::SocketListen),
            6 => Some(Event::SocketAccept),
            7 => Some(Event::SocketClose),
            8 => Some(Event::ReflectOpen),
            9 => Some(Event::ReflectClose),
            _ => None,
        }
    }

    /// `Sniffed` flag bit.
    pub fn sniffed(&self) -> bool {
        self.flags1 & (1 << 16) != 0
    }

    /// `Outbound` flag bit.
    pub fn outbound(&self) -> bool {
        self.flags1 & (1 << 17) != 0
    }

    /// `Loopback` flag bit.
    pub fn loopback(&self) -> bool {
        self.flags1 & (1 << 18) != 0
    }

    /// `Impostor` flag bit.
    pub fn impostor(&self) -> bool {
        self.flags1 & (1 << 19) != 0
    }

    /// `IPv6` flag bit.
    pub fn ipv6(&self) -> bool {
        self.flags1 & (1 << 20) != 0
    }

    /// `IPChecksum` validity bit.
    pub fn ip_checksum_valid(&self) -> bool {
        self.flags1 & (1 << 21) != 0
    }

    /// `TCPChecksum` validity bit.
    pub fn tcp_checksum_valid(&self) -> bool {
        self.flags1 & (1 << 22) != 0
    }

    /// `UDPChecksum` validity bit.
    pub fn udp_checksum_valid(&self) -> bool {
        self.flags1 & (1 << 23) != 0
    }

    /// The reserved bitfield word (bits 24-31, `Reserved1`).
    pub fn reserved1(&self) -> u8 {
        ((self.flags1 >> 24) & 0xFF) as u8
    }

    /// The `Reserved2` word.
    pub fn reserved2(&self) -> u32 {
        self.reserved2
    }

    /// `NETWORK`-layer union member: `IfIdx` (meaningful only when
    /// [`Address::layer`] is [`Layer::Network`]).
    pub fn network_if_idx(&self) -> u32 {
        u32::from_le_bytes([
            self.union_bytes[0],
            self.union_bytes[1],
            self.union_bytes[2],
            self.union_bytes[3],
        ])
    }

    /// `NETWORK`-layer union member: `SubIfIdx`.
    pub fn network_sub_if_idx(&self) -> u32 {
        u32::from_le_bytes([
            self.union_bytes[4],
            self.union_bytes[5],
            self.union_bytes[6],
            self.union_bytes[7],
        ])
    }

    /// The raw 64-byte union payload (layer-dependent interpretation;
    /// round-trip fidelity for send parity).
    pub fn union_bytes(&self) -> &[u8; 64] {
        &self.union_bytes
    }

    /// Overwrites the raw union payload (byte-exact).
    pub fn set_union_bytes(&mut self, bytes: [u8; 64]) {
        self.union_bytes = bytes;
    }

    // -- field setters (10g-3а, D-g12: the send-parity address build —
    // parity rawsend, darkmagic.c:1762-1794 — sets the flag bits and
    // the Network union from scratch; the accessors above are the
    // round-trip readers). Each setter touches ONLY its own bit/bytes
    // (the reserved fields stay untouched — byte-exact fidelity).

    /// Sets the `Outbound` flag bit.
    pub fn set_outbound(&mut self, value: bool) {
        self.set_flag_bit(17, value);
    }

    /// Sets the `Impostor` flag bit.
    pub fn set_impostor(&mut self, value: bool) {
        self.set_flag_bit(19, value);
    }

    /// Sets the `IPv6` flag bit.
    pub fn set_ipv6(&mut self, value: bool) {
        self.set_flag_bit(20, value);
    }

    /// Sets the `IPChecksum` validity bit.
    pub fn set_ip_checksum_valid(&mut self, value: bool) {
        self.set_flag_bit(21, value);
    }

    /// Sets the `TCPChecksum` validity bit.
    pub fn set_tcp_checksum_valid(&mut self, value: bool) {
        self.set_flag_bit(22, value);
    }

    /// Sets the `UDPChecksum` validity bit.
    pub fn set_udp_checksum_valid(&mut self, value: bool) {
        self.set_flag_bit(23, value);
    }

    /// One flag bit of the bitfield word (MSVC LSB-first layout —
    /// the manual parse mirrors the accessors).
    fn set_flag_bit(&mut self, bit: u32, value: bool) {
        let mask = 1u32 << bit;
        self.flags1 = if value {
            self.flags1 | mask
        } else {
            self.flags1 & !mask
        };
    }

    /// Sets the `NETWORK`-layer union member `IfIdx`.
    pub fn set_network_if_idx(&mut self, value: u32) {
        self.union_bytes[0..4].copy_from_slice(&value.to_le_bytes());
    }

    /// Sets the `NETWORK`-layer union member `SubIfIdx`.
    pub fn set_network_sub_if_idx(&mut self, value: u32) {
        self.union_bytes[4..8].copy_from_slice(&value.to_le_bytes());
    }
}

// ---------------------------------------------------------------------------
// function table (pinned dll/windivert.def exports — core nine)
// ---------------------------------------------------------------------------

/// WinDivert handle (opaque `HANDLE`).
type Handle = HANDLE;

type WinDivertOpenFn = unsafe extern "system" fn(*const i8, i32, i16, u64) -> Handle;
type WinDivertRecvFn =
    unsafe extern "system" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type WinDivertRecvExFn = unsafe extern "system" fn(
    Handle,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut Address,
    *mut u32,
    *mut c_void,
) -> i32;
type WinDivertSendFn =
    unsafe extern "system" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> i32;
type WinDivertSendExFn = unsafe extern "system" fn(
    Handle,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const Address,
    u32,
    *mut c_void,
) -> i32;
type WinDivertShutdownFn = unsafe extern "system" fn(Handle, u32) -> i32;
type WinDivertCloseFn = unsafe extern "system" fn(Handle) -> i32;
type WinDivertSetParamFn = unsafe extern "system" fn(Handle, u32, u64) -> i32;
type WinDivertGetParamFn = unsafe extern "system" fn(Handle, u32, *mut u64) -> i32;
/// kernel32 `GetOverlappedResult` — NOT a WinDivert DLL export (bound
/// directly in [`WinDivertLibrary::from_module`], never via
/// `resolve_symbol!`). An injection point: the overlapped-completion
/// length regression (10g-8, the Win32 122 send-side black hole) drives
/// the pending path of [`WinDivertHandle::recv_sliced`] without a live
/// driver. Signature pinned to the windows-sys 0.101 `link!` decl
/// (`HANDLE, *const OVERLAPPED, *mut u32, BOOL -> BOOL`; `BOOL = i32`).
type GetOverlappedResultFn =
    unsafe extern "system" fn(Handle, *const OVERLAPPED, *mut u32, i32) -> i32;

/// The resolved core function table of one loaded `WinDivert.dll`.
/// Function pointers are `Copy`, so the table clones trivially (shared
/// by [`WinDivertLibrary`] clones — one module, one table).
#[derive(Clone)]
struct WinDivertFns {
    open: WinDivertOpenFn,
    recv: WinDivertRecvFn,
    recv_ex: WinDivertRecvExFn,
    send: WinDivertSendFn,
    send_ex: WinDivertSendExFn,
    shutdown: WinDivertShutdownFn,
    close: WinDivertCloseFn,
    set_param: WinDivertSetParamFn,
    get_param: WinDivertGetParamFn,
    /// kernel32 `GetOverlappedResult` — the overlapped completion length
    /// source on the pending path (the 10g-8 fix rides this; see
    /// [`GetOverlappedResultFn`]).
    get_overlapped_result: GetOverlappedResultFn,
}

/// Outcome of an overlapped or flag-augmented Ex entry point.
///
/// AUD-T5-09: лайфтайм `'a` связан с аргументами операции —
/// [`ExPending`] удерживает заимствование буфера/пакета/адреса,
/// переданного драйверу, ДО дропа токена (статическая защита
/// времени жизни — чекер заимствований).
#[derive(Debug, PartialEq, Eq)]
pub enum ExOutcome<'a> {
    /// The operation completed synchronously.
    Completed {
        /// Bytes received (recv) or sent (send).
        len: usize,
        /// The packet address (recv only; zeroed for send).
        address: Address,
    },
    /// The operation is pending on the caller-owned overlapped event
    /// (`ERROR_IO_PENDING`); completion is observed through that
    /// event. [`ExPending`] keeps the operation's arguments borrowed
    /// until dropped — drop it ONLY after the completion was observed
    /// (earlier drop hands the arguments back to the caller while the
    /// driver may still read/write them — the raw Win32 overlapped
    /// contract; the ergonomic ownership types land with 10e).
    Pending(ExPending<'a>),
}

/// Keep-alive токен незавершённой Ex-операции (AUD-T5-09): пинит
/// лайфтайм `'a` аргументов, отданных драйверу (`&mut [u8]` буфера
/// recv / `&[u8]`+`&Address` пакета send). Токен — нулевой
/// размерности, move-only: защита ВРЕМЕНИ ЖИЗНИ статическая (чекер
/// заимствований), рантайм-стоимости нет.
#[derive(Debug, PartialEq, Eq)]
pub struct ExPending<'a> {
    _keep: PhantomData<&'a [u8]>,
}

impl<'a> Drop for ExPending<'a> {
    /// RAII-рамка удержания (AUD-T5-09): НАЛИЧИЕ импл. `Drop`
    /// растягивает область заимствования аргументов до конца
    /// области видимости токена — «пока токен жив, аргумент
    /// заимствован» (иначе NLL гасил бы заимствование на последнем
    /// использовании). Тело пустое: токен нулевой размерности,
    /// высвобождение — семантика чекера, не рантайм-действия.
    #[allow(clippy::empty_drop)] // обоснование: RAII-область заимствования (см. док)
    fn drop(&mut self) {}
}

/// Outcome of one sliced receive ([`WinDivertHandle::recv_sliced`],
/// 10g-3б-1 — D-g19): the packet arrived within the slice, or the
/// slice expired with the receive still pending (the pending
/// operation is cancelled + reaped before the return — no operation
/// outlives the call; the driver queue keeps the packet for the next
/// call).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceOutcome {
    /// A packet arrived within the slice.
    Packet {
        /// Bytes received.
        len: usize,
        /// The capture address.
        address: Address,
    },
    /// The slice expired with the receive pending (the runtime
    /// cadence re-steps — parity the reference wait slicing,
    /// darkmagic.c:1700-1722).
    Expired,
}

// ---------------------------------------------------------------------------
// library loading (restricted search + TOFU — aeris-wintun precedent)
// ---------------------------------------------------------------------------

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
                return Err(WinDivertError::LibraryUnavailable(format!(
                    "exported symbol \"{}\" not found in WinDivert.dll",
                    $name
                )));
            }
        };
        // SAFETY: GetProcAddress guarantees the symbol is an exported
        // function of the loaded module; the concrete signature is
        // verified against the pinned windivert.h declaration (function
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

// ---------------------------------------------------------------------------
// TOFU hash pin (R10-D2; wintun precedent WINTUN-SEC-1)
// ---------------------------------------------------------------------------

/// SHA-256 of `path` as lowercase hex. Reads the whole file (WinDivert.dll
/// is a few hundred KiB; the one-time cost on the load path is
/// acceptable). File-read failures are typed [`WinDivertError::PinStore`]
/// (fail-closed: a DLL that cannot be hashed cannot be pinned/verified).
fn sha256_hex_of(path: &Path) -> Result<String, WinDivertError> {
    let bytes = std::fs::read(path)
        .map_err(|e| WinDivertError::PinStore(format!("cannot read {}: {e}", path.display())))?;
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

/// TOFU pin verification (owner decision R10-D2, wintun precedent
/// WINTUN-SEC-1): the SHA-256 of `dll_path` is RECORDED in `pin_file` on
/// first trusted use and COMPARED on every subsequent load. A mismatch
/// refuses the load (the file changed since it was first trusted —
/// possible substitution).
///
/// Threat model note: TOFU protects against substitution between loads
/// (a stale or malicious file swapped in after the trusted first use). An
/// attacker with write access to BOTH the DLL and the pin store defeats
/// any purely local pin; the pin store location follows the per-user
/// trust boundary (caller policy: `%LOCALAPPDATA%\Aeris`, D-28 precedent).
///
/// A malformed (non-hex / wrong-length) pin file is NOT "first use" —
/// fail-closed [`WinDivertError::PinStore`].
fn verify_tofu_pin(dll_path: &Path, pin_file: &Path) -> Result<(), WinDivertError> {
    let actual = sha256_hex_of(dll_path)?;
    if pin_file.exists() {
        let pinned_raw = std::fs::read_to_string(pin_file).map_err(|e| {
            WinDivertError::PinStore(format!("cannot read pin {}: {e}", pin_file.display()))
        })?;
        let pinned = pinned_raw.trim();
        if pinned.len() != 64 || !pinned.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(WinDivertError::PinStore(format!(
                "malformed pin in {}",
                pin_file.display()
            )));
        }
        if !pinned.eq_ignore_ascii_case(&actual) {
            return Err(WinDivertError::TofuMismatch {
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
                .map_err(|e| WinDivertError::PinStore(format!("cannot create pin dir: {e}")))?;
        }
        std::fs::write(pin_file, format!("{actual}\n")).map_err(|e| {
            WinDivertError::PinStore(format!("cannot write pin {}: {e}", pin_file.display()))
        })
    }
}

/// Candidate file paths replicating the restricted loader search order of
/// [`WinDivertLibrary::load_default`] (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
/// LOAD_LIBRARY_SEARCH_SYSTEM32`): the executable directory first, then
/// `%SystemRoot%\System32`. Used to hash the exact file the loader will
/// pick BEFORE `LoadLibraryExW` maps it (verification precedes mapping —
/// a mapped DLL runs its loader code at load time).
///
/// The DLL name is `WinDivert.dll` (pinned `dll/windivert.def`
/// `LIBRARY WinDivert`; the Flowseal distribution ships the same name —
/// `bin/WinDivert.dll` + `bin/WinDivert64.sys`, the driver being a
/// stage-12 delivery concern per R10-D3).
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
        candidates.push(dir.join("WinDivert.dll"));
    }
    if let Ok(system_root) = std::env::var("SystemRoot")
        && !system_root.is_empty()
    {
        candidates.push(
            std::path::PathBuf::from(system_root)
                .join("System32")
                .join("WinDivert.dll"),
        );
    }
    candidates
}

/// A loaded WinDivert.dll instance with its resolved function table.
///
/// The module handle is never released (the library lives for the process
/// lifetime — standard for driver shim DLLs); cloning shares the handle
/// without an extra reference count. The table is immutable after load,
/// so instances are `Send + Sync`.
#[derive(Clone)]
pub struct WinDivertLibrary {
    module: HMODULE,
    fns: WinDivertFns,
}

// J (stage 10, 10d): needs a successfully loaded library instance
// (official WinDivert.dll) — live gate tests/windivert_live_gates.rs.
impl std::fmt::Debug for WinDivertLibrary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinDivertLibrary")
            .field("module", &self.module)
            .finish_non_exhaustive()
    }
}

// SAFETY: the instance owns an immutable function table and a shared
// module handle; the underlying WinDivert entry points used concurrently
// are documented thread-safe by the pinned windivert.h, and no call
// mutates this struct.
unsafe impl Send for WinDivertLibrary {}
unsafe impl Sync for WinDivertLibrary {}

impl WinDivertLibrary {
    /// Load from the restricted default search: application directory +
    /// system32 only (never cwd/PATH — anti DLL-hijack, see crate docs).
    pub fn load_default() -> Result<Self, WinDivertError> {
        let name: Vec<u16> = "WinDivert.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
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
            return Err(WinDivertError::LibraryUnavailable(format!(
                "LoadLibraryExW(\"WinDivert.dll\") failed (Win32 error {})",
                last_error()
            )));
        }
        // J (stage 10, 10d): success path requires a deployed WinDivert.dll
        // — live gate tests/windivert_live_gates.rs (AERIS_WINDIVERT_DLL).
        Self::from_module(module)
    }

    /// Load from an explicit path (tests / custom deployments). The path
    /// must exist; interior NULs are rejected.
    pub fn load_from(path: &Path) -> Result<Self, WinDivertError> {
        let Some(name) = path_to_wide(path) else {
            return Err(WinDivertError::LibraryUnavailable(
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
            return Err(WinDivertError::LibraryUnavailable(format!(
                "LoadLibraryExW(\"{}\") failed (Win32 error {})",
                path.display(),
                last_error()
            )));
        }
        Self::from_module(module)
    }

    /// Load with a TOFU hash pin (R10-D2, wintun precedent WINTUN-SEC-1):
    /// verifies/records the SHA-256 of the exact file at `dll_path`
    /// BEFORE loading it, then loads via the same restricted search as
    /// [`WinDivertLibrary::load_from`]. `pin_file` is the trusted pin
    /// store (created on first trusted use — see [`verify_tofu_pin`]).
    /// Production callers MUST prefer this over the unpinned
    /// [`WinDivertLibrary::load_from`] (kept unpinned for tests and
    /// diagnostic overrides only).
    pub fn load_pinned(dll_path: &Path, pin_file: &Path) -> Result<Self, WinDivertError> {
        verify_tofu_pin(dll_path, pin_file)?;
        Self::load_from(dll_path)
    }

    /// Default search with a TOFU hash pin (R10-D2, wintun precedent
    /// WINTUN-SEC-1): resolves the same candidate order as
    /// [`WinDivertLibrary::load_default`] (executable directory, then
    /// `%SystemRoot%\System32` — see [`default_candidate_paths`]),
    /// verifies/records the hash of the first existing candidate BEFORE
    /// `LoadLibraryExW` maps it, then loads. No candidate exists — the
    /// same explicit refusal as `load_default` when the loader finds
    /// nothing. Production callers MUST prefer this over the unpinned
    /// [`WinDivertLibrary::load_default`].
    pub fn load_default_with_tofu(pin_file: &Path) -> Result<Self, WinDivertError> {
        for candidate in default_candidate_paths() {
            if candidate.is_file() {
                verify_tofu_pin(&candidate, pin_file)?;
                return Self::load_default();
            }
        }
        Err(WinDivertError::LibraryUnavailable(
            "LoadLibraryExW(\"WinDivert.dll\") failed (no candidate in the restricted search path)"
                .to_owned(),
        ))
    }

    fn from_module(module: HMODULE) -> Result<Self, WinDivertError> {
        // J (stage 10, 10d): unit tests exercise symbol resolution only
        // against a non-WinDivert DLL mismatch; the full table resolves
        // only with the official WinDivert.dll — live gate
        // tests/windivert_live_gates.rs.
        let fns = WinDivertFns {
            open: resolve_symbol!(module, "WinDivertOpen", WinDivertOpenFn)?,
            recv: resolve_symbol!(module, "WinDivertRecv", WinDivertRecvFn)?,
            recv_ex: resolve_symbol!(module, "WinDivertRecvEx", WinDivertRecvExFn)?,
            send: resolve_symbol!(module, "WinDivertSend", WinDivertSendFn)?,
            send_ex: resolve_symbol!(module, "WinDivertSendEx", WinDivertSendExFn)?,
            shutdown: resolve_symbol!(module, "WinDivertShutdown", WinDivertShutdownFn)?,
            close: resolve_symbol!(module, "WinDivertClose", WinDivertCloseFn)?,
            set_param: resolve_symbol!(module, "WinDivertSetParam", WinDivertSetParamFn)?,
            get_param: resolve_symbol!(module, "WinDivertGetParam", WinDivertGetParamFn)?,
            // kernel32 (NOT a WinDivert export) — bound directly; the
            // injection point for the pending-path length regression.
            get_overlapped_result: GetOverlappedResult,
        };
        Ok(Self { module, fns })
    }

    /// Open a capture handle: `WinDivertOpen(filter, layer, priority,
    /// flags)` (pinned windivert.h).
    ///
    /// - `filter`: WinDivert filter expression (ASCII syntax; the string
    ///   is passed through byte-exact, interior NULs rejected — the
    ///   driver reports syntax errors explicitly). Filter-STRING
    ///   construction from `--wf-*` options is the domain layer's job
    ///   (aeris-dpi `windivert_filter`, slice 10d) — this boundary stays
    ///   domain-agnostic.
    /// - `priority`: the reference passes it through unvalidated
    ///   (darkmagic.c:1580); [`PRIORITY_LOWEST`]..=[`PRIORITY_HIGHEST`]
    ///   are the pinned bounds.
    /// - The reference serializes concurrent opens with a process mutex
    ///   (driver-start race, darkmagic.c:1574-1588) — a service-level
    ///   concern, slice 10g.
    ///
    /// Failure mapping: `ERROR_INVALID_IMAGE_HASH` →
    /// [`WinDivertError::DriverImageHash`] (parity hint darkmagic.c:1600);
    /// everything else → [`WinDivertError::OpenFailed`]. Both `NULL` and
    /// `INVALID_HANDLE_VALUE` count as failure (defensive: the pinned
    /// contract uses `INVALID_HANDLE_VALUE`, darkmagic.c checks it).
    // J (stage 10, 10d): requires the official WinDivert.dll + driver +
    // admin rights — live gate tests/windivert_live_gates.rs.
    pub fn open(
        &self,
        filter: &str,
        layer: Layer,
        priority: i16,
        flags: HandleFlags,
    ) -> Result<WinDivertHandle, WinDivertError> {
        if filter.contains('\0') {
            return Err(WinDivertError::InvalidInput {
                field: "filter",
                reason: "must not contain NUL".to_owned(),
            });
        }
        let filter_nul: Vec<i8> = filter
            .bytes()
            .map(|b| b as i8)
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `filter_nul` is NUL-terminated and outlives the call;
        // the layer enum value fits the C int ABI; the returned handle is
        // owned exactly once by the WinDivertHandle below.
        let handle = unsafe {
            (self.fns.open)(
                filter_nul.as_ptr(),
                layer as u32 as i32,
                priority,
                flags.bits(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let code = last_error();
            return Err(if code == ERROR_INVALID_IMAGE_HASH {
                WinDivertError::DriverImageHash { code }
            } else {
                WinDivertError::OpenFailed { code }
            });
        }
        Ok(WinDivertHandle {
            library: self.clone(),
            handle: Some(handle),
        })
    }
}

// ---------------------------------------------------------------------------
// RAII handle
// ---------------------------------------------------------------------------

/// RAII handle to a WinDivert capture endpoint.
///
/// The handle slot is `Option`al: [`WinDivertHandle::close`] takes it
/// (a double close is impossible by construction); `Drop` closes a still-
/// live handle best-effort (errors cannot be reported from Drop — use
/// the explicit `close` when the result matters). The graceful teardown
/// pattern is [`WinDivertHandle::shutdown`] (unblocks pending receives)
/// followed by Drop/close.
///
/// Not `Clone`: handle ownership is singular.
pub struct WinDivertHandle {
    library: WinDivertLibrary,
    handle: Option<Handle>,
}

impl WinDivertHandle {
    /// Receive one packet into `buffer` (blocking).
    ///
    /// Returns `(recv_len, address)`. `ERROR_INSUFFICIENT_BUFFER` maps to
    /// [`WinDivertError::RecvBufferTooSmall`]; a closed handle maps to
    /// [`WinDivertError::HandleClosed`]. Buffer size is the packet
    /// capacity — the driver never writes beyond it.
    // J (stage 10, 10d): requires an open handle (driver + admin) —
    // live gate tests/windivert_live_gates.rs covers the open path; the
    // receive path itself needs live traffic (10e oracle rounds).
    pub fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Address), WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        if buffer.is_empty() {
            return Err(WinDivertError::InvalidInput {
                field: "buffer",
                reason: "must not be empty".to_owned(),
            });
        }
        let mut recv_len: u32 = 0;
        let mut address = Address::zeroed();
        // SAFETY: live handle owned exclusively by this value; `buffer`,
        // `recv_len` and `address` outlive the call; the driver writes at
        // most `buffer.len()` bytes.
        let ok = unsafe {
            (self.library.fns.recv)(
                handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut recv_len,
                &mut address,
            )
        };
        if ok == 0 {
            let code = last_error();
            return Err(if code == ERROR_INSUFFICIENT_BUFFER {
                WinDivertError::RecvBufferTooSmall { code }
            } else {
                WinDivertError::RecvFailed { code }
            });
        }
        Ok((recv_len as usize, address))
    }

    /// Receive with flags and an optional caller-owned `OVERLAPPED`
    /// pointer (`WinDivertRecvEx`, pinned windivert.h).
    ///
    /// # Contract (overlapped pointer)
    ///
    /// When `overlapped` is `Some`, the pointer must reference a valid
    /// `OVERLAPPED` structure (its `Internal`/`InternalHigh`/`Offset`/
    /// `OffsetHigh`/`Anonymous`/`hEvent` fields per the Win32 contract)
    /// whose `hEvent` is a manually-reset event owned by the caller; the
    /// structure must outlive the pending operation. Passing a dangling
    /// or mis-typed pointer is unsound — the same raw-FFI contract as
    /// the Win32 overlapped APIs themselves. The ergonomic overlapped
    /// types land with the 10e pipeline.
    ///
    /// `ERROR_IO_PENDING` maps to [`ExOutcome::Pending`], never to an
    /// error.
    ///
    /// AUD-T5-09 (время жизни аргументов): `'a` связывает заим-
    /// стование `buffer` с [`ExPending`] в [`ExOutcome::Pending`] —
    /// пока токен не дропнут (после наблюдения завершения на
    /// `hEvent`), буфер заимствован: переиспользование/освобождение
    /// — ошибка компиляции.
    pub fn recv_ex<'a>(
        &self,
        buffer: &'a mut [u8],
        flags: HandleFlags,
        overlapped: Option<*mut c_void>,
    ) -> Result<ExOutcome<'a>, WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        if buffer.is_empty() {
            return Err(WinDivertError::InvalidInput {
                field: "buffer",
                reason: "must not be empty".to_owned(),
            });
        }
        let mut recv_len: u32 = 0;
        let mut address = Address::zeroed();
        // pAddrLen is `[in,out]` (pinned windivert.h §5.6): INITIALLY
        // the length of the pAddr buffer in bytes (the driver rejects a
        // zero-length buffer — ERROR_INVALID_PARAMETER), updated on
        // completion to the bytes actually written. The 10g-7б live
        // run exposed the zero-initialisation bug (a busy loop of
        // immediate recv failures — received=0, recv_err flooding);
        // the fix rides the send_ex discipline (`Address::RAW_LEN`).
        let mut addr_len: u32 = Address::RAW_LEN as u32;
        // SAFETY: live handle owned exclusively by this value; `buffer`,
        // `recv_len`, `address` and `addr_len` outlive the call; the
        // overlapped pointer (when Some) follows the documented caller
        // contract; the driver writes at most `buffer.len()` bytes.
        let ok = unsafe {
            (self.library.fns.recv_ex)(
                handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut recv_len,
                flags.bits(),
                &mut address,
                &mut addr_len,
                overlapped.unwrap_or(ptr::null_mut()),
            )
        };
        if ok == 0 {
            let code = last_error();
            if code == ERROR_IO_PENDING {
                // AUD-T5-09: токен держит заимствование `buffer` —
                // нулевой стоимости, защита статическая.
                return Ok(ExOutcome::Pending(ExPending { _keep: PhantomData }));
            }
            return Err(if code == ERROR_INSUFFICIENT_BUFFER {
                WinDivertError::RecvBufferTooSmall { code }
            } else {
                WinDivertError::RecvFailed { code }
            });
        }
        Ok(ExOutcome::Completed {
            len: recv_len as usize,
            address,
        })
    }

    /// Sliced overlapped receive (10g-3б-1 — D-g19): one receive
    /// waited at most `slice`; the outcome is the packet or the slice
    /// expiry. Parity the reference wait discipline
    /// (darkmagic.c:1700-1722 + cancel :1740-1744): the receive is
    /// issued overlapped on a per-call auto-reset event (the
    /// `aeris-ipc` winpipe precedent — no operation outlives the
    /// call); on expiry the pending operation is cancelled + reaped
    /// (`CancelIoEx` + `GetOverlappedResult(bWait=TRUE)`), so the
    /// stack `OVERLAPPED` never outlives this frame — the driver
    /// queue keeps the packet for the next call.
    ///
    /// The slice cap (the reference `twait ≤ 50 ms` discipline —
    /// darkmagic.c:1706/:1709-1710) and the stop-flag cadence are
    /// the CALLER's (the runtime owns the timer budget — D-g19).
    ///
    /// # Errors
    ///
    /// The immediate-issue failures map as [`WinDivertHandle::recv_ex`]
    /// (`ERROR_INSUFFICIENT_BUFFER` → [`WinDivertError::RecvBufferTooSmall`],
    /// else [`WinDivertError::RecvFailed`]); a completion-retrieval
    /// failure maps to [`WinDivertError::RecvFailed`] (the adapter
    /// owns the quiescence-class mapping — `ERROR_NO_DATA` rides as
    /// `RecvFailed` here, parity the reference's deferred errno
    /// mapping); the event creation failure is
    /// [`WinDivertError::EventCreate`].
    // J (stage 10, 10g-3б-1): requires an open handle (driver + admin) —
    // the live path rides the ELEVATED run (10g-7, R10-D3); the
    // deterministic validation paths ride the unit tests below.
    pub fn recv_sliced(
        &self,
        buffer: &mut [u8],
        slice: std::time::Duration,
    ) -> Result<SliceOutcome, WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        if buffer.is_empty() {
            return Err(WinDivertError::InvalidInput {
                field: "buffer",
                reason: "must not be empty".to_owned(),
            });
        }
        // Per-call auto-reset event (the winpipe precedent): unnamed,
        // default security, closed on EVERY exit path below.
        // SAFETY: unnamed auto-reset event, default security; owned here
        // and closed on every exit path.
        let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if event.is_null() {
            return Err(WinDivertError::EventCreate { code: last_error() });
        }
        let mut overlapped = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        let mut recv_len: u32 = 0;
        let mut address = Address::zeroed();
        // pAddrLen is `[in,out]` (pinned windivert.h §5.6): INITIALLY
        // the length of the pAddr buffer in bytes (a zero-length buffer
        // is rejected — ERROR_INVALID_PARAMETER), updated on completion
        // to the bytes actually written. The 10g-7б live run exposed
        // the zero-initialisation bug (the recv_ex discipline:
        // `Address::RAW_LEN`).
        let mut addr_len: u32 = Address::RAW_LEN as u32;
        // SAFETY: live handle owned exclusively by this value; `buffer`,
        // the out-params and `overlapped` (with `event`) are live values
        // for the duration of the call; the driver writes at most
        // `buffer.len()` bytes; the overlapped pointer follows the
        // Win32 contract (the same raw-FFI discipline as recv_ex).
        let ok = unsafe {
            (self.library.fns.recv_ex)(
                handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut recv_len,
                0, // flags — parity darkmagic.c:1690 (the zero flags).
                &mut address,
                &mut addr_len,
                &mut overlapped as *mut OVERLAPPED as *mut c_void,
            )
        };
        if ok == 0 {
            let code = last_error();
            if code != ERROR_IO_PENDING {
                // Immediate failure — no pending operation to reap.
                // SAFETY: `event` is owned here and unused afterwards.
                unsafe { CloseHandle(event) };
                return Err(if code == ERROR_INSUFFICIENT_BUFFER {
                    WinDivertError::RecvBufferTooSmall { code }
                } else {
                    WinDivertError::RecvFailed { code }
                });
            }
            // Pending: wait the slice (parity darkmagic.c:1700-1722).
            // SAFETY: `event` is a live handle; the wait ends when the
            // receive completes, the handle shuts down (the event
            // signals) or the slice expires.
            let wait = unsafe {
                WaitForSingleObject(event, u32::try_from(slice.as_millis()).unwrap_or(u32::MAX))
            };
            if wait == WAIT_OBJECT_0 {
                let mut completed: u32 = 0;
                // SAFETY: `overlapped` is the same live value passed
                // above; the event has signalled, so bWait=0 just
                // retrieves the result.
                let done = unsafe {
                    (self.library.fns.get_overlapped_result)(handle, &overlapped, &mut completed, 0)
                };
                // SAFETY: `event` is owned here and unused afterwards.
                unsafe { CloseHandle(event) };
                if done == 0 {
                    return Err(WinDivertError::RecvFailed { code: last_error() });
                }
                // The completion length comes from `GetOverlappedResult`
                // (`completed`), NOT from `recv_len`. The DLL overlapped
                // path (`WinDivertIoControlEx`, dll/windivert.c) writes
                // `*readLen` only on SYNCHRONOUS completion; on
                // ERROR_IO_PENDING it returns FALSE without touching the
                // out-param, so `recv_len` is still 0 here. The reference
                // rides the same source (darkmagic.c `windivert_recv_filter`:
                // `GetOverlappedResult(hFilter,&ovl,&rd,FALSE); *len = rd`).
                // Returning the stale `recv_len` handed the engine a
                // zero-length packet on every async receive; the re-injection
                // then sent 0 bytes and the driver answered
                // STATUS_BUFFER_TOO_SMALL (Win32 122) per packet (10g-8
                // live run — the send-side black hole).
                Ok(SliceOutcome::Packet {
                    len: completed as usize,
                    address,
                })
            } else if wait == WAIT_TIMEOUT {
                // Slice expired with the receive pending: cancel +
                // reap (parity darkmagic.c:1740-1744 — no operation
                // outlives the stack `overlapped`).
                // SAFETY: `handle` is live; `overlapped` is the same
                // live value passed above.
                unsafe { CancelIoEx(handle, &overlapped as *const OVERLAPPED) };
                let mut transferred: u32 = 0;
                // SAFETY: bounded reap of the cancellation; the kernel
                // completes the aborted operation (the reference
                // drains with bWait=TRUE — darkmagic.c:1743).
                let reap = unsafe {
                    (self.library.fns.get_overlapped_result)(
                        handle,
                        &overlapped,
                        &mut transferred,
                        1,
                    )
                };
                // AUD-T5-10: результат репапа ЧИТАЕТСЯ (раньше
                // игнорировался — `let _ =`): в гонке тайм-аута приём
                // мог ЗАВЕРШИТЬСЯ УСПЕШНО — пакет передаётся Core, а
                // не теряется. GetLastError — НЕМЕДЛЕННО после FFI-
                // вызова (до CloseHandle; тред-локально).
                let status = last_error();
                // SAFETY: `event` is owned here and unused afterwards.
                unsafe { CloseHandle(event) };
                // Дистракция исхода (канонический Win32-паттерн
                // отменённой overlapped-операции):
                // - провал репапа → типизированный отказ;
                // - `ERROR_OPERATION_ABORTED` → честный `Expired`;
                // - завершение с данными → `Packet` (гонку выиграл
                //   приём — пакет не теряется);
                // - завершение без данных → отказ (успешный recv
                //   ВСЕГДА несёт пакет — фантом нулевой длины
                //   недостижим).
                if reap == 0 {
                    return Err(WinDivertError::RecvFailed { code: status });
                }
                if status == ERROR_OPERATION_ABORTED {
                    return Ok(SliceOutcome::Expired);
                }
                if transferred == 0 {
                    return Err(WinDivertError::RecvFailed { code: status });
                }
                Ok(SliceOutcome::Packet {
                    len: transferred as usize,
                    address,
                })
            } else {
                // WAIT_FAILED or an unexpected wait result: honest
                // failure; cancel so no operation outlives the stack
                // `overlapped`.
                // SAFETY: same invariants as the timeout arm.
                unsafe { CancelIoEx(handle, &overlapped as *const OVERLAPPED) };
                let mut cancelled: u32 = 0;
                let _ = unsafe {
                    (self.library.fns.get_overlapped_result)(handle, &overlapped, &mut cancelled, 1)
                };
                // SAFETY: `event` is owned here and unused afterwards.
                unsafe { CloseHandle(event) };
                Err(WinDivertError::RecvFailed { code: last_error() })
            }
        } else {
            // Synchronous completion.
            // SAFETY: `event` is owned here and unused afterwards.
            unsafe { CloseHandle(event) };
            Ok(SliceOutcome::Packet {
                len: recv_len as usize,
                address,
            })
        }
    }

    /// Inject one packet with the given address (`WinDivertSend`, pinned
    /// windivert.h). Returns the sent length.
    ///
    /// Send parity: the address received by [`WinDivertHandle::recv`]
    /// re-injected byte-exact round-trips through this call (the
    /// `Address` type preserves every byte, reserved fields included).
    // J (stage 10, 10d): requires an open handle (driver + admin) —
    // live gate tests/windivert_live_gates.rs covers the open path; the
    // send path itself needs live traffic (10e oracle rounds).
    pub fn send(&self, packet: &[u8], address: &Address) -> Result<usize, WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        let mut send_len: u32 = 0;
        // SAFETY: live handle owned exclusively by this value; `packet`,
        // `address` and `send_len` outlive the call.
        let ok = unsafe {
            (self.library.fns.send)(
                handle,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut send_len,
                address as *const Address,
            )
        };
        if ok == 0 {
            return Err(WinDivertError::SendFailed { code: last_error() });
        }
        Ok(send_len as usize)
    }

    /// Inject with flags and an optional caller-owned `OVERLAPPED`
    /// pointer (`WinDivertSendEx`, pinned windivert.h). Same contract as
    /// [`WinDivertHandle::recv_ex`]; `ERROR_IO_PENDING` maps to
    /// [`ExOutcome::Pending`]. The declared `addrLen` is
    /// [`Address::RAW_LEN`] (the pinned struct size).
    ///
    /// AUD-T5-09 (время жизни аргументов): `'a` связывает заим-
    /// стования `packet`/`address` с [`ExPending`] в
    /// [`ExOutcome::Pending`] — пока токен не дропнут (после
    /// наблюдения завершения на `hEvent`), аргументы заимствованы.
    pub fn send_ex<'a>(
        &self,
        packet: &'a [u8],
        address: &'a Address,
        flags: HandleFlags,
        overlapped: Option<*mut c_void>,
    ) -> Result<ExOutcome<'a>, WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        let mut send_len: u32 = 0;
        // SAFETY: live handle owned exclusively by this value; `packet`,
        // `address` and `send_len` outlive the call; the overlapped
        // pointer (when Some) follows the documented caller contract.
        let ok = unsafe {
            (self.library.fns.send_ex)(
                handle,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut send_len,
                flags.bits(),
                address as *const Address,
                Address::RAW_LEN as u32,
                overlapped.unwrap_or(ptr::null_mut()),
            )
        };
        if ok == 0 {
            let code = last_error();
            if code == ERROR_IO_PENDING {
                // AUD-T5-09: токен держит заимствования `packet`/
                // `address` — нулевой стоимости, защита статическая.
                return Ok(ExOutcome::Pending(ExPending { _keep: PhantomData }));
            }
            return Err(WinDivertError::SendFailed { code });
        }
        Ok(ExOutcome::Completed {
            len: send_len as usize,
            address: Address::zeroed(),
        })
    }

    /// Graceful shutdown (`WinDivertShutdown`, pinned windivert.h):
    /// unblocks pending/future receives ([`Shutdown::Recv`]) and/or
    /// refuses future sends ([`Shutdown::Send`]). The standard teardown
    /// companion of a blocking receive loop.
    // J (stage 10, 10d): requires an open handle — live gate
    // tests/windivert_live_gates.rs.
    pub fn shutdown(&self, how: Shutdown) -> Result<(), WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        // SAFETY: live handle owned exclusively by this value.
        let ok = unsafe { (self.library.fns.shutdown)(handle, how as u32) };
        if ok == 0 {
            return Err(WinDivertError::ShutdownFailed { code: last_error() });
        }
        Ok(())
    }

    /// Close the handle explicitly (`WinDivertClose`), taking ownership
    /// of the slot — a subsequent `Drop` is a no-op. This is the
    /// error-checked path; Drop alone is best-effort.
    pub fn close(&mut self) -> Result<(), WinDivertError> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        // SAFETY: the slot was taken — this is the last owner; the close
        // runs exactly once.
        let ok = unsafe { (self.library.fns.close)(handle) };
        if ok == 0 {
            return Err(WinDivertError::CloseFailed { code: last_error() });
        }
        Ok(())
    }

    /// Set a handle parameter (`WinDivertSetParam`, pinned windivert.h).
    /// Queue parameter bounds are constants in this module
    /// (`PARAM_QUEUE_*`); the driver validates values explicitly.
    // J (stage 10, 10d): requires an open handle — live gate
    // tests/windivert_live_gates.rs.
    pub fn set_param(&self, param: Param, value: u64) -> Result<(), WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        // SAFETY: live handle owned exclusively by this value.
        let ok = unsafe { (self.library.fns.set_param)(handle, param as u32, value) };
        if ok == 0 {
            return Err(WinDivertError::SetParamFailed { code: last_error() });
        }
        Ok(())
    }

    /// Get a handle parameter (`WinDivertGetParam`, pinned windivert.h).
    /// `VersionMajor`/`VersionMinor` report the running driver version
    /// (the reference's liveness probe analog).
    // J (stage 10, 10d): requires an open handle — live gate
    // tests/windivert_live_gates.rs.
    pub fn get_param(&self, param: Param) -> Result<u64, WinDivertError> {
        let handle = self.handle.ok_or(WinDivertError::HandleClosed)?;
        let mut value: u64 = 0;
        // SAFETY: live handle owned exclusively by this value; `value`
        // outlives the call.
        let ok = unsafe { (self.library.fns.get_param)(handle, param as u32, &mut value) };
        if ok == 0 {
            return Err(WinDivertError::GetParamFailed { code: last_error() });
        }
        Ok(value)
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        // J (stage 10, 10d): close runs only for a still-live handle
        // (explicit close takes the slot).
        // SAFETY: the handle is owned exclusively by this value; close runs
        // exactly once (no Clone; the Option slot guarantees it).
        if let Some(handle) = self.handle.take() {
            unsafe { (self.library.fns.close)(handle) };
        }
    }
}

// ---------------------------------------------------------------------------
// unit tests (no DLL, no driver — deterministic)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- shared inert function-table entries (the FFI-contract tests) -------
    //
    // The regression tests below each build a full `WinDivertFns` but
    // exercise only one or two entries; the rest are inert (never reached
    // on the path under test). Hoisted to the module level so every such
    // test rides ONE definition (AGENTS §3 — no duplicated fixtures).

    unsafe extern "system" fn inert_open(_: *const i8, _: i32, _: i16, _: u64) -> Handle {
        0x1234 as Handle
    }
    unsafe extern "system" fn inert_recv(
        _: Handle,
        _: *mut c_void,
        _: u32,
        _: *mut u32,
        _: *mut Address,
    ) -> i32 {
        1
    }
    unsafe extern "system" fn inert_send(
        _: Handle,
        _: *const c_void,
        _: u32,
        _: *mut u32,
        _: *const Address,
    ) -> i32 {
        1
    }
    unsafe extern "system" fn inert_send_ex(
        _: Handle,
        _: *const c_void,
        _: u32,
        _: *mut u32,
        _: u64,
        _: *const Address,
        _: u32,
        _: *mut c_void,
    ) -> i32 {
        1
    }
    unsafe extern "system" fn inert_shutdown(_: Handle, _: u32) -> i32 {
        1
    }
    unsafe extern "system" fn inert_close(_: Handle) -> i32 {
        1
    }
    unsafe extern "system" fn inert_set_param(_: Handle, _: u32, _: u64) -> i32 {
        1
    }
    unsafe extern "system" fn inert_get_param(_: Handle, _: u32, _: *mut u64) -> i32 {
        1
    }
    /// Inert `GetOverlappedResult` — the overlapped-completion source is
    /// never reached by the synchronous-path tests; the pending-path
    /// regression injects its own fake.
    unsafe extern "system" fn inert_get_overlapped_result(
        _: Handle,
        _: *const OVERLAPPED,
        _: *mut u32,
        _: i32,
    ) -> i32 {
        1
    }

    #[test]
    fn address_layout_matches_pinned_struct() {
        // Pinned WINDIVERT_ADDRESS: INT64 + UINT32 + UINT32 + union[64].
        assert_eq!(std::mem::size_of::<Address>(), Address::RAW_LEN);
        assert_eq!(std::mem::align_of::<Address>(), 8);
        let addr = Address::zeroed();
        // `&raw const` is a safe operator; `offset_from` needs unsafe and
        // the offsets mirror the pinned repr(C) layout (timestamp 0,
        // flags1 8, reserved2 12, union 16).
        // SAFETY: all pointers derive from the same test-local `addr`
        // value (same allocation), so the subtraction is in-bounds.
        let base = &raw const addr as *const u8;
        unsafe {
            assert_eq!(
                (&raw const addr.timestamp as *const u8).offset_from(base),
                0
            );
            assert_eq!((&raw const addr.flags1 as *const u8).offset_from(base), 8);
            assert_eq!(
                (&raw const addr.reserved2 as *const u8).offset_from(base),
                12
            );
            assert_eq!(
                (&raw const addr.union_bytes as *const u8).offset_from(base),
                16
            );
        }
    }

    #[test]
    fn address_bitfield_parsing() {
        let mut addr = Address::zeroed();
        // Layer=NetworkForward(1) << 0 | Event=SocketConnect(4) << 8 |
        // Sniffed(bit16) | Outbound(bit17) | IPv6(bit20) | UDPChecksum(bit23)
        addr.flags1 = 1 | (4 << 8) | (1 << 16) | (1 << 17) | (1 << 20) | (1 << 23) | (0xAB << 24);
        assert_eq!(addr.layer(), Some(Layer::NetworkForward));
        assert_eq!(addr.event(), Some(Event::SocketConnect));
        assert!(addr.sniffed());
        assert!(addr.outbound());
        assert!(!addr.loopback());
        assert!(!addr.impostor());
        assert!(addr.ipv6());
        assert!(!addr.ip_checksum_valid());
        assert!(!addr.tcp_checksum_valid());
        assert!(addr.udp_checksum_valid());
        assert_eq!(addr.reserved1(), 0xAB);
    }

    #[test]
    fn address_unknown_layer_and_event_are_none() {
        let mut addr = Address::zeroed();
        addr.flags1 = 99; // unknown layer value
        assert_eq!(addr.layer(), None);
        addr.flags1 = 99 | (200 << 8); // unknown event value
        assert_eq!(addr.event(), None);
    }

    #[test]
    fn address_network_union_accessors() {
        let mut addr = Address::zeroed();
        addr.union_bytes[0..4].copy_from_slice(&0x0000_0005u32.to_le_bytes()); // IfIdx=5
        addr.union_bytes[4..8].copy_from_slice(&0x0000_0002u32.to_le_bytes()); // SubIfIdx=2
        assert_eq!(addr.network_if_idx(), 5);
        assert_eq!(addr.network_sub_if_idx(), 2);
        // byte-exact round-trip (send parity)
        let mut addr2 = addr;
        addr2.set_timestamp(123456789);
        assert_eq!(addr2.timestamp(), 123456789);
        assert_eq!(addr2.union_bytes(), addr.union_bytes());
    }

    /// 10g-3а (D-g12): the field setters round-trip through the
    /// accessors and touch ONLY their own bit/bytes (the reserved
    /// fields + the untouched flag bits stay zero — the send-parity
    /// address build relies on it).
    #[test]
    fn address_field_setters_round_trip() {
        let mut addr = Address::zeroed();
        addr.set_outbound(true);
        addr.set_impostor(true);
        addr.set_ipv6(true);
        addr.set_ip_checksum_valid(true);
        addr.set_tcp_checksum_valid(true);
        addr.set_udp_checksum_valid(true);
        addr.set_network_if_idx(7);
        addr.set_network_sub_if_idx(3);
        assert!(addr.outbound());
        assert!(addr.impostor());
        assert!(addr.ipv6());
        assert!(addr.ip_checksum_valid());
        assert!(addr.tcp_checksum_valid());
        assert!(addr.udp_checksum_valid());
        assert_eq!(addr.network_if_idx(), 7);
        assert_eq!(addr.network_sub_if_idx(), 3);
        // the untouched bits stay clear (layer/event/sniffed/loopback
        // + Reserved1/2 + timestamp).
        assert_eq!(addr.layer(), Some(Layer::Network));
        assert_eq!(addr.event(), Some(Event::NetworkPacket));
        assert!(!addr.sniffed());
        assert!(!addr.loopback());
        assert_eq!(addr.reserved1(), 0);
        assert_eq!(addr.reserved2(), 0);
        assert_eq!(addr.timestamp(), 0);
        // clearing works symmetrically.
        addr.set_outbound(false);
        assert!(!addr.outbound());
        assert!(addr.impostor());
    }

    #[test]
    fn handle_flags_semantics() {
        let mut flags = HandleFlags::empty();
        assert!(!flags.contains(HandleFlags::SNIFF));
        flags.insert(HandleFlags::SNIFF | HandleFlags::DROP);
        assert!(flags.contains(HandleFlags::SNIFF));
        assert!(flags.contains(HandleFlags::DROP));
        assert!(flags.intersects(HandleFlags::SNIFF));
        assert!(!flags.intersects(HandleFlags::SEND_ONLY));
        flags.remove(HandleFlags::SNIFF);
        assert!(!flags.contains(HandleFlags::SNIFF));
        assert!(flags.contains(HandleFlags::DROP));
        // aliases (pinned windivert.h): RECV_ONLY == READ_ONLY etc.
        assert_eq!(HandleFlags::RECV_ONLY.bits(), 0x0004);
        assert_eq!(HandleFlags::SEND_ONLY.bits(), 0x0008);
        // unknown bits pass through (driver validates)
        let wild = HandleFlags::from_bits_tricks(0x8000_0000_0000_0001);
        assert_eq!(wild.bits(), 0x8000_0000_0000_0001);
        assert!(wild.contains(HandleFlags::SNIFF));
    }

    #[test]
    fn enum_values_match_pinned_header() {
        assert_eq!(Layer::Network as u32, 0);
        assert_eq!(Layer::Reflect as u32, 4);
        assert_eq!(Event::NetworkPacket as u8, 0);
        assert_eq!(Event::ReflectClose as u8, 9);
        assert_eq!(Param::QueueLength as u32, 0);
        assert_eq!(Param::VersionMinor as u32, 4);
        assert_eq!(Shutdown::Recv as u32, 0x1);
        assert_eq!(Shutdown::Both as u32, 0x3);
    }

    #[test]
    fn constants_match_pinned_header() {
        assert_eq!(PRIORITY_HIGHEST, 30000);
        assert_eq!(PRIORITY_LOWEST, -30000);
        assert_eq!(PARAM_QUEUE_LENGTH_DEFAULT, 4096);
        assert_eq!(PARAM_QUEUE_LENGTH_MIN, 32);
        assert_eq!(PARAM_QUEUE_LENGTH_MAX, 16384);
        assert_eq!(PARAM_QUEUE_TIME_DEFAULT, 2000);
        assert_eq!(PARAM_QUEUE_TIME_MIN, 100);
        assert_eq!(PARAM_QUEUE_TIME_MAX, 16000);
        assert_eq!(PARAM_QUEUE_SIZE_DEFAULT, 4194304);
        assert_eq!(PARAM_QUEUE_SIZE_MIN, 65535);
        assert_eq!(PARAM_QUEUE_SIZE_MAX, 33554432);
        assert_eq!(BATCH_MAX, 255);
        assert_eq!(MTU_MAX, 40 + 0xFFFF);
    }

    #[test]
    fn fn_pointer_types_are_thin() {
        // transmute sanity: every fn type is a thin pointer.
        assert_eq!(
            std::mem::size_of::<WinDivertOpenFn>(),
            std::mem::size_of::<usize>()
        );
        assert_eq!(
            std::mem::size_of::<WinDivertRecvExFn>(),
            std::mem::size_of::<usize>()
        );
        assert_eq!(
            std::mem::size_of::<WinDivertGetParamFn>(),
            std::mem::size_of::<usize>()
        );
    }

    #[test]
    fn error_messages_carry_no_input_content() {
        // D-35 posture: Win32 codes and paths only.
        let err = WinDivertError::OpenFailed { code: 577 };
        assert_eq!(err.to_string(), "WinDivertOpen failed (Win32 error 577)");
        let err = WinDivertError::DriverImageHash { code: 577 };
        assert!(err.to_string().contains("disable secure boot"));
        let err = WinDivertError::TofuMismatch {
            expected: "aa".repeat(32),
            actual: "bb".repeat(32),
        };
        assert!(err.to_string().contains("TOFU pin mismatch"));
    }

    // -- TOFU (temp dirs; no DLL involved) ----------------------------------

    fn tofu_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aeris-windivert-tofu-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn tofu_pin_first_use_records_then_compares() {
        let dir = tofu_temp_dir("record");
        let dll = dir.join("WinDivert.dll");
        let pin = dir.join("store").join("WinDivert.dll.sha256");
        std::fs::write(&dll, b"fake dll bytes for hash purposes").unwrap();

        // first use: records (no error)
        verify_tofu_pin(&dll, &pin).unwrap();
        let recorded = std::fs::read_to_string(&pin).unwrap();
        let expected = sha256_hex_of(&dll).unwrap();
        assert_eq!(recorded.trim(), expected);

        // second use: compares (same file — ok)
        verify_tofu_pin(&dll, &pin).unwrap();

        // substitution: mismatch refuses
        std::fs::write(&dll, b"substituted bytes").unwrap();
        let err = verify_tofu_pin(&dll, &pin).unwrap_err();
        assert!(
            matches!(err, WinDivertError::TofuMismatch { .. }),
            "expected mismatch, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tofu_malformed_pin_is_fail_closed() {
        let dir = tofu_temp_dir("malformed");
        let dll = dir.join("WinDivert.dll");
        let pin = dir.join("WinDivert.dll.sha256");
        std::fs::write(&dll, b"bytes").unwrap();
        std::fs::write(&pin, "not-a-hash\n").unwrap();
        let err = verify_tofu_pin(&dll, &pin).unwrap_err();
        assert!(matches!(err, WinDivertError::PinStore(_)), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_paths_use_restricted_order_and_dll_name() {
        let candidates = default_candidate_paths();
        assert!(!candidates.is_empty());
        for candidate in &candidates {
            assert_eq!(
                candidate.file_name().unwrap().to_string_lossy(),
                "WinDivert.dll"
            );
        }
        // first candidate: the executable directory
        let exe = std::env::current_exe().unwrap();
        assert_eq!(candidates[0], exe.parent().unwrap().join("WinDivert.dll"));
    }

    // -- deterministic negative load paths (no DLL required) ----------------

    #[test]
    fn load_from_missing_path_is_typed_error() {
        // A path that does not exist: LoadLibraryExW fails -> the typed
        // LibraryUnavailable error (never a panic; R10-D3: no silent
        // fallback). Deterministic — no WinDivert.dll needed.
        let dir = tofu_temp_dir("missing");
        let missing = dir.join("definitely-not-a-dll.dll");
        let err = WinDivertLibrary::load_from(&missing).unwrap_err();
        assert!(
            matches!(err, WinDivertError::LibraryUnavailable(_)),
            "expected LibraryUnavailable, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_from_nul_path_is_typed_error() {
        // An OsStr carrying an interior NUL is rejected at the safe
        // boundary before LoadLibraryExW (the API would truncate).
        let bad = std::ffi::OsString::from("win\0divert.dll");
        let err = WinDivertLibrary::load_from(std::path::Path::new(&bad)).unwrap_err();
        assert!(
            matches!(err, WinDivertError::LibraryUnavailable(_)),
            "expected LibraryUnavailable, got {err:?}"
        );
        assert!(err.to_string().contains("NUL"));
    }

    #[test]
    fn load_pinned_missing_dll_is_pin_store_error() {
        // load_pinned verifies the hash BEFORE mapping: a missing DLL
        // fails as a PinStore read error (fail-closed), not as a
        // load error.
        let dir = tofu_temp_dir("pinned-missing");
        let missing = dir.join("no-such-dll.dll");
        let pin = dir.join("store").join("pin.sha256");
        let err = WinDivertLibrary::load_pinned(&missing, &pin).unwrap_err();
        assert!(matches!(err, WinDivertError::PinStore(_)), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closed_handle_operations_are_typed_without_a_dll() {
        // A WinDivertHandle cannot be constructed without a loaded DLL,
        // so the HandleClosed path is exercised via the live gate. Here
        // we only assert the error variant renders (D-35: no input
        // content).
        let err = WinDivertError::HandleClosed;
        assert_eq!(err.to_string(), "WinDivert handle is closed");
    }

    // -- pAddrLen input contract regression (10g-7б live ELEVATED run) ------

    /// Regression (10g-7б): `pAddrLen` is `[in,out]` (pinned
    /// windivert.h §5.6) — the caller MUST initialise it to the address
    /// buffer length; the driver updates it to the bytes written. A zero
    /// input is rejected by the driver (ERROR_INVALID_PARAMETER) — the
    /// 10g-7б live run exposed exactly that busy loop: every receive
    /// fails immediately (received=0, recv_err flooding ~50k/s). The
    /// fake table below captures the INPUT value each Ex call declares.
    #[test]
    fn ex_calls_declare_the_address_buffer_length() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static ADDR_LEN_DECLARED: AtomicU64 = AtomicU64::new(u64::MAX);

        unsafe extern "system" fn fake_recv_ex(
            _handle: Handle,
            _packet: *mut c_void,
            _packet_len: u32,
            recv_len: *mut u32,
            _flags: u64,
            _addr: *mut Address,
            addr_len: *mut u32,
            _overlapped: *mut c_void,
        ) -> i32 {
            // SAFETY: the handle methods own the out-pointers for the
            // duration of the call.
            unsafe {
                ADDR_LEN_DECLARED.store(u64::from(*addr_len), Ordering::SeqCst);
                *recv_len = 4;
            }
            1
        }

        unsafe extern "system" fn fake_send_ex(
            _handle: Handle,
            _packet: *const c_void,
            _packet_len: u32,
            send_len: *mut u32,
            _flags: u64,
            _addr: *const Address,
            addr_len: u32,
            _overlapped: *mut c_void,
        ) -> i32 {
            ADDR_LEN_DECLARED.store(u64::from(addr_len), Ordering::SeqCst);
            // SAFETY: the handle method owns the out-pointer for the
            // duration of the call.
            unsafe { *send_len = 4 };
            1
        }

        // The remaining table entries are inert (this test never
        // reaches them) — the shared module-level inert set above.

        let library = WinDivertLibrary {
            module: ptr::null_mut(),
            fns: WinDivertFns {
                open: inert_open,
                recv: inert_recv,
                recv_ex: fake_recv_ex,
                send: inert_send,
                send_ex: fake_send_ex,
                shutdown: inert_shutdown,
                close: inert_close,
                set_param: inert_set_param,
                get_param: inert_get_param,
                get_overlapped_result: inert_get_overlapped_result,
            },
        };
        let handle = WinDivertHandle {
            library,
            handle: Some(0x1234 as Handle),
        };

        // recv_ex (the flag-augmented receive path). AUD-T5-09: исход
        // в OWN-блоке — RAII-дроп исхода гасит заимствование буфера;
        // следующий вызов переиспользует буфер легально (без блока
        // чекер бы отверг переиспользование — защита работает).
        let mut buf = [0u8; 64];
        ADDR_LEN_DECLARED.store(u64::MAX, Ordering::SeqCst);
        {
            let outcome = handle
                .recv_ex(&mut buf, HandleFlags::empty(), None)
                .unwrap();
            assert_eq!(
                outcome,
                ExOutcome::Completed {
                    len: 4,
                    address: Address::zeroed()
                }
            );
        }
        assert_eq!(
            ADDR_LEN_DECLARED.load(Ordering::SeqCst),
            Address::RAW_LEN as u64,
            "recv_ex must declare pAddrLen = Address::RAW_LEN on input"
        );

        // recv_sliced (the runtime overlapped receive path — the live
        // 10g-7б failure mode).
        ADDR_LEN_DECLARED.store(u64::MAX, Ordering::SeqCst);
        let outcome = handle
            .recv_sliced(&mut buf, std::time::Duration::from_millis(50))
            .unwrap();
        assert!(matches!(outcome, SliceOutcome::Packet { len: 4, .. }));
        assert_eq!(
            ADDR_LEN_DECLARED.load(Ordering::SeqCst),
            Address::RAW_LEN as u64,
            "recv_sliced must declare pAddrLen = Address::RAW_LEN on input"
        );

        // send_ex (the injection discipline — the reference pattern the
        // receive paths now ride). AUD-T5-09: адрес — `let`-связка, не
        // временное значение (чекер поймал бы временное — лайфтайм `'a`
        // связан с исходом); исход — в own-блоке (RAII-область буфера).
        ADDR_LEN_DECLARED.store(u64::MAX, Ordering::SeqCst);
        let addr = Address::zeroed();
        {
            let outcome = handle
                .send_ex(&buf, &addr, HandleFlags::empty(), None)
                .unwrap();
            assert_eq!(
                outcome,
                ExOutcome::Completed {
                    len: 4,
                    address: Address::zeroed()
                }
            );
        }
        assert_eq!(
            ADDR_LEN_DECLARED.load(Ordering::SeqCst),
            Address::RAW_LEN as u64,
            "send_ex must declare addrLen = Address::RAW_LEN"
        );
    }

    // -- overlapped-completion length regression (10g-8 live run) -----------

    /// Regression (10g-8): on the ASYNC (`ERROR_IO_PENDING`) path the
    /// completion length MUST come from `GetOverlappedResult`. The DLL
    /// overlapped branch (`WinDivertIoControlEx`, dll/windivert.c) writes
    /// `*iolen` only on SYNCHRONOUS completion — on `ERROR_IO_PENDING` it
    /// returns FALSE without touching the out-param, so the `recv_ex`
    /// `recv_len` is still 0 when the event signals. Returning that stale
    /// zero handed the engine a zero-length packet; the re-injection then
    /// sent 0 bytes and the driver answered STATUS_BUFFER_TOO_SMALL
    /// (Win32 122) on every packet (the send-side black hole — the 10g-8
    /// live run). This test drives the pending path with an injected fake:
    /// `recv_ex` reports `ERROR_IO_PENDING` + signals the event, the fake
    /// `GetOverlappedResult` reports a 42-byte completion — the outcome
    /// MUST carry 42 (not the stale 0), retrieved with `bWait=0`.
    #[test]
    fn recv_sliced_pending_path_returns_the_overlapped_result_length() {
        use std::sync::atomic::{AtomicI32, Ordering};

        static BWAIT_SEEN: AtomicI32 = AtomicI32::new(-1);

        // The pending receive: signal the caller-owned overlapped event,
        // report `ERROR_IO_PENDING`, return FALSE (0).
        unsafe extern "system" fn fake_recv_ex_pending(
            _handle: Handle,
            _packet: *mut c_void,
            _packet_len: u32,
            _recv_len: *mut u32,
            _flags: u64,
            _addr: *mut Address,
            _addr_len: *mut u32,
            overlapped: *mut c_void,
        ) -> i32 {
            // SAFETY: `overlapped` points at the live stack OVERLAPPED the
            // handle method owns for the call; `hEvent` is the live
            // auto-reset event it created just above.
            unsafe {
                let ovl = overlapped as *const OVERLAPPED;
                if !ovl.is_null() {
                    windows_sys::Win32::System::Threading::SetEvent((*ovl).hEvent);
                }
                // LAST — the handle method reads `last_error()` right after
                // this returns; the SetLastError must be the final write.
                windows_sys::Win32::Foundation::SetLastError(ERROR_IO_PENDING);
            }
            0
        }

        // The completion source: report a 42-byte transfer, record bWait.
        unsafe extern "system" fn fake_get_overlapped_result(
            _handle: Handle,
            _overlapped: *const OVERLAPPED,
            transferred: *mut u32,
            b_wait: i32,
        ) -> i32 {
            BWAIT_SEEN.store(b_wait, Ordering::SeqCst);
            // SAFETY: the handle method owns the out-pointer for the call.
            unsafe { *transferred = 42 };
            1
        }

        let library = WinDivertLibrary {
            module: ptr::null_mut(),
            fns: WinDivertFns {
                open: inert_open,
                recv: inert_recv,
                recv_ex: fake_recv_ex_pending,
                send: inert_send,
                send_ex: inert_send_ex,
                shutdown: inert_shutdown,
                close: inert_close,
                set_param: inert_set_param,
                get_param: inert_get_param,
                get_overlapped_result: fake_get_overlapped_result,
            },
        };
        let handle = WinDivertHandle {
            library,
            handle: Some(0x1234 as Handle),
        };

        let mut buf = [0u8; 64];
        let outcome = handle
            .recv_sliced(&mut buf, std::time::Duration::from_millis(50))
            .unwrap();
        // The completion length is the `GetOverlappedResult` value (42),
        // NOT the stale `recv_ex` out-param (0) — the 10g-8 fix.
        assert!(
            matches!(outcome, SliceOutcome::Packet { len: 42, .. }),
            "the pending path must return the overlapped completion length, got {outcome:?}"
        );
        // The `WAIT_OBJECT_0` arm retrieves with `bWait=0` (parity
        // darkmagic.c `windivert_recv_filter`).
        assert_eq!(
            BWAIT_SEEN.load(Ordering::SeqCst),
            0,
            "the completion retrieval must use bWait=0"
        );
    }

    // -- AUD-T5-10: гонка тайм-аута среза не теряет успешно принятый пакет -----

    /// AUD-T5-10 регрессия: после `WAIT_TIMEOUT` результат репапа
    /// БОЛЬШЕ не игнорируется — безусловный `Expired` терял пакет,
    /// успешно завершившийся в гонке (пакет не передавался Core).
    /// Три исхода через фейковый `GetOverlappedResult` (bWait=1 —
    /// дисциплина дренажа): отмена (`ERROR_OPERATION_ABORTED`) →
    /// `Expired`; завершение с данными → `Packet`; провал репапа →
    /// типизированный отказ.
    #[test]
    fn recv_sliced_timeout_reap_is_not_unconditional_expired() {
        use std::sync::atomic::{AtomicI32, Ordering};

        static BWAIT_SEEN: AtomicI32 = AtomicI32::new(-1);
        // Скриптованный результат репапа — фаза теста пишет перед
        // каждым вызовом.
        static REAP_RET: AtomicI32 = AtomicI32::new(1);
        static REAP_TRANSFERRED: AtomicI32 = AtomicI32::new(0);
        static REAP_ERROR: AtomicI32 = AtomicI32::new(0);

        // Приём «в полёте»: ERROR_IO_PENDING, событие НЕ сигналится —
        // срез истекает (WAIT_TIMEOUT).
        unsafe extern "system" fn fake_recv_ex_silent_pending(
            _handle: Handle,
            _packet: *mut c_void,
            _packet_len: u32,
            _recv_len: *mut u32,
            _flags: u64,
            _addr: *mut Address,
            _addr_len: *mut u32,
            _overlapped: *mut c_void,
        ) -> i32 {
            // SAFETY: SetLastError — тред-локальный статус-код;
            // ПОСЛЕДНЯЯ запись перед возвратом (метод читает
            // `last_error()` немедленно).
            unsafe { windows_sys::Win32::Foundation::SetLastError(ERROR_IO_PENDING) };
            0
        }

        // Скриптованный репап: возврат REAP_RET, длина
        // REAP_TRANSFERRED, ошибка REAP_ERROR — последней записью.
        unsafe extern "system" fn fake_get_overlapped_result_scripted(
            _handle: Handle,
            _overlapped: *const OVERLAPPED,
            transferred: *mut u32,
            b_wait: i32,
        ) -> i32 {
            BWAIT_SEEN.store(b_wait, Ordering::SeqCst);
            // SAFETY: выходной указатель принадлежит методу хендла на
            // время вызова.
            unsafe {
                *transferred = REAP_TRANSFERRED.load(Ordering::SeqCst) as u32;
                windows_sys::Win32::Foundation::SetLastError(
                    REAP_ERROR.load(Ordering::SeqCst) as u32
                );
            }
            REAP_RET.load(Ordering::SeqCst)
        }

        let library = WinDivertLibrary {
            module: ptr::null_mut(),
            fns: WinDivertFns {
                open: inert_open,
                recv: inert_recv,
                recv_ex: fake_recv_ex_silent_pending,
                send: inert_send,
                send_ex: inert_send_ex,
                shutdown: inert_shutdown,
                close: inert_close,
                set_param: inert_set_param,
                get_param: inert_get_param,
                get_overlapped_result: fake_get_overlapped_result_scripted,
            },
        };
        let handle = WinDivertHandle {
            library,
            handle: Some(0x1234 as Handle),
        };
        let mut buf = [0u8; 64];
        let slice = std::time::Duration::from_millis(30);

        // Фаза 1: отмена — честный исход среза.
        REAP_RET.store(1, Ordering::SeqCst);
        REAP_TRANSFERRED.store(0, Ordering::SeqCst);
        REAP_ERROR.store(ERROR_OPERATION_ABORTED as i32, Ordering::SeqCst);
        let outcome = handle.recv_sliced(&mut buf, slice).unwrap();
        assert!(
            matches!(outcome, SliceOutcome::Expired),
            "отмена — честный Expired, получено {outcome:?}"
        );
        assert_eq!(
            BWAIT_SEEN.load(Ordering::SeqCst),
            1,
            "bWait=1 — дисциплина дренажа"
        );

        // Фаза 2: гонку выиграл приём — пакет НЕ теряется.
        REAP_RET.store(1, Ordering::SeqCst);
        REAP_TRANSFERRED.store(42, Ordering::SeqCst);
        REAP_ERROR.store(0, Ordering::SeqCst);
        let outcome = handle.recv_sliced(&mut buf, slice).unwrap();
        assert!(
            matches!(outcome, SliceOutcome::Packet { len: 42, .. }),
            "успешное завершение в гонке — Packet, получено {outcome:?}"
        );

        // Фаза 3: провал репапа — типизированный отказ (фантом
        // состояния недостижим).
        REAP_RET.store(0, Ordering::SeqCst);
        REAP_TRANSFERRED.store(0, Ordering::SeqCst);
        REAP_ERROR.store(6, Ordering::SeqCst);
        let err = handle.recv_sliced(&mut buf, slice).unwrap_err();
        assert!(
            matches!(err, WinDivertError::RecvFailed { code: 6 }),
            "провал репапа — типизированный отказ, получено {err:?}"
        );
    }

    // -- AUD-T5-09: Pending-токен держит аргументы заимствованными -----------

    /// AUD-T5-09: `ERROR_IO_PENDING` на прямой Ex-поверхности несёт
    /// [`ExPending`] — токен, пинящий лайфтайм аргументов. Защита
    /// СТАТИЧЕСКАЯ (чекер заимствований): пока исход с токеном жив,
    /// `buffer` заимствован — переиспользование/освобождение буфера
    /// до дропа токена есть ошибка компиляции (негативная форма не
    /// выражается в зелёном тесте — гарантия выразительна самим
    /// типом). Тест — compile-pass демонстрация: токен получен и
    /// удержан, буфер освобождён только после его дропа (порядок
    /// вызывающего: наблюдение завершения на `hEvent` → дроп токена).
    #[test]
    fn recv_ex_pending_carries_the_keepalive_token() {
        use std::sync::atomic::{AtomicI32, Ordering};

        static PENDING_SEEN: AtomicI32 = AtomicI32::new(0);

        // Прямой pending-ответ: FALSE + ERROR_IO_PENDING (событие не
        // сигналится — тест не ждёт завершения; драйвер-фейк).
        unsafe extern "system" fn fake_recv_ex_pending(
            _handle: Handle,
            _packet: *mut c_void,
            _packet_len: u32,
            _recv_len: *mut u32,
            _flags: u64,
            _addr: *mut Address,
            _addr_len: *mut u32,
            _overlapped: *mut c_void,
        ) -> i32 {
            PENDING_SEEN.fetch_add(1, Ordering::SeqCst);
            // SAFETY: SetLastError — тред-локальный статус-код возврата
            // FFI-вызова; метод читает `last_error()` сразу после
            // возврата — запись должна быть ПОСЛЕДНЕЙ (дисциплина
            // существующего pending-фейка выше).
            unsafe {
                // LAST — метод читает `last_error()` сразу после возврата.
                windows_sys::Win32::Foundation::SetLastError(ERROR_IO_PENDING);
            }
            0
        }

        let library = WinDivertLibrary {
            module: ptr::null_mut(),
            fns: WinDivertFns {
                open: inert_open,
                recv: inert_recv,
                recv_ex: fake_recv_ex_pending,
                send: inert_send,
                send_ex: inert_send_ex,
                shutdown: inert_shutdown,
                close: inert_close,
                set_param: inert_set_param,
                get_param: inert_get_param,
                get_overlapped_result: inert_get_overlapped_result,
            },
        };
        let handle = WinDivertHandle {
            library,
            handle: Some(0x1234 as Handle),
        };

        let mut buf = [0u8; 64];
        let outcome = handle
            .recv_ex(&mut buf, HandleFlags::empty(), None)
            .unwrap();
        assert!(
            matches!(outcome, ExOutcome::Pending(_)),
            "ERROR_IO_PENDING маппится в Pending, got {outcome:?}"
        );
        // Компиляционная форма защиты: до этого места `buf`
        // заимствован исходом (токен жив) — любая мутация/перемещение
        // `buf` здесь были бы ошибкой компиляции.
        drop(outcome);
        // После дропа токена буфер свободен (порядок вызывающего —
        // сырой Win32-контракт: наблюдение завершения на hEvent →
        // дроп → переиспользование).
        buf[0] = 1;
        assert_eq!(buf[0], 1);
        assert_eq!(PENDING_SEEN.load(Ordering::SeqCst), 1);
    }
}
