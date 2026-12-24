//! Windows Named Pipe transport for contract v1 (contract §2–§4).
//!
//! Pipes are created message-mode and duplex with an explicit DACL:
//! `SYSTEM` + `Administrators` + the console-session user SID. The OS, not
//! application code, enforces "the pipe is unavailable to other users".
//!
//! All I/O on the server side is overlapped: a pending synchronous operation
//! on a blocking named-pipe handle serializes every other operation on the
//! same handle, which would deadlock the reader/writer thread model; overlapped
//! operations complete independently and are cancellable. Message mode gives
//! frame boundaries for free (one `WriteFile` = one frame). Frames larger
//! than [`crate::contract::MAX_FRAME_BYTES`] fail with `ERROR_MORE_DATA`
//! without consuming the message, after which the session is closed.
//! The client side stays single-threaded blocking (no concurrent operations).
//!
//! # Safety
//! This module is the only place raw Win32 calls live. Each `unsafe` block is
//! local and its invariants are documented at the call site: handles are owned
//! by the pipe structs and closed exactly once in `Drop`; wide-string
//! conversions produce NUL-terminated UTF-16 buffers that outlive the call.
//! API signatures follow windows-sys 0.101 (verified against the crate source).

use crate::contract::{ErrorCode, IpcError, MAX_FRAME_BYTES};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
    ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, FALSE, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT, SetNamedPipeHandleState,
};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    WaitForSingleObject,
};

/// Well-known SIDs used for verification (contract §1, §4).
const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
const SID_HIGH_INTEGRITY: &str = "S-1-16-12288";

/// Outcome of a blocking frame read.
#[derive(Debug)]
pub enum ReadOutcome {
    Frame(Vec<u8>),
    /// The peer disconnected; the session must end.
    Disconnected,
    /// The handle was closed locally (shutdown or session reaper).
    Closed,
    Error(IpcError),
}

impl ReadOutcome {
    fn into_io_error(self) -> IpcError {
        match self {
            ReadOutcome::Error(error) => error,
            ReadOutcome::Disconnected => IpcError::new(ErrorCode::Io, "pipe disconnected"),
            ReadOutcome::Closed => IpcError::new(ErrorCode::Io, "pipe closed"),
            ReadOutcome::Frame(_) => IpcError::new(ErrorCode::Io, "unexpected pipe state"),
        }
    }
}

fn classify_pipe_error(error: u32) -> ReadOutcome {
    match error {
        // No error (stale last-error) or a cancelled overlapped operation: the
        // pipe is being torn down locally, not a peer disconnect.
        0 | ERROR_OPERATION_ABORTED => ReadOutcome::Closed,
        // Peer-gone family: the other end closed or was fully disconnected
        // (233 ERROR_PIPE_NOT_CONNECTED is what a client read observes when
        // the server instance was disconnected and closed before the read —
        // pinned by the D-54 probe; it is the same semantic class as
        // BROKEN_PIPE/NO_DATA, not a generic I/O failure).
        ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED => ReadOutcome::Disconnected,
        ERROR_ACCESS_DENIED => ReadOutcome::Error(IpcError::new(
            ErrorCode::PermissionDenied,
            "pipe access denied",
        )),
        ERROR_MORE_DATA => ReadOutcome::Error(IpcError::new(
            ErrorCode::Protocol,
            "frame exceeds the maximum size",
        )),
        _ => ReadOutcome::Error(IpcError::new(ErrorCode::Io, "pipe read failed")),
    }
}

fn map_last_error() -> u32 {
    // SAFETY: GetLastError reads the calling thread's last-error value.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// Converts to a NUL-terminated UTF-16 string (Windows wide-string convention).
pub fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Frees a local-heap allocation produced by a Win32 API call.
///
/// # Safety
/// `pointer` must be a local-heap allocation returned by one of the APIs used
/// in this module (`ConvertSidToStringSidW`), or null (LocalFree(null) is a
/// no-op and returns null).
unsafe fn free_local(pointer: *mut std::ffi::c_void) {
    unsafe { LocalFree(pointer) };
}

/// Converts a NUL-terminated UTF-16 buffer into a `String` and frees it.
///
/// # Safety
/// `buffer` must point to a NUL-terminated UTF-16 string allocated on the
/// local heap by the caller's Win32 API; the buffer is freed here.
unsafe fn take_wide_string(buffer: *mut u16) -> String {
    let mut string = String::new();
    let mut cursor = buffer;
    unsafe {
        while *cursor != 0 {
            // Windows strings are well-formed here; fall back to replacement
            // characters rather than panic inside FFI.
            string.push(char::from_u32(*cursor as u32).unwrap_or('\u{fffd}'));
            cursor = cursor.add(1);
        }
        free_local(buffer.cast());
    }
    string
}

/// Reusable read buffer for one pipe instance (message mode: one frame at a
/// time). Allocated lazily at first read to keep idle pipes cheap.
struct ReadBuffer(Mutex<Vec<u8>>);

impl ReadBuffer {
    fn acquire(&self) -> std::sync::MutexGuard<'_, Vec<u8>> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Keep the buffer at full frame size; readers slice out only the bytes
        // they read instead of truncating, so every read gets the full buffer.
        if guard.len() != MAX_FRAME_BYTES {
            guard.resize(MAX_FRAME_BYTES, 0);
        }
        guard
    }
}

/// Poll slice for [`ServerPipe::wait_for_disconnect`]; keeps the wait
/// responsive while bounding any single kernel wait.
const DISCONNECT_WAIT_SLICE: Duration = Duration::from_millis(50);

/// Upper bound for reaping a cancelled read at the `wait_for_disconnect`
/// deadline; CancelIoEx signals the operation's event promptly, so this is a
/// safety net rather than an expected wait.
const DISCONNECT_REAP: Duration = Duration::from_secs(1);

/// A connected or listening server pipe instance (one client connection).
///
/// The handle is opened with `FILE_FLAG_OVERLAPPED`: a pending synchronous
/// operation on a blocking named-pipe handle serializes every other operation
/// on the same handle (verified empirically: a blocked `ReadFile` holds up
/// `WriteFile` and `GetNamedPipeInfo` until it completes), which makes the
/// reader/writer thread model impossible. Overlapped operations complete
/// independently, so the reader and writer can run concurrently and any
/// pending operation can be cancelled with [`ServerPipe::cancel_io`].
pub struct ServerPipe {
    handle: HANDLE,
    closed: AtomicBool,
    /// Set while an overlapped write is pending in the kernel. Lets session
    /// teardown distinguish a writer stuck on a full pipe buffer from a writer
    /// merely waiting to be scheduled (see `Session::run`).
    write_busy: AtomicBool,
    buffer: ReadBuffer,
}

impl ServerPipe {
    pub fn handle(&self) -> HANDLE {
        self.handle
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Requests cooperative shutdown; new reads/writes fail immediately.
    pub fn request_close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    /// Whether an overlapped write is currently pending on this handle.
    pub fn write_busy(&self) -> bool {
        self.write_busy.load(Ordering::Relaxed)
    }

    /// Cancels all pending overlapped operations on the handle. Reads and
    /// writes waiting in the kernel complete with `ERROR_OPERATION_ABORTED`
    /// (mapped to [`ReadOutcome::Closed`]). Must be called before the handle
    /// is closed so no operation outlives the `OVERLAPPED` structures.
    pub fn cancel_io(&self) {
        // SAFETY: the handle belongs to this instance; `null` cancels every
        // pending operation on it. CancelIoEx is safe to call concurrently
        // with in-flight operations; that is its documented purpose.
        unsafe { CancelIoEx(self.handle, std::ptr::null_mut()) };
    }

    /// Overlapped read of exactly one message-mode frame; blocks the calling
    /// thread until the frame arrives or the operation fails/cancels.
    pub fn read_frame(&self) -> ReadOutcome {
        if self.is_closed() {
            return ReadOutcome::Closed;
        }
        let mut buffer = self.buffer.acquire();
        let mut read: u32 = 0;
        // Each overlapped operation on this handle needs its own OVERLAPPED and
        // its own event object: with hEvent = NULL the completions of a
        // concurrent read and write interfere — a write can spuriously complete
        // the pending read with 0 bytes. MSDN "Synchronous and Overlapped Pipe
        // I/O" requires a separate OVERLAPPED with its own event per operation.
        // SAFETY: unnamed auto-reset event, default security; owned here and
        // closed on every exit path below.
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if event.is_null() {
            return ReadOutcome::Error(IpcError::new(
                ErrorCode::Internal,
                "cannot create read event",
            ));
        }
        let mut overlapped = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        // SAFETY: `handle` is owned by this struct, the buffer is valid for
        // MAX_FRAME_BYTES bytes, `read` is a valid out-param, and `overlapped`
        // (with `event`) is a live stack value for the duration of the wait.
        let ok = unsafe {
            ReadFile(
                self.handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                &mut overlapped,
            )
        };
        let immediate_error = if ok == FALSE { map_last_error() } else { 0 };
        let transferred = if ok == FALSE {
            if immediate_error != ERROR_IO_PENDING {
                unsafe { CloseHandle(event) };
                return classify_pipe_error(immediate_error);
            }
            // SAFETY: `event` is a live handle; the wait ends when the read
            // completes or cancel_io aborts it (which signals the event).
            unsafe { WaitForSingleObject(event, u32::MAX) };
            let mut completed: u32 = 0;
            // SAFETY: `overlapped` is the same live value passed to ReadFile;
            // the event has signaled, so bWait=0 just retrieves the result.
            let done = unsafe { GetOverlappedResult(self.handle, &overlapped, &mut completed, 0) };
            unsafe { CloseHandle(event) };
            if done == FALSE {
                return classify_pipe_error(map_last_error());
            }
            completed
        } else {
            unsafe { CloseHandle(event) };
            read
        };
        // Extract exactly the bytes read; the reusable buffer stays at full
        // size for the next read (truncating it would shrink every later read).
        ReadOutcome::Frame(buffer[..transferred as usize].to_vec())
    }

    /// Overlapped write of one frame; blocks the calling thread until the
    /// frame is fully buffered by the pipe or the operation fails/cancels.
    /// Callers must serialize writes themselves.
    pub fn write_frame(&self, bytes: &[u8]) -> Result<(), IpcError> {
        if self.is_closed() {
            return Err(IpcError::new(ErrorCode::Io, "pipe closed"));
        }
        // Dedicated event for this operation; see ServerPipe::read_frame for why
        // concurrent operations on one handle need their own event.
        // SAFETY: unnamed auto-reset event, default security; owned here and
        // closed on every exit path below.
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(IpcError::new(
                ErrorCode::Internal,
                "cannot create write event",
            ));
        }
        let mut written: u32 = 0;
        let mut overlapped = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        // SAFETY: `handle` is owned by this struct, `bytes` outlives the call,
        // and `overlapped` (with `event`) is a live stack value for the wait.
        let ok = unsafe {
            WriteFile(
                self.handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                &mut overlapped,
            )
        };
        if ok == FALSE {
            let error = map_last_error();
            if error != ERROR_IO_PENDING {
                unsafe { CloseHandle(event) };
                return Err(classify_pipe_error(error).into_io_error());
            }
            // The write is pending in the kernel; mark it so session teardown
            // can tell a stuck write (full pipe buffer) from a starved writer.
            self.write_busy.store(true, Ordering::Relaxed);
            // SAFETY: `event` is a live handle; the wait ends when the write
            // completes or cancel_io aborts it (which signals the event).
            unsafe { WaitForSingleObject(event, u32::MAX) };
            let mut completed: u32 = 0;
            // SAFETY: `overlapped` is the same live value passed to WriteFile.
            let done = unsafe { GetOverlappedResult(self.handle, &overlapped, &mut completed, 0) };
            // The operation resolved (completed or cancelled); clear the flag
            // before any exit below so teardown never sees a stale busy state.
            self.write_busy.store(false, Ordering::Relaxed);
            unsafe { CloseHandle(event) };
            if done == FALSE {
                return Err(classify_pipe_error(map_last_error()).into_io_error());
            }
        } else {
            unsafe { CloseHandle(event) };
        }
        Ok(())
    }

    /// Keeps the pipe instance alive until the client disconnects or
    /// `timeout` expires.
    ///
    /// After the session's final frames are written, the client may not have
    /// read them yet: it can be descheduled between sending its request and
    /// issuing its read, and closing the pipe instance discards the buffered
    /// frames (named-pipe semantics). The session therefore waits here before
    /// the handle is dropped. The wait is a bounded overlapped read: frames
    /// the client still sends are drained and ignored, and the wait ends as
    /// soon as the client closes its handle (the read completes with an
    /// error). The cooperative `closed` flag is deliberately not consulted:
    /// the writer sets it on exit, and this wait exists precisely to keep the
    /// handle readable for the client's final reads.
    pub fn wait_for_disconnect(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                return;
            }
            // One bounded overlapped read; the buffer stays locked for the
            // whole operation because the kernel reads into it until it
            // completes. A frame only proves the client is alive, so the loop
            // continues until the deadline; any error outcome ends the wait.
            let mut buffer = self.buffer.acquire();
            let mut read: u32 = 0;
            // SAFETY: unnamed auto-reset event, default security; owned here
            // and closed on every exit path below.
            let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
            if event.is_null() {
                // Cannot observe the client; end the session rather than spin.
                return;
            }
            let mut overlapped = OVERLAPPED {
                hEvent: event,
                ..Default::default()
            };
            // SAFETY: `handle` is owned by this struct, the buffer is valid
            // for MAX_FRAME_BYTES bytes, `read` is a valid out-param, and
            // `overlapped` is a live stack value for the duration of the wait.
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    &mut read,
                    &mut overlapped,
                )
            };
            if ok == FALSE {
                let error = map_last_error();
                if error != ERROR_IO_PENDING {
                    // Immediate failure: the client is gone or the pipe broke.
                    unsafe { CloseHandle(event) };
                    return;
                }
                // Wait in slices until the deadline so a pending read cannot
                // outlive the OVERLAPPED storage on the stack.
                let mut completed = false;
                while Instant::now() < deadline {
                    let slice = deadline
                        .saturating_duration_since(Instant::now())
                        .min(DISCONNECT_WAIT_SLICE);
                    // SAFETY: `event` is a live handle; the wait ends when the
                    // read completes or is cancelled below.
                    let wait = unsafe { WaitForSingleObject(event, slice.as_millis() as u32) };
                    if wait != WAIT_TIMEOUT {
                        completed = wait == WAIT_OBJECT_0;
                        break;
                    }
                }
                if !completed {
                    // Deadline reached with the read pending: cancel it and
                    // reap the cancellation signal, so no operation outlives
                    // `overlapped` when this method returns.
                    unsafe { CancelIoEx(self.handle, std::ptr::null_mut()) };
                    // SAFETY: bounded reap of the cancellation; the kernel
                    // signals the event of an aborted operation.
                    let _ =
                        unsafe { WaitForSingleObject(event, DISCONNECT_REAP.as_millis() as u32) };
                }
                let mut done: u32 = 0;
                // SAFETY: `overlapped` is the same live value passed to
                // ReadFile; the event has been signalled by completion or by
                // the cancellation above.
                let result = unsafe { GetOverlappedResult(self.handle, &overlapped, &mut done, 0) };
                unsafe { CloseHandle(event) };
                if result == FALSE {
                    // The read failed or was reaped at the deadline; either
                    // way the wait is over.
                    return;
                }
                // A frame arrived after the session ended: drain it and keep
                // waiting for the disconnect until the deadline.
                continue;
            }
            // The read completed synchronously with data: drain the frame and
            // keep waiting for the disconnect until the deadline.
        }
    }
}

impl Drop for ServerPipe {
    fn drop(&mut self) {
        // SAFETY: the handle belongs to this instance. CancelIoEx first so no
        // overlapped operation outlives its OVERLAPPED storage (which lives on
        // the stack of the threads that issued the operations); those threads
        // are joined before the last Arc reference is dropped. DisconnectNamedPipe
        // before CloseHandle is the documented reset order.
        unsafe {
            CancelIoEx(self.handle, std::ptr::null_mut());
            DisconnectNamedPipe(self.handle);
            CloseHandle(self.handle);
        }
    }
}

// SAFETY: the handle is created and owned by this `ServerPipe` and closed
// exactly once in `Drop`, which runs on the thread that drops the last `Arc`
// reference (the accept thread, after the session thread joined). The reader
// and writer threads use it concurrently through `Arc`: the handle was created
// with FILE_FLAG_OVERLAPPED, so concurrent overlapped reads and writes do not
// serialize against each other (each thread owns its stack-local OVERLAPPED
// and waits for it synchronously); the read buffer is behind a `Mutex` and
// `closed` is an `AtomicBool`, so shared `&ServerPipe` access is sound.
unsafe impl Send for ServerPipe {}
unsafe impl Sync for ServerPipe {}

/// Creates a server pipe instance (message mode, duplex) with an SDDL DACL.
/// `max_instances` bounds simultaneous instances for the pipe name; the
/// accept threads recreate instances as sessions end.
pub fn create_server_pipe(
    name: &str,
    sddl: &str,
    max_instances: u32,
) -> Result<ServerPipe, IpcError> {
    let wide = to_wide(name);
    let sddl_wide = to_wide(sddl);
    let mut security_descriptor = std::ptr::null_mut();
    let mut descriptor_size = 0u32;
    // SAFETY: both wide strings outlive the call; the API allocates the
    // descriptor on the local heap and it is freed with LocalFree below.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1, // SECURITY_DESCRIPTOR_REVISION
            &mut security_descriptor,
            &mut descriptor_size,
        )
    };
    if converted == FALSE {
        return Err(IpcError::new(
            ErrorCode::Internal,
            "cannot build pipe security descriptor",
        ));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security_descriptor,
        bInheritHandle: FALSE,
    };
    // SAFETY: `wide` and `attributes` outlive the call; the returned handle
    // is owned by the ServerPipe below or INVALID_HANDLE_VALUE on failure.
    // FILE_FLAG_OVERLAPPED is required for the concurrent reader/writer model
    // (see ServerPipe docs); ConnectNamedPipe on such a handle is therefore
    // asynchronous and accept_connection accounts for that.
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            max_instances,
            64 * 1024,
            64 * 1024,
            0,
            &attributes,
        )
    };
    // SAFETY: the descriptor was allocated by the convert call above and is
    // no longer referenced by the kernel after CreateNamedPipeW returned.
    unsafe { free_local(security_descriptor) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(IpcError::new(
            ErrorCode::Internal,
            "cannot create pipe instance",
        ));
    }
    Ok(ServerPipe {
        handle,
        closed: AtomicBool::new(false),
        write_busy: AtomicBool::new(false),
        buffer: ReadBuffer(Mutex::new(Vec::new())),
    })
}

/// Poll interval (ms) while waiting for a client to connect; keeps shutdown
/// latency bounded without a dedicated wake-up mechanism for ConnectNamedPipe.
const ACCEPT_POLL_MS: u32 = 250;

/// Blocks until a client connects. Returns `PermissionDenied` when the DACL
/// rejected the caller (the OS enforces the ACL, contract §4). The pipe handle
/// was created with FILE_FLAG_OVERLAPPED, so ConnectNamedPipe is asynchronous:
/// an auto-reset event signals the connection, and the wait polls so a
/// shutdown signal ends the wait within ACCEPT_POLL_MS.
pub fn accept_connection(pipe: &ServerPipe, shutdown: &AtomicBool) -> Result<(), IpcError> {
    // SAFETY: an unnamed auto-reset event with default security; the handle is
    // owned here and closed on every exit path below.
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(IpcError::new(
            ErrorCode::Internal,
            "cannot create connect event",
        ));
    }
    let mut overlapped = OVERLAPPED {
        hEvent: event,
        ..Default::default()
    };
    // SAFETY: `pipe.handle` is a live listening instance; `overlapped` is a
    // live stack value and the event stays valid until the wait completes.
    let connected = unsafe { ConnectNamedPipe(pipe.handle, &mut overlapped) };
    if connected == FALSE {
        let error = map_last_error();
        if error == ERROR_PIPE_CONNECTED {
            // A client connected between instance creation and this call.
            unsafe { CloseHandle(event) };
            return Ok(());
        }
        if error != ERROR_IO_PENDING {
            unsafe { CloseHandle(event) };
            if error == ERROR_ACCESS_DENIED {
                return Err(IpcError::new(
                    ErrorCode::PermissionDenied,
                    "pipe connection denied",
                ));
            }
            return Err(IpcError::new(ErrorCode::Io, "pipe connect failed"));
        }
        // Wait for the connection, polling for shutdown.
        loop {
            if shutdown.load(Ordering::Relaxed) || pipe.is_closed() {
                unsafe {
                    CancelIoEx(pipe.handle, std::ptr::null_mut());
                    CloseHandle(event);
                }
                return Err(IpcError::new(ErrorCode::Io, "server shutting down"));
            }
            // SAFETY: `event` is a live handle created above.
            let wait = unsafe { WaitForSingleObject(event, ACCEPT_POLL_MS) };
            match wait {
                WAIT_OBJECT_0 => {
                    unsafe { CloseHandle(event) };
                    return Ok(());
                }
                windows_sys::Win32::Foundation::WAIT_TIMEOUT => continue,
                // WaitForSingleObject only fails on an invalid handle or a
                // waited-on object that was closed; neither can happen to this
                // function's own event. Fail-closed: cancel the pending connect
                // and surface a typed Io error rather than spin.
                _ => {
                    unsafe {
                        CancelIoEx(pipe.handle, std::ptr::null_mut());
                        CloseHandle(event);
                    }
                    return Err(IpcError::new(ErrorCode::Io, "pipe connect wait failed"));
                }
            }
        }
    }
    // Connected synchronously (should not happen with FILE_FLAG_OVERLAPPED,
    // but treat any non-pending success as connected).
    unsafe { CloseHandle(event) };
    Ok(())
}

/// A connected client pipe. Writes must be serialized by the caller (the
/// library client does so internally).
pub struct ClientPipe {
    handle: HANDLE,
    closed: AtomicBool,
    buffer: ReadBuffer,
}

impl ClientPipe {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn request_close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    /// Blocking read of exactly one message-mode frame.
    pub fn read_frame(&self) -> ReadOutcome {
        if self.is_closed() {
            return ReadOutcome::Closed;
        }
        let mut buffer = self.buffer.acquire();
        let mut read: u32 = 0;
        // SAFETY: same invariants as ServerPipe::read_frame, but the client
        // handle is blocking (no FILE_FLAG_OVERLAPPED) and single-threaded,
        // so a null OVERLAPPED keeps the call synchronous.
        let ok = unsafe {
            ReadFile(
                self.handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == FALSE {
            return classify_pipe_error(map_last_error());
        }
        // Keep the reusable buffer at full size; slice out only what was read.
        ReadOutcome::Frame(buffer[..read as usize].to_vec())
    }

    /// Blocking write of one frame.
    pub fn write_frame(&self, bytes: &[u8]) -> Result<(), IpcError> {
        if self.is_closed() {
            return Err(IpcError::new(ErrorCode::Io, "client pipe closed"));
        }
        let mut written: u32 = 0;
        // SAFETY: same invariants as ServerPipe::write_frame.
        let ok = unsafe {
            WriteFile(
                self.handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == FALSE {
            return Err(IpcError::new(ErrorCode::Io, "client pipe write failed"));
        }
        Ok(())
    }
}

impl Drop for ClientPipe {
    fn drop(&mut self) {
        // SAFETY: the handle belongs to this instance; closing it releases
        // the pipe connection and unblocks the server's pending read.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

// NOTE: `ClientPipe` is intentionally NOT `Send`/`Sync`. The v1 skeleton
// client is single-threaded and owns the handle directly, so it never crosses
// a thread boundary; keeping it non-Send documents that invariant and avoids
// an unjustified `unsafe impl`. A future async client would reintroduce
// sharing deliberately.

/// Creates a client pipe instance and connects to the named endpoint.
pub fn connect_client(name: &str) -> Result<ClientPipe, IpcError> {
    let wide = to_wide(name);
    // SAFETY: `wide` outlives the call; OPEN_EXISTING with a null template is
    // the documented client-side creation pattern.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return match map_last_error() {
            ERROR_ACCESS_DENIED => Err(IpcError::new(
                ErrorCode::PermissionDenied,
                "pipe access denied by security descriptor",
            )),
            ERROR_FILE_NOT_FOUND => Err(IpcError::new(
                ErrorCode::NotFound,
                "pipe endpoint is not available",
            )),
            ERROR_PIPE_BUSY => Err(IpcError::new(
                ErrorCode::RateLimited,
                "pipe is busy; retry later",
            )),
            _ => Err(IpcError::new(ErrorCode::Io, "cannot connect to pipe")),
        };
    }
    // Message-mode wait semantics; the server creates the pipe message-mode,
    // this makes the client handle explicit about it. windows-sys declares the
    // mode parameter as input-only (`*const`), so no mutation is expected.
    let mode: u32 = PIPE_READMODE_MESSAGE | PIPE_WAIT;
    // SAFETY: the handle is valid here; SetNamedPipeHandleState mutates the
    // handle's mode, documented for client-side handles.
    let mode_set = unsafe {
        SetNamedPipeHandleState(handle, &mode, std::ptr::null_mut(), std::ptr::null_mut())
    };
    if mode_set == FALSE {
        // Fail-closed: a client left in byte mode would silently break message
        // framing (contract: one frame per read/write), so the handle is
        // closed and the failure surfaced as a typed error instead.
        let error = map_last_error();
        // SAFETY: the handle was created by this function and is not used
        // afterwards on this path.
        unsafe { CloseHandle(handle) };
        return Err(IpcError::new(
            if error == ERROR_ACCESS_DENIED {
                ErrorCode::PermissionDenied
            } else {
                ErrorCode::Io
            },
            "cannot set pipe message mode",
        ));
    }
    Ok(ClientPipe {
        handle,
        closed: AtomicBool::new(false),
        buffer: ReadBuffer(Mutex::new(Vec::new())),
    })
}

/// Reads the SID string of the given token handle (TokenUser → SID string).
fn token_user_sid(token: HANDLE) -> Option<String> {
    let mut size = 0u32;
    // SAFETY: first call discovers the buffer size. The return value is
    // deliberately not inspected: on failure (including a non-INSUFFICIENT_BUFFER
    // error) `size` stays 0 or is undefined, and any such outcome maps to
    // `None` below — callers treat `None` as deny/omit, i.e. fail-closed.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
    }
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `buffer` is sized from the API-reported length; the API writes
    // a fully initialized TOKEN_USER into it on success.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if ok == FALSE {
        return None;
    }
    let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut sid_string: *mut u16 = std::ptr::null_mut();
    // SAFETY: `token_user.User.Sid` points to a valid kernel SID for the
    // token's lifetime; the API allocates the string with LocalAlloc.
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_string) } == FALSE {
        return None;
    }
    // SAFETY: `sid_string` is the local-heap allocation described above.
    Some(unsafe { take_wide_string(sid_string) })
}

/// SID string of the active console-session user, if any (contract §4).
/// Returns `None` when no console session exists (headless behavior).
pub fn console_user_sid() -> Option<String> {
    // SAFETY: WTS functions are thread-safe; the returned token handle is
    // closed below regardless of outcome.
    unsafe {
        let session = WTSGetActiveConsoleSessionId();
        if session == u32::MAX {
            return None;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut token) == FALSE {
            return None;
        }
        let result = token_user_sid(token);
        CloseHandle(token);
        result
    }
}

/// SID string of the current process token user. Used by tests to build a
/// DACL that always contains the test runner, independent of console state.
pub fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the call;
    // OpenProcessToken allocates a query handle closed below.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == FALSE {
            return None;
        }
        let result = token_user_sid(token);
        CloseHandle(token);
        result
    }
}

/// Default DACL for endpoint A (contract §4): SYSTEM + Administrators +
/// console-session user. Headless (no console session): SYSTEM +
/// Administrators only.
pub fn default_api_dacl_sddl() -> String {
    let mut sddl = String::from("D:(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = console_user_sid() {
        sddl.push_str("(A;;GA;;;");
        sddl.push_str(&sid);
        sddl.push(')');
    }
    sddl
}

/// Builds a test DACL that additionally grants the current process user, so
/// loopback tests are deterministic in interactive and headless environments.
pub fn test_api_dacl_sddl() -> String {
    let mut sddl = default_api_dacl_sddl();
    if let Some(sid) = current_user_sid() {
        sddl.push_str("(A;;GA;;;");
        sddl.push_str(&sid);
        sddl.push(')');
    }
    sddl
}

/// Converts a SID to its string representation (comparison without IsEqualSid,
/// which windows-sys 0.101 does not expose).
///
/// # Safety
/// `sid` must be a valid kernel SID pointer.
unsafe fn sid_to_string(sid: *mut std::ffi::c_void) -> Option<String> {
    let mut string_sid: *mut u16 = std::ptr::null_mut();
    // SAFETY: the caller guarantees a valid SID; the API allocates the string
    // with LocalAlloc, freed by take_wide_string.
    if unsafe { ConvertSidToStringSidW(sid, &mut string_sid) } == FALSE {
        return None;
    }
    // SAFETY: `string_sid` is the local-heap allocation described above.
    Some(unsafe { take_wide_string(string_sid) })
}

/// Verifies that the client behind a connected pipe is an elevated member of
/// Administrators (contract §1: admin authorization by identity, fail-closed).
///
/// # Safety
/// `handle` must be a connected named-pipe handle. The function impersonates
/// the client on the calling thread, inspects its token, and always reverts
/// before returning; any failure yields `false` (fail-closed).
pub unsafe fn verify_admin_client(handle: HANDLE) -> bool {
    // SAFETY: ImpersonateNamedPipeClient on a connected pipe handle is
    // documented; RevertToSelf below always runs on the success path, and on
    // failure paths the thread keeps its own identity (fail-closed).
    unsafe {
        if ImpersonateNamedPipeClient(handle) == FALSE {
            return false;
        }
        let verified = verify_admin_thread();
        if RevertToSelf() == FALSE {
            return false;
        }
        verified
    }
}

fn verify_admin_thread() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentThread is a pseudo-handle; OpenThreadToken allocates
    // a handle closed below. AsSelf=FALSE because we just impersonated.
    unsafe {
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &mut token) == FALSE {
            return false;
        }
        let result = has_administrators_group(token) && has_high_integrity(token);
        CloseHandle(token);
        result
    }
}

fn has_administrators_group(token: HANDLE) -> bool {
    let mut size = 0u32;
    // SAFETY: size-discovery call; see token_user_sid for the pattern — any
    // failure leaves `size` 0/undefined and maps to `false` (deny), which is
    // fail-closed because callers of this check reject on `false`.
    unsafe {
        GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut size);
    }
    if size == 0 {
        return false;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: buffer sized from the API-reported length.
    if unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == FALSE
    {
        return false;
    }
    // SAFETY: the API guarantees a fully initialized TOKEN_GROUPS; `Groups`
    // is a flexible array with exactly `GroupCount` valid entries.
    let groups = unsafe { &*(buffer.as_ptr() as *const TOKEN_GROUPS) };
    let entries =
        unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize) };
    for entry in entries {
        // SAFETY: each entry's Sid is a valid kernel SID per the API.
        if let Some(sid) = unsafe { sid_to_string(entry.Sid) }
            && sid == SID_ADMINISTRATORS
        {
            return true;
        }
    }
    false
}

fn has_high_integrity(token: HANDLE) -> bool {
    let mut size = 0u32;
    // SAFETY: size-discovery call; see token_user_sid for the pattern — any
    // failure maps to `false` (deny), which is fail-closed.
    unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            std::ptr::null_mut(),
            0,
            &mut size,
        );
    }
    if size == 0 {
        return false;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: buffer sized from the API-reported length.
    if unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == FALSE
    {
        return false;
    }
    // SAFETY: the API guarantees a fully initialized TOKEN_MANDATORY_LABEL.
    let label = unsafe { &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    // SAFETY: label.Label.Sid is the token's integrity SID per the API.
    matches!(
        unsafe { sid_to_string(label.Label.Sid) },
        Some(sid) if sid == SID_HIGH_INTEGRITY
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn classify_pipe_error_maps_every_arm() {
        // D-54: the pure Win32-code mapping — every arm pinned without any
        // Win32 involvement (the end-to-end paths are in tests/).
        assert!(matches!(classify_pipe_error(0), ReadOutcome::Closed));
        assert!(matches!(
            classify_pipe_error(ERROR_OPERATION_ABORTED),
            ReadOutcome::Closed
        ));
        assert!(matches!(
            classify_pipe_error(ERROR_BROKEN_PIPE),
            ReadOutcome::Disconnected
        ));
        assert!(matches!(
            classify_pipe_error(ERROR_NO_DATA),
            ReadOutcome::Disconnected
        ));
        // D-54 probe finding: a server-side disconnect observed by a client
        // read surfaces as 233, which must classify as Disconnected too.
        assert!(matches!(
            classify_pipe_error(ERROR_PIPE_NOT_CONNECTED),
            ReadOutcome::Disconnected
        ));
        match classify_pipe_error(ERROR_ACCESS_DENIED) {
            ReadOutcome::Error(error) => {
                assert_eq!(error.code, ErrorCode::PermissionDenied);
            }
            other => panic!("unexpected {other:?}"),
        }
        match classify_pipe_error(ERROR_MORE_DATA) {
            ReadOutcome::Error(error) => {
                assert_eq!(error.code, ErrorCode::Protocol);
                assert_eq!(error.message, "frame exceeds the maximum size");
            }
            other => panic!("unexpected {other:?}"),
        }
        // An unknown code falls back to the typed Io error.
        match classify_pipe_error(1234) {
            ReadOutcome::Error(error) => assert_eq!(error.code, ErrorCode::Io),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn into_io_error_maps_every_arm() {
        // D-54: the write-side error conversion covers all four variants —
        // Error passes through untouched, the rest map to typed Io errors.
        let timeout = IpcError::new(ErrorCode::Timeout, "t");
        let mapped = ReadOutcome::Error(timeout.clone()).into_io_error();
        assert_eq!(mapped.code, ErrorCode::Timeout);
        assert_eq!(mapped.message, "t");
        let mapped = ReadOutcome::Disconnected.into_io_error();
        assert_eq!(mapped.code, ErrorCode::Io);
        assert_eq!(mapped.message, "pipe disconnected");
        let mapped = ReadOutcome::Closed.into_io_error();
        assert_eq!(mapped.code, ErrorCode::Io);
        assert_eq!(mapped.message, "pipe closed");
        let mapped = ReadOutcome::Frame(vec![1, 2]).into_io_error();
        assert_eq!(mapped.code, ErrorCode::Io);
        assert_eq!(mapped.message, "unexpected pipe state");
    }

    #[test]
    fn read_buffer_recovers_from_a_poisoned_lock() {
        // D-54: the panic-under-lock recovery arm — a thread that panicked
        // while holding the buffer lock must not wedge subsequent reads.
        let buffer = Arc::new(ReadBuffer(Mutex::new(Vec::new())));
        let join_result = {
            let buffer = Arc::clone(&buffer);
            std::thread::spawn(move || {
                let mut guard = buffer.0.lock().expect("lock");
                guard.resize(16, 7);
                panic!("poison under lock");
            })
            .join()
        };
        assert!(join_result.is_err(), "thread must panic under the lock");
        // The recovery arm hands out the poisoned buffer at full size.
        let guard = buffer.acquire();
        assert_eq!(guard.len(), MAX_FRAME_BYTES);
    }

    #[test]
    fn token_helpers_reject_a_foreign_handle_type() {
        // D-54: GetTokenInformation validates the handle type before any
        // dereference — an event handle must map to the deny outcomes
        // (None/false), never a panic or a wrong verdict.
        // SAFETY: unnamed auto-reset event with default security; owned here
        // and closed below.
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        assert!(!event.is_null());
        assert!(token_user_sid(event).is_none());
        assert!(!has_administrators_group(event));
        assert!(!has_high_integrity(event));
        // SAFETY: the event handle is owned here.
        unsafe { CloseHandle(event) };
    }

    #[test]
    fn verify_admin_thread_without_impersonation_denies() {
        // D-54: OpenThreadToken(AsSelf=FALSE) without a prior impersonation
        // fails (ERROR_NO_TOKEN) — the deny arm must not panic.
        assert!(!verify_admin_thread());
    }

    #[test]
    fn own_process_token_inspection_is_total() {
        // D-54: the full inspection bodies run against the test runner's own
        // token. The verdicts are environment-dependent (admin group,
        // integrity level), so the invariants pinned are totality (no
        // panic) and repeatability (pure inspection of the same token).
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess is a pseudo-handle valid for the call;
        // OpenProcessToken allocates a query handle closed below.
        unsafe {
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
                FALSE
            );
        }
        let admins = has_administrators_group(token);
        let high = has_high_integrity(token);
        // SAFETY: the token handle is owned here.
        unsafe { CloseHandle(token) };
        // Re-running the inspection on a fresh handle must agree.
        let mut token2: HANDLE = std::ptr::null_mut();
        // SAFETY: same pattern as above.
        unsafe {
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token2),
                FALSE
            );
        }
        assert_eq!(admins, has_administrators_group(token2));
        assert_eq!(high, has_high_integrity(token2));
        // SAFETY: the token handle is owned here.
        unsafe { CloseHandle(token2) };
        // The process token always exposes a user SID on Windows.
        assert!(current_user_sid().is_some());
    }
}
