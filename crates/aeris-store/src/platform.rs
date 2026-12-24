//! Windows persistence primitives (D-28 storage boundary).
//!
//! This module is the FFI boundary for disk persistence: atomic file
//! replacement via `MoveFileExW` and strict ACL application/inspection. It is
//! domain-agnostic: no profile, config, or IPC knowledge lives here.
//!
//! # Safety
//! Raw Win32 calls are local to this module. Each `unsafe` block documents its
//! invariants: wide strings are NUL-terminated UTF-16 buffers that outlive the
//! call, security descriptors and SDDL strings returned by the API are owned
//! here and freed exactly once with `LocalFree`, and OS error codes are mapped
//! to `io::Error` without echoing any input content or path.
//! API signatures follow windows-sys 0.101 (verified against the crate source).

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{FALSE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetFileSecurityW, PROTECTED_DACL_SECURITY_INFORMATION,
    SetFileSecurityW,
};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MoveFileExW};

/// Strict DACL for the Aeris profiles store (D-28): protected (no
/// inheritance), with full access for the object owner (`OW`, S-1-3-4
/// OWNER RIGHTS), SYSTEM (`SY`) and Administrators (`BA`). `FA` is the
/// standard full-access mask for file-system objects (the Windows default
/// directory SDDL convention). No other principal gets access; the OS, not
/// application code, enforces it.
pub const STRICT_PROFILES_DACL_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";

/// Unique temporary file name next to `path` (same directory, so the final
/// rename is a same-volume atomic operation).
fn temp_sibling(path: &Path) -> std::path::PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_owned());
    path.with_file_name(format!(
        "{name}.tmp-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Encodes a path or SDDL string as a NUL-terminated UTF-16 buffer.
fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

/// Replaces `dst` with `src` in one filesystem operation
/// (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`). Both paths must be on
/// the same volume for atomicity; callers construct them that way. On
/// success `src` no longer exists.
pub fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    let from = wide(src.as_os_str());
    let to = wide(dst.as_os_str());
    // SAFETY: MoveFileExW reads the two NUL-terminated wide buffers only for
    // the duration of the call; both outlive the call.
    let moved = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
    if moved == FALSE {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Writes `bytes` to `path` atomically: a uniquely named temporary file in
/// the same directory is written, flushed to disk (`sync_all`), and moved
/// over `path`. Readers see either the old or the new file, never a partial
/// write. On any failure the temporary file is removed and the original
/// `path` is left untouched.
///
/// # Concurrency
///
/// Simultaneous replacements of the same `path` from several threads or
/// processes can transiently fail with `ACCESS_DENIED` (Windows rename/
/// delete-pending contention). Failure is a permitted outcome per the
/// contract above; callers that may write concurrently must serialize
/// writers or retry. The old-or-new invariant for readers holds either
/// way.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = temp_sibling(path);
    let written = (|| -> io::Result<()> {
        // create_new never clobbers an unrelated file at the temporary name.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    match written.and_then(|()| replace_file(&tmp, path)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&tmp);
            Err(error)
        }
    }
}

/// Copies `src` to `dst` atomically using the same temporary-file-and-move
/// sequence as [`write_file_atomic`]. `dst`'s parent directory must exist.
pub fn copy_file_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    let tmp = temp_sibling(dst);
    let copied = (|| -> io::Result<()> {
        fs::copy(src, &tmp)?;
        // FlushFileBuffers requires a handle with write access; a read-only
        // handle would fail with ERROR_ACCESS_DENIED.
        let file = fs::OpenOptions::new().write(true).open(&tmp)?;
        file.sync_all()
    })();
    match copied.and_then(|()| replace_file(&tmp, dst)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&tmp);
            Err(error)
        }
    }
}

/// Applies [`STRICT_PROFILES_DACL_SDDL`] to `path` as a protected DACL,
/// replacing any existing DACL (fail-closed: inheritance is disabled and no
/// ACEs are merged). Fails if the descriptor cannot be built or set; the OS
/// error is not echoed into the returned error.
pub fn apply_strict_dacl(path: &Path) -> io::Result<()> {
    let sddl = wide(OsStr::new(STRICT_PROFILES_DACL_SDDL));
    let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut size = 0u32;
    // SAFETY: the API writes a pointer and a size into locals that outlive
    // the call; the returned descriptor is owned here and freed below.
    let built = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut size,
        )
    };
    if built == FALSE {
        return Err(io::Error::last_os_error());
    }
    let target = wide(path.as_os_str());
    // SAFETY: SetFileSecurityW reads the wide path and the descriptor only
    // for the duration of the call; ownership of the descriptor stays here.
    let applied = unsafe {
        SetFileSecurityW(
            target.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        )
    };
    // SAFETY: the descriptor was allocated by the API above and is valid.
    unsafe { LocalFree(descriptor) };
    if applied == FALSE {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Returns the SDDL string of `path`'s DACL, for verification and tests.
/// Uses the documented two-call buffer protocol of `GetFileSecurityW`.
pub fn describe_dacl(path: &Path) -> io::Result<String> {
    let target = wide(path.as_os_str());
    let mut needed = 0u32;
    // SAFETY: with a null descriptor buffer the API only reports the needed
    // size into `needed`; no memory is written.
    unsafe {
        GetFileSecurityW(
            target.as_ptr(),
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 {
        return Err(io::Error::other("no DACL size reported"));
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: `buffer` has exactly the size the API reported, and the
    // descriptor is written within it.
    let got = unsafe {
        GetFileSecurityW(
            target.as_ptr(),
            DACL_SECURITY_INFORMATION,
            buffer.as_mut_ptr() as *mut std::ffi::c_void,
            needed,
            &mut needed,
        )
    };
    if got == FALSE {
        return Err(io::Error::last_os_error());
    }
    let mut string_len = 0u32;
    let mut pstr: *mut u16 = std::ptr::null_mut();
    // SAFETY: the descriptor points into `buffer`, which outlives the call;
    // the API writes a pointer and a length into locals.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            buffer.as_mut_ptr() as *mut std::ffi::c_void,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut pstr,
            &mut string_len,
        )
    };
    if converted == FALSE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pstr` points to a LocalAlloc-allocated, NUL-terminated UTF-16
    // string; `take_wide_string` copies it and the buffer is freed here.
    let text = unsafe { take_wide_string(pstr) };
    // SAFETY: `pstr` was allocated by ConvertSecurityDescriptor... above.
    unsafe { LocalFree(pstr as *mut std::ffi::c_void) };
    text
}

/// # Safety
/// `ptr` must point to a valid NUL-terminated UTF-16 buffer.
unsafe fn take_wide_string(ptr: *mut u16) -> io::Result<String> {
    // SAFETY: the caller guarantees a NUL-terminated buffer; the scan stops
    // at the first NUL code unit.
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` code units before the NUL are readable.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-16 in SDDL"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_wide_string_rejects_lone_surrogate() {
        // D-54: a lone high surrogate followed by the NUL terminator —
        // the scan stops at the NUL, from_utf16 fails, and the error is
        // the fixed InvalidData mapping that never echoes input content.
        let buffer: Vec<u16> = vec![0xD800, 0x0000];
        let result = unsafe { take_wide_string(buffer.as_ptr() as *mut u16) };
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "invalid UTF-16 in SDDL");
    }

    #[test]
    fn take_wide_string_accepts_valid_utf16() {
        // The happy path of the same helper: a valid NUL-terminated buffer
        // round-trips exactly (guards against an off-by-one in the scan).
        let mut buffer: Vec<u16> = OsStr::new("D:(A;;FA;;;SY)").encode_wide().collect();
        buffer.push(0);
        let text = unsafe { take_wide_string(buffer.as_ptr() as *mut u16) };
        assert_eq!(text.expect("valid UTF-16"), "D:(A;;FA;;;SY)");
    }
}
