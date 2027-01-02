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

#![allow(unsafe_code)] // M-06: boundary-модуль — SAFETY на каждый сайт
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

/// AUD-T6-02: предел попыток при коллизии уникального временного
/// имени. Остаток временного файла (например, повторный PID после
/// аварии) — случайность: запись повторяется СВЕЖИМ именем, а не
/// отказывает и не трогает чужой файл. Предел — внутренняя
/// техническая величина (D-26), не параметр контракта.
const TEMP_COLLISION_RETRIES: usize = 8;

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

/// AUD-T6-02: запись через временное имя с повтором при коллизии.
/// `create_new`-коллизия означает, что имя ЗАНЯТО чужим остатком —
/// чужой файл никогда не удаляется и не перезаписывается; луп
/// повторяется свежим именем (ограниченный предел).
fn write_via_temp_retrying(
    path: &Path,
    bytes: &[u8],
    mut next_temp: impl FnMut() -> std::path::PathBuf,
) -> io::Result<()> {
    let mut last_error = None;
    for _ in 0..TEMP_COLLISION_RETRIES {
        let tmp = next_temp();
        match write_via_temp(path, &tmp, bytes) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
                continue;
            }
            outcome => return outcome,
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("temporary name collision")))
}

/// Writes `bytes` through the given temporary name. The ownership
/// discipline (AUD-T6-02): on failure the temporary file is removed ONLY
/// when this call created it — a foreign leftover (`create_new`
/// collision) is NEVER touched; the original `path` is left untouched on
/// any failure (the atomic-replacement guarantee, SYS-03).
fn write_via_temp(path: &Path, tmp: &Path, bytes: &[u8]) -> io::Result<()> {
    // create_new never clobbers an unrelated file at the temporary name;
    // a collision means the name is SOMEONE ELSE'S — the caller retries
    // with a fresh name instead of removing the foreign file.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)?;
    match file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| replace_file(tmp, path))
    {
        Ok(()) => Ok(()),
        Err(error) => {
            // The file IS ours (create_new succeeded) — cleanup.
            let _ = fs::remove_file(tmp);
            Err(error)
        }
    }
}

/// Writes `bytes` to `path` atomically: a uniquely named temporary file in
/// the same directory is written, flushed to disk (`sync_all`), and moved
/// over `path`. Readers see either the old or the new file, never a partial
/// write. On any failure the temporary file (when this call created it) is
/// removed and the original `path` is left untouched. AUD-T6-02: a
/// collision at the temporary name (a foreign leftover) never touches the
/// foreign file — bounded retry with a fresh name.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_via_temp_retrying(path, bytes, || temp_sibling(path))
}

/// AUD-T6-02: копия через временное имя с повтором при коллизии
/// (дисциплина [`write_via_temp_retrying`]).
fn copy_via_temp_retrying(
    src: &Path,
    dst: &Path,
    mut next_temp: impl FnMut() -> std::path::PathBuf,
) -> io::Result<()> {
    let mut last_error = None;
    for _ in 0..TEMP_COLLISION_RETRIES {
        let tmp = next_temp();
        match copy_via_temp(src, &tmp, dst) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
                continue;
            }
            outcome => return outcome,
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("temporary name collision")))
}

/// Copies `src` to `dst` through the given temporary name. AUD-T6-02:
/// the old `fs::copy(src, tmp)` OVERWROTE a leftover at the temporary
/// name silently — a foreign file destroyed without error; now
/// `create_new` goes first: a collision is someone else's file (never
/// touched, the caller retries with a fresh name); the copy rides our
/// own handle. The same atomic sequence as [`write_via_temp`]; `dst`'s
/// parent directory must exist.
fn copy_via_temp(src: &Path, tmp: &Path, dst: &Path) -> io::Result<()> {
    let mut source = fs::File::open(src)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)?;
    match std::io::copy(&mut source, &mut file)
        .and_then(|_| file.sync_all())
        .and_then(|_| replace_file(tmp, dst))
    {
        Ok(()) => Ok(()),
        Err(error) => {
            // The file IS ours (create_new succeeded) — cleanup.
            let _ = fs::remove_file(tmp);
            Err(error)
        }
    }
}

/// Copies `src` to `dst` atomically using the same temporary-file-and-move
/// sequence as [`write_file_atomic`]. `dst`'s parent directory must exist.
/// AUD-T6-02: a collision at the temporary name never overwrites the
/// foreign file — bounded retry with a fresh name.
pub fn copy_file_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    copy_via_temp_retrying(src, dst, || temp_sibling(dst))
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

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Уникальный временный каталог для тестов платформы (очистка — Drop).
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "aeris-store-test-{}-{}-{}",
                std::process::id(),
                tag,
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("temp dir created");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Генератор имён: по перечню, с честным паником при исчерпании
    /// (дисциплина повторов не должна «съедать» попытки молча).
    fn scripted(mut names: Vec<std::path::PathBuf>) -> impl FnMut() -> std::path::PathBuf {
        move || {
            if names.is_empty() {
                panic!("generator exhausted — retry discipline broken");
            }
            names.remove(0)
        }
    }

    #[test]
    fn write_via_temp_collision_is_an_honest_already_exists() {
        // AUD-T6-02 (сценарий находки): временное имя занято чужим
        // остатком — `create_new` отказывает честно; чужой файл НЕ
        // удалён и НЕ перезаписан; оригинал сохранён.
        let dir = TempDir::new("write-direct");
        let target = dir.0.join("target.yaml");
        fs::write(&target, b"original").unwrap();
        let tmp = dir.0.join("target.yaml.tmp-999999-0");
        fs::write(&tmp, b"foreign leftover").unwrap();
        let error = write_via_temp(&target, &tmp, b"new bytes").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&tmp).unwrap(), b"foreign leftover");
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn write_collision_retries_with_a_fresh_name() {
        // AUD-T6-02: занятость первого имени — случайность; повтор
        // свежим именем УСПЕШЕН; чужой файл не тронут.
        let dir = TempDir::new("write-retry");
        let target = dir.0.join("target.yaml");
        fs::write(&target, b"original").unwrap();
        let foreign = dir.0.join("target.yaml.tmp-999999-0");
        fs::write(&foreign, b"foreign leftover").unwrap();
        let fresh = dir.0.join("target.yaml.tmp-999999-1");
        let result = write_via_temp_retrying(
            &target,
            b"new bytes",
            scripted(vec![foreign.clone(), fresh.clone()]),
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(fs::read(&target).unwrap(), b"new bytes");
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign leftover");
        assert!(!fresh.exists(), "временный файл перемещён поверх цели");
    }

    #[test]
    fn write_collision_exhausts_the_retry_bound_honestly() {
        // AUD-T6-02: все имена заняты — ограниченный повтор, честная
        // ошибка; чужие файлы не тронуты; оригинал сохранён.
        let dir = TempDir::new("write-exhaust");
        let target = dir.0.join("target.yaml");
        fs::write(&target, b"original").unwrap();
        let foreign = dir.0.join("target.yaml.tmp-999999-0");
        fs::write(&foreign, b"foreign leftover").unwrap();
        let occupied = foreign.clone();
        let result = write_via_temp_retrying(&target, b"new bytes", move || occupied.clone());
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign leftover");
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn write_via_temp_success_replaces_and_cleans_up() {
        // Регрессия гарантии: успех — цель заменена, временного файла
        // нет (перемещение — атомарная замена).
        let dir = TempDir::new("write-success");
        let target = dir.0.join("target.yaml");
        fs::write(&target, b"original").unwrap();
        let tmp = dir.0.join("target.yaml.tmp-999999-0");
        write_via_temp(&target, &tmp, b"new bytes").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new bytes");
        assert!(!tmp.exists(), "временный файл перемещён (не остался)");
    }

    #[test]
    fn copy_via_temp_collision_is_an_honest_already_exists() {
        // AUD-T6-02 (более острый баг): СТАРЫЙ `fs::copy(src, tmp)`
        // МОЛЧА ПЕРЕЗАПИСЫВАЛ остаток — чужой файл уничтожался без
        // ошибки. Теперь: коллизия → честный отказ, чужой файл цел.
        let dir = TempDir::new("copy-direct");
        let src = dir.0.join("source.yaml");
        fs::write(&src, b"source bytes").unwrap();
        let dst = dir.0.join("dst.yaml");
        fs::write(&dst, b"original").unwrap();
        let tmp = dir.0.join("dst.yaml.tmp-999999-0");
        fs::write(&tmp, b"foreign leftover").unwrap();
        let error = copy_via_temp(&src, &tmp, &dst).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&tmp).unwrap(), b"foreign leftover");
        assert_eq!(fs::read(&dst).unwrap(), b"original");
    }

    #[test]
    fn copy_collision_retries_with_a_fresh_name() {
        // AUD-T6-02: повтор свежим именем успешен; чужой файл цел.
        let dir = TempDir::new("copy-retry");
        let src = dir.0.join("source.yaml");
        fs::write(&src, b"source bytes").unwrap();
        let dst = dir.0.join("dst.yaml");
        fs::write(&dst, b"original").unwrap();
        let foreign = dir.0.join("dst.yaml.tmp-999999-0");
        fs::write(&foreign, b"foreign leftover").unwrap();
        let fresh = dir.0.join("dst.yaml.tmp-999999-1");
        let result = copy_via_temp_retrying(&src, &dst, scripted(vec![foreign.clone(), fresh]));
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(fs::read(&dst).unwrap(), b"source bytes");
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign leftover");
    }

    #[test]
    fn copy_via_temp_success_replaces_and_cleans_up() {
        // Регрессия гарантии копии: успех — цель заменена,
        // временного файла нет.
        let dir = TempDir::new("copy-success");
        let src = dir.0.join("source.yaml");
        fs::write(&src, b"source bytes").unwrap();
        let dst = dir.0.join("dst.yaml");
        fs::write(&dst, b"original").unwrap();
        let tmp = dir.0.join("dst.yaml.tmp-999999-0");
        copy_via_temp(&src, &tmp, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"source bytes");
        assert!(!tmp.exists(), "временный файл перемещён (не остался)");
    }
}
