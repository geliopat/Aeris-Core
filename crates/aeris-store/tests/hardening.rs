//! Wave-1 hardening tests for the persistence primitives (D-52):
//! error paths, boundary and atypical inputs, concurrency, Unicode/long
//! paths, and DACL on files. Every test works inside a unique temporary
//! directory and removes it afterwards; no real profile data is touched.

#![cfg(windows)]

use aeris_store::{
    apply_strict_dacl, copy_file_atomic, describe_dacl, replace_file, write_file_atomic,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a unique temporary directory and removes it when the guard drops.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "aeris-store-hard-{}-{}-{}",
            std::process::id(),
            tag,
            ROOT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("temp root created");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Counts leftover temporary siblings (`.tmp-` marker from `temp_sibling`).
fn tmp_leftovers(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect()
}

// ---------------------------------------------------------------------------
// Error paths: the operation fails cleanly, nothing leaks, the original
// state is untouched.
// ---------------------------------------------------------------------------

#[test]
fn write_atomic_target_is_directory_fails_without_leftovers() {
    let root = TempRoot::new("dir-target");
    let target = root.path().join("iamadir");
    fs::create_dir(&target).expect("target dir");
    let error = write_file_atomic(&target, b"payload").expect_err("must refuse a directory");
    // The directory itself must survive the failed replacement.
    assert!(target.is_dir());
    assert!(
        tmp_leftovers(root.path()).is_empty(),
        "temporary files leaked: {:?}",
        tmp_leftovers(root.path())
    );
    let _ = error; // the OS error kind is not part of the contract.
}

#[test]
fn write_atomic_missing_parent_fails_without_creating_anything() {
    let root = TempRoot::new("no-parent");
    let missing = root.path().join("absent-dir").join("file.yaml");
    assert!(write_file_atomic(&missing, b"x").is_err());
    // Neither the intermediate directory nor stray temporary files may appear.
    assert!(!root.path().join("absent-dir").exists());
    assert_eq!(fs::read_dir(root.path()).expect("read dir").count(), 0);
}

#[test]
fn copy_atomic_missing_source_leaves_destination_untouched() {
    let root = TempRoot::new("copy-no-src");
    let src = root.path().join("absent.yaml");
    let dst = root.path().join("dst.yaml");
    fs::write(&dst, b"original content").expect("dst write");
    assert!(copy_file_atomic(&src, &dst).is_err());
    assert_eq!(fs::read(&dst).expect("read dst"), b"original content");
    assert!(tmp_leftovers(root.path()).is_empty());
}

#[test]
fn copy_atomic_source_equals_destination_preserves_content() {
    let root = TempRoot::new("copy-self");
    let path = root.path().join("same.yaml");
    fs::write(&path, b"self payload\n").expect("write");
    // src == dst must not corrupt or duplicate the file.
    copy_file_atomic(&path, &path).expect("self copy");
    assert_eq!(fs::read(&path).expect("read"), b"self payload\n");
    assert_eq!(fs::read_dir(root.path()).expect("read dir").count(), 1);
}

#[test]
fn replace_atomic_missing_source_fails() {
    let root = TempRoot::new("replace-no-src");
    let src = root.path().join("absent.yaml");
    let dst = root.path().join("dst.yaml");
    fs::write(&dst, b"keep me").expect("dst write");
    assert!(replace_file(&src, &dst).is_err());
    assert_eq!(fs::read(&dst).expect("read dst"), b"keep me");
}

// ---------------------------------------------------------------------------
// Atypical but legitimate inputs: Unicode names, long paths, large payloads.
// ---------------------------------------------------------------------------

#[test]
fn write_atomic_unicode_filename_round_trips() {
    let root = TempRoot::new("unicode");
    let target = root.path().join("профиль-тест-✓ (1).yaml");
    let payload = "unicode: да\n";
    write_file_atomic(&target, payload.as_bytes()).expect("unicode write");
    assert_eq!(fs::read(&target).expect("read"), payload.as_bytes());
    assert!(tmp_leftovers(root.path()).is_empty());
}

#[test]
fn write_atomic_long_filename_within_limit_round_trips() {
    // A long single-segment filename that keeps the total path under
    // MAX_PATH (260). NOTE: paths beyond MAX_PATH depend on the OS
    // `LongPathsEnabled` configuration (Rust std does not add the
    // extended-length prefix); on machines without it the OS refuses
    // with ERROR_PATH_NOT_FOUND regardless of this crate — documented
    // limitation, not tested here because the deep directory itself
    // cannot be created. The store must at least not mangle long names.
    let root = TempRoot::new("longname");
    let long_name = format!("{}.yaml", "L".repeat(150));
    let target = root.path().join(&long_name);
    write_file_atomic(&target, b"long name: ok\n").expect("long name write");
    assert_eq!(fs::read(&target).expect("read"), b"long name: ok\n");
    // The temporary sibling (name + ".tmp-<pid>-<counter>") must also
    // have been cleaned up for the long name.
    assert!(tmp_leftovers(root.path()).is_empty());
}

#[test]
fn write_atomic_large_payload_round_trips() {
    let root = TempRoot::new("large");
    let target = root.path().join("large.yaml");
    // 8 MiB of deterministic bytes.
    let payload: Vec<u8> = (0..8 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    write_file_atomic(&target, &payload).expect("large write");
    assert_eq!(fs::read(&target).expect("read"), payload);
    assert!(tmp_leftovers(root.path()).is_empty());
}

// ---------------------------------------------------------------------------
// Concurrency: the old-or-new invariant must hold under contention.
// ---------------------------------------------------------------------------

#[test]
fn concurrent_writers_leave_one_complete_payload_and_no_leftovers() {
    // Concurrent MoveFileExW replacements of one target can transiently
    // fail with ACCESS_DENIED (rename/delete-pending contention) — the
    // primitive's contract allows failure ("the original path is left
    // untouched"); serializing writers is the caller's job. The invariant
    // under test: whatever the contention, the file always holds exactly
    // one complete payload and no temporary files leak.
    let root = TempRoot::new("concurrent-writers");
    let target = Arc::new(root.path().join("contended.yaml"));
    let writers: Vec<_> = (0..4u32)
        .map(|writer| {
            let target = Arc::clone(&target);
            std::thread::spawn(move || {
                for iteration in 0..20u32 {
                    let payload = format!("writer-{writer}-iter-{iteration}");
                    let mut last_error = None;
                    for _ in 0..200 {
                        match write_file_atomic(target.as_path(), payload.as_bytes()) {
                            Ok(()) => {
                                last_error = None;
                                break;
                            }
                            Err(e) => last_error = Some(e),
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    if last_error.is_some() {
                        panic!("writer {writer}/{iteration}: persistent failure");
                    }
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("writer thread");
    }
    // The final file must be exactly one complete payload — never a mix.
    let final_bytes = fs::read(target.as_path()).expect("read final");
    let text = String::from_utf8(final_bytes).expect("utf8");
    let (writer, iteration) = text
        .strip_prefix("writer-")
        .and_then(|rest| rest.split_once("-iter-"))
        .expect("payload shape");
    assert!(writer.parse::<u32>().is_ok(), "writer id: {writer}");
    assert!(iteration.parse::<u32>().is_ok(), "iteration: {iteration}");
    assert!(tmp_leftovers(root.path()).is_empty());
}

/// Deterministic payload family shared by the reader/writer atomicity test.
fn atomicity_payload(index: usize) -> Vec<u8> {
    format!("PAYLOAD-{index}-{}", "x".repeat(10 + (index * 7) % 97)).into_bytes()
}

#[test]
fn concurrent_reader_never_sees_a_partial_file() {
    let root = TempRoot::new("atomicity");
    let target = Arc::new(root.path().join("atomic.yaml"));
    let done = Arc::new(AtomicUsize::new(0));

    // Writer: 60 sequential replacements; each replacement is atomic, so a
    // concurrent reader must only ever observe a complete payload.
    let writer_target = Arc::clone(&target);
    let writer = std::thread::spawn(move || {
        for index in 0..60usize {
            let payload = atomicity_payload(index);
            // A transient sharing violation is not part of the contract;
            // retry briefly, but a persistent failure is a real finding.
            for attempt in 0..50 {
                match write_file_atomic(writer_target.as_path(), &payload) {
                    Ok(()) => break,
                    Err(e) if attempt == 49 => panic!("write failed permanently: {e}"),
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(2)),
                }
            }
        }
    });

    // Reader: hammer the file while the writer works; every successful read
    // must be exactly one complete payload of the family.
    let reader_target = Arc::clone(&target);
    let reader_done = Arc::clone(&done);
    let reader = std::thread::spawn(move || {
        let mut reads = 0usize;
        loop {
            match fs::read(&*reader_target) {
                Ok(bytes) => {
                    let text = std::str::from_utf8(&bytes).expect("utf8");
                    let index: usize = text
                        .strip_prefix("PAYLOAD-")
                        .and_then(|rest| rest.split('-').next())
                        .and_then(|num| num.parse().ok())
                        .expect("payload index shape");
                    assert!(index < 60, "index out of family: {index}");
                    assert_eq!(
                        bytes,
                        atomicity_payload(index),
                        "torn read at index {index}"
                    );
                    reads += 1;
                }
                Err(_) => {
                    // A transient open failure during replacement is
                    // tolerated; the loop keeps verifying.
                }
            }
            if reader_done.load(Ordering::SeqCst) != 0 {
                // Drain one final read after the writer finished, then stop.
                let bytes = fs::read(&*reader_target).expect("final read");
                assert_eq!(bytes, atomicity_payload(59));
                return reads;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    });

    writer.join().expect("writer thread");
    // Give the reader a moment to observe the final state, then stop it.
    std::thread::sleep(std::time::Duration::from_millis(50));
    done.store(1, Ordering::SeqCst);
    let reads = reader.join().expect("reader thread");
    assert!(reads > 0, "reader performed no reads");
    assert!(tmp_leftovers(root.path()).is_empty());
}

// ---------------------------------------------------------------------------
// DACL on files (the original suite only exercised directories).
// ---------------------------------------------------------------------------

#[test]
fn strict_dacl_applies_to_files_and_round_trips() {
    let root = TempRoot::new("dacl-file");
    let file = root.path().join("profile.yaml");
    fs::write(&file, b"content: 1\n").expect("write");
    apply_strict_dacl(&file).expect("apply on file");
    let described = describe_dacl(&file).expect("describe file DACL");
    assert!(described.starts_with("D:P"), "protected: {described}");
    for ace in ["(A;;FA;;;SY)", "(A;;FA;;;BA)", "(A;;FA;;;OW)"] {
        assert!(described.contains(ace), "missing ACE {ace}: {described}");
    }
    // The file must still be readable/writable by the owner afterwards.
    assert_eq!(fs::read(&file).expect("read after DACL"), b"content: 1\n");
    write_file_atomic(&file, b"content: 2\n").expect("write after DACL");
}

#[test]
fn describe_dacl_unicode_path_round_trips() {
    let root = TempRoot::new("dacl-unicode");
    let file = root.path().join("профиль-✓.yaml");
    fs::write(&file, b"x").expect("write");
    apply_strict_dacl(&file).expect("apply");
    let described = describe_dacl(&file).expect("describe");
    assert!(described.starts_with("D:P"));
}

#[test]
fn write_atomic_path_ending_in_parent_component_fails_without_debris() {
    // D-54: the "file" name fallback of temp_sibling runs when the target
    // path has no file_name component (a path ending in `..`). The
    // operation must fail cleanly: the temporary sibling is never created
    // (its parent directory does not exist), so no debris can remain.
    let root = TempRoot::new("fallback-name");
    let path = root.path().join("absent").join("..");
    let result = write_file_atomic(&path, b"x");
    assert!(
        result.is_err(),
        "path without a filename component must fail"
    );
    let leftovers = tmp_leftovers(root.path());
    assert!(
        leftovers.is_empty(),
        "no temporary debris in root: {leftovers:?}"
    );
}

#[test]
fn apply_strict_dacl_missing_file_reports_os_error() {
    // D-54: the SetFileSecurityW failure arm — the SDDL constant is always
    // valid, so a missing target deterministically reaches the FALSE
    // branch; the error carries the OS code (ERROR_FILE_NOT_FOUND) and
    // never echoes path content (module contract).
    let root = TempRoot::new("dacl-missing");
    let missing = root.path().join("absent.yaml");
    let error = apply_strict_dacl(&missing).expect_err("missing file must fail");
    assert_eq!(error.raw_os_error(), Some(2), "ERROR_FILE_NOT_FOUND");
}
