//! Windows persistence primitive tests. Every test works inside a unique
//! temporary directory under the system temp folder and removes it afterwards;
//! no real profile or user data is touched.

#![cfg(windows)]

use aeris_store::{
    STRICT_PROFILES_DACL_SDDL, apply_strict_dacl, copy_file_atomic, describe_dacl, replace_file,
    write_file_atomic,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a unique temporary directory and removes it when the guard drops.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "aeris-store-test-{}-{}-{}",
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

#[test]
fn write_file_atomic_creates_and_replaces_preserving_bytes() {
    let root = TempRoot::new("write");
    let target = root.path().join("current.yaml");
    write_file_atomic(&target, b"version: 1\n").expect("first write");
    assert_eq!(fs::read(&target).expect("read"), b"version: 1\n");
    // Replacement with longer content keeps the old-or-new invariant atomic.
    write_file_atomic(&target, b"version: 2 with longer payload bytes\n")
        .expect("replacement write");
    assert_eq!(
        fs::read(&target).expect("read"),
        b"version: 2 with longer payload bytes\n"
    );
    // No temporary file may remain.
    let leftovers: Vec<_> = fs::read_dir(root.path())
        .expect("read dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name())
        .filter(|name| name.to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files leaked: {leftovers:?}"
    );
}

#[test]
fn write_file_atomic_empty_content() {
    let root = TempRoot::new("empty");
    let target = root.path().join("empty.yaml");
    write_file_atomic(&target, b"").expect("empty write");
    assert_eq!(fs::read(&target).expect("read"), b"");
}

#[test]
fn copy_file_atomic_replaces_destination() {
    let root = TempRoot::new("copy");
    let src = root.path().join("src.yaml");
    let dst = root.path().join("dst.yaml");
    fs::write(&src, b"payload: 42\n").expect("src write");
    fs::write(&dst, b"old: content that is longer than the new payload\n").expect("dst write");
    copy_file_atomic(&src, &dst).expect("atomic copy");
    assert_eq!(fs::read(&dst).expect("read dst"), b"payload: 42\n");
    // Source untouched, no temporary leftovers.
    assert_eq!(fs::read(&src).expect("read src"), b"payload: 42\n");
    assert_eq!(fs::read_dir(root.path()).expect("read dir").count(), 2);
}

#[test]
fn replace_file_moves_without_copying() {
    let root = TempRoot::new("replace");
    let src = root.path().join("tmp.yaml");
    let dst = root.path().join("final.yaml");
    write_file_atomic(&src, b"moving bytes\n").expect("tmp write");
    replace_file(&src, &dst).expect("replace");
    assert!(!src.exists(), "source must not exist after the move");
    assert_eq!(fs::read(&dst).expect("read"), b"moving bytes\n");
}

#[test]
fn strict_dacl_round_trips_through_describe() {
    let root = TempRoot::new("dacl");
    apply_strict_dacl(root.path()).expect("apply strict DACL");
    let described = describe_dacl(root.path()).expect("describe DACL");
    // The protected flag and every strict ACE must survive the round trip.
    assert!(
        described.starts_with("D:P"),
        "DACL must be protected: {described}"
    );
    for ace in ["(A;;FA;;;SY)", "(A;;FA;;;BA)", "(A;;FA;;;OW)"] {
        assert!(described.contains(ace), "missing ACE {ace}: {described}");
    }
    // The SDDL constant itself must be parseable and match the described form.
    assert_eq!(
        STRICT_PROFILES_DACL_SDDL,
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"
    );
}

#[test]
fn apply_strict_dacl_replaces_inherited_dacl() {
    let root = TempRoot::new("dacl-replace");
    let inner = root.path().join("profiles");
    fs::create_dir_all(&inner).expect("inner dir");
    // The inner directory starts with an inherited DACL; applying the strict
    // one must replace it rather than merge.
    apply_strict_dacl(&inner).expect("apply on inherited");
    let described = describe_dacl(&inner).expect("describe");
    assert!(described.starts_with("D:P"));
    for ace in ["(A;;FA;;;SY)", "(A;;FA;;;BA)", "(A;;FA;;;OW)"] {
        assert!(described.contains(ace), "missing ACE {ace}: {described}");
    }
}

#[test]
fn describe_dacl_missing_file_fails() {
    let root = TempRoot::new("missing");
    let missing = root.path().join("absent.yaml");
    assert!(describe_dacl(&missing).is_err());
}
