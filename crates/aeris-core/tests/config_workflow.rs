//! End-to-end stage-2 workflow from the consumer crate: file -> parse ->
//! structural check -> in-memory `ProfileStore` generations -> on-disk
//! `ProfileDir` persistence -> bounded history -> last-good rollback.
//! This proves the store/persist chain over public APIs only; runtime
//! activation remains a later stage.

#![cfg(windows)]

use aeris_config::persist::{MAX_HISTORY_FILES, ProfileDir};
use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a unique temporary directory and removes it when the guard drops.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aeris-workflow-test-{}-{}",
            std::process::id(),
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

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aeris-config/tests/fixtures")
        .join(name)
}

#[test]
fn checked_profile_persists_and_rolls_back_to_last_good() {
    let root = TempRoot::new();
    // 1. Read and structurally check the profile with separate user rules.
    let document = ConfigDocument::read(&fixture("basic.yaml")).expect("read fixture");
    let user_rules = UserRules::read(&fixture("user-rules.yaml")).expect("read user rules");
    let report = document
        .check_with_user_rules(Some(&user_rules))
        .expect("structural check");
    assert_eq!(report.user_rules_after_match, 0);

    // 2. Publish generation 1 into the in-memory store.
    let store = ProfileStore::new(document, user_rules).expect("store");
    let snapshot = store.current().expect("snapshot");
    assert_eq!(snapshot.generation(), 1);

    // 3. Persist the checked snapshot bytes into the disk store (D-28 root).
    let profiles = ProfileDir::open(root.path().join("profiles")).expect("profiles dir");
    profiles
        .save("basic", snapshot.original().as_bytes())
        .expect("save generation 1");
    profiles
        .confirm_last_good("basic")
        .expect("confirm last good");
    assert_eq!(profiles.history_len("basic").expect("history"), 0);

    // 4. A corrupted candidate is saved like any other update.
    profiles
        .save("basic", b"mode: rule\n# corrupted candidate\n")
        .expect("save corrupted candidate");
    assert_eq!(profiles.history_len("basic").expect("history"), 1);
    assert_eq!(
        profiles.load("basic").expect("load"),
        b"mode: rule\n# corrupted candidate\n"
    );

    // 5. Rollback restores the confirmed-good bytes from disk.
    profiles.rollback_to_last_good("basic").expect("rollback");
    assert_eq!(
        profiles.load("basic").expect("load"),
        snapshot.original().as_bytes(),
        "rollback restores the last-good snapshot bytes"
    );
    assert_eq!(profiles.history_len("basic").expect("history"), 2);

    // 6. History stays bounded across repeated saves.
    for index in 0..(MAX_HISTORY_FILES as u32 + 2) {
        profiles
            .save("basic", format!("version: {index}\n").as_bytes())
            .expect("bounded save");
    }
    assert_eq!(
        profiles.history_len("basic").expect("history"),
        MAX_HISTORY_FILES
    );
    assert_eq!(profiles.list().expect("list"), vec!["basic".to_owned()]);
}

#[test]
fn user_rules_survive_provider_refresh_and_invalid_edit_is_rejected() {
    let document = ConfigDocument::read(&fixture("basic.yaml")).expect("read");
    // A group-free user rule validates against any checked provider document.
    let user_rules = UserRules::parse("- DOMAIN,example.org,DIRECT\n").expect("user rules");
    let store = ProfileStore::new(document, user_rules).expect("store");
    // A provider refresh keeps the validated user rules.
    let refreshed = ConfigDocument::read(&fixture("hosts.yaml")).expect("read hosts fixture");
    let snapshot = store.refresh_provider(1, refreshed).expect("refresh");
    assert_eq!(snapshot.generation(), 2);
    assert_eq!(snapshot.user_rules().entries().len(), 1);
    // A malformed rule file is rejected at parse time.
    assert!(
        UserRules::parse("- justtext\n").is_err(),
        "a rule without a comma is invalid"
    );
    // A valid-parse rule referencing a missing group is rejected at check
    // time, against the current generation.
    let bad = UserRules::parse("- DOMAIN,example.org,NoSuchGroup\n").expect("parse bad rules");
    assert!(
        store.update_user_rules(2, bad).is_err(),
        "a rule referencing a missing group must be rejected"
    );
}
