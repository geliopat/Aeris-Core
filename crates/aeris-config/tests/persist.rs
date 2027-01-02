//! Profile persistence tests (D-28 storage boundary, CFG-03). Every test
//! works inside a unique temporary directory under the system temp folder and
//! removes it afterwards; no real profile or user data is touched.

#![cfg(windows)]

use aeris_config::persist::{MAX_HISTORY_FILES, PersistError, ProfileDir, validate_profile_id};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a unique temporary directory and removes it when the guard drops.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "aeris-persist-test-{}-{}-{}",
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

fn open_store(tag: &str) -> (TempRoot, ProfileDir) {
    let root = TempRoot::new(tag);
    let store = ProfileDir::open(root.path().join("profiles")).expect("store opens");
    (root, store)
}

#[test]
fn profile_id_validation() {
    for id in [
        "a",
        "profile-1",
        "sub.dir_name",
        "A1",
        "0",
        "my.provider.example",
    ] {
        assert_eq!(validate_profile_id(id), Ok(()), "accepted {id}");
    }
    for id in [
        "",              // empty
        ".",             // dot only
        "..",            // parent traversal
        "a..b",          // traversal sequence
        ".hidden",       // leading dot
        "trailing.",     // trailing dot
        "a/b",           // separator
        "a\\b",          // Windows separator
        "a:b",           // NTFS stream separator
        "a b",           // space
        "a\tb",          // control character
        "профиль",       // non-ASCII Cyrillic
        "CON",           // reserved device
        "con.txt",       // reserved device with extension
        "NUL",           // reserved device
        "LPT9",          // reserved device
        "COM1",          // reserved device
        &"x".repeat(65), // too long
    ] {
        assert_eq!(
            validate_profile_id(id),
            Err(PersistError::InvalidId),
            "rejected {id:?}"
        );
    }
    // Exactly 64 characters is accepted.
    assert_eq!(validate_profile_id(&"x".repeat(64)), Ok(()));
}

#[test]
fn save_load_roundtrip_preserves_bytes() {
    let (_root, store) = open_store("roundtrip");
    let bytes = b"mode: rule\nproxies:\n  - name: node1\n    password: fixture-placeholder\n";
    store.save("profile-1", bytes).expect("save");
    assert_eq!(store.load("profile-1").expect("load"), bytes);
    // The stored file keeps the exact bytes on disk.
    assert_eq!(
        fs::read(store.root().join("profile-1").join("current.yaml")).expect("read"),
        bytes
    );
}

#[test]
fn save_archives_previous_current_into_bounded_history() {
    let (_root, store) = open_store("history");
    assert_eq!(store.history_len("p").expect("history"), 0);
    store.save("p", b"version: 1\n").expect("save 1");
    assert_eq!(store.history_len("p").expect("history"), 0);
    store.save("p", b"version: 2\n").expect("save 2");
    assert_eq!(store.history_len("p").expect("history"), 1);
    store.save("p", b"version: 3\n").expect("save 3");
    assert_eq!(store.history_len("p").expect("history"), 2);
    // The newest archive is the previous current (version 2).
    let history = store.root().join("p").join("history");
    assert_eq!(
        fs::read(history.join("000002.yaml")).expect("read archive"),
        b"version: 2\n"
    );
    // Bounded: after MAX+3 total saves there are MAX+2 archives (one per
    // save after the first); only the newest MAX survive.
    for version in 4..=(MAX_HISTORY_FILES as u32 + 3) {
        store
            .save("p", format!("version: {version}\n").as_bytes())
            .expect("bounded save");
    }
    assert_eq!(store.history_len("p").expect("history"), MAX_HISTORY_FILES);
    let newest_index = MAX_HISTORY_FILES as u32 + 2;
    assert!(
        history.join(format!("{newest_index:06}.yaml")).is_file(),
        "newest archive kept"
    );
    assert!(
        history
            .join(format!(
                "{:06}.yaml",
                newest_index - MAX_HISTORY_FILES as u32 + 1
            ))
            .is_file(),
        "oldest in-window archive kept"
    );
    assert!(
        !history.join("000001.yaml").exists(),
        "oldest archive deleted"
    );
    assert_eq!(
        fs::read(history.join(format!("{newest_index:06}.yaml"))).expect("read"),
        format!("version: {}\n", MAX_HISTORY_FILES as u32 + 2).as_bytes(),
        "newest archive is the previous current (version MAX+2)"
    );
}

#[test]
fn history_index_growth_past_six_digits_is_counted_not_overwritten() {
    // AUD-T6-07 (репродукция находки): ширина имени — МИНИМУМ шесть
    // цифр; после 999999 генератор пишет `1000000.yaml` (семь цифр).
    // Парсер фиксированной ширины делал такой архив НЕВИДИМЫМ: скан
    // индексов переиспользовал имя (перезапись архива), а
    // `history_len` не учитывал запись.
    let (_root, store) = open_store("history-growth");
    store.save("p", b"version: seed\n").expect("seed save");
    let history = store.root().join("p").join("history");
    fs::create_dir_all(&history).expect("history dir");
    // Сев: пять архивов у границы разряда (предел истории).
    for index in 999995..=999999u32 {
        fs::write(
            history.join(format!("{index:06}.yaml")),
            format!("v{index}\n").as_bytes(),
        )
        .expect("seed archive");
    }
    // Первая запись после сева: индекс РАСТЁТ до 1000000.
    store.save("p", b"first\n").expect("save first");
    assert!(
        history.join("1000000.yaml").is_file(),
        "выросший архив создан"
    );
    assert_eq!(store.history_len("p").expect("history"), MAX_HISTORY_FILES);
    assert_eq!(
        fs::read(history.join("1000000.yaml")).expect("read grown archive"),
        b"version: seed\n",
        "выросший архив — прежний current"
    );
    // Вторая и третья записи: индекс НЕ переиспользуется (старый
    // код перезаписывал `1000000.yaml` трижды — находка).
    store.save("p", b"second\n").expect("save second");
    store.save("p", b"third\n").expect("save third");
    assert_eq!(
        fs::read(history.join("1000000.yaml")).expect("read grown archive"),
        b"version: seed\n",
        "выросший архив НЕ перезаписан"
    );
    assert_eq!(
        fs::read(history.join("1000001.yaml")).expect("read archive"),
        b"first\n",
        "следующий индекс — 1000001 (не переиспользование)"
    );
    assert_eq!(
        fs::read(history.join("1000002.yaml")).expect("read archive"),
        b"second\n",
        "следующий индекс — 1000002"
    );
    assert_eq!(store.history_len("p").expect("history"), MAX_HISTORY_FILES);
}

#[test]
fn last_good_confirm_and_rollback() {
    let (_root, store) = open_store("lastgood");
    store.save("p", b"version: 1\n").expect("save 1");
    store.confirm_last_good("p").expect("confirm");
    store.save("p", b"version: 2 broken\n").expect("save 2");
    assert_eq!(store.load("p").expect("load"), b"version: 2 broken\n");
    // Rollback restores the last-good file and keeps it.
    store.rollback_to_last_good("p").expect("rollback");
    assert_eq!(store.load("p").expect("load"), b"version: 1\n");
    assert_eq!(
        store.load_last_good("p").expect("last good"),
        b"version: 1\n"
    );
    // The broken current was archived, not lost: history holds the v1
    // archive (from saving v2) plus the archived broken v2.
    assert_eq!(store.history_len("p").expect("history"), 2);
    let broken_archive = store.root().join("p").join("history").join("000002.yaml");
    assert_eq!(
        fs::read(broken_archive).expect("read archive"),
        b"version: 2 broken\n"
    );
    // Confirming again after a good save replaces the last-good snapshot.
    store.save("p", b"version: 3\n").expect("save 3");
    store.confirm_last_good("p").expect("confirm 2");
    assert_eq!(
        store.load_last_good("p").expect("last good"),
        b"version: 3\n"
    );
}

#[test]
fn rollback_without_last_good_fails() {
    let (_root, store) = open_store("nolastgood");
    store.save("p", b"version: 1\n").expect("save");
    assert_eq!(
        store.rollback_to_last_good("p"),
        Err(PersistError::NoLastGood)
    );
    // Confirming a nonexistent profile fails with NotFound.
    assert_eq!(
        store.confirm_last_good("absent"),
        Err(PersistError::NotFound)
    );
}

#[test]
fn load_missing_profile_fails_with_not_found() {
    let (_root, store) = open_store("missing");
    assert_eq!(store.load("absent"), Err(PersistError::NotFound));
    assert_eq!(store.load_last_good("absent"), Err(PersistError::NotFound));
}

#[test]
fn invalid_ids_are_rejected_on_every_operation() {
    let (_root, store) = open_store("invalid");
    for id in ["../evil", "CON", "a/b", "a:b", "nope dir", ".."] {
        assert_eq!(
            store.save(id, b"x"),
            Err(PersistError::InvalidId),
            "save {id:?}"
        );
        assert_eq!(store.load(id), Err(PersistError::InvalidId), "load {id:?}");
        assert_eq!(
            store.load_last_good(id),
            Err(PersistError::InvalidId),
            "load_last_good {id:?}"
        );
        assert_eq!(
            store.history_len(id),
            Err(PersistError::InvalidId),
            "history_len {id:?}"
        );
        assert_eq!(
            store.confirm_last_good(id),
            Err(PersistError::InvalidId),
            "confirm {id:?}"
        );
        assert_eq!(
            store.rollback_to_last_good(id),
            Err(PersistError::InvalidId),
            "rollback {id:?}"
        );
    }
}

#[test]
fn list_returns_profile_ids_with_current_files_sorted() {
    let (_root, store) = open_store("list");
    store.save("beta", b"b").expect("save beta");
    store.save("alpha", b"a").expect("save alpha");
    // A directory without a current file is not listed.
    fs::create_dir_all(store.root().join("empty-one")).expect("empty profile dir");
    // A foreign/invalid directory name is ignored even if it holds a file.
    fs::create_dir_all(store.root().join("not valid")).expect("foreign dir");
    fs::write(store.root().join("not valid").join("current.yaml"), b"x").expect("foreign file");
    assert_eq!(store.list().expect("list"), vec!["alpha", "beta"]);
}

#[test]
fn open_applies_strict_dacl_to_root_and_profile_directories() {
    let (root, store) = open_store("dacl");
    let described = aeris_store::describe_dacl(store.root()).expect("root DACL described");
    assert!(
        described.starts_with("D:P"),
        "root DACL protected: {described}"
    );
    for ace in ["(A;;FA;;;SY)", "(A;;FA;;;BA)", "(A;;FA;;;OW)"] {
        assert!(described.contains(ace), "root missing {ace}: {described}");
    }
    store.save("p", b"x").expect("save");
    let profile_described = aeris_store::describe_dacl(&root.path().join("profiles").join("p"))
        .expect("profile DACL described");
    assert!(
        profile_described.starts_with("D:P"),
        "profile DACL protected: {profile_described}"
    );
    for ace in ["(A;;FA;;;SY)", "(A;;FA;;;BA)", "(A;;FA;;;OW)"] {
        assert!(
            profile_described.contains(ace),
            "profile missing {ace}: {profile_described}"
        );
    }
    // Re-opening an existing root is idempotent.
    assert!(ProfileDir::open(store.root()).is_ok());
}

#[test]
fn open_fails_when_root_cannot_be_created() {
    let root = TempRoot::new("badroot");
    // A regular file cannot serve as a directory root.
    let blocker = root.path().join("blocker");
    fs::write(&blocker, b"not a directory").expect("blocker file");
    assert!(
        ProfileDir::open(&blocker).is_err(),
        "opening over a file must fail closed"
    );
}

#[test]
fn diagnostics_do_not_echo_profile_content_or_ids() {
    let (_root, store) = open_store("redaction");
    // A missing profile: the diagnostic carries no profile id.
    let missing = store
        .load("top-secret-profile")
        .expect_err("must be missing");
    assert!(!missing.to_string().contains("top-secret-profile"));
    // An invalid id: the diagnostic carries no id and no saved content.
    let invalid = store
        .save("a/b", b"secret-bytes-content")
        .expect_err("invalid id");
    assert!(!invalid.to_string().contains("a/b"));
    assert!(!invalid.to_string().contains("secret-bytes"));
    // All variants stay generic.
    for message in [
        PersistError::InvalidId.to_string(),
        PersistError::NotFound.to_string(),
        PersistError::NoLastGood.to_string(),
        PersistError::Storage.to_string(),
    ] {
        assert!(!message.contains("secret"), "diagnostic leaked content");
    }
}
