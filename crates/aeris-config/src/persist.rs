//! Disk persistence for profile files (D-28 storage boundary, CFG-03).
//!
//! Layout under the profiles root (default `%LOCALAPPDATA%\Aeris\profiles`):
//!
//! ```text
//! <root>/<profile-id>/current.yaml      the current provider file
//! <root>/<profile-id>/last-good.yaml    the last confirmed-good snapshot
//! <root>/<profile-id>/history/00000N.yaml  bounded archives of replaced
//!   files (AUD-T6-07: индекс — минимум шесть цифр; после 999999 имя
//!   РАСТЁТ (`1000000.yaml`), парсер и трим учитывают любую ширину)
//! ```
//!
//! Every write is atomic: a uniquely named temporary file in the same
//! directory is written, flushed, and moved over the target with
//! `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`. Readers see either the old or
//! the new file, never a partial write. Every directory (root, profile,
//! history) carries the strict protected DACL (D-28: owner/SYSTEM/
//! Administrators only) and the application fails closed when the DACL cannot
//! be applied or verified.
//!
//! Persistence stores bytes; it does not validate or apply configurations.
//! Callers validate (`ConfigDocument::parse` + `check`) before saving and
//! only call [`ProfileDir::confirm_last_good`] after a configuration is
//! known to work. Content is kept as provided (plaintext per D-28); secrets
//! are never echoed into diagnostics, and `PersistError` carries no paths,
//! ids, or content.

use std::path::{Path, PathBuf};

/// Bounded history: at most this many replaced `current.yaml` files are kept
/// per profile; the oldest are deleted first. Internal technical choice
/// (D-26); D-28 fixes the storage location and DACL, not the bound.
pub const MAX_HISTORY_FILES: usize = 5;

const CURRENT_FILE: &str = "current.yaml";
const LAST_GOOD_FILE: &str = "last-good.yaml";
const HISTORY_DIR: &str = "history";
const MAX_PROFILE_ID_LEN: usize = 64;

/// Windows device names that must never be used as a profile id, with or
/// without an extension (NTFS resolves `CON.txt` to the console device).
const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistError {
    /// The profile id is not a simple, safe name (see [`validate_profile_id`]).
    InvalidId,
    /// The profile or the requested file does not exist.
    NotFound,
    /// No last-good snapshot exists for this profile.
    NoLastGood,
    /// The storage could not be created, protected, read, or written.
    Storage,
}

impl std::fmt::Display for PersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidId => f.write_str("invalid profile identifier"),
            Self::NotFound => f.write_str("profile file not found"),
            Self::NoLastGood => f.write_str("no last-good profile snapshot"),
            Self::Storage => f.write_str("profile storage unavailable"),
        }
    }
}

impl std::error::Error for PersistError {}

/// Validates a profile id: 1..=64 ASCII characters from `[A-Za-z0-9._-]`,
/// no leading or trailing dot, no `..` sequence, and no Windows reserved
/// device name (case-insensitive, with or without extension). The character
/// set excludes separators, `:`, and non-ASCII, so the id can never escape
/// the profiles root or collide with an NTFS stream.
pub fn validate_profile_id(id: &str) -> Result<(), PersistError> {
    if id.is_empty() || id.len() > MAX_PROFILE_ID_LEN {
        return Err(PersistError::InvalidId);
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PersistError::InvalidId);
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(PersistError::InvalidId);
    }
    let base = id.split('.').next().unwrap_or(id);
    if RESERVED_WINDOWS_NAMES
        .iter()
        .any(|reserved| base.eq_ignore_ascii_case(reserved))
    {
        return Err(PersistError::InvalidId);
    }
    Ok(())
}

/// Parses `NNNNNN.yaml` history file names; returns the numeric index.
/// AUD-T6-07: ширина имени — МИНИМУМ (шесть цифр), генератор пишет
/// `{index:06}`, который ПОСЛЕ 999999 растёт (`1000000.yaml` — уже
/// семь цифр): парсер фиксированной ширины делал такие архивы
/// НЕВИДИМЫМИ — скан индексов переиспользовал имя (перезапись
/// архива, `history_len` не учитывал записи). Любая ширина ≥ 6 цифр
/// парсится; переполнение (`> u32`) — не архивное имя.
fn history_index(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?;
    let (stem, extension) = name.split_once('.')?;
    if extension != "yaml" || stem.len() < 6 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse().ok()
}

fn read_file_if_present(path: &Path) -> Result<Vec<u8>, PersistError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(PersistError::NotFound),
        Err(_) => Err(PersistError::Storage),
    }
}

/// Applies the strict DACL and verifies it is in place; fails closed.
fn ensure_strict_dacl(path: &Path) -> Result<(), PersistError> {
    aeris_store::apply_strict_dacl(path).map_err(|_| PersistError::Storage)?;
    let described = aeris_store::describe_dacl(path).map_err(|_| PersistError::Storage)?;
    if !described.starts_with("D:P")
        || !described.contains("(A;;FA;;;SY)")
        || !described.contains("(A;;FA;;;BA)")
        || !described.contains("(A;;FA;;;OW)")
    {
        return Err(PersistError::Storage);
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<(), PersistError> {
    std::fs::create_dir_all(path).map_err(|_| PersistError::Storage)?;
    ensure_strict_dacl(path)
}

/// Per-user profile storage rooted at a directory (D-28).
pub struct ProfileDir {
    root: PathBuf,
}

impl ProfileDir {
    /// Opens the profiles root: creates it if missing, applies the strict
    /// DACL, and verifies it. Fails closed when the root cannot be created
    /// or protected.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, PersistError> {
        let root = root.as_ref();
        ensure_dir(root)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Default per-user root: `%LOCALAPPDATA%\Aeris\profiles` (D-28). Fails
    /// when the environment variable is missing; no fallback location.
    pub fn open_default() -> Result<Self, PersistError> {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .ok_or(PersistError::Storage)?;
        Self::open(Path::new(&base).join("Aeris").join("profiles"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a validated profile directory. The id character set (no
    /// separators, no `..`) guarantees the path stays inside the root.
    fn profile_dir(&self, id: &str) -> Result<PathBuf, PersistError> {
        validate_profile_id(id)?;
        Ok(self.root.join(id))
    }

    fn ensure_profile_dir(&self, id: &str) -> Result<PathBuf, PersistError> {
        let dir = self.profile_dir(id)?;
        ensure_dir(&dir)?;
        Ok(dir)
    }

    /// Saves `bytes` as the profile's current file. A previous current file
    /// is archived into bounded history first; the write itself is atomic.
    pub fn save(&self, id: &str, bytes: &[u8]) -> Result<(), PersistError> {
        let dir = self.ensure_profile_dir(id)?;
        let current = dir.join(CURRENT_FILE);
        if current.is_file() {
            self.archive_current(&dir)?;
        }
        aeris_store::write_file_atomic(&current, bytes).map_err(|_| PersistError::Storage)
    }

    fn archive_current(&self, dir: &Path) -> Result<(), PersistError> {
        let current = dir.join(CURRENT_FILE);
        let history = dir.join(HISTORY_DIR);
        ensure_dir(&history)?;
        let index = self.next_history_index(&history)?;
        aeris_store::copy_file_atomic(&current, &history.join(format!("{index:06}.yaml")))
            .map_err(|_| PersistError::Storage)?;
        self.trim_history(&history)
    }

    fn next_history_index(&self, history: &Path) -> Result<u32, PersistError> {
        let mut max = 0u32;
        for entry in std::fs::read_dir(history).map_err(|_| PersistError::Storage)? {
            let entry = entry.map_err(|_| PersistError::Storage)?;
            if let Some(index) = history_index(&entry.path()) {
                max = max.max(index);
            }
        }
        max.checked_add(1).ok_or(PersistError::Storage)
    }

    fn trim_history(&self, history: &Path) -> Result<(), PersistError> {
        let mut entries: Vec<(u32, PathBuf)> = std::fs::read_dir(history)
            .map_err(|_| PersistError::Storage)?
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| history_index(&entry.path()).map(|index| (index, entry.path())))
            .collect();
        entries.sort_unstable();
        while entries.len() > MAX_HISTORY_FILES {
            // AUD-T6-07: удаление по ФАКТИЧЕСКОМУ пути записи —
            // реконструкция имени из индекса (`{index:06}.yaml`)
            // верна для генерируемых имён, но фактический путь —
            // честный источник (файл, уложенный вручную, с иной
            // шириной цифр, тоже удалится корректно).
            let (_, path) = entries.remove(0);
            std::fs::remove_file(path).map_err(|_| PersistError::Storage)?;
        }
        Ok(())
    }

    /// Marks the current file as the last known good snapshot. Call after a
    /// configuration is known to work; the previous last-good is replaced.
    pub fn confirm_last_good(&self, id: &str) -> Result<(), PersistError> {
        let dir = self.profile_dir(id)?;
        let current = dir.join(CURRENT_FILE);
        if !current.is_file() {
            return Err(PersistError::NotFound);
        }
        aeris_store::copy_file_atomic(&current, &dir.join(LAST_GOOD_FILE))
            .map_err(|_| PersistError::Storage)
    }

    /// Restores the current file from the last-good snapshot. The last-good
    /// file is kept; the replaced current file is archived into history.
    pub fn rollback_to_last_good(&self, id: &str) -> Result<(), PersistError> {
        let dir = self.profile_dir(id)?;
        let last_good = dir.join(LAST_GOOD_FILE);
        if !last_good.is_file() {
            return Err(PersistError::NoLastGood);
        }
        let current = dir.join(CURRENT_FILE);
        if current.is_file() {
            self.archive_current(&dir)?;
        }
        aeris_store::copy_file_atomic(&last_good, &current).map_err(|_| PersistError::Storage)
    }

    /// Reads the current profile file bytes.
    pub fn load(&self, id: &str) -> Result<Vec<u8>, PersistError> {
        let dir = self.profile_dir(id)?;
        read_file_if_present(&dir.join(CURRENT_FILE))
    }

    /// Reads the last-good snapshot bytes.
    pub fn load_last_good(&self, id: &str) -> Result<Vec<u8>, PersistError> {
        let dir = self.profile_dir(id)?;
        read_file_if_present(&dir.join(LAST_GOOD_FILE))
    }

    /// Lists profile ids that have a current file, sorted; invalid or
    /// foreign directory names are ignored.
    pub fn list(&self) -> Result<Vec<String>, PersistError> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.root).map_err(|_| PersistError::Storage)? {
            let entry = entry.map_err(|_| PersistError::Storage)?;
            if !entry
                .file_type()
                .map_err(|_| PersistError::Storage)?
                .is_dir()
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if validate_profile_id(&name).is_err() {
                continue;
            }
            if entry.path().join(CURRENT_FILE).is_file() {
                ids.push(name);
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Number of archived history entries (bounded by [`MAX_HISTORY_FILES`]).
    pub fn history_len(&self, id: &str) -> Result<usize, PersistError> {
        let dir = self.profile_dir(id)?;
        let history = dir.join(HISTORY_DIR);
        match std::fs::read_dir(&history) {
            Ok(entries) => Ok(entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| history_index(&entry.path()).is_some())
                .count()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(_) => Err(PersistError::Storage),
        }
    }
}
