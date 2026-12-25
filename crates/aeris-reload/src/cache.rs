//! ETag cache for conditional provider/geo fetches (stage 8, sub-item 4).
//!
//! # Reference parity
//!
//! Mirrors the `etag` bucket of `component/profile/cachefile`
//! (`SetETagWithHash` / `GetETagWithHash`) with the reference semantics
//! kept exactly:
//!
//! - a missing entry yields the **zero value** (`ContentHash::ZERO`, empty
//!   ETag) — callers gate on hash validity + non-empty ETag before issuing
//!   `If-None-Match`;
//! - a missing or corrupt store starts **empty** (the reference removes an
//!   invalid bbolt file and recreates it);
//! - a persist failure never fails the fetch (the reference logs a warning
//!   and continues — Aeris surfaces the error through [`EtagCache::set`]
//!   and the vehicle path deliberately ignores it, parity behaviour).
//!
//! # Divergence (documented)
//!
//! Storage is a single JSON document replaced atomically (same-directory
//! temp file + rename-over-target — the discipline `aeris-config`
//! persistence uses) instead of bbolt + msgpack: the cache is an internal
//! detail that never crosses a compatibility boundary, and the entry count
//! (providers + geo sources) is small enough for whole-file rewrites.
//! The reference's `Time` field (nanosecond `time.Time`) is stored as
//! Unix milliseconds — observability only; the reference never gates on
//! it. Hash serialization uses the hex-text form (parity
//! `HashType.MarshalText`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::hash::ContentHash;

/// On-disk schema version (bump on incompatible layout changes).
const CACHE_VERSION: u32 = 1;

/// Parity `cachefile.EtagWithHash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtagWithHash {
    /// Content hash recorded alongside the ETag.
    pub hash: ContentHash,
    /// HTTP `ETag` header value (empty when the server sent none).
    pub etag: String,
    /// Record time — observability only (parity: unused by reference logic).
    pub time: SystemTime,
}

impl EtagWithHash {
    /// Parity the Go zero value (`var EtagWithHash{}`): zero hash, empty
    /// ETag, epoch time.
    pub fn zero() -> Self {
        Self {
            hash: ContentHash::ZERO,
            etag: String::new(),
            time: UNIX_EPOCH,
        }
    }
}

/// Cache failures (persist path only — loads degrade to empty, parity).
#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    /// Filesystem failure while persisting the cache.
    #[error("etag cache I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// On-disk representation (divergence: JSON instead of bbolt+msgpack).
#[derive(Serialize, Deserialize)]
struct CacheFileDto {
    version: u32,
    entries: BTreeMap<String, EntryDto>,
}

#[derive(Serialize, Deserialize)]
struct EntryDto {
    hash: ContentHash,
    etag: String,
    time_ms: u64,
}

impl EntryDto {
    fn from_public(entry: &EtagWithHash) -> Self {
        Self {
            hash: entry.hash,
            etag: entry.etag.clone(),
            time_ms: entry
                .time
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        }
    }

    fn to_public(&self) -> EtagWithHash {
        EtagWithHash {
            hash: self.hash,
            etag: self.etag.clone(),
            time: UNIX_EPOCH + std::time::Duration::from_millis(self.time_ms),
        }
    }
}

/// Parity the `etag` bucket of `cachefile.CacheFile`.
pub struct EtagCache {
    path: PathBuf,
    inner: Mutex<BTreeMap<String, EtagWithHash>>,
}

impl EtagCache {
    /// Open (or create) the cache at `path`. A missing or corrupt file
    /// starts empty (parity: the reference removes and recreates an
    /// invalid store). The parent directory is **not** created — parity
    /// with bbolt, which requires the directory to exist.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let entries = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<CacheFileDto>(&bytes).ok())
            .map(|dto| {
                dto.entries
                    .into_iter()
                    .map(|(url, entry)| (url, entry.to_public()))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(entries),
        }
    }

    /// Cache file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Parity `GetETagWithHash`: the stored entry, or the zero value when
    /// absent.
    pub fn get(&self, url: &str) -> EtagWithHash {
        // Mutex poisoning: the guarded state is a plain map of validated
        // entries; recovery keeps the cache usable (parity: the reference
        // degrades to zero values on any cache failure).
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(url).cloned().unwrap_or_else(EtagWithHash::zero)
    }

    /// Parity `SetETagWithHash`: insert and persist atomically. See module
    /// docs — the vehicle path deliberately ignores the error to keep the
    /// fetch alive (reference: log-and-continue).
    pub fn set(&self, url: &str, entry: EtagWithHash) -> Result<(), CacheError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(url.to_string(), entry);
        let dto = CacheFileDto {
            version: CACHE_VERSION,
            entries: guard
                .iter()
                .map(|(url, entry)| (url.clone(), EntryDto::from_public(entry)))
                .collect(),
        };
        // Serialization of validated strings/u64/hex cannot fail; the
        // expect documents the invariant, not a runtime branch.
        let bytes = serde_json::to_vec(&dto).expect("validated cache data serializes");
        drop(guard);
        self.write_atomic(&bytes)
    }

    /// Same-directory temp file + rename over the target: readers see the
    /// old or the new document, never a partial write (std rename on
    /// Windows replaces the target — same discipline as aeris-config).
    fn write_atomic(&self, bytes: &[u8]) -> Result<(), CacheError> {
        let mut tmp_name = self.path.as_os_str().to_os_string();
        tmp_name.push(format!(".tmp.{}", std::process::id()));
        std::fs::write(&tmp_name, bytes)?;
        std::fs::rename(&tmp_name, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    fn temp_cache(tag: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aeris-reload-cache-{}-{}-{}.json",
            std::process::id(),
            tag,
            n
        ))
    }

    fn sample_entry(seed: u8) -> EtagWithHash {
        EtagWithHash {
            hash: ContentHash::of(&[seed; 16]),
            etag: format!("\"etag-{seed}\""),
            time: UNIX_EPOCH + Duration::from_millis(1_700_000_000_123 + u64::from(seed)),
        }
    }

    #[test]
    fn missing_file_starts_empty_with_zero_value() {
        let path = temp_cache("empty");
        let _ = std::fs::remove_file(&path);
        let cache = EtagCache::open(&path);
        // Parity: zero value — ZERO hash, empty ETag.
        let entry = cache.get("https://example.com/x.yaml");
        assert_eq!(entry, EtagWithHash::zero());
        assert!(!entry.hash.is_valid());
        assert!(entry.etag.is_empty());
    }

    #[test]
    fn set_get_roundtrip_and_persistence() {
        let path = temp_cache("roundtrip");
        let _ = std::fs::remove_file(&path);
        {
            let cache = EtagCache::open(&path);
            let entry = sample_entry(7);
            cache
                .set("https://example.com/rules.yaml", entry.clone())
                .unwrap();
            assert_eq!(cache.get("https://example.com/rules.yaml"), entry);
            // Absent key still yields the zero value.
            assert_eq!(
                cache.get("https://example.com/other.yaml"),
                EtagWithHash::zero()
            );
        }
        // Reopen sees the persisted entry (hash + ETag + ms time).
        let cache = EtagCache::open(&path);
        let entry = cache.get("https://example.com/rules.yaml");
        assert_eq!(entry.hash, ContentHash::of(&[7u8; 16]));
        assert_eq!(entry.etag, "\"etag-7\"");
        assert_eq!(
            entry.time,
            UNIX_EPOCH + Duration::from_millis(1_700_000_000_123 + 7)
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn multiple_entries_persist_together() {
        let path = temp_cache("multi");
        let _ = std::fs::remove_file(&path);
        let cache = EtagCache::open(&path);
        cache.set("https://a/x", sample_entry(1)).unwrap();
        cache.set("https://b/x", sample_entry(2)).unwrap();
        // Update one, keep the other.
        cache.set("https://a/x", sample_entry(3)).unwrap();
        let reopened = EtagCache::open(&path);
        assert_eq!(
            reopened.get("https://a/x").hash,
            ContentHash::of(&[3u8; 16])
        );
        assert_eq!(
            reopened.get("https://b/x").hash,
            ContentHash::of(&[2u8; 16])
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn corrupt_file_degrades_to_empty_and_recovers() {
        let path = temp_cache("corrupt");
        std::fs::write(&path, b"{not valid json").unwrap();
        let cache = EtagCache::open(&path);
        assert_eq!(cache.get("https://example.com/x"), EtagWithHash::zero());
        // Next set replaces the corrupt document atomically.
        cache.set("https://example.com/x", sample_entry(9)).unwrap();
        let reopened = EtagCache::open(&path);
        assert_eq!(
            reopened.get("https://example.com/x").hash,
            ContentHash::of(&[9u8; 16])
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn atomic_replace_leaves_no_temp_file() {
        let path = temp_cache("atomic");
        let _ = std::fs::remove_file(&path);
        let cache = EtagCache::open(&path);
        cache.set("https://example.com/x", sample_entry(1)).unwrap();
        cache.set("https://example.com/x", sample_entry(2)).unwrap();
        // No leftover temp files next to the cache.
        let dir = path.parent().unwrap();
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(&stem))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            leftovers,
            vec![path.file_name().unwrap().to_string_lossy().into_owned()]
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn json_layout_is_versioned_and_deterministic() {
        let path = temp_cache("layout");
        let _ = std::fs::remove_file(&path);
        let cache = EtagCache::open(&path);
        cache.set("https://b/x", sample_entry(2)).unwrap();
        cache.set("https://a/x", sample_entry(1)).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let dto: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(dto["version"], CACHE_VERSION);
        // BTreeMap ordering: "https://a/x" precedes "https://b/x".
        let keys: Vec<String> = dto["entries"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            keys,
            vec!["https://a/x".to_string(), "https://b/x".to_string()]
        );
        // Hash stored as hex text (parity HashType.MarshalText).
        assert_eq!(
            dto["entries"]["https://a/x"]["hash"]
                .as_str()
                .unwrap()
                .len(),
            ContentHash::of(&[1u8; 16]).to_hex().len()
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn path_accessor_returns_the_open_path() {
        let path = temp_cache("accessor");
        let _ = std::fs::remove_file(&path);
        let cache = EtagCache::open(&path);
        // Parity accessor: the configured cache file location.
        assert_eq!(cache.path(), path.as_path());
        let _ = std::fs::remove_file(&path);
    }
}
