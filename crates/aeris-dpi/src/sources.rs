//! List loading, reload, registration and checking — parity with
//! `hostlist.c` (`AppendHostList`/`LoadHostList`/`RegisterHostlist`/
//! `HostlistCheck_`), `ipset.c` (`AppendIpset`/`LoadIpset`/
//! `RegisterIpset`/`IpsetCheck_`) and `helpers.c`
//! (`file_size`/`file_mod_signature`/`file_open_test`/
//! `append_to_list_file`) @ `b2be05b5b98`, plus the gzip path of
//! `gzip.c` (`is_gzip`/`z_readfile`) realised with `flate2`
//! (owner decision 27.12, TBD 6 variant (b)).
//!
//! Slice 10b (DPI-03). Clean room.
//!
//! ## Reload semantics (parity + divergence 13)
//!
//! Parity `LoadHostList`: a file-modification signature (mtime +
//! size) decides "up to date"; on change the file is probed for
//! readability first and the in-memory copy SURVIVES stat/open
//! failures (the reference deliberately keeps no backup copy —
//! low-RAM concern). Divergence 13: Aeris swaps the parsed content
//! through an `Arc` only after a SUCCESSFUL parse, so a failed
//! reload keeps the last good content and surfaces a typed error
//! instead of destroying the pool and failing the check closed
//! (the reference's destroy-first exists to halve peak RAM on
//! embedded devices — not an Aeris constraint).
//!
//! ## Gzip (parity + decision)
//!
//! `is_gzip` magic probe (first two bytes `1F 8B`) then full
//! decompression; reference `z_readfile` uses zlib window 47
//! (gzip auto-detect, single member). Aeris uses
//! `flate2::read::MultiGzDecoder` — a documented superset that
//! also accepts concatenated gzip members.
//!
//! ## Long lines (divergence 11)
//!
//! The reference reads through 4096/4095-byte buffers and splits
//! overlong lines into chunks; Aeris reads whole lines
//! (`split('\n')`) — a tightening, recorded in lib.rs.
//!
//! ## User sources (`*-user.txt`)
//!
//! Flowseal wires `<name>-user.txt` companions next to the
//! distribution lists (`general.bat` registers them side by side;
//! `service.bat :load_user_lists` seeds missing user files with
//! harmless content — an EMPTY include file would pass the
//! old-compat "empty collection" check and desync EVERYTHING).
//! The seeding itself is a distribution-layer concern (slice
//! 10c/12); this module provides the mechanism: every registration
//! carries an [`Origin`] provenance tag, and user files are simply
//! registered with [`Origin::User`].

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::error::DpiError;
use crate::hostlist::{HostlistPool, HostlistSearch};
use crate::ipset::{IpSet, IpSetBuilder};

/// Provenance tag of a registered list (Aeris addition for
/// diagnostics/conflict reporting — the reference has no tags; its
/// debug output distinguishes file vs fixed by filename presence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Shipped distribution list (e.g. Flowseal `lists/*.txt`).
    Distribution,
    /// User companion list (`*-user.txt` pattern).
    User,
    /// Inline items from the strategy arguments
    /// (`--hostlist-domains`/`--ipset-ip` family).
    Inline,
    /// Auto hostlist (`--hostlist-auto`): runtime-appended.
    Auto,
}

/// Which parser consumes a list file's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    Hostlist,
    Ipset,
}

/// Parsed content of one list file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListContent {
    Hostlist(HostlistPool),
    Ipset(IpSet),
}

/// Parity `struct file_mod_sig` (helpers.c): mtime + size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileSignature {
    pub modified: SystemTime,
    pub len: u64,
}

impl FileSignature {
    /// Parity `FILE_MOD_COMPARE` (helpers.h): all components equal.
    pub fn matches(&self, other: &Self) -> bool {
        self.modified == other.modified && self.len == other.len
    }
}

/// Parity `file_size`/`file_mod_signature` (helpers.c): stat the
/// file for accessibility and the modification signature.
pub fn file_signature(path: &Path) -> std::io::Result<FileSignature> {
    let meta = fs::metadata(path)?;
    Ok(FileSignature {
        modified: meta.modified()?,
        len: meta.len(),
    })
}

/// Parity `is_gzip` (gzip.c): the two magic bytes `1F 8B`.
pub fn looks_gzip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1F, 0x8B])
}

/// Read a list file with gzip auto-detection (parity `AppendHostList`
/// probe + `z_readfile`). Whole-file read: reference streams through
/// a 128K buffer; list files here are bounded by the distribution
/// (≤ ~1 MB) and whole-file reading keeps the typed-error path
/// simple.
fn read_list_bytes(path: &Path) -> Result<Vec<u8>, DpiError> {
    let raw = fs::read(path).map_err(|source| DpiError::ListFileRead {
        path: path.display().to_string(),
        source,
    })?;
    if looks_gzip(&raw) {
        use flate2::read::MultiGzDecoder;
        let mut decoder = MultiGzDecoder::new(raw.as_slice());
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|source| DpiError::ListFileRead {
                path: path.display().to_string(),
                source,
            })?;
        Ok(out)
    } else {
        Ok(raw)
    }
}

/// Parse list bytes into content (parity `addpool` loops; the
/// reference's 4096-byte chunk splitting is NOT replicated —
/// divergence 11). Invalid UTF-8 is decoded lossily (the reference
/// keeps raw bytes; valid domain/CIDR lists are ASCII — recorded
/// as part of divergence 11).
fn parse_content(kind: ListKind, bytes: &[u8]) -> ListContent {
    let text = String::from_utf8_lossy(bytes);
    match kind {
        ListKind::Hostlist => {
            let mut pool = HostlistPool::new();
            for line in text.split('\n') {
                pool.add_line(line);
            }
            ListContent::Hostlist(pool)
        }
        ListKind::Ipset => {
            let mut builder = IpSetBuilder::new();
            for line in text.split('\n') {
                builder.add_line(line);
            }
            ListContent::Ipset(builder.build().set)
        }
    }
}

/// Outcome of a parity `LoadHostList` reload attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// Signature unchanged — up to date (parity early return).
    UpToDate,
    /// Reloaded successfully; content swapped (parity `bChanged`).
    Changed,
    /// stat/open failure — the in-memory copy remains, the load is
    /// reported as success (parity `unchanged:` label: logs an
    /// error, returns true).
    InaccessibleRetained,
}

/// One loaded list file: identity + provenance + signature +
/// atomically swappable content.
#[derive(Clone, Debug)]
pub struct ListFile {
    /// Path exactly as given on the command line (provenance display).
    pub given_path: String,
    /// Resolved canonical path (parity `realpath`).
    pub canonical_path: PathBuf,
    /// Provenance tag.
    pub origin: Origin,
    signature: FileSignature,
    content: Arc<ListContent>,
}

impl ListFile {
    /// Parity `RegisterHostlist` preconditions (accessibility via
    /// `file_size`, `realpath`) + `AppendHostList` parse.
    pub fn load(kind: ListKind, path: &str, origin: Origin) -> Result<Self, DpiError> {
        // parity file_size accessibility check (before realpath)
        let signature = file_signature(Path::new(path))
            .map_err(|_| DpiError::ListFileInaccessible(path.to_owned()))?;
        // parity realpath
        let canonical_path =
            fs::canonicalize(path).map_err(|_| DpiError::ListFileInaccessible(path.to_owned()))?;
        let bytes = read_list_bytes(Path::new(path))?;
        Ok(Self {
            given_path: path.to_owned(),
            canonical_path,
            origin,
            signature,
            content: Arc::new(parse_content(kind, &bytes)),
        })
    }

    pub fn content(&self) -> &Arc<ListContent> {
        &self.content
    }

    pub fn signature(&self) -> FileSignature {
        self.signature
    }

    /// Parity `LoadHostList` reload attempt (see module docs and
    /// divergence 13).
    pub fn reload_if_changed(&mut self) -> Result<ReloadOutcome, DpiError> {
        // stat failure -> keep in-memory copy, report success
        // (parity `unchanged:` label)
        let fsig = match file_signature(&self.canonical_path) {
            Ok(f) => f,
            Err(_) => return Ok(ReloadOutcome::InaccessibleRetained),
        };
        if self.signature.matches(&fsig) {
            return Ok(ReloadOutcome::UpToDate);
        }
        // parity file_open_test probe: a failed open keeps the copy.
        // Aeris merges probe+read into one step: read failure after
        // a successful stat is a typed error with the content
        // RETAINED (divergence 13 — the reference would destroy the
        // pool and fail closed).
        let bytes = read_list_bytes(&self.canonical_path)?;
        self.content = Arc::new(parse_content(ListKind::from_content(&self.content), &bytes));
        self.signature = fsig;
        Ok(ReloadOutcome::Changed)
    }

    /// Parity desync.c:519-530 — the runtime auto-hostlist append, in
    /// REFERENCE ORDER: the in-memory pool add (`HostlistPoolAddStr`
    /// :519) FIRST, then the file append (`append_to_list_file` :524),
    /// then the inline signature refresh (`file_mod_signature` :529).
    ///
    /// A file-append failure leaves the in-memory add IN PLACE (parity
    /// :526-527: DLOG_PERROR + return — the pool mutation already
    /// happened); the caller reports the error. An `add_line` refusal
    /// (empty/comment line — unreachable for a tracked hostname, and
    /// first-wins duplicates are pre-filtered by the anti-duplicate
    /// recheck desync.c:515) skips the file append (parity :521-522
    /// return shape).
    pub fn append_auto_host(&mut self, host: &str) -> std::io::Result<()> {
        // 1. in-memory (parity :519 HostlistPoolAddStr)
        let next_content = match &*self.content {
            ListContent::Hostlist(pool) => {
                let mut pool = pool.clone();
                if !pool.add_line(host) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("auto hostlist: refused line '{host}'"),
                    ));
                }
                Arc::new(ListContent::Hostlist(pool))
            }
            ListContent::Ipset(_) => {
                // unreachable through the registry API (auto lists are
                // hostlists; кросс-видовая регистрация пути отвергается
                // `ListKindConflict` — AUD-T5-08); defensive.
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "auto hostlist append on a non-hostlist content",
                ));
            }
        };
        self.content = next_content;
        // 2. file (parity :524 append_to_list_file)
        append_auto_host(&self.canonical_path, host)?;
        // 3. signature (parity :529 file_mod_signature inline refresh)
        self.signature = file_signature(&self.canonical_path)?;
        Ok(())
    }
}

impl ListKind {
    fn from_content(content: &ListContent) -> Self {
        match content {
            ListContent::Hostlist(_) => ListKind::Hostlist,
            ListContent::Ipset(_) => ListKind::Ipset,
        }
    }

    /// The diagnostic spelling (AUD-T5-08 — the kind-conflict error).
    fn as_str(&self) -> &'static str {
        match self {
            ListKind::Hostlist => "hostlist",
            ListKind::Ipset => "ipset",
        }
    }
}

/// Shared handle: registry-level identity so several collections can
/// reference the same file (parity global `hostlist_files_search`
/// dedup by realpath) with interior mutability for reloads.
#[derive(Debug)]
pub struct SharedListFile {
    inner: Mutex<ListFile>,
}

impl SharedListFile {
    /// Snapshot of the current content (cheap `Arc` clone — the
    /// packet path never blocks on reloads).
    pub fn snapshot(&self) -> Arc<ListContent> {
        // Poison recovery: ListFile methods do not panic on bad
        // input; a poisoned lock still holds a consistent ListFile.
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.content.clone()
    }

    /// Parity `LoadHostList` through the shared handle.
    pub fn reload_if_changed(&self) -> Result<ReloadOutcome, DpiError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.reload_if_changed()
    }

    /// Parity desync.c:519-530 through the shared handle — the
    /// registry-level mutation surface for the engine runtime
    /// (10g-13 auto-hostlist learning). See [`ListFile::append_auto_host`]
    /// for the ordering and failure semantics.
    pub fn append_auto_host(&self, host: &str) -> std::io::Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.append_auto_host(host)
    }

    pub fn given_path(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.given_path.clone()
    }

    pub fn origin(&self) -> Origin {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.origin
    }
}

/// A registered list: shared file handle or anonymous inline content
/// (parity `hfile` with NULL filename for inline items).
#[derive(Clone, Debug)]
pub struct RegisteredList {
    /// Provenance tag.
    pub origin: Origin,
    /// Parity `b_autolist`: in auto lists an EXCEMPT match counts as
    /// exclusion (`HostlistCheck_`).
    pub is_autolist: bool,
    source: Source,
}

#[derive(Clone, Debug)]
enum Source {
    File(Arc<SharedListFile>),
    InlineHostlist(HostlistPool),
    InlineIpset(IpSet),
}

impl RegisteredList {
    /// The shared file handle (None for inline sources) — the engine
    /// runtime mutation surface (auto-hostlist append, parity
    /// desync.c:519-530; 10g-13).
    pub fn shared_file(&self) -> Option<&Arc<SharedListFile>> {
        match &self.source {
            Source::File(shared) => Some(shared),
            Source::InlineHostlist(_) | Source::InlineIpset(_) => None,
        }
    }

    /// Parity `HostlistCheck_` include/exclude search over one item.
    fn search_hostlist(&self, host: &str, no_match_subdomains: bool) -> HostlistSearch {
        match &self.source {
            Source::File(shared) => match &*shared.snapshot() {
                ListContent::Hostlist(pool) => pool.search(host, no_match_subdomains),
                // kind mismatch cannot happen through the registry API
                // (AUD-T5-08: кросс-видовая регистрация того же пути
                // отвергается `ListKindConflict` на регистрации).
                ListContent::Ipset(_) => HostlistSearch::NoMatch,
            },
            Source::InlineHostlist(pool) => pool.search(host, no_match_subdomains),
            Source::InlineIpset(_) => HostlistSearch::NoMatch,
        }
    }

    fn search_ipset(&self, addr: IpAddr) -> bool {
        match &self.source {
            Source::File(shared) => match &*shared.snapshot() {
                ListContent::Ipset(set) => set.contains(addr),
                ListContent::Hostlist(_) => false,
            },
            Source::InlineIpset(set) => set.contains(addr),
            Source::InlineHostlist(_) => false,
        }
    }
}

/// Registry of loaded list files with global realpath dedup (parity
/// `hostlist_files_search`/`ipset_files_search`).
#[derive(Clone, Debug, Default)]
pub struct ListRegistry {
    files: HashMap<PathBuf, Arc<SharedListFile>>,
}

impl ListRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parity `RegisterHostlist` (file branch): accessibility +
    /// realpath + GLOBAL dedup; returns the shared handle (a second
    /// registration of the same file reuses it). Collection-level
    /// duplicate detection is the caller's via
    /// [`add_to_collection`].
    pub fn register(
        &mut self,
        kind: ListKind,
        path: &str,
        origin: Origin,
        is_autolist: bool,
    ) -> Result<RegisteredList, DpiError> {
        // canonicalize first for the dedup key (parity: realpath
        // before global search); load() re-checks accessibility
        // (parity file_size before realpath — order preserved inside)
        let probe =
            fs::canonicalize(path).map_err(|_| DpiError::ListFileInaccessible(path.to_owned()))?;
        let shared = match self.files.entry(probe) {
            std::collections::hash_map::Entry::Occupied(o) => {
                // AUD-T5-08: кросс-видовая регистрация того же
                // канонического пути ОТКЛОНЯЕТСЯ явно — молчаливое
                // переиспользование первого вида оставляло поиск
                // второго вида вечным промахом (вид хранилища
                // определяется ПЕРВОЙ загрузкой). ARCHITECTURE:81:
                // «конфликтующие записи видимы».
                let existing_kind = ListKind::from_content(&o.get().snapshot());
                if existing_kind != kind {
                    return Err(DpiError::ListKindConflict {
                        path: path.to_owned(),
                        existing: existing_kind.as_str(),
                        requested: kind.as_str(),
                    });
                }
                o.get().clone()
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                let file = ListFile::load(kind, path, origin)?;
                let canonical = file.canonical_path.clone();
                // canonicalize() may differ from ListFile's own
                // canonicalization on weird inputs; the registry keys
                // on the probe result, the file keeps its own copy.
                debug_assert_eq!(&canonical, v.key());
                let shared = Arc::new(SharedListFile {
                    inner: Mutex::new(file),
                });
                v.insert(shared.clone());
                shared
            }
        };
        Ok(RegisteredList {
            origin,
            is_autolist,
            source: Source::File(shared),
        })
    }

    /// Parity `RegisterHostlist` (NULL-filename branch): an
    /// anonymous inline hostlist; each item goes through the same
    /// `addpool` line grammar (parity `AppendHostlistItem`).
    pub fn register_inline_hostlist(&self, items: &[String]) -> RegisteredList {
        let mut pool = HostlistPool::new();
        for item in items {
            pool.add_line(item);
        }
        RegisteredList {
            origin: Origin::Inline,
            is_autolist: false,
            source: Source::InlineHostlist(pool),
        }
    }

    /// Parity inline ipset branch: bad tokens are skipped with
    /// collected diagnostics (parity `DLOG_ERR` + continue).
    pub fn register_inline_ipset(&self, items: &[String]) -> (RegisteredList, Vec<String>) {
        let mut builder = IpSetBuilder::new();
        for item in items {
            builder.add_line(item);
        }
        let result = builder.build();
        (
            RegisteredList {
                origin: Origin::Inline,
                is_autolist: false,
                source: Source::InlineIpset(result.set),
            },
            result.bad_tokens,
        )
    }

    /// Parity `LoadAllHostLists`/`LoadAllIpsets`: reload every
    /// registered file; iteration continues past failures (parity
    /// `bres=false` accumulation) and the FIRST error is surfaced
    /// after the full walk. `changed` mirrors the parity `bChanged`
    /// flag.
    pub fn reload_all(&self) -> Result<ReloadReport, DpiError> {
        let mut changed = false;
        let mut first_error: Option<DpiError> = None;
        // deterministic order for diagnostics (HashMap is unordered)
        let mut paths: Vec<&PathBuf> = self.files.keys().collect();
        paths.sort();
        for path in paths {
            let shared = &self.files[path];
            match shared.reload_if_changed() {
                Ok(ReloadOutcome::Changed) => changed = true,
                Ok(_) => {}
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }
        if let Some(e) = first_error {
            return Err(e);
        }
        Ok(ReloadReport { changed })
    }
}

/// Parity `LoadAllHostLists` outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReloadReport {
    /// Parity `bChanged`: at least one file was reloaded.
    pub changed: bool,
}

/// Parity `hostlist_collection_search` + `hostlist_collection_add`:
/// the same file may not appear twice within ONE collection
/// (reference returns NULL -> registration error). Inline sources
/// are anonymous and never duplicate.
pub fn add_to_collection(
    collection: &mut Vec<RegisteredList>,
    list: RegisteredList,
) -> Result<(), DpiError> {
    if let Source::File(shared) = &list.source {
        let canonical = {
            let guard = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.canonical_path.clone()
        };
        let mut duplicate = false;
        for existing in collection.iter() {
            if let Source::File(s) = &existing.source {
                let guard = s.inner.lock().unwrap_or_else(|e| e.into_inner());
                if guard.canonical_path == canonical {
                    duplicate = true;
                    break;
                }
            }
        }
        if duplicate {
            return Err(DpiError::ListFileDuplicate {
                path: canonical.display().to_string(),
            });
        }
    }
    collection.push(list);
    Ok(())
}

/// Result of a parity `HostlistCheck_` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostlistCheckResult {
    /// Parity return value: `true` = apply fooling.
    pub matched: bool,
    /// Parity `excluded` out-parameter: an EXCEMPT match in an AUTO
    /// include list.
    pub excluded: bool,
}

/// Parity `HostlistCheck_`: exclusions FIRST, then the old-compat
/// empty-include pass, then includes (auto-list excempt = exclude).
/// Reload checks are the caller's job (parity `bSkipReloadCheck` +
/// `HostlistsReloadCheckForProfile` before checking — wire in 10e).
pub fn hostlist_check(
    include: &[RegisteredList],
    exclude: &[RegisteredList],
    host: &str,
    no_match_subdomains: bool,
) -> HostlistCheckResult {
    // excludes first
    for item in exclude {
        if item.search_hostlist(host, no_match_subdomains) == HostlistSearch::Matched {
            return HostlistCheckResult {
                matched: false,
                excluded: true,
            };
        }
    }
    // old behavior compat: all include lists empty -> passes
    if include.is_empty() {
        return HostlistCheckResult {
            matched: true,
            excluded: false,
        };
    }
    let mut excluded = false;
    for item in include {
        match item.search_hostlist(host, no_match_subdomains) {
            HostlistSearch::Matched => {
                return HostlistCheckResult {
                    matched: true,
                    excluded: false,
                };
            }
            HostlistSearch::Excempted => {
                // in auto list excempt = exclude
                if item.is_autolist {
                    excluded = true;
                }
            }
            HostlistSearch::NoMatch => {}
        }
    }
    HostlistCheckResult {
        matched: false,
        excluded,
    }
}

/// Parity `IpsetCheck_`: exclusions FIRST against the original AND
/// reversed addresses, then the old-compat empty-include pass, then
/// includes (original or reversed). Profile-level absence check
/// (`PROFILE_IPSETS_ABSENT -> true`) reduces to the empty-include
/// pass: both collections empty -> matched.
pub fn ipset_check(include: &[RegisteredList], exclude: &[RegisteredList], addr: IpAddr) -> bool {
    for item in exclude {
        if item.search_ipset(addr) {
            return false;
        }
    }
    if include.is_empty() {
        return true;
    }
    include.iter().any(|item| item.search_ipset(addr))
}

/// Reversed-address variant parity wrapper: the reference checks
/// `ipv4r/ipv6r` in ADDITION to the original inside every collection
/// walk (IpsetCheck_); callers (10e packet path) pass both slots.
/// Here: a convenience over two addresses.
pub fn ipset_check_dual(
    include: &[RegisteredList],
    exclude: &[RegisteredList],
    addr: IpAddr,
    reversed: IpAddr,
) -> bool {
    for item in exclude {
        if item.search_ipset(addr) || item.search_ipset(reversed) {
            return false;
        }
    }
    if include.is_empty() {
        return true;
    }
    include
        .iter()
        .any(|item| item.search_ipset(addr) || item.search_ipset(reversed))
}

/// Parity `append_to_list_file` (helpers.c): append `host\n` to the
/// auto hostlist file (fopen "at" semantics). The caller follows
/// with a reload (the signature changed — parity updates `mod_sig`
/// inline; Aeris detects the change on the next `reload_all`).
pub fn append_auto_host(path: &Path, host: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().append(true).open(path)?;
    writeln!(file, "{host}")?;
    Ok(())
}

/// Parity `IDX_HOSTLIST_AUTO` startup probes (nfqws.c:2710-2737),
/// BEFORE `RegisterHostlist`:
///
/// 1. `fopen(optarg, "a+b")` — create the file if missing, open for
///    append+read; failure -> "cannot create"
///    ([`DpiError::AutoHostlistCannotCreate`]).
/// 2. `is_gzip(F)` on the opened handle (gzip.c:102): seek to the
///    start, read 2 bytes, magic check. A seek/read failure or a
///    short read degrades to FALSE (parity: the `!fseek(...) &&
///    fread(...) == 2 && ...` short-circuit) — a freshly created
///    empty file is therefore NOT gzip. A gzip file ->
///    [`DpiError::AutoHostlistGzip`].
///
/// "Only one auto hostlist per profile" (nfqws.c:2712-2716) is
/// enforced by the slice 10a option grammar (a second
/// `--hostlist-auto` never reaches the runtime); this function
/// covers the two file-level probes.
pub fn probe_auto_hostlist(path: &Path) -> Result<(), DpiError> {
    use std::io::{Read, Seek, SeekFrom};
    // parity fopen "a+b": create-if-missing + append + read. On
    // Windows `append` forces writes to the end while reads stay
    // positionable — the observable parity (create/read/probe)
    // holds.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(|_| DpiError::AutoHostlistCannotCreate(path.display().to_string()))?;
    // parity is_gzip: failures degrade to "not gzip"
    let magic = if file.seek(SeekFrom::Start(0)).is_ok() {
        let mut buf = [0u8; 2];
        match file.read(&mut buf) {
            Ok(2) => Some(buf),
            _ => None,
        }
    } else {
        None
    };
    if magic.is_some_and(|m| m == [0x1F, 0x8B]) {
        return Err(DpiError::AutoHostlistGzip(path.display().to_string()));
    }
    Ok(())
}

/// Parity startup sequence for `--hostlist-auto`: probes first
/// ([`probe_auto_hostlist`]), then `RegisterHostlist(dp, false,
/// optarg, true)` — the auto slot carries `bIsAuto=true` (excempt
/// counts as exclusion, see [`RegisteredList::is_autolist`]).
pub fn register_auto_hostlist(
    registry: &mut ListRegistry,
    path: &str,
) -> Result<RegisteredList, DpiError> {
    probe_auto_hostlist(Path::new(path))?;
    registry.register(ListKind::Hostlist, path, Origin::Auto, true)
}

/// Expiry helper parity: `HostFailPool` entries expire at
/// `boottime + fail_time` (desync.c `HostFailPoolAdd`); negative
/// fail_time degrades to "now" (the reference multiplies by
/// 1'000'000 into a timespec — negative values are not produced by
/// the option grammar anyway).
pub fn expire_after(now: SystemTime, fail_time_secs: i64) -> SystemTime {
    now + Duration::from_secs(fail_time_secs.max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aeris-dpi-10b-{tag}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write_list(path: &Path, content: &str) {
        let mut f = fs::File::create(path).expect("create list");
        f.write_all(content.as_bytes()).expect("write list");
    }

    #[test]
    fn signature_and_gzip_probe() {
        assert!(looks_gzip(&[0x1F, 0x8B, 0x00]));
        assert!(!looks_gzip(&[0x1F, 0x8C]));
        assert!(!looks_gzip(&[]));
    }

    #[test]
    fn load_plain_hostlist_and_check() {
        let dir = temp_dir("load-plain");
        let path = dir.join("list.txt");
        write_list(&path, "example.com\nsub.example.org\n");
        let mut reg = ListRegistry::new();
        let list = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        let mut include = vec![];
        add_to_collection(&mut include, list).unwrap();
        let res = hostlist_check(&include, &[], "example.com", false);
        assert!(res.matched);
        let res = hostlist_check(&include, &[], "other.net", false);
        assert!(!res.matched);
        // suffix matching through the registry: the pool holds
        // "sub.example.org", so a DEEPER host matches by stripping
        // leading labels (parity SearchHostList)
        let res = hostlist_check(&include, &[], "x.y.sub.example.org", false);
        assert!(res.matched);
        // a same-level sibling does NOT match (no superdomain entry)
        let res = hostlist_check(&include, &[], "www.example.org", false);
        assert!(!res.matched);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_gzip_hostlist() {
        let dir = temp_dir("load-gzip");
        let path = dir.join("list.gz");
        // synthesize a gzip member with flate2's WRITER (test-only;
        // the crate is already a dependency)
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(b"gzexample.com\n!gzsecret.com\n")
            .unwrap();
        let gz = encoder.finish().unwrap();
        fs::write(&path, &gz).unwrap();
        let mut reg = ListRegistry::new();
        let list = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        let mut include = vec![];
        add_to_collection(&mut include, list).unwrap();
        assert!(hostlist_check(&include, &[], "gzexample.com", false).matched);
        // excempt entry works through gzip too
        let res = hostlist_check(&include, &[], "gzsecret.com", false);
        assert!(!res.matched);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_ipset_and_membership() {
        let dir = temp_dir("load-ipset");
        let path = dir.join("ips.txt");
        write_list(
            &path,
            "10.0.0.0/8\n192.168.0.0/16\nbad-token-here\n::1/128\n",
        );
        let mut reg = ListRegistry::new();
        let list = reg
            .register(
                ListKind::Ipset,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        let mut include = vec![];
        add_to_collection(&mut include, list).unwrap();
        assert!(ipset_check(
            &include,
            &[],
            IpAddr::V4("10.1.2.3".parse().unwrap())
        ));
        assert!(!ipset_check(
            &include,
            &[],
            IpAddr::V4("11.1.2.3".parse().unwrap())
        ));
        // exclude-first parity
        let mut exclude = vec![];
        let excl_path = dir.join("excl.txt");
        write_list(&excl_path, "10.1.0.0/16\n");
        let excl = reg
            .register(
                ListKind::Ipset,
                excl_path.to_str().unwrap(),
                Origin::User,
                false,
            )
            .unwrap();
        add_to_collection(&mut exclude, excl).unwrap();
        assert!(!ipset_check(
            &include,
            &exclude,
            IpAddr::V4("10.1.2.3".parse().unwrap())
        ));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_include_collection_passes_parity() {
        // parity old-compat: empty include collection -> true
        assert!(hostlist_check(&[], &[], "anything.com", false).matched);
        assert!(ipset_check(
            &[],
            &[],
            IpAddr::V4("1.2.3.4".parse().unwrap())
        ));
        // but excludes still win when include is empty? parity:
        // excludes are checked FIRST, so yes:
        let dir = temp_dir("empty-include");
        let path = dir.join("excl.txt");
        write_list(&path, "anything.com\n");
        let mut reg = ListRegistry::new();
        let excl = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::User,
                false,
            )
            .unwrap();
        let mut exclude = vec![];
        add_to_collection(&mut exclude, excl).unwrap();
        let res = hostlist_check(&[], &exclude, "anything.com", false);
        assert!(!res.matched);
        assert!(res.excluded);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn auto_list_excempt_counts_as_exclude() {
        let dir = temp_dir("auto-excempt");
        let path = dir.join("auto.txt");
        write_list(&path, "!secret.com\npublic.com\n");
        let mut reg = ListRegistry::new();
        let list = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Auto,
                true,
            )
            .unwrap();
        let mut include = vec![];
        add_to_collection(&mut include, list).unwrap();
        let res = hostlist_check(&include, &[], "secret.com", false);
        assert!(!res.matched);
        assert!(res.excluded, "excempt in an AUTO list = exclude");
        let res = hostlist_check(&include, &[], "public.com", false);
        assert!(res.matched);
        // the same list WITHOUT the autolist flag: excempt is ignored
        let list2 = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Auto,
                false,
            )
            .unwrap();
        let mut include2 = vec![];
        add_to_collection(&mut include2, list2).unwrap();
        let res = hostlist_check(&include2, &[], "secret.com", false);
        assert!(!res.matched);
        assert!(!res.excluded);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn global_dedup_and_collection_duplicate_error() {
        let dir = temp_dir("dedup");
        let path = dir.join("list.txt");
        write_list(&path, "example.com\n");
        let mut reg = ListRegistry::new();
        let a = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        let mut include = vec![];
        add_to_collection(&mut include, a).unwrap();
        // second registration of the SAME file reuses the handle...
        let b = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        // ...but the same collection rejects it (parity
        // hostlist_collection_search)
        let err = add_to_collection(&mut include, b.clone()).unwrap_err();
        assert!(matches!(err, DpiError::ListFileDuplicate { .. }));
        // a DIFFERENT collection accepts it
        let mut exclude = vec![];
        add_to_collection(&mut exclude, b).unwrap();
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reload_change_detected_and_inaccessible_retained() {
        let dir = temp_dir("reload");
        let path = dir.join("list.txt");
        write_list(&path, "first.com\n");
        let mut reg = ListRegistry::new();
        let list = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        let mut include = vec![];
        add_to_collection(&mut include, list).unwrap();
        // unchanged -> UpToDate
        assert!(!reg.reload_all().unwrap().changed);
        // changed content -> Changed + new membership
        write_list(&path, "second.com\n");
        // mtime granularity may hide quick writes on some filesystems;
        // the size changed here (9 -> 11 bytes) which the signature
        // also covers
        let report = reg.reload_all().unwrap();
        assert!(report.changed);
        assert!(hostlist_check(&include, &[], "second.com", false).matched);
        assert!(!hostlist_check(&include, &[], "first.com", false).matched);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn inline_registrations() {
        let reg = ListRegistry::new();
        // hostlist inline: items through the addpool grammar
        let list =
            reg.register_inline_hostlist(&["inline.com".to_owned(), "^strict.example".to_owned()]);
        let mut include = vec![];
        add_to_collection(&mut include, list).unwrap();
        assert!(hostlist_check(&include, &[], "inline.com", false).matched);
        // strict on suffix iteration -> negative (parity)
        assert!(!hostlist_check(&include, &[], "sub.strict.example", false).matched);
        assert!(hostlist_check(&include, &[], "strict.example", false).matched);
        // ipset inline with a bad token: skipped + diagnosed
        let (list, bad) =
            reg.register_inline_ipset(&["10.0.0.0/8".to_owned(), "garbage".to_owned()]);
        assert_eq!(bad, vec!["garbage".to_owned()]);
        let mut ips = vec![];
        add_to_collection(&mut ips, list).unwrap();
        assert!(ipset_check(
            &ips,
            &[],
            IpAddr::V4("10.9.9.9".parse().unwrap())
        ));
    }

    #[test]
    fn append_auto_host_format_parity() {
        // parity append_to_list_file: "host\n" append mode
        let dir = temp_dir("append");
        let path = dir.join("auto.txt");
        write_list(&path, "existing.com\n");
        append_auto_host(&path, "newly-failing.com").unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content, "existing.com\nnewly-failing.com\n");
        fs::remove_dir_all(&dir).ok();
    }

    /// 10g-13: the runtime append through the shared handle — parity
    /// desync.c:519-530: in-memory pool add FIRST, file append, then
    /// the signature refresh. The in-memory add must be LIVE on the
    /// very next `hostlist_check` (the matching path snapshots the
    /// shared content — `RegisteredList::search_hostlist`).
    #[test]
    fn shared_append_auto_host_runtime_parity() {
        let dir = temp_dir("shared-append");
        let path = dir.join("auto.txt");
        write_list(&path, "existing.com\n");
        let mut reg = ListRegistry::new();
        let list = register_auto_hostlist(&mut reg, path.to_str().unwrap()).unwrap();
        let shared = list.shared_file().unwrap().clone();
        // before: the failing host does NOT match
        assert!(
            !hostlist_check(std::slice::from_ref(&list), &[], "newly-failing.com", false).matched
        );
        shared.append_auto_host("newly-failing.com").unwrap();
        // in-memory: LIVE match on the next check (the registry-side
        // learning effect — the profile now fools this host)
        let res = hostlist_check(std::slice::from_ref(&list), &[], "newly-failing.com", false);
        assert!(res.matched);
        // file: appended in parity format
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content, "existing.com\nnewly-failing.com\n");
        // suffix semantics ride the same pool path: a deeper host of
        // the learned entry matches too
        let res = hostlist_check(
            std::slice::from_ref(&list),
            &[],
            "x.newly-failing.com",
            false,
        );
        assert!(res.matched);
        fs::remove_dir_all(&dir).ok();
    }

    /// 10g-13: an `add_line` refusal (empty/comment line) leaves the
    /// content UNCHANGED and surfaces a typed error (the file append
    /// never runs — parity the :521-522 return shape).
    #[test]
    fn shared_append_auto_host_refuses_bad_line() {
        let dir = temp_dir("shared-append-bad");
        let path = dir.join("auto.txt");
        write_list(&path, "existing.com\n");
        let mut reg = ListRegistry::new();
        let list = register_auto_hostlist(&mut reg, path.to_str().unwrap()).unwrap();
        let shared = list.shared_file().unwrap().clone();
        let err = shared.append_auto_host("#comment");
        assert!(err.is_err());
        // content unchanged — in memory and on disk
        assert!(!hostlist_check(&[list], &[], "#comment", false).matched);
        assert_eq!(fs::read_to_string(&path).unwrap(), "existing.com\n");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_file_registration_error() {
        let mut reg = ListRegistry::new();
        let err = reg.register(
            ListKind::Hostlist,
            "definitely-missing-aeris-10b.txt",
            Origin::Distribution,
            false,
        );
        assert!(matches!(err, Err(DpiError::ListFileInaccessible(_))));
    }

    /// AUD-T5-08 регрессия: кросс-видовая регистрация ОДНОГО
    /// канонического пути явно отклоняется (ARCHITECTURE:81
    /// «конфликтующие записи видимы»). До фикса: вторая регистрация
    /// молча переиспользовала первый вид, а поиск второго вида
    /// всегда промахивался (вид хранилища определяется ПЕРВОЙ
    /// загрузкой).
    #[test]
    fn cross_kind_registration_of_one_path_is_rejected() {
        let dir = temp_dir("kind-conflict");
        let path = dir.join("dual.txt");
        write_list(&path, "example.com\n");
        let mut reg = ListRegistry::new();
        // 1. hostlist — успех; поиск жив.
        let hl = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        assert!(hostlist_check(&[hl], &[], "example.com", false).matched);
        // 2. ТОТ ЖЕ путь как ipset — явный отказ (полям — сверка).
        let err = reg.register(
            ListKind::Ipset,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        );
        assert!(
            matches!(err, Err(DpiError::ListKindConflict { .. })),
            "ожидался явный отказ кросс-видовой регистрации"
        );
        if let Err(DpiError::ListKindConflict {
            path: p,
            existing,
            requested,
        }) = &err
        {
            assert_eq!(p, path.to_str().unwrap());
            assert_eq!(*existing, "hostlist");
            assert_eq!(*requested, "ipset");
        }
        // 3. Первый вид жив (отказ ничего не тронул); повторная
        //    одноименная регистрация — дедуп (успех).
        let hl2 = reg
            .register(
                ListKind::Hostlist,
                path.to_str().unwrap(),
                Origin::Distribution,
                false,
            )
            .unwrap();
        assert!(hostlist_check(&[hl2], &[], "example.com", false).matched);
        fs::remove_dir_all(&dir).ok();
    }

    /// AUD-T5-08 — ОБРАТНОЕ направление (ipset → hostlist): симметрия
    /// гейта.
    #[test]
    fn cross_kind_registration_ipset_first_is_rejected() {
        let dir = temp_dir("kind-conflict-rev");
        let path = dir.join("dual-rev.txt");
        write_list(&path, "10.0.0.0/8\n");
        let mut reg = ListRegistry::new();
        reg.register(
            ListKind::Ipset,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        )
        .unwrap();
        let err = reg.register(
            ListKind::Hostlist,
            path.to_str().unwrap(),
            Origin::Distribution,
            false,
        );
        assert!(matches!(err, Err(DpiError::ListKindConflict { .. })));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn auto_hostlist_probe_creates_missing_file() {
        // parity fopen "a+b": a missing file is CREATED (empty) and
        // the probe passes
        let dir = temp_dir("auto-probe");
        let path = dir.join("auto-new.txt");
        assert!(!path.exists());
        probe_auto_hostlist(&path).unwrap();
        assert!(path.exists());
        assert_eq!(fs::read(&path).unwrap(), b"");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn auto_hostlist_probe_rejects_gzip() {
        let dir = temp_dir("auto-probe-gz");
        let path = dir.join("auto.txt");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"example.com\n").unwrap();
        fs::write(&path, encoder.finish().unwrap()).unwrap();
        let err = probe_auto_hostlist(&path).unwrap_err();
        assert!(matches!(err, DpiError::AutoHostlistGzip(_)));
        // a plain file passes
        let plain = dir.join("plain.txt");
        write_list(&plain, "example.com\n");
        probe_auto_hostlist(&plain).unwrap();
        // an unwritable location -> cannot create
        let err = probe_auto_hostlist(&dir.join("no-such-dir-10c/auto.txt")).unwrap_err();
        assert!(matches!(err, DpiError::AutoHostlistCannotCreate(_)));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn register_auto_hostlist_tags_and_registers() {
        let dir = temp_dir("auto-register");
        let path = dir.join("auto.txt");
        write_list(&path, "!secret.com\npublic.com\n");
        let mut reg = ListRegistry::new();
        let list = register_auto_hostlist(&mut reg, path.to_str().unwrap()).unwrap();
        assert_eq!(list.origin, Origin::Auto);
        assert!(list.is_autolist, "parity bIsAuto=true");
        let mut include = vec![];
        add_to_collection(&mut include, list).unwrap();
        // excempt in an auto list = exclude (10b semantics, wired
        // through the auto registration path)
        let res = hostlist_check(&include, &[], "secret.com", false);
        assert!(!res.matched);
        assert!(res.excluded);
        // a missing file is CREATED by the probe, then registers as
        // an empty auto list
        let fresh = dir.join("fresh-auto.txt");
        let list2 = register_auto_hostlist(&mut reg, fresh.to_str().unwrap()).unwrap();
        assert!(list2.is_autolist);
        assert!(fresh.exists());
        fs::remove_dir_all(&dir).ok();
    }
}
