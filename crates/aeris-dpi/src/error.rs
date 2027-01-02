//! Typed errors of the DPI strategy grammar (workspace convention:
//! typed errors, no secret leakage).

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DpiError {
    /// Option not present in the Windows (CYGWIN) option catalog —
    /// parity: the reference getopt rejects unknown long options.
    #[error("unknown option: {0}")]
    UnknownOption(String),

    /// `--name[=value]` given a value where the catalog kind is
    /// no-argument (parity: getopt "option doesn't allow an argument").
    #[error("option {0} does not take an argument")]
    UnexpectedArgument(String),

    /// Required-argument option without a value (neither `=value`
    /// nor a following token).
    #[error("option {0} requires an argument")]
    MissingArgument(String),

    /// Value rejected by the option grammar (reason is a static
    /// description; the offending value is included for diagnostics).
    #[error("invalid value for {option}: {value:?} ({reason})")]
    InvalidValue {
        option: &'static str,
        value: String,
        reason: &'static str,
    },

    /// `--import=<name>` referenced a template that was never
    /// declared (parity: "template '%s' not found").
    #[error("template '{0}' not found")]
    TemplateNotFound(String),

    /// A `--template` profile with an already-present name
    /// (parity: "template '%s' already present").
    #[error("template '{0}' already present")]
    TemplateDuplicate(String),

    /// `dp_copy` parity: an autohostlist replacement through
    /// template import is not supported (parity: "autohostlist
    /// replacement is not supported").
    #[error("autohostlist replacement is not supported")]
    AutoHostlistReplacement,

    /// `--filter-applist` referenced an undeclared `--applist`
    /// (parity: "non-existent app list '%s'").
    #[error("non-existent app list '{0}'")]
    ApplistNotFound(String),

    /// Config-file (`@file`/`$file`) mode failed to read the file.
    #[error("cannot read config file '{path}': {source}")]
    ConfigFileRead {
        path: String,
        source: std::io::Error,
    },

    /// Unterminated quote in the token stream (tokenizer divergence
    /// note: the reference wordexp reports its own errors).
    #[error("unterminated quote in argument list")]
    UnterminatedQuote,

    /// A token that is not an option (parity: the reference getopt
    /// loop exits with help on any positional argument).
    #[error("unexpected argument: {0}")]
    UnexpectedToken(String),

    /// A `--blob` name already declared (parity: "duplicate blob
    /// name '%s'"; default-blob collisions are a runtime concern —
    /// slice 10c).
    #[error("duplicate blob name '{0}'")]
    DuplicateBlob(String),

    /// `--chdir` without a value and without the `EXEDIR` fallback
    /// resolved (parity: "chdir: directory unknown"; the reference
    /// resolves the env fallback at parse time, Aeris defers it to
    /// the runtime — lib.rs divergence note 6).
    #[error("chdir: directory unknown")]
    ChdirUnknown,

    /// Slice 10b: a list file failed the registration
    /// accessibility/realpath checks (parity `RegisterHostlist`:
    /// `file_size` failure or `realpath` failure — "cannot access
    /// hostlist/ipset file").
    #[error("cannot access list file '{0}'")]
    ListFileInaccessible(String),

    /// Slice 10b: the same list file registered twice within one
    /// collection (parity `hostlist_collection_search`/
    /// `ipset_collection_search` duplicate rejection).
    #[error("list file '{path}' is already registered in this collection")]
    ListFileDuplicate { path: String },

    /// AUD-T5-08: один и тот же канонический файл списка зарегистрирован
    /// под ДВУМЯ видами (hostlist и ipset) — конфликт ВИДИМ
    /// (ARCHITECTURE:81 «конфликтующие записи видимы»). Молчаливое
    /// переиспользование первого вида делало поиск второго вида
    /// всегда промахом (вид хранилища определяется ПЕРВЫМ
    /// регистрации); отказ fail-closed.
    #[error(
        "list file '{path}' is already registered as {existing}, cannot register as {requested}"
    )]
    ListKindConflict {
        path: String,
        existing: &'static str,
        requested: &'static str,
    },

    /// Slice 10b: reading or decompressing a list file failed
    /// (parity `AppendHostList`/`AppendIpset` I/O and zlib errors;
    /// gzip via flate2 — owner decision 27.12).
    #[error("cannot read list file '{path}': {source}")]
    ListFileRead {
        path: String,
        source: std::io::Error,
    },

    // -- slice 10c (Lua runtime, blobs, applist, auto-hostlist) --
    /// Slice 10c: a blob file source failed the accessibility/size
    /// checks (parity `load_blob_to_collection`: fopen failure or
    /// `offset >= file size` — "could not load blob").
    #[error("cannot read blob file '{path}'{offset}")]
    BlobFileUnreadable {
        path: String,
        /// Rendered offset note ("" when no offset was given).
        offset: String,
    },

    /// Slice 10c: a hex blob literal was rejected (odd length,
    /// non-hex characters, or overflow beyond `MAX_BLOB_SIZE` —
    /// lib.rs divergence note 20: the reference truncates silently,
    /// Aeris fails explicitly).
    #[error("invalid hex blob '{name}': {reason}")]
    BlobHexInvalid { name: String, reason: &'static str },

    /// Slice 10c: a lua init script failed to load or execute
    /// (parity `luaL_doZfile`/`luaL_dostring` errors surfaced via
    /// `lua_perror` + init failure). Compared by path only — the
    /// mlua error source does not implement `PartialEq`.
    #[error("lua script '{path}' failed: {source}")]
    LuaScript { path: String, source: mlua::Error },

    /// Slice 10c: a lua init file (or its `.gz` variant) is not
    /// accessible (parity `lua_test_init_script_files`: "LUA file
    /// '%s' or '%s.gz' not accessible").
    #[error("lua file '{0}' or '{0}.gz' not accessible")]
    LuaScriptFileMissing(String),

    /// Slice 10c: a `--lua-desync` function does not exist as a
    /// global Lua function after the init scripts ran (parity
    /// `lua_desync_functions_exist`: "desync function '%s' does not
    /// exist").
    #[error("desync function '{0}' does not exist")]
    LuaFunctionMissing(String),

    /// 10e-единца 6б: a desync technique call failed at RUNTIME
    /// (parity desync.c:1104 missing function / :1112 unresolvable
    /// blob / :1126 pcall error / :1128 bad result — the driver
    /// passes the packet unmodified, :1197-1201; the error carries
    /// diagnostics only). `reason` renders the mlua error or the
    /// result-protocol violation.
    #[error("desync function '{func}' failed: {reason}")]
    LuaDesyncCallFailed { func: String, reason: String },

    /// Slice 10c: sandbox confinement — a path resolved outside the
    /// writable dir (lib.rs divergence note 16: the reference io
    /// library is unrestricted; Aeris confines FS access to the
    /// explicit writable dir).
    #[error("sandbox: path '{0}' is outside the writable dir")]
    SandboxPathOutside(String),

    /// Slice 10c: reading an applist file failed (parity
    /// `applist_load_file` fopen failure). Compared by path only —
    /// the io source does not implement `PartialEq`.
    #[error("cannot read applist file '{path}': {source}")]
    ApplistFileRead {
        path: String,
        source: std::io::Error,
    },

    /// Slice 10c: an applist file line exceeds `APP_PATH_MAX`
    /// (parity: a line without '\n' before EOF longer than the
    /// buffer — "line too long").
    #[error("applist file '{path}': line exceeds {max} characters")]
    ApplistLineTooLong { path: String, max: usize },

    /// Slice 10c: an applist file line that reached
    /// `applist_add_process` is not valid UTF-8 (parity
    /// `MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS)` failure
    /// inside `normalize_process_name` — the reference fails the
    /// spec load silently; Aeris reports the file). Comment/empty
    /// lines are never validated (parity: the trim/# checks precede
    /// the conversion).
    #[error("applist file '{path}': invalid UTF-8 in a process name")]
    ApplistInvalidUtf8 { path: String },

    /// Slice 10c: a process name could not be normalized (empty
    /// input or a basename ending with a separator — parity
    /// `normalize_process_name` returning NULL, which fails the
    /// spec load silently). The reference has no distinct message;
    /// Aeris keeps a typed error for diagnostics.
    #[error("applist '{list}': invalid process name '{name}'")]
    ApplistProcessInvalid { list: String, name: String },

    /// Slice 10c: the auto hostlist file cannot be created or
    /// appended (parity `IDX_HOSTLIST_AUTO` `fopen "a+b"` probe —
    /// "cannot create").
    #[error("cannot create auto hostlist file '{0}'")]
    AutoHostlistCannotCreate(String),

    /// Slice 10c: gzipped auto hostlists are not supported (parity
    /// `IDX_HOSTLIST_AUTO` gzip probe — "gzipped auto hostlists are
    /// not supported").
    #[error("gzipped auto hostlists are not supported: '{0}'")]
    AutoHostlistGzip(String),

    // -- slice 10d (WinDivert filter construction) --
    /// Slice 10d: no port/icmp/ipp/raw-part filter was specified
    /// (parity `nfqws.c` intercept path: "windivert filter : must
    /// specify port or/and partial raw filter").
    #[error("windivert filter : must specify port or/and partial raw filter")]
    FilterEmpty,

    /// Slice 10d: the constructed filter (or a raw file source beyond
    /// the `WINDIVERT_MAX` budget) exceeds the limit (lib.rs divergence
    /// note 22: the reference truncates silently via `snprintf`, Aeris
    /// fails explicitly).
    #[error("windivert filter exceeds {max} bytes (got {len})")]
    FilterTooLarge { len: usize, max: usize },

    /// Slice 10d: a raw filter file source (`@path`) could not be read
    /// (parity `load_file_or_exit`: "could not read '%s'").
    #[error("could not read '{path}'")]
    WindivertFilterFile {
        path: String,
        source: std::io::Error,
    },

    /// Slice 10e-4c: a checksum-fix helper received a buffer too short
    /// for the header it must rewrite (parity has no bounds checks —
    /// C struct fields; Aeris fails explicitly, D-36 discipline).
    #[error("checksum buffer too short: need {need} bytes, got {len}")]
    ChecksumBufferTooShort { need: usize, len: usize },
}

/// Manual `PartialEq`: every variant compares by its payload except
/// [`DpiError::ConfigFileRead`], [`DpiError::ListFileRead`],
/// [`DpiError::ApplistFileRead`] (io sources do not implement
/// `PartialEq`) and [`DpiError::LuaScript`] (the mlua error does not
/// implement `PartialEq`) — these compare by path only (the source
/// stays available via `Error::source()` for diagnostics).
impl PartialEq for DpiError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::UnknownOption(a), Self::UnknownOption(b)) => a == b,
            (Self::UnexpectedArgument(a), Self::UnexpectedArgument(b)) => a == b,
            (Self::MissingArgument(a), Self::MissingArgument(b)) => a == b,
            (
                Self::InvalidValue {
                    option: o1,
                    value: v1,
                    reason: r1,
                },
                Self::InvalidValue {
                    option: o2,
                    value: v2,
                    reason: r2,
                },
            ) => o1 == o2 && v1 == v2 && r1 == r2,
            (Self::TemplateNotFound(a), Self::TemplateNotFound(b)) => a == b,
            (Self::TemplateDuplicate(a), Self::TemplateDuplicate(b)) => a == b,
            (Self::AutoHostlistReplacement, Self::AutoHostlistReplacement) => true,
            (Self::ApplistNotFound(a), Self::ApplistNotFound(b)) => a == b,
            (Self::ConfigFileRead { path: p1, .. }, Self::ConfigFileRead { path: p2, .. }) => {
                p1 == p2
            }
            (Self::UnterminatedQuote, Self::UnterminatedQuote) => true,
            (Self::UnexpectedToken(a), Self::UnexpectedToken(b)) => a == b,
            (Self::DuplicateBlob(a), Self::DuplicateBlob(b)) => a == b,
            (Self::ChdirUnknown, Self::ChdirUnknown) => true,
            (Self::ListFileInaccessible(a), Self::ListFileInaccessible(b)) => a == b,
            (Self::ListFileDuplicate { path: p1 }, Self::ListFileDuplicate { path: p2 }) => {
                p1 == p2
            }
            (
                Self::ListKindConflict {
                    path: p1,
                    existing: e1,
                    requested: r1,
                },
                Self::ListKindConflict {
                    path: p2,
                    existing: e2,
                    requested: r2,
                },
            ) => p1 == p2 && e1 == e2 && r1 == r2,
            (Self::ListFileRead { path: p1, .. }, Self::ListFileRead { path: p2, .. }) => p1 == p2,
            (
                Self::BlobFileUnreadable {
                    path: p1,
                    offset: o1,
                },
                Self::BlobFileUnreadable {
                    path: p2,
                    offset: o2,
                },
            ) => p1 == p2 && o1 == o2,
            (
                Self::BlobHexInvalid {
                    name: n1,
                    reason: r1,
                },
                Self::BlobHexInvalid {
                    name: n2,
                    reason: r2,
                },
            ) => n1 == n2 && r1 == r2,
            (Self::LuaScript { path: p1, .. }, Self::LuaScript { path: p2, .. }) => p1 == p2,
            (Self::LuaScriptFileMissing(a), Self::LuaScriptFileMissing(b)) => a == b,
            (Self::LuaFunctionMissing(a), Self::LuaFunctionMissing(b)) => a == b,
            (Self::SandboxPathOutside(a), Self::SandboxPathOutside(b)) => a == b,
            (Self::ApplistFileRead { path: p1, .. }, Self::ApplistFileRead { path: p2, .. }) => {
                p1 == p2
            }
            (
                Self::ApplistLineTooLong { path: p1, max: m1 },
                Self::ApplistLineTooLong { path: p2, max: m2 },
            ) => p1 == p2 && m1 == m2,
            (Self::ApplistInvalidUtf8 { path: p1 }, Self::ApplistInvalidUtf8 { path: p2 }) => {
                p1 == p2
            }
            (
                Self::ApplistProcessInvalid { list: l1, name: n1 },
                Self::ApplistProcessInvalid { list: l2, name: n2 },
            ) => l1 == l2 && n1 == n2,
            (Self::AutoHostlistCannotCreate(a), Self::AutoHostlistCannotCreate(b)) => a == b,
            (Self::AutoHostlistGzip(a), Self::AutoHostlistGzip(b)) => a == b,
            (Self::FilterEmpty, Self::FilterEmpty) => true,
            (
                Self::FilterTooLarge { len: l1, max: m1 },
                Self::FilterTooLarge { len: l2, max: m2 },
            ) => l1 == l2 && m1 == m2,
            (
                Self::WindivertFilterFile { path: p1, .. },
                Self::WindivertFilterFile { path: p2, .. },
            ) => p1 == p2,
            (
                Self::ChecksumBufferTooShort { need: n1, len: l1 },
                Self::ChecksumBufferTooShort { need: n2, len: l2 },
            ) => n1 == n2 && l1 == l2,
            _ => false,
        }
    }
}

impl Eq for DpiError {}
