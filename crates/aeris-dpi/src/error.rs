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

    /// Slice 10b: reading or decompressing a list file failed
    /// (parity `AppendHostList`/`AppendIpset` I/O and zlib errors;
    /// gzip via flate2 — owner decision 27.12).
    #[error("cannot read list file '{path}': {source}")]
    ListFileRead {
        path: String,
        source: std::io::Error,
    },
}

/// Manual `PartialEq`: every variant compares by its payload except
/// [`DpiError::ConfigFileRead`] and [`DpiError::ListFileRead`],
/// whose `std::io::Error` sources do not implement `PartialEq` —
/// these compare by path only (the source stays available via
/// `Error::source()` for diagnostics).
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
            (Self::ListFileRead { path: p1, .. }, Self::ListFileRead { path: p2, .. }) => p1 == p2,
            _ => false,
        }
    }
}

impl Eq for DpiError {}
