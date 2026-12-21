//! Typed errors. Diagnostics carry field paths only, never supplied values:
//! config values may contain secrets (headers, keys), matching the
//! `aeris-config` convention.

use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// `mode` is not one of `""`, `auto`, `packet-up`, `stream-up`, `stream-one`.
    InvalidMode,
    /// A placement field carries a value outside its allowed set.
    InvalidPlacement { field: &'static str },
    /// A placement value is valid in general but not allowed for this field
    /// (e.g. `queryInHeader` for `session-placement`).
    PlacementNotAllowed { field: &'static str },
    /// `uplink-http-method` is `GET` outside `packet-up` mode.
    UplinkMethodNotAllowed,
    /// `headers` contains a `host` key (case-insensitive), which the reference
    /// rejects because the Host header is derived from `host`/`servername`.
    HeaderHostConflict,
    /// A range spec is malformed, negative, inverted, or outside u32.
    InvalidRange { field: &'static str },
    /// A range that must be strictly positive is not (e.g. `sc-max-each-post-bytes`).
    RangeMustBePositive { field: &'static str },
    /// The session ID table/length combination admits fewer than 2^31 IDs.
    SessionSpaceTooSmall,
    /// `session-length` minimum is not greater than zero.
    SessionLengthTooSmall,
    /// The session ID table contains non-ASCII bytes.
    SessionTableNonAscii,
    /// `x-padding-method` is not `repeat-x` or `tokenish`.
    InvalidPaddingMethod { field: &'static str },
    /// The OS entropy source failed (fail-closed; the references ignore this,
    /// which is unreachable in practice but not in Rust's type system).
    Entropy,
    /// UUID generation failed.
    Uuid,
    /// A value that must be UTF-8 was not (infallible for our charsets; kept
    /// for exhaustive error handling).
    InvalidUtf8,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMode => write!(f, "aeris-xhttp: unsupported mode"),
            Self::InvalidPlacement { field } => {
                write!(f, "aeris-xhttp: unsupported value for `{field}`")
            }
            Self::PlacementNotAllowed { field } => {
                write!(f, "aeris-xhttp: placement not allowed for `{field}`")
            }
            Self::UplinkMethodNotAllowed => write!(
                f,
                "aeris-xhttp: `uplink-http-method` GET is only allowed in packet-up mode"
            ),
            Self::HeaderHostConflict => {
                write!(f, "aeris-xhttp: `headers` must not contain a `host` key")
            }
            Self::InvalidRange { field } => {
                write!(f, "aeris-xhttp: invalid range for `{field}`")
            }
            Self::RangeMustBePositive { field } => {
                write!(
                    f,
                    "aeris-xhttp: range for `{field}` must be greater than zero"
                )
            }
            Self::SessionSpaceTooSmall => write!(
                f,
                "aeris-xhttp: `session-table`/`session-length` admit too few session IDs"
            ),
            Self::SessionLengthTooSmall => {
                write!(f, "aeris-xhttp: `session-length` must be greater than zero")
            }
            Self::SessionTableNonAscii => {
                write!(
                    f,
                    "aeris-xhttp: `session-table` must contain only ASCII characters"
                )
            }
            Self::InvalidPaddingMethod { field } => {
                write!(f, "aeris-xhttp: unsupported value for `{field}`")
            }
            Self::Entropy => write!(f, "aeris-xhttp: OS entropy source failed"),
            Self::Uuid => write!(f, "aeris-xhttp: UUID generation failed"),
            Self::InvalidUtf8 => write!(f, "aeris-xhttp: value is not valid UTF-8"),
        }
    }
}

impl std::error::Error for Error {}
