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
    /// Transport-level error (connection failed, I/O error).
    Transport,
    /// Unexpected HTTP status code from the server.
    UnexpectedStatus(u16),
    /// TLS handshake failed.
    TlsHandshake,
    /// Invalid URL (malformed scheme/host/path).
    InvalidUrl,
    /// Invalid HTTP method.
    InvalidMethod,
    /// Request build failed (malformed headers/body).
    RequestBuild,
    /// Streaming body not supported for this request type.
    StreamNotSupported,
    /// Connection pool exhausted (maxConcurrency/maxConnections reached).
    PoolExhausted,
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
            Self::Transport => write!(f, "aeris-xhttp: transport error"),
            Self::UnexpectedStatus(code) => {
                write!(f, "aeris-xhttp: unexpected HTTP status {code}")
            }
            Self::TlsHandshake => write!(f, "aeris-xhttp: TLS handshake failed"),
            Self::InvalidUrl => write!(f, "aeris-xhttp: invalid URL"),
            Self::InvalidMethod => write!(f, "aeris-xhttp: invalid HTTP method"),
            Self::RequestBuild => write!(f, "aeris-xhttp: request build failed"),
            Self::StreamNotSupported => {
                write!(
                    f,
                    "aeris-xhttp: streaming body not supported for this request"
                )
            }
            Self::PoolExhausted => write!(f, "aeris-xhttp: connection pool exhausted"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_messages_carry_field_paths_only() {
        // Every variant renders with the crate prefix; diagnostics carry
        // field paths (and the status code), never supplied values — config
        // values may contain secrets.
        let cases: [(Error, &str); 22] = [
            (Error::InvalidMode, "unsupported mode"),
            (
                Error::InvalidPlacement { field: "f" },
                "unsupported value for `f`",
            ),
            (
                Error::PlacementNotAllowed { field: "f" },
                "placement not allowed for `f`",
            ),
            (
                Error::UplinkMethodNotAllowed,
                "GET is only allowed in packet-up mode",
            ),
            (Error::HeaderHostConflict, "must not contain a `host` key"),
            (Error::InvalidRange { field: "f" }, "invalid range for `f`"),
            (
                Error::RangeMustBePositive { field: "f" },
                "must be greater than zero",
            ),
            (Error::SessionSpaceTooSmall, "admit too few session IDs"),
            (
                Error::SessionLengthTooSmall,
                "`session-length` must be greater than zero",
            ),
            (Error::SessionTableNonAscii, "only ASCII characters"),
            (
                Error::InvalidPaddingMethod { field: "f" },
                "unsupported value for `f`",
            ),
            (Error::Entropy, "OS entropy source failed"),
            (Error::Uuid, "UUID generation failed"),
            (Error::InvalidUtf8, "value is not valid UTF-8"),
            (Error::Transport, "transport error"),
            (Error::UnexpectedStatus(503), "unexpected HTTP status 503"),
            (Error::TlsHandshake, "TLS handshake failed"),
            (Error::InvalidUrl, "invalid URL"),
            (Error::InvalidMethod, "invalid HTTP method"),
            (Error::RequestBuild, "request build failed"),
            (
                Error::StreamNotSupported,
                "streaming body not supported for this request",
            ),
            (Error::PoolExhausted, "connection pool exhausted"),
        ];
        for (err, fragment) in cases {
            let text = err.to_string();
            assert!(
                text.starts_with("aeris-xhttp: "),
                "{err} lacks the crate prefix"
            );
            assert!(
                text.contains(fragment),
                "{err} missing fragment {fragment:?}"
            );
        }
    }

    #[test]
    fn error_implements_std_error() {
        // The typed error is usable as std::error::Error (Display via the
        // trait object, no panicking).
        let err = Error::UnexpectedStatus(404);
        let dyn_err: &dyn std::error::Error = &err;
        assert_eq!(dyn_err.to_string(), err.to_string());
        assert_eq!(err, Error::UnexpectedStatus(404));
        assert_ne!(err, Error::UnexpectedStatus(500));
    }
}
