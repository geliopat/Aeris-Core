//! Error types for the Hysteria2 codec.
//!
//! Fail-closed discipline (AGENTS §2 / §4): every malformed input is a typed
//! error, never a panic and never silently reinterpreted. No secret material
//! (auth password, obfs keys) ever reaches an error diagnostic — including
//! the optional dynamic [`Error::context`], which carries ONLY peer-provided,
//! non-secret diagnostics (e.g. the server's TCP dial failure message).

/// Stable error classification for fail-closed handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Destination address invalid (length out of range, non-UTF-8).
    InvalidAddress,
    /// Frame malformed (padding/message length out of range, no payload after
    /// the address, ...).
    InvalidFrame,
    /// Wire data ended in the middle of a required field.
    Truncated,
    /// QUIC varint malformed or outside the 62-bit encodable range.
    Varint,
    /// Peer closed the connection or stream.
    Eof,
    /// Underlying transport / stream error.
    Io,
    /// OS CSPRNG failure — never continue with weakened randomness.
    CsprngFailure,
    /// The server refused the TCP dial (status=1 response). The server's
    /// message travels in [`Error::context`] (peer-provided, non-secret).
    DialFailed,
    /// Authentication rejected (status != 233).
    AuthFailed,
    /// Peer capability mismatch (e.g. datagrams not supported by the peer).
    Unsupported,
    /// Invalid local configuration (e.g. obfuscation parameters: PSK too
    /// short, gecko min/max sizes). Fail-closed at construction.
    InvalidConfig,
    /// Connection or session closed locally or by the peer.
    Closed,
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid_address",
            Self::InvalidFrame => "invalid_frame",
            Self::Truncated => "truncated",
            Self::Varint => "varint",
            Self::Eof => "eof",
            Self::Io => "io",
            Self::CsprngFailure => "csprng_failure",
            Self::DialFailed => "dial_failed",
            Self::AuthFailed => "auth_failed",
            Self::Unsupported => "unsupported",
            Self::InvalidConfig => "invalid_config",
            Self::Closed => "closed",
        }
    }
}

/// Crate error type. Carries no secret material — secrets never reach logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: &'static str,
    /// Optional dynamic, NON-SECRET diagnostic context (peer-provided
    /// messages only). Never contains credentials, keys, or padding.
    context: Option<Box<str>>,
}

impl Error {
    /// Construct a new error without dynamic context.
    pub fn new(kind: ErrorKind, detail: &'static str) -> Self {
        Self {
            kind,
            detail,
            context: None,
        }
    }

    /// Construct an error with dynamic (non-secret) context — e.g. the
    /// server's dial failure message. Callers MUST NOT place secrets here.
    pub fn with_context(
        kind: ErrorKind,
        detail: &'static str,
        context: impl Into<Box<str>>,
    ) -> Self {
        Self {
            kind,
            detail,
            context: Some(context.into()),
        }
    }

    /// Stable classification.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Static detail string (never contains secrets).
    pub fn detail(&self) -> &'static str {
        self.detail
    }

    /// Optional dynamic, non-secret diagnostic context.
    pub fn context(&self) -> Option<&str> {
        self.context.as_deref()
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "hysteria2: {} ({})", self.kind.as_str(), self.detail)?;
        if let Some(ctx) = &self.context {
            write!(f, ": {ctx}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;
