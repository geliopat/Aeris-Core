//! Error types for the TUIC v5 codec.
//!
//! Fail-closed discipline (AGENTS §2 / §4): every malformed input is a typed
//! error, never a panic and never silently reinterpreted. No secret material
//! (auth password, UUID is not secret but never logged either) ever reaches an
//! error diagnostic — including the optional dynamic [`Error::context`],
//! which carries ONLY peer-provided, non-secret diagnostics.
//!
//! TUIC-специфика: SPEC §Error Handling — сервер НЕ отвечает на команды,
//! поведение при ошибках implementation-defined (может закрыть соединение
//! или просто проигнорировать команду). Поэтому у протокола НЕТ аналога
//! `DialFailed` с сообщением сервера (как в Hysteria2): отказ диала
//! surface'ится закрытием стрима до передачи данных (см. `tcp`).

/// Stable error classification for fail-closed handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Destination address invalid (host:port malformed, domain longer than
    /// 255 bytes, port out of range, UUID malformed).
    InvalidAddress,
    /// Frame malformed (unknown command tag, unexpected command type,
    /// strict-length mismatch).
    InvalidFrame,
    /// Wire data ended in the middle of a required field.
    Truncated,
    /// Peer protocol version != 0x05 (fail-closed; SPEC versioning).
    Version,
    /// Peer closed the connection or stream.
    Eof,
    /// Underlying transport / stream / timeout error.
    Io,
    /// OS CSPRNG failure — never continue with weakened randomness.
    CsprngFailure,
    /// Capability mismatch (e.g. native UDP relay requested but the peer
    /// does not support QUIC datagrams).
    Unsupported,
    /// UDP payload does not fit the u16 SIZE field of the Packet command.
    PayloadTooLarge,
    /// Invalid local configuration. Fail-closed at construction.
    InvalidConfig,
    /// Connection or session closed locally or by the peer.
    Closed,
    /// Identifier space exhausted (ASSOC_ID collisions) — practically
    /// unreachable; fail-closed instead of silent reuse.
    Exhausted,
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid_address",
            Self::InvalidFrame => "invalid_frame",
            Self::Truncated => "truncated",
            Self::Version => "version",
            Self::Eof => "eof",
            Self::Io => "io",
            Self::CsprngFailure => "csprng_failure",
            Self::Unsupported => "unsupported",
            Self::PayloadTooLarge => "payload_too_large",
            Self::InvalidConfig => "invalid_config",
            Self::Closed => "closed",
            Self::Exhausted => "exhausted",
        }
    }
}

/// Crate error type. Carries no secret material — secrets never reach logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: &'static str,
    /// Optional dynamic, NON-SECRET diagnostic context (peer-provided
    /// messages only). Never contains credentials or keys.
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

    /// Construct an error with dynamic (non-secret) context. Callers MUST
    /// NOT place secrets here.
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

    /// Optional non-secret dynamic context.
    pub fn context(&self) -> Option<&str> {
        self.context.as_deref()
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind.as_str(), self.detail)?;
        if let Some(ctx) = &self.context {
            write!(f, ": {ctx}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

/// Crate result alias (прецедент aeris-hysteria2 / aeris-shadowsocks2022).
pub type Result<T> = std::result::Result<T, Error>;
