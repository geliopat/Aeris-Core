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

#[cfg(test)]
mod tests {
    use super::*;

    /// Стабильные machine-readable имена ВСЕХ вариантов (контракт логов/
    /// тестов: строка закреплена за вариантом навсегда).
    #[test]
    fn error_kind_as_str_stable_names() {
        let expected: [(ErrorKind, &str); 12] = [
            (ErrorKind::InvalidAddress, "invalid_address"),
            (ErrorKind::InvalidFrame, "invalid_frame"),
            (ErrorKind::Truncated, "truncated"),
            (ErrorKind::Varint, "varint"),
            (ErrorKind::Eof, "eof"),
            (ErrorKind::Io, "io"),
            (ErrorKind::CsprngFailure, "csprng_failure"),
            (ErrorKind::DialFailed, "dial_failed"),
            (ErrorKind::AuthFailed, "auth_failed"),
            (ErrorKind::Unsupported, "unsupported"),
            (ErrorKind::InvalidConfig, "invalid_config"),
            (ErrorKind::Closed, "closed"),
        ];
        for (kind, name) in expected {
            assert_eq!(kind.as_str(), name, "имя варианта {} изменилось", name);
        }
        // Isolated: как каждое имя уникально (машиночитаемый контракт).
        let mut names: Vec<&str> = expected.iter().map(|&(_, n)| n).collect();
        let len = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), len, "имена вариантов должны быть уникальны");
    }

    #[test]
    fn accessors_and_clone_eq() {
        let err = Error::new(ErrorKind::Io, "disk gone");
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "disk gone");
        assert_eq!(err.context(), None);
        // Clone + Eq: типичный сценарий сравнения ошибок в ретраях.
        let cloned = err.clone();
        assert_eq!(cloned, err);
        assert_ne!(cloned, Error::new(ErrorKind::Io, "other"));
        assert_ne!(
            Error::new(ErrorKind::Io, "same"),
            Error::new(ErrorKind::Eof, "same")
        );
    }

    #[test]
    fn display_without_and_with_context() {
        let plain = Error::new(ErrorKind::InvalidFrame, "bad frame");
        assert_eq!(plain.to_string(), "hysteria2: invalid_frame (bad frame)");
        let ctx = Error::with_context(ErrorKind::DialFailed, "server refused dial", "boom: why");
        assert_eq!(
            ctx.to_string(),
            "hysteria2: dial_failed (server refused dial): boom: why"
        );
        assert_eq!(ctx.context(), Some("boom: why"));
        // Debug-представление содержит kind/detail (производный Debug).
        let dbg = format!("{:?}", ctx);
        assert!(dbg.contains("DialFailed"), "{dbg}");
        assert!(dbg.contains("server refused dial"), "{dbg}");
    }

    #[test]
    fn std_error_impl_no_source() {
        use std::error::Error as _;
        let err = Error::with_context(ErrorKind::Io, "io", "ctx");
        // У ошибки крейта нет причины-источника (контекст — не source).
        assert!(err.source().is_none());
    }

    /// Fail-closed + секреты: конструкторы не фильтруют контент, но крейт
    /// кладёт в detail/context только не-секретные строки (контракт модуля).
    /// Проверяем, что пустой context через with_context("") остаётся Some("")
    /// (не подменяется None) — ветка форматирования Display с пустым контекстом.
    #[test]
    fn empty_context_renders_trailing_colon() {
        let err = Error::with_context(ErrorKind::Closed, "gone", "");
        assert_eq!(err.context(), Some(""));
        assert_eq!(err.to_string(), "hysteria2: closed (gone): ");
    }
}
