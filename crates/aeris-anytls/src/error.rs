//! Error types for the AnyTLS codec and session layer.
//!
//! Fail-closed discipline (AGENTS §2 / §4): every malformed input is a typed
//! error, never a panic and never silently reinterpreted. No secret material
//! (the auth password) ever reaches an error diagnostic — including the
//! optional dynamic [`Error::context`], which carries ONLY peer-provided,
//! non-secret diagnostics (e.g. the text of a `cmdAlert` or a `cmdSYNACK`
//! failure report).
//!
//! AnyTLS-специфика: у протокола НЕТ кодов ошибок диала цели — сервер
//! сообщает об отказе через `cmdSYNACK` с текстом ошибки (`remote: <text>`,
//! семантика mihomo `recvLoop`/`closeWithError`) либо (в mihomo-listener)
//! просто закрывает стрим/сессию. [`ErrorKind::RemoteStreamError`] —
//! surfacing SYNACK-отказа; [`ErrorKind::RemoteAlert`] — surfacing
//! `cmdAlert` (сервер закрывает сессию после отправки).

/// Stable error classification for fail-closed handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Destination address invalid (host:port malformed, domain longer than
    /// 255 bytes, empty domain, port out of range).
    InvalidAddress,
    /// Frame malformed (header truncated mid-frame, length field inconsistent
    /// with the stream end, unknown structure).
    InvalidFrame,
    /// Wire data ended in the middle of a required field.
    Truncated,
    /// Padding scheme malformed (missing/invalid `stop`, empty rule set,
    /// unparsable server-supplied scheme).
    InvalidScheme,
    /// Invalid local configuration. Fail-closed at construction.
    InvalidConfig,
    /// Peer sent `cmdAlert` and closed the session (context = alert text).
    RemoteAlert,
    /// Peer reported a stream open failure via `cmdSYNACK` with a message
    /// (context = "remote: <text>", mihomo semantics).
    RemoteStreamError,
    /// Session or stream closed locally or by the peer.
    Closed,
    /// Stream id space exhausted (`cmdSYN` sid wraps to the reserved 0) —
    /// practically unreachable (4 billion streams per session); fail-closed
    /// instead of silent reuse of the reserved control sid.
    Exhausted,
    /// Operation timed out (SYN-watcher, handshake, control-frame write).
    Timeout,
    /// Underlying transport / stream error.
    Io,
    /// TLS handshake or record-layer error.
    Tls,
    /// OS CSPRNG failure — never continue with weakened randomness.
    CsprngFailure,
    /// Capability mismatch (unsupported combination rejected fail-closed).
    Unsupported,
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid_address",
            Self::InvalidFrame => "invalid_frame",
            Self::Truncated => "truncated",
            Self::InvalidScheme => "invalid_scheme",
            Self::InvalidConfig => "invalid_config",
            Self::RemoteAlert => "remote_alert",
            Self::RemoteStreamError => "remote_stream_error",
            Self::Closed => "closed",
            Self::Exhausted => "exhausted",
            Self::Timeout => "timeout",
            Self::Io => "io",
            Self::Tls => "tls",
            Self::CsprngFailure => "csprng_failure",
            Self::Unsupported => "unsupported",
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
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Static detail string (never contains secrets).
    #[must_use]
    pub fn detail(&self) -> &'static str {
        self.detail
    }

    /// Optional non-secret dynamic context.
    #[must_use]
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

/// Crate result alias (прецедент aeris-tuic / aeris-hysteria2).
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_as_str_covers_all_variants() {
        // Стабильные машинно-читаемые имена (логи/тесты); покрываем ВСЕ
        // варианты — новое представление обязано получить имя.
        let all = [
            ErrorKind::InvalidAddress,
            ErrorKind::InvalidFrame,
            ErrorKind::Truncated,
            ErrorKind::InvalidScheme,
            ErrorKind::InvalidConfig,
            ErrorKind::RemoteAlert,
            ErrorKind::RemoteStreamError,
            ErrorKind::Closed,
            ErrorKind::Exhausted,
            ErrorKind::Timeout,
            ErrorKind::Io,
            ErrorKind::Tls,
            ErrorKind::CsprngFailure,
            ErrorKind::Unsupported,
        ];
        let mut names: Vec<&str> = all.iter().map(|&k| k.as_str()).collect();
        // Уникальность: коллизия имён сломала бы машинную обработку логов.
        let uniq = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), uniq, "имена ErrorKind обязаны быть уникальны");
        // Точечные значения (стабильный контракт).
        assert_eq!(ErrorKind::InvalidAddress.as_str(), "invalid_address");
        assert_eq!(ErrorKind::RemoteStreamError.as_str(), "remote_stream_error");
        assert_eq!(ErrorKind::CsprngFailure.as_str(), "csprng_failure");
    }

    #[test]
    fn error_accessors_and_context() {
        let e = Error::new(ErrorKind::Closed, "session closed");
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "session closed");
        assert_eq!(e.context(), None);

        let e2 = Error::with_context(ErrorKind::RemoteAlert, "alert from server", "bye");
        assert_eq!(e2.context(), Some("bye"));
        // Контекст принимает String/Box<str>/форматируемое.
        let e3 = Error::with_context(ErrorKind::Timeout, "t", format!("n={}", 42));
        assert_eq!(e3.context(), Some("n=42"));
    }

    #[test]
    fn display_formats_with_and_without_context() {
        let e = Error::new(ErrorKind::Closed, "session closed");
        assert_eq!(e.to_string(), "closed: session closed");
        let e2 = Error::with_context(
            ErrorKind::RemoteStreamError,
            "stream open failed",
            "remote: denied",
        );
        assert_eq!(
            e2.to_string(),
            "remote_stream_error: stream open failed: remote: denied"
        );
    }

    #[test]
    fn error_traits_clone_eq_debug_source() {
        let e = Error::with_context(ErrorKind::Io, "transport error", "diag");
        let cloned = e.clone();
        assert_eq!(cloned, e);
        assert_eq!(format!("{e:?}"), format!("{cloned:?}"));
        // std::error::Error: source отсутствует (тип не хранит цепочку).
        fn assert_error<T: std::error::Error>() {}
        assert_error::<Error>();
        assert!(std::error::Error::source(&e).is_none());
    }
}
