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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_a_stable_machine_name() {
        // Имена — публичный контракт (логи/тесты); каждая ветка match.
        let cases = [
            (ErrorKind::InvalidAddress, "invalid_address"),
            (ErrorKind::InvalidFrame, "invalid_frame"),
            (ErrorKind::Truncated, "truncated"),
            (ErrorKind::Version, "version"),
            (ErrorKind::Eof, "eof"),
            (ErrorKind::Io, "io"),
            (ErrorKind::CsprngFailure, "csprng_failure"),
            (ErrorKind::Unsupported, "unsupported"),
            (ErrorKind::PayloadTooLarge, "payload_too_large"),
            (ErrorKind::InvalidConfig, "invalid_config"),
            (ErrorKind::Closed, "closed"),
            (ErrorKind::Exhausted, "exhausted"),
        ];
        for (kind, name) in cases {
            assert_eq!(kind.as_str(), name);
        }
    }

    #[test]
    fn accessors_and_display_without_context() {
        let e = Error::new(ErrorKind::Io, "disk on fire");
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "disk on fire");
        assert_eq!(e.context(), None);
        // Display: "<kind>: <detail>" — без хвоста контекста.
        assert_eq!(e.to_string(), "io: disk on fire");
        // std::error::Error impl (объеккт-безопасность).
        let as_dyn: &dyn std::error::Error = &e;
        assert_eq!(as_dyn.to_string(), "io: disk on fire");
    }

    #[test]
    fn display_with_context_appends_peer_diagnostic() {
        let e = Error::with_context(ErrorKind::Io, "quinn connection error", "peer reset");
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "quinn connection error");
        assert_eq!(e.context(), Some("peer reset"));
        assert_eq!(e.to_string(), "io: quinn connection error: peer reset");
        // Контекст принимает String (Into<Box<str>>).
        let owned: String = format!("code {}", 42);
        let e2 = Error::with_context(ErrorKind::InvalidFrame, "bad tag", owned);
        assert_eq!(e2.context(), Some("code 42"));
        assert_eq!(e2.to_string(), "invalid_frame: bad tag: code 42");
    }

    #[test]
    fn equality_includes_context() {
        let a = Error::new(ErrorKind::Closed, "stream closed");
        let b = Error::new(ErrorKind::Closed, "stream closed");
        let c = Error::with_context(ErrorKind::Closed, "stream closed", "x");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(
            Error::new(ErrorKind::Closed, "stream closed"),
            Error::new(ErrorKind::Io, "stream closed")
        );
    }

    #[test]
    fn debug_rendering_is_log_safe_surface() {
        // Debug (derive) — поверхность для логов: рендерит kind/detail/
        // context. Секреты в крейтовские ошибки не попадают по построению
        // (статические детали; контекст — только диагностика пира; пароль
        // redacted в Debug ConnectOptions — см. config::tests).
        let e = Error::new(ErrorKind::Io, "tls exporter failed");
        let dbg = format!("{e:?}");
        assert!(dbg.contains("tls exporter failed"));
        assert!(dbg.contains("Io"));
        let e2 = Error::with_context(ErrorKind::Io, "quinn connection error", "peer reset");
        let dbg2 = format!("{e2:?}");
        assert!(dbg2.contains("peer reset"));
        assert!(dbg2.contains("quinn connection error"));
    }
}
