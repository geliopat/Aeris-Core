//! Mapping helpers: transport/TLS errors → crate [`Error`] (internal).
//!
//! Error `Display`/`to_string()` strings are transport/peer diagnostics —
//! never secrets (the auth password never reaches an I/O error) — so they
//! travel in [`Error::context`] for operator visibility.

use crate::{Error, ErrorKind};

/// Map a `std::io::Error` from the TLS stream / TCP socket.
///
/// Clean EOF (peer closed) maps to [`ErrorKind::Closed`]; everything else
/// stays [`ErrorKind::Io`] with the OS diagnostic in context.
pub(crate) fn map_io_error(e: std::io::Error) -> Error {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => {
            Error::new(ErrorKind::Closed, "connection closed by peer")
        }
        std::io::ErrorKind::ConnectionRefused => {
            Error::with_context(ErrorKind::Io, "connection refused", e.to_string())
        }
        std::io::ErrorKind::TimedOut => {
            Error::with_context(ErrorKind::Timeout, "operation timed out", e.to_string())
        }
        _ => Error::with_context(ErrorKind::Io, "transport error", e.to_string()),
    }
}

/// Map a rustls/tokio-rustls handshake or record error. The rustls error
/// chain is rendered as a flat diagnostic (never secrets).
pub(crate) fn map_tls_error(e: impl std::fmt::Display) -> Error {
    Error::with_context(ErrorKind::Tls, "tls error", e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_clean_eof_maps_to_closed() {
        // mihomo-семантика: пир закрыл соединение — это CLOSED, а не
        // «транспортная ошибка» (различие видимости реле-логики).
        let e = map_io_error(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof from peer",
        ));
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "connection closed by peer");
        assert_eq!(e.context(), None);
    }

    #[test]
    fn io_error_refused_maps_to_io_with_os_context() {
        let e = map_io_error(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "os diagnostic refused",
        ));
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "connection refused");
        // OS-диагностика travelling в context (не секрет — транспортный
        // текст ОС); тип — Io.
        assert!(e.context().unwrap().contains("os diagnostic refused"));
    }

    #[test]
    fn io_error_timed_out_maps_to_timeout() {
        let e = map_io_error(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "slow peer",
        ));
        assert_eq!(e.kind(), ErrorKind::Timeout);
        assert_eq!(e.detail(), "operation timed out");
        assert!(e.context().unwrap().contains("slow peer"));
    }

    #[test]
    fn io_error_other_kinds_map_to_io() {
        // Reset/broken-pipe/любые прочие — Io сOS-диагностикой.
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::NotConnected,
        ] {
            let e = map_io_error(std::io::Error::new(kind, "diag"));
            assert_eq!(e.kind(), ErrorKind::Io, "{kind:?}");
            assert_eq!(e.detail(), "transport error");
            assert!(e.context().unwrap().contains("diag"));
        }
    }

    #[test]
    fn tls_error_maps_to_tls_with_flat_diagnostic() {
        // rustls-цепочка рендерится плоским текстом Display; секретов в
        // транспортном тексте нет (дизайн модуля).
        struct ChainError;
        impl std::fmt::Display for ChainError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "peer closed: received fatal alert: certificate_unknown")
            }
        }
        let e = map_tls_error(ChainError);
        assert_eq!(e.kind(), ErrorKind::Tls);
        assert_eq!(e.detail(), "tls error");
        assert_eq!(
            e.context(),
            Some("peer closed: received fatal alert: certificate_unknown")
        );
    }
}
