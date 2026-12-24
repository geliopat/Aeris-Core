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
