//! HTTP proxy CONNECT codec and handshake for Aeris (паритет-фоллоу-аут 1б).
//!
//! # Scope
//!
//! Clean-room Rust implementation of the HTTP proxy CONNECT handshake as
//! implemented by the reference stack (Mihomo `af0c8cd6`:
//! `adapter/outbound/http.go`). Covered surface:
//!
//! * CONNECT request (`shakeHandContext`): request line
//!   `CONNECT <target> HTTP/1.1`, default headers `Host` /
//!   `User-Agent: Go-http-client/1.1` / `Proxy-Connection: Keep-Alive`,
//!   node custom headers (exact-name override of the defaults, reference
//!   map-assignment semantics) and `Proxy-Authorization: Basic` — the
//!   credential gate is BOTH parts non-empty (reference `h.user != "" &&
//!   h.pass != ""`, http.go:109 — NOTE the asymmetry with the SOCKS5
//!   username-only gate);
//! * target formatting: parity `net.JoinHostPort` (an IPv6 literal is
//!   bracketed: `[::1]:443`);
//! * response parsing: status line `HTTP/<version> <3-digit code>` with
//!   an optional reason phrase, then header lines until the blank line —
//!   consumed BYTE-EXACTLY: bytes the proxy sent behind the response
//!   (the target's first bytes, reference comment http.go:56-57 +
//!   `WarpConnWithBioReader`) stay readable on the stream;
//! * status classification (reference `shakeHandContext`): 200 → accepted;
//!   407 → authentication required; 405 → CONNECT method not allowed;
//!   >= 500 → server status; anything else → refused with the code.
//! * Transport-agnostic: the handshake runs over any
//!   `AsyncRead + AsyncWrite` stream (the Aeris connect layer supplies
//!   TCP + optional TLS; this crate never touches sockets itself —
//!   aeris-socks5 layering discipline).
//!
//! # Documented divergences from the reference (fail-closed discipline)
//!
//! * **Deterministic header order**: the reference writes the custom
//!   headers in Go map iteration order (random). Aeris writes defaults,
//!   then custom headers in document order, then the credential header
//!   LAST (it overrides a custom `Proxy-Authorization`, parity of the
//!   reference assignment order). HTTP header order carries no semantics
//!   — the divergence is deterministic-vs-random, never behavioural.
//! * **Header injection refusal**: the reference concatenates custom
//!   header name/value bytes raw into the request (a value carrying CR/LF
//!   would corrupt the request grammar). Aeris rejects control bytes in
//!   names/values (names: RFC 7230 tokens; values: SP/HTAB + visible
//!   ASCII) — such headers are malformed on every reference server
//!   anyway.
//! * **Obsolete line folding refused**: Go's `textproto` accepts legacy
//!   folded header lines (continuation starting with SP/HTAB). Aeris
//!   refuses them — no real proxy emits folded CONNECT-response headers.
//! * **Bounded parser limits**: status line <= 4 KiB, header line <= 8
//!   KiB, header block <= 64 KiB (reference: unbounded `bufio`). Real
//!   proxies are orders of magnitude below; the bound removes the
//!   unbounded-growth exposure.
//! * **1xx refused, not looped**: Go's `ReadResponse` keeps reading on
//!   1xx interim responses. A 1xx to CONNECT is malformed in practice;
//!   Aeris fails closed instead of looping (unbounded-read exposure).
//! * **Reason phrase never rendered**: the reference renders `resp.Status`
//!   (proxy-controlled text) into the >= 500 error. Aeris carries the
//!   numeric code only — diagnostics discipline (DIAGNOSTICS: remote
//!   text is never rendered).
//! * **Strict status-line grammar**: `HTTP/` + digits `.` digits + space +
//!   exactly 3 ASCII digits (+ optional space + reason). Go's `Sscanf`
//!   is looser about the version spelling; Aeris fails closed.
//!
//! # Out of scope (documented)
//!
//! * UDP — the reference HTTP adapter carries NO UDP semantics
//!   (`NewHttp` never sets `Base.udp`; `SupportUDP()` is false;
//!   `ListenPacketContext` inherits `ErrNotSupport`). The UDP index of
//!   the wiring layer declares `(name, false)` — parity of the reference
//!   `tunnel.go:691-694` gate. There is no UDP path in this crate.
//! * TLS wrapping of the handshake stream — the connect layer composes
//!   it (aeris-connect `http_client_tls`), this crate is stream-only.
//! * Response bodies of the CONNECT handshake are never consumed (the
//!   byte contract above): a CONNECT response has no body in practice;
//!   consuming one would eat the target's trailing bytes.

mod handshake;
mod request;
mod response;

pub use handshake::handshake_connect;
pub use request::{
    BasicAuth, build_connect_request, format_connect_target, validate_header_name,
    validate_header_value,
};
pub use response::{Response, parse_connect_response};

/// Stable error classification for fail-closed handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// CONNECT target host:port malformed (host carries control/whitespace
    /// bytes, an ambiguous colon form, or the port is unusable).
    InvalidTarget,
    /// Basic credential part empty (the reference gate never sends
    /// credentials in this case; the wiring layer must not build auth).
    InvalidCredential,
    /// Custom header name is not an RFC 7230 token (or empty).
    InvalidHeaderName,
    /// Custom header value carries control bytes (injection refusal).
    InvalidHeaderValue,
    /// Response status line does not match the grammar.
    BadStatusLine,
    /// Response header line malformed (no colon, non-token name, control
    /// bytes, or obsolete line folding).
    BadHeaderLine,
    /// A parser limit was exceeded (status line / header line / block).
    TooLarge,
    /// Stream ended in the middle of a required frame field.
    Truncated,
    /// Peer closed the connection cleanly mid-handshake.
    Eof,
    /// Underlying stream error.
    Io,
    /// Proxy answered 407 (authentication required; reference
    /// "HTTP need auth").
    AuthRequired,
    /// Proxy answered 405 (CONNECT method not allowed; reference
    /// "CONNECT method not allowed by proxy").
    MethodNotAllowed,
    /// Proxy answered >= 500 (reference renders `resp.Status`; Aeris
    /// carries the code only).
    ServerStatus(u16),
    /// Proxy answered any other non-200 status (reference "can not
    /// connect remote err code: %d").
    UnexpectedStatus(u16),
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidTarget => "invalid_target",
            Self::InvalidCredential => "invalid_credential",
            Self::InvalidHeaderName => "invalid_header_name",
            Self::InvalidHeaderValue => "invalid_header_value",
            Self::BadStatusLine => "bad_status_line",
            Self::BadHeaderLine => "bad_header_line",
            Self::TooLarge => "too_large",
            Self::Truncated => "truncated",
            Self::Eof => "eof",
            Self::Io => "io",
            Self::AuthRequired => "auth_required",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::ServerStatus(_) => "server_status",
            Self::UnexpectedStatus(_) => "unexpected_status",
        }
    }
}

/// Crate error type. Carries no credential material - username/password
/// never reach logs (aeris-socks5 discipline).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: &'static str,
}

impl Error {
    /// Construct a new error.
    #[must_use]
    pub fn new(kind: ErrorKind, detail: &'static str) -> Self {
        Self { kind, detail }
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
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            ErrorKind::ServerStatus(code) => {
                write!(f, "http proxy: server_status {code} ({})", self.detail)
            }
            ErrorKind::UnexpectedStatus(code) => {
                write!(f, "http proxy: unexpected_status {code} ({})", self.detail)
            }
            other => write!(f, "http proxy: {} ({})", other.as_str(), self.detail),
        }
    }
}

impl std::error::Error for Error {}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_status_kinds_include_code() {
        let err = Error::new(ErrorKind::ServerStatus(502), "server status");
        assert_eq!(
            err.to_string(),
            "http proxy: server_status 502 (server status)"
        );
        let err = Error::new(ErrorKind::UnexpectedStatus(403), "connect refused");
        assert_eq!(
            err.to_string(),
            "http proxy: unexpected_status 403 (connect refused)"
        );
    }

    #[test]
    fn kind_names_are_stable() {
        assert_eq!(ErrorKind::InvalidTarget.as_str(), "invalid_target");
        assert_eq!(ErrorKind::InvalidCredential.as_str(), "invalid_credential");
        assert_eq!(ErrorKind::AuthRequired.as_str(), "auth_required");
        assert_eq!(ErrorKind::MethodNotAllowed.as_str(), "method_not_allowed");
        assert_eq!(ErrorKind::BadStatusLine.as_str(), "bad_status_line");
        assert_eq!(ErrorKind::BadHeaderLine.as_str(), "bad_header_line");
        assert_eq!(ErrorKind::TooLarge.as_str(), "too_large");
        assert_eq!(ErrorKind::Truncated.as_str(), "truncated");
        assert_eq!(ErrorKind::Eof.as_str(), "eof");
    }
}
