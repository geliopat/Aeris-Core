//! Trojan protocol codec and sessions for Aeris (PROTO-02, P1 slice B).
//!
//! # Scope
//!
//! Clean-room Rust implementation of the Trojan wire protocol as implemented
//! by the reference stack (Xray-core `cb0b20e` and Mihomo `af0c8cd6`, the two
//! independent references that agree byte-for-byte on this protocol). Covered
//! surface:
//!
//! * Wire key derivation: `hex(SHA-224(password))` — 56 lowercase ASCII hex
//!   characters riding the wire verbatim (reference: Xray `hexSha224`,
//!   Mihomo `trojan.Key`; both SHA-224 + lowercase hex — cross-checked).
//! * Request header: `key(56) ‖ CRLF ‖ command(1) ‖ socks5addr ‖ CRLF` where
//!   `socks5addr` is the port-last serializer (`atyp ‖ addr ‖ BE16(port)`;
//!   `atyp`: `0x01`=IPv4 (4 bytes), `0x04`=IPv6 (16 bytes),
//!   `0x03`=domain (length byte ‖ bytes)). Note the family-byte assignment
//!   differs from the VMess header serializer (`0x03` is domain here, IPv6 is
//!   `0x04`) — do not cross ports between the two codecs.
//! * Commands: TCP (`1`), UDP (`3`). The Mihomo `CommandMux` (`0x7f`) value
//!   exists only in the Mihomo *listener* (server-side multiplexing extension)
//!   — no reference client ever emits it; this crate rejects it on parse.
//! * TCP sessions: after the header the connection is raw bidirectional
//!   bytes — the reference sends NO response header (contrast VMess).
//! * UDP sessions: same connection carries datagrams framed as
//!   `socks5addr ‖ BE16(len) ‖ CRLF ‖ payload`; the read path rejects
//!   `len > 8192` (reference `maxLength`); an empty datagram is `len = 0`.
//! * Transport-agnostic: sessions run over any `AsyncRead + AsyncWrite` stream
//!   (the Aeris transport surface supplies TCP + TLS; this crate never touches
//!   sockets itself).
//!
//! # Documented divergences from the reference (fail-closed discipline)
//!
//! * **Domain length**: the Aeris encoder rejects domains > 255 bytes. The
//!   reference write path only rejects > 256 (`isDomainTooLong`), so a
//!   256-char domain truncates the length byte to 0 while still writing all
//!   256 chars (oracle edge vector `domain_256_write`) — corrupt on the wire.
//! * **Read-path domain charset**: the reference parser accepts `[0-9A-Za-z
//!   -._]` and additionally re-parses IP-prefix domains (`[`/digit start) as
//!   IPs. Aeris keeps the charset check and rejects IP-prefix domains as
//!   domains (strict superset rejection; such hosts travel as IPv4/IPv6
//!   families anyway).
//! * **UDP write ceiling**: the reference *client* stages packets in an
//!   8192-byte buffer, so its writable payload ceiling is 8181 bytes for a v4
//!   destination (11-byte overhead: addr 7 + len 2 + CRLF 2). The wire
//!   contract is the server's read limit (8192); Aeris enforces 8192 on send
//!   — strictly more capable, interoperable with the reference server.
//! * **CRLF validation**: the reference header parser reads the two CRLF
//!   markers without checking their values; Aeris mirrors this (skip, no
//!   validation) — matching the reference acceptance set exactly.
//!
//! # Out of scope (documented, PARITY queue)
//!
//! * Non-TCP transports (ws/h2/grpc/gun) and REALITY composition for Trojan
//!   nodes — Mihomo transport parity is the P2 queue; the connect slice
//!   rejects them fail-closed (VMess slice A precedent).
//! * Mihomo-only node add-ons on Trojan cards: `ss-opts` (trojan-go
//!   compatibility), `shadow-tls-opts`, `restls-opts`, `jls-opts`, `ech-opts`
//!   — transport-level add-ons outside the protocol codec.
//! * Per-datagram destination override on UDP sessions (reference
//!   `PacketWriter` honours a per-packet `UDP` destination when set; Mihomo
//!   associations use one fixed destination — Aeris mirrors the Mihomo
//!   client semantics).
//!
//! # Secret hygiene
//!
//! The password and the derived wire key are secret material: they are
//! derived and written to the wire but never logged and never included in
//! error diagnostics (AGENTS §2; [`TrojanClient`] redacts its `Debug`).

#![forbid(unsafe_code)]

pub mod address;
pub mod client;
pub mod header;

pub use address::Address;
pub use client::{TrojanClient, TrojanTcpSession, TrojanUdpSession};
pub use header::{Command, Header, encode, encode_header, parse_header};

/// Length of the wire key: 56 ASCII hex characters (SHA-224 digest, 28 bytes,
/// hex-encoded).
pub const KEY_LEN: usize = 56;

/// Maximum UDP payload length on the wire (reference `maxLength`; enforced on
/// both the read path — parity — and the send path — Aeris ceiling, see the
/// module docs on the reference client's staging asymmetry).
pub const MAX_PACKET_LEN: usize = 8192;

/// Command byte: TCP stream association.
pub const COMMAND_TCP: u8 = 1;
/// Command byte: UDP association.
pub const COMMAND_UDP: u8 = 3;
/// Mihomo-listener-only multiplexing command. Never emitted by a reference
/// client; rejected on parse (see the module docs).
pub const COMMAND_MUX: u8 = 0x7f;

// ---------------------------------------------------------------------------
// Error type (mirrors the aeris-vmess discipline: kind + static detail, no
// key material ever reaches the diagnostics)
// ---------------------------------------------------------------------------

/// Stable error classification for fail-closed handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Address bytes invalid (length, family byte, domain charset/length).
    InvalidAddress,
    /// Command byte not in the client-acceptable set (1/3).
    BadCommand,
    /// Wire data ended in the middle of a required field.
    Truncated,
    /// UDP payload length exceeds [`MAX_PACKET_LEN`].
    OversizePacket,
    /// Remote closed the session.
    Eof,
    /// Underlying stream error.
    Io,
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid_address",
            Self::BadCommand => "bad_command",
            Self::Truncated => "truncated",
            Self::OversizePacket => "oversize_packet",
            Self::Eof => "eof",
            Self::Io => "io",
        }
    }
}

/// Crate error type. Carries no key material — secrets never reach logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: &'static str,
}

impl Error {
    /// Construct a new error.
    pub fn new(kind: ErrorKind, detail: &'static str) -> Self {
        Self { kind, detail }
    }
    /// Stable classification.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
    /// Static detail string (never contains secrets).
    pub fn detail(&self) -> &'static str {
        self.detail
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "trojan: {} ({})", self.kind.as_str(), self.detail)
    }
}

impl std::error::Error for Error {}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_kind_as_str_stable_names() {
        // D-54 б3 с2: все шесть имён классификатора стабильны (машинные
        // имена — часть диагностики, не секрет).
        assert_eq!(ErrorKind::InvalidAddress.as_str(), "invalid_address");
        assert_eq!(ErrorKind::BadCommand.as_str(), "bad_command");
        assert_eq!(ErrorKind::Truncated.as_str(), "truncated");
        assert_eq!(ErrorKind::OversizePacket.as_str(), "oversize_packet");
        assert_eq!(ErrorKind::Eof.as_str(), "eof");
        assert_eq!(ErrorKind::Io.as_str(), "io");
    }

    #[test]
    fn error_detail_and_display() {
        // D-54 б3 с2: detail() отдаёт статическую строку; Display
        // форматирует `trojan: <kind> (<detail>)`; Error — std::error.
        let e = Error::new(ErrorKind::BadCommand, "command byte");
        assert_eq!(e.detail(), "command byte");
        assert_eq!(e.kind(), ErrorKind::BadCommand);
        assert_eq!(e.to_string(), "trojan: bad_command (command byte)");
        let as_err: &dyn std::error::Error = &e;
        assert!(as_err.to_string().starts_with("trojan: "));
    }
}
