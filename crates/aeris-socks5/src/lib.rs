//! SOCKS5 protocol codec and handshake for Aeris (паритет-фоллоу-аут 1а).
//!
//! # Scope
//!
//! Clean-room Rust implementation of the SOCKS5 wire grammar as implemented
//! by the reference stack (Mihomo `af0c8cd6`: `transport/socks5/socks5.go` +
//! `adapter/outbound/socks5.go`; RFC 1928 / RFC 1929). Covered surface:
//!
//! * Greeting / method selection (RFC 1928 §3): `{VER=5, NMETHODS=1,
//!   METHOD}` with `METHOD=0x00` (no auth) or `0x02` (username/password);
//!   server selection `{VER, METHOD}`.
//! * Username/password auth sub-negotiation (RFC 1929): `{1, ULEN, USER,
//!   PLEN, PASS}` with u8 lengths (`ULEN`/`PLEN` <= 255), server status
//!   byte `0x00` = accepted.
//! * CONNECT request (command `0x01`) and UDP ASSOCIATE request
//!   (command `0x03`), reply frame `{VER, REP, RSV, BND.ADDR}`.
//! * Address grammar (RFC 1928 §5): `ATYP(1) ? addr ? BE16(port)`;
//!   `ATYP`: `0x01`=IPv4 (4 bytes), `0x03`=domain (length byte ? bytes),
//!   `0x04`=IPv6 (16 bytes). NOTE the family-byte assignment differs from
//!   the Trojan header serializer (`0x03` is IPv6 there, domain is `0x03`
//!   here as well - do not cross ports between the two codecs blindly).
//! * UDP relay packet framing (RFC 1928 §7): `{RSV(2)=0, FRAG=0},
//!   BND.ADDR, payload` - fragmentation is NOT supported (the reference
//!   rejects `FRAG != 0` with "discarding fragmented payload").
//! * Transport-agnostic: the handshake runs over any
//!   `AsyncRead + AsyncWrite` stream (the Aeris connect layer supplies
//!   TCP + optional TLS; this crate never touches sockets itself -
//!   aeris-trojan layering discipline; the UDP association socket belongs
//!   to the wiring layer, see [`udp`]).
//!
//! # Documented divergences from the reference (fail-closed discipline)
//!
//! * **Reply validation**: the reference `ClientHandshake` does NOT check
//!   the reply `VER`/`REP` bytes (it reads `{VER, REP, RSV}` and parses the
//!   bound address unconditionally). Aeris validates `VER == 5` and
//!   `REP == 0`, rejecting non-zero `REP` with [`ErrorKind::ServerReply`]
//!   carrying the RFC 1928 §6 code. Strict superset rejection: a compliant
//!   server is unaffected; a broken/hostile one cannot steer the handshake
//!   into relaying on a refused/failed association.
//! * **Auth credential length**: the reference writes u8 length bytes with
//!   silent truncation for usernames/passwords > 255 bytes (RFC 1929
//!   `MaxAuthLen`). [`Socks5User::new`] rejects longer credentials - the
//!   reference behaviour corrupts the wire, Aeris fails closed.
//! * **Domain charset on parse**: the reference `ParseAddr` accepts any
//!   host string <= 255 bytes. Aeris additionally rejects domains with
//!   bytes outside printable ASCII (`0x21..=0x7E`) and empty domains -
//!   such hosts are malformed on every reference server anyway.
//! * **IPv6 unspecified bind**: mirrored from the reference adapter
//!   (`bindUDPAddr.IP.IsUnspecified()`): see [`udp::relay_destination`];
//!   семейство привязки relay-сокета — [`udp::relay_bind_address`]
//!   (AUD-T3A-05).
//!
//! # Out of scope (documented, паритет-фоллоу-ауты)
//!
//! * BIND command (`0x02`) - no reference client uses it; rejected on
//!   parse.
//! * UDP fragmentation - rejected (reference parity, see above).
//! * TLS wrapping of the handshake stream - the connect layer composes it
//!   (aeris-connect `socks5_client_tls`), this crate is stream-only.

mod tcp;
mod udp;
mod wire;

pub use tcp::{Socks5User, handshake_connect, handshake_udp_associate};
pub use udp::{relay_bind_address, relay_destination};
pub use wire::{MAX_AUTH_LEN, MAX_DOMAIN_LEN, Socks5Address, decode_udp_packet, encode_udp_packet};

/// Stable error classification for fail-closed handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Destination address invalid (host:port malformed, domain empty or
    /// longer than 255 bytes, port out of range, credential length > 255).
    InvalidAddress,
    /// Peer version byte is not 5 (greeting or reply).
    BadVersion,
    /// Auth sub-negotiation failed (server rejected credentials, or the
    /// method selection is unsatisfiable).
    AuthFailed,
    /// Server reply `REP != 0` (RFC 1928 §6); the payload is the reply code.
    ServerReply(u8),
    /// Reply address type byte not in the client-acceptable set (1/3/4).
    AddressTypeNotSupported,
    /// Stream ended in the middle of a required frame field.
    Truncated,
    /// Peer closed the connection cleanly mid-handshake.
    Eof,
    /// Underlying stream error.
    Io,
    /// UDP ASSOCIATE reply carries a domain name (not a routable bind).
    InvalidBindAddress,
    /// UDP relay packet carries a non-zero FRAG byte (fragmentation
    /// unsupported - reference parity).
    FragmentedPayload,
    /// UDP relay packet reserved field is not `{0, 0}`.
    ReservedNonZero,
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid_address",
            Self::BadVersion => "bad_version",
            Self::AuthFailed => "auth_failed",
            Self::ServerReply(_) => "server_reply",
            Self::AddressTypeNotSupported => "address_type_not_supported",
            Self::Truncated => "truncated",
            Self::Eof => "eof",
            Self::Io => "io",
            Self::InvalidBindAddress => "invalid_bind_address",
            Self::FragmentedPayload => "fragmented_payload",
            Self::ReservedNonZero => "reserved_non_zero",
        }
    }
}

/// Crate error type. Carries no credential material - username/password
/// never reach logs (aeris-trojan discipline).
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
            ErrorKind::ServerReply(code) => {
                write!(f, "socks5: server_reply {code} ({})", self.detail)
            }
            other => write!(f, "socks5: {} ({})", other.as_str(), self.detail),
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
    fn display_server_reply_includes_code() {
        let err = Error::new(ErrorKind::ServerReply(5), "connection refused");
        assert_eq!(
            err.to_string(),
            "socks5: server_reply 5 (connection refused)"
        );
        assert_eq!(err.kind(), ErrorKind::ServerReply(5));
        assert_eq!(err.detail(), "connection refused");
    }

    #[test]
    fn kind_names_are_stable() {
        assert_eq!(ErrorKind::InvalidAddress.as_str(), "invalid_address");
        assert_eq!(ErrorKind::BadVersion.as_str(), "bad_version");
        assert_eq!(ErrorKind::AuthFailed.as_str(), "auth_failed");
        assert_eq!(ErrorKind::Truncated.as_str(), "truncated");
        assert_eq!(ErrorKind::Eof.as_str(), "eof");
        assert_eq!(ErrorKind::Io.as_str(), "io");
        assert_eq!(
            ErrorKind::InvalidBindAddress.as_str(),
            "invalid_bind_address"
        );
        assert_eq!(ErrorKind::FragmentedPayload.as_str(), "fragmented_payload");
        assert_eq!(ErrorKind::ReservedNonZero.as_str(), "reserved_non_zero");
    }
}
