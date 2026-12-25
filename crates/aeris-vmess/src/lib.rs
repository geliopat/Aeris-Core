//! VMess protocol codec and sessions for Aeris (PROTO-02, stage 6, P1 slice A).
//!
//! # Scope
//!
//! Clean-room Rust implementation of the VMess wire protocol as implemented by
//! the reference stack (Xray-core and sing-vmess v0.2.5, the Mihomo VMess
//! backend). Covered surface:
//!
//! * Security modes: `1` legacy (AES-128-CFB, alter-id > 0), `3` AES-128-GCM,
//!   `4` ChaCha20-Poly1305, `5` none.
//! * Request option bits: chunk-stream (`1`), chunk-mask (`4`), global-padding
//!   (`8`), authenticated-length (`16`).
//! * Legacy CFB header wrapper + HMAC-MD5 id-prefix, AEAD header envelope,
//!   nested HMAC-SHA256 KDF, authID, cmdKey/alterId chains, response keys.
//! * Sessions: TCP (command 1), UDP (command 2), XUDP/Mux (command 3) with
//!   first/keep/response frames, packet-addr datagram framing.
//! * Transport-agnostic: sessions run over any `AsyncRead + AsyncWrite` stream
//!   (the Aeris transport surface supplies TCP/xhttp + TLS/reality; this crate
//!   never touches sockets itself).
//!
//! # Out of scope (documented, PARITY §2)
//!
//! * Network layers ws/h2/grpc/mkcp/mekya/gun — an Aeris-level gap shared by
//!   every protocol; only the existing Aeris transport surface is used.
//! * NTP time sync (Mihomo uses `ntp.Now`; Aeris uses system time).
//! * Server-side packet-addr verification against sing-vmess (not supported
//!   there); Aeris is client-only for VMess at this stage.
//!
//! # Verification strategy
//!
//! Oracle-driven (D-37): committed byte-vector fixtures from the Go oracle
//! (real Client↔Service over `net.Pipe`, reference Xray/sing-vmess baseline)
//! plus an optional live verify-rust gate (`AERIS_VMESS_ORACLE_BIN`).
//!
//! # Safety
//!
//! `#![forbid(unsafe_code)]` (D-30/D-35). All randomness for the handshake
//! encoder is injected explicitly via [`client::HandshakeMaterial`] so tests
//! are deterministic; production sessions draw from the OS CSPRNG.

#![forbid(unsafe_code)]

pub mod address;
pub mod chunk;
pub mod client;
pub mod crypto;
pub mod hash;
pub mod header;
pub mod kdf;
pub mod xudp;

pub use address::Address;
pub use chunk::{BodyReader, BodyWriter, Rng};
pub use client::{
    HandshakeMaterial, OsRng, VmessClient, VmessPacketAddrSession, VmessTcpSession,
    VmessUdpSession, VmessXudpSession, auto_security, establish_response_reader, now_unix,
};
pub use crypto::Cfb128;
pub use header::RequestHeader;

// ---------------------------------------------------------------------------
// Protocol constants (verified against sing-vmess v0.2.5 / Xray-core).
// ---------------------------------------------------------------------------

/// VMess protocol version.
pub const VERSION: u8 = 1;
/// Read-side chunk buffer size (`ReadChunkSize`).
pub const READ_CHUNK_SIZE: usize = 16_384;
/// Write-side chunk size (`WriteChunkSize`): the application stream is split
/// into pieces of at most this size; each piece becomes one body chunk.
pub const WRITE_CHUNK_SIZE: usize = 15_000;
/// authID timestamp validity window in seconds (`CacheDurationSeconds`).
pub const CACHE_DURATION_SECONDS: i64 = 120;
/// Maximum random padding size appended to a chunk when global padding is on.
pub const MAX_PADDING_SIZE: usize = 64;
/// AEAD tag size for both AES-GCM and ChaCha20-Poly1305 (`CipherOverhead`).
pub const CIPHER_OVERHEAD: usize = 16;

/// Commands.
pub const COMMAND_TCP: u8 = 1;
pub const COMMAND_UDP: u8 = 2;
/// Mux command: carries XUDP frames inside the ordinary body pipeline.
pub const COMMAND_MUX: u8 = 3;

/// Request option bits (the `option` byte).
pub const OPT_CHUNK_STREAM: u8 = 1;
pub const OPT_CHUNK_MASK: u8 = 4;
pub const OPT_GLOBAL_PADDING: u8 = 8;
pub const OPT_AUTHENTICATED_LENGTH: u8 = 16;

/// XUDP/Mux frame statuses.
pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEP_ALIVE: u8 = 4;

/// XUDP/Mux frame option bits.
pub const OPTION_DATA: u8 = 1;
pub const OPTION_ERROR: u8 = 2;

/// XUDP/Mux frame networks.
pub const NETWORK_TCP: u8 = 1;
pub const NETWORK_UDP: u8 = 2;

/// Magic FQDN used as the VMess header destination for packet-addr sessions
/// (`packetaddr.SeqPacketMagicAddress`, port 443).
pub const PACKET_ADDR_MAGIC_DOMAIN: &str = "sp.packet-addr.v2fly.arpa";
/// Port paired with the packet-addr magic domain.
pub const PACKET_ADDR_MAGIC_PORT: u16 = 443;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Stable error classification for fail-closed handling (D-35).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// UUID string is not a canonical 36-character UUID.
    InvalidUuid,
    /// Security mode value not accepted by this crate.
    UnsupportedSecurity,
    /// Address bytes invalid (length, family byte, domain length).
    InvalidAddress,
    /// Wire data ended in the middle of a required field.
    Truncated,
    /// Header version byte != 1.
    BadVersion,
    /// Plaintext header FNV-1a trailer mismatch.
    BadHeaderChecksum,
    /// AEAD tag verification failed (envelope, chunk, or outer body).
    AuthFailed,
    /// Legacy response header byte 0 != expected response header.
    BadResponseHeader,
    /// Chunk length field inconsistent (overflow / negative data length).
    BadChunkLength,
    /// Legacy chunk checksum mismatch.
    BadChecksum,
    /// XUDP frame status/option not acceptable on the client path.
    BadFrame,
    /// Remote closed the session (XUDP option-error frame).
    RemoteClosed,
    /// OS CSPRNG failure — never continue with weakened randomness.
    CsprngFailure,
    /// Unexpected EOF.
    Eof,
    /// Underlying stream error.
    Io,
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidUuid => "invalid_uuid",
            Self::UnsupportedSecurity => "unsupported_security",
            Self::InvalidAddress => "invalid_address",
            Self::Truncated => "truncated",
            Self::BadVersion => "bad_version",
            Self::BadHeaderChecksum => "bad_header_checksum",
            Self::AuthFailed => "auth_failed",
            Self::BadResponseHeader => "bad_response_header",
            Self::BadChunkLength => "bad_chunk_length",
            Self::BadChecksum => "bad_checksum",
            Self::BadFrame => "bad_frame",
            Self::RemoteClosed => "remote_closed",
            Self::CsprngFailure => "csprng_failure",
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

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::new(ErrorKind::Io, "stream error")
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "vmess: {} ({})", self.kind.as_str(), self.detail)
    }
}

impl std::error::Error for Error {}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_kind_names_stable_unique_and_boring() {
        let kinds = [
            ErrorKind::InvalidUuid,
            ErrorKind::UnsupportedSecurity,
            ErrorKind::InvalidAddress,
            ErrorKind::Truncated,
            ErrorKind::BadVersion,
            ErrorKind::BadHeaderChecksum,
            ErrorKind::AuthFailed,
            ErrorKind::BadResponseHeader,
            ErrorKind::BadChunkLength,
            ErrorKind::BadChecksum,
            ErrorKind::BadFrame,
            ErrorKind::RemoteClosed,
            ErrorKind::CsprngFailure,
            ErrorKind::Eof,
            ErrorKind::Io,
        ];
        let names: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
        // Every variant maps to a distinct name (exhaustive match guard).
        let mut sorted = names.clone();
        sorted.sort_unstable();
        let unique = sorted.len();
        sorted.dedup();
        assert_eq!(unique, kinds.len());
        assert_eq!(sorted.len(), kinds.len());
        // Names are machine-readable slugs — never contain runtime data.
        for n in &names {
            assert!(
                n.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "unexpected name shape: {n}"
            );
        }
    }

    #[test]
    fn error_display_detail_and_io_conversion() {
        let e = Error::new(ErrorKind::Truncated, "wire ended");
        assert_eq!(e.kind(), ErrorKind::Truncated);
        assert_eq!(e.detail(), "wire ended");
        assert_eq!(e.to_string(), "vmess: truncated (wire ended)");
        // std::error::Error surface: no source chain (no secret context kept).
        let as_dyn: &dyn std::error::Error = &e;
        assert!(as_dyn.source().is_none());
        // io::Error conversion drops the underlying message entirely: no
        // paths, keys, or peer data can leak through errors/logs (AGENTS §2).
        let io_err = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "secret-path /keys/uuid.pem",
        );
        let converted: Error = io_err.into();
        assert_eq!(converted.kind(), ErrorKind::Io);
        assert_eq!(converted.detail(), "stream error");
        assert!(!converted.to_string().contains("secret"));
        // Debug formatting stays available for diagnostics.
        assert!(format!("{e:?}").contains("Truncated"));
    }
}
