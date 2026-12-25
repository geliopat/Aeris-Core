//! Shadowsocks 2022 protocol codec and sessions for Aeris (PROTO-02, P1 slice C).
//!
//! # Scope
//!
//! Clean-room Rust implementation of the Shadowsocks 2022 wire protocol as
//! implemented by the reference stack: Mihomo `af0c8cd6` via
//! `github.com/metacubex/sing-shadowsocks2 v0.2.8` (the functional reference
//! for client semantics, AGENTS §2) and Xray-core `cb0b20e`
//! (`proxy/shadowsocks_2022`). The two references agree byte-for-byte on the
//! wire; oracle verification runs against both (see `tests/oracle_vectors.rs`).
//!
//! Covered surface:
//!
//! * Ciphers (standard set, both references): `2022-blake3-aes-128-gcm`
//!   (PSK 16 bytes), `2022-blake3-aes-256-gcm` (32),
//!   `2022-blake3-chacha20-poly1305` (32). Method names are matched exactly
//!   (Mihomo registry semantics; Xray additionally lowercases — Aeris
//!   mirrors the functional reference).
//! * Key parsing (Mihomo semantics): the password splits on `:` into the
//!   PSK list; each part is STRICT standard base64 (padded) decoding to
//!   exactly `key_len` bytes. Multi-PSK with the chacha cipher is rejected
//!   (both references: `ErrNoEIH` / "multi-key is not supported").
//! * Key derivation (BLAKE3, reference context strings):
//!   session subkey = `derive_key("shadowsocks 2022 session subkey",
//!   psk ‖ salt)`; identity subkey = `derive_key("shadowsocks 2022 identity
//!   subkey", psk ‖ salt)`; PSK hash (multi-PSK EIH) = `blake3(psk)` 64-byte
//!   digest truncated to 16.
//! * TCP sessions: request = `[salt] [EIH blocks (multi-PSK)] [fixed chunk:
//!   AEAD(0 ‖ BE64(now) ‖ BE16(var_len))] [var chunk: AEAD(addr ‖ BE16(pad)
//!   ‖ zero-padding ‖ early-data)]` then chunked stream frames
//!   `AEAD(BE16(len)) ‖ AEAD(data)` with a zero-started 12-byte nonce
//!   counter incremented with carry (reference `shadowio`/`StreamWriter`).
//!   Response = `[server-salt] [AEAD(1 ‖ BE64(now) ‖ echoed-salt ‖ BE16(len))]
//!   [AEAD(payload) if len > 0]` then the same chunk framing. Timestamp
//!   tolerance ±30 s; the echoed salt must equal the request salt.
//! * UDP: self-contained datagrams over the UDP socket (NO association —
//!   contrast the Trojan/VMess association model). AES path:
//!   `[AES-ECB(psk[0], session_id ‖ packet_id)(16)] [EIH blocks]
//!   [AEAD(body_key = session_subkey(psk_last, session_id),
//!   nonce = header[4..16], 0 ‖ BE64(now) ‖ BE16(pad) ‖ padding ‖ addr ‖
//!   payload)]`. Chacha path: `[24-byte nonce] [XChaCha20-Poly1305(psk[0],
//!   session_id ‖ packet_id ‖ 1 ‖ BE64(now) ‖ BE16(client_session) ‖
//!   BE16(pad) ‖ padding ‖ addr ‖ payload)]` — server-type packets carry the
//!   extra `client_session_id` field. Client receive side: sliding-window
//!   replay filter (128 blocks × 64 bits, window 8128 — identical algorithm
//!   in both references), server-session transition rules (a newer server
//!   session is rejected while the last packet of the old session is younger
//!   than 60 s), and the client-session-id echo check.
//! * Padding: TCP requests and UDP datagrams to port 53 carry 1..=900 random
//!   zero bytes (reference ranges: TCP `Intn(900)+1`; UDP-DNS
//!   `Intn(900-len)+1`). The padding CONTENT is zeros in Aeris and Xray;
//!   Mihomo leaves recycled pool memory there (see the divergence below).
//! * Transport-agnostic: TCP sessions run over any `AsyncRead + AsyncWrite`
//!   stream; the UDP codec is datagram-in/datagram-out (the caller wires the
//!   socket). This crate never touches sockets itself.
//!
//! # Documented divergences from the reference (fail-closed discipline)
//!
//! * **Key parsing strictness**: Xray additionally accepts raw (non-base64)
//!   PSK strings of the right length; Mihomo requires strict base64. Aeris
//!   mirrors Mihomo (the functional reference) — a raw password fails closed
//!   with [`ErrorKind::InvalidKey`] rather than being silently reinterpreted.
//! * **Empty response payload**: Xray skips the response payload frame when
//!   `len == 0`; Mihomo reads a frame unconditionally (which would misparse
//!   the stream if a server ever sent `len == 0` followed by data). Aeris
//!   skips the frame when `len == 0` (Xray semantics) — identical on the
//!   happy path and strictly safer against the reference server.
//! * **Stream chunk ceiling**: Mihomo stages at `BufferSize(32768) - 2 - 2·16
//!   = 32734` bytes per chunk (standard build); Xray uses 65535. Aeris chunks
//!   at 32734 (functional-reference parity; frames are self-delimiting, so
//!   any ceiling is wire-compatible).
//! * **Early data in the request var chunk**: Mihomo's ss outbound writes
//!   the request with an EMPTY payload (`DialConn` → `writeRequest(nil)`);
//!   Xray opportunistically stages the first buffered bytes into the var
//!   chunk. Aeris mirrors Mihomo: no early data on connect (the first
//!   [`TcpSession::write`] travels as stream frames). The server accepts
//!   both shapes (padding guarantees the §3.1.4 "payload or padding" rule).
//! * **Randomness mechanism**: padding lengths are drawn from the injected
//!   CSPRNG (`Rng` trait) instead of Go's `math/rand` (the reference uses a
//!   non-crypto PRNG for padding length only — security-irrelevant field,
//!   range parity kept). The chacha UDP nonce stream mirrors the reference
//!   mechanism exactly (BLAKE3 keyed XOF over a 32-byte CSPRNG seed).
//! * **Padding content**: a peer reads only the padding LENGTH field and skips
//!   that many bytes — the content is never inspected. Xray fills it with
//!   zeros (`zeroPadding`); Mihomo advances a pooled buffer and leaves
//!   whatever the recycled memory held (`buf.Extend` — nondeterministic).
//!   Aeris standardises on zeros (Xray-compatible, no randomness source
//!   needed). Both references accept either content, so this is wire-
//!   compatible; the oracle fixtures verify Mihomo vectors structurally for
//!   `padding_len > 0` (byte-exact only where the padding span is empty).
//! * **UDP payload ceiling**: Aeris rejects datagrams whose encoded size
//!   would exceed the 65535-byte UDP limit (reference servers stage at their
//!   internal buffer size; the wire contract is the IP/UDP datagram limit).
//!
//! # Out of scope (documented, PARITY queue)
//!
//! * Mihomo-only non-standard ciphers (`2022-blake3-chacha8-poly1305`,
//!   `2022-blake3-aes-128-ccm`, `2022-blake3-aes-256-ccm`) — reduced-round /
//!   CCM extensions outside the standard method set; rejected fail-closed
//!   (P2 queue, precedent: the Trojan add-on blocks).
//! * `udp-over-tcp` (UOT framing over the TCP connection) — a Mihomo node
//!   option outside the protocol codec; rejected fail-closed (follow-up).
//! * Mihomo ss node add-ons (obfs/v2ray-plugin/gost-plugin/shadow-tls/
//!   restls/jls/kcptun) — transport-level add-ons outside the protocol
//!   codec (P2 queue, Trojan slice B precedent).
//! * Per-datagram destination override on UDP sessions: the wire carries a
//!   destination per datagram, but Aeris sessions use one fixed destination
//!   (the connect target — Mihomo association semantics precedent, Trojan
//!   slice B).
//! * NTP-synchronised timestamps (VMess slice A precedent): the codec uses
//!   the system clock; clock skew beyond the ±30 s tolerance is a documented
//!   operational follow-up.
//!
//! # Secret hygiene
//!
//! PSKs and derived subkeys are secret material: they are parsed and used but
//! never logged and never included in error diagnostics (AGENTS §2;
//! [`Shadowsocks2022Client`] redacts its `Debug`).
//!
//! `#![forbid(unsafe_code)]` (D-30/D-35). All randomness is injected
//! explicitly via the [`Rng`] trait so tests stay deterministic; production
//! uses [`OsRng`] (aws-lc-rs, D-30 backend).

#![forbid(unsafe_code)]

pub mod address;
pub mod client;
pub mod crypto;
pub mod method;
pub mod stream;
pub mod udp;

pub use address::{Addr, AddrPort};
pub use client::{Shadowsocks2022Client, TcpSession};
pub use crypto::{AesBlock, StreamAead, UdpChaCha};
pub use method::{CipherMethod, PskSet};
pub use udp::{SlidingWindow, UdpSession};

/// Request/response header type byte: client.
pub const HEADER_TYPE_CLIENT: u8 = 0;
/// Request/response header type byte: server.
pub const HEADER_TYPE_SERVER: u8 = 1;

/// Maximum padding length (reference `MaxPaddingLength`).
pub const MAX_PADDING_LEN: usize = 900;

/// Chacha20 UDP packet nonce size (reference `PacketNonceSize`).
pub const PACKET_NONCE_SIZE: usize = 24;

/// Stream frame nonce size (reference `StreamNonceSize` / GCM and
/// ChaCha20-Poly1305 standard nonce).
pub const STREAM_NONCE_SIZE: usize = 12;

/// Fixed request-header chunk plaintext length: type(1) + timestamp(8) +
/// var-header length(2) (reference `RequestHeaderFixedChunkLength`).
pub const REQUEST_HEADER_FIXED_CHUNK_LEN: usize = 1 + 8 + 2;

/// Minimal UDP packet size accepted on the read path (reference
/// `PacketMinimalHeaderSize`).
pub const PACKET_MINIMAL_HEADER_SIZE: usize = 30;

/// AES block size (reference `AESBlockSize`).
pub const AES_BLOCK_SIZE: usize = 16;

/// AEAD tag size (reference `AEADTagSize`).
pub const AEAD_TAG_SIZE: usize = 16;

/// Maximum plaintext per stream chunk (reference Mihomo staging:
/// `BufferSize(32768) - PacketLengthBufferSize(2) - 2·Overhead(32)`).
pub const STREAM_CHUNK_MAX: usize = 32 * 1024 - 2 - 2 * AEAD_TAG_SIZE;

/// Timestamp tolerance in seconds (both references: reject `|now - ts| > 30`).
pub const TIMESTAMP_TOLERANCE_SECS: i64 = 30;

/// Server-session transition guard: a newer server session is rejected while
/// the last packet of the previous session is younger than this many seconds
/// (reference `lastRemoteSeen` rule).
pub const UDP_SESSION_TRANSITION_SECS: i64 = 60;

/// Maximum UDP datagram size on the wire (IP/UDP limit — Aeris send ceiling,
/// see the module docs).
pub const MAX_DATAGRAM_LEN: usize = 65535;

// ---------------------------------------------------------------------------
// Error type (mirrors the aeris-vmess/aeris-trojan discipline: kind + static
// detail, no key material ever reaches the diagnostics)
// ---------------------------------------------------------------------------

/// Stable error classification for fail-closed handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// PSK string invalid (not strict base64, wrong length, empty list).
    InvalidKey,
    /// Method name not in the standard set (unknown or non-standard cipher).
    UnsupportedMethod,
    /// Configuration combination rejected (multi-PSK with chacha, ...).
    UnsupportedConfig,
    /// Header type byte outside the acceptable set.
    BadHeaderType,
    /// Timestamp outside the ±30 s tolerance.
    BadTimestamp,
    /// The server did not echo the request salt.
    SaltMismatch,
    /// Wire data ended in the middle of a required field.
    Truncated,
    /// Encoded packet exceeds the UDP datagram limit.
    OversizePacket,
    /// UDP packet id replayed (sliding-window rejection).
    Replay,
    /// Server-session transition violated the 60 s guard.
    SessionTransition,
    /// AEAD authentication failed (wrong PSK, corrupted packet, ...).
    Aead,
    /// Stream frame malformed (zero-length or oversized chunk length —
    /// reference `ErrInvalidRequest` guard, Xray `StreamReader`).
    InvalidFrame,
    /// UDP client-session echo mismatch (reference `ErrBadClientSessionId`).
    BadClientSession,
    /// Destination address invalid (domain length, family byte, ...).
    InvalidAddress,
    /// Remote closed the session.
    Eof,
    /// Underlying stream error.
    Io,
    /// OS CSPRNG failure — never continue with weakened randomness.
    CsprngFailure,
}

impl ErrorKind {
    /// Stable machine-readable name (logs/tests only; never secrets).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidKey => "invalid_key",
            Self::UnsupportedMethod => "unsupported_method",
            Self::UnsupportedConfig => "unsupported_config",
            Self::BadHeaderType => "bad_header_type",
            Self::BadTimestamp => "bad_timestamp",
            Self::SaltMismatch => "salt_mismatch",
            Self::Truncated => "truncated",
            Self::OversizePacket => "oversize_packet",
            Self::Replay => "replay",
            Self::SessionTransition => "session_transition",
            Self::Aead => "aead",
            Self::InvalidFrame => "invalid_frame",
            Self::BadClientSession => "bad_client_session",
            Self::InvalidAddress => "invalid_address",
            Self::Eof => "eof",
            Self::Io => "io",
            Self::CsprngFailure => "csprng_failure",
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
        write!(
            f,
            "shadowsocks-2022: {} ({})",
            self.kind.as_str(),
            self.detail
        )
    }
}

impl std::error::Error for Error {}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;

// ---------------------------------------------------------------------------
// Randomness (aeris-vmess chunk.rs precedent: injected for determinism,
// OS CSPRNG in production — D-30 backend aws-lc-rs)
// ---------------------------------------------------------------------------

/// Cryptographically secure randomness source (injected so codec tests and
/// oracle vectors stay deterministic; production uses [`OsRng`]).
pub trait Rng {
    /// Fill `buf` with cryptographically secure random bytes.
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// Production randomness: the OS CSPRNG via aws-lc-rs (D-30: the same
/// backend as the rest of the workspace crypto stack).
pub struct OsRng;

impl Rng for OsRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        // J (D-54 б3): aws_lc_rs::rand::fill не возвращает ошибку ни на одной
        // из поддерживаемых платформ (BCrypt/genrandom) — ветка защитная.
        aws_lc_rs::rand::fill(buf).map_err(|_| Error::new(ErrorKind::CsprngFailure, "os rng"))
    }
}

/// Current UNIX time in seconds (system clock — NTP synchronisation is a
/// documented operational follow-up, VMess slice A precedent).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        // J (D-54 б3): системные часы никогда не раньше UNIX_EPOCH на
        // поддерживаемых платформах — ветка запасная.
        .unwrap_or(0)
}

/// Uniform random `usize` in `0..bound` via unbiased rejection sampling
/// over big-endian u16 draws.
///
/// The reference draws padding lengths from Go's `math/rand`
/// (`Intn(900)+1` / `Intn(900-len)+1`) — a non-crypto PRNG for a
/// security-irrelevant field. Aeris draws from the injected CSPRNG
/// (`Rng` trait) with rejection sampling so the distribution is exactly
/// uniform (documented randomness-mechanism divergence; the range parity
/// is kept). `bound` must be in `1..=65536`; the crate's call sites pass
/// at most [`MAX_PADDING_LEN`].
pub(crate) fn rand_below(rng: &mut dyn Rng, bound: usize) -> Result<usize> {
    debug_assert!((1..=65536).contains(&bound));
    let bound = bound as u32;
    // Largest multiple of `bound` not exceeding the u16 value space (65536).
    let limit = (65536 / bound) * bound;
    loop {
        let mut bytes = [0u8; 2];
        rng.fill_random(&mut bytes)?;
        let value = u16::from_be_bytes(bytes) as u32;
        if value < limit {
            return Ok((value % bound) as usize);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Rng`, всегда терпящий сбой (проверка распространения ошибки наружу).
    struct FailingRng;

    impl Rng for FailingRng {
        fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
            Err(Error::new(ErrorKind::CsprngFailure, "fixture rng"))
        }
    }

    /// `Rng`, воспроизводящий заданный байтовый сценарий (исчерпание → ошибка).
    struct ScriptRng {
        script: Vec<u8>,
        pos: usize,
    }

    impl Rng for ScriptRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for byte in buf.iter_mut() {
                *byte = *self
                    .script
                    .get(self.pos)
                    .ok_or_else(|| Error::new(ErrorKind::Io, "script rng exhausted"))?;
                self.pos += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn error_kind_names_are_stable_and_unique() {
        // Контракт логов: каждое имя непустое, уникальное, машинно-читаемое
        // (строчные ASCII + подчёркивание).
        let kinds = [
            ErrorKind::InvalidKey,
            ErrorKind::UnsupportedMethod,
            ErrorKind::UnsupportedConfig,
            ErrorKind::BadHeaderType,
            ErrorKind::BadTimestamp,
            ErrorKind::SaltMismatch,
            ErrorKind::Truncated,
            ErrorKind::OversizePacket,
            ErrorKind::Replay,
            ErrorKind::SessionTransition,
            ErrorKind::Aead,
            ErrorKind::InvalidFrame,
            ErrorKind::BadClientSession,
            ErrorKind::InvalidAddress,
            ErrorKind::Eof,
            ErrorKind::Io,
            ErrorKind::CsprngFailure,
        ];
        let mut names: Vec<&'static str> = kinds.iter().map(|k| k.as_str()).collect();
        assert_eq!(names.len(), 17, "все варианты ErrorKind должны именоваться");
        names.sort_unstable();
        let mut unique = names.clone();
        unique.dedup();
        assert_eq!(
            unique.len(),
            names.len(),
            "имена ErrorKind должны быть уникальны"
        );
        for name in &names {
            assert!(
                !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "имя {name:?} должно быть строчным snake_case"
            );
        }
    }

    #[test]
    fn error_display_and_std_error_integration() {
        let err = Error::new(ErrorKind::InvalidKey, "fixture detail");
        assert_eq!(err.kind(), ErrorKind::InvalidKey);
        assert_eq!(err.detail(), "fixture detail");
        let text = format!("{err}");
        assert!(text.contains("invalid_key"), "{text}");
        assert!(text.contains("fixture detail"), "{text}");
        // std::error::Error: dyn-использование, source отсутствует.
        let dyn_err: &dyn std::error::Error = &err;
        assert!(dyn_err.source().is_none());
    }

    #[test]
    fn os_rng_fills_buffer() {
        // Продакшн-источник случайности: сбой не допустим (детерминизм
        // тестов обеспечивают внепренённые Rng).
        let mut buf = [0u8; 64];
        OsRng.fill_random(&mut buf).unwrap();
        let mut again = [0u8; 64];
        OsRng.fill_random(&mut again).unwrap();
        // CSPRNG может случайно совпасть; проверяем только отсутствие сбоя
        // и ненулевую длину заполнения.
        assert!(!buf.is_empty());
    }

    #[test]
    fn now_unix_is_after_2020() {
        // Независимо известное время: после 2020-01-01T00:00:00Z.
        assert!(now_unix() > 1_577_836_800);
    }

    #[test]
    fn rand_below_unit_bound_always_zero() {
        // bound = 1: limit = 65536 → любое значение проходит, 7 % 1 == 0.
        let mut rng = ScriptRng {
            script: vec![0x12, 0x34],
            pos: 0,
        };
        assert_eq!(rand_below(&mut rng, 1).unwrap(), 0);
    }

    #[test]
    fn rand_below_rejects_above_limit_then_succeeds() {
        // bound = 900 → limit = (65536 / 900) * 900 = 64800: значение ровно
        // limit отклоняется (цикл повторяется), следующее — 911 % 900 = 11.
        let mut rng = ScriptRng {
            script: vec![
                0xFD, 0x20, // 64800 — ровно limit → отклонить
                0x03, 0x8F, // 911 → принять
            ],
            pos: 0,
        };
        assert_eq!(rand_below(&mut rng, 900).unwrap(), 11);
        assert_eq!(rng.pos, 4, "оба разряда должны быть израсходованы");
    }

    #[test]
    fn rand_below_propagates_rng_error() {
        let mut rng = FailingRng;
        let err = rand_below(&mut rng, 900).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CsprngFailure);
    }
}
