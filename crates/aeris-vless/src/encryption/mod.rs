//! VLESS encryption (`Xray proxy/vless/encryption`, mihomo
//! `transport/vless/encryption`) — **client side only** (track P5, slice
//! 12-49A).
//!
//! # Scope
//!
//! Aeris has no VLESS inbound/server mode (deferred server mode, boundary
//! N8), so this module implements the client half of the Xray VLESS
//! encryption protocol: parsing the `encryption` config string (factory
//! parity), the relay/hello construction, the AEAD/CTR primitives, the
//! padding planner and the frame codec. The async orchestration landed in
//! 12-49B: [`ClientInstance::handshake`] (IO half of the reference
//! `Handshake`), [`EncryptionConn`] (the async `CommonConn` counterpart
//! with the mode-2 `XorConn` folded in); config-gate and dial-path
//! wiring land in 12-49C.
//!
//! Parity is proven against a real Xray server as a black box (the
//! `xray_server.rs` interop harness), never by porting server code.
//!
//! # Wire format (reference semantics)
//!
//! Config string (client):
//! `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.<keys...>.<padding?>`
//! where each key is base64-url-no-pad of a 32-byte X25519 public key or a
//! 1184-byte ML-KEM-768 encapsulation key; segments shorter than 20 chars
//! are padding specs (`prob-min-max`, dot-separated).
//!
//! Client hello (1-RTT):
//! `iv(16) ‖ relays(Σ payload+32, last hash trimmed) ‖ pfsKeyExchange(1250)
//! ‖ padding(P)` — the pfs exchange and padding sections are sealed with
//! `AEAD(iv, nfsKey)`; each relay payload may be XOR-obfuscated (xorpub/
//! random) and chained with the previous relay's shared secret.
//!
//! Frame codec: 5-byte header `[23, 3, 3, len>>8, len]` with
//! `17 ≤ len ≤ 16640` (the Xray/RFC 8446 §5.2 bound; mihomo relaxes it to
//! 17000 under a `TODO` — Aeris keeps the protocol-defined value). The
//! header length covers `payload ‖ tag(16)`; the header itself is AAD.
//!
//! AEAD nonces are 12-byte counters incremented in place (little-endian
//! byte order with carry through all 12 bytes); `MaxNonce = 0xff × 12`
//! triggers AEAD re-derivation over the framed bytes (reference
//! `CommonConn`). The XorConn CTR mode derives its AES-256 key with
//! BLAKE3's derive-key construction under the constant context `VLESS`.
//!
//! # Cryptographic provenance
//!
//! - BLAKE3 derive-key with **byte** contexts: the vendored fork
//!   `third_party/blake3` (additive `derive_key_from_bytes` /
//!   `hazmat::hash_derive_key_context_from_bytes`); the upstream API only
//!   accepts `&str` contexts while the protocol feeds it arbitrary bytes
//!   (IVs, sealed tickets, public keys). Record: DEPENDENCY-POLICY.md /
//!   UPSTREAM-LICENSES.md.
//! - ML-KEM-768: `ml-kem` 0.3.8 (`hazmat` feature; randomness from the
//!   aws-lc-rs CSPRNG — byte-identical to the crate's `encapsulate_with_rng`
//!   path, no `rand_core`/`getrandom` edges).
//! - X25519 / CSPRNG: aws-lc-rs (D-30 backend discipline; the transport
//!   AEAD crates follow the aeris-shadowsocks2022 precedent).
//!
//! # Secret hygiene
//!
//! Shared secrets (`nfsKey`, `UnitedKey`, tickets, ephemeral private keys)
//! are never logged and never included in error messages; `Debug`
//! implementations redact them (AGENTS §2, SPECIFICATION §7).

pub mod aead;
pub mod client;
pub mod codec;
pub mod config;
pub mod conn;
pub mod handshake;
pub mod padding;
pub mod xor;

use std::fmt;
use std::io;

pub use aead::StreamAead;
pub use client::{
    ClientHelloPrep, ClientInstance, EphemeralPfs, HelloMode, PfsCompletion, ZeroRttState,
};
pub use config::{ClientEncryptionSettings, ClientKeyMaterial, XorMode, parse_client_encryption};
pub use conn::{EncryptedStream, EncryptionConn, EncryptionRead, EncryptionWrite};
pub use padding::{PaddingPlan, PaddingSpec};
pub use xor::{Aes256Ctr, XorIn, XorOut};

/// Frame header magic bytes (reference `EncodeHeader`: 23, 3, 3).
pub const HEADER_MAGIC: [u8; 3] = [23, 3, 3];

/// Header size in bytes (`magic(3) ‖ length(2)`).
pub const HEADER_LEN: usize = 5;

/// AEAD tag size for both ciphers (AES-256-GCM, ChaCha20-Poly1305).
pub const TAG_LEN: usize = 16;

/// Minimum decoded frame length (reference `DecodeHeader`: `l < 17` is
/// invalid; the length covers `payload ‖ tag`).
pub const MIN_FRAME_LENGTH: usize = 17;

/// Maximum decoded frame length. The Xray reference uses 16640 (TLS 1.3
/// max record: 16384 + 256, RFC 8446 §5.2); mihomo relaxes it to 17000
/// under a `TODO: TLSv1.3 max length` comment. Aeris keeps the
/// protocol-defined 16640 — stricter validation with no interop impact
/// (reference servers never emit frames above 8213 bytes: 8192 payload
/// chunks + tag + header).
pub const MAX_FRAME_LENGTH: usize = 16_640;

/// Nonce size in bytes (12-byte counter, both AEADs).
pub const NONCE_LEN: usize = 12;

/// Hello IV size in bytes (reference `Handshake`: `iv := clientHello[:16]`).
pub const IV_LEN: usize = 16;

/// Sealed 2-byte length prefix: `EncodeLength` (2 bytes) plus the AEAD
/// tag (16) — the size of every sealed length section in the hello and
/// response streams (reference `Seal(..., EncodeLength(l), ...)`).
pub const SEALED_LENGTH_PREFIX: usize = 2 + TAG_LEN;

/// `MaxNonce` — the all-ones nonce. Reaching it re-derives the AEAD over
/// the framed bytes (reference `CommonConn.Write`/`Read`).
pub const MAX_NONCE: [u8; NONCE_LEN] = [0xff; NONCE_LEN];

/// ML-KEM-768 seed (decapsulation key) size — FIPS 203, 64 bytes for all
/// security levels (reference `MLKEM768SeedLength = mlkem.SeedSize`).
pub const MLKEM768_SEED_LENGTH: usize = 64;

/// ML-KEM-768 encapsulation key size (reference `MLKEM768ClientLength =
/// mlkem.EncapsulationKeySize768`).
pub const MLKEM768_CLIENT_LENGTH: usize = 1_184;

/// ML-KEM-768 ciphertext size (reference relay payload / server pfs key).
pub const MLKEM768_CIPHERTEXT_LENGTH: usize = 1_088;

/// X25519 public/private key size (reference `X25519PasswordSize` /
/// `X25519PrivateKeySize`).
pub const X25519_KEY_SIZE: usize = 32;

/// Pfs key-exchange section size: sealed length (18) ‖ sealed pfs public
/// key `ek(1184) ‖ x25519pub(32) ‖ tag(16)` (reference
/// `pfsKeyExchangeLength = 18 + 1184 + 32 + 16`).
pub const PFS_KEY_EXCHANGE_LENGTH: usize = 18 + MLKEM768_CLIENT_LENGTH + X25519_KEY_SIZE + TAG_LEN;

/// BLAKE3 derive-key context for the XorConn CTR streams (reference
/// `NewCTR`: `blake3.DeriveKey(k, "VLESS", key)` — "avoids using key
/// directly"). Byte form: the protocol's other derive-key contexts (IVs,
/// tickets, keys) are arbitrary bytes, hence the fork's byte API.
pub const CTR_CONTEXT: &[u8] = b"VLESS";

/// Client hello relay slot: payload size plus the 32-byte chained-hash
/// slot that follows every relay except the last (reference `Init`).
pub const RELAY_HASH_LEN: usize = 32;

/// `CommonConn.Write` chunk size (reference: 8192-byte payloads per frame
/// "for avoiding another copy() in peer's Read()").
pub const HELLO_CHUNK: usize = 8_192;

/// Whether this machine has hardware AES-GCM acceleration (reference
/// `HasAESGCMHardwareSupport`, "keep in sync with
/// crypto/internal/fips140/aes/gcm.supportsAESGCM").
///
/// The flag only selects the AEAD: the reference server starts with
/// `UseAES = true` and flips to ChaCha20-Poly1305 when the client sealed
/// with ChaCha (no hardware), so correctness is preserved either way —
/// the flag is a performance choice. The reference detects x86 (AES +
/// PCLMULQDQ + SSE4.1 + SSSE3), ARM64 (AES + PMULL), s390x and ppc64;
/// Aeris targets x86_64 Windows (deny.toml graph), which `std::arch`
/// covers with no dependency. Other architectures conservatively select
/// ChaCha20-Poly1305 (always correct, no AES assumption).
#[must_use]
pub fn has_aes_gcm_hardware_support() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

/// Crate-internal error type for the encryption module.
///
/// Typed errors per AGENTS §4; messages never contain key material.
#[derive(Debug)]
pub enum Error {
    /// The `encryption` config string (or a padding spec) is malformed.
    Config(String),
    /// A cryptographic operation failed (AEAD authentication, key
    /// agreement, KEM decapsulation input, ...). The detail is a fixed
    /// category — never key material.
    Crypto(&'static str),
    /// A frame header failed validation (bad magic or out-of-range
    /// length). Reference `ErrInvalidHeader`; in 0-RTT mode this
    /// invalidates the ticket and requests a new handshake.
    InvalidHeader,
    /// The 0-RTT ticket is expired/invalid — the caller must run a full
    /// 1-RTT handshake (reference "new handshake needed").
    NeedHandshake,
    /// An underlying IO error (used by the async handshake in 12-49B).
    Io(io::Error),
}

impl Error {
    /// A short, stable, non-secret description of the failure category.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Config(_) => "config",
            Self::Crypto(_) => "crypto",
            Self::InvalidHeader => "invalid-header",
            Self::NeedHandshake => "need-handshake",
            Self::Io(_) => "io",
        }
    }

    pub(crate) fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    pub(crate) fn crypto(detail: &'static str) -> Self {
        Self::Crypto(detail)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(m) => write!(f, "invalid vless encryption config: {m}"),
            Self::Crypto(d) => write!(f, "vless encryption crypto failure: {d}"),
            Self::InvalidHeader => write!(f, "invalid vless encryption frame header"),
            Self::NeedHandshake => write!(f, "0-RTT ticket expired; new handshake needed"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Result alias for the encryption module.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_detection_is_consistent() {
        // The flag must equal the CPUID-derived value on x86; on other
        // architectures it is the conservative false. Either way the
        // selection is valid (the server adapts), but the x86 path must
        // not panic and must agree with a direct probe.
        let flag = has_aes_gcm_hardware_support();
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            flag,
            std::arch::is_x86_feature_detected!("aes")
                && std::arch::is_x86_feature_detected!("pclmulqdq")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
        );
        let _ = flag;
    }

    #[test]
    fn constants_parity() {
        assert_eq!(PFS_KEY_EXCHANGE_LENGTH, 1250);
        assert_eq!(MLKEM768_CLIENT_LENGTH, 1184);
        assert_eq!(MLKEM768_CIPHERTEXT_LENGTH, 1088);
        assert_eq!(MLKEM768_SEED_LENGTH, 64);
        assert_eq!(MAX_FRAME_LENGTH, 16_640);
        assert_eq!(HEADER_MAGIC, [23, 3, 3]);
    }

    #[test]
    fn error_messages_never_contain_secrets() {
        // Crypto errors carry fixed categories only.
        let e = Error::crypto("aead open");
        assert_eq!(e.kind(), "crypto");
        assert!(e.to_string().contains("aead open"));
        assert_eq!(Error::InvalidHeader.kind(), "invalid-header");
        assert_eq!(Error::NeedHandshake.kind(), "need-handshake");
    }
}
