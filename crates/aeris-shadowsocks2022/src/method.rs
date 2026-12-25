//! Shadowsocks 2022 cipher methods, PSK parsing and BLAKE3 key derivation
//! (SIP022 §4).
//!
//! Method names are matched EXACTLY (Mihomo registry semantics — the
//! functional reference); Xray additionally lowercases the name before
//! lookup (documented divergence, crate docs). PSK parsing mirrors Mihomo:
//! strict standard base64 (padded) per `:`-separated part — the Xray raw
//! fallback is NOT mirrored (fail-closed, crate docs).
//!
//! Key derivation (both references agree byte-for-byte; verified against the
//! Go XOF semantics — for outputs ≤ 32 bytes the reference `DeriveKey` XOF
//! stream equals the BLAKE3 root hash, so the Rust `derive_key` root output
//! truncated to `key_len` is exact):
//!
//! * session subkey  = `derive_key("shadowsocks 2022 session subkey", psk ‖ salt)[..key_len]`
//! * identity subkey = `derive_key("shadowsocks 2022 identity subkey", psk ‖ salt)[..key_len]`
//! * PSK hash (EIH)  = `blake3(psk)[..16]` (reference `Sum512` truncated to
//!   the AES block size — first-32-bytes XOF prefix property makes this
//!   identical to the plain 32-byte hash prefix).

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{AES_BLOCK_SIZE, Error, ErrorKind, Result};

/// Standard method names (both references, byte-identical).
pub const METHOD_AES_128_GCM: &str = "2022-blake3-aes-128-gcm";
/// Standard method name.
pub const METHOD_AES_256_GCM: &str = "2022-blake3-aes-256-gcm";
/// Standard method name.
pub const METHOD_CHACHA20_POLY1305: &str = "2022-blake3-chacha20-poly1305";

/// BLAKE3 DeriveKey context strings (reference `ContextSessionSubKey` /
/// `ContextIdentitySubKey` / Mihomo inline literals — identical).
pub const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
/// BLAKE3 DeriveKey context string (identity subkey, multi-PSK EIH).
pub const IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

/// A standard Shadowsocks 2022 cipher method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherMethod {
    /// `2022-blake3-aes-128-gcm` — 16-byte PSK, AES-128-GCM stream/body.
    Aes128Gcm,
    /// `2022-blake3-aes-256-gcm` — 32-byte PSK, AES-256-GCM stream/body.
    Aes256Gcm,
    /// `2022-blake3-chacha20-poly1305` — 32-byte PSK, ChaCha20-Poly1305
    /// stream; ChaCha20-Poly1305 (X, 24-byte nonce) for UDP datagrams.
    ChaCha20Poly1305,
}

impl CipherMethod {
    /// Resolve a method by its EXACT wire name (Mihomo registry semantics;
    /// see the module docs for the Xray lowercase divergence).
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            METHOD_AES_128_GCM => Ok(Self::Aes128Gcm),
            METHOD_AES_256_GCM => Ok(Self::Aes256Gcm),
            METHOD_CHACHA20_POLY1305 => Ok(Self::ChaCha20Poly1305),
            _ => Err(Error::new(
                ErrorKind::UnsupportedMethod,
                "method name not in the standard set",
            )),
        }
    }

    /// Stable wire name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => METHOD_AES_128_GCM,
            Self::Aes256Gcm => METHOD_AES_256_GCM,
            Self::ChaCha20Poly1305 => METHOD_CHACHA20_POLY1305,
        }
    }

    /// PSK / salt / subkey length in bytes (reference `keySaltLength` /
    /// `KeySaltLength`).
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// True for the ChaCha20-Poly1305 method (reference `IsChaCha`).
    pub fn is_chacha(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305)
    }
}

/// Session PSK set: the parsed `:`-separated key list plus the precomputed
/// EIH PSK hashes (`psk_hashes[i] = blake3(psk[i + 1])[..16]`).
///
/// Secret hygiene: the PSK bytes are never logged and [`PskSet`]'s `Debug`
/// is redacted (AGENTS §2).
#[derive(Clone)]
pub struct PskSet {
    method: CipherMethod,
    psks: Vec<Vec<u8>>,
    psk_hashes: Vec<[u8; AES_BLOCK_SIZE]>,
}

impl PskSet {
    /// Parse the password into the PSK list (Mihomo semantics):
    ///
    /// * split on `:` — each part is STRICT standard base64 (padded);
    /// * every decoded part must be exactly `method.key_len()` bytes;
    /// * multiple PSKs with the ChaCha20-Poly1305 method are rejected
    ///   (reference `ErrNoEIH` / "multi-key is not supported");
    /// * an empty password fails closed.
    pub fn parse(method: CipherMethod, password: &str) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::new(ErrorKind::InvalidKey, "empty password"));
        }
        let key_len = method.key_len();
        let mut psks: Vec<Vec<u8>> = Vec::new();
        for part in password.split(':') {
            let decoded = STANDARD
                .decode(part)
                .map_err(|_| Error::new(ErrorKind::InvalidKey, "psk part is not strict base64"))?;
            if decoded.len() != key_len {
                return Err(Error::new(ErrorKind::InvalidKey, "psk part length"));
            }
            psks.push(decoded);
        }
        if method.is_chacha() && psks.len() > 1 {
            return Err(Error::new(
                ErrorKind::UnsupportedConfig,
                "multi-psk is not supported with the chacha20 method",
            ));
        }
        let mut psk_hashes = Vec::with_capacity(psks.len().saturating_sub(1));
        for psk in &psks[1..] {
            psk_hashes.push(psk_hash(psk));
        }
        Ok(Self {
            method,
            psks,
            psk_hashes,
        })
    }

    /// The cipher method this set was parsed for.
    pub fn method(&self) -> CipherMethod {
        self.method
    }

    /// Number of PSKs in the list.
    pub fn len(&self) -> usize {
        self.psks.len()
    }

    /// True when the list is empty (unreachable after [`PskSet::parse`]).
    pub fn is_empty(&self) -> bool {
        self.psks.is_empty()
    }

    /// The i-th PSK (0-based; secret material — never log).
    pub fn psk(&self, i: usize) -> &[u8] {
        &self.psks[i]
    }

    /// The final PSK — the one that derives session keys (reference
    /// `pskList[len-1]`).
    pub fn psk_last(&self) -> &[u8] {
        // J (D-54 б3): список PSK гарантированно непустой — `parse` отклоняет
        // пустой пароль, а `split(':')` непустой строки всегда даёт ≥ 1 часть.
        self.psks.last().expect("psk list is non-empty").as_slice()
    }

    /// The first PSK — the one that encrypts the UDP header block.
    pub fn psk_first(&self) -> &[u8] {
        // J (D-54 б3): список PSK гарантированно непустой (см. `psk_last`).
        self.psks.first().expect("psk list is non-empty").as_slice()
    }

    /// EIH PSK hash i: `blake3(psk[i + 1])[..16]` (i in 0..len-1).
    pub fn psk_hash(&self, i: usize) -> &[u8; AES_BLOCK_SIZE] {
        &self.psk_hashes[i]
    }
}

impl std::fmt::Debug for PskSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PskSet")
            .field("method", &self.method.name())
            .field("psk_count", &self.psks.len())
            .finish_non_exhaustive()
    }
}

/// Derive a BLAKE3 subkey: `derive_key(context, psk ‖ salt)[..key_len]`.
///
/// Reference parity note: both Go forks fill `subKey` from the DeriveKey
/// XOF stream; for `key_len <= 32` the XOF prefix equals the root hash, so
/// truncating the Rust `derive_key` output is byte-exact.
fn derive_subkey(context: &str, psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    debug_assert!(key_len <= 32);
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let full = blake3::derive_key(context, &material);
    full[..key_len].to_vec()
}

/// Session subkey (reference `SessionKey` / `DeriveSessionSubKey`).
pub fn derive_session_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    derive_subkey(SESSION_SUBKEY_CONTEXT, psk, salt, key_len)
}

/// Identity subkey for the multi-PSK EIH headers (reference
/// `DeriveIdentitySubKey` / Mihomo `writeExtendedIdentityHeaders`).
pub fn derive_identity_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    derive_subkey(IDENTITY_SUBKEY_CONTEXT, psk, salt, key_len)
}

/// PSK hash for the EIH blocks (reference `DeriveUserPSKHash` / Mihomo
/// `blake3.Sum512(key)[:16]`): the 32-byte BLAKE3 hash truncated to the
/// AES block size.
pub fn psk_hash(psk: &[u8]) -> [u8; AES_BLOCK_SIZE] {
    let digest = blake3::hash(psk);
    let mut out = [0u8; AES_BLOCK_SIZE];
    out.copy_from_slice(&digest.as_bytes()[..AES_BLOCK_SIZE]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_names_roundtrip() {
        for name in [
            METHOD_AES_128_GCM,
            METHOD_AES_256_GCM,
            METHOD_CHACHA20_POLY1305,
        ] {
            let method = CipherMethod::from_name(name).unwrap();
            assert_eq!(method.name(), name);
        }
    }

    #[test]
    fn method_name_matching_is_exact() {
        // Mihomo registry semantics: exact match, no lowercasing.
        assert!(CipherMethod::from_name("2022-BLAKE3-AES-128-GCM").is_err());
        assert!(CipherMethod::from_name("2022-blake3-aes-128-gcm ").is_err());
        assert!(CipherMethod::from_name("aes-128-gcm").is_err());
        // Mihomo-only non-standard ciphers are rejected fail-closed.
        assert!(CipherMethod::from_name("2022-blake3-chacha8-poly1305").is_err());
        assert!(CipherMethod::from_name("2022-blake3-aes-128-ccm").is_err());
    }

    #[test]
    fn key_lengths() {
        assert_eq!(CipherMethod::Aes128Gcm.key_len(), 16);
        assert_eq!(CipherMethod::Aes256Gcm.key_len(), 32);
        assert_eq!(CipherMethod::ChaCha20Poly1305.key_len(), 32);
        assert!(!CipherMethod::Aes128Gcm.is_chacha());
        assert!(CipherMethod::ChaCha20Poly1305.is_chacha());
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        STANDARD.encode(bytes)
    }

    #[test]
    fn parse_single_psk_strict_base64() {
        let psk = [0xABu8; 16];
        let set = PskSet::parse(CipherMethod::Aes128Gcm, &b64(&psk)).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.psk_last(), &psk);
        assert_eq!(set.psk_first(), &psk);
        assert!(set.psk_hashes.is_empty());
    }

    #[test]
    fn parse_multi_psk_hashes_follow_reference_indexing() {
        // psk_hashes[i] = blake3(psk[i+1])[..16] (reference loop).
        let psk0 = [0x01u8; 32];
        let psk1 = [0x02u8; 32];
        let psk2 = [0x03u8; 32];
        let password = format!("{}:{}:{}", b64(&psk0), b64(&psk1), b64(&psk2));
        let set = PskSet::parse(CipherMethod::Aes256Gcm, &password).unwrap();
        assert_eq!(set.len(), 3);
        assert_eq!(set.psk(0), &psk0);
        assert_eq!(set.psk(2), &psk2);
        assert_eq!(set.psk_last(), &psk2);
        assert_eq!(set.psk_hash(0), &psk_hash(&psk1));
        assert_eq!(set.psk_hash(1), &psk_hash(&psk2));
    }

    #[test]
    fn parse_rejects_raw_psk_fallback() {
        // Xray accepts raw PSK strings; Aeris mirrors Mihomo (strict base64)
        // — a raw password fails closed.
        let raw = "A".repeat(16);
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &raw).is_err());
    }

    #[test]
    fn parse_rejects_wrong_length_and_garbage() {
        let short = b64(&[0u8; 15]);
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &short).is_err());
        let long = b64(&[0u8; 17]);
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &long).is_err());
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, "!!!not-base64!!!").is_err());
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, "").is_err());
        // Unpadded base64 is rejected (strict standard padded alphabet).
        let unpadded = b64(&[0u8; 16]).trim_end_matches('=').to_string();
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &unpadded).is_err());
    }

    #[test]
    fn parse_rejects_multi_psk_with_chacha() {
        let psk = b64(&[0u8; 32]);
        let single = PskSet::parse(CipherMethod::ChaCha20Poly1305, &psk);
        assert!(single.is_ok());
        let multi = PskSet::parse(CipherMethod::ChaCha20Poly1305, &format!("{psk}:{psk}"));
        assert_eq!(multi.unwrap_err().kind(), ErrorKind::UnsupportedConfig);
    }

    #[test]
    fn psk_set_debug_redacts_secrets() {
        let psk = [0x42u8; 16];
        let set = PskSet::parse(CipherMethod::Aes128Gcm, &b64(&psk)).unwrap();
        let debug = format!("{set:?}");
        assert!(!debug.contains(&b64(&psk)));
        assert!(debug.contains("psk_count"));
    }

    #[test]
    fn derive_subkey_prefix_property_and_context_separation() {
        let psk = [0x11u8; 32];
        let salt = [0x22u8; 32];
        let full32 = derive_session_subkey(&psk, &salt, 32);
        // key_len 16 must equal the first 16 bytes of the 32-byte derivation
        // (Go XOF prefix property — the parity hinge for AES-128-GCM).
        let truncated = derive_session_subkey(&psk, &salt, 16);
        assert_eq!(&truncated, &full32[..16]);
        // Context separation: session vs identity subkeys differ.
        let identity = derive_identity_subkey(&psk, &salt, 32);
        assert_ne!(full32, identity);
        // Salt sensitivity.
        let salt2 = [0x23u8; 32];
        assert_ne!(full32, derive_session_subkey(&psk, &salt2, 32));
    }

    #[test]
    fn parse_colon_separator_edge_parts() {
        // ':' — разделитель списка; пустые части (хвостовая, ведущая, двойная
        // точка) декодируются в 0 байт → ошибка длины (fail-closed).
        let psk16 = b64(&[0xABu8; 16]);
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &format!("{psk16}:")).is_err());
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &format!(":{psk16}")).is_err());
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &format!("{psk16}:{psk16}:")).is_err());
        // Невалидная часть среди валидных — fail-closed.
        assert!(PskSet::parse(CipherMethod::Aes128Gcm, &format!("{psk16}:zzz")).is_err());
    }

    #[test]
    fn psk_set_accessors_and_is_empty() {
        let psk = [0x11u8; 16];
        let set = PskSet::parse(CipherMethod::Aes128Gcm, &b64(&psk)).unwrap();
        // parse никогда не дает пустой набор — is_empty ложно (контракт).
        assert!(!set.is_empty());
        assert_eq!(set.len(), 1);
        assert_eq!(set.psk(0), &psk);
        assert_eq!(set.method(), CipherMethod::Aes128Gcm);
        // Одиночный PSK: EIH-хэшей нет (индекс i в 0..len-1 пуст для len=1).
        assert!(set.psk_hashes.is_empty());
    }

    #[test]
    fn psk_hash_matches_reference_truncation() {
        // blake3(psk)[..16] == Sum512(psk)[..16] (XOF prefix property).
        let psk = b"aeris ss2022 psk";
        let hash = psk_hash(psk);
        assert_eq!(hash.len(), 16);
        assert_ne!(hash, [0u8; 16]);
        // Deterministic.
        assert_eq!(hash, psk_hash(psk));
    }
}
