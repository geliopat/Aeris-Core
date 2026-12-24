//! Content hash for provider payloads (stage 8, sub-item 4).
//!
//! # Reference parity
//!
//! Mihomo wraps MD5-16 in [`HashType`] (`common/utils/hash.go`):
//! `MakeHash(data)`, `Equal`, `String()` (lowercase hex), `IsValid()`
//! (non-zero sentinel). The hash feeds exactly two decisions: fetcher
//! change detection (`loadBuf` hash equality) and the ETag cache
//! (`GetPathByHash` file names, conditional requests). It never crosses
//! a boundary where byte-level MD5 compatibility matters — cache file
//! names and stored hashes are internal to one Aeris installation.
//!
//! # Divergence (documented)
//!
//! Aeris uses blake2b-256 from the already-locked `blake2` pin instead
//! of MD5: faster, no new dependency, identical equality/validity
//! semantics. The reference MD5 is cryptographically broken anyway and
//! is used purely as a checksum here.

use std::fmt;

use blake2::Blake2b;
use digest::Digest;
use digest::typenum::U32;

/// blake2b-256 (the locked `blake2` 0.10.6 exposes `Blake2b512` but no
/// `Blake2b256` alias; the sized form is the same public API surface).
type Blake2b256 = Blake2b<U32>;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Digest size in bytes (blake2b-256).
pub const HASH_LEN: usize = 32;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Fixed-size content hash with the reference `HashType` semantics.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContentHash([u8; HASH_LEN]);

impl ContentHash {
    /// Zero sentinel; parity `HashType` zero value (`IsValid` false).
    pub const ZERO: Self = Self([0; HASH_LEN]);

    /// Parity `MakeHash`: digest of the whole slice (empty input hashes
    /// the empty digest — the reference `MakeHash(nil)` does the same).
    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = Blake2b256::new();
        hasher.update(bytes);
        Self(hasher.finalize().into())
    }

    /// Parity `IsValid`: false only for the all-zero sentinel.
    pub fn is_valid(&self) -> bool {
        *self != Self::ZERO
    }

    /// Parity `Bytes`.
    pub fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }

    /// Parity `String`: lowercase hex.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(HASH_LEN * 2);
        for byte in self.0 {
            out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
            out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
        }
        out
    }

    /// Strict lowercase-or-uppercase hex decode (parity `hex.Decode`:
    /// accepts both cases, rejects any other length/character).
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != HASH_LEN * 2 {
            return None;
        }
        let mut out = [0u8; HASH_LEN];
        for (index, pair) in bytes.chunks(2).enumerate() {
            out[index] = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
        }
        Some(Self(out))
    }
}

impl fmt::Display for ContentHash {
    /// Parity `HashType.String()`: lowercase hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHash({})", self.to_hex())
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Serde: hex-text representation (parity `HashType.MarshalText` /
/// `UnmarshalText` — the reference msgpack cache stores raw bytes via
/// `MarshalBinary`; the Aeris JSON cache uses the text form, an internal
/// storage detail).
impl Serialize for ContentHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ContentHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text).ok_or_else(|| {
            D::Error::invalid_value(serde::de::Unexpected::Str(&text), &"64 hex digits")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_distinct() {
        assert_eq!(ContentHash::of(b""), ContentHash::of(b""));
        assert_ne!(ContentHash::of(b"a"), ContentHash::of(b"b"));
        assert_eq!(ContentHash::of(b"abc"), ContentHash::of(b"abc"),);
    }

    #[test]
    fn empty_input_hashes_to_known_vector() {
        // blake2b-256 of the empty input; regression pin (algorithm is
        // an internal detail — see module docs).
        let expected = "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8";
        assert_eq!(ContentHash::of(b"").to_hex(), expected);
    }

    #[test]
    fn zero_sentinel_validity() {
        assert!(!ContentHash::ZERO.is_valid());
        assert!(ContentHash::of(b"").is_valid());
        assert!(ContentHash::of(&[0u8; 32]).is_valid());
    }

    #[test]
    fn hex_roundtrip_and_strictness() {
        let hash = ContentHash::of(b"roundtrip");
        let hex = hash.to_hex();
        assert_eq!(hex.len(), HASH_LEN * 2);
        assert_eq!(ContentHash::from_hex(&hex), Some(hash));
        // hex.Decode accepts uppercase too.
        assert_eq!(ContentHash::from_hex(&hex.to_uppercase()), Some(hash));
        // Rejects wrong lengths and non-hex characters.
        assert_eq!(ContentHash::from_hex(""), None);
        assert_eq!(ContentHash::from_hex(&hex[..hex.len() - 1]), None);
        assert_eq!(ContentHash::from_hex(&format!("{hex}g")), None);
        assert_eq!(ContentHash::from_hex(&format!(" {hex}")), None);
    }

    #[test]
    fn display_matches_to_hex() {
        let hash = ContentHash::of(b"display");
        assert_eq!(hash.to_string(), hash.to_hex());
    }

    #[test]
    fn as_bytes_debug_and_strict_hex_characters() {
        let hash = ContentHash::of(b"payload");
        // Parity Bytes: the raw digest bytes.
        assert_eq!(hash.as_bytes().len(), HASH_LEN);
        assert_eq!(hash.as_bytes(), &ContentHash::of(b"payload").0);
        // Debug spelling (the hash is an internal checksum, not a secret).
        assert_eq!(
            format!("{hash:?}"),
            format!("ContentHash({})", hash.to_hex())
        );
        // hex_value rejects non-hex characters at the VALID length too —
        // the wrong-length vectors above fail the length check first.
        let hex = hash.to_hex();
        let mut broken = hex.clone();
        broken.replace_range(10..11, "g");
        assert_eq!(ContentHash::from_hex(&broken), None);
        let mut broken_upper = hex;
        broken_upper.replace_range(20..21, "Z");
        assert_eq!(ContentHash::from_hex(&broken_upper), None);
    }

    #[test]
    fn serde_hex_text_roundtrip() {
        // Parity MarshalText/UnmarshalText: hex text both ways.
        let hash = ContentHash::of(b"serde");
        let text = serde_json::to_string(&hash).unwrap();
        assert_eq!(text, format!("\"{}\"", hash.to_hex()));
        let back: ContentHash = serde_json::from_str(&text).unwrap();
        assert_eq!(back, hash);
        // Zero sentinel survives too.
        let zero_json = serde_json::to_string(&ContentHash::ZERO).unwrap();
        let zero: ContentHash = serde_json::from_str(&zero_json).unwrap();
        assert_eq!(zero, ContentHash::ZERO);
        // Strict decode: wrong length / characters / type are errors.
        assert!(serde_json::from_str::<ContentHash>("\"zz\"").is_err());
        assert!(serde_json::from_str::<ContentHash>("\"abc\"").is_err());
        assert!(serde_json::from_str::<ContentHash>("123").is_err());
    }
}
