//! REALITY configuration types.
//!
//! Maps the Xray `reality.Config` JSON structure to typed Rust:
//! - `public_key`: server's X25519 public key (base64 or hex, 32 bytes).
//! - `short_id`: 8-byte session authenticator (hex string, 16 chars).
//! - `server_name`: SNI to present in `ClientHello`.
//! - `fingerprint`: uTLS browser fingerprint identifier (e.g. "chrome").
//! - `max_time_diff`: allowed timestamp drift in seconds (default 60).
//!
//! Security: no secrets in Debug output; `short_id` and `public_key`
//! are redacted in `Debug` impl.

use std::fmt;

use crate::error::Error;

/// REALITY client configuration.
#[derive(Clone)]
pub struct RealityConfig {
    /// Server's X25519 public key (32 raw bytes).
    pub public_key: [u8; 32],
    /// Session short ID (8 bytes).
    pub short_id: [u8; 8],
    /// SNI server name to present in the TLS `ClientHello`.
    pub server_name: String,
    /// uTLS fingerprint identifier (informational; the actual
    /// `ClientHello` shaping is deferred to the TLS integration layer).
    pub fingerprint: Option<String>,
    /// Maximum allowed timestamp drift in seconds (default 60).
    pub max_time_diff_secs: u32,
    /// Optional TLS cipher-suite pin. `None` (production default) lets the
    /// server negotiate from the suites the client offers; interop tests pin
    /// `Aes128GcmSha256` for a deterministic camouflage flight.
    pub cipher_suite: Option<torajs_tls::CipherSuite>,
}

impl RealityConfig {
    /// Parse a REALITY key string (base64url-no-pad or hex) into 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] if the string is not a valid
    /// 32-byte key in either encoding.
    pub fn parse_key32(raw: &str) -> Result<[u8; 32], Error> {
        let t = raw.trim();
        // Try hex first (64 hex chars).
        if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16)
                    // J (D-54 б3 с2): the guard above admits ASCII hexdigits
                    // only, so from_str_radix(radix 16) cannot fail here.
                    .map_err(|_| Error::InvalidPublicKey)?;
            }
            return Ok(out);
        }
        // Try base64url-no-pad.
        if let Some(bytes) = base64_decode_url_safe_no_pad(t)
            .ok()
            .filter(|b| b.len() == 32)
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
        Err(Error::InvalidPublicKey)
    }

    /// Parse a short ID hex string (up to 16 hex chars = 8 bytes).
    ///
    /// Shorter values are zero-padded to 8 bytes on the right.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidShortId`] if the string is not valid hex
    /// or longer than 16 characters.
    pub fn parse_short_id(raw: &str) -> Result<[u8; 8], Error> {
        let t = raw.trim();
        if t.len() > 16 {
            return Err(Error::InvalidShortId);
        }
        if !t.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::InvalidShortId);
        }
        let mut out = [0u8; 8];
        let bytes_len = t.len() / 2;
        for i in 0..bytes_len {
            out[i] =
                u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).map_err(|_| Error::InvalidShortId)?;
        }
        Ok(out)
    }
}

impl fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityConfig")
            .field("public_key", &"[REDACTED]")
            .field("short_id", &"[REDACTED]")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("max_time_diff_secs", &self.max_time_diff_secs)
            .field("cipher_suite", &self.cipher_suite)
            .finish()
    }
}

/// Minimal base64url-no-pad decoder (no external dependency).
fn base64_decode_url_safe_no_pad(input: &str) -> Result<Vec<u8>, ()> {
    const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut lookup = [0xFFu8; 256];
    for (i, &b) in B64URL.iter().enumerate() {
        lookup[b as usize] = u8::try_from(i).expect("B64URL has 64 entries");
    }

    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &c in input.as_bytes() {
        let v = lookup[c as usize];
        if v == 0xFF {
            return Err(());
        }
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xFF).expect("8 bits fit in u8"));
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_key32_hex() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let key = RealityConfig::parse_key32(hex).expect("hex key");
        assert_eq!(key[0], 0x01);
        assert_eq!(key[31], 0xef);
    }

    #[test]
    fn parse_key32_base64url() {
        // base64url-no-pad of 32 zero bytes.
        let b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 43 chars for 32 bytes
        let key = RealityConfig::parse_key32(b64).expect("base64 key");
        assert_eq!(key, [0u8; 32]);
    }

    #[test]
    fn parse_key32_invalid_fails() {
        assert!(RealityConfig::parse_key32("too_short").is_err());
        assert!(RealityConfig::parse_key32("").is_err());
    }

    /// Characters outside the base64url-no-pad alphabet must hit the
    /// decoder's invalid-character branch and fail closed — including
    /// standard-base64 `+`/`/` and `=` padding, which Xray keys never carry.
    #[test]
    fn parse_key32_invalid_base64_chars_fail() {
        assert!(matches!(
            RealityConfig::parse_key32("not!base64!chars!here!!"),
            Err(Error::InvalidPublicKey)
        ));
        // 44 chars with '=' padding: not the no-pad alphabet
        let padded = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert_eq!(padded.len(), 44);
        assert!(RealityConfig::parse_key32(padded).is_err());
        // standard alphabet '+' inside an otherwise valid-length string
        assert!(RealityConfig::parse_key32("AAAAAAAAAAAAAAAAAAAA+AAAAAAAAAAAAAAAAAA").is_err());
    }

    /// A base64url-no-pad string that decodes to the wrong byte count
    /// (31 bytes here) must be rejected by the length filter, not silently
    /// truncated or padded.
    #[test]
    fn parse_key32_base64_wrong_length_fails() {
        // 42 chars of 'A' decode to 31 bytes + 4 leftover bits.
        let b64_31 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(b64_31.len(), 42);
        assert!(matches!(
            RealityConfig::parse_key32(b64_31),
            Err(Error::InvalidPublicKey)
        ));
    }

    /// Uppercase hex and surrounding whitespace take the same parse path
    /// as the lowercase fixture above.
    #[test]
    fn parse_key32_uppercase_hex_trimmed() {
        let hex = "  0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF  ";
        let key = RealityConfig::parse_key32(hex).expect("trimmed uppercase hex");
        assert_eq!(key[0], 0x01);
        assert_eq!(key[15], 0xEF);
        assert_eq!(key[31], 0xEF);
    }

    #[test]
    fn parse_short_id_valid() {
        let sid = RealityConfig::parse_short_id("aabbccdd").expect("short id");
        assert_eq!(sid, [0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0]);
    }

    #[test]
    fn parse_short_id_full_8_bytes() {
        let sid = RealityConfig::parse_short_id("0123456789abcdef").expect("full sid");
        assert_eq!(sid, [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    }

    #[test]
    fn parse_short_id_too_long_fails() {
        assert!(RealityConfig::parse_short_id("0123456789abcdef0").is_err());
    }

    /// Non-hex characters must be rejected by the dedicated branch (the
    /// length guard alone would let short non-hex strings through).
    #[test]
    fn parse_short_id_non_hex_fails() {
        assert!(matches!(
            RealityConfig::parse_short_id("0x12345678"),
            Err(Error::InvalidShortId)
        ));
        assert!(RealityConfig::parse_short_id("zz").is_err());
        // a non-ASCII digit lookalike is not an ASCII hexdigit
        assert!(RealityConfig::parse_short_id("００").is_err());
    }

    /// Empty input is valid (zero-padded to 8 bytes); uppercase hex and
    /// surrounding whitespace are handled by the same parse path.
    #[test]
    fn parse_short_id_empty_uppercase_trimmed() {
        assert_eq!(RealityConfig::parse_short_id("").expect("empty"), [0u8; 8]);
        assert_eq!(
            RealityConfig::parse_short_id("AABBCCDDEEFF0011").expect("uppercase"),
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11]
        );
        assert_eq!(
            RealityConfig::parse_short_id("  aabb  ").expect("trimmed"),
            [0xAA, 0xBB, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let cfg = RealityConfig {
            public_key: [0xAA; 32],
            short_id: [0xBB; 8],
            server_name: "example.com".to_string(),
            fingerprint: Some("chrome".to_string()),
            max_time_diff_secs: 60,
            cipher_suite: None,
        };
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("AA"), "public key must be redacted");
        assert!(!debug.contains("BB"), "short_id must be redacted");
        assert!(
            debug.contains("example.com"),
            "server_name should be visible"
        );
    }

    #[test]
    fn base64url_roundtrip() {
        // Encode manually for test.
        const B64URL: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let data = [0x01, 0x02, 0x03, 0x04, 0x05];
        let mut encoded = String::new();
        let mut buf: u32 = 0;
        let mut bits: u32 = 0;
        for &b in &data {
            buf = (buf << 8) | u32::from(b);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                encoded.push(B64URL[((buf >> bits) & 0x3F) as usize] as char);
            }
        }
        if bits > 0 {
            encoded.push(B64URL[((buf << (6 - bits)) & 0x3F) as usize] as char);
        }
        let decoded = base64_decode_url_safe_no_pad(&encoded).expect("decode");
        assert_eq!(decoded, data);
    }
}
