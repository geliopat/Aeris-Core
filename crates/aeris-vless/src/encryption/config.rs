//! Config-string parsing for the client side of VLESS encryption
//! (reference `factory.go` `NewClient`).
//!
//! String shape:
//! `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.<keys...>.<padding?>`
//!
//! - Segment 1 selects the relay obfuscation mode: `native` (payloads on
//!   the wire as-is), `xorpub` (X25519 public keys / ML-KEM-768
//!   ciphertexts XOR-obfuscated with `NewCTR(configured key, iv)` so they
//!   are indistinguishable from random), `random` (additionally routes
//!   the data phase through XorConn frames).
//! - Segment 2 selects the handshake shape: `1rtt` (full handshake,
//!   ticket issuance allowed) or `0rtt` (reference `seconds = 1`: reuse
//!   a stored ticket when unexpired).
//! - Segments 3+ are base64-url-no-pad keys — 32-byte X25519 public keys
//!   or 1184-byte ML-KEM-768 encapsulation keys — except segments shorter
//!   than 20 characters, which are padding spec segments (re-joined with
//!   dots for [`parse_padding`](crate::encryption::padding::parse_padding)).
//!
//! `""` and `"none"` mean "no encryption" and parse to `None` (the
//! reference tolerates the empty string for compatibility; Xray-core
//! rejects it — mihomo behaviour is the Aeris parity target here).
//!
//! The server-side `NewServer` parser (decryption strings with private
//! keys / seeds and `secondsFrom-secondsTo` windows) is out of scope:
//! Aeris has no VLESS inbound (deferred server mode, boundary N8).

use base64::Engine as _;

use crate::encryption::{Error, MLKEM768_CLIENT_LENGTH, Result, X25519_KEY_SIZE};

/// Relay obfuscation mode (reference `xorMode` uint32 values 0/1/2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XorMode {
    /// `native` (0): relay payloads unobfuscated.
    Native,
    /// `xorpub` (1): relay payloads XOR-obfuscated with the configured
    /// key under the hello IV.
    XorPub,
    /// `random` (2): `xorpub` plus XorConn framing for the data phase.
    Random,
}

impl XorMode {
    /// The reference uint32 value (parity with `XorMode` field semantics).
    #[must_use]
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Native => 0,
            Self::XorPub => 1,
            Self::Random => 2,
        }
    }

    fn from_segment(s: &str) -> Result<Self> {
        match s {
            "native" => Ok(Self::Native),
            "xorpub" => Ok(Self::XorPub),
            "random" => Ok(Self::Random),
            _ => Err(Error::config(
                "invalid vless encryption value: unknown xor mode",
            )),
        }
    }
}

/// One parsed relay key from the config string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientKeyMaterial {
    /// 32-byte X25519 public key (reference `X25519PasswordSize`).
    X25519([u8; X25519_KEY_SIZE]),
    /// 1184-byte ML-KEM-768 encapsulation key (reference
    /// `MLKEM768ClientLength`).
    MlKem768(Vec<u8>),
}

/// Parsed client encryption settings (pre-validation; key material
/// validation happens in [`ClientInstance::init`](crate::encryption::client::ClientInstance)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientEncryptionSettings {
    /// Relay keys in config order.
    pub keys: Vec<ClientKeyMaterial>,
    /// Relay obfuscation mode.
    pub xor_mode: XorMode,
    /// Handshake shape: 0 = `1rtt`, 1 = `0rtt` (reference `seconds`).
    pub seconds: u32,
    /// The re-joined padding spec string (dot-separated segments).
    pub padding: String,
}

/// Parse a client `encryption` string (reference `NewClient`, minus the
/// `Init` validation step).
///
/// # Errors
/// [`Error::Config`] for malformed values: unknown prefix/mode/rtt
/// segment, undecodable or wrong-length keys. The message never contains
/// key material.
pub fn parse_client_encryption(encryption: &str) -> Result<Option<ClientEncryptionSettings>> {
    // Reference: "" and "none" mean no encryption (compatibility choice).
    if encryption.is_empty() || encryption == "none" {
        return Ok(None);
    }
    let s: Vec<&str> = encryption.split('.').collect();
    if s.len() < 4 || s[0] != "mlkem768x25519plus" {
        return Err(Error::config("invalid vless encryption value"));
    }
    let xor_mode = XorMode::from_segment(s[1])?;
    let seconds = match s[2] {
        "1rtt" => 0,
        "0rtt" => 1,
        _ => {
            return Err(Error::config(
                "invalid vless encryption value: unknown rtt mode",
            ));
        }
    };

    let mut keys = Vec::new();
    let mut paddings: Vec<&str> = Vec::new();
    for r in &s[3..] {
        if r.len() < 20 {
            // Padding spec segment (reference heuristic: real keys are
            // 43+ chars base64; padding segments are far shorter).
            paddings.push(r);
            continue;
        }
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(r)
            .map_err(|_| Error::config("invalid vless encryption value: bad key encoding"))?;
        if b.len() != X25519_KEY_SIZE && b.len() != MLKEM768_CLIENT_LENGTH {
            return Err(Error::config(
                "invalid vless encryption value: bad key length",
            ));
        }
        if b.len() == X25519_KEY_SIZE {
            let mut key = [0u8; X25519_KEY_SIZE];
            key.copy_from_slice(&b);
            keys.push(ClientKeyMaterial::X25519(key));
        } else {
            keys.push(ClientKeyMaterial::MlKem768(b));
        }
    }

    Ok(Some(ClientEncryptionSettings {
        keys,
        xor_mode,
        seconds,
        padding: paddings.join("."),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(key: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
    }

    #[test]
    fn none_and_empty_mean_no_encryption() {
        assert!(parse_client_encryption("").unwrap().is_none());
        assert!(parse_client_encryption("none").unwrap().is_none());
    }

    #[test]
    fn rejects_bad_prefix_and_shape() {
        assert!(parse_client_encryption("mlkem768x25519.1rtt.x").is_err());
        assert!(parse_client_encryption("mlkem768x25519plus.1rtt").is_err()); // < 4 parts
        assert!(parse_client_encryption("other.1rtt.x").is_err());
    }

    #[test]
    fn rejects_bad_modes() {
        let k = b64(&[7u8; 32]);
        assert!(parse_client_encryption(&format!("mlkem768x25519plus.bad.1rtt.{k}")).is_err());
        assert!(parse_client_encryption(&format!("mlkem768x25519plus.native.bad.{k}")).is_err());
    }

    #[test]
    fn parses_all_mode_combinations() {
        let k = b64(&[7u8; 32]);
        for (mode, expected) in [
            ("native", XorMode::Native),
            ("xorpub", XorMode::XorPub),
            ("random", XorMode::Random),
        ] {
            for (rtt, seconds) in [("1rtt", 0), ("0rtt", 1)] {
                let s = parse_client_encryption(&format!("mlkem768x25519plus.{mode}.{rtt}.{k}"))
                    .unwrap()
                    .unwrap();
                assert_eq!(s.xor_mode, expected);
                assert_eq!(s.seconds, seconds);
                assert_eq!(s.keys.len(), 1);
                assert!(s.padding.is_empty());
            }
        }
        assert_eq!(XorMode::Native.as_u32(), 0);
        assert_eq!(XorMode::XorPub.as_u32(), 1);
        assert_eq!(XorMode::Random.as_u32(), 2);
    }

    #[test]
    fn parses_key_types_and_lengths() {
        let x = b64(&[3u8; 32]);
        let m = b64(&[9u8; MLKEM768_CLIENT_LENGTH]);
        let s = parse_client_encryption(&format!("mlkem768x25519plus.native.1rtt.{x}.{m}"))
            .unwrap()
            .unwrap();
        assert_eq!(s.keys.len(), 2);
        assert!(matches!(&s.keys[0], ClientKeyMaterial::X25519(k) if k == &[3u8; 32]));
        assert!(
            matches!(&s.keys[1], ClientKeyMaterial::MlKem768(b) if b.len() == MLKEM768_CLIENT_LENGTH)
        );

        // Wrong key length (20+ chars base64 but not 32/1184 bytes).
        let wrong = b64(&[1u8; 40]);
        assert!(
            parse_client_encryption(&format!("mlkem768x25519plus.native.1rtt.{wrong}")).is_err()
        );
        // Bad base64 (invalid char). Segments shorter than 20 chars are
        // padding-spec segments by the reference heuristic
        // (factory.go:39), so the test string must reach the decode path.
        assert!(
            parse_client_encryption("mlkem768x25519plus.native.1rtt.!!!!not-base64-encoding!!!!")
                .is_err()
        );
    }

    #[test]
    fn padding_segments_rejoined() {
        let k = b64(&[5u8; 32]);
        let s = parse_client_encryption(&format!(
            "mlkem768x25519plus.native.1rtt.{k}.100-111-1111.75-0-111"
        ))
        .unwrap()
        .unwrap();
        assert_eq!(s.padding, "100-111-1111.75-0-111");
        assert_eq!(s.keys.len(), 1);
    }

    #[test]
    fn empty_padding_segment_allowed_when_alone() {
        // A trailing dot yields an empty segment (< 20 chars) — the
        // reference appends "" to paddings; join reproduces it.
        let k = b64(&[5u8; 32]);
        let s = parse_client_encryption(&format!("mlkem768x25519plus.native.1rtt.{k}."))
            .unwrap()
            .unwrap();
        assert!(s.padding.is_empty());
    }
}
