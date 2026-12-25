//! REALITY auth key derivation: ECDH X25519 + HKDF-SHA256.
//!
//! Protocol (Xray `reality.go` `UClient`, lines 170-186; cross-checked
//! against xray-rs `derive_auth_key`):
//!
//! ```text
//! shared = ECDH_X25519(client_priv, server_pub)
//! auth_key = HKDF-SHA256(ikm=shared, salt=client_random[0..20],
//!                         info="REALITY", len=32)
//! ```
//!
//! The auth key is used as an AES-256-GCM key to seal the REALITY
//! session ID inside the TLS `ClientHello` (see `session.rs`).
//!
//! Security: no secret material is logged.

use aws_lc_rs::agreement;
use aws_lc_rs::hkdf;

use crate::error::Error;

/// Generate an ephemeral X25519 key pair for the REALITY handshake.
///
/// # Errors
///
/// Returns [`Error::Handshake`] if key generation fails (CSPRNG failure).
pub fn generate_ephemeral_keypair() -> Result<EphemeralKeyPair, Error> {
    let private_key =
        agreement::PrivateKey::generate(&agreement::X25519).map_err(|_| Error::Handshake)?;
    let public_key = private_key
        .compute_public_key()
        // J (D-54 б3 с2): a CSPRNG-generated X25519 private key always has
        // a computable public key; the failure branch is defensive only.
        .map_err(|_| Error::Handshake)?;
    Ok(EphemeralKeyPair {
        private_key,
        public_key,
    })
}

/// Parse a server public key from 32 raw bytes (X25519).
///
/// Returns an [`agreement::UnparsedPublicKey`] that `agree` can consume.
/// Validity is checked lazily at ECDH time by aws-lc-rs.
#[must_use]
pub fn parse_server_public_key(bytes: &[u8; 32]) -> agreement::UnparsedPublicKey<&[u8; 32]> {
    agreement::UnparsedPublicKey::new(&agreement::X25519, bytes)
}

/// Compute the REALITY auth key from an ECDH shared secret and the
/// first 20 bytes of the `ClientHello` `random` field.
///
/// # Errors
///
/// Returns [`Error::AuthKeyDerivation`] if HKDF fails.
pub fn derive_auth_key(
    shared_secret: &[u8; 32],
    random_salt_20: &[u8; 20],
) -> Result<[u8; 32], Error> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, random_salt_20);
    let prk = salt.extract(shared_secret);
    let okm = prk
        .expand(&[b"REALITY"], Key32)
        // J (D-54 б3 с2): HKDF-Expand fails only when the output exceeds
        // 255 * Hash.len(); Key32 asks for 32 bytes, always within limits.
        .map_err(|_| Error::AuthKeyDerivation)?;
    let mut auth_key = [0u8; 32];
    okm.fill(&mut auth_key)
        // J (D-54 б3 с2): fill writes exactly Key32.len() bytes into a
        // same-length buffer; the failure branch is defensive only.
        .map_err(|_| Error::AuthKeyDerivation)?;
    Ok(auth_key)
}

/// ECDH with an unparsed public key (32 raw bytes).
///
/// # Errors
///
/// Returns [`Error::Handshake`] if parsing or ECDH fails.
pub fn compute_shared_secret(
    client_private: &agreement::PrivateKey,
    server_public: &agreement::UnparsedPublicKey<&[u8; 32]>,
) -> Result<[u8; 32], Error> {
    agreement::agree(client_private, server_public, Error::Handshake, |bytes| {
        if bytes.len() != 32 {
            // J (D-54 б3 с2): X25519 ECDH yields exactly 32 bytes or fails
            // inside `agree`; the length guard is unreachable defensive code.
            return Err(Error::Handshake);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Ok(arr)
    })
    .map_err(|_| Error::Handshake)
}

/// An ephemeral X25519 key pair held in memory.
pub struct EphemeralKeyPair {
    private_key: agreement::PrivateKey,
    #[allow(dead_code)]
    public_key: agreement::PublicKey,
}

impl EphemeralKeyPair {
    #[must_use]
    pub fn private_key(&self) -> &agreement::PrivateKey {
        &self.private_key
    }

    #[must_use]
    pub fn public_key(&self) -> &agreement::PublicKey {
        &self.public_key
    }
}

/// A fixed-length 32-byte HKDF output type.
///
/// Makes the intent explicit: we always expand exactly 32 bytes for the
/// REALITY auth key.
#[derive(Debug, Clone, Copy)]
pub struct Key32;

impl hkdf::KeyType for Key32 {
    fn len(&self) -> usize {
        32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::hkdf::KeyType as _;

    #[test]
    fn derive_auth_key_deterministic() {
        let shared = [0xABu8; 32];
        let salt = [0xCDu8; 20];
        let k1 = derive_auth_key(&shared, &salt).expect("derive");
        let k2 = derive_auth_key(&shared, &salt).expect("derive");
        assert_eq!(k1, k2, "HKDF must be deterministic");
    }

    #[test]
    fn derive_auth_key_different_salt_different_key() {
        let shared = [0xABu8; 32];
        let k1 = derive_auth_key(&shared, &[0x01u8; 20]).expect("derive");
        let k2 = derive_auth_key(&shared, &[0x02u8; 20]).expect("derive");
        assert_ne!(k1, k2, "different salt must produce different key");
    }

    #[test]
    fn derive_auth_key_nonzero_output() {
        let shared = [0x00u8; 32];
        let salt = [0x00u8; 20];
        let key = derive_auth_key(&shared, &salt).expect("derive");
        assert_ne!(key, [0u8; 32], "auth key must not be all zeros");
    }

    #[test]
    fn ephemeral_keypair_generates_valid_keys() {
        let kp = generate_ephemeral_keypair().expect("keypair");
        assert_eq!(kp.public_key().algorithm(), &agreement::X25519);
    }

    #[test]
    fn compute_shared_secret_zero_key_fails() {
        let kp = generate_ephemeral_keypair().expect("kp");
        let zero_key = parse_server_public_key(&[0u8; 32]);
        let result = compute_shared_secret(kp.private_key(), &zero_key);
        assert!(result.is_err(), "zero public key must fail ECDH");
    }

    /// Happy path through the `agree` callback: a genuine curve point
    /// yields the 32-byte shared secret deterministically. The public key
    /// is the fixed interop scalar ([0x5d; 32] in `tests/xray_reality_server.rs`)
    /// run through the same RFC 7748 scalar multiplication.
    #[test]
    fn compute_shared_secret_valid_key_succeeds() {
        let kp = generate_ephemeral_keypair().expect("kp");
        let bob = torajs_crypto::x25519::SecretKey::from_bytes([0x5du8; 32]);
        let bob_pub = bob.public_key();
        let server_pub = parse_server_public_key(bob_pub.as_bytes());
        let s1 = compute_shared_secret(kp.private_key(), &server_pub).expect("ecdh");
        let s2 = compute_shared_secret(kp.private_key(), &server_pub).expect("ecdh");
        assert_eq!(s1, s2, "ECDH must be deterministic");
        assert_ne!(s1, [0u8; 32], "shared secret must not be all zeros");
    }

    #[test]
    fn key32_length() {
        assert_eq!(Key32.len(), 32);
    }
}
