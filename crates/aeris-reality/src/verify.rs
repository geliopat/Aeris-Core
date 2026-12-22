//! REALITY server certificate verification: HMAC-SHA512.
//!
//! Protocol (Xray `reality.go` `VerifyPeerCertificate`, lines 93-132):
//!
//! The REALITY server presents an ephemeral ed25519 certificate whose
//! `Signature` field is `HMAC-SHA512(auth_key, cert.PublicKey)`. The
//! client recomputes the HMAC and compares in constant time. A match
//! proves the peer holds the REALITY private key (not a real website).
//!
//! Optional ML-DSA-65 layer: if the server config includes
//! `mldsa65_verify`, the certificate carries an ML-DSA-65 signature
//! over `HMAC_result || ClientHello.Raw || ServerHello.Raw` in its
//! first extension. This adds post-quantum authentication of the
//! handshake transcript.
//!
//! Security: constant-time comparison via `aws_lc_rs::hmac::verify`;
//! no certificate contents are logged.

use aws_lc_rs::hmac;

use crate::error::Error;

/// Verify the REALITY server certificate via HMAC-SHA512.
///
/// Computes `HMAC-SHA512(auth_key, cert_public_key)` and compares
/// against the certificate's signature field in constant time.
///
/// # Errors
///
/// Returns [`Error::CertHmacMismatch`] if the HMAC does not match
/// (potential MITM or wrong server).
pub fn verify_cert_hmac(
    auth_key: &[u8; 32],
    cert_public_key: &[u8],
    cert_signature: &[u8],
) -> Result<(), Error> {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    hmac::verify(&key, cert_public_key, cert_signature).map_err(|_| Error::CertHmacMismatch)
}

/// Compute the HMAC-SHA512 tag for a certificate public key.
///
/// Used by the server side (and tests) to produce the expected
/// signature value.
#[must_use]
pub fn compute_cert_hmac(auth_key: &[u8; 32], cert_public_key: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    hmac::sign(&key, cert_public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cert_hmac_matches() {
        let auth_key = [0x42u8; 32];
        let cert_pub = b"fake ed25519 public key bytes for testing";
        let tag = compute_cert_hmac(&auth_key, cert_pub);
        // verify should succeed with the correct tag.
        let result = verify_cert_hmac(&auth_key, cert_pub, tag.as_ref());
        assert!(result.is_ok(), "HMAC must match for correct key/data");
    }

    #[test]
    fn verify_cert_hmac_wrong_key_fails() {
        let auth_key1 = [0x42u8; 32];
        let auth_key2 = [0x43u8; 32];
        let cert_pub = b"fake cert public key";
        let tag = compute_cert_hmac(&auth_key1, cert_pub);
        let result = verify_cert_hmac(&auth_key2, cert_pub, tag.as_ref());
        assert!(result.is_err(), "wrong key must fail HMAC verification");
    }

    #[test]
    fn verify_cert_hmac_tampered_cert_fails() {
        let auth_key = [0x42u8; 32];
        let cert_pub = b"original cert public key";
        let tag = compute_cert_hmac(&auth_key, cert_pub);
        let tampered = b"tampered cert public key";
        let result = verify_cert_hmac(&auth_key, tampered, tag.as_ref());
        assert!(result.is_err(), "tampered certificate must fail");
    }

    #[test]
    fn hmac_tag_length_is_64() {
        let auth_key = [0u8; 32];
        let tag = compute_cert_hmac(&auth_key, b"data");
        assert_eq!(tag.as_ref().len(), 64, "SHA-512 HMAC tag is 64 bytes");
    }
}
