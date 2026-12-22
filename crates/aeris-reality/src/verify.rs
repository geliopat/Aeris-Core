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

/// Extract the raw 32-byte ed25519 public key from its SPKI DER
/// representation.
///
/// Xray's client verifies the certificate HMAC over the RAW key bytes
/// (`reality.go` `VerifyPeerCertificate`: `certs[0].PublicKey.(ed25519.
/// PublicKey)` — Go stores the raw key, not the SPKI DER). The SPKI for
/// ed25519 (RFC 8410) is a fixed 44-byte structure:
///
/// ```text
/// 30 2a                     SEQUENCE (42)
///   30 05                      SEQUENCE (5)
///     06 03 2b 65 70            OID 1.3.101.112 (ed25519)
///   03 21 00                    BIT STRING (33 bytes, 0 unused bits)
///     <32-byte public key>
/// ```
///
/// Any deviation from this exact layout is rejected (fail-closed): a
/// malformed or non-ed25519 SPKI must never reach the HMAC comparison.
///
/// [`None`] on any structural mismatch.
#[must_use]
pub fn ed25519_spki_raw_key(spki: &[u8]) -> Option<&[u8]> {
    const PREFIX: [u8; 12] = [
        0x30, 0x2a, // SEQUENCE, 42 bytes
        0x30, 0x05, // AlgorithmIdentifier SEQUENCE, 5 bytes
        0x06, 0x03, 0x2b, 0x65, 0x70, // OID ed25519
        0x03, 0x21, 0x00, // BIT STRING, 33 bytes, 0 unused bits
    ];
    if spki.len() != 44 || !spki.starts_with(&PREFIX) {
        return None;
    }
    Some(&spki[12..])
}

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

    /// Canonical ed25519 SPKI (RFC 8410, 44 bytes): raw key at [12..44].
    #[test]
    fn ed25519_spki_raw_key_extracts_tail() {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&[0xABu8; 32]);
        assert_eq!(
            crate::verify::ed25519_spki_raw_key(&spki),
            Some(&[0xABu8; 32][..])
        );
    }

    #[test]
    fn ed25519_spki_raw_key_rejects_malformed() {
        // wrong length
        assert!(crate::verify::ed25519_spki_raw_key(&[0u8; 43]).is_none());
        // wrong OID arc (last byte changed)
        let mut bad = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x21, 0x00,
        ];
        bad.extend_from_slice(&[0u8; 32]);
        assert!(crate::verify::ed25519_spki_raw_key(&bad).is_none());
        // wrong BIT STRING length prefix
        let mut bad2 = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x20, 0x00,
        ];
        bad2.extend_from_slice(&[0u8; 32]);
        assert!(crate::verify::ed25519_spki_raw_key(&bad2).is_none());
        // empty
        assert!(crate::verify::ed25519_spki_raw_key(&[]).is_none());
    }
}
