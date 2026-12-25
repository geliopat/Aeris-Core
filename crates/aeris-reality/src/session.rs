//! REALITY session ID seal/open: AES-256-GCM with the derived auth key.
//!
//! Protocol (Xray `reality.go` `UClient`, lines 156-192; server-side
//! counterpart `VerifyPeerCertificate` + xray-rs `seal_session_id`):
//!
//! The client constructs a 16-byte plaintext:
//! ```text
//! [0..3]   Xray version (Major, Minor, Patch)
//! [3]      reserved (0)
//! [4..8]   Unix timestamp, big-endian u32
//! [8..16]  Short ID (8 bytes, zero-padded if shorter)
//! ```
//!
//! Then seals it with AES-256-GCM:
//! - key  = `auth_key` (32 bytes, from `auth::derive_auth_key`)
//! - nonce = `client_random[20..32]` (12 bytes)
//! - aad  = entire `ClientHello` bytes with the `Session-ID` slot zeroed
//!   (bytes 39..71 of the handshake message; zeroing avoids the
//!   circular dependency — the server zeroes the same slot before
//!   verification).
//!
//! The 32-byte output (16 ciphertext + 16 tag) is written into the
//! `ClientHello` `Session-ID` slot.

use aws_lc_rs::aead;

use crate::error::Error;

/// Length of the REALITY session plaintext (bytes).
pub const SESSION_PLAINTEXT_LEN: usize = 16;

/// Length of the sealed session ID (16 ciphertext + 16 tag).
pub const SEALED_SESSION_LEN: usize = 32;

/// Byte offset of the `Session-ID` slot inside a TLS `ClientHello`
/// handshake message (after the 5-byte record header + 4-byte
/// handshake header: 4 + 1 + 3 + 32 - 1 = 39).
pub const CLIENT_HELLO_SESSION_ID_OFFSET: usize = 39;

/// Byte length of the `Session-ID` slot inside `ClientHello`.
pub const CLIENT_HELLO_SESSION_ID_LEN: usize = 32;

/// The REALITY session identity carried inside the sealed Session ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealitySession {
    /// Xray version triplet from the client (informational; server may
    /// enforce min/max via `min_client_ver` / `max_client_ver`).
    pub version: (u8, u8, u8),
    /// Unix timestamp (seconds) baked into the session ID.
    pub timestamp: u32,
    /// The 8-byte short ID (zero-padded to 8 bytes in the plaintext).
    pub short_id: [u8; 8],
}

/// Seal a REALITY session ID with AES-256-GCM.
///
/// # Errors
///
/// Returns [`Error::SessionSeal`] if the AEAD operation fails.
pub fn seal_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8; 12],
    version: (u8, u8, u8),
    timestamp: u32,
    short_id_8: [u8; 8],
    aad: &[u8],
) -> Result<[u8; SEALED_SESSION_LEN], Error> {
    let plaintext = build_plaintext(version, timestamp, short_id_8);

    let unbound =
        aead::UnboundKey::new(&aead::AES_256_GCM, auth_key).map_err(|_| Error::SessionSeal)?;
    let less_safe = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce_12).map_err(|_| Error::SessionSeal)?;

    let mut buf = plaintext.to_vec();
    let tag = less_safe
        .seal_in_place_separate_tag(nonce, aead::Aad::from(aad), &mut buf)
        // J (D-54 б3 с2): AES-256-GCM sealing with a valid 32-byte key and
        // a 12-byte nonce cannot fail; the error branch is defensive only.
        .map_err(|_| Error::SessionSeal)?;

    let mut out = [0u8; SEALED_SESSION_LEN];
    out[..SESSION_PLAINTEXT_LEN].copy_from_slice(&buf);
    out[SESSION_PLAINTEXT_LEN..].copy_from_slice(tag.as_ref());
    Ok(out)
}

/// Open (decrypt + authenticate) a sealed REALITY session ID.
///
/// # Errors
///
/// Returns [`Error::SessionOpen`] on authentication failure,
/// [`Error::SessionPlaintextLength`] on wrong length.
///
/// # Panics
///
/// Panics if the decrypted plaintext is not exactly 16 bytes (guarded
/// by the length check above; unreachable in practice).
pub fn open_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8; 12],
    sealed: &[u8; SEALED_SESSION_LEN],
    aad: &[u8],
) -> Result<RealitySession, Error> {
    let unbound =
        aead::UnboundKey::new(&aead::AES_256_GCM, auth_key).map_err(|_| Error::SessionOpen)?;
    let less_safe = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce_12).map_err(|_| Error::SessionOpen)?;

    // in_out = full sealed buffer (ciphertext || tag); open_in_place
    // overwrites it with plaintext and returns the plaintext slice.
    let mut buf = sealed.to_vec();
    let plaintext = less_safe
        .open_in_place(nonce, aead::Aad::from(aad), &mut buf)
        .map_err(|_| Error::SessionOpen)?;

    if plaintext.len() != SESSION_PLAINTEXT_LEN {
        // J (D-54 б3 с2): `open_in_place` authenticates first and yields
        // `sealed.len() - TAG_LEN` bytes; `sealed` is a fixed [u8; 32], so
        // the plaintext is always 16 bytes. Unreachable defensive guard.
        return Err(Error::SessionPlaintextLength);
    }

    Ok(RealitySession {
        version: (plaintext[0], plaintext[1], plaintext[2]),
        timestamp: u32::from_be_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]),
        short_id: plaintext[8..16]
            .try_into()
            .expect("8 bytes from 16-byte plaintext"),
    })
}

/// Build the 16-byte session plaintext.
fn build_plaintext(
    version: (u8, u8, u8),
    timestamp: u32,
    short_id_8: [u8; 8],
) -> [u8; SESSION_PLAINTEXT_LEN] {
    let mut pt = [0u8; SESSION_PLAINTEXT_LEN];
    pt[0] = version.0;
    pt[1] = version.1;
    pt[2] = version.2;
    pt[3] = 0; // reserved
    pt[4..8].copy_from_slice(&timestamp.to_be_bytes());
    pt[8..16].copy_from_slice(&short_id_8);
    pt
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_nonce() -> [u8; 12] {
        [0x42u8; 12]
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = [0x11u8; 32];
        let nonce = fixed_nonce();
        let aad = b"fake client hello bytes for testing aad";
        let version = (1, 26, 3);
        let ts = 1_700_000_000u32;
        let short_id = [0xAAu8; 8];

        let sealed = seal_session_id(&key, &nonce, version, ts, short_id, aad).expect("seal");
        let session = open_session_id(&key, &nonce, &sealed, aad).expect("open");

        assert_eq!(session.version, version);
        assert_eq!(session.timestamp, ts);
        assert_eq!(session.short_id, short_id);
    }

    #[test]
    fn open_with_wrong_key_fails() {
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];
        let nonce = fixed_nonce();
        let aad = b"aad bytes";
        let short_id = [0xAAu8; 8];

        let sealed = seal_session_id(&key1, &nonce, (1, 0, 0), 12345, short_id, aad).expect("seal");
        let result = open_session_id(&key2, &nonce, &sealed, aad);
        assert!(result.is_err(), "wrong key must fail authentication");
    }

    #[test]
    fn open_with_wrong_aad_fails() {
        let key = [0x11u8; 32];
        let nonce = fixed_nonce();
        let short_id = [0xAAu8; 8];

        let sealed =
            seal_session_id(&key, &nonce, (1, 0, 0), 12345, short_id, b"aad1").expect("seal");
        let result = open_session_id(&key, &nonce, &sealed, b"aad2");
        assert!(result.is_err(), "wrong AAD must fail authentication");
    }

    #[test]
    fn build_plaintext_layout() {
        let pt = build_plaintext((1, 2, 3), 0x0102_0304, [0xFF; 8]);
        assert_eq!(pt[0], 1);
        assert_eq!(pt[1], 2);
        assert_eq!(pt[2], 3);
        assert_eq!(pt[3], 0);
        assert_eq!(pt[4..8], [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(pt[8..16], [0xFF; 8]);
    }

    #[test]
    fn sealed_length_is_32() {
        let key = [0x11u8; 32];
        let nonce = fixed_nonce();
        let sealed = seal_session_id(&key, &nonce, (1, 0, 0), 0, [0u8; 8], b"aad").expect("seal");
        assert_eq!(sealed.len(), 32);
    }

    /// A single flipped ciphertext bit must fail authentication closed —
    /// the server must never accept a tampered session ID.
    #[test]
    fn open_with_tampered_ciphertext_fails() {
        let key = [0x11u8; 32];
        let nonce = fixed_nonce();
        let aad = b"aad bytes";
        let mut sealed =
            seal_session_id(&key, &nonce, (1, 26, 3), 1_700_000_000, [0xAA; 8], aad).expect("seal");
        sealed[0] ^= 0x01;
        assert_eq!(
            open_session_id(&key, &nonce, &sealed, aad),
            Err(Error::SessionOpen),
            "fail closed on ciphertext tamper"
        );
    }

    /// A flipped tag byte must fail authentication closed as well.
    #[test]
    fn open_with_tampered_tag_fails() {
        let key = [0x11u8; 32];
        let nonce = fixed_nonce();
        let aad = b"aad bytes";
        let mut sealed =
            seal_session_id(&key, &nonce, (1, 0, 0), 42, [0xBB; 8], aad).expect("seal");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x80;
        assert_eq!(
            open_session_id(&key, &nonce, &sealed, aad),
            Err(Error::SessionOpen),
            "fail closed on tag tamper"
        );
    }

    /// Empty AAD and a zero session round-trip: the reserved byte stays
    /// zero and the timestamp survives the big-endian layout.
    #[test]
    fn seal_open_empty_aad_zero_session() {
        let key = [0x22u8; 32];
        let nonce = [0u8; 12];
        let sealed = seal_session_id(&key, &nonce, (0, 0, 0), 0, [0u8; 8], b"").expect("seal");
        let session = open_session_id(&key, &nonce, &sealed, b"").expect("open");
        assert_eq!(session.version, (0, 0, 0));
        assert_eq!(session.timestamp, 0);
        assert_eq!(session.short_id, [0u8; 8]);
    }

    /// Boundary field values: maximum version bytes and the `u32::MAX`
    /// timestamp must survive the seal/open round trip unchanged.
    #[test]
    fn seal_open_boundary_values() {
        let key = [0x33u8; 32];
        let nonce = [0xFFu8; 12];
        let aad = b"";
        let sealed = seal_session_id(
            &key,
            &nonce,
            (u8::MAX, u8::MAX, u8::MAX),
            u32::MAX,
            [0xFF; 8],
            aad,
        )
        .expect("seal");
        let session = open_session_id(&key, &nonce, &sealed, aad).expect("open");
        assert_eq!(session.version, (u8::MAX, u8::MAX, u8::MAX));
        assert_eq!(session.timestamp, u32::MAX);
        assert_eq!(session.short_id, [0xFF; 8]);
    }

    /// A nonce reuse across two sessions is the caller's responsibility
    /// (`try_assume_unique_for_key`), but distinct nonces must produce
    /// distinct sealed outputs for identical inputs.
    #[test]
    fn distinct_nonces_produce_distinct_seals() {
        let key = [0x44u8; 32];
        let aad = b"aad";
        let s1 = seal_session_id(&key, &[0x01u8; 12], (1, 0, 0), 7, [0xCC; 8], aad).expect("seal");
        let s2 = seal_session_id(&key, &[0x02u8; 12], (1, 0, 0), 7, [0xCC; 8], aad).expect("seal");
        assert_ne!(s1, s2, "nonce change must change the ciphertext");
        // each opens under its own nonce
        assert!(open_session_id(&key, &[0x01u8; 12], &s1, aad).is_ok());
        assert!(open_session_id(&key, &[0x02u8; 12], &s2, aad).is_ok());
    }
}
