//! REALITY TLS 1.3 handshake orchestration via the forked `torajs-tls`.
//!
//! This module ties together:
//! 1. `torajs-tls` `ClientHello` generation (sans-I/O, caller-owned buffers).
//! 2. The forked `reality_x25519_private_key()` getter for the second ECDH.
//! 3. `aeris-reality::auth` / `session` / `verify` for auth key derivation,
//!    session ID sealing, and certificate verification.
//!
//! # Handshake flow (Xray `reality.go` `UClient`, lines 134-295)
//!
//! ```text
//! ClientHello::new(config, entropy)
//!   -> encode(&mut buf)                    // handshake message bytes
//!   -> reality_x25519_private_key()        // ephemeral client private key
//!   -> ECDH(client_priv, server_static_pub) // SECOND ECDH (config key)
//!   -> HKDF-SHA256(shared, salt=random[0:20], info="REALITY") -> auth_key
//!   -> AES-256-GCM(auth_key, nonce=random[20:32], aad, plaintext) -> sealed
//!   -> buf[39..71] = sealed               // patch Session-ID slot
//!   -> send buf to server
//!   -> parse ServerHello
//!   -> ServerFlight::new(...)              // normal TLS 1.3 + cert check
//!   -> verify_cert_hmac(auth_key, cert_pub, cert_sig)
//! ```

use torajs_crypto::rand::EntropySource;
use torajs_tls::NamedGroup;
use torajs_tls::client::ClientHello as TorajsClientHello;
use torajs_tls::client::{ClientConfig, DnsName};

use crate::auth::derive_auth_key;
use crate::config::RealityConfig;
use crate::error::Error;
use crate::session::{
    CLIENT_HELLO_SESSION_ID_LEN, CLIENT_HELLO_SESSION_ID_OFFSET, seal_session_id,
};
use crate::verify::verify_cert_hmac;

/// Xray version triplet stamped into the session ID plaintext.
pub const XRAY_VERSION: (u8, u8, u8) = (26, 11, 9);

/// The groups offered in `supported_groups`, most preferred first.
///
/// REALITY servers since Xray v26.9.9 reject a `ClientHello` without an
/// `X25519MLKEM768` key share (`reality` `tls.go`, draft-ietf-tls-ecdhe-
/// mlkem-02). The order matters: the server scans the key-share entries
/// in order and requires the hybrid entry **before** the companion
/// `X25519` one; the remaining groups follow in the Chrome order.
///
/// Single source of truth for the interop test as well.
pub const REALITY_GROUPS: &[NamedGroup] = &[
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::Secp256r1,
    NamedGroup::Secp384r1,
];

/// ALPN protocols offered in the REALITY `ClientHello`, Chromium order
/// (`h2` first). A real browser `ClientHello` always carries the `ALPN`
/// extension; without it the reference Go server cannot negotiate `h2` and
/// the XHTTP-over-REALITY h2 path cannot start (interop finding, PARITY.md
/// §3). D-35: browser emulation is mandatory for every connection.
pub const CHROMIUM_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// Result of the REALITY `ClientHello` preparation phase.
pub struct RealityClientHello<'a> {
    /// The full TLS handshake message with the REALITY session ID patched
    /// in bytes [39..71]. Transcript source (post-patch, on-wire bytes).
    pub buffer: Vec<u8>,
    /// The auth key for certificate verification after the response.
    pub auth_key: ZeroizingKey,
    /// The client random (first 20 = HKDF salt, last 12 = AES nonce).
    pub client_random: [u8; 32],
    /// Sealed session timestamp (Unix seconds); feeds `ServerCheck` time.
    pub timestamp: u32,
    /// The `ClientHello` object (post-patch slots) for `ServerFlight::new`.
    pub hello: TorajsClientHello<'a>,
    /// TLS record framing (0x16) of the post-patch handshake, ready to send.
    pub record: Vec<u8>,
    /// Filled length of [`Self::record`].
    pub rec_len: usize,
}

/// A 32-byte key that zeroes itself on drop.
pub struct ZeroizingKey([u8; 32]);

impl ZeroizingKey {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Entropy source backed by the OS CSPRNG via `aws-lc-rs`.
pub struct SystemEntropy;

impl EntropySource for SystemEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), torajs_crypto::rand::EntropyError> {
        aws_lc_rs::rand::fill(buf).map_err(|_| torajs_crypto::rand::EntropyError)
    }
}

/// Build a REALITY `ClientHello` with the authenticated session ID.
///
/// # Errors
///
/// Returns [`Error::Handshake`] if `ClientHello` generation fails,
/// [`Error::AuthKeyDerivation`] if HKDF fails, or
/// [`Error::SessionSeal`] if AES-GCM fails.
pub fn build_reality_client_hello(config: &RealityConfig) -> Result<RealityClientHello<'_>, Error> {
    // 1. Build torajs-tls ClientConfig (SNI from config; optional suite pin
    // for deterministic interop camouflage flights).
    let sni = DnsName::new(&config.server_name).map_err(|_| Error::Handshake)?;
    // Per-profile ALPN (phase B): the node's `client-fingerprint` resolves to
    // a registry card whose captured/reference ALPN list is offered here.
    // Empty lists (Android reference shape) fall back to CHROMIUM_ALPN — the
    // REALITY hub needs ALPN to negotiate h2 (interop finding, PARITY §3);
    // deviating would break the transport for the sake of shape fidelity.
    let alpn: &[&[u8]] = config
        .fingerprint
        .as_deref()
        // Phase C: randomized names resolve through the weighted pool;
        // fixed names resolve deterministically. ALPN is identical across
        // pool cards ([h2, http/1.1]), so the shuffle flag is irrelevant here.
        .and_then(|name| aeris_tls::fingerprints::resolve_for_connection(name).0)
        .map(|profile| profile.alpn)
        .filter(|list| !list.is_empty())
        .unwrap_or(CHROMIUM_ALPN);
    let base = ClientConfig::new()
        .with_server_name(sni)
        .with_groups(REALITY_GROUPS)
        // J (D-54 б3 с2): REALITY_GROUPS is a static list of four valid
        // named groups; with_groups cannot fail on it.
        .map_err(|_| Error::Handshake)?
        .with_alpn(alpn)
        // J (D-54 б3 с2): alpn is CHROMIUM_ALPN or a non-empty static
        // registry-card list (the filter above drops empty ones); both are
        // valid by construction, so with_alpn cannot fail.
        .map_err(|_| Error::Handshake)?;
    // The suite slice borrows from `config` (same lifetime as the SNI), so
    // it outlives the returned hello.
    let tls_config = match config.cipher_suite.as_ref().map(std::slice::from_ref) {
        Some(suites) => base
            .with_cipher_suites(suites)
            // J (D-54 б3 с2): a single-suite slice is never empty or
            // duplicate, and without the `tls12` feature every available
            // `CipherSuite` variant is a TLS 1.3 suite — the config-time
            // check cannot fail here.
            .map_err(|_| Error::Handshake)?,
        None => base,
    };

    // 2. Generate ClientHello.
    let mut entropy = SystemEntropy;
    let mut hello =
        TorajsClientHello::new(tls_config, &mut entropy).map_err(|_| Error::Handshake)?;

    // 3. Encode into buffer. The hybrid X25519MLKEM768 share alone is
    // 1216 bytes, so the message needs room well beyond the classic
    // ~700-byte ClientHello.
    let mut buffer = vec![0u8; 8192];
    let len = hello.encode(&mut buffer).map_err(|_| Error::Handshake)?;
    buffer.truncate(len);

    // 4. Extract client random from the handshake buffer.
    // Layout: [0]=type(1), [1..4]=length, [4..6]=version, [6..38]=random.
    if buffer.len() < 38 {
        // J (D-54 б3 с2): a TLS 1.3 ClientHello carrying the hybrid
        // X25519MLKEM768 key share alone exceeds 1200 bytes; `encode`
        // cannot produce a buffer shorter than the 38-byte prefix.
        return Err(Error::Handshake);
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&buffer[6..38]);

    // 5. Second ECDH for the REALITY AuthKey: the client ephemeral private
    // key that ACTUALLY went into the ClientHello key_share extension (the
    // server extracts it from there), vs the server static public key from
    // the config. Both sides must derive from identical key_share bytes, so
    // the computation uses the same key material as the ClientHello.
    let client_priv = hello.reality_x25519_private_key();
    let server_pub = torajs_crypto::x25519::PublicKey::from_bytes(config.public_key);
    let shared = client_priv
        .agree(&server_pub)
        .map_err(|_| Error::Handshake)?;

    // 6. Derive auth key: HKDF-SHA256(shared, salt=random[0..20], info="REALITY").
    let mut salt = [0u8; 20];
    salt.copy_from_slice(&client_random[..20]);
    let auth_key = derive_auth_key(shared.as_bytes(), &salt)?;

    // 8. Build AAD: handshake buffer with session ID slot zeroed.
    if buffer.len() < CLIENT_HELLO_SESSION_ID_OFFSET + CLIENT_HELLO_SESSION_ID_LEN {
        // J (D-54 б3 с2): same bound as above — the encoded ClientHello is
        // far longer than 71 bytes (hybrid key share), so the session-ID
        // slot always fits; defensive only.
        return Err(Error::Handshake);
    }
    let mut aad = buffer.clone();
    aad[CLIENT_HELLO_SESSION_ID_OFFSET
        ..CLIENT_HELLO_SESSION_ID_OFFSET + CLIENT_HELLO_SESSION_ID_LEN]
        .fill(0);

    // 9. Seal session ID.
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);
    let timestamp = u32::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or_default();
    let sealed = seal_session_id(
        &auth_key,
        &nonce,
        XRAY_VERSION,
        timestamp,
        config.short_id,
        &aad,
    )?;

    // 10. Patch the session ID into the hello object, re-encode the
    // post-patch bytes (the transcript source — the server hashes the
    // on-wire bytes) and build the TLS record framing from the object.
    hello.reality_set_session_id(&sealed);
    let patched = hello.encode(&mut buffer).map_err(|_| Error::Handshake)?;
    buffer.truncate(patched);
    let mut record = vec![0u8; buffer.len() + 5];
    let rec_len = hello
        .encode_record(&mut record)
        // J (D-54 б3 с2): `record` is sized `buffer.len() + 5`, exactly the
        // room `encode_record` needs (5-byte TLS record header + payload);
        // the failure branch is defensive only.
        .map_err(|_| Error::Handshake)?;

    Ok(RealityClientHello {
        buffer,
        auth_key: ZeroizingKey(auth_key),
        client_random,
        timestamp,
        hello,
        record,
        rec_len,
    })
}

/// Verify the REALITY server certificate using the auth key.
///
/// # Errors
///
/// Returns [`Error::CertHmacMismatch`] on HMAC failure.
pub fn verify_reality_cert(
    auth_key: &[u8; 32],
    cert_public_key: &[u8],
    cert_signature: &[u8],
) -> Result<(), Error> {
    verify_cert_hmac(auth_key, cert_public_key, cert_signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::open_session_id;

    /// A valid, non-low-order X25519 public key: the fixed interop scalar
    /// ([0x5d; 32], same as `tests/xray_reality_server.rs`) run through
    /// the same RFC 7748 scalar multiplication the client uses.
    fn valid_server_public_key() -> [u8; 32] {
        let sk = torajs_crypto::x25519::SecretKey::from_bytes([0x5du8; 32]);
        *sk.public_key().as_bytes()
    }

    #[test]
    fn build_reality_client_hello_compiles() {
        let config = RealityConfig {
            public_key: valid_server_public_key(),
            short_id: [0xAAu8; 8],
            server_name: "localhost".to_string(),
            fingerprint: None,
            max_time_diff_secs: 60,
            cipher_suite: None,
        };
        // With a genuine curve point the build must succeed end to end:
        // sealed session-ID slot present, record framing consistent.
        let ch = build_reality_client_hello(&config).expect("build with valid key");
        assert!(ch.buffer.len() >= 71);
        assert_ne!(&ch.buffer[39..71], &[0u8; 32], "session ID slot sealed");
        assert_eq!(ch.record[0], 0x16, "TLS handshake record type");
        assert_eq!(ch.rec_len, ch.buffer.len() + 5, "record = header + buffer");
    }

    /// An invalid (all-zero, low-order) X25519 public key must fail the
    /// second ECDH closed with [`Error::Handshake`] — never a panic, never
    /// a zeroed auth key.
    #[test]
    fn build_reality_client_hello_invalid_key_fails() {
        let config = RealityConfig {
            public_key: [0x00u8; 32],
            short_id: [0xAAu8; 8],
            server_name: "localhost".to_string(),
            fingerprint: None,
            max_time_diff_secs: 60,
            cipher_suite: None,
        };
        // `matches!` instead of `expect_err`: the Ok type does not
        // implement Debug, and a match panic-arm would be an uncovered
        // line (coverage artifact).
        let result = build_reality_client_hello(&config);
        assert!(
            matches!(result, Err(Error::Handshake)),
            "invalid public key must fail closed with Handshake"
        );
    }

    /// A pinned cipher suite takes the `Some` arm of the suite selection:
    /// the build succeeds and the record framing stays consistent.
    #[test]
    fn build_with_pinned_cipher_suite() {
        let config = RealityConfig {
            public_key: valid_server_public_key(),
            short_id: [0xA5u8; 8],
            server_name: "example.test".to_string(),
            fingerprint: None,
            max_time_diff_secs: 60,
            cipher_suite: Some(torajs_tls::CipherSuite::Aes128GcmSha256),
        };
        let ch = build_reality_client_hello(&config).expect("pinned suite build");
        assert!(ch.buffer.len() >= 71);
        assert_eq!(ch.record[0], 0x16);
        assert_eq!(ch.rec_len, ch.buffer.len() + 5);
    }

    /// Round-trip proof: the sealed session ID written into the `ClientHello`
    /// buffer must open with the auth key the client holds, the nonce from
    /// the buffer random, and the AAD reconstructed from the same buffer
    /// (slot zeroed). Mirrors what the server does after extracting the
    /// client public key from the `key_share` extension.
    #[test]
    fn sealed_session_id_round_trips() {
        let config = RealityConfig {
            public_key: [0x77u8; 32],
            short_id: [0xA5u8; 8],
            server_name: "example.test".to_string(),
            fingerprint: None,
            max_time_diff_secs: 60,
            cipher_suite: None,
        };
        let ch = build_reality_client_hello(&config).expect("handshake build");

        // Reconstruct AAD exactly as the server would: from the received
        // ClientHello with the session-ID slot zeroed.
        let mut aad = ch.buffer.clone();
        aad[CLIENT_HELLO_SESSION_ID_OFFSET
            ..CLIENT_HELLO_SESSION_ID_OFFSET + CLIENT_HELLO_SESSION_ID_LEN]
            .fill(0);

        let mut sealed = [0u8; CLIENT_HELLO_SESSION_ID_LEN];
        sealed.copy_from_slice(
            &ch.buffer[CLIENT_HELLO_SESSION_ID_OFFSET
                ..CLIENT_HELLO_SESSION_ID_OFFSET + CLIENT_HELLO_SESSION_ID_LEN],
        );

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&ch.client_random[20..32]);

        let session = open_session_id(ch.auth_key.as_bytes(), &nonce, &sealed, &aad)
            .expect("session must open with client auth key");

        assert_eq!(session.version, XRAY_VERSION);
        assert_eq!(session.short_id, config.short_id);
    }

    /// The REALITY `ClientHello` must offer the hybrid group first and
    /// carry both key-share entries in the order the Xray server scans
    /// (`reality` `tls.go`): 0x11EC/1216 bytes, then 0x001D/32 bytes.
    #[test]
    fn reality_client_hello_offers_mlkem768_first() {
        let config = RealityConfig {
            public_key: [0x77u8; 32],
            short_id: [0xA5u8; 8],
            server_name: "example.test".to_string(),
            fingerprint: None,
            max_time_diff_secs: 60,
            cipher_suite: None,
        };
        let ch = build_reality_client_hello(&config).expect("handshake build");
        let msg = &ch.buffer;
        assert!(msg.len() >= 4 + 2 + 32);

        // walk to the extensions: handshake type(1) len(3) ver(2) random(32)
        let mut off = 4 + 2 + 32;
        let sid_len = msg[off] as usize;
        off += 1 + sid_len;
        let suites_len = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
        off += 2 + suites_len;
        let comp_len = msg[off] as usize;
        off += 1 + comp_len;
        let exts_len = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
        off += 2;
        let exts_end = off + exts_len;

        let mut entry_count = 0usize;
        let mut first = (0u16, 0usize);
        let mut second = (0u16, 0usize);
        while off + 4 <= exts_end {
            let etype = u16::from_be_bytes([msg[off], msg[off + 1]]);
            let elen = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
            off += 4;
            if etype == 0x0033 {
                let list_len = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
                let mut s = off + 2;
                let list_end = s + list_len;
                while s + 4 <= list_end {
                    let group = u16::from_be_bytes([msg[s], msg[s + 1]]);
                    let data = u16::from_be_bytes([msg[s + 2], msg[s + 3]]) as usize;
                    entry_count += 1;
                    if entry_count == 1 {
                        first = (group, data);
                    } else if entry_count == 2 {
                        second = (group, data);
                    }
                    s += 4 + data;
                }
            }
            off += elen;
        }
        assert_eq!(entry_count, 2, "exactly two key_share entries");
        assert_eq!(first, (0x11EC, 1216), "hybrid X25519MLKEM768 first");
        assert_eq!(second, (0x001D, 32), "companion X25519 second");
    }

    #[test]
    fn verify_reality_cert_delegates() {
        let auth_key = [0x42u8; 32];
        let cert_pub = b"test cert public key";
        let tag = crate::verify::compute_cert_hmac(&auth_key, cert_pub);
        let result = verify_reality_cert(&auth_key, cert_pub, tag.as_ref());
        assert!(result.is_ok());
    }

    #[test]
    fn zeroizing_key_no_panic_on_drop() {
        let key = ZeroizingKey([0xFFu8; 32]);
        assert_eq!(key.as_bytes(), &[0xFFu8; 32]);
        drop(key);
    }
}
