//! Loopback REALITY peer harness for unit tests (D-54 б3 с2).
//!
//! The crate's interop tests prove the client against a real Xray server,
//! but they are env-gated and cannot reach the client's error paths. This
//! module is the counterpart for `cargo test --lib`: a minimal REALITY
//! *server* peer built from the crate's own primitives plus the vendored
//! `torajs-tls` public crypto, speaking the wire protocol over a loopback
//! TCP pair with no external binary.
//!
//! # What the peer does (Xray `reality.go` server semantics, clean room)
//!
//! 1. Reads the sealed `ClientHello` record.
//! 2. Derives the auth key: ECDH (static private key against the client's
//!    X25519 key share) plus HKDF with the salt taken from
//!    `client_random[0..20]` — the mirror of the client's second ECDH.
//! 3. Opens the sealed session ID (AAD = the `ClientHello` with the slot
//!    zeroed) and checks version, short id and timestamp like the
//!    reference server; a mismatch is answered with a fatal alert.
//! 4. Answers with a hand-built `ServerHello` (echoed sealed session ID,
//!    X25519 key share), then seals `EncryptedExtensions`, a synthetic
//!    ed25519 `Certificate` (signature field = the REALITY HMAC of the
//!    raw key), `CertificateVerify` (ed25519 over the signed content) and
//!    `Finished` under the server handshake traffic key.
//! 5. In the echo phase drains the client's dummy CCS + `Finished`
//!    (middlebox compatibility mode is on by default) and echoes every
//!    application-data record back verbatim.
//!
//! The synthetic certificate satisfies `torajs-x509::Cert::parse` and the
//! crate's own [`crate::verify::ed25519_spki_raw_key`] layout, so the live
//! [`crate::transport::RealityVerifier`] runs unmodified — the tests
//! exercise product code, not a mock.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::KeyPair as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use torajs_crypto::cpu::CpuFeatures;
use torajs_crypto::sha2::Sha256;
use torajs_tls::key_schedule::{EarlySecret, FinishedKey, Suite, Transcript};
use torajs_tls::record::{ContentType, RecordCipher};

use crate::auth::derive_auth_key;
use crate::config::RealityConfig;
use crate::error::Error;
use crate::handshake::XRAY_VERSION;
use crate::session::{
    CLIENT_HELLO_SESSION_ID_LEN, CLIENT_HELLO_SESSION_ID_OFFSET, open_session_id,
};
use crate::verify::compute_cert_hmac;

/// The harness static REALITY private key — the same fixed test vector as
/// `tests/xray_reality_server.rs` (`SERVER_PRIVATE_KEY`).
pub const STATIC_PRIV: [u8; 32] = [0x5d; 32];

/// The harness ephemeral X25519 key for the `ServerHello` key share.
pub const HELLO_EPH_PRIV: [u8; 32] = [0xe1; 32];

/// The ed25519 seed of the peer's synthetic certificate key.
const CERT_SEED: [u8; 32] = [0xa7; 32];

/// The short id the harness config carries.
pub const SHORT_ID: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

/// The delay between the `ServerHello` and the encrypted flight in the
/// staged delivery (real time; separates the two TCP writes so the
/// client's handshake loop runs instead of its tail shortcut).
const STAGED_DELAY: Duration = Duration::from_millis(150);

/// The delay between the first half and the second half of the split
/// `ServerHello` delivery.
const SPLIT_DELAY: Duration = Duration::from_millis(120);

/// Bytes of the split `ServerHello` record sent before the pause: the
/// record header plus the first bytes of the message, enough for the
/// client's scanner to see an incomplete record and wait for more.
const SH_SPLIT_AT: usize = 8;

/// The upper bound on one peer run; tests that leave the peer parked abort
/// it, this only catches genuine hangs.
const PEER_DEADLINE: Duration = Duration::from_secs(30);

/// The junk byte the drip peer repeats (neither a record type nor an
/// alert).
const JUNK_BYTE: u8 = 0x7f;

/// The pace of the junk drip.
const JUNK_INTERVAL: Duration = Duration::from_millis(40);

/// The pause before the sink peer starts draining (fills the client's
/// socket buffers so write-side backpressure engages).
const SINK_PAUSE: Duration = Duration::from_millis(250);

/// The pause before a `close_notify` peer closes (lets the client finish
/// the handshake while the state is still traffic-ready).
const NOTIFY_PAUSE: Duration = Duration::from_millis(150);

/// The pause before the garbage-record peer corrupts the data phase.
const GARBAGE_PAUSE: Duration = Duration::from_millis(100);
const TRICKLE_INTERVAL: Duration = Duration::from_millis(20);

/// Client config matching the harness peer: pinned AES-128-GCM suite,
/// `localhost` SNI, the harness short id.
pub fn test_config() -> RealityConfig {
    let public = torajs_crypto::x25519::SecretKey::from_bytes(STATIC_PRIV).public_key();
    RealityConfig {
        public_key: *public.as_bytes(),
        short_id: SHORT_ID,
        server_name: "localhost".to_string(),
        fingerprint: None,
        max_time_diff_secs: 120,
        cipher_suite: Some(torajs_tls::CipherSuite::Aes128GcmSha256),
    }
}

/// What the peer extracts from the wire `ClientHello`.
pub struct ClientHelloWire {
    /// The full handshake message as received (transcript/AAD source).
    pub message: Vec<u8>,
    /// `ClientHello.random` (HKDF salt `[0..20]` + AES nonce `[20..32]`).
    pub client_random: [u8; 32],
    /// The sealed session ID from the `legacy_session_id` slot.
    pub sealed_session_id: [u8; 32],
    /// The client's companion X25519 key from the `key_share` extension.
    pub x25519_public: [u8; 32],
}

/// Reads a big-endian `u16` at `off`.
fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(off..off + 2)?.try_into().ok()?))
}

/// Parses the wire `ClientHello` the way the reference server does: the
/// random at the fixed offsets, the sealed session ID echoed back, and the
/// X25519 entry (group `0x001D`) picked out of the `key_share` extension.
pub fn parse_client_hello(message: &[u8]) -> Option<ClientHelloWire> {
    // [0]=type(1) [1..4]=len [4..6]=version [6..38]=random [38]=sid_len
    if message.len() < 39 || message[0] != 0x01 {
        return None;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&message[6..38]);
    let sid_len = usize::from(message[38]);
    if sid_len != CLIENT_HELLO_SESSION_ID_LEN || message.len() < 39 + sid_len {
        return None;
    }
    let mut sealed_session_id = [0u8; 32];
    sealed_session_id.copy_from_slice(&message[39..39 + CLIENT_HELLO_SESSION_ID_LEN]);

    // Walk to the extensions: sid, cipher_suites, compression_methods.
    let mut off = 39 + sid_len;
    let suites_len = usize::from(u16_at(message, off)?);
    off += 2 + suites_len;
    let comp_len = usize::from(*message.get(off)?);
    off += 1 + comp_len;
    let exts_len = usize::from(u16_at(message, off)?);
    off += 2;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end > message.len() {
        return None;
    }

    let mut x25519_public = None;
    while off + 4 <= exts_end {
        let etype = u16_at(message, off)?;
        let elen = usize::from(u16_at(message, off + 2)?);
        off += 4;
        let data = message.get(off..off + elen)?;
        if etype == 0x0033 {
            // key_share: u16 list length, then (group u16, key u16-prefixed)
            let list_len = usize::from(u16_at(data, 0)?);
            let mut s = 2;
            let list_end = 2 + list_len;
            while s + 4 <= list_end.min(data.len()) {
                let group = u16_at(data, s)?;
                let klen = usize::from(u16_at(data, s + 2)?);
                s += 4;
                let key = data.get(s..s + klen)?;
                if group == 0x001d {
                    if klen != 32 {
                        return None;
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(key);
                    x25519_public = Some(arr);
                }
                s += klen;
            }
        }
        off += elen;
    }
    let x25519_public = x25519_public?;
    Some(ClientHelloWire {
        message: message.to_vec(),
        client_random,
        sealed_session_id,
        x25519_public,
    })
}

/// The session identity the peer recovered from the sealed session ID.
pub struct PeerSession {
    /// The derived auth key (harness-internal only; never logged).
    pub auth_key: [u8; 32],
    /// The version triplet from the sealed plaintext.
    pub version: (u8, u8, u8),
    /// The Unix timestamp from the sealed plaintext.
    pub timestamp: u32,
    /// The short id from the sealed plaintext.
    pub short_id: [u8; 8],
}

/// Server-side REALITY auth (the Xray `reality.go` mirror): the second
/// ECDH against the harness static key, the auth key derivation, and the
/// sealed session ID open with the zeroed-slot AAD. Fails closed on any
/// mismatch — a wrong static key or a tampered session ID cannot produce
/// a session.
pub fn server_auth(wire: &ClientHelloWire) -> Result<PeerSession, Error> {
    let static_key = torajs_crypto::x25519::SecretKey::from_bytes(STATIC_PRIV);
    let client_pub = torajs_crypto::x25519::PublicKey::from_bytes(wire.x25519_public);
    let shared = static_key
        .agree(&client_pub)
        .map_err(|_| Error::Handshake)?;
    let mut salt = [0u8; 20];
    salt.copy_from_slice(&wire.client_random[..20]);
    let auth_key = derive_auth_key(shared.as_bytes(), &salt)?;

    // The AAD: the ClientHello with the session-ID slot zeroed.
    let mut aad = wire.message.clone();
    aad[CLIENT_HELLO_SESSION_ID_OFFSET
        ..CLIENT_HELLO_SESSION_ID_OFFSET + CLIENT_HELLO_SESSION_ID_LEN]
        .fill(0);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&wire.client_random[20..32]);
    let session = open_session_id(&auth_key, &nonce, &wire.sealed_session_id, &aad)?;
    Ok(PeerSession {
        auth_key,
        version: session.version,
        timestamp: session.timestamp,
        short_id: session.short_id,
    })
}

/// A DER TLV with short/long-form length encoding.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).expect("short form"));
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, u8::try_from(n).expect("long form 1")]);
    } else {
        let hi = u8::try_from(n >> 8).expect("long form 2");
        let lo = u8::try_from(n & 0xff).expect("long form 3");
        out.extend_from_slice(&[0x82, hi, lo]);
    }
    out.extend_from_slice(content);
    out
}

/// The canonical ed25519 `AlgorithmIdentifier` (RFC 8410 §3): no parameters.
const ED25519_ALG_ID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// Builds a certificate DER around an arbitrary SPKI TLV.
///
/// The rest of the skeleton satisfies `torajs-x509::Cert::parse`: v3, a
/// non-empty serial, matching signature algorithms, `UTCTime` validity,
/// empty Names. The signature value is whatever `stamp` says (64 bytes): the real
/// `compute_cert_hmac` output for a genuine peer, garbage for the negative
/// tests. No extensions: the crate's verifier checks no key usage then.
pub fn cert_der_with_raw_spki(spki_der: &[u8], stamp: &[u8]) -> Vec<u8> {
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]); // [0] EXPLICIT version 3
    tbs.extend_from_slice(&[0x02, 0x01, 0x01]); // serialNumber 1
    tbs.extend_from_slice(&ED25519_ALG_ID); // signature
    tbs.extend_from_slice(&[0x30, 0x00]); // issuer: empty Name
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"350101000000Z");
    let mut validity = Vec::with_capacity(not_before.len() + not_after.len());
    validity.extend_from_slice(&not_before);
    validity.extend_from_slice(&not_after);
    tbs.extend_from_slice(&der_tlv(0x30, &validity));
    tbs.extend_from_slice(&[0x30, 0x00]); // subject: empty Name
    tbs.extend_from_slice(spki_der);
    let tbs_der = der_tlv(0x30, &tbs);

    let mut sig_value = Vec::with_capacity(65);
    sig_value.extend_from_slice(&[0x03, 0x41, 0x00]); // BIT STRING, 64 bytes
    sig_value.extend_from_slice(stamp);

    let mut outer = Vec::new();
    outer.extend_from_slice(&tbs_der);
    outer.extend_from_slice(&ED25519_ALG_ID);
    outer.extend_from_slice(&sig_value);
    der_tlv(0x30, &outer)
}

/// The canonical 44-byte ed25519 SPKI (RFC 8410) around a raw key.
pub fn ed25519_spki_der(raw_public: &[u8; 32]) -> Vec<u8> {
    let mut content = Vec::with_capacity(42);
    content.extend_from_slice(&ED25519_ALG_ID);
    content.extend_from_slice(&[0x03, 0x21, 0x00]); // BIT STRING, 33 bytes
    content.extend_from_slice(raw_public);
    der_tlv(0x30, &content)
}

/// Builds the synthetic ed25519 REALITY certificate: the canonical SPKI
/// around `public`, the `stamp` in the signature value.
pub fn synthetic_cert_der(public: &[u8; 32], stamp: &[u8]) -> Vec<u8> {
    cert_der_with_raw_spki(&ed25519_spki_der(public), stamp)
}

/// Wraps a handshake message body into a framed handshake message
/// (type + u24 length).
fn hs_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![msg_type];
    let n = u32::try_from(body.len()).expect("body fits u32");
    out.extend_from_slice(&n.to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// Three bytes, big-endian.
fn u24_bytes(n: usize) -> [u8; 3] {
    let v = u32::try_from(n).expect("length fits u32");
    let b = v.to_be_bytes();
    [b[1], b[2], b[3]]
}

/// The `HelloRetryRequest` `Random` sentinel (SHA-256 of
/// `HelloRetryRequest`, RFC 8446 §4.1.3) — the crate's parser tells an HRR
/// from a `ServerHello` by it.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Builds the `ServerHello` message: echoed sealed session ID, the pinned
/// suite, `supported_versions` = TLS 1.3 and the X25519 key share. With
/// `wrong_sid`, the echo slot carries different bytes (negative test).
fn build_server_hello(
    sealed_session_id: &[u8; 32],
    key_share_pub: &[u8; 32],
    random: [u8; 32],
    wrong_sid: bool,
) -> Vec<u8> {
    let mut exts = Vec::new();
    // supported_versions = TLS 1.3
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share: torajs reads the extension value directly as one entry —
    // group u16 (0x001D X25519) + u16-prefixed 32-byte key; no RFC list
    // wrapper (server_hello.rs `read_key_share`).
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(key_share_pub);

    let sid_slot: &[u8; 32] = if wrong_sid {
        &[0xaa; 32]
    } else {
        sealed_session_id
    };
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&random);
    body.push(u8::try_from(sid_slot.len()).expect("sid fits u8"));
    body.extend_from_slice(sid_slot);
    // torajs dialect (server_hello.rs `Fields::read`): the selected suite
    // is a raw u16 and the compression method a raw u8 — no vector length
    // prefixes (a TLS 1.3 ServerHello carries exactly one of each).
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x00); // null compression
    body.extend_from_slice(
        &u16::try_from(exts.len())
            .expect("exts fit u16")
            .to_be_bytes(),
    );
    body.extend_from_slice(&exts);
    hs_message(0x02, &body)
}

/// Builds a `HelloRetryRequest` message (the sentinel random + the version
/// extension only; the client rejects an HRR before the flight anyway).
fn build_hello_retry(sealed_session_id: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&HRR_RANDOM);
    body.push(u8::try_from(sealed_session_id.len()).expect("sid fits u8"));
    body.extend_from_slice(sealed_session_id);
    body.extend_from_slice(&[0x13, 0x01]); // suite (raw u16, torajs dialect)
    body.push(0x00); // compression (raw u8)
    let exts = [0x00u8, 0x2b, 0x00, 0x02, 0x03, 0x04]; // supported_versions
    body.extend_from_slice(
        &u16::try_from(exts.len())
            .expect("exts fit u16")
            .to_be_bytes(),
    );
    body.extend_from_slice(&exts);
    hs_message(0x02, &body)
}

/// The `Certificate` message (§4.4.2): empty request context, one entry,
/// no extensions.
fn build_certificate(cert_der: &[u8]) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(&u24_bytes(cert_der.len()));
    entry.extend_from_slice(cert_der);
    entry.extend_from_slice(&[0x00, 0x00]); // no extensions
    let mut list = Vec::new();
    list.extend_from_slice(&u24_bytes(entry.len()));
    list.extend_from_slice(&entry);
    let mut body = vec![0x00]; // empty certificate_request context
    body.extend_from_slice(&list);
    hs_message(0x0b, &body)
}

/// The `CertificateVerify` signed content (RFC 8446 §4.4.3): 64 spaces,
/// the server context string, a zero byte, then the transcript hash.
fn signed_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut out = vec![b' '; 64];
    out.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    out.push(0x00);
    out.extend_from_slice(transcript_hash);
    out
}

/// Seals one handshake message as a TLS record under `cipher` (the GCM tag
/// is 16 bytes; the outer content type hides the inner one, §5.2/§5.4).
fn seal_handshake_record(cipher: &mut RecordCipher, message: &[u8]) -> Vec<u8> {
    // Layout for `seal`: [header 5][content][inner type byte][tag 16]; the
    // content sits at `HEADER_LEN`, `seal` writes the inner content type
    // byte itself, the trailing 16 zero bytes are the tag room.
    let mut buf = vec![0u8; torajs_tls::record::HEADER_LEN + message.len() + 1 + 16];
    buf[torajs_tls::record::HEADER_LEN..torajs_tls::record::HEADER_LEN + message.len()]
        .copy_from_slice(message);
    let n = cipher
        .seal(ContentType::Handshake, &mut buf, message.len(), 0)
        .expect("seal handshake record");
    buf.truncate(n);
    buf
}

/// How the peer delivers the `ServerHello` + flight.
#[derive(Clone, Copy)]
enum Delivery {
    /// One write: `ServerHello` record + encrypted flight.
    Coalesced,
    /// `ServerHello` first, flight [`STAGED_DELAY`] later.
    Staged,
    /// The `ServerHello` record split in two writes around
    /// [`SPLIT_DELAY`], then the flight.
    SplitHello,
}

/// The keys the peer needs after the flight.
struct FlightSecrets {
    client_hs_cipher: RecordCipher,
    client_fin_key: FinishedKey<Sha256>,
    server_app_cipher: RecordCipher,
    client_app_cipher: RecordCipher,
    /// The transcript hash `CH..server Finished` (the app-secret binder).
    final_hash: [u8; 32],
}

/// Builds and sends the full server flight per `delivery`: the plaintext
/// `ServerHello` record, then `EncryptedExtensions`/`Certificate`/
/// `CertificateVerify`/`Finished` sealed under the server handshake key.
/// With `bad_stamp`, the certificate's HMAC is computed over a corrupted
/// key (the client must reject it).
#[allow(clippy::too_many_lines)]
async fn send_flight(
    stream: &mut TcpStream,
    wire: &ClientHelloWire,
    auth_key: &[u8; 32],
    bad_stamp: bool,
    delivery: Delivery,
) -> Result<FlightSecrets, String> {
    let eph = torajs_crypto::x25519::SecretKey::from_bytes(HELLO_EPH_PRIV);
    let client_pub = torajs_crypto::x25519::PublicKey::from_bytes(wire.x25519_public);
    let tls_shared = eph
        .agree(&client_pub)
        .map_err(|_| "key_share ECDH failed")?;
    let eph_pub = *eph.public_key().as_bytes();

    let sh_msg = build_server_hello(&wire.sealed_session_id, &eph_pub, [0x5au8; 32], false);
    let mut sh_record = vec![0x16, 0x03, 0x03];
    sh_record.extend_from_slice(
        &u16::try_from(sh_msg.len())
            .expect("SH fits u16")
            .to_be_bytes(),
    );
    sh_record.extend_from_slice(&sh_msg);

    let mut transcript = Transcript::<Sha256>::new();
    transcript.update(&wire.message);
    transcript.update(&sh_msg);
    let hello_hash = transcript.hash();

    let hs = EarlySecret::<Sha256>::new().into_handshake_secret(tls_shared.as_bytes());
    let server_hs_secret = hs.server_handshake_traffic_secret(&hello_hash);
    let client_hs_secret = hs.client_handshake_traffic_secret(&hello_hash);
    let client_fin_key = client_hs_secret.finished_key();
    let cpu = CpuFeatures::compile_time();
    let suite = Suite::AES_128_GCM_SHA256;
    let mut server_hs_cipher = server_hs_secret.traffic_key(suite).record_cipher(cpu);
    let client_hs_cipher = client_hs_secret.traffic_key(suite).record_cipher(cpu);

    // EncryptedExtensions: an empty extension block.
    let ee_msg = hs_message(0x08, &[0x00, 0x00]);
    transcript.update(&ee_msg);

    // Certificate: synthetic ed25519, stamped with the REALITY HMAC.
    let cert_kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&CERT_SEED)
        .map_err(|_| "certificate key rejected")?;
    let cert_pub: [u8; 32] = cert_kp
        .public_key()
        .as_ref()
        .try_into()
        .expect("ed25519 public key is 32 bytes");
    let mut stamp_key = *auth_key;
    if bad_stamp {
        stamp_key[0] ^= 0xff;
    }
    let stamp = compute_cert_hmac(&stamp_key, &cert_pub);
    let cert_msg = build_certificate(&synthetic_cert_der(&cert_pub, stamp.as_ref()));
    transcript.update(&cert_msg);

    // CertificateVerify: ed25519 over the signed content (CH..Cert hash).
    let sig_hash = transcript.hash();
    let signature = cert_kp.sign(&signed_content(sig_hash.as_ref()));
    let sig_bytes: [u8; 64] = signature
        .as_ref()
        .try_into()
        .expect("ed25519 signature is 64 bytes");
    let mut cv_body = vec![0x08, 0x07]; // ed25519 scheme
    cv_body.extend_from_slice(
        &u16::try_from(sig_bytes.len())
            .expect("sig fits u16")
            .to_be_bytes(),
    );
    cv_body.extend_from_slice(&sig_bytes);
    let cv_msg = hs_message(0x0f, &cv_body);
    transcript.update(&cv_msg);

    // Finished: HMAC(finished_key, transcript CH..CV).
    let fin_hash = transcript.hash();
    let verify_data = server_hs_secret.finished_key().verify_data(&fin_hash);
    let fin_msg = hs_message(0x14, verify_data.as_ref());
    transcript.update(&fin_msg);

    // The application traffic secrets bind the transcript CH..server Fin.
    let final_hash: [u8; 32] = transcript.hash();
    let master = hs.into_master_secret();
    let server_app_cipher = master
        .server_application_traffic_secret(&final_hash)
        .traffic_key(suite)
        .record_cipher(cpu);
    let client_app_cipher = master
        .client_application_traffic_secret(&final_hash)
        .traffic_key(suite)
        .record_cipher(cpu);

    let mut flight = Vec::new();
    flight.extend_from_slice(&seal_handshake_record(&mut server_hs_cipher, &ee_msg));
    flight.extend_from_slice(&seal_handshake_record(&mut server_hs_cipher, &cert_msg));
    flight.extend_from_slice(&seal_handshake_record(&mut server_hs_cipher, &cv_msg));
    flight.extend_from_slice(&seal_handshake_record(&mut server_hs_cipher, &fin_msg));

    match delivery {
        Delivery::Coalesced => {
            let mut both = sh_record;
            both.extend_from_slice(&flight);
            stream.write_all(&both).await.map_err(err_string)?;
        }
        Delivery::Staged => {
            stream.write_all(&sh_record).await.map_err(err_string)?;
            tokio::time::sleep(STAGED_DELAY).await;
            stream.write_all(&flight).await.map_err(err_string)?;
        }
        Delivery::SplitHello => {
            stream
                .write_all(&sh_record[..SH_SPLIT_AT])
                .await
                .map_err(err_string)?;
            tokio::time::sleep(SPLIT_DELAY).await;
            let mut rest = sh_record[SH_SPLIT_AT..].to_vec();
            rest.extend_from_slice(&flight);
            stream.write_all(&rest).await.map_err(err_string)?;
        }
    }

    Ok(FlightSecrets {
        client_hs_cipher,
        client_fin_key,
        server_app_cipher,
        client_app_cipher,
        final_hash,
    })
}

/// Renders any error into the harness's string diagnostic channel.
fn err_string(err: impl std::fmt::Display) -> String {
    err.to_string()
}

/// Reads one TLS record (header included); `None` on clean EOF.
async fn read_tls_record(stream: &mut TcpStream) -> Result<Option<Vec<u8>>, String> {
    let mut head = [0u8; 1];
    match stream.read(&mut head).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(e) => return Err(format!("record head: {e}")),
    }
    let mut rest = [0u8; 4];
    stream
        .read_exact(&mut rest)
        .await
        .map_err(|e| format!("record header: {e}"))?;
    let rlen = usize::from(u16::from_be_bytes(
        rest[2..4]
            .try_into()
            .expect("two bytes from a four-byte array"),
    ));
    let mut body = vec![0u8; rlen];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| format!("record body: {e}"))?;
    let mut rec = Vec::with_capacity(5 + rlen);
    rec.push(head[0]);
    rec.extend_from_slice(&rest);
    rec.extend_from_slice(&body);
    Ok(Some(rec))
}

/// Reads the `ClientHello` record and returns its handshake message.
async fn read_ch_record(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let rec = read_tls_record(stream)
        .await?
        .ok_or("EOF before ClientHello")?;
    if rec[0] != 0x16 || rec[5] != 0x01 {
        return Err("first record is not a ClientHello".into());
    }
    Ok(rec[5..].to_vec())
}

/// Sends a fatal alert record.
async fn send_alert(stream: &mut TcpStream, level: u8, description: u8) -> Result<(), String> {
    stream
        .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, level, description])
        .await
        .map_err(err_string)
}

/// What the peer did — the test-side assertion payload. No key material.
#[derive(Debug, Default)]
pub struct PeerOutcome {
    /// The version triplet recovered from the sealed session ID.
    pub session_version: Option<(u8, u8, u8)>,
    /// The short id recovered from the sealed session ID.
    pub session_short_id: Option<[u8; 8]>,
    /// The timestamp recovered from the sealed session ID.
    pub session_timestamp: Option<u32>,
    /// Application data the client sent, in order (echo/sink phases).
    pub received_app: Vec<u8>,
    /// The client's `Finished` verified against its handshake key.
    pub client_fin_verified: bool,
    /// A harness-side protocol failure message, if any (diagnostics).
    pub failed: Option<String>,
}

/// What the peer answers instead of (or after) the full flight.
pub enum PeerMode {
    /// Full flight coalesced; then echo application data until EOF.
    Echo,
    /// Full flight staged (`ServerHello` first, flight later); then echo.
    EchoStaged,
    /// Full flight staged; then pause, then sink application data
    /// (count only, no echo — the backpressure test needs a peer that
    /// never writes back).
    SinkStaged,
    /// Full flight; then echo exactly one record and close.
    EchoThenClose,
    /// Full flight; then close the write side (`staged` selects the
    /// delivery) and hold the connection open.
    CloseAfter { staged: bool },
    /// Full flight; then park (the client's reads must time out).
    ParkAfter,
    /// Full flight; then a `close_notify` under the application key.
    NotifyClose,
    /// Full flight; then an unauthenticated garbage record later.
    GarbageRecord,
    /// Certificate stamped with a wrong-key HMAC; then done.
    BadStamp,
    /// The `ServerHello` record split across two writes.
    SplitHello,
    /// A `HelloRetryRequest` instead of the flight.
    RetryRequest,
    /// A truncated `ServerHello` body.
    GarbledBody,
    /// A `ServerHello` whose session-ID echo does not match the CH.
    WrongSidEcho,
    /// A `ServerHello` only, then close (`close: true`) or park.
    HelloOnly { close: bool },
    /// A fatal alert instead of the flight.
    AlertReply,
    /// An alert record whose length byte does not encode two bytes.
    BadAlert,
    /// One junk byte every [`JUNK_INTERVAL`] instead of any reply.
    DripJunk,
    /// Read the `ClientHello`, then park without replying.
    SilentPeer,
    /// Read the `ClientHello`, then drop without replying.
    DropSilent,
    /// Read one byte of the `ClientHello`, then drop: the unread tail
    /// turns the close into an RST for the client.
    ResetAfterFirstByte,
    /// A lone valid `ServerHello`, then drop while the rest of the
    /// `ClientHello` is unread: the client's handshake read meets an RST.
    ResetMidHandshake,
    /// Full flight; then consume one byte of the client's first data
    /// flush and drop with the rest unread (RST after the handshake).
    ResetAfterAppByte,
    /// A non-`ServerHello` handshake record before the full flight, then
    /// echo: the scanner must skip it and keep looking.
    CamouflagePreEcho,
    /// Full flight; then trickle-reads (up to 100 bytes per
    /// [`TRICKLE_INTERVAL`]) forever: the client's drain loops see
    /// partial socket writes while the buffers stay full.
    TrickleReader,
}

impl PeerMode {
    fn delivery(&self) -> Delivery {
        match self {
            Self::EchoStaged | Self::SinkStaged | Self::CloseAfter { staged: true } => {
                Delivery::Staged
            }
            Self::SplitHello => Delivery::SplitHello,
            _ => Delivery::Coalesced,
        }
    }
}

/// Runs one peer conversation over an established `stream`.
pub async fn run_peer(stream: TcpStream, mode: PeerMode) -> PeerOutcome {
    let conversation = async {
        let mut stream = stream;
        let mut outcome = PeerOutcome::default();
        match peer_body(&mut stream, &mode, &mut outcome).await {
            Err(message) if outcome.failed.is_none() => outcome.failed = Some(message),
            Err(_) | Ok(()) => {}
        }
        outcome
    };
    match tokio::time::timeout(PEER_DEADLINE, conversation).await {
        Ok(outcome) => outcome,
        Err(_) => PeerOutcome {
            failed: Some("peer deadline exceeded".into()),
            ..PeerOutcome::default()
        },
    }
}

#[allow(clippy::too_many_lines)]
async fn peer_body(
    stream: &mut TcpStream,
    mode: &PeerMode,
    outcome: &mut PeerOutcome,
) -> Result<(), String> {
    // Replies that replace the flight entirely: no REALITY auth needed.
    match mode {
        PeerMode::DropSilent => {
            let _ = read_ch_record(stream).await?;
            return Ok(()); // dropping the stream: the client sees EOF
        }
        PeerMode::ResetAfterFirstByte => {
            // Consume a single byte, then drop: whatever remains unread
            // turns the close into an RST for the client.
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte).await;
            return Ok(());
        }
        PeerMode::ResetMidHandshake => {
            // Read just enough of the ClientHello to recover the sealed
            // session ID (5-byte record header + message offset 39), answer
            // with a lone valid ServerHello, then drop while the rest of
            // the CH is still unread: the client's handshake read meets an
            // RST, not an EOF.
            const HEAD_LEN: usize =
                5 + CLIENT_HELLO_SESSION_ID_OFFSET + CLIENT_HELLO_SESSION_ID_LEN;
            let mut head = [0u8; HEAD_LEN];
            stream.read_exact(&mut head).await.map_err(err_string)?;
            let sid_start = 5 + CLIENT_HELLO_SESSION_ID_OFFSET;
            let mut sealed_session_id = [0u8; CLIENT_HELLO_SESSION_ID_LEN];
            sealed_session_id
                .copy_from_slice(&head[sid_start..sid_start + CLIENT_HELLO_SESSION_ID_LEN]);
            let eph = torajs_crypto::x25519::SecretKey::from_bytes(HELLO_EPH_PRIV);
            let sh_msg = build_server_hello(
                &sealed_session_id,
                eph.public_key().as_bytes(),
                [0x5bu8; 32],
                false,
            );
            let mut rec = vec![0x16, 0x03, 0x03];
            rec.extend_from_slice(
                &u16::try_from(sh_msg.len())
                    .expect("SH fits u16")
                    .to_be_bytes(),
            );
            rec.extend_from_slice(&sh_msg);
            stream.write_all(&rec).await.map_err(err_string)?;
            // Let the client consume the SH and park on the handshake read.
            tokio::time::sleep(Duration::from_millis(300)).await;
            return Ok(()); // drop: the unread CH tail becomes an RST
        }
        PeerMode::SilentPeer => {
            let _ = read_ch_record(stream).await?;
            std::future::pending::<()>().await;
            return Ok(());
        }
        PeerMode::AlertReply => {
            let _ = read_ch_record(stream).await?;
            return send_alert(stream, 2, 70).await;
        }
        PeerMode::BadAlert => {
            let _ = read_ch_record(stream).await?;
            // A one-byte alert payload: the client's scanner cannot map
            // it to a (level, description) pair.
            return stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x01, 0x05])
                .await
                .map_err(err_string);
        }
        PeerMode::DripJunk => {
            let _ = read_ch_record(stream).await?;
            loop {
                if stream.write_all(&[JUNK_BYTE]).await.is_err() {
                    break; // the client gave up and dropped the stream
                }
                tokio::time::sleep(JUNK_INTERVAL).await;
            }
            return Ok(());
        }
        PeerMode::RetryRequest => {
            let ch = read_ch_record(stream).await?;
            let wire = parse_client_hello(&ch).ok_or("malformed ClientHello")?;
            let hrr = build_hello_retry(&wire.sealed_session_id);
            let mut rec = vec![0x16, 0x03, 0x03];
            rec.extend_from_slice(
                &u16::try_from(hrr.len())
                    .expect("HRR fits u16")
                    .to_be_bytes(),
            );
            rec.extend_from_slice(&hrr);
            return stream.write_all(&rec).await.map_err(err_string);
        }
        PeerMode::GarbledBody => {
            let _ = read_ch_record(stream).await?;
            // A ServerHello header promising more than it delivers.
            let rec = [
                0x16, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0x42, 0x42,
            ];
            return stream.write_all(&rec).await.map_err(err_string);
        }
        PeerMode::WrongSidEcho => {
            let ch = read_ch_record(stream).await?;
            let wire = parse_client_hello(&ch).ok_or("malformed ClientHello")?;
            let eph = torajs_crypto::x25519::SecretKey::from_bytes(HELLO_EPH_PRIV);
            let sh_msg = build_server_hello(
                &wire.sealed_session_id,
                eph.public_key().as_bytes(),
                [0x5cu8; 32],
                true,
            );
            let mut rec = vec![0x16, 0x03, 0x03];
            rec.extend_from_slice(
                &u16::try_from(sh_msg.len())
                    .expect("SH fits u16")
                    .to_be_bytes(),
            );
            rec.extend_from_slice(&sh_msg);
            return stream.write_all(&rec).await.map_err(err_string);
        }
        PeerMode::HelloOnly { close } => {
            // ServerHello only: the client's handshake loop must time out
            // (park) or exhaust on EOF (close).
            let ch = read_ch_record(stream).await?;
            let wire = parse_client_hello(&ch).ok_or("malformed ClientHello")?;
            let eph = torajs_crypto::x25519::SecretKey::from_bytes(HELLO_EPH_PRIV);
            let sh_msg = build_server_hello(
                &wire.sealed_session_id,
                eph.public_key().as_bytes(),
                [0x5bu8; 32],
                false,
            );
            let mut rec = vec![0x16, 0x03, 0x03];
            rec.extend_from_slice(
                &u16::try_from(sh_msg.len())
                    .expect("SH fits u16")
                    .to_be_bytes(),
            );
            rec.extend_from_slice(&sh_msg);
            stream.write_all(&rec).await.map_err(err_string)?;
            if *close {
                stream.shutdown().await.map_err(err_string)?;
            } else {
                std::future::pending::<()>().await;
            }
            return Ok(());
        }
        PeerMode::Echo
        | PeerMode::EchoStaged
        | PeerMode::SinkStaged
        | PeerMode::EchoThenClose
        | PeerMode::CloseAfter { .. }
        | PeerMode::ParkAfter
        | PeerMode::NotifyClose
        | PeerMode::GarbageRecord
        | PeerMode::BadStamp
        | PeerMode::SplitHello
        | PeerMode::CamouflagePreEcho
        | PeerMode::TrickleReader
        | PeerMode::ResetAfterAppByte => {}
    }

    // The full flight: REALITY auth + the reference-server session checks.
    let ch = read_ch_record(stream).await?;
    let wire = parse_client_hello(&ch).ok_or("malformed ClientHello")?;
    let session = match server_auth(&wire) {
        Ok(session) => session,
        Err(e) => {
            // The reference server rejects an unknown session closed: an
            // alert, then the connection ends (the client surfaces the
            // alert as `ServerAlert`).
            let _ = send_alert(stream, 2, 80).await;
            outcome.failed = Some(format!("server auth failed: {e:?}"));
            return Ok(());
        }
    };
    outcome.session_version = Some(session.version);
    outcome.session_short_id = Some(session.short_id);
    outcome.session_timestamp = Some(session.timestamp);
    if session.version != XRAY_VERSION {
        let _ = send_alert(stream, 2, 70).await;
        outcome.failed = Some("version mismatch".into());
        return Ok(());
    }
    if session.short_id != SHORT_ID {
        let _ = send_alert(stream, 2, 40).await;
        outcome.failed = Some("short id mismatch".into());
        return Ok(());
    }
    let now = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs(),
    )
    .unwrap_or_default();
    if session.timestamp.saturating_add(120) < now || now.saturating_add(120) < session.timestamp {
        let _ = send_alert(stream, 2, 70).await;
        outcome.failed = Some("timestamp out of window".into());
        return Ok(());
    }

    if matches!(mode, PeerMode::CamouflagePreEcho) {
        // A handshake-type record that is not a ServerHello: the client's
        // scanner must skip it and keep looking for the real flight.
        stream
            .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x16])
            .await
            .map_err(err_string)?;
    }
    let bad_stamp = matches!(mode, PeerMode::BadStamp);
    let mut secrets =
        send_flight(stream, &wire, &session.auth_key, bad_stamp, mode.delivery()).await?;

    match mode {
        PeerMode::CloseAfter { .. } => {
            stream.shutdown().await.map_err(err_string)?;
            // Hold the stream open until the test is done: a plain drop
            // could RST before the client reads the flight it already has.
            std::future::pending::<()>().await;
            return Ok(());
        }
        PeerMode::ParkAfter => {
            std::future::pending::<()>().await;
            return Ok(());
        }
        PeerMode::BadStamp => {
            // The client must have rejected the certificate; done.
            return Ok(());
        }
        PeerMode::NotifyClose => {
            // Let the client finish the handshake first, then close_notify
            // under the application key (§6.1).
            tokio::time::sleep(NOTIFY_PAUSE).await;
            // +1 for the inner content type byte `seal` writes itself.
            let mut buf = vec![0u8; torajs_tls::record::HEADER_LEN + 2 + 1 + 16];
            buf[torajs_tls::record::HEADER_LEN..torajs_tls::record::HEADER_LEN + 2]
                .copy_from_slice(&[0x01, 0x00]); // warning, close_notify
            let n = secrets
                .server_app_cipher
                .seal(ContentType::Alert, &mut buf, 2, 0)
                .map_err(err_string)?;
            stream.write_all(&buf[..n]).await.map_err(err_string)?;
            stream.shutdown().await.map_err(err_string)?;
            return Ok(());
        }
        PeerMode::GarbageRecord => {
            // A record that can never authenticate under the app key; it
            // arrives after the client reached the data phase.
            tokio::time::sleep(GARBAGE_PAUSE).await;
            let mut rec = vec![0x17, 0x03, 0x03, 0x00, 0x10];
            rec.extend_from_slice(&[
                0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                0x07, 0x08,
            ]);
            stream.write_all(&rec).await.map_err(err_string)?;
            return Ok(());
        }
        PeerMode::ResetAfterAppByte => {
            // Synchronise on the client's first data flush, then drop with
            // the rest unread: the close becomes an RST after the handshake.
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte).await;
            return Ok(());
        }
        PeerMode::TrickleReader => {
            // Trickle-read forever: the client's send window reopens slowly
            // (up to 100 bytes per interval) while its buffers stay full.
            let mut buf = [0u8; 100];
            loop {
                tokio::time::sleep(TRICKLE_INTERVAL).await;
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break, // the client dropped the stream
                    Ok(_) => {}
                }
            }
            return Ok(());
        }
        PeerMode::Echo
        | PeerMode::EchoStaged
        | PeerMode::SinkStaged
        | PeerMode::EchoThenClose
        | PeerMode::SplitHello
        | PeerMode::CamouflagePreEcho => {}
        PeerMode::DropSilent
        | PeerMode::SilentPeer
        | PeerMode::AlertReply
        | PeerMode::BadAlert
        | PeerMode::DripJunk
        | PeerMode::RetryRequest
        | PeerMode::GarbledBody
        | PeerMode::WrongSidEcho
        | PeerMode::HelloOnly { .. }
        | PeerMode::ResetAfterFirstByte
        | PeerMode::ResetMidHandshake => unreachable!("handled above"),
    }

    // The data phase: the client owes a dummy CCS + its Finished
    // (middlebox compatibility mode is on by default).
    let mut ccs = [0u8; 6];
    stream.read_exact(&mut ccs).await.map_err(err_string)?;
    if ccs != [0x14, 0x03, 0x03, 0x00, 0x01, 0x01] {
        outcome.failed = Some("expected dummy CCS before client Finished".into());
        return Ok(());
    }
    let Some(mut fin_record) = read_tls_record(stream).await? else {
        outcome.failed = Some("EOF before client Finished".into());
        return Ok(());
    };
    let opened = secrets
        .client_hs_cipher
        .open(&mut fin_record)
        .map_err(|e| format!("client Finished failed to open: {e:?}"))?;
    if opened.content_type() != ContentType::Handshake {
        outcome.failed = Some("client Finished wrong content type".into());
        return Ok(());
    }
    // The opened content is the whole Finished handshake message:
    // type(1) + length(3) + verify_data.
    let fin_msg = &fin_record[opened.range()];
    if fin_msg.len() < 4 || fin_msg[0] != 0x14 {
        outcome.failed = Some("client Finished wrong message type".into());
        return Ok(());
    }
    let fin_len =
        (usize::from(fin_msg[1]) << 16) | (usize::from(fin_msg[2]) << 8) | usize::from(fin_msg[3]);
    if fin_len + 4 != fin_msg.len() {
        outcome.failed = Some("client Finished length mismatch".into());
        return Ok(());
    }
    outcome.client_fin_verified = secrets
        .client_fin_key
        .verify(&secrets.final_hash, &fin_msg[4..])
        .is_ok();

    // The record loop: echo, echo-then-close, or sink, until EOF.
    let echo = matches!(
        mode,
        PeerMode::Echo | PeerMode::EchoStaged | PeerMode::SplitHello | PeerMode::CamouflagePreEcho
    );
    let echo_one_then_close = matches!(mode, PeerMode::EchoThenClose);
    if matches!(mode, PeerMode::SinkStaged) {
        // Pause first: the client's writes fill the socket buffers and
        // the write-side backpressure engages.
        tokio::time::sleep(SINK_PAUSE).await;
    }
    loop {
        let Some(mut rec) = read_tls_record(stream).await? else {
            break; // EOF: the client is done.
        };
        // The client seals under its application key: the peer opens
        // with the client secret, and answers under the server one.
        let opened = match secrets.client_app_cipher.open(&mut rec) {
            Ok(opened) => opened,
            Err(e) => {
                outcome.failed = Some(format!("app record failed to open: {e:?}"));
                return Ok(());
            }
        };
        let data = rec[opened.range()].to_vec();
        outcome.received_app.extend_from_slice(&data);
        if echo || echo_one_then_close {
            // +1 for the inner content type byte `seal` writes itself.
            let mut out = vec![0u8; torajs_tls::record::HEADER_LEN + data.len() + 1 + 16];
            out[torajs_tls::record::HEADER_LEN..torajs_tls::record::HEADER_LEN + data.len()]
                .copy_from_slice(&data);
            let n = secrets
                .server_app_cipher
                .seal(ContentType::ApplicationData, &mut out, data.len(), 0)
                .map_err(err_string)?;
            stream.write_all(&out[..n]).await.map_err(err_string)?;
        }
        if echo_one_then_close {
            stream.shutdown().await.map_err(err_string)?;
            return Ok(());
        }
    }
    Ok(())
}

/// Binds a loopback listener, retrying on address collision (tests run in
/// parallel and a sibling test can claim the freshly selected port before
/// this one binds it).
async fn bind_loopback(attempts: u8) -> TcpListener {
    let mut last_err = None;
    for _ in 0..attempts {
        let probe = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind for port selection");
        let port = probe.local_addr().expect("selected port").port();
        drop(probe);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(err) => last_err = Some(err),
        }
    }
    panic!("bind loopback failed after {attempts} attempts: {last_err:?}");
}

/// A spawned peer waiting for one client connection.
pub struct PeerHandle {
    addr: SocketAddr,
    handle: JoinHandle<PeerOutcome>,
}

impl PeerHandle {
    /// The loopback address the peer listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Joins the peer task once the test is done with the client side.
    pub async fn finish(self) -> PeerOutcome {
        self.handle.await.expect("peer task panicked")
    }

    /// Aborts a parked peer task (timeout tests).
    pub fn abort(self) {
        self.handle.abort();
    }
}

/// Spawns the peer for one connection on a fresh loopback port.
pub async fn spawn_reality_peer(mode: PeerMode) -> PeerHandle {
    let listener = bind_loopback(10).await;
    let addr = listener.local_addr().expect("peer listener addr");
    let handle = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return PeerOutcome {
                failed: Some("accept failed".into()),
                ..PeerOutcome::default()
            };
        };
        run_peer(stream, mode).await
    });
    PeerHandle { addr, handle }
}

#[cfg(test)]
mod tests {
    use super::*;
    use torajs_tls::torajs_x509::Cert;

    /// The harness must mirror the client: the wire parse recovers exactly
    /// what `build_reality_client_hello` sealed, and the server-side auth
    /// recovers the session identity.
    #[test]
    fn wire_parse_and_server_auth_roundtrip() {
        let config = test_config();
        let ch = crate::handshake::build_reality_client_hello(&config).expect("build ClientHello");
        let wire = parse_client_hello(&ch.buffer).expect("parse wire ClientHello");
        assert_eq!(wire.client_random, ch.client_random);
        let expected_sid: [u8; 32] = ch.buffer[39..39 + CLIENT_HELLO_SESSION_ID_LEN]
            .try_into()
            .expect("32 bytes");
        assert_eq!(wire.sealed_session_id, expected_sid);

        let session = server_auth(&wire).expect("server auth");
        assert_eq!(session.version, XRAY_VERSION);
        assert_eq!(session.short_id, SHORT_ID);
        let now = u32::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system time")
                .as_secs(),
        )
        .expect("fits u32");
        assert!(session.timestamp <= now && session.timestamp + 5 >= now);
    }

    /// A wrong static key must not produce a session: the client's ECDH
    /// used a different server public key, so the auth keys differ and the
    /// sealed session ID fails to open — fail closed.
    #[test]
    fn server_auth_wrong_static_key_fails() {
        let other = torajs_crypto::x25519::SecretKey::from_bytes([0x33u8; 32]);
        let mut config = test_config();
        config.public_key = *other.public_key().as_bytes();
        let ch = crate::handshake::build_reality_client_hello(&config).expect("build ClientHello");
        let wire = parse_client_hello(&ch.buffer).expect("parse");
        assert!(matches!(server_auth(&wire), Err(Error::SessionOpen)));
    }

    /// A tampered sealed session ID must fail authentication closed.
    #[test]
    fn server_auth_tampered_session_fails() {
        let config = test_config();
        let ch = crate::handshake::build_reality_client_hello(&config).expect("build ClientHello");
        let mut wire = parse_client_hello(&ch.buffer).expect("parse");
        wire.sealed_session_id[0] ^= 0x01;
        assert!(matches!(server_auth(&wire), Err(Error::SessionOpen)));
    }

    /// The synthetic certificate must parse under `torajs-x509` and carry
    /// the canonical SPKI + the given stamp.
    #[test]
    fn synthetic_cert_structure() {
        let pub_key = [0x77u8; 32];
        let stamp = compute_cert_hmac(&[0x42u8; 32], &pub_key);
        let der = synthetic_cert_der(&pub_key, stamp.as_ref());
        let cert = Cert::parse(&der).expect("synthetic cert must parse");
        assert_eq!(cert.spki(), ed25519_spki_der(&pub_key).as_slice());
        assert_eq!(cert.signature(), stamp.as_ref());
        assert_eq!(cert.serial(), &[0x01]);
    }

    /// The wire parse must reject malformed inputs closed.
    #[test]
    fn wire_parse_rejects_malformed() {
        assert!(parse_client_hello(&[]).is_none());
        assert!(parse_client_hello(&[0x02, 0, 0, 0, 0]).is_none()); // wrong type
        let config = test_config();
        let ch = crate::handshake::build_reality_client_hello(&config).expect("build ClientHello");
        let mut truncated = ch.buffer.clone();
        truncated.truncate(50);
        assert!(parse_client_hello(&truncated).is_none());
    }
}
