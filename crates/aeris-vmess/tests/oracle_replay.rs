//! Oracle fixture replay tests (PROTO-02, stage 6, P1 slice A).
//!
//! Committed byte-vector fixtures from the Go oracle (clean room, D-26/D-29):
//!
//! * `vmess_vectors_batch1.json` — derivation primitives (cmdKey, alter-id
//!   chain, KDF matrix, ChaCha key expansion, FNV-1a, authID, SHAKE size
//!   streams, chunk nonces, AEAD header seal structure, response keys).
//!   Cross-checked Xray-core `cb0b20e` ≡ sing-vmess `v0.2.5`.
//! * `vmess_vectors_batch2_primitives.json` — deterministic byte vectors:
//!   AEAD envelope seals, legacy CFB headers, body chunk layers, response
//!   seals, XUDP/Mux frames (constructed per the sing-vmess reference code).
//! * `vmess_vectors_batch2_capture.json` — real Client↔Service wire captures
//!   over `net.Pipe` (20 scenarios: tcp/udp/xudp/packetaddr × security
//!   none/legacy/gcm/chacha/auto × gp/al). Contract (fixture meta): the Rust
//!   decoder must reproduce `decoded_*` from `request_hex`; the response
//!   direction must decode the echoed payload from `response_hex`.
//!
//! These tests are fully offline (no oracle binary needed). The optional
//! live verify-rust gate runs behind `AERIS_VMESS_ORACLE_BIN`.

use std::path::PathBuf;

use aeris_vmess::crypto::{AeadAlgorithm, ShakeU16};
use aeris_vmess::header::{
    DecodedHandshake, HandshakeInputs, decode_handshake_aead, decode_handshake_legacy,
    encode_handshake_aead, encode_handshake_legacy,
};
use aeris_vmess::xudp::FrameEvent;
use aeris_vmess::{
    Address, BodyReader, BodyWriter, COMMAND_MUX, Cfb128, OPT_AUTHENTICATED_LENGTH,
    OPT_GLOBAL_PADDING, PACKET_ADDR_MAGIC_DOMAIN, RequestHeader, Rng, address, crypto, hash, kdf,
    xudp,
};
use serde::Deserialize;

// ---------------------------------------------------------------------------
// Fixture loading and helpers
// ---------------------------------------------------------------------------

const CAPTURE_UUID: &str = "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn load<T: serde::de::DeserializeOwned>(name: &str) -> T {
    let path = fixture(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("fixture {}: {e}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("fixture {}: malformed JSON: {e}", path.display()))
}

fn hex(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex digit") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex digit") as u8;
        out.push(hi << 4 | lo);
        i += 2;
    }
    assert_eq!(i, bytes.len(), "odd hex length");
    out
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex16(s: &str) -> [u8; 16] {
    let v = hex(s);
    assert_eq!(v.len(), 16, "16-byte field");
    v.try_into().expect("16 bytes")
}

/// Canonical UUID string → raw 16 bytes (dash-free hex).
fn uuid16(s: &str) -> [u8; 16] {
    let compact: String = s.chars().filter(|&c| c != '-').collect();
    assert_eq!(compact.len(), 32, "uuid string");
    hex16(&compact)
}

/// Expand an IPv6 literal with `::` compression into 16 bytes.
fn expand_ipv6(host: &str) -> [u8; 16] {
    let (head, tail) = match host.find("::") {
        Some(i) => (&host[..i], &host[i + 2..]),
        None => (host, ""),
    };
    let groups = |s: &str| -> Vec<u16> {
        s.split(':')
            .filter(|g| !g.is_empty())
            .map(|g| u16::from_str_radix(g, 16).expect("ipv6 group"))
            .collect()
    };
    let head_g = groups(head);
    let tail_g = groups(tail);
    let missing = 8usize
        .checked_sub(head_g.len() + tail_g.len())
        .expect("ipv6 group overflow");
    let mut full = Vec::with_capacity(8);
    full.extend_from_slice(&head_g);
    full.extend(std::iter::repeat_n(0, missing));
    full.extend_from_slice(&tail_g);
    assert_eq!(full.len(), 8);
    let mut out = [0u8; 16];
    for (i, g) in full.iter().enumerate() {
        out[i * 2] = (g >> 8) as u8;
        out[i * 2 + 1] = (g & 0xFF) as u8;
    }
    out
}

/// Fixture destination string `"host:port"` → `(port, Address)`.
/// IPv6 literals use Go's compressed form (`2001:db8::1:443`): the port is
/// the last colon-separated segment.
fn parse_dest(s: &str) -> (u16, Address) {
    let (host, port_s) = s.rsplit_once(':').expect("destination has port");
    let port: u16 = port_s.parse().expect("destination port");
    if host.contains(':') {
        (port, Address::V6(expand_ipv6(host)))
    } else if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        let mut oct = host.split('.');
        let mut bytes = [0u8; 4];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = oct
                .next()
                .and_then(|o| o.parse().ok())
                .unwrap_or_else(|| panic!("ipv4 octet {i}"));
        }
        assert!(oct.next().is_none(), "ipv4 octet overflow");
        (port, Address::V4(bytes))
    } else {
        (port, Address::domain(host).expect("domain"))
    }
}

/// Capture `security` string → resolved wire byte.
fn security_byte(name: &str) -> u8 {
    match name {
        "aes-128-cfb" => 1,
        "aes-128-gcm" => 3,
        "chacha20-poly1305" => 4,
        "none" => 5,
        "auto" => aeris_vmess::auto_security(),
        _ => panic!("unknown security string: {name}"),
    }
}

/// The oracle's deterministic payload generator (capture.go `payloadBytes`).
fn payload_bytes(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 7 + 13) % 251) as u8).collect()
}

/// RNG that must never be called by the replayed paths (no padding in these
/// vectors); fails loudly instead of silently producing zeros.
struct NeverRng;

impl Rng for NeverRng {
    fn fill_random(&mut self, _buf: &mut [u8]) -> aeris_vmess::Result<()> {
        Err(aeris_vmess::Error::new(
            aeris_vmess::ErrorKind::CsprngFailure,
            "replay path must not draw randomness",
        ))
    }
}

/// Minimal in-memory `AsyncRead` over a byte slice (response replay).
struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl tokio::io::AsyncRead for SliceReader<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let n = (self.data.len() - self.pos).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        std::task::Poll::Ready(Ok(()))
    }
}

/// Parse the client's first XUDP frame from the decoded request stream
/// (capture replay only — the client crate never decodes its own frames):
/// `[BE16(headerLen-4)][0][0][1][1][2][addrport][gid(8) if nonzero]
/// [BE16(payloadLen)][payload]`. The global-ID length is recovered from the
/// frame length field (`gidLen = lenField - 5 - addrLen`).
fn parse_xudp_client_frame(buf: &[u8]) -> Option<(u16, Address, Vec<u8>)> {
    if buf.len() < 9 {
        return None;
    }
    // xudp.go WritePacket (StatusNew): length field = headerLen - 4 where
    // headerLen = 2 (len) + 5 (fixed) + addrLen + gidLen + 2 (payload len),
    // hence length field = 5 + addrLen + gidLen.
    let len_field = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    let (consumed, port, addr) = address::read_addrport(buf, 7).ok()?;
    let gid_len = len_field.checked_sub(5 + consumed)?;
    assert!(gid_len == 0 || gid_len == 8, "global-id length {gid_len}");
    let paylen_pos = 7 + consumed + gid_len;
    if buf.len() < paylen_pos + 2 {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[paylen_pos], buf[paylen_pos + 1]]) as usize;
    let start = paylen_pos + 2;
    if buf.len() < start + payload_len {
        return None;
    }
    Some((port, addr, buf[start..start + payload_len].to_vec()))
}

// ---------------------------------------------------------------------------
// Fixture schemas
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Batch1 {
    cmdkeys: Vec<CmdKeyVec>,
    alterids: Vec<AlterIdVec>,
    kdfs: Vec<KdfVec>,
    chacha_keys: Vec<ChachaVec>,
    fnv: Vec<FnvVec>,
    authids: Vec<AuthIdVec>,
    shake: Vec<ShakeVec>,
    chunk_nonces: Vec<ChunkNonceVec>,
    seal_headers: Vec<SealVec>,
    resp_keys: Vec<RespKeysVec>,
}

#[derive(Deserialize)]
struct CmdKeyVec {
    uuid: String,
    xray: String,
    sing: String,
    equal: bool,
}

#[derive(Deserialize)]
struct AlterIdVec {
    uuid: String,
    chain: Vec<String>,
}

#[derive(Deserialize)]
struct KdfVec {
    key: String,
    path: Vec<String>,
    xray: String,
    xray16: String,
    sing: String,
    equal: bool,
}

#[derive(Deserialize)]
struct ChachaVec {
    key: String,
    xray: String,
    sing: String,
    equal: bool,
}

#[derive(Deserialize)]
struct FnvVec {
    data: String,
    value: u32,
}

#[derive(Deserialize)]
struct AuthIdVec {
    cmdkey: String,
    time: i64,
    rand4: String,
    plaintext: String,
    ciphertext: String,
    decoded_time: i64,
    crc_ok: bool,
    create_authid_prop_ok: bool,
}

#[derive(Deserialize)]
struct ShakeVec {
    iv: String,
    sizes: Vec<u16>,
    wires: Vec<String>,
    paddings: Vec<u16>,
    decode_ok: bool,
}

#[derive(Deserialize)]
struct ChunkNonceVec {
    iv: String,
    size: u32,
    nonces: Vec<String>,
}

#[derive(Deserialize)]
struct SealVec {
    cmdkey: String,
    data: String,
    sealed_len: usize,
    expect_len: usize,
    roundtrip: bool,
    bytes_read: usize,
    auth_failed: bool,
}

#[derive(Deserialize)]
struct RespKeysVec {
    req_key: String,
    req_iv: String,
    resp_key: String,
    resp_iv: String,
}

#[derive(Deserialize)]
struct Primitives {
    envelope_seals: Vec<EnvelopeVec>,
    legacy_headers: Vec<LegacyHeaderVec>,
    chunks: Vec<ChunkVec>,
    response_seals: Vec<RespSealVec>,
    xudp_frames: Vec<XudpVec>,
}

#[derive(Deserialize)]
struct EnvelopeVec {
    cmdkey: String,
    authid: String,
    auth_time: i64,
    auth_rand4: String,
    conn_nonce: String,
    header_hex: String,
    // Schema-documentation fields: batch1 seal_headers is a structural
    // replay only (Xray draws authID/connNonce internally), so the inner
    // seals are recorded but not asserted byte-for-byte.
    #[allow(dead_code)]
    sealed_len_hex: String,
    #[allow(dead_code)]
    sealed_header_hex: String,
    wire_hex: String,
    option_byte: u8,
    security_byte: u8,
    padding_len: usize,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct LegacyHeaderVec {
    uuid: String,
    time: i64,
    cmdkey: String,
    alter_key: String,
    id_hash_hex: String,
    time_hash_hex: String,
    header_hex: String,
    encrypted_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct ChunkVec {
    kind: String,
    #[serde(default)]
    variant: String,
    #[serde(default)]
    nonce_hex: String,
    #[serde(default)]
    key_hex: String,
    #[serde(default)]
    count: Option<u16>,
    payload_hex: String,
    #[serde(default)]
    padding_len: usize,
    wire_hex: String,
    #[serde(default)]
    wire_len_field_hex: String,
}

#[derive(Deserialize)]
struct RespSealVec {
    kind: String,
    req_key_hex: String,
    req_iv_hex: String,
    resp_key_hex: String,
    resp_iv_hex: String,
    resp_header: u8,
    option: u8,
    #[serde(default)]
    len_seal_hex: String,
    #[serde(default)]
    header_seal_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct XudpVec {
    kind: String,
    destination: String,
    #[serde(default)]
    global_id_hex: String,
    payload_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct Capture {
    vectors: Vec<CaptureVec>,
    all_echo_ok: bool,
}

#[derive(Deserialize)]
struct CaptureVec {
    name: String,
    security: String,
    alter_id: u32,
    // Schema-documentation fields: gp/al are reflected in `expected_option`
    // (asserted), kept here so the fixture JSON stays self-describing.
    #[allow(dead_code)]
    global_padding: bool,
    #[allow(dead_code)]
    authenticated_length: bool,
    mode: String,
    destination: String,
    payload_size: usize,
    expected_security: u8,
    expected_option: u8,
    request_hex: String,
    response_hex: String,
    decoded_destination: String,
    decoded_command: u8,
    decoded_payload_hex: String,
    #[serde(default)]
    packet_destination: String,
    time: i64,
    echo_ok: bool,
}

// ---------------------------------------------------------------------------
// Batch 1 — derivation primitives
// ---------------------------------------------------------------------------

#[test]
fn batch1_cmdkey_and_alterid_chains() {
    let b1: Batch1 = load("vmess_vectors_batch1.json");
    assert_eq!(b1.cmdkeys.len(), 4);
    for c in &b1.cmdkeys {
        assert!(c.equal, "oracle cross-check failed for {}", c.uuid);
        let u = uuid16(&c.uuid);
        let ck = kdf::cmd_key(&u);
        assert_eq!(to_hex(&ck), c.xray, "cmdKey {}", c.uuid);
        assert_eq!(to_hex(&ck), c.sing, "cmdKey (sing) {}", c.uuid);
    }

    // Alter-id chain: chain[0] = raw uuid; chain[i+1] = AlterId(chain[i]).
    assert_eq!(b1.alterids.len(), 2);
    for a in &b1.alterids {
        let u = uuid16(&a.uuid);
        assert_eq!(to_hex(&u), a.chain[0], "chain start {}", a.uuid);
        let mut cur = u;
        for (i, expected) in a.chain[1..].iter().enumerate() {
            cur = kdf::alter_id_key(&cur);
            assert_eq!(to_hex(&cur), *expected, "alter-id step {i} {}", a.uuid);
        }
    }
}

#[test]
fn batch1_kdf_matrix() {
    let b1: Batch1 = load("vmess_vectors_batch1.json");
    // The fixture's key labels map to the shared test values (main.go:
    // "key16" = body key, "cmdkey" = cmdKey of the first test UUID).
    let key16 = hex(&b1.chacha_keys[0].key);
    let cmdkey0 = hex(&b1.cmdkeys[0].xray);
    assert!(!b1.kdfs.is_empty());
    for k in &b1.kdfs {
        assert!(
            k.equal,
            "oracle kdf divergence: key={} path={:?}",
            k.key, k.path
        );
        let key: &[u8] = match k.key.as_str() {
            "key16" => &key16,
            "cmdkey" => &cmdkey0,
            other => panic!("unknown kdf key label: {other}"),
        };
        // The oracle passes the path elements as ASCII text of their hex
        // representation (cross-check of Xray string-path ≡ sing []byte-path
        // KDF on identical values; the real wire convention uses raw bytes —
        // verified by the envelope/capture replays below).
        assert!(!k.path.is_empty());
        let salt = k.path[0].as_bytes();
        let path: Vec<&[u8]> = k.path[1..].iter().map(|s| s.as_bytes()).collect();
        let out = kdf::kdf(key, salt, &path);
        assert_eq!(to_hex(&out), k.xray, "kdf key={} path={:?}", k.key, k.path);
        assert_eq!(
            to_hex(&out[..16]),
            k.xray16,
            "kdf16 key={} path={:?}",
            k.key,
            k.path
        );
        assert_eq!(
            to_hex(&out),
            k.sing,
            "kdf (sing) key={} path={:?}",
            k.key,
            k.path
        );
    }
}

#[test]
fn batch1_chacha_fnv_authids() {
    let b1: Batch1 = load("vmess_vectors_batch1.json");

    let c = &b1.chacha_keys[0];
    assert!(c.equal);
    let key = kdf::chacha20_poly1305_key(&hex(&c.key));
    assert_eq!(to_hex(&key), c.xray);
    assert_eq!(to_hex(&key), c.sing);

    for f in &b1.fnv {
        assert_eq!(hash::fnv1a32(&hex(&f.data)), f.value, "fnv {:?}", f.data);
    }

    assert_eq!(b1.authids.len(), 3);
    for a in &b1.authids {
        assert!(
            a.crc_ok && a.create_authid_prop_ok,
            "authid prop ts={}",
            a.time
        );
        let cmd_key = hex16(&a.cmdkey);
        let rand4: [u8; 4] = hex(&a.rand4).try_into().expect("rand4");
        let ct = kdf::build_auth_id(&cmd_key, a.time, &rand4)
            .unwrap_or_else(|e| panic!("build_auth_id ts={}: {e}", a.time));
        assert_eq!(to_hex(&ct), a.ciphertext, "authid ciphertext ts={}", a.time);

        let plain = kdf::open_auth_id(&cmd_key, &ct).expect("authid crc");
        assert_eq!(
            to_hex(&plain),
            a.plaintext,
            "authid plaintext ts={}",
            a.time
        );
        let decoded = i64::from_be_bytes([
            plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7],
        ]);
        assert_eq!(decoded, a.decoded_time);
        assert_eq!(decoded, a.time);
        assert_eq!(&plain[8..12], &rand4);
        let crc = hash::crc32ieee(&plain[..12]);
        assert_eq!(&plain[12..], &crc.to_be_bytes());
    }
}

#[test]
fn batch1_shake_streams_and_chunk_nonces() {
    let b1: Batch1 = load("vmess_vectors_batch1.json");

    // SHAKE128 size streams (Xray ShakeSizeParser semantics): Encode(size) =
    // BE16(mask ^ size) over one continuing stream; NextPaddingLen = u16 % 64.
    let s = &b1.shake[0];
    assert!(s.decode_ok);
    let iv = hex(&s.iv);
    let mut stream = ShakeU16::new(&iv);
    for (i, size) in s.sizes.iter().enumerate() {
        let mask = stream.next_u16();
        assert_eq!(
            to_hex(&(mask ^ size).to_be_bytes()),
            s.wires[i],
            "shake wire for size {size}"
        );
    }
    for (j, p) in s.paddings.iter().enumerate() {
        assert_eq!(stream.next_u16() % 64, *p, "shake padding {j}");
    }
    // Decode direction: same stream, wire ^ mask == size.
    let mut stream2 = ShakeU16::new(&iv);
    for (i, size) in s.sizes.iter().enumerate() {
        let mask = stream2.next_u16();
        let wire_u16 = u16::from_be_bytes(hex(&s.wires[i]).try_into().expect("u16 wire"));
        assert_eq!(wire_u16 ^ mask, *size, "shake decode size {size}");
    }

    // Chunk nonces: BE16(counter) ‖ iv[2..12] (Xray GenerateChunkNonce).
    let cn = &b1.chunk_nonces[0];
    assert_eq!(cn.size, 12);
    let iv = hex(&cn.iv);
    for (i, expected) in cn.nonces.iter().enumerate() {
        assert_eq!(
            to_hex(&crypto::chunk_nonce(&iv, i as u16)),
            *expected,
            "chunk nonce {i}"
        );
    }
}

#[test]
fn batch1_seal_structure_and_response_keys() {
    let b1: Batch1 = load("vmess_vectors_batch1.json");

    // Envelope structure formula: authID(16) + sealedLen(18) + connNonce(8)
    // + data + tag(16). The fixture data is intentionally not a representable
    // header (seal/open operate on raw bytes); replay the construction with
    // our primitives and verify the round-trip.
    let s = &b1.seal_headers[0];
    assert!(s.roundtrip && !s.auth_failed);
    let data = hex(&s.data);
    assert_eq!(s.expect_len, 16 + 18 + 8 + data.len() + 16);
    assert_eq!(s.sealed_len, s.expect_len);
    // bytesRead counts the bytes consumed after the authID prefix.
    assert_eq!(s.bytes_read, s.sealed_len - 16);

    // Xray's SealVMessAEADHeader draws its own authID/connNonce internally,
    // so the fixture pins structure/round-trip only. Replay the construction
    // with our primitives under a genuine authID (fixed ts/rand4, CRC-valid)
    // and verify the envelope arithmetic end to end.
    let cmd_key = hex16(&s.cmdkey);
    let auth_rand4: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
    let auth_id = kdf::build_auth_id(&cmd_key, 1735000000, &auth_rand4).expect("build authid");
    let conn_nonce = [1u8; 8];
    let path: &[&[u8]] = &[&auth_id, &conn_nonce];
    let len_key = &kdf::kdf(&cmd_key, kdf::SALT_HEADER_LEN_AEAD_KEY, path)[..16];
    let len_nonce = &kdf::kdf(&cmd_key, kdf::SALT_HEADER_LEN_AEAD_IV, path)[..12];
    let sealed_len = crypto::aead_seal(
        AeadAlgorithm::Aes128Gcm,
        len_key,
        len_nonce,
        &auth_id,
        &(data.len() as u16).to_be_bytes(),
    )
    .expect("seal length");
    let hdr_key = &kdf::kdf(&cmd_key, kdf::SALT_HEADER_AEAD_KEY, path)[..16];
    let hdr_nonce = &kdf::kdf(&cmd_key, kdf::SALT_HEADER_AEAD_IV, path)[..12];
    let sealed_hdr = crypto::aead_seal(
        AeadAlgorithm::Aes128Gcm,
        hdr_key,
        hdr_nonce,
        &auth_id,
        &data,
    )
    .expect("seal header");
    // Component sizes: length seal = 2 + tag(16); header seal = data + tag(16).
    assert_eq!(sealed_len.len(), 18);
    assert_eq!(sealed_hdr.len(), data.len() + 16);
    assert_eq!(16 + sealed_len.len() + 8 + sealed_hdr.len(), s.expect_len);

    let open_len = crypto::aead_open(
        AeadAlgorithm::Aes128Gcm,
        len_key,
        len_nonce,
        &auth_id,
        &sealed_len,
    )
    .expect("open length");
    assert_eq!(open_len, (data.len() as u16).to_be_bytes());
    let open_hdr = crypto::aead_open(
        AeadAlgorithm::Aes128Gcm,
        hdr_key,
        hdr_nonce,
        &auth_id,
        &sealed_hdr,
    )
    .expect("open header");
    assert_eq!(open_hdr, data);

    // Response keys (AEAD mode): SHA256 truncated to 16.
    let r = &b1.resp_keys[0];
    let (rk, ri) = kdf::aead_response_keys(&hex16(&r.req_key), &hex16(&r.req_iv));
    assert_eq!(to_hex(&rk), r.resp_key);
    assert_eq!(to_hex(&ri), r.resp_iv);
}

// ---------------------------------------------------------------------------
// Batch 2 — deterministic primitives
// ---------------------------------------------------------------------------

#[test]
fn envelope_seal_replays() {
    let prims: Primitives = load("vmess_vectors_batch2_primitives.json");
    assert_eq!(prims.envelope_seals.len(), 8);

    for es in &prims.envelope_seals {
        let cmd_key = hex16(&es.cmdkey);
        let auth_id: [u8; 16] = hex(&es.authid).try_into().expect("authid");
        let conn_nonce_v = hex(&es.conn_nonce);
        assert_eq!(conn_nonce_v.len(), 8);
        let mut conn_nonce = [0u8; 8];
        conn_nonce.copy_from_slice(&conn_nonce_v);

        // The fixture header is a valid plaintext header — parse it.
        let header_wire = hex(&es.header_hex);
        let (hlen, header) = RequestHeader::from_plain_bytes(&header_wire).expect("fixture header");
        assert_eq!(hlen, header_wire.len());
        assert_eq!(header.version, 1);
        assert_eq!(header.option, es.option_byte, "{}", es.note);
        assert_eq!(header.security, es.security_byte, "{}", es.note);
        assert_eq!(header.padding_len, es.padding_len, "{}", es.note);
        assert_eq!(header.command, 1, "{}", es.note);
        assert_eq!(header.port, 443, "{}", es.note);
        assert_eq!(
            header.address,
            Some(Address::domain("aeris").unwrap()),
            "{}",
            es.note
        );
        assert_eq!(
            header.request_nonce,
            hex16("0f0e0d0c0b0a09080706050403020100"),
            "{}",
            es.note
        );
        assert_eq!(
            header.request_key,
            hex16("000102030405060708090a0b0c0d0e0f"),
            "{}",
            es.note
        );
        assert_eq!(header.response_header, 0x5a, "{}", es.note);

        // Recover the authID timestamp/randomness (the fixture pins the
        // authID; our encoder rebuilds it deterministically from time+rand4).
        // The oracle constructs the authID as AES-ECB(BE64(ts) ‖ rand4 ‖
        // CRC32IEEE) under KDF16(cmdKey, "AES Auth ID Encryption"); the CRC
        // check in `open_auth_id` validates the inversion.
        let plain = kdf::open_auth_id(&cmd_key, &auth_id).expect("authid crc");
        let unix_time = i64::from_be_bytes([
            plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7],
        ]);
        let mut rand4 = [0u8; 4];
        rand4.copy_from_slice(&plain[8..12]);
        assert_eq!(unix_time, es.auth_time, "auth time: {}", es.note);
        assert_eq!(
            rand4.to_vec(),
            hex(&es.auth_rand4),
            "auth rand4: {}",
            es.note
        );

        // Decode replay: our decoder reproduces the fixture header/wire.
        let wire = hex(&es.wire_hex);
        let decoded: DecodedHandshake =
            decode_handshake_aead(&cmd_key, &wire).unwrap_or_else(|e| panic!("{}: {e}", es.note));
        assert_eq!(decoded.header, header, "{}", es.note);
        assert_eq!(decoded.prefix, auth_id.to_vec(), "{}", es.note);
        assert_eq!(decoded.consumed, wire.len(), "{}", es.note);
        assert_eq!(decoded.auth_time, Some(unix_time), "{}", es.note);

        // Encode replay — skipped only for artificial option/command combos
        // that `compute_option` never emits (the "none udp" fixture uses
        // option=1 with command=1; a real none+UDP header carries command=2
        // and option=1, covered by the capture batch).
        let gp = es.option_byte & OPT_GLOBAL_PADDING != 0;
        let al = es.option_byte & OPT_AUTHENTICATED_LENGTH != 0;
        if RequestHeader::compute_option(es.security_byte, header.command, gp, al) == es.option_byte
        {
            let inputs = HandshakeInputs {
                cmd_key: &cmd_key,
                alter_key: &[0u8; 16],
                security: es.security_byte,
                command: header.command,
                port: header.port,
                address: header.address.as_ref().expect("address"),
                global_padding: gp,
                authenticated_length: al,
                unix_time,
                auth_rand4: rand4,
                conn_nonce,
                request_key: header.request_key,
                request_nonce: header.request_nonce,
                response_header: header.response_header,
                padding: &header.padding,
            };
            let encoded =
                encode_handshake_aead(&inputs).unwrap_or_else(|e| panic!("{}: {e}", es.note));
            assert_eq!(encoded, wire, "encode replay: {}", es.note);
        }
    }
}

#[test]
fn legacy_header_replays() {
    let prims: Primitives = load("vmess_vectors_batch2_primitives.json");
    assert_eq!(prims.legacy_headers.len(), 2);

    for lh in &prims.legacy_headers {
        let cmd_key = hex16(&lh.cmdkey);
        let alter_key = hex16(&lh.alter_key);
        assert_eq!(lh.uuid, CAPTURE_UUID);

        let header_wire = hex(&lh.header_hex);
        let (_, header) = RequestHeader::from_plain_bytes(&header_wire).expect("header");
        assert_eq!(header.security, 1);
        assert_eq!(header.option, 1);
        assert_eq!(header.command, 1);
        assert_eq!(header.port, 8443);
        assert_eq!(header.address, Some(Address::domain("aeris").unwrap()));
        assert_eq!(header.padding, vec![0xbb, 0xcc, 0xdd]);

        // Id-prefix (HMAC-MD5) and CFB IV (MD5 of BE64(ts) written four
        // times — client.go L206-209 / service.go L249-252).
        assert_eq!(
            kdf::legacy_id_prefix(&alter_key, lh.time),
            hex16(&lh.id_hash_hex)
        );
        assert_eq!(kdf::legacy_header_iv(lh.time), hex16(&lh.time_hash_hex));

        // CFB round-trip: encrypted region decrypts back to the header.
        let mut dec = hex(&lh.encrypted_hex);
        Cfb128::new_decrypt(&cmd_key, &hex16(&lh.time_hash_hex)).process(&mut dec);
        assert_eq!(dec, header_wire);

        // Encode replay: id-prefix ‖ CFB(header) == fixture wire.
        let inputs = HandshakeInputs {
            cmd_key: &cmd_key,
            alter_key: &alter_key,
            security: 1,
            command: 1,
            port: 8443,
            address: &Address::domain("aeris").unwrap(),
            global_padding: false,
            authenticated_length: false,
            unix_time: lh.time,
            auth_rand4: [0u8; 4],
            conn_nonce: [0u8; 8],
            request_key: header.request_key,
            request_nonce: header.request_nonce,
            response_header: header.response_header,
            padding: &header.padding,
        };
        let encoded = encode_handshake_legacy(&inputs).expect("legacy encode");
        assert_eq!(encoded, hex(&lh.wire_hex));
    }
}

#[test]
fn chunk_layer_replays() {
    let prims: Primitives = load("vmess_vectors_batch2_primitives.json");
    assert_eq!(prims.chunks.len(), 15);

    for ch in &prims.chunks {
        let payload = hex(&ch.payload_hex);
        let wire = hex(&ch.wire_hex);
        match ch.kind.as_str() {
            // StreamChunk framing layer with mask: the length field carries
            // (dataLen ^ mask) from the direction-nonce SHAKE stream. In the
            // full pipeline the payload is outer-sealed first (covered by the
            // capture batch); here the mask derivation and framing arithmetic
            // are verified in isolation.
            "stream_masked" => {
                let nonce = hex(&ch.nonce_hex);
                let mask = ShakeU16::new(&nonce).next_u16();
                let len_field = u16::from_be_bytes([wire[0], wire[1]]);
                assert_eq!((len_field ^ mask) as usize, payload.len());
                assert_eq!(&wire[2..], &payload[..]);
            }
            // gp+mask from ONE stream: padLen = u16#1 % 64, mask = u16#2.
            // The fixture pins only the length field (the full chunk carries
            // random global padding, not reproducible byte-for-byte).
            "stream_gp_masked" => {
                let nonce = hex(&ch.nonce_hex);
                let mut stream = ShakeU16::new(&nonce);
                let pad_len = stream.next_u16() as usize % 64;
                let mask = stream.next_u16();
                assert_eq!(pad_len, ch.padding_len);
                let wlf = hex(&ch.wire_len_field_hex);
                assert_eq!(wlf.len(), 2);
                let wire_len = u16::from_be_bytes([wlf[0], wlf[1]]);
                assert_eq!(wire_len, (payload.len() as u16 + pad_len as u16) ^ mask);
            }
            // none + chunk-stream: full-pipeline replay (BE16(len) ‖ payload).
            "stream_plain" => {
                let mut writer =
                    BodyWriter::new(5, 1, &[0u8; 16], &[0u8; 16], &[0u8; 16], &[0u8; 16])
                        .expect("writer");
                let mut out = Vec::new();
                writer
                    .write(&payload, &mut NeverRng, &mut out)
                    .expect("write");
                assert_eq!(out, wire);
            }
            // Legacy checksum layer: [BE16(4+len)][FNV32a][payload] (the CFB
            // wrapper and stream framing are covered by the capture batch).
            "checksum" => {
                let len_field = u16::from_be_bytes([wire[0], wire[1]]);
                assert_eq!(len_field as usize, 4 + payload.len());
                let fnv = u32::from_be_bytes([wire[2], wire[3], wire[4], wire[5]]);
                assert_eq!(fnv, hash::fnv1a32(&payload));
                assert_eq!(&wire[6..], &payload[..]);
            }
            // Body chunk AEAD seal with the per-chunk counter nonce.
            "aead_body" => {
                let nonce = crypto::chunk_nonce(&hex(&ch.nonce_hex), ch.count.unwrap_or(0));
                let key = hex(&ch.key_hex);
                let sealed = match ch.variant.as_str() {
                    "gcm" => {
                        crypto::aead_seal(AeadAlgorithm::Aes128Gcm, &key, &nonce, &[], &payload)
                    }
                    "chacha" => crypto::aead_seal(
                        AeadAlgorithm::ChaCha20Poly1305,
                        &kdf::chacha20_poly1305_key(&key),
                        &nonce,
                        &[],
                        &payload,
                    ),
                    other => panic!("unknown variant: {other}"),
                }
                .expect("seal");
                assert_eq!(sealed, wire);
            }
            // Authenticated-length layer: the length seal covers
            // BE16(len(piece) + padLen) under KDF(key, "auth_len").
            "aead_length" => {
                let nonce = crypto::chunk_nonce(&hex(&ch.nonce_hex), ch.count.unwrap_or(0));
                let key = hex(&ch.key_hex);
                let len_key_base = kdf::kdf(&key, kdf::SALT_AUTH_LEN, &[]);
                // length_plain = BE16(len(piece) + padLen - 16) — the seal
                // covers the plaintext length minus the AEAD tag.
                let len_value = (payload.len() + ch.padding_len - 16) as u16;
                let sealed = match ch.variant.as_str() {
                    "gcm" => crypto::aead_seal(
                        AeadAlgorithm::Aes128Gcm,
                        &len_key_base[..16],
                        &nonce,
                        &[],
                        &len_value.to_be_bytes(),
                    ),
                    "chacha" => crypto::aead_seal(
                        AeadAlgorithm::ChaCha20Poly1305,
                        &kdf::chacha20_poly1305_key(&len_key_base[..16]),
                        &nonce,
                        &[],
                        &len_value.to_be_bytes(),
                    ),
                    other => panic!("unknown variant: {other}"),
                }
                .expect("seal length");
                assert_eq!(sealed, hex(&ch.wire_len_field_hex));
            }
            other => panic!("unknown chunk kind: {other}"),
        }
    }
}

#[test]
fn response_seal_replays() {
    let prims: Primitives = load("vmess_vectors_batch2_primitives.json");
    assert_eq!(prims.response_seals.len(), 2);

    for rs in &prims.response_seals {
        let req_key = hex16(&rs.req_key_hex);
        let req_iv = hex16(&rs.req_iv_hex);
        let resp_key = hex16(&rs.resp_key_hex);
        let resp_iv = hex16(&rs.resp_iv_hex);
        let plain = [rs.resp_header, rs.option, 0, 0];

        match rs.kind.as_str() {
            "aead" => {
                assert_eq!(
                    kdf::aead_response_keys(&req_key, &req_iv),
                    (resp_key, resp_iv)
                );
                let len_key = &kdf::kdf(&resp_key, kdf::SALT_RESP_HEADER_LEN_KEY, &[])[..16];
                let len_nonce = &kdf::kdf(&resp_iv, kdf::SALT_RESP_HEADER_LEN_IV, &[])[..12];
                let len_seal = crypto::aead_seal(
                    AeadAlgorithm::Aes128Gcm,
                    len_key,
                    len_nonce,
                    &[],
                    &(plain.len() as u16).to_be_bytes(),
                )
                .expect("len seal");
                assert_eq!(len_seal, hex(&rs.len_seal_hex));
                let hdr_key = &kdf::kdf(&resp_key, kdf::SALT_RESP_HEADER_PAYLOAD_KEY, &[])[..16];
                let hdr_nonce = &kdf::kdf(&resp_iv, kdf::SALT_RESP_HEADER_PAYLOAD_IV, &[])[..12];
                let hdr_seal =
                    crypto::aead_seal(AeadAlgorithm::Aes128Gcm, hdr_key, hdr_nonce, &[], &plain)
                        .expect("header seal");
                assert_eq!(hdr_seal, hex(&rs.header_seal_hex));
                let mut wire = len_seal;
                wire.extend_from_slice(&hdr_seal);
                assert_eq!(wire, hex(&rs.wire_hex));
            }
            "legacy" => {
                assert_eq!(
                    kdf::legacy_response_keys(&req_key, &req_iv),
                    (resp_key, resp_iv)
                );
                let mut buf = plain;
                Cfb128::new_encrypt(&resp_key, &resp_iv).process(&mut buf);
                assert_eq!(buf.to_vec(), hex(&rs.wire_hex));
            }
            other => panic!("unknown response kind: {other}"),
        }
    }
}

#[test]
fn xudp_frame_replays() {
    let prims: Primitives = load("vmess_vectors_batch2_primitives.json");
    assert_eq!(prims.xudp_frames.len(), 4);

    for xf in &prims.xudp_frames {
        let payload = hex(&xf.payload_hex);
        let wire = hex(&xf.wire_hex);
        let (port, dest) = parse_dest(&xf.destination);
        match xf.kind.as_str() {
            "first" => {
                let gid: [u8; 8] = if xf.global_id_hex.is_empty() {
                    [0u8; 8]
                } else {
                    hex(&xf.global_id_hex).try_into().expect("gid")
                };
                assert_eq!(
                    xudp::encode_first_frame(port, &dest, &gid, &payload).expect("first frame"),
                    wire,
                    "{}",
                    xf.destination
                );
            }
            "keep" => {
                assert_eq!(
                    xudp::encode_keep_frame(port, &dest, &payload).expect("keep frame"),
                    wire
                );
            }
            "mux_response_packet" => {
                let (consumed, event) = xudp::decode_server_frame(&wire, 0).expect("decode");
                assert_eq!(consumed, wire.len());
                match event {
                    FrameEvent::Datagram {
                        address,
                        payload: p,
                    } => {
                        assert_eq!(address, Some((port, dest)));
                        assert_eq!(p, payload);
                    }
                    other => panic!("expected datagram, got {other:?}"),
                }
            }
            other => panic!("unknown xudp kind: {other}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Batch 2 — real Client↔Service captures
// ---------------------------------------------------------------------------

/// Contract (fixture meta): the Rust decoder must reproduce `decoded_*` from
/// `request_hex` — destination, command, and the payload the service side
/// parsed (TCP stream reassembly, UDP datagram, XUDP frame, packet-addr
/// unwrap).
#[test]
fn capture_request_decode_replays() {
    let cap: Capture = load("vmess_vectors_batch2_capture.json");
    assert!(cap.all_echo_ok, "oracle echo cross-check failed");
    assert_eq!(cap.vectors.len(), 20);

    let uuid = uuid16(CAPTURE_UUID);
    let cmd_key = kdf::cmd_key(&uuid);
    let alter_key = kdf::alter_id_key(&uuid);

    for v in &cap.vectors {
        let name = v.name.as_str();
        assert!(v.echo_ok, "{name}: oracle echo cross-check");
        let req = hex(&v.request_hex);
        let security = security_byte(&v.security);
        let legacy = v.alter_id > 0;

        let decoded = if legacy {
            decode_handshake_legacy(&cmd_key, &req, &alter_key, v.time)
                .unwrap_or_else(|e| panic!("{name}: {e}"))
        } else {
            decode_handshake_aead(&cmd_key, &req).unwrap_or_else(|e| panic!("{name}: {e}"))
        };
        let h = &decoded.header;
        assert_eq!(h.command, v.decoded_command, "{name}: command");
        assert_eq!(h.security, v.expected_security, "{name}: security");
        assert_eq!(h.option, v.expected_option, "{name}: option");

        let body = &req[decoded.consumed..];
        let mut reader = BodyReader::new(
            security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            &h.request_key,
            &h.request_nonce,
        )
        .expect("reader");
        let out = reader
            .feed(body)
            .unwrap_or_else(|e| panic!("{name}: body: {e}"));
        let expected_payload = hex(&v.decoded_payload_hex);

        match v.mode.as_str() {
            "tcp" => {
                assert_eq!(v.decoded_destination, v.destination, "{name}");
                let (dport, daddr) = parse_dest(&v.destination);
                assert_eq!(
                    (h.port, h.address.as_ref()),
                    (dport, Some(&daddr)),
                    "{name}: destination"
                );
                let mut concat = Vec::new();
                for c in &out.chunks {
                    concat.extend_from_slice(c);
                }
                assert_eq!(concat, expected_payload, "{name}: payload");
            }
            "udp" => {
                assert_eq!(v.decoded_destination, v.destination, "{name}");
                let (dport, daddr) = parse_dest(&v.destination);
                assert_eq!(
                    (h.port, h.address.as_ref()),
                    (dport, Some(&daddr)),
                    "{name}: destination"
                );
                assert_eq!(out.chunks.len(), 1, "{name}: datagram count");
                assert_eq!(out.chunks[0], expected_payload, "{name}: payload");
            }
            "xudp" => {
                // Mux header carries no address; the destination rides in the
                // client frame.
                assert_eq!(h.command, COMMAND_MUX, "{name}");
                assert!(h.address.is_none(), "{name}: mux header address");
                let mut stream = Vec::new();
                for c in &out.chunks {
                    stream.extend_from_slice(c);
                }
                let (fport, faddr, fpayload) = parse_xudp_client_frame(&stream)
                    .unwrap_or_else(|| panic!("{name}: client frame parse"));
                let (ep, ea) = parse_dest(&v.packet_destination);
                assert_eq!((fport, faddr), (ep, ea), "{name}: frame destination");
                assert_eq!(fpayload, expected_payload, "{name}: frame payload");
            }
            "packetaddr" => {
                // Header destination = the magic packet-addr address.
                assert_eq!(h.port, 443, "{name}: magic port");
                assert_eq!(
                    h.address,
                    Some(Address::domain(PACKET_ADDR_MAGIC_DOMAIN).unwrap()),
                    "{name}: magic address"
                );
                assert_eq!(
                    v.decoded_destination,
                    format!("{PACKET_ADDR_MAGIC_DOMAIN}:443"),
                    "{name}: decoded destination"
                );
                assert_eq!(out.chunks.len(), 1, "{name}: datagram count");
                let chunk = &out.chunks[0];
                let (consumed, pport, paddr) =
                    address::read_packetaddr(chunk, 0).expect("{name}: packetaddr unwrap");
                let (ep, ea) = parse_dest(&v.packet_destination);
                assert_eq!((pport, paddr), (ep, ea), "{name}: packet destination");
                assert_eq!(&chunk[consumed..], &expected_payload[..], "{name}: payload");
            }
            other => panic!("{name}: unknown mode {other}"),
        }

        // Defense in depth: the payload matches the oracle generator.
        if v.payload_size > 0 {
            assert_eq!(expected_payload, payload_bytes(v.payload_size), "{name}");
        }
    }
}

/// Response direction: consume the captured server response header through
/// [`aeris_vmess::establish_response_reader`] and decode the echoed payload
/// from the remaining bytes (the capture service echoes every request).
#[tokio::test(flavor = "current_thread")]
async fn capture_response_echo_replays() {
    use tokio::io::AsyncReadExt;

    let cap: Capture = load("vmess_vectors_batch2_capture.json");
    let uuid = uuid16(CAPTURE_UUID);
    let cmd_key = kdf::cmd_key(&uuid);
    let alter_key = kdf::alter_id_key(&uuid);

    for v in &cap.vectors {
        let name = v.name.as_str();
        assert!(v.echo_ok, "{name}: oracle echo cross-check");
        let req = hex(&v.request_hex);
        let resp = hex(&v.response_hex);
        let security = security_byte(&v.security);
        let legacy = v.alter_id > 0;

        // Re-decode the request header for the response parameters.
        let decoded = if legacy {
            decode_handshake_legacy(&cmd_key, &req, &alter_key, v.time)
                .unwrap_or_else(|e| panic!("{name}: {e}"))
        } else {
            decode_handshake_aead(&cmd_key, &req).unwrap_or_else(|e| panic!("{name}: {e}"))
        };
        let h = &decoded.header;

        let mut cursor = SliceReader::new(&resp);
        let mut reader = aeris_vmess::establish_response_reader(
            &mut cursor,
            legacy,
            security,
            h.option,
            &h.request_key,
            &h.request_nonce,
            h.response_header,
        )
        .await
        .unwrap_or_else(|e| panic!("{name}: response header: {e}"));
        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest).await.expect("rest");
        let out = reader
            .feed(&rest)
            .unwrap_or_else(|e| panic!("{name}: body: {e}"));
        let expected = hex(&v.decoded_payload_hex);

        match v.mode.as_str() {
            "tcp" => {
                let mut concat = Vec::new();
                for c in &out.chunks {
                    concat.extend_from_slice(c);
                }
                assert_eq!(concat, expected, "{name}: echo payload");
            }
            "udp" => {
                assert_eq!(out.chunks.len(), 1, "{name}: echo datagram count");
                assert_eq!(out.chunks[0], expected, "{name}: echo payload");
            }
            "xudp" => {
                let mut stream = Vec::new();
                for c in &out.chunks {
                    stream.extend_from_slice(c);
                }
                let (consumed, event) = xudp::decode_server_frame(&stream, 0)
                    .unwrap_or_else(|e| panic!("{name}: server frame: {e}"));
                assert_eq!(consumed, stream.len(), "{name}: trailing bytes");
                match event {
                    FrameEvent::Datagram { address, payload } => {
                        let (ep, ea) = parse_dest(&v.packet_destination);
                        assert_eq!(address, Some((ep, ea)), "{name}: source address");
                        assert_eq!(payload, expected, "{name}: echo payload");
                    }
                    other => panic!("{name}: expected datagram, got {other:?}"),
                }
            }
            "packetaddr" => {
                assert_eq!(out.chunks.len(), 1, "{name}: echo datagram count");
                let chunk = &out.chunks[0];
                let (consumed, pport, paddr) =
                    address::read_packetaddr(chunk, 0).expect("{name}: echo unwrap");
                let (ep, ea) = parse_dest(&v.packet_destination);
                assert_eq!((pport, paddr), (ep, ea), "{name}: echo destination");
                assert_eq!(&chunk[consumed..], &expected[..], "{name}: echo payload");
            }
            other => panic!("{name}: unknown mode {other}"),
        }
    }
}
