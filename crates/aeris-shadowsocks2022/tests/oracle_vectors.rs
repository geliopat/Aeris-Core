//! Oracle fixture replay tests (PROTO-02, P1 slice C: Shadowsocks/2022).
//!
//! Committed byte-vector fixtures from two independent Go oracles
//! (clean room, D-26/D-29):
//!
//! * `fixtures/ss2022_vectors_xray.json` — Xray-core `cb0b20e`
//!   (`proxy/shadowsocks_2022`, secondary oracle): KDF vectors, PSK-list
//!   parsing, TCP request captures (salt injected, timestamp/padding
//!   captured by decrypting the handshake chunks), UDP client captures
//!   (session id captured), UDP server captures (client session id
//!   injected), edge cases.
//! * `fixtures/ss2022_vectors_mihomo.json` — Mihomo `af0c8cd6` via
//!   `github.com/metacubex/sing-shadowsocks2 v0.2.8` (primary oracle,
//!   functional reference): KDF vectors (byte-identical to the Xray set —
//!   cross-fork parity), Blake3KeyedHash vectors, structural TCP captures
//!   (timestamp injected, salt/padding captured), UDP captures.
//!
//! The two references agree byte-for-byte on the wire; the Rust codec must
//! reproduce the captured bytes exactly. Randomness is injected through the
//! crate's [`Rng`] trait: salts, session ids and padding draws replay the
//! captured values, so the re-encodings are deterministic and byte-exact.
//!
//! ChaCha UDP exception: the references draw the per-packet nonces from
//! non-invertible sources (Xray: crypto/rand; Mihomo: a Blake3KeyedHash
//! XOF over a random seed), so the chacha UDP client/server vectors are
//! verified as byte-exact seals/opens under the captured nonce (wire-layout
//! parity), while the seed→XOF mechanism itself is verified by the
//! keyed_hash vectors (session id + first two packet nonces).
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use aeris_shadowsocks2022::address::{Addr, AddrPort};
use aeris_shadowsocks2022::client::{Shadowsocks2022Client, TcpSession};
use aeris_shadowsocks2022::crypto::{AesBlock, StreamAead, UdpChaCha};
use aeris_shadowsocks2022::method::{
    CipherMethod, METHOD_CHACHA20_POLY1305, PskSet, derive_identity_subkey, derive_session_subkey,
    psk_hash,
};
use aeris_shadowsocks2022::stream::{StreamCipher, read_framed, write_framed};
use aeris_shadowsocks2022::udp::UdpSession;
use aeris_shadowsocks2022::{
    Error, ErrorKind, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_PADDING_LEN, Result, Rng,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

// ---------------------------------------------------------------------------
// Fixture schema
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct KdfVector {
    method: String,
    key_len: usize,
    psk_hex: String,
    salt_hex: String,
    session_subkey_hex: String,
    identity_subkey_hex: String,
    psk_hash_hex: String,
}

#[derive(Deserialize)]
struct PskListVector {
    name: String,
    password: String,
    #[allow(dead_code)]
    key_len: usize,
    psks_hex: Option<Vec<String>>,
    err: Option<String>,
}

#[derive(Deserialize)]
struct TcpVector {
    method: String,
    psks_hex: Vec<String>,
    target: String,
    port: u16,
    salt_hex: String,
    timestamp: u64,
    padding_len: usize,
    var_len: usize,
    eih_blocks_hex: Option<Vec<String>>,
    wire_hex: String,
    round_trip: String,
}

#[derive(Deserialize)]
struct UdpVector {
    method: String,
    psks_hex: Vec<String>,
    session_id: u64,
    packet_id: u64,
    /// Present for the chacha method only (the nonce source differs per
    /// reference; see the module docs).
    nonce_hex: Option<String>,
    timestamp: u64,
    padding_len: usize,
    target: String,
    port: u16,
    payload_hex: String,
    wire_hex: String,
    round_trip: String,
}

#[derive(Deserialize)]
struct UdpServerVector {
    method: String,
    psk_hex: String,
    client_session_id: u64,
    /// The reference server's own random session id (the front of a server
    /// packet carries it; the client adopts it on first sight).
    server_session_id: u64,
    packet_id: u64,
    timestamp: u64,
    padding_len: usize,
    target: String,
    port: u16,
    payload_hex: String,
    wire_hex: String,
    round_trip: String,
}

#[derive(Deserialize)]
struct EdgeVector {
    name: String,
    #[allow(dead_code)]
    detail: String,
    /// The reference's error message (documentation; Aeris maps failures to
    /// its own [`ErrorKind`] set, asserted in the test).
    #[allow(dead_code)]
    err: Option<String>,
    out_hex: Option<String>,
}

#[derive(Deserialize)]
struct KeyedHashVector {
    seed_hex: String,
    session_id: u64,
    nonce1_hex: String,
    nonce2_hex: String,
}

#[derive(Deserialize)]
struct XrayFixtures {
    kdf: Vec<KdfVector>,
    psk_list: Vec<PskListVector>,
    tcp: Vec<TcpVector>,
    udp_client: Vec<UdpVector>,
    udp_server: Vec<UdpServerVector>,
    edge: Vec<EdgeVector>,
}

#[derive(Deserialize)]
struct MihomoFixtures {
    kdf: Vec<KdfVector>,
    keyed_hash: Vec<KeyedHashVector>,
    tcp: Vec<TcpVector>,
    udp: Vec<UdpVector>,
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn load_xray() -> XrayFixtures {
    let text = std::fs::read_to_string(fixture_path("ss2022_vectors_xray.json"))
        .expect("xray oracle fixture must be committed");
    serde_json::from_str(&text).expect("xray oracle fixture must parse")
}

fn load_mihomo() -> MihomoFixtures {
    let text = std::fs::read_to_string(fixture_path("ss2022_vectors_mihomo.json"))
        .expect("mihomo oracle fixture must be committed");
    serde_json::from_str(&text).expect("mihomo oracle fixture must parse")
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn unhex(text: &str) -> Vec<u8> {
    assert!(
        text.len().is_multiple_of(2),
        "hex string must have an even length"
    );
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("valid hex digit"))
        .collect()
}

fn hexify(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// The fixture password for a PSK list (`:`-joined strict base64 parts).
fn password_from_hex(psks_hex: &[String]) -> String {
    psks_hex
        .iter()
        .map(|h| b64(&unhex(h)))
        .collect::<Vec<_>>()
        .join(":")
}

/// Resolve a fixture target to an address. Xray TCP vectors use named
/// targets (`ipv4`, `ipv6_loopback`, `domain`, `domain_255` — the oracle's
/// `destOf` table); every other vector carries a literal.
fn addr_from_target(target: &str) -> Addr {
    match target {
        "ipv4" => Addr::Ipv4([93, 184, 216, 34]),
        "ipv6_loopback" => Addr::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        "domain" => Addr::Domain("example.com".to_string()),
        "domain_255" => Addr::Domain("a".repeat(255)),
        other => {
            if let Ok(ip) = other.parse::<std::net::Ipv4Addr>() {
                Addr::Ipv4(ip.octets())
            } else if let Ok(ip) = other.parse::<std::net::Ipv6Addr>() {
                Addr::Ipv6(ip.octets())
            } else {
                Addr::Domain(other.to_string())
            }
        }
    }
}

/// Deterministic `Rng` replaying a fixed byte script (the oracle injection
/// point: salts, session ids and rejection draws).
struct ScriptRng {
    script: Vec<u8>,
    pos: usize,
}

impl ScriptRng {
    fn new(script: Vec<u8>) -> Self {
        Self { script, pos: 0 }
    }
}

impl Rng for ScriptRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        for byte in buf.iter_mut() {
            *byte = *self
                .script
                .get(self.pos)
                .ok_or_else(|| Error::new(ErrorKind::Io, "script rng exhausted"))?;
            self.pos += 1;
        }
        Ok(())
    }
}

/// `Rng` handing out one fixed 32-byte seed (the chacha session-construction
/// draw; see the crate's `Blake3KeyedHash` parity docs).
struct SeedRng([u8; 32]);

impl Rng for SeedRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        // Only the 32-byte seed is drawn at construction.
        assert_eq!(buf.len(), 32);
        buf.copy_from_slice(&self.0);
        Ok(())
    }
}

/// The padding draw the reference rejection sampling makes for a captured
/// padding length: `rand_below(rng, bound)` accepts the first BE u16 draw
/// below `limit = (65536 / bound) * bound`, and every captured length minus
/// one is below that limit for the crate's bounds (≤ 900), so the draw is
/// exactly `BE16(padding_len - 1)`.
fn padding_draw_script(padding_len: usize) -> Vec<u8> {
    assert!(
        (1..=MAX_PADDING_LEN).contains(&padding_len),
        "fixture padding length out of the reference range"
    );
    let mut script = Vec::with_capacity(2);
    script.extend_from_slice(&(padding_len as u16 - 1).to_be_bytes());
    script
}

// ---------------------------------------------------------------------------
// Mihomo padding-content divergence (structural verification)
//
// The two references fill the padding region differently: Xray writes zeros
// (`zeroPadding`), Mihomo advances the buffer pool and leaves whatever the
// recycled memory held (`buf.Extend` — nondeterministic pool garbage). The
// padding CONTENT is never inspected by a peer (only the length field is),
// so Aeris standardises on zeros (crate docs, documented divergence). A
// byte-exact re-encode of a Mihomo vector is therefore only possible when
// `padding_len == 0`; for `padding_len > 0` the vectors are verified
// structurally: everything outside the padding region must match byte-for-
// byte, and the padding region must carry the same length.
// ---------------------------------------------------------------------------

/// Decoded client TCP request handshake (everything outside the var chunk's
/// padding content).
struct TcpHandshake {
    type_byte: u8,
    ts: u64,
    var_len: usize,
    addr_port: AddrPort,
    pad_len: usize,
    padding_len: usize,
    padding_is_zero: bool,
    early_len: usize,
}

/// Decode a client TCP request handshake structurally. `wire` is the full
/// handshake (salt ‖ EIH ‖ fixed ‖ var); `salt` is the injected salt. The
/// fixed and var chunks ride the shared zero-started nonce counter, so a
/// single [`StreamCipher`] opens them in order.
fn decode_tcp_handshake(wire: &[u8], client: &Shadowsocks2022Client, salt: &[u8]) -> TcpHandshake {
    let key_len = client.method().key_len();
    let eih_len = (client.psk_count() - 1) * 16;
    let body = &wire[salt.len() + eih_len..];
    let session_key = derive_session_subkey(client.psk_last(), salt, key_len);
    let mut cipher = StreamCipher::new(StreamAead::new(client.method(), &session_key).unwrap());
    // Fixed chunk (nonce 0): type ‖ BE64(ts) ‖ BE16(var_len).
    let fixed = cipher.open(&body[..11 + 16]).unwrap();
    let type_byte = fixed[0];
    let ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
    let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
    // Variable chunk (nonce 1): addrport ‖ BE16(pad) ‖ padding ‖ early.
    let var = cipher.open(&body[11 + 16..11 + 16 + var_len + 16]).unwrap();
    let (addr, port, consumed) = Addr::read_from(&var).unwrap();
    let pad_len = u16::from_be_bytes([var[consumed], var[consumed + 1]]) as usize;
    let padding = &var[consumed + 2..consumed + 2 + pad_len];
    TcpHandshake {
        type_byte,
        ts,
        var_len,
        addr_port: AddrPort::new(addr, port),
        pad_len,
        padding_len: padding.len(),
        padding_is_zero: padding.iter().all(|&b| b == 0),
        early_len: var[consumed + 2 + pad_len..].len(),
    }
}

/// Decoded client UDP datagram (everything outside the padding content).
struct UdpClientPacket {
    sid: u64,
    pid: u64,
    type_byte: u8,
    ts: u64,
    pad_len: usize,
    padding_len: usize,
    padding_is_zero: bool,
    addr_port: AddrPort,
    payload: Vec<u8>,
}

/// Decode an AES client UDP datagram structurally: header block
/// (AES-ECB under `psk_first` → raw `sid ‖ pid`), optional EIH blocks, then
/// the AEAD body (key = session subkey of `psk_last` over `sid`, nonce =
/// `raw_header[4..16]`).
fn decode_udp_client(wire: &[u8], psks: &PskSet) -> UdpClientPacket {
    let method = psks.method();
    let key_len = method.key_len();
    let mut hdr_block = [0u8; 16];
    hdr_block.copy_from_slice(&wire[..16]);
    AesBlock::new(method, psks.psk_first())
        .unwrap()
        .decrypt_block(&mut hdr_block);
    let sid = u64::from_be_bytes(hdr_block[..8].try_into().unwrap());
    let pid = u64::from_be_bytes(hdr_block[8..16].try_into().unwrap());
    let eih_len = (psks.len() - 1) * 16;
    let body = &wire[16 + eih_len..];
    let session_key = derive_session_subkey(psks.psk_last(), &hdr_block[..8], key_len);
    let aead = StreamAead::new(method, &session_key).unwrap();
    let plain = aead.open(&hdr_block[4..16], body).unwrap();
    let type_byte = plain[0];
    let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    let pad_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
    let padding = &plain[11..11 + pad_len];
    let (addr, port, consumed) = Addr::read_from(&plain[11 + pad_len..]).unwrap();
    UdpClientPacket {
        sid,
        pid,
        type_byte,
        ts,
        pad_len,
        padding_len: padding.len(),
        padding_is_zero: padding.iter().all(|&b| b == 0),
        addr_port: AddrPort::new(addr, port),
        payload: plain[11 + pad_len + consumed..].to_vec(),
    }
}

// ---------------------------------------------------------------------------
// KDF vectors (both oracles — byte-identical, cross-fork parity)
// ---------------------------------------------------------------------------

#[test]
fn kdf_vectors_byte_exact() {
    let xray = load_xray();
    let mihomo = load_mihomo();

    // The two independent forks agree byte-for-byte on every KDF field.
    assert_eq!(xray.kdf.len(), mihomo.kdf.len());
    for (x, m) in xray.kdf.iter().zip(&mihomo.kdf) {
        assert_eq!(x.method, m.method);
        assert_eq!(x.psk_hex, m.psk_hex);
        assert_eq!(x.salt_hex, m.salt_hex);
        assert_eq!(x.session_subkey_hex, m.session_subkey_hex);
        assert_eq!(x.identity_subkey_hex, m.identity_subkey_hex);
        assert_eq!(x.psk_hash_hex, m.psk_hash_hex);
    }

    for (source, vectors) in [
        ("xray", xray.kdf.as_slice()),
        ("mihomo", mihomo.kdf.as_slice()),
    ] {
        for (idx, v) in vectors.iter().enumerate() {
            let ctx = format!("{source} kdf vector {idx}");
            let method = CipherMethod::from_name(&v.method).expect("standard method");
            assert_eq!(method.key_len(), v.key_len, "{ctx}: key length");
            let psk = unhex(&v.psk_hex);
            let salt = unhex(&v.salt_hex);
            assert_eq!(
                hexify(&derive_session_subkey(&psk, &salt, v.key_len)),
                v.session_subkey_hex,
                "{ctx}: session subkey"
            );
            assert_eq!(
                hexify(&derive_identity_subkey(&psk, &salt, v.key_len)),
                v.identity_subkey_hex,
                "{ctx}: identity subkey"
            );
            assert_eq!(
                hexify(&psk_hash(&psk)),
                v.psk_hash_hex,
                "{ctx}: psk hash (EIH)"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// PSK list parsing (Xray oracle, Mihomo strictness semantics)
// ---------------------------------------------------------------------------

#[test]
fn psk_list_vectors() {
    let fixtures = load_xray();
    // Every fixture vector carries 32-byte keys (AES-256 method).
    let method = CipherMethod::Aes256Gcm;
    for v in &fixtures.psk_list {
        match &v.err {
            None => {
                let set = PskSet::parse(method, &v.password)
                    .unwrap_or_else(|e| panic!("{}: {e}", v.name));
                let expected: Vec<Vec<u8>> = v
                    .psks_hex
                    .as_ref()
                    .expect("valid vector carries the parsed keys")
                    .iter()
                    .map(|h| unhex(h))
                    .collect();
                assert_eq!(set.len(), expected.len(), "{}: psk count", v.name);
                for (i, psk) in expected.iter().enumerate() {
                    assert_eq!(set.psk(i), psk.as_slice(), "{}: psk {i}", v.name);
                }
                // EIH hash indexing: psk_hashes[i] = blake3(psk[i+1])[..16].
                for i in 0..set.len().saturating_sub(1) {
                    assert_eq!(set.psk_hash(i), &psk_hash(&expected[i + 1]), "{}", v.name);
                }
            }
            Some(oracle_err) => {
                let err = PskSet::parse(method, &v.password)
                    .err()
                    .unwrap_or_else(|| panic!("{}: expected failure ({oracle_err})", v.name));
                assert_eq!(err.kind(), ErrorKind::InvalidKey, "{}", v.name);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TCP request re-encodes (byte-exact handshake reproduction)
// ---------------------------------------------------------------------------

/// Re-encode one captured TCP request and compare the handshake bytes.
/// Injection points: salt (script), padding draw (script), timestamp
/// (`now` parameter).
async fn reencode_tcp_vector(v: &TcpVector, ctx: &str) {
    assert_eq!(v.round_trip, "ok", "{ctx}: oracle round-trip");
    let client = Shadowsocks2022Client::new(&v.method, &password_from_hex(&v.psks_hex))
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
    let dest = AddrPort::new(addr_from_target(&v.target), v.port);
    // Sanity: the captured var length must equal addrport + BE16 pad field
    // + padding (the fixture's internal consistency).
    assert_eq!(
        v.var_len,
        dest.len() + 2 + v.padding_len,
        "{ctx}: var_len consistency"
    );

    let salt = unhex(&v.salt_hex);
    assert_eq!(salt.len(), client.method().key_len(), "{ctx}: salt length");
    let mut script = salt.clone();
    script.extend_from_slice(&padding_draw_script(v.padding_len));

    let (client_stream, mut server_stream) = duplex(64 * 1024);
    let session = TcpSession::connect(
        client_stream,
        &client,
        &dest,
        &mut ScriptRng::new(script),
        v.timestamp,
    )
    .await
    .unwrap_or_else(|e| panic!("{ctx}: {e}"));
    drop(session); // EOF for the reader; the handshake bytes are buffered.
    let mut wire = Vec::new();
    server_stream
        .read_to_end(&mut wire)
        .await
        .expect("read handshake");
    assert_eq!(hexify(&wire), v.wire_hex, "{ctx}: handshake bytes");

    // EIH blocks ride between the salt and the fixed chunk (multi-PSK only).
    if let Some(blocks) = &v.eih_blocks_hex {
        for (i, block) in blocks.iter().enumerate() {
            let start = salt.len() + i * 16;
            assert_eq!(
                hexify(&wire[start..start + 16]),
                *block,
                "{ctx}: EIH block {i}"
            );
        }
    }
}

#[tokio::test]
async fn xray_tcp_vectors_reencode_byte_exact() {
    let fixtures = load_xray();
    assert_eq!(fixtures.tcp.len(), 7, "xray tcp fixture size");
    for (idx, v) in fixtures.tcp.iter().enumerate() {
        reencode_tcp_vector(v, &format!("xray tcp vector {idx} ({})", v.target)).await;
    }
}

#[tokio::test]
async fn mihomo_tcp_vectors_structural_parity() {
    // Mihomo fills the TCP padding from pool garbage (nondeterministic
    // content); Aeris standardises on zeros (documented, semantically
    // irrelevant). Every Mihomo TCP vector therefore carries padding_len > 0,
    // so the vectors are verified structurally: the salt + EIH + fixed chunk
    // prefix must match byte-for-byte (same plaintext, nonce and key), and
    // the var chunk must decode to the same logical fields.
    let fixtures = load_mihomo();
    assert_eq!(fixtures.tcp.len(), 6, "mihomo tcp fixture size");
    for (idx, v) in fixtures.tcp.iter().enumerate() {
        let ctx = format!("mihomo tcp vector {idx} ({})", v.target);
        assert_eq!(v.round_trip, "ok", "{ctx}");
        let client = Shadowsocks2022Client::new(&v.method, &password_from_hex(&v.psks_hex))
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        let dest = AddrPort::new(addr_from_target(&v.target), v.port);
        assert_eq!(v.var_len, dest.len() + 2 + v.padding_len, "{ctx}: var_len");

        // Aeris re-encode (zero padding; injected salt/timestamp/padding draw).
        let salt = unhex(&v.salt_hex);
        assert_eq!(salt.len(), client.method().key_len(), "{ctx}: salt length");
        let mut script = salt.clone();
        script.extend_from_slice(&padding_draw_script(v.padding_len));
        let (client_stream, mut server_stream) = duplex(64 * 1024);
        let session = TcpSession::connect(
            client_stream,
            &client,
            &dest,
            &mut ScriptRng::new(script),
            v.timestamp,
        )
        .await
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        drop(session);
        let mut aeris_wire = Vec::new();
        server_stream.read_to_end(&mut aeris_wire).await.unwrap();
        let mihomo_wire = unhex(&v.wire_hex);

        // Prefix outside the var chunk: salt ‖ EIH blocks ‖ fixed chunk. The
        // fixed chunk is AEAD over (type, ts, var_len) — all identical — so
        // its ciphertext matches byte-for-byte.
        let eih_len = (client.psk_count() - 1) * 16;
        let prefix_len = salt.len() + eih_len + (11 + 16);
        assert!(aeris_wire.len() >= prefix_len, "{ctx}: length");
        assert_eq!(
            &aeris_wire[..prefix_len],
            &mihomo_wire[..prefix_len],
            "{ctx}: salt+EIH+fixed chunk prefix"
        );
        // EIH blocks explicitly (multi-PSK vectors).
        if let Some(blocks) = &v.eih_blocks_hex {
            for (i, block) in blocks.iter().enumerate() {
                let start = salt.len() + i * 16;
                assert_eq!(
                    hexify(&mihomo_wire[start..start + 16]),
                    *block,
                    "{ctx}: EIH block {i}"
                );
            }
        }

        // Both var chunks decode to the same logical fields; only the padding
        // CONTENT differs (Mihomo pool garbage vs Aeris zeros).
        let mihomo = decode_tcp_handshake(&mihomo_wire, &client, &salt);
        let aeris = decode_tcp_handshake(&aeris_wire, &client, &salt);
        assert_eq!(mihomo.type_byte, HEADER_TYPE_CLIENT, "{ctx}: type");
        assert_eq!(mihomo.ts, v.timestamp, "{ctx}: timestamp");
        assert_eq!(mihomo.var_len, v.var_len, "{ctx}: var_len");
        assert_eq!(mihomo.addr_port, dest, "{ctx}: mihomo addrport");
        assert_eq!(aeris.addr_port, dest, "{ctx}: aeris addrport");
        assert_eq!(mihomo.pad_len, v.padding_len, "{ctx}: mihomo pad_len");
        assert_eq!(aeris.pad_len, v.padding_len, "{ctx}: aeris pad_len");
        assert_eq!(
            mihomo.padding_len, v.padding_len,
            "{ctx}: mihomo padding span"
        );
        assert_eq!(
            aeris.padding_len, v.padding_len,
            "{ctx}: aeris padding span"
        );
        assert_eq!(mihomo.early_len, 0, "{ctx}: no early data");
        assert_eq!(aeris.early_len, 0, "{ctx}: no early data");
        assert!(aeris.padding_is_zero, "{ctx}: Aeris padding is zeros");
    }
}

// ---------------------------------------------------------------------------
// UDP client re-encodes (AES: byte-exact; chacha: structural seal)
// ---------------------------------------------------------------------------

#[test]
fn xray_udp_client_aes_vectors_reencode_byte_exact() {
    let fixtures = load_xray();
    for (idx, v) in fixtures.udp_client.iter().enumerate() {
        if v.method == METHOD_CHACHA20_POLY1305 {
            continue; // structural seal test below
        }
        let ctx = format!("xray udp_client vector {idx}");
        assert_eq!(v.round_trip, "ok", "{ctx}");
        assert_eq!(v.packet_id, 0, "{ctx}: first packet id");
        let psks = PskSet::parse(
            CipherMethod::from_name(&v.method).unwrap(),
            &password_from_hex(&v.psks_hex),
        )
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        let mut session = UdpSession::new(
            &psks,
            &mut ScriptRng::new(v.session_id.to_be_bytes().to_vec()),
        )
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert_eq!(session.session_id(), v.session_id, "{ctx}: session id");

        let payload = unhex(&v.payload_hex);
        let dest = AddrPort::new(addr_from_target(&v.target), v.port);
        // The reference pads port-53 datagrams only (1..=900-len bytes).
        let script = if v.port == 53 && payload.len() < MAX_PADDING_LEN {
            padding_draw_script(v.padding_len)
        } else {
            assert_eq!(v.padding_len, 0, "{ctx}: no padding expected");
            Vec::new()
        };
        let wire = session
            .encode(&dest, &payload, &mut ScriptRng::new(script), v.timestamp)
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert_eq!(hexify(&wire), v.wire_hex, "{ctx}: datagram bytes");
    }
}

#[test]
fn mihomo_udp_aes_vectors_parity() {
    let fixtures = load_mihomo();
    for (idx, v) in fixtures.udp.iter().enumerate() {
        if v.method == METHOD_CHACHA20_POLY1305 {
            continue; // structural seal test below
        }
        let ctx = format!("mihomo udp vector {idx}");
        assert_eq!(v.round_trip, "ok", "{ctx}");
        assert_eq!(v.packet_id, 0, "{ctx}: first packet id");
        let method = CipherMethod::from_name(&v.method).unwrap();
        let psks = PskSet::parse(method, &password_from_hex(&v.psks_hex))
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        let mut session = UdpSession::new(
            &psks,
            &mut ScriptRng::new(v.session_id.to_be_bytes().to_vec()),
        )
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert_eq!(session.session_id(), v.session_id, "{ctx}: session id");

        let payload = unhex(&v.payload_hex);
        let dest = AddrPort::new(addr_from_target(&v.target), v.port);
        let script = if v.port == 53 && payload.len() < MAX_PADDING_LEN {
            padding_draw_script(v.padding_len)
        } else {
            assert_eq!(v.padding_len, 0, "{ctx}: no padding expected");
            Vec::new()
        };
        let aeris_wire = session
            .encode(&dest, &payload, &mut ScriptRng::new(script), v.timestamp)
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        let mihomo_wire = unhex(&v.wire_hex);

        if v.padding_len == 0 {
            // No padding content to diverge on → byte-exact re-encode.
            assert_eq!(hexify(&aeris_wire), v.wire_hex, "{ctx}: datagram bytes");
            continue;
        }

        // padding_len > 0: structural verification (Mihomo padding content is
        // pool garbage; Aeris uses zeros — documented divergence).
        let header_len = 16 + (psks.len() - 1) * 16;
        assert_eq!(
            &aeris_wire[..header_len],
            &mihomo_wire[..header_len],
            "{ctx}: header block + EIH"
        );
        let mihomo = decode_udp_client(&mihomo_wire, &psks);
        let aeris = decode_udp_client(&aeris_wire, &psks);
        assert_eq!(mihomo.sid, v.session_id, "{ctx}: mihomo sid");
        assert_eq!(mihomo.pid, v.packet_id, "{ctx}: mihomo pid");
        assert_eq!(mihomo.type_byte, HEADER_TYPE_CLIENT, "{ctx}: type");
        assert_eq!(mihomo.ts, v.timestamp, "{ctx}: timestamp");
        assert_eq!(mihomo.pad_len, v.padding_len, "{ctx}: mihomo pad_len");
        assert_eq!(aeris.pad_len, v.padding_len, "{ctx}: aeris pad_len");
        assert_eq!(
            mihomo.padding_len, v.padding_len,
            "{ctx}: mihomo padding span"
        );
        assert_eq!(
            aeris.padding_len, v.padding_len,
            "{ctx}: aeris padding span"
        );
        assert_eq!(mihomo.addr_port, dest, "{ctx}: mihomo addrport");
        assert_eq!(aeris.addr_port, dest, "{ctx}: aeris addrport");
        assert_eq!(mihomo.payload, payload, "{ctx}: mihomo payload");
        assert_eq!(aeris.payload, payload, "{ctx}: aeris payload");
        assert!(aeris.padding_is_zero, "{ctx}: Aeris padding is zeros");
    }
}

/// Build the client-side chacha UDP plaintext (SIP022 §3.2):
/// `sid ‖ packet_id ‖ type ‖ ts ‖ pad ‖ padding ‖ addrport ‖ payload`.
fn chacha_client_plaintext(v: &UdpVector) -> Vec<u8> {
    let mut plain = Vec::new();
    plain.extend_from_slice(&v.session_id.to_be_bytes());
    plain.extend_from_slice(&v.packet_id.to_be_bytes());
    plain.push(HEADER_TYPE_CLIENT);
    plain.extend_from_slice(&v.timestamp.to_be_bytes());
    plain.extend_from_slice(&(v.padding_len as u16).to_be_bytes());
    plain.extend(std::iter::repeat_n(0u8, v.padding_len));
    addr_from_target(&v.target)
        .write_to(&mut plain, v.port)
        .expect("fixture address serializes");
    plain.extend_from_slice(&unhex(&v.payload_hex));
    plain
}

#[test]
fn chacha_udp_client_vectors_seal_byte_exact() {
    // The captured nonces come from non-invertible sources (Xray:
    // crypto/rand; Mihomo: Blake3KeyedHash over a random seed), so the
    // wire layout is verified as a byte-exact seal under the captured
    // nonce; the seed→XOF mechanism is covered by the keyed_hash test.
    let cases: Vec<(&str, UdpVector)> = {
        let mut cases: Vec<(&str, UdpVector)> = load_xray()
            .udp_client
            .into_iter()
            .filter(|v| v.method == METHOD_CHACHA20_POLY1305)
            .map(|v| ("xray", v))
            .collect();
        cases.extend(
            load_mihomo()
                .udp
                .into_iter()
                .filter(|v| v.method == METHOD_CHACHA20_POLY1305)
                .map(|v| ("mihomo", v)),
        );
        cases
    };
    assert_eq!(cases.len(), 2, "chacha udp client fixture size");
    for (source, v) in &cases {
        let ctx = format!("{source} chacha udp client vector");
        assert_eq!(v.round_trip, "ok", "{ctx}");
        assert_eq!(v.packet_id, 0, "{ctx}: first packet id");
        let nonce_hex = v
            .nonce_hex
            .as_ref()
            .expect("chacha vector carries the nonce");
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&unhex(nonce_hex));
        let udp = UdpChaCha::new(&unhex(&v.psks_hex[0])).unwrap();
        let sealed = udp
            .seal(&nonce, &chacha_client_plaintext(v))
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        let mut wire = Vec::with_capacity(24 + sealed.len());
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&sealed);
        assert_eq!(hexify(&wire), v.wire_hex, "{ctx}: datagram bytes");
    }
}

// ---------------------------------------------------------------------------
// UDP server decode (Xray oracle: client session id injected)
// ---------------------------------------------------------------------------

#[test]
fn xray_udp_server_aes_vectors_decode() {
    let fixtures = load_xray();
    for (idx, v) in fixtures.udp_server.iter().enumerate() {
        if v.method == METHOD_CHACHA20_POLY1305 {
            continue; // structural open test below
        }
        let ctx = format!("xray udp_server vector {idx}");
        assert_eq!(v.round_trip, "ok", "{ctx}");
        assert_eq!(v.packet_id, 0, "{ctx}: first server packet id");
        // Server packets never carry padding (Xray packet.go: pad field = 0).
        assert_eq!(v.padding_len, 0, "{ctx}: server padding");
        let psks = PskSet::parse(
            CipherMethod::from_name(&v.method).unwrap(),
            &b64(&unhex(&v.psk_hex)),
        )
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        // The session id the server echoes must be the session's own id.
        let mut session = UdpSession::new(
            &psks,
            &mut ScriptRng::new(v.client_session_id.to_be_bytes().to_vec()),
        )
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        let (dest, payload) = session
            .decode(&unhex(&v.wire_hex), v.timestamp)
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert_eq!(dest.port(), v.port, "{ctx}: port");
        assert_eq!(dest.addr(), &addr_from_target(&v.target), "{ctx}: address");
        assert_eq!(payload, unhex(&v.payload_hex), "{ctx}: payload");
    }
}

#[test]
fn xray_udp_server_chacha_vector_opens_byte_exact() {
    let fixtures = load_xray();
    let v = fixtures
        .udp_server
        .iter()
        .find(|v| v.method == METHOD_CHACHA20_POLY1305)
        .expect("chacha server vector");
    let ctx = "xray udp_server chacha vector";
    assert_eq!(v.round_trip, "ok", "{ctx}");
    let wire = unhex(&v.wire_hex);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&wire[..24]);
    let udp = UdpChaCha::new(&unhex(&v.psk_hex)).unwrap();
    // The open succeeding proves the key/nonce/layout parity byte-for-byte.
    let plain = udp
        .open(&nonce, &wire[24..])
        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
    // Server packet: sid ‖ packet_id ‖ type ‖ ts ‖ client_session ‖ pad ‖
    // padding ‖ addrport ‖ payload. The front carries the SERVER session id
    // (Xray packet.go EncodeServerPacket: hdr[0:8] = serverSessionID); the
    // echoed client session rides at plain[25..33].
    assert!(plain.len() >= 35, "{ctx}: minimum length");
    assert_eq!(
        u64::from_be_bytes(plain[..8].try_into().unwrap()),
        v.server_session_id,
        "{ctx}: server session id"
    );
    assert_eq!(
        u64::from_be_bytes(plain[8..16].try_into().unwrap()),
        v.packet_id,
        "{ctx}: packet id"
    );
    assert_eq!(plain[16], HEADER_TYPE_SERVER, "{ctx}: type byte");
    assert_eq!(
        u64::from_be_bytes(plain[17..25].try_into().unwrap()),
        v.timestamp,
        "{ctx}: timestamp"
    );
    assert_eq!(
        u64::from_be_bytes(plain[25..33].try_into().unwrap()),
        v.client_session_id,
        "{ctx}: echoed client session"
    );
    assert_eq!(
        u16::from_be_bytes([plain[33], plain[34]]),
        0,
        "{ctx}: padding"
    );
    let (addr, port, consumed) = Addr::read_from(&plain[35..]).unwrap();
    assert_eq!(port, v.port, "{ctx}: port");
    assert_eq!(&addr, &addr_from_target(&v.target), "{ctx}: address");
    assert_eq!(
        &plain[35 + consumed..],
        unhex(&v.payload_hex).as_slice(),
        "{ctx}: payload"
    );
}

// ---------------------------------------------------------------------------
// Blake3KeyedHash vectors (Mihomo chacha session-id/nonce stream)
// ---------------------------------------------------------------------------

#[test]
fn mihomo_keyed_hash_vectors() {
    let fixtures = load_mihomo();
    let psks = PskSet::parse(CipherMethod::ChaCha20Poly1305, &b64(&[0x77u8; 32])).unwrap();
    for (idx, v) in fixtures.keyed_hash.iter().enumerate() {
        let ctx = format!("mihomo keyed_hash vector {idx}");
        let seed = unhex(&v.seed_hex);
        // The reference reads the key with io.ReadFull into a 32-byte array:
        // seeds longer than 32 bytes truncate to the first 32.
        let mut seed32 = [0u8; 32];
        seed32.copy_from_slice(&seed[..32]);
        let mut session =
            UdpSession::new(&psks, &mut SeedRng(seed32)).unwrap_or_else(|e| panic!("{ctx}: {e}"));
        // Session id = the first 8 bytes of the keyed XOF stream (BE).
        assert_eq!(session.session_id(), v.session_id, "{ctx}: session id");
        // The following 24-byte reads are the per-packet nonces: the first
        // two encodes expose nonce1/nonce2 as their clear prefix (port 443 —
        // no padding draw, the encode rng stays untouched).
        let dest = AddrPort::new(Addr::Ipv4([93, 184, 216, 34]), 443);
        let p1 = session
            .encode(&dest, b"x", &mut ScriptRng::new(Vec::new()), 1_700_000_000)
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        let p2 = session
            .encode(&dest, b"y", &mut ScriptRng::new(Vec::new()), 1_700_000_001)
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert_eq!(hexify(&p1[..24]), v.nonce1_hex, "{ctx}: nonce1");
        assert_eq!(hexify(&p2[..24]), v.nonce2_hex, "{ctx}: nonce2");
    }
}

// ---------------------------------------------------------------------------
// Edge cases (Xray oracle)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn edge_stream_frames() {
    let fixtures = load_xray();
    let key = [0x42u8; 32];

    // stream_zero_length_frame: the reference rejects a zero-length chunk
    // ("invalid request"); Aeris fails closed with InvalidFrame.
    let (mut writer_stream, mut reader_stream) = duplex(1024);
    let mut writer = StreamCipher::new(StreamAead::new(CipherMethod::Aes256Gcm, &key).unwrap());
    let zero_len_frame = writer.seal(&[0u8, 0]).unwrap(); // BE16(0), nonce 0
    writer_stream.write_all(&zero_len_frame).await.unwrap();
    writer_stream.flush().await.unwrap();
    drop(writer_stream);
    let mut reader = StreamCipher::new(StreamAead::new(CipherMethod::Aes256Gcm, &key).unwrap());
    let err = read_framed(&mut reader, &mut reader_stream)
        .await
        .expect_err("zero-length chunk must be rejected");
    assert_eq!(err.kind(), ErrorKind::InvalidFrame);

    // stream_valid_frame: sanity — a framed chunk round-trips.
    let expected = fixtures
        .edge
        .iter()
        .find(|v| v.name == "stream_valid_frame")
        .and_then(|v| v.out_hex.as_ref())
        .cloned()
        .expect("valid frame fixture");
    let payload = unhex(&expected);
    let (mut writer_stream, mut reader_stream) = duplex(1024);
    let mut writer = StreamCipher::new(StreamAead::new(CipherMethod::Aes256Gcm, &key).unwrap());
    write_framed(&mut writer, &mut writer_stream, &payload)
        .await
        .unwrap();
    writer_stream.flush().await.unwrap();
    drop(writer_stream);
    let mut reader = StreamCipher::new(StreamAead::new(CipherMethod::Aes256Gcm, &key).unwrap());
    let received = read_framed(&mut reader, &mut reader_stream).await.unwrap();
    assert_eq!(received, payload);
}

#[test]
fn edge_address_and_key_cases() {
    let fixtures = load_xray();
    for v in &fixtures.edge {
        // The two stream-frame cases are covered by edge_stream_frames.
        if v.name == "stream_zero_length_frame" || v.name == "stream_valid_frame" {
            continue;
        }
        match v.name.as_str() {
            // addr_invalid_family: family byte 0x02 is not on the wire.
            "addr_invalid_family" => {
                let err = Addr::read_from(&[0x02, 0, 0, 0, 0, 0, 0]).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidAddress, "{}", v.name);
            }
            // addr_truncated_ipv4: v4 address shorter than 4 bytes.
            "addr_truncated_ipv4" => {
                let err = Addr::read_from(&[0x01, 1, 2, 3]).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::Truncated, "{}", v.name);
            }
            // tcp_domain_256_write: the reference writes a 256-char domain;
            // Aeris fails closed above the length byte (255).
            "tcp_domain_256_write" => {
                let mut out = Vec::new();
                let err = Addr::Domain("b".repeat(256))
                    .write_to(&mut out, 80)
                    .expect_err("256-char domain exceeds the length byte");
                assert_eq!(err.kind(), ErrorKind::InvalidAddress, "{}", v.name);
            }
            // chacha_multi_psk_codec: both references reject multi-key with
            // chacha20-poly1305; Aeris rejects at parse time.
            "chacha_multi_psk_codec" => {
                let psk = b64(&[0x77u8; 32]);
                let err = PskSet::parse(CipherMethod::ChaCha20Poly1305, &format!("{psk}:{psk}"))
                    .expect_err("multi-psk chacha must be rejected");
                assert_eq!(err.kind(), ErrorKind::UnsupportedConfig, "{}", v.name);
            }
            other => panic!("unknown edge vector: {other}"),
        }
    }
}
