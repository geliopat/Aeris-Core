//! Oracle fixture replay tests (PROTO-02, P1 slice D: Hysteria2).
//!
//! Committed byte-vector fixtures from two independent Go oracles
//! (clean room, D-26/D-29/D-48):
//!
//! * `fixtures/hysteria2_vectors_xray.json` — Xray-core `cb0b20e`
//!   (`proxy/hysteria`, protocol "hysteria" + version 2 — D-48 secondary
//!   oracle): TCP request/response captures (padding drawn randomly by the
//!   reference, captured off the wire), UDP encode/decode vectors, UDP
//!   fragmentation (`FragUDPMessage`) and defragmentation (`Defragger.Feed`)
//!   vectors, edge cases with per-fork verdicts.
//! * `fixtures/hysteria2_vectors_mihomo.json` — sing-quic
//!   `v0.0.0-20260904234848-1c242664697a` (`hysteria2/internal/protocol`,
//!   D-48 primary Mihomo-fork oracle): the same schema minus
//!   fragmentation/defrag (those functions are unexported there; parity is
//!   evidenced by the static byte-level comparison against `frag.rs` and the
//!   live interop probe against the official server).
//!
//! The two references agree byte-for-byte on every shared UDP vector (Xray's
//! `Serialize` quirk — SessionID left unwritten — is compensated by
//! pre-filling the canonical bytes in the oracle); the cross-fork parity test
//! below enforces that in-process. TCP padding differs per fork-run (random
//! draw): vectors record `pad_len`/`pad_hex`/`pad_range`, and the Rust
//! re-encoding with the captured padding reproduces the wire exactly.
//!
//! Known fork divergences (documented in the fixture `meta.notes`, asserted
//! by the parity test): Xray omits the 0x401 frame type in TCP requests (the
//! dispatcher prepends it); sing-quic includes it. `udp_no_data_after_addr`:
//! sing-quic accepts empty data, Xray/Aeris reject (invalid_frame).
//! `udp_truncated_addr`: sing-quic panics (slice bounds), Xray errors, Aeris
//! fails closed (truncated).
#![forbid(unsafe_code)]

use std::path::PathBuf;

use aeris_hysteria2::frag;
use aeris_hysteria2::frame::{
    UdpMessage, decode_tcp_request, decode_tcp_response, decode_udp_message, encode_tcp_request,
    encode_tcp_response, encode_udp_message,
};
use serde::Deserialize;

// ---------------------------------------------------------------------------
// Fixture schema (shared by both oracles; see generator headers)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Meta {
    oracle: String,
    baseline: String,
    #[serde(default)]
    notes: Vec<String>,
}

impl Meta {
    fn describe(&self) -> String {
        format!(
            "{} @ {} ({} notes)",
            self.oracle,
            self.baseline,
            self.notes.len()
        )
    }
}

#[derive(Deserialize)]
struct TcpRequestVec {
    name: String,
    addr: String,
    wire_hex: String,
    includes_frame_type: bool,
    pad_len: usize,
    pad_hex: String,
    pad_range: [usize; 2], // half-open [Min, Max)
}

#[derive(Deserialize)]
struct TcpResponseVec {
    name: String,
    ok: bool,
    msg: String,
    wire_hex: String,
    pad_len: usize,
    pad_hex: String,
    pad_range: [usize; 2],
}

#[derive(Deserialize)]
struct UdpEncodeVec {
    name: String,
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: String,
    data_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct UdpDecodeVec {
    name: String,
    wire_hex: String,
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: String,
    data_hex: String,
}

#[derive(Deserialize)]
struct UdpFragmentVec {
    name: String,
    session_id: u32,
    packet_id: u16,
    addr: String,
    data_hex: String,
    max_size: usize,
    frag_count: usize, // 0 = reference returned nil (impossible)
    #[serde(default)]
    frag_wire_hex: Vec<String>,
}

#[derive(Deserialize)]
struct DefragVec {
    name: String,
    feed_wire_hex: Vec<String>,
    expect_assembled: bool,
    #[serde(default)]
    assembled_data_hex: Option<String>,
    #[serde(default)]
    assembled_addr: Option<String>,
}

#[derive(Deserialize)]
struct EdgeVec {
    name: String,
    op: String,
    input_hex: String,
    /// Reference verdict (free text; cosmetic differences between forks are
    /// normalized before comparison — see `norm_ref`).
    ref_result: String,
    aeris_kind: String,
}

#[derive(Deserialize)]
struct Fixtures {
    meta: Meta,
    tcp_request: Vec<TcpRequestVec>,
    tcp_response: Vec<TcpResponseVec>,
    udp_encode: Vec<UdpEncodeVec>,
    udp_decode: Vec<UdpDecodeVec>,
    #[serde(default)]
    udp_fragment: Option<Vec<UdpFragmentVec>>,
    #[serde(default)]
    defrag: Option<Vec<DefragVec>>,
    edge: Vec<EdgeVec>,
}

fn load(which: &str) -> Fixtures {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(format!("hysteria2_vectors_{which}.json"));
    let raw =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn hex_decode(hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex digit") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex digit") as u8;
        out.push(hi << 4 | lo);
        i += 2;
    }
    out
}

fn by_name<'a, T>(
    vecs: &'a [T],
    get: impl Fn(&'a T) -> &str,
) -> std::collections::HashMap<&'a str, &'a T> {
    vecs.iter().map(|v| (get(v), v)).collect()
}

// ---------------------------------------------------------------------------
// Fixture sanity
// ---------------------------------------------------------------------------

#[test]
fn fixture_sizes() {
    let x = load("xray");
    assert_eq!(x.tcp_request.len(), 6);
    assert_eq!(x.tcp_response.len(), 5);
    assert_eq!(x.udp_encode.len(), 8);
    assert_eq!(x.udp_decode.len(), 9);
    assert_eq!(x.udp_fragment.as_ref().map(Vec::len), Some(6));
    assert_eq!(x.defrag.as_ref().map(Vec::len), Some(8));
    assert_eq!(x.edge.len(), 13);
    assert!(x.meta.baseline.contains("cb0b20e"), "xray baseline");
    assert!(
        x.meta.oracle.contains("xray-core"),
        "xray oracle: {}",
        x.meta.describe()
    );
    assert!(
        !x.meta.notes.is_empty(),
        "xray fixture must document divergences"
    );

    let m = load("mihomo");
    assert_eq!(m.tcp_request.len(), 6);
    assert_eq!(m.tcp_response.len(), 5);
    assert_eq!(m.udp_encode.len(), 8);
    assert_eq!(m.udp_decode.len(), 9);
    assert!(
        m.udp_fragment.is_none(),
        "sing-quic frag funcs are unexported"
    );
    assert!(m.defrag.is_none());
    assert_eq!(m.edge.len(), 13);
    assert!(m.meta.baseline.contains("1c24266"), "mihomo baseline");
    assert!(
        m.meta.oracle.contains("sing-quic"),
        "mihomo oracle: {}",
        m.meta.describe()
    );
    assert!(
        !m.meta.notes.is_empty(),
        "mihomo fixture must document divergences"
    );
}

// ---------------------------------------------------------------------------
// TCP request replay
// ---------------------------------------------------------------------------

/// Replay one TCP request vector: decode (frame type consumed by the
/// dispatcher before `decode_tcp_request`), then re-encode with the captured
/// padding and compare against the reference wire byte-for-byte.
fn replay_tcp_request(f: &Fixtures) {
    for v in &f.tcp_request {
        let wire = hex_decode(&v.wire_hex);
        // Padding sanity: captured pad sits at the wire tail, length in range.
        assert!(
            v.pad_range[0] <= v.pad_len && v.pad_len < v.pad_range[1],
            "{}: pad_len {} outside [{},{})",
            v.name,
            v.pad_len,
            v.pad_range[0],
            v.pad_range[1]
        );
        assert_eq!(
            hex_decode(&v.pad_hex).len(),
            v.pad_len,
            "{}: pad_hex length",
            v.name
        );

        // Frame type handling: sing-quic includes 0x401 in the wire, Xray
        // omits it (the stream dispatcher prepends it). Aeris decode assumes
        // the frame type was consumed already.
        let body = if v.includes_frame_type {
            assert!(
                wire.starts_with(&[0x44, 0x01]),
                "{}: expected 0x401 varint prefix",
                v.name
            );
            &wire[2..]
        } else {
            &wire[..]
        };

        let (addr, consumed) =
            decode_tcp_request(body).unwrap_or_else(|e| panic!("{}: decode: {}", v.name, e));
        assert_eq!(addr, v.addr, "{}: addr", v.name);
        assert_eq!(consumed, body.len(), "{}: consumed", v.name);

        // Re-encode with captured padding: Aeris always writes the frame
        // type, so compare against the full reference wire.
        let pad = hex_decode(&v.pad_hex);
        let reencoded = encode_tcp_request(&v.addr, &pad)
            .unwrap_or_else(|e| panic!("{}: encode: {}", v.name, e));
        let expected_full = if v.includes_frame_type {
            wire.clone()
        } else {
            [&[0x44, 0x01][..], &wire[..]].concat()
        };
        assert_eq!(reencoded, expected_full, "{}: re-encode", v.name);
    }
}

#[test]
fn tcp_request_replay_xray() {
    replay_tcp_request(&load("xray"));
}

#[test]
fn tcp_request_replay_mihomo() {
    replay_tcp_request(&load("mihomo"));
}

// ---------------------------------------------------------------------------
// TCP response replay
// ---------------------------------------------------------------------------

fn replay_tcp_response(f: &Fixtures) {
    for v in &f.tcp_response {
        let wire = hex_decode(&v.wire_hex);
        assert!(
            v.pad_range[0] <= v.pad_len && v.pad_len < v.pad_range[1],
            "{}: pad_len {} outside [{},{})",
            v.name,
            v.pad_len,
            v.pad_range[0],
            v.pad_range[1]
        );

        let (ok, msg, consumed) =
            decode_tcp_response(&wire).unwrap_or_else(|e| panic!("{}: decode: {}", v.name, e));
        assert_eq!(ok, v.ok, "{}: ok", v.name);
        assert_eq!(msg, v.msg, "{}: msg", v.name);
        assert_eq!(consumed, wire.len(), "{}: consumed", v.name);

        let pad = hex_decode(&v.pad_hex);
        let reencoded = encode_tcp_response(v.ok, &v.msg, &pad)
            .unwrap_or_else(|e| panic!("{}: encode: {}", v.name, e));
        assert_eq!(reencoded, wire, "{}: re-encode", v.name);
    }
}

#[test]
fn tcp_response_replay_xray() {
    replay_tcp_response(&load("xray"));
}

#[test]
fn tcp_response_replay_mihomo() {
    replay_tcp_response(&load("mihomo"));
}

// ---------------------------------------------------------------------------
// UDP encode/decode replay
// ---------------------------------------------------------------------------

fn replay_udp_encode(f: &Fixtures) {
    for v in &f.udp_encode {
        let msg = UdpMessage {
            session_id: v.session_id,
            packet_id: v.packet_id,
            frag_id: v.frag_id,
            frag_count: v.frag_count,
            addr: v.addr.clone(),
            data: hex_decode(&v.data_hex),
        };
        let wire = encode_udp_message(&msg).unwrap_or_else(|e| panic!("{}: encode: {}", v.name, e));
        assert_eq!(wire, hex_decode(&v.wire_hex), "{}: wire", v.name);
    }
}

fn replay_udp_decode(f: &Fixtures) {
    for v in &f.udp_decode {
        let m = decode_udp_message(&hex_decode(&v.wire_hex))
            .unwrap_or_else(|e| panic!("{}: decode: {}", v.name, e));
        assert_eq!(m.session_id, v.session_id, "{}: session_id", v.name);
        assert_eq!(m.packet_id, v.packet_id, "{}: packet_id", v.name);
        assert_eq!(m.frag_id, v.frag_id, "{}: frag_id", v.name);
        assert_eq!(m.frag_count, v.frag_count, "{}: frag_count", v.name);
        assert_eq!(m.addr, v.addr, "{}: addr", v.name);
        assert_eq!(m.data, hex_decode(&v.data_hex), "{}: data", v.name);
    }
}

#[test]
fn udp_encode_replay_xray() {
    replay_udp_encode(&load("xray"));
}

#[test]
fn udp_encode_replay_mihomo() {
    replay_udp_encode(&load("mihomo"));
}

#[test]
fn udp_decode_replay_xray() {
    replay_udp_decode(&load("xray"));
}

#[test]
fn udp_decode_replay_mihomo() {
    replay_udp_decode(&load("mihomo"));
}

// ---------------------------------------------------------------------------
// UDP fragmentation / defragmentation replay (Xray oracle only)
// ---------------------------------------------------------------------------

#[test]
fn udp_fragment_replay_xray() {
    let f = load("xray");
    let frags = f
        .udp_fragment
        .as_ref()
        .expect("xray fixture has frag section");
    for v in frags {
        let msg = UdpMessage {
            session_id: v.session_id,
            packet_id: v.packet_id,
            frag_id: 0,
            frag_count: 1,
            addr: v.addr.clone(),
            data: hex_decode(&v.data_hex),
        };
        let out = frag::fragment(&msg, v.max_size);
        if v.frag_count == 0 {
            assert!(out.is_none(), "{}: expected None (impossible)", v.name);
            continue;
        }
        let out = out.unwrap_or_else(|| panic!("{}: expected fragments", v.name));
        assert_eq!(out.len(), v.frag_count, "{}: fragment count", v.name);
        let mut reassembled = Vec::new();
        for (i, frag) in out.iter().enumerate() {
            assert_eq!(frag.frag_id, i as u8, "{}: frag_id", v.name);
            assert_eq!(
                frag.frag_count, v.frag_count as u8,
                "{}: frag_count field",
                v.name
            );
            let wire = encode_udp_message(frag).unwrap();
            assert!(
                wire.len() <= v.max_size,
                "{}: fragment {i} wire {} > max {}",
                v.name,
                wire.len(),
                v.max_size
            );
            assert_eq!(
                hex::encode_lower(&wire),
                v.frag_wire_hex[i],
                "{}: fragment {i} wire",
                v.name
            );
            reassembled.extend_from_slice(&frag.data);
        }
        assert_eq!(reassembled, msg.data, "{}: reassembly", v.name);
    }
}

#[test]
fn defrag_replay_xray() {
    let f = load("xray");
    let cases = f.defrag.as_ref().expect("xray fixture has defrag section");
    for v in cases {
        let mut df = frag::Defragger::new();
        let mut assembled: Vec<Option<UdpMessage>> = Vec::new();
        for (i, w) in v.feed_wire_hex.iter().enumerate() {
            let m = decode_udp_message(&hex_decode(w))
                .unwrap_or_else(|e| panic!("{}: feed {i} parse: {}", v.name, e));
            assembled.push(df.feed(&m));
        }
        let hits = assembled.iter().filter(|o| o.is_some()).count();
        if v.expect_assembled {
            assert_eq!(hits, 1, "{}: expected exactly one assembly", v.name);
            let out = assembled.iter().flatten().next().expect("assembly present");
            assert_eq!(
                hex::encode_lower(&out.data),
                v.assembled_data_hex.as_deref().expect("assembled data"),
                "{}: assembled data",
                v.name
            );
            assert_eq!(
                out.addr,
                v.assembled_addr.as_deref().expect("assembled addr"),
                "{}: assembled addr",
                v.name
            );
            assert_eq!(out.frag_id, 0, "{}: assembled frag_id", v.name);
            assert_eq!(out.frag_count, 1, "{}: assembled frag_count", v.name);
        } else {
            assert_eq!(hits, 0, "{}: expected no assembly", v.name);
        }
    }
}

// ---------------------------------------------------------------------------
// Edge cases: Aeris verdict per recorded expectation
// ---------------------------------------------------------------------------

fn replay_edge(f: &Fixtures) {
    for v in &f.edge {
        let input = hex_decode(&v.input_hex);
        let result = match v.op.as_str() {
            "udp_parse" => decode_udp_message(&input).err(),
            "tcp_request_read" => decode_tcp_request(&input).err(),
            "tcp_response_read" => decode_tcp_response(&input).err(),
            other => panic!("{}: unknown op {other}", v.name),
        };
        let err = result.unwrap_or_else(|| {
            panic!(
                "{}: Aeris accepted malformed input (expected {})",
                v.name, v.aeris_kind
            )
        });
        assert_eq!(
            err.kind().as_str(),
            v.aeris_kind,
            "{}: expected kind {} got {} ({})",
            v.name,
            v.aeris_kind,
            err.kind().as_str(),
            err
        );
    }
}

#[test]
fn edge_replay_xray() {
    replay_edge(&load("xray"));
}

#[test]
fn edge_replay_mihomo() {
    replay_edge(&load("mihomo"));
}

// ---------------------------------------------------------------------------
// Cross-fork parity (enforced in-process; generators also cross-checked
// offline — see hy2_cross_compare.py in the stand harness, D-37)
// ---------------------------------------------------------------------------

mod hex {
    /// Lowercase hex for assertion messages (test-only).
    pub fn encode_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(char::from_digit(u32::from(b >> 4), 16).unwrap());
            s.push(char::from_digit(u32::from(b & 0xf), 16).unwrap());
        }
        s
    }
}

#[test]
fn cross_fork_parity() {
    let x = load("xray");
    let m = load("mihomo");

    // --- udp_encode: byte-identical wires per name ---
    let (xe, me) = (
        by_name(&x.udp_encode, |v| &v.name),
        by_name(&m.udp_encode, |v| &v.name),
    );
    assert_eq!(xe.len(), me.len(), "udp_encode name sets");
    for (name, a) in &xe {
        let b = me.get(*name).unwrap_or_else(|| panic!("udp_encode/{name}"));
        assert_eq!(a.wire_hex, b.wire_hex, "udp_encode/{name}: wire");
        assert_eq!(a.session_id, b.session_id, "udp_encode/{name}: session_id");
        assert_eq!(a.packet_id, b.packet_id, "udp_encode/{name}: packet_id");
        assert_eq!(a.frag_id, b.frag_id, "udp_encode/{name}: frag_id");
        assert_eq!(a.frag_count, b.frag_count, "udp_encode/{name}: frag_count");
        assert_eq!(a.addr, b.addr, "udp_encode/{name}: addr");
        assert_eq!(a.data_hex, b.data_hex, "udp_encode/{name}: data");
    }

    // --- udp_decode: byte-identical wires + fields ---
    let (xd, md) = (
        by_name(&x.udp_decode, |v| &v.name),
        by_name(&m.udp_decode, |v| &v.name),
    );
    assert_eq!(xd.len(), md.len(), "udp_decode name sets");
    for (name, a) in &xd {
        let b = md.get(*name).unwrap_or_else(|| panic!("udp_decode/{name}"));
        assert_eq!(a.wire_hex, b.wire_hex, "udp_decode/{name}: wire");
        assert_eq!(a.session_id, b.session_id, "udp_decode/{name}: session_id");
        assert_eq!(a.packet_id, b.packet_id, "udp_decode/{name}: packet_id");
        assert_eq!(a.frag_id, b.frag_id, "udp_decode/{name}: frag_id");
        assert_eq!(a.frag_count, b.frag_count, "udp_decode/{name}: frag_count");
        assert_eq!(a.addr, b.addr, "udp_decode/{name}: addr");
        assert_eq!(a.data_hex, b.data_hex, "udp_decode/{name}: data");
    }

    // --- tcp_request: structural parity (padding random per fork-run) ---
    let (xr, mr) = (
        by_name(&x.tcp_request, |v| &v.name),
        by_name(&m.tcp_request, |v| &v.name),
    );
    assert_eq!(xr.len(), mr.len(), "tcp_request name sets");
    for (name, a) in &xr {
        let b = mr
            .get(*name)
            .unwrap_or_else(|| panic!("tcp_request/{name}"));
        assert_eq!(a.addr, b.addr, "tcp_request/{name}: addr");
        assert!(
            !a.includes_frame_type,
            "tcp_request/{name}: xray omits frame type"
        );
        assert!(
            b.includes_frame_type,
            "tcp_request/{name}: mihomo includes frame type"
        );
        assert!(
            b.wire_hex.starts_with("4401"),
            "tcp_request/{name}: frame type prefix"
        );
    }

    // --- tcp_response: structural parity ---
    let (xs, ms) = (
        by_name(&x.tcp_response, |v| &v.name),
        by_name(&m.tcp_response, |v| &v.name),
    );
    assert_eq!(xs.len(), ms.len(), "tcp_response name sets");
    for (name, a) in &xs {
        let b = ms
            .get(*name)
            .unwrap_or_else(|| panic!("tcp_response/{name}"));
        assert_eq!(a.ok, b.ok, "tcp_response/{name}: ok");
        assert_eq!(a.msg, b.msg, "tcp_response/{name}: msg");
        // sing-quic quirk: response padding content never written -> zeros.
        assert!(
            hex_decode(&b.pad_hex).iter().all(|&z| z == 0),
            "tcp_response/{name}: mihomo pad must be zeros"
        );
    }

    // --- edge: shared inputs + Aeris expectations; ref verdicts may differ ---
    let (xei, mei) = (by_name(&x.edge, |v| &v.name), by_name(&m.edge, |v| &v.name));
    assert_eq!(xei.len(), mei.len(), "edge name sets");
    let mut fork_diff = Vec::new();
    for (name, a) in &xei {
        let b = mei.get(*name).unwrap_or_else(|| panic!("edge/{name}"));
        assert_eq!(a.op, b.op, "edge/{name}: op");
        assert_eq!(a.input_hex, b.input_hex, "edge/{name}: input");
        assert_eq!(a.aeris_kind, b.aeris_kind, "edge/{name}: aeris_kind");
        if norm_ref(&a.ref_result) != norm_ref(&b.ref_result) {
            fork_diff.push((*name).to_string());
        }
    }
    // Documented divergences (fixture meta.notes) — exactly these two:
    // sing-quic accepts empty data after addr (Xray/Aeris reject) and panics
    // on a truncated address slice (Xray errors, Aeris fails closed).
    fork_diff.sort();
    assert_eq!(
        fork_diff,
        vec!["udp_no_data_after_addr", "udp_truncated_addr"],
        "unexpected fork-diff set"
    );
}

/// Normalize a reference verdict so cosmetic text differences between the
/// forks do not register as divergences: Xray prefixes errors with the
/// package name (`proxy/hysteria: `), and metacubex quicvarint reports plain
/// `EOF` where apernet reports `io.ErrUnexpectedEOF`. Semantic verdicts
/// (ok/err class, panic) must still match.
fn norm_ref(s: &str) -> String {
    let s = s
        .strip_prefix("err: proxy/hysteria: ")
        .map_or_else(|| s.to_string(), |rest| format!("err: {rest}"));
    if s == "err: EOF" {
        return "err: unexpected EOF".to_string();
    }
    s
}
