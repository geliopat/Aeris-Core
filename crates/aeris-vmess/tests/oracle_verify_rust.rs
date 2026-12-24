//! Live verify-rust gate (PROTO-02, stage 6, P1 slice A).
//!
//! The Rust codec generates the FULL client wire (handshake + encoded body);
//! the Go oracle feeds it into the real sing-vmess v0.2.5 `Service` (the
//! Mihomo VMess backend) over `net.Pipe` and reports what the service parsed
//! plus the server's echo response. The test then decodes the response with
//! the Rust response path (`establish_response_reader` + `BodyReader`) and
//! asserts the echoed payload/addresses.
//!
//! This closes the encode-direction loop that the committed capture fixtures
//! cannot: they verify Rust DECODE against Go-written wire; this gate verifies
//! Rust ENCODE against the real Go service.
//!
//! # Gate
//!
//! Runs only when `AERIS_VMESS_ORACLE_BIN` points at the oracle executable
//! (`vmess_oracle.exe`, built from the clean-room harness; results and the
//! binary stay outside the repository — D-37). Without the env var every
//! scenario prints a SKIP notice and passes — CI stays hermetic; the replay
//! fixtures (`oracle_replay.rs`) carry the committed verification.
//!
//! # Scenarios
//!
//! tcp/udp/xudp/packetaddr × security none/legacy/gcm/chacha × gp/al,
//! multi-chunk legacy body (20000 = 15000-split), explicit XUDP global ID,
//! IPv6 packet-addr datagram.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use aeris_vmess::header::{HandshakeInputs, encode_handshake_aead, encode_handshake_legacy};
use aeris_vmess::xudp::FrameEvent;
use aeris_vmess::{
    Address, BodyWriter, COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, HandshakeMaterial, OsRng,
    RequestHeader, address, establish_response_reader, kdf, xudp,
};
use serde_json::json;

// ---------------------------------------------------------------------------
// Shared test UUID + helpers (same constants as the capture fixtures)
// ---------------------------------------------------------------------------

const VERIFY_UUID: &str = "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1";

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

fn uuid16(s: &str) -> [u8; 16] {
    let compact: String = s.chars().filter(|&c| c != '-').collect();
    assert_eq!(compact.len(), 32, "uuid string");
    let v = hex(&compact);
    assert_eq!(v.len(), 16, "16-byte field");
    v.try_into().expect("16 bytes")
}

/// The oracle's deterministic payload generator (capture.go `payloadBytes`).
fn payload_bytes(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 7 + 13) % 251) as u8).collect()
}

fn v4(o0: u8, o1: u8, o2: u8, o3: u8) -> Address {
    Address::V4([o0, o1, o2, o3])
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

// ---------------------------------------------------------------------------
// Scenario model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Tcp,
    Udp,
    Xudp,
    PacketAddr,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Tcp => "tcp",
            Mode::Udp => "udp",
            Mode::Xudp => "xudp",
            Mode::PacketAddr => "packetaddr",
        }
    }

    fn command(self) -> u8 {
        match self {
            Mode::Tcp => COMMAND_TCP,
            Mode::Udp | Mode::PacketAddr => COMMAND_UDP,
            Mode::Xudp => COMMAND_MUX,
        }
    }
}

struct Scenario {
    name: &'static str,
    mode: Mode,
    security: u8,
    alter_id: u32,
    gp: bool,
    al: bool,
    /// VMess-header destination (tcp/udp); for xudp the destination rides in
    /// the first frame; for packetaddr the header carries the magic address.
    dest_port: u16,
    dest: Address,
    /// Datagram address for xudp frames / packetaddr datagrams.
    packet_dest: Option<(u16, Address)>,
    payload_len: usize,
    global_id: [u8; 8],
    /// `expected_destination` for the oracle: what the service's handler sees
    /// as `metadata.Destination` (tcp/udp: header; xudp: first frame;
    /// packetaddr: the magic header address).
    expected_destination: &'static str,
    /// `expected_packet_dest` for the oracle (xudp/packetaddr only).
    expected_packet_dest: Option<&'static str>,
}

fn scenarios() -> [Scenario; 7] {
    [
        Scenario {
            name: "tcp-gcm-v4",
            mode: Mode::Tcp,
            security: 3,
            alter_id: 0,
            gp: false,
            al: false,
            dest_port: 443,
            dest: v4(93, 184, 216, 34),
            packet_dest: None,
            payload_len: 100,
            global_id: [0; 8],
            expected_destination: "93.184.216.34:443",
            expected_packet_dest: None,
        },
        Scenario {
            name: "tcp-none-domain",
            mode: Mode::Tcp,
            security: 5,
            alter_id: 0,
            gp: false,
            al: false,
            dest_port: 8443,
            dest: Address::domain("aeris.example").unwrap(),
            packet_dest: None,
            payload_len: 50,
            global_id: [0; 8],
            expected_destination: "aeris.example:8443",
            expected_packet_dest: None,
        },
        Scenario {
            name: "udp-chacha-v4",
            mode: Mode::Udp,
            security: 4,
            alter_id: 0,
            gp: false,
            al: false,
            dest_port: 53,
            dest: v4(93, 184, 216, 34),
            packet_dest: None,
            payload_len: 200,
            global_id: [0; 8],
            expected_destination: "93.184.216.34:53",
            expected_packet_dest: None,
        },
        // Legacy multi-chunk: 20000 bytes split by WriteChunkSize=15000.
        // The sing-vmess client keys the id-hash with AlterId^1(uuid) regardless
        // of alterId N (client.go L64); the service accepts any chain element
        // (UpdateUsers builds [AlterId^1 .. AlterId^N]).
        Scenario {
            name: "legacy-tcp-v4-alterid2-multichunk",
            mode: Mode::Tcp,
            security: 1,
            alter_id: 2,
            gp: false,
            al: false,
            dest_port: 80,
            dest: v4(93, 184, 216, 34),
            packet_dest: None,
            payload_len: 20000,
            global_id: [0; 8],
            expected_destination: "93.184.216.34:80",
            expected_packet_dest: None,
        },
        Scenario {
            name: "tcp-gcm-v4-gp-al",
            mode: Mode::Tcp,
            security: 3,
            alter_id: 0,
            gp: true,
            al: true,
            dest_port: 443,
            dest: v4(93, 184, 216, 34),
            packet_dest: None,
            payload_len: 300,
            global_id: [0; 8],
            expected_destination: "93.184.216.34:443",
            expected_packet_dest: None,
        },
        Scenario {
            name: "xudp-gcm-v4-gid-explicit",
            mode: Mode::Xudp,
            security: 3,
            alter_id: 0,
            gp: false,
            al: false,
            dest_port: 443,
            dest: v4(93, 184, 216, 34),
            packet_dest: Some((443, v4(93, 184, 216, 34))),
            payload_len: 200,
            global_id: [1, 2, 3, 4, 5, 6, 7, 8],
            // Mux metadata destination comes from the first frame (mux.go L156).
            expected_destination: "93.184.216.34:443",
            // serverMuxPacketConn.ReadFrom returns the frame address as
            // M.Socksaddr; addrString = Socksaddr.String() (JoinHostPort).
            expected_packet_dest: Some("93.184.216.34:443"),
        },
        Scenario {
            name: "packetaddr-gcm-v6",
            mode: Mode::PacketAddr,
            security: 3,
            alter_id: 0,
            gp: false,
            al: false,
            dest_port: 0, // unused: header carries the magic address
            dest: Address::V4([0; 4]),
            packet_dest: Some((53, Address::V6(expand_ipv6("2001:db8::1")))),
            payload_len: 100,
            global_id: [0; 8],
            expected_destination: "sp.packet-addr.v2fly.arpa:443",
            // handler.go packetaddr path: destString(sa) = Addr.String()+":"+port
            // (Go compressed form, no brackets).
            expected_packet_dest: Some("2001:db8::1:53"),
        },
    ]
}

// ---------------------------------------------------------------------------
// Wire construction (mirrors client.rs `establish` + per-mode body framing)
// ---------------------------------------------------------------------------

fn build_wire(sc: &Scenario) -> (String, Vec<u8>, HandshakeMaterial, u8) {
    let uuid = uuid16(VERIFY_UUID);
    let cmd_key = kdf::cmd_key(&uuid);
    // sing-vmess client semantics: the id-hash key is AlterId^1(uuid) even
    // for alterId N > 1 (client.go L64); Aeris matches the Mihomo reference.
    let alter_key = kdf::alter_id_key(&uuid);
    let command = sc.mode.command();
    let option = RequestHeader::compute_option(sc.security, command, sc.gp, sc.al);

    let mut rng = OsRng;
    let material = HandshakeMaterial::generate(&mut rng).expect("os rng");

    // Hoisted so the borrowed values outlive the match expression.
    let (magic_port, magic_dest) = address::packet_addr_magic();
    let mux_dummy = Address::V4([0, 0, 0, 0]);
    let (h_port, h_dest): (u16, &Address) = match sc.mode {
        Mode::PacketAddr => (magic_port, &magic_dest),
        // Mux header carries no address/port; the encoder skips them
        // (reference: service.go L325 reads the address only when != Mux).
        Mode::Xudp => (0, &mux_dummy),
        _ => (sc.dest_port, &sc.dest),
    };

    let inputs = HandshakeInputs {
        cmd_key: &cmd_key,
        alter_key: &alter_key,
        security: sc.security,
        command,
        port: h_port,
        address: h_dest,
        global_padding: sc.gp,
        authenticated_length: sc.al,
        unix_time: material.unix_time,
        auth_rand4: material.auth_rand4,
        conn_nonce: material.conn_nonce,
        request_key: material.request_key,
        request_nonce: material.request_nonce,
        response_header: material.response_header,
        padding: &material.padding,
    };
    let mut wire = if sc.alter_id > 0 {
        encode_handshake_legacy(&inputs).expect("legacy encode")
    } else {
        encode_handshake_aead(&inputs).expect("aead encode")
    };

    // Request direction: outer parameters equal the request pair.
    let mut writer = BodyWriter::new(
        sc.security,
        option,
        &material.request_key,
        &material.request_nonce,
        &material.request_key,
        &material.request_nonce,
    )
    .expect("body writer");

    let payload = payload_bytes(sc.payload_len);
    match sc.mode {
        Mode::Tcp | Mode::Udp => {
            writer
                .write(&payload, &mut rng, &mut wire)
                .expect("tcp/udp body");
        }
        Mode::PacketAddr => {
            // Each datagram: [atyp][addr][port][payload] (packetaddr bind conn).
            let Some((pport, paddr)) = sc.packet_dest.as_ref() else {
                panic!("{}: packet dest", sc.name);
            };
            let mut frame = Vec::new();
            address::write_packetaddr(&mut frame, *pport, paddr).expect("packetaddr frame");
            frame.extend_from_slice(&payload);
            writer
                .write(&frame, &mut rng, &mut wire)
                .expect("packetaddr body");
        }
        Mode::Xudp => {
            // First frame carries the destination (+ global ID when nonzero).
            let frame = xudp::encode_first_frame(sc.dest_port, &sc.dest, &sc.global_id, &payload)
                .expect("xudp first frame");
            writer
                .write(&frame, &mut rng, &mut wire)
                .expect("xudp body");
        }
    }
    (to_hex(&wire), payload, material, option)
}

// ---------------------------------------------------------------------------
// Oracle process plumbing
// ---------------------------------------------------------------------------

fn oracle_bin() -> Option<PathBuf> {
    std::env::var_os("AERIS_VMESS_ORACLE_BIN")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

#[derive(serde::Deserialize)]
struct VerifyOutput {
    decoded_ok: bool,
    decoded_destination: String,
    decoded_command: u8,
    decoded_payload_hex: String,
    #[serde(default)]
    packet_dest: String,
    response_hex: String,
    #[serde(default)]
    service_err: String,
    #[serde(default)]
    handler_err: String,
}

fn run_oracle(sc: &Scenario, wire_hex: &str, payload: &[u8]) -> VerifyOutput {
    let bin = oracle_bin().expect("gate checked by caller");
    let global_id_hex = if sc.mode == Mode::Xudp && sc.global_id != [0; 8] {
        to_hex(&sc.global_id)
    } else {
        String::new()
    };
    let input = json!({
        "mode": sc.mode.name(),
        "uuid": VERIFY_UUID,
        "alter_id": sc.alter_id,
        "wire_hex": wire_hex,
        "expected_destination": sc.expected_destination,
        "expected_command": sc.mode.command(),
        "expected_payload_hex": to_hex(payload),
        "global_id_hex": global_id_hex,
        "expected_packet_dest": sc.expected_packet_dest.unwrap_or(""),
    });

    let mut child = Command::new(&bin)
        .arg("verify-rust")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oracle");
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().expect("oracle stdin");
        stdin
            .write_all(input.to_string().as_bytes())
            .expect("write oracle stdin");
        stdin.flush().expect("flush oracle stdin");
    } // drop → EOF for the oracle
    let output = child.wait_with_output().expect("wait oracle");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{}: oracle exited {:?}\nstdout: {stdout}\nstderr: {}",
        sc.name,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("{}: oracle JSON: {e}\n{stdout}", sc.name))
}

// ---------------------------------------------------------------------------
// Response direction (Rust decode of the service echo)
// ---------------------------------------------------------------------------

async fn decode_echo(
    sc: &Scenario,
    material: &HandshakeMaterial,
    option: u8,
    response_hex: &str,
    payload: &[u8],
) {
    use tokio::io::AsyncReadExt;

    let resp = hex(response_hex);
    let legacy = sc.alter_id > 0;
    let mut cursor = SliceReader::new(&resp);
    let mut reader = establish_response_reader(
        &mut cursor,
        legacy,
        sc.security,
        option,
        &material.request_key,
        &material.request_nonce,
        material.response_header,
    )
    .await
    .unwrap_or_else(|e| panic!("{}: response header: {e}", sc.name));
    let mut rest = Vec::new();
    cursor
        .read_to_end(&mut rest)
        .await
        .expect("read response rest");
    let out = reader
        .feed(&rest)
        .unwrap_or_else(|e| panic!("{}: response body: {e}", sc.name));

    match sc.mode {
        Mode::Tcp => {
            let mut concat = Vec::new();
            for c in &out.chunks {
                concat.extend_from_slice(c);
            }
            assert_eq!(concat, payload, "{}: echo payload", sc.name);
        }
        Mode::Udp => {
            assert_eq!(out.chunks.len(), 1, "{}: echo datagram count", sc.name);
            assert_eq!(out.chunks[0], payload, "{}: echo payload", sc.name);
        }
        Mode::PacketAddr => {
            assert_eq!(out.chunks.len(), 1, "{}: echo datagram count", sc.name);
            let chunk = &out.chunks[0];
            let (consumed, pport, paddr) = address::read_packetaddr(chunk, 0)
                .unwrap_or_else(|e| panic!("{}: echo packetaddr unwrap: {e}", sc.name));
            let Some((ep, ea)) = sc.packet_dest.as_ref() else {
                panic!("{}: packet dest", sc.name);
            };
            assert_eq!((pport, &paddr), (*ep, ea), "{}: echo packet dest", sc.name);
            assert_eq!(
                &chunk[consumed..],
                payload,
                "{}: echo payload after unwrap",
                sc.name
            );
        }
        Mode::Xudp => {
            let mut stream = Vec::new();
            for c in &out.chunks {
                stream.extend_from_slice(c);
            }
            let (consumed, event) = xudp::decode_server_frame(&stream, 0)
                .unwrap_or_else(|e| panic!("{}: server frame: {e}", sc.name));
            assert_eq!(consumed, stream.len(), "{}: trailing bytes", sc.name);
            match event {
                FrameEvent::Datagram {
                    address,
                    payload: p,
                } => {
                    let Some((ep, ea)) = sc.packet_dest.as_ref() else {
                        panic!("{}: packet dest", sc.name);
                    };
                    let (aport, aaddr) = address.expect("frame address");
                    assert_eq!(aport, *ep, "{}: frame source port", sc.name);
                    assert_eq!(&aaddr, ea, "{}: frame source address", sc.name);
                    assert_eq!(p, payload, "{}: frame payload", sc.name);
                }
                other => panic!("{}: expected datagram, got {other:?}", sc.name),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Scenario runner
// ---------------------------------------------------------------------------

async fn run_scenario(sc: &Scenario) {
    let Some(bin) = oracle_bin() else {
        eprintln!(
            "SKIP {}: live verify-rust gate requires AERIS_VMESS_ORACLE_BIN",
            sc.name
        );
        return;
    };
    assert!(
        bin.exists(),
        "{}: AERIS_VMESS_ORACLE_BIN does not exist: {}",
        sc.name,
        bin.display()
    );

    let (wire_hex, payload, material, option) = build_wire(sc);
    let out = run_oracle(sc, &wire_hex, &payload);

    assert!(
        out.service_err.is_empty(),
        "{}: service error: {}",
        sc.name,
        out.service_err
    );
    assert!(
        out.handler_err.is_empty(),
        "{}: handler error: {}",
        sc.name,
        out.handler_err
    );
    assert!(
        out.decoded_ok,
        "{}: service did not confirm the decode: dest={} cmd={} payload={} packet_dest={}",
        sc.name,
        out.decoded_destination,
        out.decoded_command,
        out.decoded_payload_hex.len() / 2,
        out.packet_dest
    );
    assert_eq!(
        out.decoded_destination, sc.expected_destination,
        "{}: decoded destination",
        sc.name
    );
    assert_eq!(
        out.decoded_command,
        sc.mode.command(),
        "{}: decoded command",
        sc.name
    );
    assert_eq!(
        hex(&out.decoded_payload_hex),
        payload,
        "{}: decoded payload",
        sc.name
    );
    if let Some(epd) = sc.expected_packet_dest {
        assert_eq!(out.packet_dest, epd, "{}: packet destination", sc.name);
    }

    decode_echo(sc, &material, option, &out.response_hex, &payload).await;
}

// ---------------------------------------------------------------------------
// Tests (one spawn per scenario; independent processes, safe in parallel)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn verify_tcp_gcm_v4() {
    run_scenario(&scenarios()[0]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn verify_tcp_none_domain() {
    run_scenario(&scenarios()[1]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn verify_udp_chacha_v4() {
    run_scenario(&scenarios()[2]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn verify_legacy_tcp_alterid2_multichunk() {
    run_scenario(&scenarios()[3]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn verify_tcp_gcm_gp_al() {
    run_scenario(&scenarios()[4]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn verify_xudp_gcm_v4_gid_explicit() {
    run_scenario(&scenarios()[5]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn verify_packetaddr_gcm_v6() {
    run_scenario(&scenarios()[6]).await;
}
