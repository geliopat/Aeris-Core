#![cfg(windows)]
//! A8.3 live gates: the WG tunnel bridge ([`WgTunnel`]) over a REAL
//! Wintun adapter — the deterministic loopback gates
//! (`tun_wg::tests`) prove the bridge against the test double; these
//! gates prove the same phases against the genuine device backend
//! (`WintunTunDevice`): the RX write-back rides the real driver ring,
//! and the oversize boundary is the device layer's own verdict.
//!
//! TX injection note: the real adapter's RX ring is OS-driven (frames
//! arrive from the stack), so the initiation rides the session
//! accessor directly (the bridge owns the session; `session.send` is
//! the exact call `pump_tx` makes per frame). The pump phases
//! themselves (`pump_tx`/`pump_rx`/`step`) run on the real device.
//!
//! Env gate: `AERIS_WINTUN_DLL` points at an official wintun.dll
//! (UPSTREAM-LICENSES). Adapter start additionally needs admin
//! rights; without them the start exhausts into the typed retry error
//! and the gate skips explicitly (D-35 fail-closed — never panic/hang).
//!
//! Run manually on an elevated shell:
//! `$env:AERIS_WINTUN_DLL = "C:\path\wintun.dll"; cargo test -p aeris-core --test tun_wg_live_gates -- --nocapture --test-threads=1`

use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use aeris_connect::wireguard::{WireGuardNodeSpec, WireGuardSession};
use aeris_core::tun_wg::{WG_TUNNEL_DEFAULT_MTU, WgTunnel, WgTunnelConfig};
use aeris_tun::{DeviceStartRequest, TunDevice, TunError, WintunTunDevice};
use aeris_wintun::WintunLibrary;
use aeris_wireguard::{AmneziaWGParams, WireGuardProxyConfig};
use boringtun::noise::TunnResult;

// ------------------------------------------------------------------
// Fixtures (the tun_wg unit-test mirrors: deterministic keys, raw
// boringtun server peer over loopback UDP — no obfuscation: the
// default AWG params keep the wire byte-identical)
// ------------------------------------------------------------------

/// A deterministic 32-byte key fixture (any bytes form a valid X25519
/// secret — clamping happens inside the curve code; pinned bytes keep
/// the fixture reproducible).
fn keypair_fixture(seed: u8) -> ([u8; 32], [u8; 32]) {
    let mut secret = [0u8; 32];
    for (i, byte) in secret.iter_mut().enumerate() {
        *byte = i as u8 ^ seed;
    }
    let public = boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(secret));
    (secret, public.to_bytes())
}

fn b64(bytes: &[u8; 32]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A minimal valid IPv4 packet (40 bytes — the session fixture mirror).
fn minimal_ipv4() -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 0x40;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[127, 0, 0, 1]);
    pkt[16..20].copy_from_slice(&[127, 0, 0, 1]);
    pkt
}

/// The raw boringtun server peer over loopback UDP (the tun_wg test
/// fixture mirror).
struct ServerPeer {
    tunn: boringtun::noise::Tunn,
    socket: UdpSocket,
    client_addr: SocketAddr,
}

impl ServerPeer {
    /// Answer the pending initiation (response out).
    fn answer_initiation(&mut self) {
        let mut buf = [0u8; 2048];
        let n = self.socket.recv(&mut buf).expect("server recv initiation");
        let mut resp = [0u8; 2048];
        match self.tunn.decapsulate(None, &buf[..n], &mut resp) {
            TunnResult::WriteToNetwork(w) => {
                self.socket.send_to(w, self.client_addr).unwrap();
            }
            other => panic!("server did not answer: {other:?}"),
        }
    }

    /// Receive the flushed data packet (asserting the round trip),
    /// then echo the same plaintext back as a tunnel packet.
    fn exchange_data(&mut self, expect: &[u8]) {
        let mut buf = [0u8; 2048];
        let n = self.socket.recv(&mut buf).expect("server recv data");
        let mut dec = [0u8; 2048];
        match self.tunn.decapsulate(None, &buf[..n], &mut dec) {
            TunnResult::WriteToTunnelV4(plain, _src) => {
                assert_eq!(plain, expect, "staged data round trip");
            }
            other => panic!("server saw no data: {other:?}"),
        }
        let mut enc = [0u8; 2048];
        match self.tunn.encapsulate(expect, &mut enc) {
            TunnResult::WriteToNetwork(w) => {
                self.socket.send_to(w, self.client_addr).unwrap();
            }
            other => panic!("echo not formed: {other:?}"),
        }
    }
}

/// Start a real Wintun device for the probe (explicit skip without the
/// driver/elevation — D-35). `label` keeps the adapter name unique per
/// test — `cargo test` runs same-binary tests concurrently, and the
/// process id alone collides.
fn start_device(mtu: u32, label: &str) -> Option<WintunTunDevice> {
    let path = std::env::var_os("AERIS_WINTUN_DLL")?;
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINTUN_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    let library = match WintunLibrary::load_from(&path) {
        Ok(library) => library,
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            return None;
        }
    };
    // Probe name carries the process id + the test label: no collision
    // with other runs or same-process tests.
    let name = format!("AerisWgProbe{}{label}", std::process::id());
    let request = DeviceStartRequest {
        device: name,
        occupied_names: Vec::new(),
        ring_capacity: None,
    };
    match WintunTunDevice::start(&library, &request, mtu) {
        Ok(device) => Some(device),
        Err(err) => {
            println!("device start refused ({err}) — needs elevation, skipped explicitly");
            None
        }
    }
}

/// The bridge fixture over a real device: session over loopback UDP +
/// the server peer (client keys/endpoint mirror the unit tests).
fn bridge_over_device(mtu: u32, label: &str) -> Option<(WgTunnel<WintunTunDevice>, ServerPeer)> {
    let device = start_device(mtu, label)?;
    let (client_priv, client_pub) = keypair_fixture(1);
    let (server_priv, server_pub) = keypair_fixture(2);
    let tunn = boringtun::noise::Tunn::new(
        boringtun::x25519::StaticSecret::from(server_priv),
        boringtun::x25519::PublicKey::from(client_pub),
        None,
        None,
        7,
        None,
    );
    let server_socket = UdpSocket::bind("127.0.0.1:0").expect("server bind");
    server_socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok();
    let client_socket = UdpSocket::bind("127.0.0.1:0").expect("client bind");
    let client_addr = client_socket.local_addr().expect("client addr");
    let server_addr = server_socket.local_addr().expect("server addr");
    let config = WireGuardProxyConfig::new(
        &b64(&client_priv),
        &b64(&server_pub),
        "127.0.0.1",
        9,
        &["10.0.0.0/8".to_string()],
        None,
        None,
        None,
    )
    .expect("config");
    let spec = WireGuardNodeSpec {
        config,
        amnezia: AmneziaWGParams::default(),
        dial: Default::default(),
        udp: false,
        remote_dns_resolve: false,
        dns: Vec::new(),
        refresh_server_ip_interval: None,
    };
    let session =
        WireGuardSession::with_socket(&spec, client_socket, server_addr).expect("session");
    // The bridge applies its configured read timeout at construction
    // (the caller-owned timeout policy; the default 20 ms paces the
    // pump without measurable latency).
    let tunnel = WgTunnel::new(session, device, WgTunnelConfig::default()).expect("bridge");
    Some((
        tunnel,
        ServerPeer {
            tunn,
            socket: server_socket,
            client_addr,
        },
    ))
}

// ------------------------------------------------------------------
// Gates
// ------------------------------------------------------------------

/// The full bridge data path over the REAL device: initiation out →
/// response → established → staged flush → data round trip → echo
/// written into the real driver ring.
#[test]
fn bridge_roundtrip_over_real_device() {
    let Some((mut tunnel, mut peer)) = bridge_over_device(WG_TUNNEL_DEFAULT_MTU, "-rt") else {
        return;
    };
    let base = Instant::now();
    let frame = minimal_ipv4();

    // The TX injection rides the session accessor (module doc: the
    // real RX ring is OS-driven; `session.send` is the exact call the
    // TX phase makes per frame). The pump phases run on the device.
    tunnel
        .session_mut()
        .send(&frame)
        .expect("initiation stages");
    // The TX phase still runs (the real ring is empty — an honest
    // empty drain, not a skip).
    assert!(matches!(
        tunnel.pump_tx(),
        aeris_core::tun_wg::PumpOutcome::Moved(false)
    ));

    // The server answers the initiation.
    peer.answer_initiation();

    // Response in → established → staged flush (data out).
    tunnel.step(base);
    assert!(tunnel.session_mut().established());

    // The server sees the flushed data and echoes it.
    peer.exchange_data(&frame);

    // The echo lands in the REAL driver ring.
    tunnel.step(base);
    let stats = tunnel.stats();
    assert_eq!(stats.rx_frames, 1, "echo written into the real ring");
    assert_eq!(stats.rx_bytes, 40);
    assert_eq!(stats.dropped_oversize, 0);
    assert_eq!(stats.dropped_ring_full, 0);
    assert_eq!(stats.last_error, None);
    println!("bridge roundtrip over the real device: echo written");

    tunnel.device_mut().close().expect("device close");
}

/// The oversize boundary on the REAL device layer: a 500-byte RX
/// plaintext against an MTU-300 adapter drops with the divergence-3
/// counter — the verdict comes from the genuine Wintun backend, not
/// the test double. The loop phase survives the boundary drop.
#[test]
fn bridge_oversize_boundary_over_real_device() {
    // The device-layer MTU bound (the unit tests pin 300 as well —
    // any value below the server packet exercises the boundary).
    let Some((mut tunnel, mut peer)) = bridge_over_device(300, "-os") else {
        return;
    };
    let base = Instant::now();
    let frame = minimal_ipv4();

    tunnel
        .session_mut()
        .send(&frame)
        .expect("initiation stages");
    peer.answer_initiation();
    tunnel.step(base); // established + the staged flush

    // The server processes the flushed data FIRST — the fork quirk the
    // unit oversize test documents (the responder stores the initiation
    // session without aligning `current`; processing the data aligns
    // the slot). Then it sends an over-MTU packet instead of the echo.
    let mut buf = [0u8; 2048];
    let n = peer.socket.recv(&mut buf).expect("server recv data");
    let mut dec = [0u8; 2048];
    match peer.tunn.decapsulate(None, &buf[..n], &mut dec) {
        TunnResult::WriteToTunnelV4(plain, _src) => {
            assert_eq!(plain, frame.as_slice());
        }
        other => panic!("server saw no data: {other:?}"),
    }
    let mut big = vec![0u8; 500];
    big[0] = 0x45;
    big[2..4].copy_from_slice(&500u16.to_be_bytes());
    big[8] = 64;
    big[9] = 17;
    big[12..16].copy_from_slice(&[127, 0, 0, 1]);
    big[16..20].copy_from_slice(&[127, 0, 0, 1]);
    let mut enc = [0u8; 2048];
    match peer.tunn.encapsulate(&big, &mut enc) {
        TunnResult::WriteToNetwork(w) => {
            peer.socket.send_to(w, peer.client_addr).unwrap();
        }
        other => panic!("big packet not formed: {other:?}"),
    }

    // The real device layer refuses the over-MTU write; the bridge
    // counts it (divergence 3) and the phase survives.
    tunnel.step(base);
    let stats = tunnel.stats();
    assert_eq!(stats.dropped_oversize, 1);
    assert_eq!(stats.rx_frames, 0);
    assert_eq!(stats.recv_errors, 0);
    assert_eq!(stats.last_error, None);
    println!("oversize boundary verdict from the real device layer");

    // The typed refusal shape the bridge mapped (the device contract).
    let refusal = tunnel.device_mut().write_frame(&big);
    assert!(matches!(
        refusal,
        Err(TunError::FrameTooLarge {
            size: 500,
            mtu: 300
        })
    ));

    tunnel.device_mut().close().expect("device close");
}
