//! End-to-end interop: VLESS-over-XHTTP(stream-one) through the REALITY
//! record layer — the owner production shape (Remnawave node: VLESS + XHTTP
//! stream-one + REALITY) driven through the full config path:
//! proxy JSON → `NodeSpec::from_proxy_json` → `connect_xhttp_reality` →
//! real Xray server (pinned baseline via `AERIS_XRAY_BIN`) → freedom →
//! local echo, byte-exact downlink.
//!
//! What this proves (fail-closed chain, no silent fallback):
//! 1. sealed ClientHello with hybrid X25519MLKEM768 + ALPN `h2` is accepted
//!    by a real Xray REALITY inbound wrapped around the XHTTP hub;
//! 2. the live HMAC certificate verifier passes (success means the peer
//!    holds the REALITY private key — the fallback trap cannot fake this);
//! 3. Chromium-fingerprinted h2 (fork SETTINGS + HEADERS priority) rides on
//!    top of the torajs-tls record layer via the `RealityStream` adapter;
//! 4. the stream-one uplink carries the VLESS request + payload, the
//!    response header + echoed payload come back on the same stream.
//!
//! Env-gated on `AERIS_XRAY_BIN` (deterministic skip in CI without Go).
//! Semantics: clean room (D-26) from Xray `splithttp/hub.go` + `reality`
//! package at the pinned baseline.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use aeris_connect::{NodeSpec, TargetSpec, connect_xhttp_reality};
use aeris_vless::decode_response_header;
use base64::Engine as _;
use torajs_crypto::x25519::SecretKey as X25519SecretKey;

const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
const SERVER_PRIVATE_KEY: [u8; 32] = [0x5d; 32];
const SHORT_ID: &str = "0123456789abcdef";
const XHTTP_PATH: &str = "/xhttp";

struct XrayServer {
    child: std::process::Child,
    #[allow(dead_code)]
    dir: PathBuf,
}

impl Drop for XrayServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aeris-xhttp-reality-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind for port selection");
    let port = listener.local_addr().expect("selected port").port();
    drop(listener);
    port
}

async fn bind_loopback(attempts: u8) -> TcpListener {
    let mut last_err = None;
    for _ in 0..attempts {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        match TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(err) => last_err = Some(err),
        }
    }
    panic!("bind loopback failed after {attempts} attempts: {last_err:?}");
}

/// Camo dest: Xray dials it before parsing the ClientHello. On each real
/// connection: read the ClientHello, echo its session id back in a static
/// TLS 1.3 flight satisfying the Xray scanner (SH version 0303 +
/// supported_versions=0304 + key_share X25519, 6-byte CCS, four 0x17
/// records sized to cover the real encrypted flight).
async fn spawn_camo_dest() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("camo port").port();
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut sock, _)) => {
                    tokio::spawn(async move {
                        let mut probe = [0u8; 2048];
                        let n = match timeout(Duration::from_secs(3), sock.read(&mut probe)).await {
                            Ok(Ok(n)) => n,
                            _ => 0,
                        };
                        if n < 44 {
                            return;
                        }
                        let Some(&sid_len) = probe.get(43) else {
                            return;
                        };
                        let sid_end = 44usize + usize::from(sid_len);
                        let Some(sid) = probe.get(44..sid_end) else {
                            return;
                        };
                        let flight = build_camo_flight(sid);
                        let _ = sock.write_all(&flight).await;
                        let _keepalive = sock;
                        std::future::pending::<()>().await;
                    });
                }
                Err(_) => return,
            }
        }
    });
    (port, handle)
}

fn build_camo_flight(session_id: &[u8]) -> Vec<u8> {
    debug_assert!(session_id.len() <= 32);
    let mut sh: Vec<u8> = Vec::new();
    sh.extend_from_slice(&[0x03, 0x03]); // legacy_version
    sh.extend_from_slice(&[0x42u8; 32]); // random
    sh.push(u8::try_from(session_id.len()).expect("session id fits u8"));
    sh.extend_from_slice(session_id);
    sh.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    sh.push(0x00); // compression null
    let mut exts: Vec<u8> = Vec::new();
    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share (0x0033): X25519 valid 32-byte entry
    let mut ks_data = vec![0x00, 0x1d, 0x00, 0x20];
    ks_data.push(0x09);
    ks_data.extend_from_slice(&[0x00u8; 31]);
    exts.extend_from_slice(&[0x00, 0x33]);
    exts.extend_from_slice(
        &u16::try_from(ks_data.len())
            .expect("fits u16")
            .to_be_bytes(),
    );
    exts.extend_from_slice(&ks_data);
    sh.extend_from_slice(&u16::try_from(exts.len()).expect("fits u16").to_be_bytes());
    sh.extend_from_slice(&exts);

    let mut flight: Vec<u8> = vec![0x02];
    let n = u32::try_from(sh.len()).expect("fits u32");
    flight.extend_from_slice(&n.to_be_bytes()[1..]);
    flight.extend_from_slice(&sh);

    let mut out: Vec<u8> = vec![0x16, 0x03, 0x03];
    out.extend_from_slice(&u16::try_from(flight.len()).expect("fits u16").to_be_bytes());
    out.extend_from_slice(&flight);
    // CCS record, exactly 6 bytes (Xray tls.go scanner).
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    // App-data records sized to cover the real encrypted flight with slack.
    let sizes = [64u16, 1024, 256, 128];
    for &size in &sizes {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&size.to_be_bytes());
        for j in 0..size {
            out.push(u8::try_from(j & 0xff).expect("masked to u8"));
        }
    }
    out
}

fn spawn_xray(
    bin: &std::path::Path,
    dir: &std::path::Path,
    port: u16,
    dest_port: u16,
    priv_b64: &str,
) -> XrayServer {
    let config_path = dir.join("config.json");
    let config = format!(
        r#"{{
  "log": {{ "loglevel": "debug" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}" }}],
      "decryption": "none"
    }},
    "streamSettings": {{
      "network": "xhttp",
      "xhttpSettings": {{
        "mode": "stream-one",
        "path": "{XHTTP_PATH}"
      }},
      "security": "reality",
      "realitySettings": {{
        "dest": "127.0.0.1:{dest_port}",
        "serverNames": ["localhost"],
        "privateKey": "{priv_b64}",
        "shortIds": ["{SHORT_ID}"],
        "maxTimeDiff": 120000
      }}
    }}
  }}],
  "outbounds": [{{
    "protocol": "freedom",
    "settings": {{
      "firewall": [{{ "action": "allow", "ip": ["127.0.0.1"] }}]
    }}
  }}]
}}"#
    );
    let mut write_ok = false;
    for write_try in 0..10 {
        if std::fs::write(&config_path, &config).is_ok() {
            write_ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(
            100 * u64::try_from(write_try + 1).unwrap_or(1),
        ));
    }
    assert!(write_ok, "write config failed after 10 attempts");
    let child = Command::new(bin)
        .args(["run", "-c"])
        .arg(&config_path)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn xray");
    XrayServer {
        child,
        dir: dir.to_path_buf(),
    }
}

async fn wait_ready(addr: SocketAddr, deadline: Instant) -> std::io::Result<()> {
    loop {
        match timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => {
                if Instant::now() < deadline {
                    continue;
                }
                return Err(e);
            }
            Err(_) => {
                if Instant::now() < deadline {
                    continue;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "xray server not ready",
                ));
            }
        }
    }
}

async fn spawn_xray_with_retry(
    bin: &std::path::Path,
    dir: &std::path::Path,
    dest_port: u16,
    priv_b64: &str,
) -> (XrayServer, u16) {
    for _ in 0..12 {
        let port = free_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut server = spawn_xray(bin, dir, port, dest_port, priv_b64);
        let ready = wait_ready(addr, Instant::now() + Duration::from_secs(3)).await;
        if let (Ok(()), Ok(None)) = (ready, server.child.try_wait()) {
            return (server, port);
        }
        let _ = server.child.kill();
        let _ = server.child.wait();
        // Backoff between attempts: gives Windows time to release the
        // port (TIME_WAIT / ephemeral reuse) before the next free_port().
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("xray failed to bind after 12 retries");
}

/// Spawn a loopback echo server (every received chunk echoed verbatim).
async fn spawn_echo() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("echo port").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn xhttp_stream_one_reality_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pub);

    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (echo_port, echo_handle) = spawn_echo().await;
    let (_server, port) = spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64).await;

    // Full config path: proxy JSON (owner shape: xhttp + reality + empty
    // client-fingerprint semantics) → NodeSpec → connect_xhttp_reality.
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "127.0.0.1",
        "port": port,
        "tls": true,
        "network": "xhttp",
        "servername": "localhost",
        "client-fingerprint": "firefox",
        "reality-opts": {
            "public-key": pub_b64,
            "short-id": SHORT_ID,
        }
    });
    let spec = NodeSpec::from_proxy_json(
        &proxy,
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        },
    )
    .expect("proxy json parses");
    assert_eq!(spec.network, aeris_connect::NodeNetwork::XHttp);

    let options = aeris_xhttp::XHttpOptions {
        mode: "".to_owned(), // auto → stream-one (reality present)
        path: XHTTP_PATH.to_owned(),
        ..Default::default()
    };

    let echo_data = b"xhttp reality stream-one ok 12345";
    let deadline = Instant::now() + Duration::from_secs(20);
    // Transient loopback retries (documented flake class: single-shot TLS
    // decrypt errors on loopback ~5–10% without retry).
    let mut downlink: Option<Vec<u8>> = None;
    let mut last_err = None;
    while downlink.is_none() && Instant::now() < deadline {
        match connect_xhttp_reality(&spec, &options, echo_data, deadline).await {
            Ok(bytes) => downlink = Some(bytes),
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
    let downlink =
        downlink.unwrap_or_else(|| panic!("connect_xhttp_reality failed: {:?}", last_err));

    if std::env::var("AERIS_INTEROP_TRACE").is_ok() {
        eprintln!("downlink hex: {:02x?}", downlink);
    }
    let (_response, offset) = decode_response_header(&downlink, 0).expect("response header");
    let trailing = &downlink[offset..offset + echo_data.len()];
    assert_eq!(
        trailing, echo_data,
        "echo mismatch: {:02x?} vs {:02x?}",
        trailing, echo_data
    );

    dest_accept.abort();
    echo_handle.abort();
}

/// Phase B interop proof: every registry family name completes the wire
/// exchange against real Xray with its profile applied (ALPN resolved from
/// the card inside the handshake). Synthetic cards (safari/ios/android) get
/// their D-26 interop proof here; captured families (chrome/edge/firefox)
/// re-verify that per-profile ALPN does not break transport.
#[tokio::test]
async fn reality_interop_fingerprint_matrix() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pub);

    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (echo_port, echo_handle) = spawn_echo().await;
    let (_server, port) = spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64).await;

    let options = aeris_xhttp::XHttpOptions {
        mode: "".to_owned(), // auto → stream-one
        path: XHTTP_PATH.to_owned(),
        ..Default::default()
    };
    let echo_data = b"fingerprint matrix ok 55500";
    let deadline = Instant::now() + Duration::from_secs(30);

    for name in [
        "chrome",
        "edge",
        "firefox",
        "safari",
        "ios",
        "android",
        // Phase C: the randomized name picks a pool card per connection —
        // the full path must survive whatever card is drawn.
        "randomized",
    ] {
        let proxy = serde_json::json!({
            "uuid": ACCOUNT_UUID,
            "server": "127.0.0.1",
            "port": port,
            "tls": true,
            "network": "xhttp",
            "servername": "localhost",
            "client-fingerprint": name,
            "reality-opts": {
                "public-key": pub_b64,
                "short-id": SHORT_ID,
            }
        });
        let spec = NodeSpec::from_proxy_json(
            &proxy,
            TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: echo_port,
            },
        )
        .expect("proxy json parses");
        let mut downlink: Option<Vec<u8>> = None;
        let mut last_err = None;
        while downlink.is_none() && Instant::now() < deadline {
            match connect_xhttp_reality(&spec, &options, echo_data, deadline).await {
                Ok(bytes) => downlink = Some(bytes),
                Err(err) => {
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }
        }
        let downlink = downlink
            .unwrap_or_else(|| panic!("fingerprint {name}: connect failed: {:?}", last_err));
        let (_response, offset) = decode_response_header(&downlink, 0).expect("response header");
        let trailing = &downlink[offset..offset + echo_data.len()];
        assert_eq!(
            trailing, echo_data,
            "fingerprint {name}: echo mismatch: {:02x?} vs {:02x?}",
            trailing, echo_data
        );
        eprintln!("fingerprint {name}: interop OK");
    }

    dest_accept.abort();
    echo_handle.abort();
}
