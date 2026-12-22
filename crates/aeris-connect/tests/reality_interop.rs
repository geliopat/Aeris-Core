//! End-to-end interop: FULL config→connect path over VLESS+REALITY against a
//! real Xray server (PROTO-01, stage 5, «REALITY-срез в aeris-connect»).
//!
//! Provenance: server binary built from the pinned Xray baseline
//! (`upstream/sources.json`) by `tools/run-xray-interop.ps1`. Semantics from
//! Xray `reality.go` `UClient` (clean room, D-26).
//!
//! Flow under test: Mihomo-style proxy JSON (with `reality-opts`) →
//! `NodeSpec::from_proxy_json` → `connect_reality` (resolve → TCP →
//! `aeris_reality::reality_exchange` with the LIVE HMAC verifier → VLESS
//! request → freedom outbound → echo → decrypt → response header decode).
//!
//! Env-gated on `AERIS_XRAY_BIN` (deterministic skip in CI, no Go toolchain).
//! Spawn helpers mirror `aeris-reality/tests/xray_reality_server.rs` (test
//! duplication is an accepted precedent per stage-5 convention).

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{NodeSpec, TargetSpec, connect_reality};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use torajs_crypto::x25519::SecretKey as X25519SecretKey;

const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
/// Fixed test server key vector (any 32 bytes are valid; RFC 7748 clamps).
const SERVER_PRIVATE_KEY: [u8; 32] = [0x5d; 32];
const SHORT_ID_HEX: &str = "0123456789abcdef";

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-connect-reality-interop-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct XrayServer {
    child: Child,
    dir: PathBuf,
}

impl Drop for XrayServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Static TLS 1.3 camouflage flight satisfying Xray's dest scan
/// (`tls.go:330-381`): SH (version 0303, suite 0x1301, key_share X25519),
/// CCS exactly 6 bytes, four 0x17 records sized to cover Xray's encrypted
/// flight (negative padding guard `conn.go:551-582`). Byte layout mirrors
/// `aeris-reality/tests/xray_reality_server.rs::build_camo_flight`.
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
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions
    let mut ks_data = vec![0x00, 0x1d, 0x00, 0x20]; // key_share X25519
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
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); // CCS
    for &size in &[64u16, 1024, 256, 128] {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&size.to_be_bytes());
        for j in 0..size {
            out.push(u8::try_from(j & 0xff).expect("masked to u8"));
        }
    }
    out
}

async fn spawn_camo_dest() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("camo listener addr").port();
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
                        // ClientHello record layout: sid_len at offset 43.
                        if n < 44 {
                            return;
                        }
                        let Some(&sid_len) = probe.get(43) else {
                            return;
                        };
                        let Some(sid_end) = 44usize.checked_add(usize::from(sid_len)) else {
                            return;
                        };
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

/// Bind a loopback listener, retrying on address collision. Tests run in
/// parallel and `free_port()` drops its probe before a sibling test can
/// claim the same port, so a plain bind can fail spuriously.
async fn bind_loopback(attempts: u8) -> tokio::net::TcpListener {
    let mut last_err = None;
    for _ in 0..attempts {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(err) => last_err = Some(err),
        }
    }
    panic!("bind loopback failed after {attempts} attempts: {last_err:?}");
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind for port selection");
    let port = listener.local_addr().expect("selected port").port();
    drop(listener);
    port
}

/// Writes the Xray config and spawns the server. `maxTimeDiff` is in
/// MILLISECONDS (xray reality config). SNI `localhost` matches serverNames;
/// server address stays an IPv4 literal to dodge local ::1 restrictions.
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
      "network": "raw",
      "security": "reality",
      "realitySettings": {{
        "show": true,
        "dest": "127.0.0.1:{dest_port}",
        "serverNames": ["localhost"],
        "privateKey": "{priv_b64}",
        "shortIds": ["{SHORT_ID_HEX}"],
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
    // Transient fs errors (AV scan / handle contention) must not flake the
    // suite: retry with backoff before giving up.
    let mut write_ok = false;
    for write_try in 0..10 {
        if std::fs::write(&config_path, &config).is_ok() {
            write_ok = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(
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

async fn wait_ready(addr: SocketAddr, deadline: std::time::Instant) -> std::io::Result<()> {
    loop {
        match timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) if std::time::Instant::now() < deadline => continue,
            Ok(Err(e)) => return Err(e),
            Err(_) if std::time::Instant::now() < deadline => continue,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "xray server not ready",
                ));
            }
        }
    }
}

/// Spawn Xray with retry: a sibling test process can claim the chosen
/// `free_port()` between probe and bind (xray exits with "Only one usage of
/// each socket address"); retry on fresh ports until the process stays up
/// and answers connects.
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
        let ready = wait_ready(addr, std::time::Instant::now() + Duration::from_secs(3)).await;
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

/// Full path: proxy JSON with `reality-opts` → `NodeSpec::from_proxy_json` →
/// `connect_reality` → real Xray VLESS+REALITY inbound → freedom → echo →
/// decrypt → response header decode. Proves the live HMAC verifier accepts
/// Xray's certificate stamp and the data path flows end-to-end.
#[tokio::test]
async fn connect_reality_full_path_against_real_xray() {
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

    // Mihomo-style proxy JSON with reality-opts.
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "127.0.0.1",
        "port": port,
        "tls": true,
        "servername": "localhost",
        "reality-opts": {
            "public-key": pub_b64,
            "short-id": SHORT_ID_HEX,
        }
    });
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = NodeSpec::from_proxy_json(&proxy, target).expect("reality node spec");
    assert!(spec.reality.is_some(), "reality-opts must parse");

    let echo_data = b"connect reality full path ok";
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let downlink = connect_reality(&spec, echo_data, deadline)
        .await
        .expect("connect_reality over real xray");

    assert!(
        downlink.len() >= echo_data.len(),
        "downlink too short: got {} bytes, need {}",
        downlink.len(),
        echo_data.len()
    );
    let trailing = &downlink[..echo_data.len()];
    assert_eq!(
        trailing, echo_data,
        "echo mismatch: {trailing:02x?} vs {echo_data:02x?}"
    );

    dest_accept.abort();
    echo_handle.abort();
}
