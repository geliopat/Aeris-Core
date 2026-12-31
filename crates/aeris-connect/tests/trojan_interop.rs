//! End-to-end interop of the Trojan dispatch slice against a REAL Xray server
//! (PROTO-02, P1 slice B).
//!
//! Drives the full connect path through `aeris_connect::connect_trojan` /
//! `connect_trojan_udp` — Mihomo-style YAML profile → `aeris-config` parse →
//! `TrojanNodeSpec::from_proxy_json` → DNS resolve → aeris-transport TCP →
//! rustls TLS → Trojan request header → typed session (TCP raw stream / UDP
//! datagram association) — mirroring `vmess_interop.rs` for the VMess slice.
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! by `tools/run-xray-interop.ps1` (see `upstream/sources.json`). Reference
//! code is a black-box server only; nothing is ported. Wire-format parity is
//! proven separately by the committed oracle vectors in the `aeris-trojan`
//! crate (Xray `cb0b20e` generator + independent Python verification).
//!
//! Skipped when `AERIS_XRAY_BIN` is unset (CI has no Go toolchain). Run
//! locally via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{
    TargetSpec, TrojanNodeSpec, connect_trojan, connect_trojan_udp, default_transport,
};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Documented test password (never a real credential; the wire key is
/// hex(SHA-224(password)) derived inside the codec — oracle-proven there).
const TEST_PASSWORD: &str = "aeris-trojan-interop-test-2026";

/// Wire ceiling of the Trojan UDP payload (reference read limit); echo
/// buffers must cover it or datagrams truncate silently on recv_from.
const MAX_DATAGRAM: usize = 8192;

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-trojan-interop-{}-{nanos}",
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

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind for port selection");
    let port = listener.local_addr().expect("selected port").port();
    drop(listener);
    port
}

async fn wait_for_server(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(Ok(_)) = tokio::time::timeout(
            Duration::from_millis(250),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
    }
}

fn json_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Xray config: Trojan inbound over TLS + freedom outbound with an explicit
/// loopback firewall allow (Xray 26.x default private-address block would
/// otherwise refuse the echo target).
fn xray_config(port: u16, cert: &str, key: &str) -> String {
    format!(
        r#"{{
  "log": {{ "loglevel": "info" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "trojan",
    "settings": {{
      "clients": [{{ "password": "{TEST_PASSWORD}" }}]
    }},
    "streamSettings": {{
      "network": "tcp",
      "security": "tls",
      "tlsSettings": {{
        "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}]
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
    )
}

/// Start the Xray server with the bind-retry loop (transient Windows
/// ephemeral-port collisions must not flake the suite; same rationale as
/// `vmess_interop.rs`).
async fn start_xray(
    dir: &std::path::Path,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    bin: &str,
) -> (u16, XrayServer) {
    let config_path = dir.join("config.json");
    let mut started: Option<(u16, Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        let config = xray_config(port, &json_path(cert_path), &json_path(key_path));
        let mut write_ok = false;
        for write_try in 0..10 {
            if std::fs::write(&config_path, &config).is_ok() {
                write_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(
                100 * u64::try_from(write_try + 1).unwrap_or(1),
            ))
            .await;
        }
        if !write_ok {
            eprintln!("config write failed on attempt {attempt}; retrying");
            continue;
        }
        let mut child = Command::new(bin)
            .arg("-c")
            .arg(&config_path)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn Xray server");
        if wait_for_server(port).await {
            started = Some((port, child));
            break;
        }
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("attempt {attempt}: xray did not bind on port {port}; retrying");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (port, child) = started.expect("Xray server failed to start after 12 attempts");
    (
        port,
        XrayServer {
            child,
            dir: dir.to_path_buf(),
        },
    )
}

/// Mihomo-style YAML profile with one Trojan node; parsed with aeris-config's
/// own decoder (parser parity), mapped through the dispatch slice.
fn write_profile(dir: &std::path::Path, port: u16, udp: bool) -> PathBuf {
    let profile_path = dir.join("profile.yaml");
    let profile = format!(
        "mixed-port: 7890\nproxies:\n  - name: test-trojan-node\n    type: trojan\n    server: localhost\n    port: {port}\n    password: {TEST_PASSWORD}\n    tls: true\n    sni: localhost\n    network: tcp\n    udp: {udp}\n"
    );
    std::fs::write(&profile_path, &profile).expect("write profile");
    profile_path
}

fn spec_from_profile(profile_path: &std::path::Path, target: TargetSpec) -> TrojanNodeSpec {
    let document = aeris_config::ConfigDocument::read(profile_path).expect("parse profile");
    let proxies = document.proxies().expect("proxies array present");
    assert_eq!(proxies.len(), 1, "expected exactly one proxy");
    TrojanNodeSpec::from_proxy_json(&proxies[0], target).expect("map proxy to trojan spec")
}

fn test_tls_config(cert_der: CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn server_fixtures() -> (PathBuf, PathBuf, PathBuf, CertificateDer<'static>) {
    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    (dir, cert_path, key_path, cert_der)
}

#[tokio::test]
async fn connect_trojan_tcp_over_tls_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let (dir, cert_path, key_path, cert_der) = server_fixtures();
    let (port, _server) = start_xray(&dir, &cert_path, &key_path, &bin).await;

    // TCP echo server on loopback.
    let echo = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind echo server");
    let echo_port = echo.local_addr().expect("echo port").port();
    let echo_task = tokio::spawn(async move {
        let (mut socket, _) = echo.accept().await.expect("accept echo connection");
        let mut buf = [0u8; 1024];
        loop {
            let n = socket.read(&mut buf).await.expect("read echo request");
            if n == 0 {
                break;
            }
            socket
                .write_all(&buf[..n])
                .await
                .expect("write echo response");
        }
    });

    let profile_path = write_profile(&dir, port, false);
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = spec_from_profile(&profile_path, target);
    assert_eq!(spec.server, "localhost");
    assert_eq!(spec.port, port);
    assert_eq!(spec.server_name.as_deref(), Some("localhost"));

    let transport = default_transport().expect("default transport");
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_trojan(&spec, &transport, test_tls_config(cert_der.clone()), None),
    )
    .await
    .expect("connect_trojan within timeout")
    .expect("connect_trojan from config file");

    let payload = b"trojan-tcp-echo-payload";
    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 64];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read echo within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, payload);

    echo_task.abort();
}

#[tokio::test]
async fn connect_trojan_udp_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let (dir, cert_path, key_path, cert_der) = server_fixtures();
    let (port, _server) = start_xray(&dir, &cert_path, &key_path, &bin).await;

    // UDP echo server on loopback (datagram in → same datagram out).
    let udp_echo = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind udp echo");
    let udp_echo_port = udp_echo.local_addr().expect("udp echo port").port();
    let echo_task = tokio::spawn(async move {
        // Buffer must cover the full wire ceiling (8192) or datagrams get
        // truncated on read (recv_from truncates silently).
        let mut buf = [0u8; MAX_DATAGRAM];
        loop {
            let (n, peer) = match udp_echo.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            if udp_echo.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });

    let profile_path = write_profile(&dir, port, true);
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: udp_echo_port,
    };
    let spec = spec_from_profile(&profile_path, target);
    assert!(spec.udp, "profile carries udp: true");

    let transport = default_transport().expect("default transport");
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_trojan_udp(&spec, &transport, test_tls_config(cert_der.clone()), None),
    )
    .await
    .expect("connect_trojan_udp within timeout")
    .expect("connect_trojan_udp from config file");

    // Two datagrams: small + boundary-sized (within the 8192 wire contract).
    let small = b"trojan-udp-small";
    session.send(small).await.expect("send small");
    let (src, sport, payload) = tokio::time::timeout(Duration::from_secs(30), session.recv())
        .await
        .expect("recv within timeout")
        .expect("recv datagram");
    assert_eq!(payload, small);
    assert_eq!(sport, udp_echo_port);
    // Source address is the echo server's view (loopback v4).
    assert!(matches!(src, aeris_trojan::Address::V4(_)));

    let big = vec![0xabu8; 4096];
    session.send(&big).await.expect("send big");
    let (_, _, payload) = tokio::time::timeout(Duration::from_secs(30), session.recv())
        .await
        .expect("recv big within timeout")
        .expect("recv big datagram");
    assert_eq!(payload, big);

    echo_task.abort();
}

#[tokio::test]
async fn connect_trojan_udp_requires_udp_flag() {
    // No server needed: the flag check is connect-time fail-closed (before
    // any dial). A real cert keeps the TLS config well-formed even though it
    // is never consumed on this path.
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let dir = temp_dir();
    let profile_path = write_profile(&dir, 1, false);
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: 9,
    };
    let spec = spec_from_profile(&profile_path, target);
    assert!(!spec.udp);
    let transport = default_transport().expect("default transport");
    // (match, not unwrap_err: the session type is not Debug.)
    let err = match connect_trojan_udp(&spec, &transport, test_tls_config(cert_der), None).await {
        Ok(_) => panic!("expected Unsupported for udp association without udp: true"),
        Err(e) => e,
    };
    assert!(
        matches!(err, aeris_connect::ConnectError::Unsupported(_)),
        "expected Unsupported, got {err:?}"
    );
}
