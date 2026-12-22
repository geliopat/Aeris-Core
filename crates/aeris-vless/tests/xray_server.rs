//! End-to-end interop against a REAL Xray server (PROTO-01, stage 5).
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! (`upstream/sources.json`) by `tools/run-xray-interop.ps1`, which verifies
//! the checkout revision before building. The reference code is used only as
//! a black-box server for interop evidence; nothing is ported into Aeris.
//!
//! The test is skipped when `AERIS_XRAY_BIN` is not set: CI runners have no
//! Go toolchain, and CI wire-format coverage is the committed oracle vectors
//! in `xray_vectors.rs`. Run locally via `tools/run-xray-interop.ps1`.
//!
//! Interop findings recorded against the pinned baseline (Xray 26.11.9):
//! 1. The freedom outbound blocks private/loopback targets by default (SSRF
//!    protection); the test config carries an explicit `allow` firewall rule
//!    for 127.0.0.1 (configured rules are evaluated before the default one).
//! 2. The server buffers the VLESS response header and flushes it only
//!    together with the first body data (`BufferedWriter` + `SetFlushNext` in
//!    `proxy/vless/inbound/inbound.go`). The client therefore parses the
//!    response header lazily on first read — see `client.rs` and the
//!    batched-response regression test in `vless_client.rs`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_transport::{Settings, Transport};
use aeris_vless::Address;
use aeris_vless::client::{VlessClientConfig, VlessTarget, connect};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (same documented test account as `xray_vectors.rs`).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
const ACCOUNT_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// Unique temp directory for the server certificate, key and config.
fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("aeris-xray-interop-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Kills the server process and removes the temp directory on scope exit.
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

/// Waits until the server accepts TCP connections (Xray start-up takes a
/// moment) or the deadline passes.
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

/// JSON string escaping for Windows paths (forward slashes keep it simple and
/// Go accepts them on Windows).
fn json_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[tokio::test]
async fn vless_over_tls_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let config_path = dir.join("config.json");

    // Self-signed certificate for `localhost`; the client trusts exactly it.
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let port = free_port();
    // The freedom outbound carries an explicit `allow` firewall rule for
    // 127.0.0.1: Xray 26.x applies a default private-address block for proxy
    // inbounds (SSRF protection), and configured rules are evaluated before
    // the default one. The hermetic echo target needs the exception.
    let config = format!(
        r#"{{
  "log": {{ "loglevel": "info" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}", "flow": "" }}],
      "decryption": "none"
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
}}"#,
        cert = json_path(&cert_path),
        key = json_path(&key_path),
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

    let child = Command::new(&bin)
        .arg("-c")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn Xray server");
    let _server = XrayServer { child, dir };

    assert!(
        wait_for_server(port).await,
        "Xray server did not start on port {port}"
    );

    // Proxy target: a local TCP echo server reached through the Xray
    // freedom outbound.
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

    // Client: bounded-capacity transport, streaming handle, TLS trusting the
    // test certificate, then the VLESS header exchange.
    let transport = Transport::new(Settings {
        max_sockets: 2,
        capacity_timeout: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(10),
        ..Settings::default()
    })
    .expect("transport");
    let connection = transport
        .connect_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .expect("connect to Xray");
    let stream = connection.into_stream();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let config = VlessClientConfig {
        account_id: ACCOUNT_ID,
        target: VlessTarget {
            address: Address::Ipv4([127, 0, 0, 1]),
            port: echo_port,
        },
        tls: tls_config,
        server_name: ServerName::try_from("localhost").unwrap(),
        vision: false,
    };

    // Timeouts fail the test cleanly if the protocol interaction regresses
    // (the original eager-response client deadlocked here until the Xray idle
    // timeout; see the module note and `vless_client.rs` batched-response
    // regression test).
    let mut session = tokio::time::timeout(Duration::from_secs(30), connect(stream, config))
        .await
        .expect("vless connect within timeout")
        .expect("vless connect to real Xray");

    session
        .write(b"hello real xray")
        .await
        .expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
    while echoed.len() < b"hello real xray".len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read echo within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, b"hello real xray");

    echo_task.abort();
    // `_server` drops here: kills Xray and removes the temp directory.
}
