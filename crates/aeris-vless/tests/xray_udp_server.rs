//! End-to-end VLESS **UDP** interop against a REAL Xray server (PROTO-01,
//! stage 5, XUDP sub-step).
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! (`upstream/sources.json`) by `tools/run-xray-interop.ps1`, which verifies
//! the checkout revision before building. The reference code is used only as
//! a black-box server for interop evidence; nothing is ported into Aeris
//! (clean room, D-26).
//!
//! Wire contract under test (Xray `proxy/vless/encoding/addons.go`): when
//! `request.Command == UDP`, the inbound body is `LengthPacketReader` on the
//! way in and `MultiLengthPacketWriter` on the way out — i.e. each datagram
//! is `[2-byte big-endian length][payload]` over the stream transport. The
//! request header carries the target address/port (port first), exactly like
//! the TCP command.
//!
//! The test is skipped when `AERIS_XRAY_BIN` is not set: CI runners have no
//! Go toolchain, and CI wire-format coverage is the committed oracle vectors
//! in `xray_vectors.rs` plus the mock round-trip in `vless_client.rs`. Run
//! locally via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_transport::{Settings, Transport};
use aeris_vless::Address;
use aeris_vless::client::{VlessClientConfig, VlessTarget, connect_udp};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::UdpSocket;

/// Synthetic UUID (same documented test account as `xray_server.rs`).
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
    let dir = std::env::temp_dir().join(format!(
        "aeris-xray-udp-interop-{}-{nanos}",
        std::process::id()
    ));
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

fn free_tcp_port() -> u16 {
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
async fn vless_udp_against_real_xray_server() {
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

    let port = free_tcp_port();
    // Same firewall exception as the TCP interop test: Xray 26.x applies a
    // default private-address block for proxy inbounds (SSRF protection); the
    // hermetic UDP echo target needs an explicit allow rule for 127.0.0.1.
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

    // Proxy target: a local UDP echo server reached through the Xray freedom
    // outbound. Echo each datagram back to its sender.
    let udp_echo = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind udp echo");
    let udp_echo_port = udp_echo.local_addr().expect("echo port").port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
            if udp_echo.send_to(&buf[..n], src).await.is_err() {
                break;
            }
        }
    });

    // Client: bounded-capacity transport, streaming handle, TLS trusting the
    // test certificate, then the VLESS UDP header exchange.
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
            port: udp_echo_port,
        },
        tls: tls_config,
        server_name: ServerName::try_from("localhost").unwrap(),
        vision: false,
    };

    // connect_udp sends the request header but reads no response (the server
    // batches the response header with the first echoed datagram).
    let mut session = tokio::time::timeout(Duration::from_secs(30), connect_udp(stream, config))
        .await
        .expect("vless udp connect within timeout")
        .expect("vless udp connect to real Xray");

    let probe = b"xudp interop probe 1234567890";
    session
        .send_datagram(probe)
        .await
        .expect("send udp datagram");

    let mut echo_buf = [0u8; 2048];
    let n = tokio::time::timeout(
        Duration::from_secs(30),
        session.recv_datagram(&mut echo_buf),
    )
    .await
    .expect("recv udp echo within timeout")
    .expect("recv udp echo");
    assert_eq!(&echo_buf[..n], probe, "UDP echo mismatch");

    echo_task.abort();
    // `_server` drops here: kills Xray and removes the temp directory.
}
