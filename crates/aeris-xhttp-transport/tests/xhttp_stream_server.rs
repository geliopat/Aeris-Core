//! End-to-end interop: VLESS over XHTTP stream modes (stream-one and
//! stream-up) against a REAL Xray server (D-32 stage 5, sub-item 4).
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! (`upstream/sources.json`) by `tools/run-xray-interop.ps1`. The reference is
//! a black-box server only; nothing is ported into Aeris (clean room).
//!
//! The tests are skipped when `AERIS_XRAY_BIN` is not set: CI runners have no
//! Go toolchain. Run locally via `tools/run-xray-interop.ps1`.
//!
//! Wire flow (Xray `splithttp/hub.go` + `dialer.go`):
//! - **stream-one**: a single full-duplex request to `/xhttp` (no session/seq);
//!   the request body carries the VLESS uplink stream and the response body
//!   carries the VLESS downlink stream on the same HTTP exchange.
//! - **stream-up**: a downlink GET `/xhttp/<session>` binds the session and
//!   streams the response back, then an uplink POST `/xhttp/<session>` pushes
//!   the VLESS request stream into the session upload queue.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_vless::{
    Address, Command as VlessCommand, RequestHeader, decode_response_header, encode_request_header,
};
use aeris_xhttp::request::{prepare_download_request, prepare_stream_request};
use aeris_xhttp::{RequestTarget, SessionIdGenerator, SystemRng, XHttpOptions, XHttpSettings};
use aeris_xhttp_transport::{HttpClient, HttpClientConfig};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (same documented test account as `xray_server.rs` in aeris-vless).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
const ACCOUNT_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// Unique temp directory for the server certificate, key and config.
fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-xhttp-{prefix}-{}-{nanos}",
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

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind for port selection");
    let port = listener.local_addr().expect("selected port").port();
    drop(listener);
    port
}

/// Waits until the server accepts TCP connections or the deadline passes.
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

/// JSON string escaping for Windows paths (forward slashes; Go accepts them).
fn json_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Spawns an Xray VLESS inbound with the given XHTTP mode over plain TLS.
/// Returns the self-signed certificate (client trusts exactly it) and the
/// server guard (dropping it kills the process and removes the temp dir).
fn spawn_xray(
    dir: &std::path::Path,
    bin: &std::path::Path,
    mode: &str,
    port: u16,
) -> (rcgen::Certificate, XrayServer) {
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let config_path = dir.join("config.json");

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");

    // The freedom outbound carries an explicit `allow` rule for 127.0.0.1
    // (SSRF default block exception for the hermetic echo target).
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
      "network": "xhttp",
      "security": "tls",
      "tlsSettings": {{
        "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}]
      }},
      "xhttpSettings": {{
        "path": "/xhttp",
        "mode": "{mode}"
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

    let child = Command::new(bin)
        .arg("-c")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn Xray server");
    let server = XrayServer {
        child,
        dir: dir.to_path_buf(),
    };

    (certified.cert, server)
}

/// Local TCP echo server reached through the Xray freedom outbound.
async fn spawn_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let echo = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind echo server");
    let echo_port = echo.local_addr().expect("echo port").port();
    let task = tokio::spawn(async move {
        let (mut socket, _) = echo.accept().await.expect("accept echo connection");
        let mut buf = [0u8; 4096];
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
    (echo_port, task)
}

/// VLESS request payload targeting the echo server, followed by test data.
fn vless_payload(echo_port: u16, echo_data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    let request_header = RequestHeader {
        command: VlessCommand::Tcp,
        address: Some(Address::Ipv4([127, 0, 0, 1])),
        addons: aeris_vless::Addons::default(),
    };
    encode_request_header(&ACCOUNT_ID, echo_port, &request_header, &mut payload)
        .expect("encode VLESS request header");
    payload.extend_from_slice(echo_data);
    payload
}

/// rustls client config trusting exactly the test certificate (aws-lc-rs,
/// D-30 invariant; no system trust store).
fn trust_only(cert_der: &rcgen::Certificate) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.der().clone()).expect("add test root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Reads the downlink body until at least `needed` bytes are collected or the
/// deadline passes (the stream stays open — bidirectional VLESS session).
async fn read_until_h2(
    downlink: &mut aeris_xhttp_transport::h2_chromium::H2Downlink,
    needed: usize,
) -> Vec<u8> {
    let mut accumulated = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while accumulated.len() < needed && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(5), downlink.recv_mut().data()).await {
            Ok(Some(Ok(frame))) => {
                // h2 flow-control дисциплина: явный возврат ёмкости после
                // потребления фрейма (форк `share.rs`) — без него окно
                // сервера не пополняется и крупный даунклинк встаёт.
                let len = frame.len();
                accumulated.extend_from_slice(&frame);
                if downlink
                    .recv_mut()
                    .flow_control()
                    .release_capacity(len)
                    .is_err()
                {
                    break;
                }
            }
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => break,
        }
    }
    accumulated
}

fn test_options(mode: &str) -> XHttpOptions {
    XHttpOptions {
        mode: mode.to_string(),
        path: "/xhttp".to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn vless_over_xhttp_stream_one_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir("stream-one");
    let port = free_port();
    let (certified, _server) = spawn_xray(&dir, &bin, "stream-one", port);
    assert!(
        wait_for_server(port).await,
        "Xray server did not start on port {port}"
    );

    let (echo_port, echo_task) = spawn_echo().await;
    let echo_data = b"hello real xray over xhttp stream-one";
    let payload = vless_payload(echo_port, echo_data);

    let settings =
        XHttpSettings::try_new(&test_options("stream-one")).expect("valid XHttpSettings");
    let target = RequestTarget {
        scheme: "https".to_string(),
        host: format!("127.0.0.1:{port}"),
    };

    let mut rng = SystemRng;
    // stream-one carries no session id (Xray dialer.go: sessionId == "").
    let prepared =
        prepare_stream_request(&settings, &target, "", &mut rng).expect("prepare stream request");

    let client = HttpClient::with_tls_config(
        HttpClientConfig {
            timeout_secs: Some(15),
            server_name: Some("localhost".to_string()),
            ..Default::default()
        },
        trust_only(&certified),
    )
    .expect("build HTTP client");

    // Uplink body: send the payload and keep the stream open (full-duplex
    // session); the response is read independently.
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Ok(Bytes::from(payload)))
        .await
        .expect("send payload");

    // stream-one over the Chromium h2 path (D-35 slice 2c).
    let mut downlink = client
        .execute_stream_one_chromium(&prepared, &target, rx, Duration::from_secs(15))
        .await
        .expect("stream-one request to real Xray")
        .1;

    let accumulated = read_until_h2(&mut downlink, 2 + echo_data.len()).await;
    eprintln!("stream-one accumulated {} bytes", accumulated.len());
    assert!(
        accumulated.len() >= 2,
        "response body too short for VLESS response header: {} bytes",
        accumulated.len()
    );

    let (_response_header, offset) =
        decode_response_header(&accumulated, 0).expect("decode VLESS response header");
    let echoed = &accumulated[offset..];
    assert_eq!(
        echoed, echo_data,
        "echoed payload mismatch: expected {:?}, got {:?}",
        echo_data, echoed
    );

    drop(downlink);
    echo_task.abort();
    drop(tx);
}

#[tokio::test]
async fn vless_over_xhttp_stream_up_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir("stream-up");
    let port = free_port();
    let (certified, _server) = spawn_xray(&dir, &bin, "stream-up", port);
    assert!(
        wait_for_server(port).await,
        "Xray server did not start on port {port}"
    );

    let (echo_port, echo_task) = spawn_echo().await;
    let echo_data = b"hello real xray over xhttp stream-up";
    let payload = vless_payload(echo_port, echo_data);

    let settings = XHttpSettings::try_new(&test_options("stream-up")).expect("valid XHttpSettings");
    let target = RequestTarget {
        scheme: "https".to_string(),
        host: format!("127.0.0.1:{port}"),
    };

    let mut rng = SystemRng;
    let session_gen = SessionIdGenerator::new("", "").expect("session generator");
    let session_id = session_gen.generate(&mut rng).expect("session id");

    let downlink_prepared = prepare_download_request(&settings, &target, &session_id, &mut rng)
        .expect("prepare download request");
    let uplink_prepared = prepare_stream_request(&settings, &target, &session_id, &mut rng)
        .expect("prepare stream request");

    let client = HttpClient::with_tls_config(
        HttpClientConfig {
            timeout_secs: Some(15),
            server_name: Some("localhost".to_string()),
            ..Default::default()
        },
        trust_only(&certified),
    )
    .expect("build HTTP client");

    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Ok(Bytes::from(payload)))
        .await
        .expect("send payload");

    let mut session = client
        .execute_stream_up_chromium(
            &downlink_prepared,
            &uplink_prepared,
            &target,
            rx,
            Duration::from_secs(15),
        )
        .await
        .expect("stream-up exchange with real Xray");

    let accumulated = read_until_h2(&mut session.downlink, 2 + echo_data.len()).await;
    eprintln!("stream-up accumulated {} bytes", accumulated.len());
    assert!(
        accumulated.len() >= 2,
        "response body too short for VLESS response header: {} bytes",
        accumulated.len()
    );

    let (_response_header, offset) =
        decode_response_header(&accumulated, 0).expect("decode VLESS response header");
    let echoed = &accumulated[offset..];
    assert_eq!(
        echoed, echo_data,
        "echoed payload mismatch: expected {:?}, got {:?}",
        echo_data, echoed
    );

    drop(session); // guard aborts the background uplink request
    echo_task.abort();
    drop(tx);
}
