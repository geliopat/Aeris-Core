//! End-to-end interop: VLESS over XHTTP (packet-up) against a REAL Xray server.
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! (`upstream/sources.json`) by `tools/run-xray-interop.ps1`, which verifies
//! the checkout revision before building. The reference code is used only as
//! a black-box server for interop evidence; nothing is ported into Aeris.
//!
//! The test is skipped when `AERIS_XRAY_BIN` is not set: CI runners have no
//! Go toolchain. Run locally via `tools/run-xray-interop.ps1`.
//!
//! Wire flow (packet-up mode, per Xray `splithttp/hub.go`):
//! 1. Client POSTs the VLESS request payload to `/xhttp/<session>/<seq>`.
//!    Server pushes it to the session upload queue and returns 200 OK.
//! 2. Client GETs `/xhttp/<session>` (no seq). Server binds the GET to the
//!    session, returns 200 OK with `text/event-stream`, and wires the
//!    upload queue as the connection reader.
//! 3. The VLESS handler reads the request header from the queue, dials the
//!    target via the freedom outbound, and streams the response back.
//! 4. Client parses the VLESS response header and verifies the echoed data.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_vless::{
    Address, Command as VlessCommand, RequestHeader, decode_response_header, encode_request_header,
};
use aeris_xhttp::request::{prepare_download_request, prepare_packet_request};
use aeris_xhttp::{RequestTarget, SessionIdGenerator, SystemRng, XHttpOptions, XHttpSettings};
use http_body_util::BodyExt as _;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (same documented test account as `xray_server.rs` in aeris-vless).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
const ACCOUNT_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// Unique temp directory for the server config.
fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-xhttp-interop-{}-{nanos}",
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

/// Default XHttpOptions for the test (all defaults, packet-up mode).
fn test_options() -> XHttpOptions {
    XHttpOptions {
        mode: "packet-up".to_string(),
        path: "/xhttp".to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn vless_over_xhttp_packet_up_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let dir = temp_dir();
    let config_path = dir.join("config.json");
    let port = free_port();

    // Xray config: VLESS inbound with XHTTP transport (packet-up mode),
    // plain HTTP (no TLS) to isolate the XHTTP wire format from TLS issues.
    // The freedom outbound carries an explicit `allow` firewall rule for
    // 127.0.0.1 (SSRF protection exception for the hermetic echo target).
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
      "xhttpSettings": {{
        "path": "/xhttp",
        "mode": "packet-up"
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

    // Build VLESS request payload: request header (target: echo server)
    // followed by the echo test data.
    let echo_data = b"hello real xray over xhttp";
    let mut vless_payload = Vec::new();
    let request_header = RequestHeader {
        command: VlessCommand::Tcp,
        address: Some(Address::Ipv4([127, 0, 0, 1])),
        addons: aeris_vless::Addons::default(),
    };
    encode_request_header(&ACCOUNT_ID, echo_port, &request_header, &mut vless_payload)
        .expect("encode VLESS request header");
    vless_payload.extend_from_slice(echo_data);

    // Prepare XHTTP settings and session.
    let opts = test_options();
    let settings = XHttpSettings::try_new(&opts).expect("valid XHttpSettings");
    let target = RequestTarget {
        scheme: "http".to_string(),
        host: format!("127.0.0.1:{port}"),
    };

    let mut rng = SystemRng;
    let session_gen = SessionIdGenerator::new("", "").expect("session generator");
    let session_id = session_gen.generate(&mut rng).expect("session id");

    // Step 1: POST packet-up (upload VLESS request payload).
    let post_req =
        prepare_packet_request(&settings, &target, &session_id, 0, &vless_payload, &mut rng)
            .expect("prepare packet request");
    let http_client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    let post_http = aeris_xhttp_transport::client::build_http_request(&post_req, &target)
        .expect("build POST request");
    let post_resp = tokio::time::timeout(Duration::from_secs(30), http_client.request(post_http))
        .await
        .expect("POST within timeout")
        .expect("POST to real Xray");
    let post_status = post_resp.status();
    eprintln!("POST status: {post_status}");
    assert_eq!(post_status, 200, "Xray server rejected the XHTTP POST");

    // Step 2: GET downlink (receive VLESS response via streaming).
    let get_req = prepare_download_request(&settings, &target, &session_id, &mut rng)
        .expect("prepare download request");
    let get_http = aeris_xhttp_transport::client::build_http_request(&get_req, &target)
        .expect("build GET request");
    let get_resp = tokio::time::timeout(Duration::from_secs(30), http_client.request(get_http))
        .await
        .expect("GET within timeout")
        .expect("GET to real Xray");
    let get_status = get_resp.status();
    eprintln!("GET status: {get_status}");
    assert_eq!(get_status, 200, "Xray server rejected the XHTTP GET");

    // Step 3: Read the streaming response body incrementally.
    // The server writes: VLESS response header (2+ bytes) + echoed data.
    // We accumulate frames until we have enough data or the deadline passes.
    let mut body = get_resp.into_body();
    let mut accumulated = Vec::new();
    let needed = 2 + echo_data.len(); // min VLESS response header + echo data
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);

    while accumulated.len() < needed && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(5), body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if frame.is_data()
                    && let Some(data) = frame.data_ref()
                {
                    accumulated.extend_from_slice(data);
                }
            }
            Ok(Some(Err(_))) => break,
            Ok(None) => break, // body complete
            Err(_) => break,   // timeout
        }
    }

    eprintln!("Accumulated {} bytes", accumulated.len());
    assert!(
        accumulated.len() >= 2,
        "response body too short for VLESS response header: {} bytes",
        accumulated.len()
    );

    // Step 4: Parse VLESS response header and verify echoed data.
    let (_response_header, offset) =
        decode_response_header(&accumulated, 0).expect("decode VLESS response header");
    let echoed = &accumulated[offset..];
    assert_eq!(
        echoed, echo_data,
        "echoed payload mismatch: expected {:?}, got {:?}",
        echo_data, echoed
    );

    echo_task.abort();
    // `_server` drops here: kills Xray and removes the temp directory.
}
