//! End-to-end interop: VLESS over XHTTP/3 (HTTP/3 + QUIC, packet-up mode)
//! against a REAL Xray server (D-32 stage 5, sub-item 3).
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! (`upstream/sources.json`) by `tools/run-xray-interop.ps1`. The reference is
//! a black-box server only; nothing is ported into Aeris (clean room).
//!
//! The test is skipped when `AERIS_XRAY_BIN` is not set: CI runners have no
//! Go toolchain. Run locally via `tools/run-xray-interop.ps1`.
//!
//! Server-side trigger (Xray `splithttp/hub.go` `ListenXH`):
//! `isH3 = len(tlsConfig.NextProtos) == 1 && NextProtos[0] == "h3"`, fed from
//! `tlsSettings.alpn` (`infra/conf/transport_security.go`). With `alpn: ["h3"]`
//! Xray serves QUIC on UDP instead of TCP. Wire format is identical to h1/h2
//! (same `requestHandler.ServeHTTP`), so the same VLESS payload framing applies.
//!
//! Readiness: the h3 listener is UDP-only (no TCP handshake to poll), so the
//! test retries the uplink POST with short timeouts until the server accepts
//! QUIC or the deadline passes.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_vless::{
    Address, Command as VlessCommand, RequestHeader, decode_response_header, encode_request_header,
};
use aeris_xhttp::request::{
    prepare_download_request, prepare_packet_request, prepare_stream_request,
};
use aeris_xhttp::{RequestTarget, SessionIdGenerator, SystemRng, XHttpOptions, XHttpSettings};
use aeris_xhttp_transport::{H3Client, H3ClientConfig};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (same documented test account as `xray_server.rs` in aeris-vless).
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
        "aeris-xhttp-h3-interop-{}-{nanos}",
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

/// JSON string escaping for Windows paths (forward slashes; Go accepts them).
fn json_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[tokio::test]
async fn vless_over_xhttp_h3_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let config_path = dir.join("config.json");

    // Self-signed certificate for `localhost` (SNI) and `127.0.0.1`; the
    // client trusts exactly it.
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der = certified.cert.der().clone();

    let port = free_port();
    // Xray config: VLESS inbound with XHTTP/3 transport. `tlsSettings.alpn:
    // ["h3"]` triggers the QUIC listener (hub.go isH3 detection). The freedom
    // outbound carries an explicit `allow` rule for 127.0.0.1 (SSRF default
    // block; configured rules evaluate first — same finding as the TCP test).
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
        "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}],
        "alpn": ["h3"]
      }},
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
    let echo_data = b"hello real xray over xhttp h3";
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
    let opts = XHttpOptions {
        mode: "packet-up".to_string(),
        path: "/xhttp".to_string(),
        ..Default::default()
    };
    let settings = XHttpSettings::try_new(&opts).expect("valid XHttpSettings");
    let target = RequestTarget {
        scheme: "https".to_string(),
        host: format!("127.0.0.1:{port}"),
    };

    let mut rng = SystemRng;
    let session_gen = SessionIdGenerator::new("", "").expect("session generator");
    let session_id = session_gen.generate(&mut rng).expect("session id");

    // Client: trusts exactly the rcgen certificate; SNI `localhost`.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let client = H3Client::with_tls_config(
        H3ClientConfig {
            timeout_secs: Some(5),
            server_name: Some("localhost".to_string()),
        },
        tls_config,
    )
    .expect("build H3 client");

    // Step 1: POST packet-up with readiness retry (UDP listener has no TCP
    // handshake to poll; short-timeout retries double as the readiness check).
    let post_req =
        prepare_packet_request(&settings, &target, &session_id, 0, &vless_payload, &mut rng)
            .expect("prepare packet request");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut post_ok = false;
    let mut last_err = String::new();
    while tokio::time::Instant::now() < deadline {
        match client.execute(&post_req, &target).await {
            Ok(body) => {
                eprintln!("POST body length: {}", body.len());
                assert!(
                    body.is_empty(),
                    "packet-up POST response body must be empty"
                );
                post_ok = true;
                break;
            }
            Err(e) => {
                last_err = format!("{e:?}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    assert!(
        post_ok,
        "Xray server did not accept the XHTTP/3 POST: {last_err}"
    );

    // Step 2: GET downlink (session bind + streaming response). Stop early
    // once the minimum frame (VLESS response header + echo data) is collected:
    // the packet-up downlink stream is bidirectional and never ends on its own.
    let get_req = prepare_download_request(&settings, &target, &session_id, &mut rng)
        .expect("prepare download request");

    let min_bytes = 2 + echo_data.len();
    let body = client
        .execute_until_bytes(&get_req, &target, min_bytes)
        .await
        .expect("XHTTP/3 GET downlink");
    eprintln!("GET accumulated {} bytes (min {min_bytes})", body.len());

    // Step 3: Parse VLESS response header and verify echoed data.
    let (_response_header, offset) =
        decode_response_header(&body, 0).expect("decode VLESS response header");
    let echoed = &body[offset..];
    assert_eq!(
        echoed, echo_data,
        "echoed payload mismatch: expected {:?}, got {:?}",
        echo_data, echoed
    );

    echo_task.abort();
    // `_server` drops here: kills Xray and removes the temp directory.
}

/// Stream-one over HTTP/3 (PROTO-01 h3-стрим): single full-duplex QUIC stream
/// with a live uplink channel and an incremental downlink read — mirrors the
/// Chromium h2 stream-one interop test (`xhttp_stream_server.rs`).
#[tokio::test]
async fn vless_over_xhttp_h3_stream_one_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let config_path = dir.join("config.json");

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der = certified.cert.der().clone();

    let port = free_port();
    // Same topology as the packet-up test, mode `stream-one`.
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
        "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}],
        "alpn": ["h3"]
      }},
      "xhttpSettings": {{
        "path": "/xhttp",
        "mode": "stream-one"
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

    let echo_data = b"hello real xray over xhttp h3 stream-one";
    let mut vless_payload = Vec::new();
    let request_header = RequestHeader {
        command: VlessCommand::Tcp,
        address: Some(Address::Ipv4([127, 0, 0, 1])),
        addons: aeris_vless::Addons::default(),
    };
    encode_request_header(&ACCOUNT_ID, echo_port, &request_header, &mut vless_payload)
        .expect("encode VLESS request header");
    vless_payload.extend_from_slice(echo_data);

    let opts = XHttpOptions {
        mode: "stream-one".to_string(),
        path: "/xhttp".to_string(),
        ..Default::default()
    };
    let settings = XHttpSettings::try_new(&opts).expect("valid XHttpSettings");
    let target = RequestTarget {
        scheme: "https".to_string(),
        host: format!("127.0.0.1:{port}"),
    };

    let mut rng = SystemRng;
    // stream-one carries no session id (Xray dialer.go: sessionId == "").
    let prepared =
        prepare_stream_request(&settings, &target, "", &mut rng).expect("prepare stream request");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let client = H3Client::with_tls_config(
        H3ClientConfig {
            timeout_secs: Some(15),
            server_name: Some("localhost".to_string()),
        },
        tls_config,
    )
    .expect("build H3 client");

    // Uplink: send the payload, keep the stream open (full-duplex session).
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Ok(Bytes::from(vless_payload)))
        .await
        .expect("send payload");

    let mut session = client
        .execute_stream_one_h3(&prepared, &target, rx, Duration::from_secs(20))
        .await
        .expect("h3 stream-one session");
    assert_eq!(session.status, 200, "stream-one status must be 200");

    let min_bytes = 2 + echo_data.len();
    let body = session
        .downlink
        .read_until(min_bytes, Duration::from_secs(15))
        .await;
    let (_response_header, offset) =
        decode_response_header(&body, 0).expect("decode VLESS response header");
    let echoed = &body[offset..];
    assert_eq!(
        echoed, echo_data,
        "echoed payload mismatch: expected {:?}, got {:?}",
        echo_data, echoed
    );

    echo_task.abort();
}
