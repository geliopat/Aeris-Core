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
//! 3. VLESS encryption (P5): the encryption layer REPLACES TLS on a raw TCP
//!    transport and sits before the VLESS header exchange. The server
//!    `decryption` config is `mlkem768x25519plus.<mode>.<seconds>s[-<to>].
//!    <keys...>` with 64-byte ML-KEM seeds (32-byte X25519 private keys
//!    also accepted); the ticket lifetime is `SecondsFrom * [50,100) / 100`,
//!    so `600s` always issues a positive ticket seconds.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_transport::{Settings, Transport};
use aeris_vless::Address;
use aeris_vless::Command as VlessCommand;
use aeris_vless::client::{VlessClientConfig, VlessTarget, connect};
use aeris_vless::encryption::{ClientInstance, parse_client_encryption};
use aeris_vless::{Addons, RequestHeader, decode_response_header, encode_request_header};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ml_kem::{DecapsulationKey768, KeyExport as _, Seed};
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

/// Writes the config with transient-fs-error retries (AV scan / handle
/// contention must not flake the suite).
fn write_config_retry(path: &std::path::Path, config: &str) {
    for write_try in 0..10 {
        if std::fs::write(path, config).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(
            100 * u64::try_from(write_try + 1).unwrap_or(1),
        ));
    }
    panic!("write config failed after 10 attempts");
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
    write_config_retry(&config_path, &config);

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

// -- VLESS encryption interop (P5, slice 12-49B) ---------------------------

/// Fresh ML-KEM-768 relay material: the 64-byte seed goes into the server
/// `decryption` config, the 1184-byte encapsulation key into the client
/// `encryption` config (the server derives the same ek from the seed).
fn mlkem_relay() -> (Vec<u8>, Vec<u8>) {
    let mut seed = vec![0u8; 64];
    aws_lc_rs::rand::fill(&mut seed).expect("CSPRNG for the ML-KEM seed");
    let seed_arr: Seed = Seed::try_from(&seed[..]).expect("ML-KEM seed length");
    let dk = DecapsulationKey768::from_seed(seed_arr);
    let ek = dk.encapsulation_key().to_bytes().as_slice().to_vec();
    assert_eq!(ek.len(), 1184, "ML-KEM-768 encapsulation key size");
    (seed, ek)
}

/// Spawns the real Xray server with a VLESS encryption inbound. The
/// encryption layer replaces TLS on the wire (raw TCP transport), so no
/// `tlsSettings`/`security` appear in the stream settings. Returns the
/// process guard (kills Xray on drop) and the port.
///
/// Spawn retry: the suite runs the server tests concurrently and
/// `free_port` releases the port before Xray binds it (TOCTOU) — a
/// sibling test's server may take it first. A port that answers while
/// OUR process already exited means exactly that; retry on a fresh port
/// instead of failing (or worse, handshaking against the sibling's
/// server, which holds a different relay seed).
async fn spawn_encryption_xray(bin: &str, mode: &str, seed_b64: &str) -> (XrayServer, u16) {
    for attempt in 1..=5 {
        let dir = temp_dir();
        let config_path = dir.join("config.json");
        let port = free_port();
        let config = format!(
            r#"{{
  "log": {{ "loglevel": "info" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}", "flow": "" }}],
      "decryption": "mlkem768x25519plus.{mode}.600s.{seed_b64}"
    }},
    "streamSettings": {{ "network": "tcp" }}
  }}],
  "outbounds": [{{
    "protocol": "freedom",
    "settings": {{
      "firewall": [{{ "action": "allow", "ip": ["127.0.0.1"] }}]
    }}
  }}]
}}"#,
        );
        write_config_retry(&config_path, &config);
        let child = Command::new(bin)
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn Xray server");
        let mut server = XrayServer { child, dir };
        let listening = wait_for_server(port).await;
        let alive = server.child.try_wait().ok().flatten().is_none();
        if listening && alive {
            return (server, port);
        }
        eprintln!(
            "Xray spawn retry {attempt}/5 on port {port}: listening={listening} alive={alive}"
        );
        // `server` drops here: kills the (possibly dead) child and
        // removes the temp directory.
    }
    panic!("Xray server did not start after 5 attempts");
}

/// A local TCP echo listener accepting concurrent connections (the two
/// 0-RTT sessions each hold their own freedom-outbound connection).
async fn spawn_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let echo = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind echo server");
    let port = echo.local_addr().expect("echo port").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = echo.accept().await else {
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
    (port, task)
}

/// Builds the client instance from a full `encryption` config string.
fn encryption_instance(encryption: &str) -> Arc<ClientInstance> {
    let settings = parse_client_encryption(encryption)
        .expect("client encryption string parses")
        .expect("encryption config present");
    Arc::new(ClientInstance::new(settings).expect("client instance"))
}

/// One encrypted VLESS session over a fresh TCP connection: the handshake
/// (1-RTT or 0-RTT depending on the instance state), the VLESS request
/// header, the payload, then the echo round-trip through the freedom
/// outbound. The payload is written BEFORE the header read blocks: the
/// reference inbound buffers the response header and flushes it with the
/// first body data (interop finding 2 — the same discipline as the TLS
/// path's lazy response-header parse).
async fn encrypted_session_roundtrip(
    instance: Arc<ClientInstance>,
    server_port: u16,
    echo_port: u16,
    payload: &[u8],
) {
    let stream =
        tokio::net::TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, server_port)))
            .await
            .expect("connect to Xray");
    let mut conn = tokio::time::timeout(Duration::from_secs(30), instance.handshake(stream))
        .await
        .expect("handshake within timeout")
        .expect("encrypted handshake against real Xray");

    // VLESS request header: TCP command to the echo target (no Vision).
    let mut request = Vec::new();
    encode_request_header(
        &ACCOUNT_ID,
        echo_port,
        &RequestHeader {
            command: VlessCommand::Tcp,
            address: Some(Address::Ipv4([127, 0, 0, 1])),
            addons: Addons {
                flow: String::new(),
                seed: Vec::new(),
            },
        },
        &mut request,
    )
    .expect("encode request header");
    conn.write(&request).await.expect("write request header");
    conn.write(payload).await.expect("write payload");

    // Response header — batched with the first body bytes (finding 2);
    // decode lazily until it parses.
    let mut tmp = [0u8; 4096];
    let mut head = Vec::new();
    let consumed = loop {
        let n = tokio::time::timeout(Duration::from_secs(30), conn.read(&mut tmp))
            .await
            .expect("header read within timeout")
            .expect("read response header");
        assert!(n > 0, "EOF before the response header");
        head.extend_from_slice(&tmp[..n]);
        match decode_response_header(&head, 0) {
            Ok((resp, c)) => {
                assert!(resp.addons.flow.is_empty(), "non-Vision response expected");
                break c;
            }
            Err(_) => continue,
        }
    };

    // Echo body: the bytes batched with the header first, then the rest.
    let mut got: Vec<u8> = head[consumed..].to_vec();
    while got.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), conn.read(&mut tmp))
            .await
            .expect("echo read within timeout")
            .expect("echo read");
        assert!(n > 0, "unexpected EOF before full echo");
        got.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(got, payload);
}

#[tokio::test]
async fn vless_encryption_1rtt_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let (seed, ek) = mlkem_relay();
    let (_server, port) =
        spawn_encryption_xray(&bin, "native", &URL_SAFE_NO_PAD.encode(&seed)).await;
    let (echo_port, echo_task) = spawn_echo().await;

    let instance = encryption_instance(&format!(
        "mlkem768x25519plus.native.1rtt.{}",
        URL_SAFE_NO_PAD.encode(&ek)
    ));
    encrypted_session_roundtrip(
        instance,
        port,
        echo_port,
        b"interop-12-49b native 1rtt payload",
    )
    .await;
    echo_task.abort();
}

#[tokio::test]
async fn vless_encryption_0rtt_reuse_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let (seed, ek) = mlkem_relay();
    // Mode 2 (random): the relay payloads and the frame headers ride the
    // XorConn obfuscation end-to-end against the real server.
    let (_server, port) =
        spawn_encryption_xray(&bin, "random", &URL_SAFE_NO_PAD.encode(&seed)).await;
    let (echo_port, echo_task) = spawn_echo().await;

    let instance = encryption_instance(&format!(
        "mlkem768x25519plus.random.0rtt.{}",
        URL_SAFE_NO_PAD.encode(&ek)
    ));
    // Session 1: no ticket stored yet — the full 1-RTT runs and records
    // the server's ticket (seconds ∈ [300, 600) per the server formula).
    encrypted_session_roundtrip(
        instance.clone(),
        port,
        echo_port,
        b"first session full 1rtt",
    )
    .await;
    // Session 2: the 0-RTT ticket hit. A server-side ticket miss answers
    // noise → the client surfaces NeedHandshake and this round-trip fails,
    // so a successful echo proves the reuse path end-to-end.
    encrypted_session_roundtrip(instance, port, echo_port, b"second session 0rtt reuse").await;
    echo_task.abort();
}
