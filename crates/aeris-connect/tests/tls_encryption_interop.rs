//! End-to-end interop of VLESS encryption ON TOP OF TLS through the full
//! `connect_node` path (12-49C P5).
//!
//! This closes the wiring gap the `aeris-vless` crate-level interop leaves
//! open: there the encryption handshake is driven by hand over a raw TCP
//! stream; here the whole orchestration path runs — profile JSON →
//! `NodeSpec::from_proxy_json` (`encryption` parse) → aeris-transport TCP →
//! rustls TLS → encryption handshake (`TransportStream::Encrypted`) →
//! VLESS exchange — against a REAL Xray server carrying BOTH `security:
//! tls` and a `decryption` config.
//!
//! Reference order (both references agree): transport+TLS → encryption
//! handshake → VLESS exchange (mihomo `streamConnContext` vless.go:273-306;
//! Xray `outbound.go` Handshake). The encryption layer does NOT replace
//! TLS here — it rides on top of it (the raw-TCP "encryption replaces
//! TLS" shape is the separate 12-49B slice, tested in `aeris-vless`).
//!
//! Known documented gap (owner-visible, P-queue candidate): plaintext
//! (`tls: false`) + encryption REMAINS rejected fail-closed — с AUD-T3A-09
//! (`tls` стал легальным CONFIGURATION-дефолтом) это покрывает ЯВНЫЙ
//! гейт разбора `Unsupported("encryption requires tls")`. The reference
//! allows encryption on a raw transport, Aeris requires TLS for the
//! node-level encryption field. Relaxing the gate needs an owner
//! decision (фикс T3A-09 поведение этой комбинации НЕ менял).
//!
//! Provenance: the server binary is built from the pinned Xray-core
//! baseline by `tools/run-xray-interop.ps1` (see `upstream/sources.json`).
//! Reference code is a black-box server only; nothing is ported.
//!
//! Skipped when `AERIS_XRAY_BIN` is unset (CI has no Go toolchain). Run
//! locally via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{NodeSpec, TargetSpec, connect_node, default_transport};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ml_kem::{DecapsulationKey768, KeyExport as _, Seed};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (documented test account, same as the other interop
/// suites).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-connect-enc-interop-{}-{nanos}",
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

/// Fresh ML-KEM-768 relay material: the 64-byte seed goes into the server
/// `decryption` config, the 1184-byte encapsulation key into the client
/// `encryption` config (same discipline as the `aeris-vless` interop).
fn mlkem_relay() -> (Vec<u8>, Vec<u8>) {
    let mut seed = vec![0u8; 64];
    aws_lc_rs::rand::fill(&mut seed).expect("CSPRNG for the ML-KEM seed");
    let seed_arr: Seed = Seed::try_from(&seed[..]).expect("ML-KEM seed length");
    let dk = DecapsulationKey768::from_seed(seed_arr);
    let ek = dk.encapsulation_key().to_bytes().as_slice().to_vec();
    assert_eq!(ek.len(), 1184, "ML-KEM-768 encapsulation key size");
    (seed, ek)
}

/// A local TCP echo listener accepting concurrent connections (each
/// connect_node dial holds its own freedom-outbound connection).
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

/// Writes the payload and reads the full echo back through the session,
/// with clean timeouts if the protocol interaction regresses.
async fn echo_roundtrip(
    session: &mut aeris_vless::client::VlessSession<aeris_connect::TransportStream>,
    payload: &[u8],
    label: &str,
) {
    session
        .write(payload)
        .await
        .unwrap_or_else(|err| panic!("{label}: write payload: {err}"));
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .unwrap_or_else(|_| panic!("{label}: read echo within timeout"))
            .unwrap_or_else(|err| panic!("{label}: read echo: {err}"));
        assert!(n > 0, "{label}: unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, payload, "{label}: echo mismatch");
}

#[tokio::test]
async fn vless_encryption_over_tls_via_connect_node_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let config_path = dir.join("config.json");

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let (seed, ek) = mlkem_relay();
    let seed_b64 = URL_SAFE_NO_PAD.encode(&seed);
    let ek_b64 = URL_SAFE_NO_PAD.encode(&ek);

    // Bind-retry loop (same rationale as the other interop suites: transient
    // Windows ephemeral-port collisions must not flake the suite).
    let mut started: Option<(u16, std::process::Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        // TLS + encryption inbound: `security: tls` carries the wire, the
        // `decryption` config runs the server side of the encryption layer
        // on top of it. `600s` always issues a positive ticket lifetime
        // (SecondsFrom * [50,100) / 100).
        let config = format!(
            r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}", "flow": "" }}],
      "decryption": "mlkem768x25519plus.native.600s.{seed_b64}"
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
        // Transient fs errors (AV scan / handle contention) must not flake
        // the suite: retry with backoff before giving up.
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
        if !write_ok {
            eprintln!("config write failed on attempt {attempt}; retrying");
            continue;
        }
        let mut child = Command::new(&bin)
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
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
    let _server = XrayServer { child, dir };

    let (echo_port, echo_task) = spawn_echo().await;

    // Client node spec through the FULL parse path: the profile JSON carries
    // the `encryption` string; `from_proxy_json` validates the shape and
    // builds the client instance (fail-closed on garbage).
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "servername": "localhost",
        "network": "tcp",
        "encryption": format!("mlkem768x25519plus.native.0rtt.{ek_b64}"),
    });
    let spec = NodeSpec::from_proxy_json(
        &proxy,
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        },
    )
    .expect("proxy with encryption parses");
    assert!(
        spec.encryption.is_some(),
        "encryption string must build a client instance"
    );

    // TLS config trusting the test certificate (aws-lc-rs provider, D-30).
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

    let transport = default_transport().expect("default transport");

    // Session 1: `0rtt` mode but no stored ticket yet — the full 1-RTT
    // handshake runs and records the server's ticket. Proves the encrypted
    // path over TLS end-to-end (dial → TLS → encryption → VLESS → echo).
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, Arc::clone(&tls_config), None, None),
    )
    .await
    .expect("connect_node within timeout")
    .expect("connect_node encrypted over TLS to real Xray");
    echo_roundtrip(&mut session, b"tls+encryption session one", "session-1").await;

    // Session 2 on the SAME spec: the client instance (and its ticket state)
    // is shared via `Arc` — parity with the reference, where one
    // `ClientInstance` serves one adapter. The 0-RTT ticket hit reuses the
    // stored ticket; a server-side ticket miss would answer noise and fail
    // the handshake, so a successful echo proves the reuse path.
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls_config, None, None),
    )
    .await
    .expect("connect_node (reuse) within timeout")
    .expect("connect_node encrypted reuse to real Xray");
    echo_roundtrip(
        &mut session,
        b"tls+encryption session two 0rtt",
        "session-2",
    )
    .await;

    echo_task.abort();
    // `_server` drops here: kills Xray and removes the temp directory.
}
