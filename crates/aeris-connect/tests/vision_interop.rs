//! End-to-end interop of the VLESS Vision flow (`xtls-rprx-vision`,
//! PROTO-01 stage 5) against a REAL Xray server through the full
//! config→connect path: proxy JSON with `flow: xtls-rprx-vision` →
//! `NodeSpec::from_proxy_json` → `connect_node` → aeris-vless Vision
//! framing → real Xray VLESS inbound (VisionReader/Writer) → freedom →
//! echo → unpadded downlink.
//!
//! Provenance: server binary built from the pinned Xray baseline by
//! `tools/run-xray-interop.ps1`. Vision semantics studied in Xray
//! `proxy/proxy.go` (XtlsPadding/XtlsUnpadding/XtlsFilterTls) and
//! `proxy/vless/{inbound,outbound}` — clean room (D-26), no code ported.
//!
//! Env-gated on `AERIS_XRAY_BIN` (deterministic skip in CI).

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{NodeSpec, TargetSpec, connect_node, default_transport};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (documented test account, same as the other interops).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
const VISION_FLOW: &str = "xtls-rprx-vision";

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-connect-vision-interop-{}-{nanos}",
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

/// Full path: proxy JSON with `flow: xtls-rprx-vision` → from_proxy_json →
/// connect_node → real Xray VLESS inbound with Vision addons → freedom →
/// echo → Vision-unpadded downlink. Proves both directions of the framing.
#[tokio::test]
async fn connect_vision_against_real_xray() {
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

    let port = free_port();
    // Account carries the Vision flow — Xray's inbound validates the
    // request addons flow against the account (account flow must be XRV).
    let config = format!(
        r#"{{
  "log": {{ "loglevel": "info" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}", "flow": "{VISION_FLOW}" }}],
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

    // Echo target reached through the Xray freedom outbound.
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

    // Mihomo-style proxy JSON with the Vision flow.
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "servername": "localhost",
        "network": "tcp",
        "flow": VISION_FLOW,
    });
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = NodeSpec::from_proxy_json(&proxy, target).expect("vision node spec");
    assert!(spec.vision, "flow must parse to vision=true");

    let transport = default_transport().expect("default transport");
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls_config, None, None),
    )
    .await
    .expect("connect_node within timeout")
    .expect("connect_node vision over real xray");

    let payload = b"vision flow interop ok 12345";
    session.write(payload).await.expect("write vision payload");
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
    assert_eq!(&echoed, payload, "vision echo mismatch");

    echo_task.abort();
}
