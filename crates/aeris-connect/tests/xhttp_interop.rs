//! VLESS-over-XHTTP (packet-up) interop through the connection orchestration
//! layer against a REAL Xray server (PROTO-01, stage 5, integration).
//!
//! Drives `aeris_connect::connect_xhttp` over TLS (the production path) — not
//! the plain-HTTP isolation used by the `aeris-xhttp-transport` interop test.
//! Proves the XHTTP transport slice of the integration layer end-to-end.
//!
//! Skipped when `AERIS_XRAY_BIN` is unset. Run via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{NodeSpec, TargetSpec, connect_xhttp};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";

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

fn json_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Spawns the Xray server with port-collision retries: parallel tests in this
/// binary can pick the same `free_port()` value, and a failed bind must not
/// flake the suite. Each attempt: fresh port → write config → spawn → probe
/// (alive + TCP connect) up to 3s → retry on death.
async fn spawn_xray_with_retry(
    bin: &std::path::Path,
    dir: &std::path::Path,
    write_config: impl Fn(u16) -> String,
) -> (u16, Child) {
    let config_path = dir.join("config.json");
    for _attempt in 0..12 {
        let port = free_port();
        // Transient fs errors (AV scan / handle contention) must not flake:
        // retry with backoff; a still-failing write falls through to the next
        // port attempt instead of panicking.
        let mut write_ok = false;
        for write_try in 0..10 {
            if std::fs::write(&config_path, write_config(port)).is_ok() {
                write_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(
                100 * u64::try_from(write_try + 1).unwrap_or(1),
            ))
            .await;
        }
        if !write_ok {
            eprintln!("config write failed on attempt {_attempt}; retrying with a fresh port");
            continue;
        }
        let mut child = Command::new(bin)
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn Xray server");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        for _probe in 0..12 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if child.try_wait().expect("try_wait xray").is_some() {
                break; // died (port collision / bad config)
            }
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return (port, child);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        // Backoff between attempts: gives Windows time to release the
        // port (TIME_WAIT / ephemeral reuse) before the next free_port().
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("Xray server failed to start after 12 attempts");
}

#[tokio::test]
async fn connect_xhttp_over_tls_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    // VLESS inbound with XHTTP (packet-up) over TLS; freedom outbound allows
    // the loopback echo target.
    let (port, child) = spawn_xray_with_retry(std::path::Path::new(&bin), &dir, |port| {
        format!(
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
      "xhttpSettings": {{ "path": "/xhttp", "mode": "packet-up" }}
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
        )
    })
    .await;
    let _server = XrayServer { child, dir };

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

    // Trust the test certificate (aws-lc-rs provider, D-30). The Chromium
    // ClientHello preset (D-35) is applied so the interop gate exercises the
    // same bytes the production path sends.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    aeris_tls::apply_chromium_cipher_order(&mut provider);
    let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    aeris_tls::apply_chromium_extension_order(&mut tls_config);
    let tls_config = Arc::new(tls_config);

    // Server is 127.0.0.1 (no DNS/dual-stack); SNI is "localhost" to match the
    // rcgen certificate name.
    let spec = NodeSpec {
        uuid: ACCOUNT_UUID.to_owned(),
        server: "127.0.0.1".to_owned(),
        port,
        server_name: Some("localhost".to_owned()),
        reality: None,
        network: aeris_connect::NodeNetwork::Tcp,
        vision: false,
        encryption: None,
        udp: false,
        xudp: false,
        packet_addr: false,
        fingerprint: None,
        ws_opts: None,
        http_opts: None,
        grpc_opts: None,
        h2_opts: None,
        mkcp_opts: None,
        xhttp_opts: None,
        xhttp_download: None,
        alpn: None,
        dial: aeris_connect::DialOptions::default(),
        smux: None,
        ech: None,
        shadow_tls: None,
        trust: Default::default(),
        target: TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        },
    };
    let options = aeris_xhttp::XHttpOptions {
        mode: "packet-up".to_owned(),
        path: "/xhttp".to_owned(),
        ..Default::default()
    };

    let payload = b"hello via aeris-connect xhttp tls";
    // Transient loopback TLS hiccups are retried with fresh session ids.
    let mut last_err = None;
    let mut downlink = None;
    for attempt in 0..3 {
        match tokio::time::timeout(
            Duration::from_secs(30),
            connect_xhttp(&spec, tls_config.clone(), &options, payload),
        )
        .await
        {
            Ok(Ok(bytes)) => {
                downlink = Some(bytes);
                break;
            }
            Ok(Err(err)) => {
                eprintln!("attempt {attempt} failed: {err:?}; retrying");
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(_) => panic!("connect_xhttp exceeded 30s on attempt {attempt}"),
        }
    }
    let Some(downlink) = downlink else {
        panic!("connect_xhttp failed after retries: {:?}", last_err);
    };

    assert_eq!(
        downlink, payload,
        "downlink payload mismatch: expected {:?}, got {:?}",
        payload, downlink
    );

    echo_task.abort();
}

/// Multi-post packet-up: the uplink is chunked per `scMaxEachPostBytes` and
/// paced per `scMinPostsIntervalMs` (parity with `splithttp/dialer.go`'s seq
/// loop). Small chunks force many sequential POSTs sharing one session id;
/// the server reassembles them and echoes the full payload.
#[tokio::test]
async fn connect_xhttp_multi_post_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let (port, child) = spawn_xray_with_retry(std::path::Path::new(&bin), &dir, |port| {
        format!(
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
        "mode": "packet-up",
        "scMaxEachPostBytes": "1-8",
        "scMinPostsIntervalMs": "10-20"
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
        )
    })
    .await;
    let _server = XrayServer { child, dir };

    let echo = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind echo server");
    let echo_port = echo.local_addr().expect("echo port").port();
    // Accepts several sequential connections: the exchange is retried below,
    // and a retried attempt dials the echo target again.
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = echo.accept().await else {
                break; // listener dropped
            };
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
        }
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    aeris_tls::apply_chromium_cipher_order(&mut provider);
    let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    aeris_tls::apply_chromium_extension_order(&mut tls_config);
    let tls_config = Arc::new(tls_config);

    let spec = NodeSpec {
        uuid: ACCOUNT_UUID.to_owned(),
        server: "127.0.0.1".to_owned(),
        port,
        server_name: Some("localhost".to_owned()),
        reality: None,
        network: aeris_connect::NodeNetwork::Tcp,
        vision: false,
        encryption: None,
        udp: false,
        xudp: false,
        packet_addr: false,
        fingerprint: None,
        ws_opts: None,
        http_opts: None,
        grpc_opts: None,
        h2_opts: None,
        mkcp_opts: None,
        xhttp_opts: None,
        xhttp_download: None,
        alpn: None,
        dial: aeris_connect::DialOptions::default(),
        smux: None,
        ech: None,
        shadow_tls: None,
        trust: Default::default(),
        target: TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        },
    };
    let options = aeris_xhttp::XHttpOptions {
        mode: "packet-up".to_owned(),
        path: "/xhttp".to_owned(),
        sc_max_each_post_bytes: "1-8".to_owned(),
        sc_min_posts_interval_ms: "10-20".to_owned(),
        ..Default::default()
    };

    // ~120 bytes / chunks <= 8 → at least 15 sequential paced POSTs.
    // Transient loopback TLS hiccups (observed ~5-10%: "error decrypting
    // message" on a fresh handshake) are retried with fresh session ids —
    // the exchange is idempotent from the client side.
    let payload: Vec<u8> = (0..120).map(|i| (i as u8).wrapping_mul(7)).collect();
    let mut last_err = None;
    let mut downlink = None;
    for attempt in 0..3 {
        match tokio::time::timeout(
            Duration::from_secs(60),
            connect_xhttp(&spec, tls_config.clone(), &options, &payload),
        )
        .await
        {
            Ok(Ok(bytes)) => {
                downlink = Some(bytes);
                break;
            }
            Ok(Err(err)) => {
                eprintln!("attempt {attempt} failed: {err:?}; retrying");
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(_) => panic!("connect_xhttp multi-post exceeded 60s on attempt {attempt}"),
        }
    }
    let Some(downlink) = downlink else {
        panic!(
            "connect_xhttp multi-post failed after retries: {:?}",
            last_err
        );
    };

    assert_eq!(
        downlink,
        payload,
        "multi-post downlink mismatch (len {} vs {})",
        downlink.len(),
        payload.len()
    );

    echo_task.abort();
}
