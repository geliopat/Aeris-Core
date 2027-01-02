//! End-to-end interop of the connection orchestration layer against a REAL
//! Xray server (PROTO-01, stage 5, "integration into aeris-core").
//!
//! This test drives the full connect path through `aeris_connect::connect_node`
//! — i.e. NodeSpec → DNS resolve → aeris-transport TCP → rustls TLS →
//! aeris-vless handshake — rather than assembling the crates by hand as the
//! `aeris-vless` interop test does. It proves the integration layer produces a
//! working connection, closing the gap between "crates proven pairwise" and
//! "a real connect path".
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline by
//! `tools/run-xray-interop.ps1` (see `upstream/sources.json`). Reference code is
//! a black-box server only; nothing is ported.
//!
//! Skipped when `AERIS_XRAY_BIN` is unset (CI has no Go toolchain). Run locally
//! via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{NodeSpec, TargetSpec, connect_node, default_transport};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (documented test account, same as the `aeris-vless` interop).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-connect-interop-{}-{nanos}",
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

#[tokio::test]
async fn connect_node_vless_over_tls_against_real_xray() {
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

    // Bind-retry loop: transient Windows ephemeral-port collisions must not
    // flake the suite (root cause of the harness `connect=101` flake, 23.12).
    let mut started: Option<(u16, std::process::Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        // Explicit firewall allow for 127.0.0.1: Xray 26.x default private-address
        // block would otherwise refuse the loopback echo target.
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

    let transport = default_transport().expect("default transport");
    let spec = NodeSpec {
        uuid: ACCOUNT_UUID.to_owned(),
        server: "localhost".to_owned(),
        port,
        tls: true,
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
        xhttp_reuse: None,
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

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls_config, None, None),
    )
    .await
    .expect("connect_node within timeout")
    .expect("connect_node to real Xray");

    session
        .write(b"hello via aeris-connect")
        .await
        .expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
    while echoed.len() < b"hello via aeris-connect".len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read echo within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, b"hello via aeris-connect");

    echo_task.abort();
}

/// Config→NodeSpec→connect interop: parse a real Mihomo-style YAML profile with
/// `aeris-config`, map the requested proxy through `NodeSpec::from_proxy_json`,
/// and establish the connection via `connect_node`. Proves the full
/// file→session path, not just the hand-built NodeSpec path.
#[tokio::test]
async fn connect_from_config_file_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let config_path = dir.join("config.json");
    let profile_path = dir.join("profile.yaml");

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    // Bind-retry loop (same rationale as the first test: transient Windows
    // ephemeral-port collisions must not flake the suite).
    let mut started: Option<(u16, std::process::Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        let xray_config = format!(
            r#"{{
  "log": {{ "loglevel": "warning" }},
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
        // Transient fs errors (AV scan / handle contention) must not flake.
        let mut write_ok = false;
        for write_try in 0..10 {
            if std::fs::write(&config_path, &xray_config).is_ok() {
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
    let _server = XrayServer {
        child,
        dir: dir.clone(),
    };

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

    // Aeris-side profile (Mihomo-style YAML). The node identity comes from here;
    // the destination target is supplied separately (routing is out of scope).
    let profile = format!(
        "mixed-port: 7890\nproxies:\n  - name: test-node\n    type: vless\n    server: localhost\n    port: {port}\n    uuid: {ACCOUNT_UUID}\n    tls: true\n    servername: localhost\n    network: tcp\n"
    );
    std::fs::write(&profile_path, &profile).expect("write profile");

    // Parse with aeris-config's own decoder (parser parity) and map the proxy.
    let document = aeris_config::ConfigDocument::read(&profile_path).expect("parse profile");
    let proxies = document.proxies().expect("proxies array present");
    assert_eq!(proxies.len(), 1, "expected exactly one proxy");
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = aeris_connect::NodeSpec::from_proxy_json(&proxies[0], target)
        .expect("map proxy to node spec");
    assert_eq!(spec.server, "localhost");
    assert_eq!(spec.port, port);

    // Trust the test certificate (aws-lc-rs provider, D-30).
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
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls_config, None, None),
    )
    .await
    .expect("connect_node within timeout")
    .expect("connect_node from config file");

    session
        .write(b"config-driven connect")
        .await
        .expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
    while echoed.len() < b"config-driven connect".len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read echo within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, b"config-driven connect");

    echo_task.abort();
}

/// Phase-C GREASE slice (capture 23.12): the Chromium-shape ClientHello
/// carries leading empty + trailing 1-byte GREASE extensions. This test
/// proves a real Xray server accepts that shape on the rustls path — the
/// fork encodes GREASE frames; the profile wiring itself is unit-tested in
/// aeris-tls (grease_flag_matches_capture_shape) and the fork encoding in
/// rustls (grease_extensions_frame_the_extension_list).
#[tokio::test]
async fn connect_with_grease_client_hello_against_real_xray() {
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

    // Bind-retry loop (same rationale as the first test: transient Windows
    // ephemeral-port collisions must not flake the suite).
    let mut started: Option<(u16, std::process::Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        let config = format!(
            r#"{{
  "log": {{ "loglevel": "warning" }},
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

    // TLS config trusting the test certificate, with the GREASE fork flag on
    // (Chromium capture shape: leading empty + trailing 1-byte GREASE).
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_config.browser_grease = true;
    let tls_config = Arc::new(tls_config);

    let transport = default_transport().expect("default transport");
    let spec = NodeSpec {
        uuid: ACCOUNT_UUID.to_owned(),
        server: "localhost".to_owned(),
        port,
        tls: true,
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
        xhttp_reuse: None,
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

    let payload = b"hello via grease profile";
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls_config, None, None),
    )
    .await
    .expect("connect_node within timeout")
    .expect("connect_node with GREASE ClientHello to real Xray");

    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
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
