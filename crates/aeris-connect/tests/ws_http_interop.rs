//! P2 срез H транспортный интероп: WebSocket / HTTPUpgrade / plain HTTP.
//!
//! Покрывает новый транспортный слой `aeris-connect` (фаза 3, коммит фазы 3):
//!
//! * **VLESS+WS / VMess+WS / Trojan+WS / VLESS+HTTPUpgrade** — против РЕАЛЬНОГО
//!   Xray-сервера (пИНОВАННЫЙ базлайн `cb0b20e`, v26.12.22; `AERIS_XRAY_BIN`,
//!   харнесс `tools/run-xray-interop.ps1`). Xray 26.x: legacy `http`
//!   транспорт УДАЛЁН (мигрирован в XHTTP stream-one) — поэтому plain HTTP
//!   проверяется mock-сервером ниже (пайплайн + побайтовый формат запроса),
//!   а не Real-сервером; серверная точность формата — оракл-векторы
//!   `plain_http`/`aeris-websocket` (юнит-тесты, закоммичены).
//! * **VLESS+plain HTTP** — инлайн mock-сервер: TLS-терминация (rcgen),
//!   разбор первого HTTP-запроса (порядок слотов — паритет
//!   `metacubex/http` `Request.Write`), минимальный VLESS-разбор запроса
//!   (версия + UUID), VLESS-ответ `[0x00, 0x00]`, затем сырой echo.
//!
//! Skipped-условие для Xray-тестов: `AERIS_XRAY_BIN` не задан (CI без Go
//! тулчейна); mock-тест работает всегда.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{NodeSpec, TargetSpec, connect_node, default_transport};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Synthetic UUID (документированный тестовый аккаунт — тот же, что в
/// `tcp_tls_interop.rs`).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
/// Тестовый пароль trojan-инбаунда (тот же константный профиль, что в
/// `trojan_interop.rs`).
const TEST_PASSWORD: &str = "test-password";

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-connect-wshttp-interop-{}-{nanos}",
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

fn json_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Запуск Xray с bind-retry циклом (транзиентные коллизии эпемарных портов
/// Windows не должны флакать сюиту — прецедент `tcp_tls_interop.rs`).
/// Конфиг: сырая строка с плейсхолдерами `{port}`, `{cert}`, `{key}`.
async fn start_xray(dir: &Path, config_template: &str, bin: &str) -> (u16, XrayServer) {
    let config_path = dir.join("config.json");
    let mut started: Option<(u16, Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        let config = config_template
            .replace("{port}", &port.to_string())
            .replace("{cert}", &json_path(&dir.join("server.pem")))
            .replace("{key}", &json_path(&dir.join("server-key.pem")));
        // Транзиентные fs-ошибки (AV-скан / handle-конфликты) — с бэкоффом.
        let mut write_ok = false;
        for write_try in 0..10 {
            if std::fs::write(&config_path, &config).is_ok() {
                write_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(
                100 * u64::try_from(write_try + 1).unwrap_or(1),
            ))
            .await;
        }
        if !write_ok {
            eprintln!("config write failed on attempt {attempt}; retrying");
            continue;
        }
        let mut child = Command::new(bin)
            .arg("-c")
            .arg(&config_path)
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
    (
        port,
        XrayServer {
            child,
            dir: dir.to_path_buf(),
        },
    )
}

/// Loopback echo-сервер (цель freedom-аутбаунда Xray).
async fn spawn_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let echo = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind echo server");
    let echo_port = echo.local_addr().expect("echo port").port();
    let task = tokio::spawn(async move {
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
    (echo_port, task)
}

/// TLS-клиентский конфиг с доверием тестовому сертификату (aws-lc-rs, D-30).
fn client_tls(cert_der: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root");
    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs provider supports safe default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Arc::new(tls_config)
}

fn target(echo_port: u16) -> TargetSpec {
    TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    }
}

// ---------------------------------------------------------------------------
// VLESS + WebSocket (реальный Xray)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_ws_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(dir.join("server.pem"), certified.cert.pem()).expect("write cert");
    std::fs::write(
        dir.join("server-key.pem"),
        certified.signing_key.serialize_pem(),
    )
    .expect("write key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let config = r#"{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {
      "clients": [{ "id": "<uuid>", "flow": "" }],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "ws",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "wsSettings": { "path": "/ray" }
    }
  }],
  "outbounds": [{
    "protocol": "freedom",
    "settings": {
      "firewall": [{ "action": "allow", "ip": ["127.0.0.1"] }]
    }
  }]
}"#
    .replace("<uuid>", ACCOUNT_UUID);

    let (port, _server) = start_xray(&dir, &config, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "ws",
        "servername": "localhost",
        "ws-opts": { "path": "/ray" }
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(echo_port)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+ws to real Xray");

    let payload = b"hello vless over websocket";
    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 64];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed, payload);
    echo_task.abort();
}

// ---------------------------------------------------------------------------
// VLESS + HTTPUpgrade (реальный Xray; транспорт помечен деприкейдованным,
// но остаётся поддержанным в пин-базлайне)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_httpupgrade_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(dir.join("server.pem"), certified.cert.pem()).expect("write cert");
    std::fs::write(
        dir.join("server-key.pem"),
        certified.signing_key.serialize_pem(),
    )
    .expect("write key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let config = r#"{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {
      "clients": [{ "id": "<uuid>", "flow": "" }],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "httpupgrade",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "httpupgradeSettings": { "path": "/ray" }
    }
  }],
  "outbounds": [{
    "protocol": "freedom",
    "settings": {
      "firewall": [{ "action": "allow", "ip": ["127.0.0.1"] }]
    }
  }]
}"#
    .replace("<uuid>", ACCOUNT_UUID);

    let (port, _server) = start_xray(&dir, &config, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "ws",
        "servername": "localhost",
        "ws-opts": { "path": "/ray", "v2ray-http-upgrade": true }
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(echo_port)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+httpupgrade to real Xray");

    let payload = b"hello vless over httpupgrade";
    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 64];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed, payload);
    echo_task.abort();
}

// ---------------------------------------------------------------------------
// VMess + WebSocket (реальный Xray)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vmess_ws_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(dir.join("server.pem"), certified.cert.pem()).expect("write cert");
    std::fs::write(
        dir.join("server-key.pem"),
        certified.signing_key.serialize_pem(),
    )
    .expect("write key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let config = r#"{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vmess",
    "settings": {
      "clients": [{ "id": "<uuid>", "alterId": 0, "level": 0 }]
    },
    "streamSettings": {
      "network": "ws",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "wsSettings": { "path": "/ray" }
    }
  }],
  "outbounds": [{
    "protocol": "freedom",
    "settings": {
      "firewall": [{ "action": "allow", "ip": ["127.0.0.1"] }]
    }
  }]
}"#
    .replace("<uuid>", ACCOUNT_UUID);

    let (port, _server) = start_xray(&dir, &config, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "ws",
        "servername": "localhost",
        "cipher": "auto",
        "ws-opts": { "path": "/ray" }
    });
    let spec = aeris_connect::vmess::VmessNodeSpec::from_proxy_json(&proxy, target(echo_port))
        .expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        aeris_connect::vmess::connect_vmess(&spec, &transport, tls, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vmess+ws to real Xray");

    let payload = b"hello vmess over websocket";
    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 64];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed, payload);
    echo_task.abort();
}

// ---------------------------------------------------------------------------
// Trojan + WebSocket (реальный Xray)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn trojan_ws_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(dir.join("server.pem"), certified.cert.pem()).expect("write cert");
    std::fs::write(
        dir.join("server-key.pem"),
        certified.signing_key.serialize_pem(),
    )
    .expect("write key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let config = r#"{
  "log": { "loglevel": "warning" },
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "trojan",
    "settings": {
      "clients": [{ "password": "<password>" }]
    },
    "streamSettings": {
      "network": "ws",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "wsSettings": { "path": "/ray" }
    }
  }],
  "outbounds": [{
    "protocol": "freedom",
    "settings": {
      "firewall": [{ "action": "allow", "ip": ["127.0.0.1"] }]
    }
  }]
}"#
    .replace("<password>", TEST_PASSWORD);

    let (port, _server) = start_xray(&dir, &config, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "password": TEST_PASSWORD,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "ws",
        "sni": "localhost",
        "ws-opts": { "path": "/ray" }
    });
    let spec = aeris_connect::trojan::TrojanNodeSpec::from_proxy_json(&proxy, target(echo_port))
        .expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        aeris_connect::trojan::connect_trojan(&spec, &transport, tls, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect trojan+ws to real Xray");

    let payload = b"hello trojan over websocket";
    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 64];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed, payload);
    echo_task.abort();
}

// ---------------------------------------------------------------------------
// VLESS + plain HTTP (инлайн mock-сервер: legacy http транспорт удалён из
// Xray 26 — серверная точность формата покрыта оракл-векторами юнит-тестов)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_http_plain_mock_server() {
    let dir = temp_dir();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(dir.join("server.pem"), certified.cert.pem()).expect("write cert");
    std::fs::write(
        dir.join("server-key.pem"),
        certified.signing_key.serialize_pem(),
    )
    .expect("write key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    // Mock-сервер: TLS → разбор первого HTTP-запроса → минимальный
    // VLESS-разбор запроса (версия + UUID) → VLESS-ответ [0x00, 0x00] →
    // сырой echo.
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock listener");
    let mock_port = listener.local_addr().expect("mock port").port();
    let key_der = rustls::pki_types::PrivateKeyDer::from(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let (head_tx, head_rx) = tokio::sync::oneshot::channel();
    let uuid_bytes: [u8; 16] = {
        let hex = ACCOUNT_UUID.replace('-', "");
        let mut bytes = [0u8; 16];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            bytes[i] = hi << 4 | lo;
        }
        bytes
    };
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept mock connection");
        let tls_stream = acceptor.accept(stream).await.expect("tls accept");
        let (mut reader, mut writer) = tokio::io::split(tls_stream);

        // 1.Head запроса до \r\n\r\n (по байту — заголовок мал).
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = reader.read(&mut byte).await.expect("read head byte");
            assert!(n > 0, "EOF before head terminator");
            head.extend_from_slice(&byte);
            assert!(head.len() <= 64 * 1024, "response head overflow");
        }
        let _ = head_tx.send(head.clone());

        // 2.Content-Length из заголовка.
        let head_text = String::from_utf8(head).expect("head utf-8");
        let cl_line = head_text
            .lines()
            .find(|l| l.starts_with("Content-Length: "))
            .expect("Content-Length header present");
        let content_length: usize = cl_line["Content-Length: ".len()..]
            .parse()
            .expect("Content-Length numeric");

        // 3.Ровно CL байт тела = VLESS-заголовок запроса. Байты, пришедшие
        // сразу же с телом (клиент уже записал payload — второй write), — уже
        // полезная нагрузка: переносим их в echo-фазу (carry).
        let mut body = Vec::with_capacity(content_length);
        let mut carry: Vec<u8> = Vec::new();
        while body.len() < content_length {
            let mut chunk = [0u8; 256];
            let n = reader.read(&mut chunk).await.expect("read body");
            assert!(n > 0, "EOF inside request body");
            let need = content_length - body.len();
            let take = n.min(need);
            body.extend_from_slice(&chunk[..take]);
            carry.extend_from_slice(&chunk[take..n]);
        }
        // Минимальный VLESS-разбор: версия 0x00 (единственная
        // определённая — `aeris_vless::VERSION`) + UUID.
        assert_eq!(body[0], 0x00, "VLESS version byte");
        assert_eq!(&body[1..17], &uuid_bytes[..], "VLESS uuid bytes");

        // 4. HTTP-заголовок ответа (клиентский PlainHttpStream пропускает
        // его при первом Read) + VLESS-ответ: версия 0 + длина доп. инфо 0.
        writer
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .expect("write http response head");
        writer
            .write_all(&[0x00, 0x00])
            .await
            .expect("write vless response header");
        writer.flush().await.expect("flush response");

        // 5.Сырой echo (сначала перенесённые излишки первого чтения тела,
        // затем прямой поток сокета).
        if !carry.is_empty() {
            writer.write_all(&carry).await.expect("write carry echo");
            writer.flush().await.expect("flush carry echo");
        }
        let mut buf = [0u8; 1024];
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if writer.write_all(&buf[..n]).await.is_err() {
                break;
            }
            writer.flush().await.ok();
        }
    });

    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": mock_port,
        "tls": true,
        "network": "http",
        "servername": "localhost",
        "http-opts": { "path": ["/ray"] }
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(80)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+http to mock server");

    let payload = b"hello vless over plain http";
    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 64];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed, payload);

    // Побайтовый паритет первого запроса (оркл — `metacubex/http`
    // `Request.Write`: start-line → Host → UA → Content-Length → батч →
    // CRLF → тело).
    let head = tokio::time::timeout(Duration::from_secs(5), head_rx)
        .await
        .expect("head rx timeout")
        .expect("head rx");
    let head_text = String::from_utf8(head).expect("head utf-8");
    assert!(
        head_text.starts_with("GET /ray HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: "),
        "request head slot order: {head_text:?}"
    );
    assert!(head_text.ends_with("\r\n\r\n"), "head terminator");

    server_task.abort();
}
