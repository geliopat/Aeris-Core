//! P2 срез I транспортный интероп: GUN (`network: grpc`) против реального
//! Xray-сервера.
//!
//! Покрывает транспортный слой `aeris-connect` + крейт `aeris-gun`:
//!
//! * **VLESS+GUN / VMess+GUN / Trojan+GUN** — против РЕАЛЬНОГО Xray-сервера
//!   (пИНОВАННЫЙ базлайн `cb0b20e`, v26.12.22; `AERIS_XRAY_BIN`, харнесс
//!   `tools/run-xray-interop.ps1`). Xray 26.x: grpc-транспорт переписан на
//!   настоящий grpc-go (`transport/internet/grpc`: proto-сервис
//!   `xray.transport.internet.grpc.encoding.GRPCService`, путь h2-стрима
//!   `/<serviceName>/Tun`, фрейминг `Hunk { bytes data = 1; }` = тег 0x0A +
//!   uvarint + данные) — проводной формат совпал с mihomo `transport/gun`
//!   @ `af0c8cd6` (тот же путь `/<serviceName>/Tun` и тот же Hunk).
//! * **VLESS+GUN c кастомным именем сервиса** — сквозная проверка `grpc-opts`
//!   (`grpc-service-name` → путь h2-стрима).
//! * **VLESS+GUN, крупная передача** (1 MiB) — дисциплина возврата ёмкости
//!   h2 (окно grpc-go 64 KiB; без `release_capacity` передача встаёт на
//!   границе окна).
//!
//! Skipped-условие: `AERIS_XRAY_BIN` не задан (CI без Go тулчейна).
//! Негативная каденция (битый тег, 404, усечка) покрыта интеграционными
//! тестами крейта `aeris-gun` (mock-сервер, закоммичены).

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
/// `ws_http_interop.rs`).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
/// Тестовый пароль trojan-инбаунда (тот же константный профиль, что в
/// `ws_http_interop.rs`).
const TEST_PASSWORD: &str = "test-password";
/// Имя сервиса по умолчанию (оркл `gun.Transport.Dial`: дефолт "GunService";
/// Xray-инбаунд регистрирует `/GunService/Tun` при serviceName "GunService").
const DEFAULT_SERVICE: &str = "GunService";
/// Кастомное имя сервиса для сквозной проверки `grpc-opts`.
const CUSTOM_SERVICE: &str = "AerisGrpcSvc";

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-connect-grpc-interop-{}-{nanos}",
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
/// Windows не должны флакать сюиту — прецедент `ws_http_interop.rs`).
/// Конфиг: сырая строка с плейсхолдерами `{port}`, `{cert}`, `{key}`,
/// `<service>` (имя gRPC-сервиса инбаунда).
async fn start_xray(
    dir: &Path,
    config_template: &str,
    service: &str,
    bin: &str,
) -> (u16, XrayServer) {
    let config_path = dir.join("config.json");
    let mut started: Option<(u16, Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        let config = config_template
            .replace("{port}", &port.to_string())
            .replace("{cert}", &json_path(&dir.join("server.pem")))
            .replace("{key}", &json_path(&dir.join("server-key.pem")))
            .replace("<service>", service);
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

/// TLS-клиентский конфиг с доверием тестовому сертификату (aws-lc-rs, D-30).
/// ALPN навешивается путём подключения (`transport_alpn`: grpc → ["h2"]).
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

/// Тестовый сертификат + запись на диск (общий для всех сюжетов).
fn test_cert(dir: &Path) -> CertificateDer<'static> {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(dir.join("server.pem"), certified.cert.pem()).expect("write cert");
    std::fs::write(
        dir.join("server-key.pem"),
        certified.signing_key.serialize_pem(),
    )
    .expect("write key");
    certified.cert.der().clone()
}

// ---------------------------------------------------------------------------
// VLESS + GUN (реальный Xray; дефолтное имя сервиса)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_grpc_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let cert_der = test_cert(&dir);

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
      "network": "grpc",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "grpcSettings": { "serviceName": "<service>" }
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

    let (port, _server) = start_xray(&dir, &config, DEFAULT_SERVICE, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "grpc",
        "servername": "localhost"
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(echo_port)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+grpc to real Xray");

    let payload = b"hello vless over gun";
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
// VMess + GUN (реальный Xray)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vmess_grpc_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let cert_der = test_cert(&dir);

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
      "network": "grpc",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "grpcSettings": { "serviceName": "<service>" }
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

    let (port, _server) = start_xray(&dir, &config, DEFAULT_SERVICE, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "grpc",
        "servername": "localhost",
        "cipher": "auto"
    });
    let spec = aeris_connect::vmess::VmessNodeSpec::from_proxy_json(&proxy, target(echo_port))
        .expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        aeris_connect::vmess::connect_vmess(&spec, &transport, tls, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vmess+grpc to real Xray");

    let payload = b"hello vmess over gun";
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
// Trojan + GUN (реальный Xray)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn trojan_grpc_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let cert_der = test_cert(&dir);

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
      "network": "grpc",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "grpcSettings": { "serviceName": "<service>" }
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

    let (port, _server) = start_xray(&dir, &config, DEFAULT_SERVICE, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "password": TEST_PASSWORD,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "grpc",
        "sni": "localhost"
    });
    let spec = aeris_connect::trojan::TrojanNodeSpec::from_proxy_json(&proxy, target(echo_port))
        .expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        aeris_connect::trojan::connect_trojan(&spec, &transport, tls, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect trojan+grpc to real Xray");

    let payload = b"hello trojan over gun";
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
// VLESS + GUN c кастомным именем сервиса (сквозная проверка grpc-opts)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_grpc_custom_service_name_via_opts() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let cert_der = test_cert(&dir);

    // Инбаунд регистрирует /<CUSTOM_SERVICE>/Tun; клиент должен отправить
    // тот же путь (иначе grpc-go ответит UNIMPLEMENTED и эхо не придёт).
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
      "network": "grpc",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "grpcSettings": { "serviceName": "<service>" }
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

    let (port, _server) = start_xray(&dir, &config, CUSTOM_SERVICE, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "grpc",
        "servername": "localhost",
        "grpc-opts": {
            "grpc-service-name": CUSTOM_SERVICE,
            "grpc-user-agent": "aeris-grpc-interop/1.0",
            "ping-interval": 0,
            "max-connections": 2,
            "min-streams": 0,
            "max-streams": 0
        }
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(echo_port)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+grpc(custom svc) to real Xray");

    let payload = b"custom service name over gun";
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
// VLESS + GUN, крупная передача 1 MiB (дисциплина возврата ёмкости h2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_grpc_large_payload_flow_control() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let dir = temp_dir();
    let cert_der = test_cert(&dir);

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
      "network": "grpc",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{ "certificateFile": "{cert}", "keyFile": "{key}" }]
      },
      "grpcSettings": { "serviceName": "<service>" }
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

    let (port, _server) = start_xray(&dir, &config, DEFAULT_SERVICE, &bin).await;
    let (echo_port, echo_task) = spawn_echo().await;
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");

    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": port,
        "tls": true,
        "network": "grpc",
        "servername": "localhost"
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(echo_port)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+grpc to real Xray");

    // 1 MiB детерминированных данных: несколько раз больше стартового окна
    // grpc-go (64 KiB) — без возврата ёмкости (`release_capacity`) передача
    // встаёт на границе окна (латентная усечка, прецедент PR #51).
    let payload: Vec<u8> = (0..1024u32 * 1024)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 8)) as u8)
        .collect();
    // VlessSession::write — частичная запись (вызывающий продвигается по
    // возвращённому счётчику).
    let mut sent = 0usize;
    while sent < payload.len() {
        let n = session
            .write(&payload[sent..])
            .await
            .expect("write payload chunk");
        assert!(n > 0, "write stall at {sent} bytes");
        sent += n;
    }
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 16384];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(120), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed, payload);
    echo_task.abort();
}
