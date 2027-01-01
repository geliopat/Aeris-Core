//! A10 GUN PING-keepalive live-интероп: VLESS+GUN `ping-interval`
//! против РЕАЛЬНОГО Xray grpc-инбаунда (пин-базлайн `cb0b20e`,
//! v26.12.22; `AERIS_XRAY_BIN`, харнесс `tools/run-xray-interop.ps1`
//! секция 4u).
//!
//! # Контракт (по источникам)
//!
//! * mihomo `transport/gun/gun.go` @ `af0c8cd6`: `SendPingTimeout =
//!   PingInterval·сек` (0 = healthCheck не выполняется), `PingTimeout: 0`
//!   → дефолт оркл-форка 15 с.
//! * Оркл-форк `metacubex/http` v0.1.8 (= x/net/http2, `transport.go`):
//!   read-idle таймер → `healthCheck` → PING с дедлайном PONG →
//!   просрочка → `closeForLostPing`.
//! * grpc-go v1.86.0 сервер (Xray `transport/internet/grpc/hub.go`
//!   `EnforcementPolicy` НЕ задаёт → дефолты): все принятые PING
//!   авто-PONG-уются; страйки — активный стрим (Tun) → минимальный
//!   интервал `MinTime` = 5 мин (`defaultKeepalivePolicyMinTime`);
//!   `lastPingAt` — нулевой → первый PING всегда безопасен;
//!   `maxPingStrikes` = 2 → GOAWAY `too_many_pings`.
//!
//! # Сюжет
//!
//! `ping-interval = 310` (≥ 300 с MinTime + запас) → простой ~330 с с
//! драйвом соединения (pending-read — паритет рантайма событийного
//! цикла): PING на read-idle ~310 с → сервер авто-PONG → дедлайн снят
//! → эхо после окна = туннель жив (GOAWAY не было, PONG обработан).
//!
//! Позитивное доказательство отправки PING на проводе (каденция +
//! дедлайн мёртвого пира) — интеграционные тесты крейта `aeris-gun`
//! (`tests/gun_ping.rs`, фрейм-тэп + безмолвный пир); этот тест —
//! взаимодействие с серверной политикой реального grpc-go.
//!
//! Длинный тест (~6 мин): секция 4u оркестратора.
//! Skipped-условие: `AERIS_XRAY_BIN` не задан (CI без Go тулчейна).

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
/// `grpc_interop.rs`).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
/// Имя сервиса по умолчанию (оркл `gun.Transport.Dial`).
const DEFAULT_SERVICE: &str = "GunService";
/// `ping-interval` клиента: ≥ 300 с (серверный `MinTime` дефолт) +
/// запас на джиттер каденции. Меньше — страйки → GOAWAY
/// `too_many_pings` (у mihomo — та же судьба, паритет).
const PING_INTERVAL_SECS: u32 = 310;
/// Окно простоя: интервал + 20 с — если бы обработка PONG сломалась,
/// дедлайн (отправка + 15 с) сработал бы ВНУТРИ окна и тест упал бы
/// на ошибке чтения; при исправном пути дедлайн снят на ~310.5 с.
const IDLE_WINDOW_SECS: u64 = PING_INTERVAL_SECS as u64 + 20;

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-connect-grpc-ping-interop-{}-{nanos}",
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

/// Запуск Xray с bind-retry циклом (прецедент `grpc_interop.rs`).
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
// VLESS + GUN + PING-keepalive (реальный Xray grpc-go)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_grpc_ping_keepalive_live() {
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
        "servername": "localhost",
        "grpc-opts": {
            "ping-interval": PING_INTERVAL_SECS
        }
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(echo_port)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+grpc(ping) to real Xray");

    // Раунд 1: исправность туннеля (запись/эхо).
    let payload = b"ping-keepalive sanity";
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

    // Окно простоя с драйвом соединения (pending-read): PING на
    // read-idle ~PING_INTERVAL_SECS; серверная политика (MinTime
    // 5 мин, активный стрим Tun) — страйки не срабатывают (310 > 300).
    // ЛЮБАЯ ошибка чтения = потеря соединения (GOAWAY / дедлайн PONG /
    // регресс каденции) — провал теста.
    let idle_deadline = tokio::time::Instant::now() + Duration::from_secs(IDLE_WINDOW_SECS);
    let mut drives = 0u64;
    while tokio::time::Instant::now() < idle_deadline {
        match tokio::time::timeout(Duration::from_millis(500), session.read(&mut tmp)).await {
            Err(_) => drives += 1, // источник истёк — туннель прост, продолжаем
            Ok(Ok(0)) => panic!("неожиданный EOF в окне keepalive (соединение потеряно)"),
            Ok(Ok(n)) => panic!("неожиданные данные в окне простоя: {n} байт"),
            Ok(Err(err)) => panic!("ошибка чтения в окне keepalive (дедлайн/GOAWAY): {err}"),
        }
    }
    assert!(drives > 0, "окно простоя не драйвилось");

    // Раунд 2: эхо после окна = туннель жив (PING отправлен, PONG
    // обработан, дедлайн снят, GOAWAY не было).
    let payload2 = b"post-keepalive echo";
    session
        .write(payload2)
        .await
        .expect("write after keepalive");
    let mut echoed2 = Vec::new();
    while echoed2.len() < payload2.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed2.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed2, payload2);
    echo_task.abort();
}
