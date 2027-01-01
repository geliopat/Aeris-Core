//! End-to-end interop: ДВА ПОСЛЕДОВАТЕЛЬНЫХ фетч-диала через ОДИН
//! общий реестр пулов — паритет-фоллоу-аут 5б (решения владельца
//! 01.01 узлы 5/6 — ОДИН пул на ноду-идентичность для ВСЕХ
//! потребителей генерации): `CompositionFetchDialer::dial` (обе
//! ветки едут пулом ноды из [`NodePoolRegistry`]) → прод-путь
//! `connect_node` с пулом → [`RealityLeg`]-исполнитель записи пула
//! (ПЕРСИСТЕНТНЫЙ рекорд-туннель + h2-сессия) → реальный Xray
//! сервер (pinned baseline via `AERIS_XRAY_BIN`) → freedom →
//! локальное эхо, байт-точный даунлинк.
//!
//! What this proves (счётчик-релее = ПРЯМОЕ доказательство — фикстура
//! прецедент `aeris-connect/tests/xhttp_reality_pool_interop.rs`):
//! ДВЕ ПОСЛЕДОВАТЕЛЬНЫЕ фетч-сессии (разные таргеты потока НЕ
//! требуются — таргет туннеля = адрес СЕРВЕРА ноды; таргет потока
//! едет VLESS-запросом ВНУТРИ туннеля) через ОДИН реестр генерации
//! = ОДИН TCP accept (первый диал строит пул лениво — реестр;
//! второй консумирует КЭШ реестра — тот же пул → тот же туннель).
//!
//! Env-gated on `AERIS_XRAY_BIN` (deterministic skip in CI without Go).
//! Semantics: clean room (D-26) from Xray `splithttp/hub.go` + `reality`
//! package at the pinned baseline.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use aeris_connect::{NodeSpec, TargetSpec, default_transport};
use aeris_core::fetch_dialer::CompositionFetchDialer;
use aeris_core::node_pools::NodePoolRegistry;
use aeris_reload::FetchDialer as _;
use base64::Engine as _;
use torajs_crypto::x25519::SecretKey as X25519SecretKey;

const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
const SERVER_PRIVATE_KEY: [u8; 32] = [0x5d; 32];
const SHORT_ID: &str = "0123456789abcdef";
const XHTTP_PATH: &str = "/xhttp";

struct XrayServer {
    child: std::process::Child,
    #[allow(dead_code)]
    dir: PathBuf,
}

impl Drop for XrayServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aeris-node-pool-fetch-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind for port selection");
    let port = listener.local_addr().expect("selected port").port();
    drop(listener);
    port
}

async fn bind_loopback(attempts: u8) -> TcpListener {
    let mut last_err = None;
    for _ in 0..attempts {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        match TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(err) => last_err = Some(err),
        }
    }
    panic!("bind loopback failed after {attempts} attempts: {last_err:?}");
}

/// Camo dest: Xray dials it before parsing the ClientHello (фикстура —
/// прецедент `xhttp_reality_pool_interop.rs`).
async fn spawn_camo_dest() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("camo port").port();
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut sock, _)) => {
                    tokio::spawn(async move {
                        let mut probe = [0u8; 2048];
                        let n = match timeout(Duration::from_secs(3), sock.read(&mut probe)).await {
                            Ok(Ok(n)) => n,
                            _ => 0,
                        };
                        if n < 44 {
                            return;
                        }
                        let Some(&sid_len) = probe.get(43) else {
                            return;
                        };
                        let sid_end = 44usize + usize::from(sid_len);
                        let Some(sid) = probe.get(44..sid_end) else {
                            return;
                        };
                        let flight = build_camo_flight(sid);
                        let _ = sock.write_all(&flight).await;
                        let _keepalive = sock;
                        std::future::pending::<()>().await;
                    });
                }
                Err(_) => return,
            }
        }
    });
    (port, handle)
}

fn build_camo_flight(session_id: &[u8]) -> Vec<u8> {
    debug_assert!(session_id.len() <= 32);
    let mut sh: Vec<u8> = Vec::new();
    sh.extend_from_slice(&[0x03, 0x03]); // legacy_version
    sh.extend_from_slice(&[0x42u8; 32]); // random
    sh.push(u8::try_from(session_id.len()).expect("session id fits u8"));
    sh.extend_from_slice(session_id);
    sh.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    sh.push(0x00); // compression null
    let mut exts: Vec<u8> = Vec::new();
    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share (0x0033): X25519 valid 32-byte entry
    let mut ks_data = vec![0x00, 0x1d, 0x00, 0x20];
    ks_data.push(0x09);
    ks_data.extend_from_slice(&[0x00u8; 31]);
    exts.extend_from_slice(&[0x00, 0x33]);
    exts.extend_from_slice(
        &u16::try_from(ks_data.len())
            .expect("fits u16")
            .to_be_bytes(),
    );
    exts.extend_from_slice(&ks_data);
    sh.extend_from_slice(&u16::try_from(exts.len()).expect("fits u16").to_be_bytes());
    sh.extend_from_slice(&exts);

    let mut flight: Vec<u8> = vec![0x02];
    let n = u32::try_from(sh.len()).expect("fits u32");
    flight.extend_from_slice(&n.to_be_bytes()[1..]);
    flight.extend_from_slice(&sh);

    let mut out: Vec<u8> = vec![0x16, 0x03, 0x03];
    out.extend_from_slice(&u16::try_from(flight.len()).expect("fits u16").to_be_bytes());
    out.extend_from_slice(&flight);
    // CCS record, exactly 6 bytes (Xray tls.go scanner).
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    // App-data records sized to cover the real encrypted flight with slack.
    let sizes = [64u16, 1024, 256, 128];
    for &size in &sizes {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&size.to_be_bytes());
        for j in 0..size {
            out.push(u8::try_from(j & 0xff).expect("masked to u8"));
        }
    }
    out
}

/// Xray-сервер (фикстура — прецедент `xhttp_reality_pool_interop.rs`).
fn spawn_xray(
    bin: &std::path::Path,
    dir: &std::path::Path,
    port: u16,
    dest_port: u16,
    priv_b64: &str,
) -> XrayServer {
    let config_path = dir.join("config.json");
    let config = format!(
        r#"{{
  "log": {{ "loglevel": "debug" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}" }}],
      "decryption": "none"
    }},
    "streamSettings": {{
      "network": "xhttp",
      "xhttpSettings": {{
        "mode": "stream-one",
        "path": "{XHTTP_PATH}"
      }},
      "security": "reality",
      "realitySettings": {{
        "dest": "127.0.0.1:{dest_port}",
        "serverNames": ["localhost"],
        "privateKey": "{priv_b64}",
        "shortIds": ["{SHORT_ID}"],
        "maxTimeDiff": 120000
      }}
    }}
  }}],
  "outbounds": [{{
    "protocol": "freedom",
    "settings": {{
      "firewall": [{{ "action": "allow", "ip": ["127.0.0.1"] }}]
    }}
  }}]
}}"#
    );
    let mut write_ok = false;
    for write_try in 0..10 {
        if std::fs::write(&config_path, &config).is_ok() {
            write_ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(
            100 * u64::try_from(write_try + 1).unwrap_or(1),
        ));
    }
    assert!(write_ok, "write config failed after 10 attempts");
    let child = Command::new(bin)
        .args(["run", "-c"])
        .arg(&config_path)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn xray");
    XrayServer {
        child,
        dir: dir.to_path_buf(),
    }
}

async fn wait_ready(addr: SocketAddr, deadline: Instant) -> std::io::Result<()> {
    loop {
        match timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => {
                if Instant::now() < deadline {
                    continue;
                }
                return Err(e);
            }
            Err(_) => {
                if Instant::now() < deadline {
                    continue;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "xray server not ready",
                ));
            }
        }
    }
}

async fn spawn_xray_with_retry(
    bin: &std::path::Path,
    dir: &std::path::Path,
    dest_port: u16,
    priv_b64: &str,
) -> (XrayServer, u16) {
    for _ in 0..12 {
        let port = free_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut server = spawn_xray(bin, dir, port, dest_port, priv_b64);
        let ready = wait_ready(addr, Instant::now() + Duration::from_secs(3)).await;
        if let (Ok(()), Ok(None)) = (ready, server.child.try_wait()) {
            return (server, port);
        }
        let _ = server.child.kill();
        let _ = server.child.wait();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("xray failed to bind after 12 retries");
}

/// Loopback echo (фикстура — прецедент `xhttp_reality_pool_interop.rs`).
async fn spawn_echo() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("echo port").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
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
    (port, handle)
}

/// СЧЁТЧИК-РЕЛЕЕ: прозрачный TCP-релей клиент → Xray-порт; считает
/// accept-соединения (ДОКАЗАТЕЛЬСТВО переиспользования туннеля: число
/// TCP-соединений клиентской стороны = число установок туннеля —
/// фикстура прецедент `xhttp_reality_pool_interop.rs`).
async fn spawn_counting_relay(
    target_port: u16,
    accepts: Arc<AtomicUsize>,
) -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("relay port").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            accepts.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(("127.0.0.1", target_port)).await else {
                    return;
                };
                let (mut cr, mut cw) = tokio::io::split(client);
                let (mut sr, mut sw) = tokio::io::split(server);
                let up = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut cr, &mut sw).await;
                });
                let down = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                });
                let _ = tokio::join!(up, down);
            });
        }
    });
    (port, handle)
}

/// TLS-конфиг для фетч-диалера: ДЛЯ REALITY-ноги инертен (ноги —
/// рекорд-памп; rustls-клиент не строится).
fn inert_tls() -> Arc<rustls::ClientConfig> {
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("safe default protocol versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth(),
    )
}

/// Специ ноды (reality + xhttp) через релей; `reuse-settings` — блок
/// ПУЛИРУЕМОСТИ (активен — `{}` = дефолты: без лимитов, TTL нет).
fn reality_pool_spec(relay_port: u16, echo_port: u16, pub_b64: &str) -> NodeSpec {
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "127.0.0.1",
        "port": relay_port,
        "tls": true,
        "network": "xhttp",
        "servername": "localhost",
        "reality-opts": {
            "public-key": pub_b64,
            "short-id": SHORT_ID,
        },
        "xhttp-opts": {
            "mode": "",
            "path": XHTTP_PATH,
            "reuse-settings": serde_json::json!({}),
        }
    });
    NodeSpec::from_proxy_json(
        &proxy,
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        },
    )
    .expect("proxy json parses")
}

/// Фетч-диал через поток + байт-точный эхо-даунлинк (транзиентные
/// ретраи лупбэка — документированный класс флаков, прецедент фикстур
/// 4б): диалер консумирует пул ноды из ОБЩЕГО реестра.
async fn fetch_and_echo(
    dialer: &CompositionFetchDialer,
    proxy: &str,
    echo_port: u16,
    payload: &[u8],
) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut stream = None;
    let mut last_err: Option<String> = None;
    while stream.is_none() && Instant::now() < deadline {
        match timeout(
            Duration::from_secs(20),
            dialer.dial(proxy, "127.0.0.1", echo_port),
        )
        .await
        {
            Ok(Ok(s)) => stream = Some(s),
            Ok(Err(err)) => {
                last_err = Some(format!("{err:?}"));
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            Err(_) => {
                last_err = Some("dial timeout".to_owned());
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
    let mut stream =
        stream.unwrap_or_else(|| panic!("fetch dial failed: {}", last_err.unwrap_or_default()));

    let mut sent = 0;
    while sent < payload.len() {
        let n = timeout(Duration::from_secs(20), stream.write(&payload[sent..]))
            .await
            .expect("write within timeout")
            .expect("write payload");
        sent += n;
    }
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 256];
    while echoed.len() < payload.len() {
        let n = timeout(Duration::from_secs(20), stream.read(&mut tmp))
            .await
            .expect("read echo within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(
        echoed, payload,
        "echo mismatch: {echoed:02x?} vs {payload:02x?}"
    );
    // Дроп потока — сессия освобождается (аренда пула); туннель
    // записи пула ПЕРЕЖИВАЕТ (персистентный — 4б).
}

/// 5б: ДВА ПОСЛЕДОВАТЕЛЬНЫХ фетч-диала через ОДИН общий реестр
/// генерации — ОДИН TCP accept (первый диал строит пул ЛЕНИВО из
/// реестра; второй консумирует КЭШ реестра — тот же пул → тот же
/// туннель записи). Таргет туннеля = адрес СЕРВЕРА ноды (релей);
/// таргет потока (эхо-порт) едет VLESS-запросом ВНУТРИ туннеля —
/// семантика 4б (`install_target`).
#[tokio::test]
async fn fetch_dials_share_the_registry_pool() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pub);

    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (echo_port, echo_handle) = spawn_echo().await;
    let (server, xray_port) = spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64).await;
    let accepts = Arc::new(AtomicUsize::new(0));
    let (relay_port, relay_handle) = spawn_counting_relay(xray_port, Arc::clone(&accepts)).await;

    // Генерация фетч-диалера: ОДИН реестр (дисциплина
    // `RuntimeHost::snapshot` — одна генерация = один реестр).
    let spec = reality_pool_spec(relay_port, echo_port, &pub_b64);
    let mut nodes = HashMap::new();
    nodes.insert("node-a".to_owned(), spec);
    let pools = Arc::new(NodePoolRegistry::new());
    let dialer = CompositionFetchDialer::new(
        nodes,
        default_transport().expect("default transport"),
        inert_tls(),
        None,
        Arc::clone(&pools),
        // AUD-T3A-02: карта несущих — пуста (нода без `dialer-proxy`;
        // форма прежняя).
        HashMap::new(),
    );

    // Диал 1: строит пул ЛЕНИВО (реестр: промах → сборка → кэш).
    fetch_and_echo(&dialer, "node-a", echo_port, b"fetch registry phase 1").await;
    // Диал 2: консумирует КЭШ реестра (тот же пул — тот же туннель;
    // пул записи переживает дроп первой сессии — лимиты не выбраны).
    fetch_and_echo(&dialer, "node-a", echo_port, b"fetch registry phase 2").await;

    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "два фетч-диала через ОДИН реестр — ОДИН туннель (один accept)"
    );

    for handle in [dest_accept, echo_handle, relay_handle] {
        handle.abort();
    }
    drop(server);
}
