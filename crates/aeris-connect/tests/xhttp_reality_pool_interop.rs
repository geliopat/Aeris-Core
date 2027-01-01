//! End-to-end interop: VLESS-over-XHTTP persistent session through the
//! REALITY record layer с ПУЛОМ ног — паритет-фоллоу-аут 4б (решение
//! владельца 01.01: узлы 1/2 — (а)+(а)): прод-путь `connect_node` →
//! `connect_xhttp_session` с пулом ([`xhttp_pool_for_node`]) →
//! [`RealityLeg`]-исполнитель записи пула (ПЕРСИСТЕНТНЫЙ рекорд-
//! туннель + h2-сессия; стримы-обмены мультиплексируются по одному
//! соединению) → реальный Xray сервер (pinned baseline via
//! `AERIS_XRAY_BIN`) → freedom → локальное эхо, байт-точный даунлинк.
//!
//! What this proves (счётчик-релее = ПРЯМОЕ доказательство гипотезы
//! сервера — несколько h2-стримов/сессий на одном h2-соединении):
//! 1. ДВЕ ПОСЛЕДОВАТЕЛЬНЫЕ сессии через ОДИН пул — ОДИН TCP accept
//!    (дифференциал: без пула — два; туннель записи пула переживает
//!    дроп первой сессии — запись не закрыта: лимиты не выбраны);
//! 2. КОНКУРЕНТНЫЕ сессии через ОДИН пул — ОДИН TCP accept (гонка
//!    ленивой установки: установочный мутекс записи — один туннель);
//! 3. TTL (`h-max-reusable-secs`) закрывает запись — следующая сессия
//!    ставит НОВЫЙ туннель (accept +1);
//! 4. H-1 (5а — `h-keep-alive-period`): PING-луп короткого периода
//!    (1s) против реального Xray — туннель НЕ разрушается PING-ами
//!    (обмен после PING-циклов — тот же туннель, accept +0).
//!
//! Env-gated on `AERIS_XRAY_BIN` (deterministic skip in CI without Go).
//! Semantics: clean room (D-26) from Xray `splithttp/hub.go` + `reality`
//! package at the pinned baseline.

#![forbid(unsafe_code)]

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

use aeris_connect::{
    NodeSpec, TargetSpec, XhttpPool, connect_node, default_transport, xhttp_pool_for_node,
};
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
        "aeris-xhttp-reality-pool-{}-{}",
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
/// прецедент `xhttp_reality_session_interop.rs`).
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

/// Xray-сервер (фикстура — прецедент `xhttp_reality_session_interop.rs`).
fn spawn_xray(
    bin: &std::path::Path,
    dir: &std::path::Path,
    port: u16,
    dest_port: u16,
    priv_b64: &str,
    mode: &str,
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
        "mode": "{mode}",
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
    mode: &str,
) -> (XrayServer, u16) {
    for _ in 0..12 {
        let port = free_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut server = spawn_xray(bin, dir, port, dest_port, priv_b64, mode);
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

/// Loopback echo (фикстура — прецедент `xhttp_reality_session_interop.rs`).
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

/// TLS-конфиг для сессии: ДЛЯ REALITY-сессии инертен (ноги — рекорд-
/// памп; rustls-клиент не строится).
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

/// СЧЁТЧИК-РЕЛЕЕ: прозрачный TCP-релей клиент → Xray-порт; считает
/// accept-соединения (ДОКАЗАТЕЛЬСТВО переиспользования туннеля: число
/// TCP-соединений клиентской стороны = число установок туннеля).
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

/// Специ ноды (reality + xhttp) через релей; `reuse` — блок
/// `reuse-settings` (Null = НЕ задан — D-66 п.1; `client_mode` —
/// режим КЛИЕНТА; серверный режим задаётся фикстурой).
fn reality_pool_spec(
    relay_port: u16,
    echo_port: u16,
    pub_b64: &str,
    client_mode: &str,
    reuse: serde_json::Value,
) -> NodeSpec {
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
            "mode": client_mode,
            "path": XHTTP_PATH,
            "reuse-settings": reuse,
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

/// Прод-стек сессионного интеропа с пулом: `connect_node` (+ опция
/// пула) → эхо-данные → даунлинк (транзиентные ретраи лупбэка —
/// документированный класс флаков, прецедент фикстур).
async fn connect_session(
    spec: &NodeSpec,
    tls: &Arc<rustls::ClientConfig>,
    pool: Option<Arc<XhttpPool>>,
    echo_data: &[u8],
) -> aeris_vless::client::VlessSession<aeris_connect::TransportStream> {
    let transport = default_transport().expect("default transport");
    let mut session = None;
    let mut last_err: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while session.is_none() && Instant::now() < deadline {
        match timeout(
            Duration::from_secs(20),
            connect_node(spec, &transport, Arc::clone(tls), None, pool.clone()),
        )
        .await
        {
            Ok(Ok(s)) => session = Some(s),
            Ok(Err(err)) => {
                last_err = Some(format!("{err:?}"));
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            Err(_) => {
                last_err = Some("connect_node timeout".to_owned());
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
    let mut session =
        session.unwrap_or_else(|| panic!("connect_node failed: {}", last_err.unwrap_or_default()));

    let mut sent = 0;
    while sent < echo_data.len() {
        let n = timeout(Duration::from_secs(20), session.write(&echo_data[sent..]))
            .await
            .expect("write within timeout")
            .expect("write payload");
        sent += n;
    }
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 256];
    while echoed.len() < echo_data.len() {
        let n = timeout(Duration::from_secs(20), session.read(&mut tmp))
            .await
            .expect("read echo within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(
        echoed, echo_data,
        "echo mismatch: {echoed:02x?} vs {echo_data:02x?}"
    );
    session
}

/// Общий сетап фикстур (camo + echo + Xray + релей-счётчик):
/// `(relay-порт, echo-порт, счётчик accept, хендлеры фикстур,
/// Xray-сервер, публичный ключ b64)`.
async fn fixture(
    bin: &std::path::Path,
    mode: &str,
) -> (
    u16,
    u16,
    Arc<AtomicUsize>,
    Vec<JoinHandle<()>>,
    XrayServer,
    String,
) {
    let dir = temp_dir();
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pub);

    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (echo_port, echo_handle) = spawn_echo().await;
    let (server, xray_port) = spawn_xray_with_retry(bin, &dir, dest_port, &priv_b64, mode).await;
    let accepts = Arc::new(AtomicUsize::new(0));
    let (relay_port, relay_handle) = spawn_counting_relay(xray_port, Arc::clone(&accepts)).await;
    let handles = vec![dest_accept, echo_handle, relay_handle];
    (relay_port, echo_port, accepts, handles, server, pub_b64)
}

// ===================== тесты =====================

/// ДВЕ ПОСЛЕДОВАТЕЛЬНЫЕ сессии через ОДИН пул — ОДИН TCP accept
/// (дифференциал: без пула — ДВА). ПРЯМОЕ доказательство гипотезы
/// сервера: Xray `splithttp` принимает НЕСКОЛЬКО h2-стримов/сессий на
/// одном h2-соединении (иначе пулируемая нога ломала бы боевой
/// interop).
#[tokio::test]
async fn xhttp_reality_pool_sequential_sessions_share_tunnel() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let (relay_port, echo_port, accepts, handles, _server, pub_b64) =
        fixture(&bin, "stream-one").await;
    let tls = inert_tls();

    // ФАЗА 1 — БЕЗ пула (дисциплина 3/4а: свежий туннель на сессию):
    // две последовательные сессии = ДВА TCP accept.
    let spec_plain =
        reality_pool_spec(relay_port, echo_port, &pub_b64, "", serde_json::Value::Null);
    connect_session(&spec_plain, &tls, None, b"reality pool phase plain 1").await;
    connect_session(&spec_plain, &tls, None, b"reality pool phase plain 2").await;
    let after_plain = accepts.load(Ordering::SeqCst);
    assert_eq!(
        after_plain, 2,
        "без пула: каждая сессия — свежий туннель (два accept)"
    );

    // ФАЗА 2 — С пулом (4б): две последовательные сессии через ОДИН
    // пул = ОДИН TCP accept (запись пула переживает дроп первой
    // сессии — лимиты не выбраны, TTL нет).
    let spec_pooled = reality_pool_spec(relay_port, echo_port, &pub_b64, "", serde_json::json!({}));
    let pool = xhttp_pool_for_node(&spec_pooled, &tls)
        .await
        .expect("pool for node")
        .expect("reuse-settings активны");
    connect_session(
        &spec_pooled,
        &tls,
        Some(Arc::clone(&pool)),
        b"reality pool phase pooled 1",
    )
    .await;
    connect_session(
        &spec_pooled,
        &tls,
        Some(Arc::clone(&pool)),
        b"reality pool phase pooled 2",
    )
    .await;
    let after_pooled = accepts.load(Ordering::SeqCst);
    assert_eq!(
        after_pooled - after_plain,
        1,
        "с пулом: ОДИН туннель на две сессии (один accept)"
    );

    for handle in handles {
        handle.abort();
    }
}

/// КОНКУРЕНТНЫЕ сессии через ОДИН пул — ОДИН TCP accept (гонка
/// ленивой установки записи: установочный мутекс [`RealityLeg`] —
/// первый консумент платит хендшейк, второй ЖДЁТ и переиспользует).
#[tokio::test]
async fn xhttp_reality_pool_concurrent_sessions_share_tunnel() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let (relay_port, echo_port, accepts, handles, _server, pub_b64) =
        fixture(&bin, "stream-one").await;
    let tls = inert_tls();

    let spec = reality_pool_spec(relay_port, echo_port, &pub_b64, "", serde_json::json!({}));
    let pool = xhttp_pool_for_node(&spec, &tls)
        .await
        .expect("pool for node")
        .expect("reuse-settings активны");

    // ДВЕ сессии ОДНОВРЕМЕННО (аренды перекрываются; гонка установки —
    // мутекс записи: один туннель).
    let (_s1, _s2) = tokio::join!(
        connect_session(
            &spec,
            &tls,
            Some(Arc::clone(&pool)),
            b"reality pool concurrent A 12345"
        ),
        connect_session(
            &spec,
            &tls,
            Some(Arc::clone(&pool)),
            b"reality pool concurrent B 12345"
        ),
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "конкурентные сессии — ОДИН туннель записи пула"
    );

    for handle in handles {
        handle.abort();
    }
}

/// TTL (`h-max-reusable-secs`) закрывает запись пула — следующая
/// сессия ставит НОВЫЙ туннель (accept +1): семантика
/// `unreusableAt` @ `reuse.go:103-120` (просроченная запись — закрыть)
/// с исполнителем 4б (дроп записи = разрушение туннеля).
#[tokio::test]
async fn xhttp_reality_pool_ttl_expires_entry() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let (relay_port, echo_port, accepts, handles, _server, pub_b64) =
        fixture(&bin, "stream-one").await;
    let tls = inert_tls();

    let spec = reality_pool_spec(
        relay_port,
        echo_port,
        &pub_b64,
        "",
        serde_json::json!({ "h-max-reusable-secs": "1" }),
    );
    let pool = xhttp_pool_for_node(&spec, &tls)
        .await
        .expect("pool for node")
        .expect("reuse-settings активны");

    connect_session(
        &spec,
        &tls,
        Some(Arc::clone(&pool)),
        b"reality pool ttl before",
    )
    .await;
    // TTL записи — 1s: ждём истечения (запись просрочена; cleanup на
    // следующем acquire закрывает её — туннель разрушается).
    tokio::time::sleep(Duration::from_millis(2200)).await;
    connect_session(
        &spec,
        &tls,
        Some(Arc::clone(&pool)),
        b"reality pool ttl after",
    )
    .await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "TTL закрыл запись — новая сессия поставила НОВЫЙ туннель"
    );

    for handle in handles {
        handle.abort();
    }
}

/// H-1 верификация (паритет-фоллоу-аут 5а — `h-keep-alive-period`;
/// решение владельца 01.01, узлы 3/4): ПУЛИРУЕМАЯ reality-нога с
/// КОРОТКИМ периодом PING (1s) против реального Xray — обмены ЖИВЫ,
/// туннель НЕ разрушается PING-ами.
///
/// Гипотеза H-1 (семантика эталонного `SendPingTimeout` — периодический
/// keep-alive PING через период — исходник форка локально недоступен):
/// - МЕХАНИЗМ (интервал срабатывает) — прямое доказательство юнит-
///   тест `h2_persistent::tests::keepalive_ping_loop_alive` (счётчик
///   успешных PING-циклов; PING-crossing-wire: PONG получен);
/// - TERПИМОСТЬ СЕРВЕРА (здесь): сессия записи живёт через 3 PING-
///   цикла (период 1s), консумент после этого переиспользует ТОТ ЖЕ
///   туннель — ОДИН TCP accept. Если бы PING-и убивали соединение,
///   следующий консумент переустановил бы туннель (accept 2 — провал
///   ассерта) либо обмен упал бы.
#[tokio::test]
async fn xhttp_reality_pool_keepalive_ping_short_period() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let (relay_port, echo_port, accepts, handles, _server, pub_b64) =
        fixture(&bin, "stream-one").await;
    let tls = inert_tls();

    // Период PING — 1s (значение из блока: `>0` → значение в секундах).
    let spec = reality_pool_spec(
        relay_port,
        echo_port,
        &pub_b64,
        "",
        serde_json::json!({ "h-keep-alive-period": 1 }),
    );
    let pool = xhttp_pool_for_node(&spec, &tls)
        .await
        .expect("pool for node")
        .expect("reuse-settings активны");

    // Пред-проверка: сессия работает при активном PING-лупе записи
    // (установка при конструировании — 4б; луп уже тикает).
    let session =
        connect_session(&spec, &tls, Some(Arc::clone(&pool)), b"keepalive pre-check").await;
    // Дроп консумента НЕ гасит луп: запись пула держит сессию
    // (`RealityLeg.session`) — PING-и продолжаются во сне.
    drop(session);
    // 3 PING-цикла (период 1s; первый — через полный период).
    tokio::time::sleep(Duration::from_millis(3300)).await;

    // Обмен ПОСЛЕ PING-циклов — тот же туннель (ОДИН accept).
    connect_session(
        &spec,
        &tls,
        Some(Arc::clone(&pool)),
        b"keepalive after pings",
    )
    .await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "PING-и короткого периода не убивают соединение (ОДИН туннель)"
    );

    for handle in handles {
        handle.abort();
    }
}
