//! End-to-end interop: VLESS-over-XHTTP **persistent session** through the
//! REALITY record layer — паритет-фоллоу-аут 3 (дизайн утверждён владельцем
//! 01.01): прод-путь `connect_node` → `dial_node_stream` →
//! `connect_xhttp_session` (REALITY-гейт снят) → рекорд-памп КАЖДОЙ ноги
//! (`reality_dial` → owned-туннель → те же h2-драйверы) → реальный Xray
//! сервер (pinned baseline via `AERIS_XRAY_BIN`) → freedom → локальное
//! эхо, байт-точный даунлинк.
//!
//! What this proves (fail-closed chain, no silent fallback):
//! 1. персистентная сессия поверх REALITY работает во ВСЕХ трёх режимах:
//!    stream-one (auto — прод-форма владельца), stream-up и packet-up
//!    (явные — эталонная семантика: auto+reality не резолвится в них);
//! 2. каждая нога сессии — НЕЗАВИСИМОЕ TCP-соединение в туннеле рекорд-
//!    слоя (stream-up/packet-up: GET-downlink + POST-uplink на раздельных
//!    соединениях, спаренные session-id);
//! 3. живой HMAC-верификатор сертификата проходит (успех = пир владеет
//!    REALITY-приватным ключом — ловушка fallback не может подделать);
//! 4. VLESS-фрейминг садится СВЕРХУ сессии (полный прод-стек
//!    `connect_node` — без самописного кодека в тесте).
//!
//! Env-gated on `AERIS_XRAY_BIN` (deterministic skip in CI without Go).
//! Semantics: clean room (D-26) from Xray `splithttp/hub.go` + `reality`
//! package at the pinned baseline.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use aeris_connect::{NodeSpec, TargetSpec, connect_node, default_transport};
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
        "aeris-xhttp-reality-session-{}-{}",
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

/// Camo dest: Xray dials it before parsing the ClientHello. On each real
/// connection: read the ClientHello, echo its session id back in a static
/// TLS 1.3 flight satisfying the Xray scanner (SH version 0303 +
/// supported_versions=0304 + key_share X25519, 6-byte CCS, four 0x17
/// records sized to cover the real encrypted flight).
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
        // Backoff between attempts: gives Windows time to release the
        // port (TIME_WAIT / ephemeral reuse) before the next free_port().
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("xray failed to bind after 12 retries");
}

/// Spawn a loopback echo server (every received chunk echoed verbatim).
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

/// Полный конфиг-путь (форма владельца: xhttp + reality): proxy JSON →
/// `NodeSpec::from_proxy_json`. `client_mode` — режим КЛИЕНТА ("" =
/// auto); серверный режим задаётся фикстурой.
fn reality_spec(port: u16, echo_port: u16, pub_b64: &str, client_mode: &str) -> NodeSpec {
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "127.0.0.1",
        "port": port,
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

/// TLS-конфиг для сессии: ДЛЯ REALITY-сессии инертен (ноги — рекорд-
/// памп; rustls-клиент не строится). Пустой root store: хендшейк на
/// этом пути невозможен даже при смене порядка кода.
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

/// Прод-стек с транзиентными ретраями лупбэка (документированный класс
/// флаков: одиночные ошибки TLS-дешифровки на лупбэке ~5–10% без ретрая
/// — прецедент `xhttp_reality_interop.rs`).
async fn connect_with_retry(
    spec: &NodeSpec,
    echo_data: &[u8],
) -> aeris_vless::client::VlessSession<aeris_connect::TransportStream> {
    let transport = default_transport().expect("default transport");
    let tls = inert_tls();
    let mut session = None;
    let mut last_err: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while session.is_none() && Instant::now() < deadline {
        match timeout(
            Duration::from_secs(20),
            connect_node(spec, &transport, Arc::clone(&tls), None, None),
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

    // Uplink: VLESS-фрейминг (заголовок + тело) — СВЕРХУ сессии
    // (`connect_node` уже отправил заголовок запроса; здесь — данные).
    let mut sent = 0;
    while sent < echo_data.len() {
        let n = timeout(Duration::from_secs(20), session.write(&echo_data[sent..]))
            .await
            .expect("write within timeout")
            .expect("write payload");
        sent += n;
    }
    // Downlink: эхо (заголовок ответа потреблён VlessSession лениво).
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

// ===================== тесты режимов =====================

/// stream-one (AUTO + reality — прод-форма владельца): ОДИН
/// full-duplex обмен в туннеле рекорда; session-id пуст.
#[tokio::test]
async fn xhttp_session_stream_one_reality_against_real_xray() {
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
    let (_server, port) =
        spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64, "stream-one").await;

    // Клиентский режим "" (auto) → stream-one (reality присутствует —
    // эталон `EffectiveMode` @ `config.go:77-89`).
    let spec = reality_spec(port, echo_port, &pub_b64, "");
    let echo_data = b"xhttp reality session stream-one ok 12345";
    connect_with_retry(&spec, echo_data).await;

    dest_accept.abort();
    echo_handle.abort();
}

/// stream-up (ЯВНЫЙ — эталон: auto+reality не резолвится в stream-up):
/// GET-downlink + POST-uplink на РАЗДЕЛЬНЫХ рекорд-туннелях, спаренных
/// session-id; статус GET — до старта POST (эталонная дисциплина).
#[tokio::test]
async fn xhttp_session_stream_up_reality_against_real_xray() {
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
    let (_server, port) =
        spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64, "stream-up").await;

    let spec = reality_spec(port, echo_port, &pub_b64, "stream-up");
    let echo_data = b"xhttp reality session stream-up ok 12345";
    connect_with_retry(&spec, echo_data).await;

    dest_accept.abort();
    echo_handle.abort();
}

/// packet-up (ЯВНЫЙ — эталон: auto+reality не резолвится в packet-up):
/// GET-downlink параллельно + POST-цикл с `seq++` (каждый POST —
/// НОВОЕ рекорд-соединение).
#[tokio::test]
async fn xhttp_session_packet_up_reality_against_real_xray() {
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
    let (_server, port) =
        spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64, "packet-up").await;

    let spec = reality_spec(port, echo_port, &pub_b64, "packet-up");
    let echo_data = b"xhttp reality session packet-up ok 12345";
    connect_with_retry(&spec, echo_data).await;

    dest_accept.abort();
    echo_handle.abort();
}
