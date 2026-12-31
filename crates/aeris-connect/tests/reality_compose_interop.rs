//! End-to-end interop of the A1 REALITY/TLS protocol compositions against a
//! REAL Xray server (парити-программа Aeris-Core, срез A1).
//!
//! Drives the full connect path for four compositions — Mihomo-style YAML
//! profile → `aeris-config` parse (проверка схемы `reality-opts`/`tls` на
//!(kind ss/vmess/trojan)) → `from_proxy_json` → DNS resolve → TCP →
//! REALITY-туннель ([`aeris_reality::reality_dial`] / rustls TLS) →
//! протокольный хендшейк (VMess AEAD / Trojan / SIP022) → typed session →
//! freedom echo.
//!
//! Композиции:
//! * **VMess+REALITY** (TCP) — паритет mihomo `vmess.go` `reality-opts`;
//! * **Trojan+REALITY** (TCP) — паритет mihomo `trojan.go` `reality-opts`;
//! * **SS2022+REALITY** (TCP) — паритет Xray `streamSettings` на ss-аутбаунде
//!   (dialer-level обёртка `proxy/shadowsocks/client.go:70`); mihomo
//!   `ShadowSocksOption` фичи не имеет — задокументированное расширение
//!   сверх mihomo-поверхности (основание — Xray-эталон, AGENTS §2);
//! * **SS2022+TLS** (TCP) — паритет Xray `streamSettings security=tls`;
//!   mihomo TLS-поля не имеет — расширение сверх mihomo.
//!
//! REALITY на стороне Xray — обёртка ТРАНСПОРТНОГО уровня
//! (`transport/internet/raw/hub.go:112` `reality.Server`): протокол
//! инбаунда для неё не важен, поэтому матрица композиций достижима против
//! реального Xray (пин-базлайн `cb0b20e`).
//!
//! Scope note: VMess+REALITY покрывает TCP-эхо + UDP-ассоциацию
//! (команда 2 — датаграммы чанками внутри туннеля; Xray VMess-инбаунд
//! поддерживает обе команды), Trojan+REALITY — TCP-эхо + UDP-ассоциацию
//! (команда 3 — пер-пакетная адресация). XUDP/packet-addr VMess-сессии
//! остаются oracle-proven на wire-уровне (инбаунд Xray v26 не имеет
//! серверной поддержки — прецедент `vmess_interop.rs`). UDP-путь
//! ss2022-композиций НЕ меняется: SIP022-датаграммы никогда не ездят
//! поверх TLS/REALITY-стрима (решение среза).
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! by `tools/run-xray-interop.ps1` (see `upstream/sources.json`). Reference
//! code is a black-box server only; nothing is ported.
//!
//! Skipped when `AERIS_XRAY_BIN` is unset (CI has no Go toolchain). Run
//! locally via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{
    Shadowsocks2022NodeSpec, TargetSpec, TrojanNodeSpec, VmessNodeSpec,
    connect_shadowsocks2022_reality, connect_shadowsocks2022_tls, connect_trojan_reality,
    connect_trojan_reality_udp, connect_vmess_reality, connect_vmess_reality_udp,
    default_transport,
};
use base64::Engine as _;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use torajs_crypto::x25519::SecretKey as X25519SecretKey;

/// Synthetic UUID (documented test account, same as the other interops).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
/// Documented test password (never a real credential — AGENTS §2).
const TROJAN_PASSWORD: &str = "trojan-compose-test-password";
/// Fixed test server key vector (any 32 bytes are valid; RFC 7748 clamps).
const SERVER_PRIVATE_KEY: [u8; 32] = [0x5d; 32];
const SHORT_ID_HEX: &str = "0123456789abcdef";

/// One ss2022 method case (same registry subset as `ss2022_interop.rs`:
/// здесь доказываются КОМПОЗИЦИИ, реестр методов покрыт raw-интеропом —
/// но дизайн-гейт A1 требует ×3 метода и в композициях).
struct MethodCase {
    method: &'static str,
    key_len: usize,
    fill: u8,
    wrong_fill: u8,
}

const CASES: [MethodCase; 3] = [
    MethodCase {
        method: "2022-blake3-aes-128-gcm",
        key_len: 16,
        fill: 0x11,
        wrong_fill: 0xa1,
    },
    MethodCase {
        method: "2022-blake3-aes-256-gcm",
        key_len: 32,
        fill: 0x22,
        wrong_fill: 0xa2,
    },
    MethodCase {
        method: "2022-blake3-chacha20-poly1305",
        key_len: 32,
        fill: 0x33,
        wrong_fill: 0xa3,
    },
];

/// The test PSK (strict base64 of the method key length).
fn psk_b64(fill: u8, key_len: usize) -> String {
    base64::engine::general_purpose::STANDARD.encode([fill; 32].split_at(key_len).0)
}

/// Trojan UDP wire ceiling (прецедент `trojan_interop.rs::MAX_DATAGRAM`).
const TROJAN_MAX_DATAGRAM: usize = 8192;

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-reality-compose-interop-{}-{nanos}",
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

/// Windows paths must be JSON-escaped inside the Xray config literals.
fn json_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "\\\\")
}

/// REALITY server keypair: private key for the Xray config (base64url) and
/// the public key for the client profile. Same vector as `reality_interop.rs`.
fn reality_keys() -> (String, String) {
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pub);
    (priv_b64, pub_b64)
}

/// Static TLS 1.3 camouflage flight satisfying Xray's dest scan
/// (`tls.go:330-381`): SH (version 0303, suite 0x1301, key_share X25519),
/// CCS exactly 6 bytes, four 0x17 records sized to cover Xray's encrypted
/// flight (negative padding guard `conn.go:551-582`). Byte layout mirrors
/// `reality_interop.rs::build_camo_flight`.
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
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions
    let mut ks_data = vec![0x00, 0x1d, 0x00, 0x20]; // key_share X25519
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
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); // CCS
    for &size in &[64u16, 1024, 256, 128] {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&size.to_be_bytes());
        for j in 0..size {
            out.push(u8::try_from(j & 0xff).expect("masked to u8"));
        }
    }
    out
}

async fn spawn_camo_dest() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("camo listener addr").port();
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
                        // ClientHello record layout: sid_len at offset 43.
                        if n < 44 {
                            return;
                        }
                        let Some(&sid_len) = probe.get(43) else {
                            return;
                        };
                        let Some(sid_end) = 44usize.checked_add(usize::from(sid_len)) else {
                            return;
                        };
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

/// Bind a loopback listener, retrying on address collision (sibling tests /
/// ephemeral-port races — same rationale as `reality_interop.rs`).
async fn bind_loopback(attempts: u8) -> tokio::net::TcpListener {
    let mut last_err = None;
    for _ in 0..attempts {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(err) => last_err = Some(err),
        }
    }
    panic!("bind loopback failed after {attempts} attempts: {last_err:?}");
}

/// TCP echo server on loopback (same pattern as `ss2022_interop.rs`).
async fn spawn_tcp_echo() -> (u16, JoinHandle<()>) {
    let echo = bind_loopback(10).await;
    let echo_port = echo.local_addr().expect("echo port").port();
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
    (echo_port, task)
}

/// UDP echo server on loopback (datagram in → same datagram out). The
/// buffer covers the trojan UDP wire ceiling (`TROJAN_MAX_DATAGRAM`) —
/// `recv_from` truncates silently on a smaller buffer.
async fn spawn_udp_echo() -> (u16, JoinHandle<()>) {
    let udp_echo = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind udp echo");
    let udp_echo_port = udp_echo.local_addr().expect("udp echo port").port();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; TROJAN_MAX_DATAGRAM];
        loop {
            let (n, peer) = match udp_echo.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            if udp_echo.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    (udp_echo_port, task)
}

async fn wait_ready(addr: SocketAddr, deadline: std::time::Instant) -> std::io::Result<()> {
    loop {
        match timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) if std::time::Instant::now() < deadline => continue,
            Ok(Err(e)) => return Err(e),
            Err(_) if std::time::Instant::now() < deadline => continue,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "xray server not ready",
                ));
            }
        }
    }
}

/// Start the Xray server with the bind-retry loop: a sibling test process
/// can claim the chosen `free_port()` between probe and bind; retry on
/// fresh ports until the process stays up and answers connects (same
/// rationale as `reality_interop.rs::spawn_xray_with_retry`).
async fn start_xray(
    dir: &std::path::Path,
    bin: &std::path::Path,
    build_config: impl Fn(u16) -> String,
) -> (u16, XrayServer) {
    let config_path = dir.join("config.json");
    for attempt in 0..12 {
        let port = free_port();
        let config = build_config(port);
        // Transient fs errors (AV scan / handle contention) must not flake.
        // The last error is reported: NotFound (снесённый каталог) и
        // Access Denied (AV) лечатся по-разному.
        let mut write_ok = false;
        let mut last_err: Option<std::io::Error> = None;
        for write_try in 0..10 {
            match std::fs::write(&config_path, &config) {
                Ok(()) => {
                    write_ok = true;
                    break;
                }
                Err(err) => last_err = Some(err),
            }
            tokio::time::sleep(Duration::from_millis(
                100 * u64::try_from(write_try + 1).unwrap_or(1),
            ))
            .await;
        }
        if !write_ok {
            eprintln!(
                "config write failed on attempt {attempt}: {:?}; retrying",
                last_err.map(|e| e.kind())
            );
            continue;
        }
        let mut child = Command::new(bin)
            .args(["run", "-c"])
            .arg(&config_path)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn xray");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let ready = wait_ready(addr, std::time::Instant::now() + Duration::from_secs(3)).await;
        if let (Ok(()), Ok(None)) = (ready, child.try_wait()) {
            return (
                port,
                XrayServer {
                    child,
                    dir: dir.to_path_buf(),
                },
            );
        }
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("attempt {attempt}: xray did not bind on port {port}; retrying");
        // Backoff between attempts: gives Windows time to release the port
        // (TIME_WAIT / ephemeral reuse) before the next free_port().
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("xray failed to bind after 12 retries");
}

/// Xray config: inbound с указанным протокольным блоком + REALITY
/// streamSettings + freedom outbound с явным loopback-разрешением
/// (Xray 26.x default private-address block иначе отверг бы эхо-цель).
fn reality_xray_config(port: u16, dest_port: u16, priv_b64: &str, protocol_block: &str) -> String {
    format!(
        r#"{{
  "log": {{ "loglevel": "debug" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    {protocol_block}
    "streamSettings": {{
      "network": "raw",
      "security": "reality",
      "realitySettings": {{
        "show": true,
        "dest": "127.0.0.1:{dest_port}",
        "serverNames": ["localhost"],
        "privateKey": "{priv_b64}",
        "shortIds": ["{SHORT_ID_HEX}"],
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
    )
}

fn vmess_inbound_block() -> String {
    format!(
        "\"protocol\": \"vmess\",\n    \"settings\": {{ \"clients\": [ {{ \"id\": \"{ACCOUNT_UUID}\" }} ] }},"
    )
}

fn trojan_inbound_block() -> String {
    format!(
        "\"protocol\": \"trojan\",\n    \"settings\": {{ \"clients\": [ {{ \"password\": \"{TROJAN_PASSWORD}\" }} ] }},"
    )
}

fn ss_inbound_block(method: &str, psk: &str) -> String {
    format!(
        "\"protocol\": \"shadowsocks\",\n    \"settings\": {{ \"method\": \"{method}\", \"password\": \"{psk}\", \"network\": [\"tcp\"] }},"
    )
}

/// Xray config для SS2022+TLS: ss-инбаунд + TLS streamSettings (сертификат
/// rcgen; клиентский rustls доверяет тому же DER).
fn ss_tls_xray_config(
    port: u16,
    cert_path: &str,
    key_path: &str,
    method: &str,
    psk: &str,
) -> String {
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "shadowsocks",
    "settings": {{
      "method": "{method}",
      "password": "{psk}",
      "network": ["tcp"]
    }},
    "streamSettings": {{
      "network": "raw",
      "security": "tls",
      "tlsSettings": {{
        "certificates": [ {{ "certificateFile": "{cert_path}", "keyFile": "{key_path}" }} ]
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
    )
}

/// Mihomo-style YAML profile (парсер — `aeris-config`; полный
/// config→connect путь, как в `vmess_interop.rs`).
fn write_profile(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let profile_path = dir.join("profile.yaml");
    let profile = format!("mixed-port: 7890\nproxies:\n  - name: {name}\n{body}");
    std::fs::write(&profile_path, &profile).expect("write profile");
    profile_path
}

fn one_proxy(document: &aeris_config::ConfigDocument) -> serde_json::Value {
    let proxies = document.proxies().expect("proxies array present");
    assert_eq!(proxies.len(), 1, "expected exactly one proxy");
    proxies[0].clone()
}

fn test_tls_config(cert_der: CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// One echo round-trip through a typed session (у VMess/Trojan/ss2022-
/// сессий — inherent `write`/`read`, НЕ трейты `AsyncRead/AsyncWrite`,
/// поэтому макрос, а не generic-функция). Большой payload доказывает
/// чанкинг сквозь pump-туннель (64KiB write-труба / 16KiB read-чанки).
macro_rules! echo_round_trip {
    ($session:expr, $payload:expr, $ctx:expr) => {{
        $session.write($payload).await.expect("write payload");
        let echoed = {
            let mut echoed = Vec::new();
            let mut tmp = [0u8; 4096];
            while echoed.len() < $payload.len() {
                let n = timeout(Duration::from_secs(30), $session.read(&mut tmp))
                    .await
                    .expect("read echo within timeout")
                    .expect("read echo");
                assert!(n > 0, "{}: unexpected EOF before full echo", $ctx);
                echoed.extend_from_slice(&tmp[..n]);
            }
            echoed
        };
        // `.to_vec()` нормализует обе формы payload (`&[u8; N]` и
        // `&Vec<u8>` — единый тип сравнения).
        assert_eq!(echoed, $payload.to_vec(), "{}: echo mismatch", $ctx);
    }};
}

// ---------------------------------------------------------------------------
// VMess+REALITY (TCP + UDP-ассоциация)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vmess_reality_interop() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    let (priv_b64, pub_b64) = reality_keys();
    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (echo_port, echo_handle) = spawn_tcp_echo().await;
    let (port, _server) = start_xray(&dir, &bin, |port| {
        reality_xray_config(port, dest_port, &priv_b64, &vmess_inbound_block())
    })
    .await;

    let profile_path = write_profile(
        &dir,
        "test-vmess-reality",
        &format!(
            "    type: vmess\n    server: 127.0.0.1\n    port: {port}\n    uuid: {ACCOUNT_UUID}\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: localhost\n    network: tcp\n    udp: true\n    reality-opts:\n      public-key: \"{pub_b64}\"\n      short-id: \"{SHORT_ID_HEX}\"\n"
        ),
    );
    let document = aeris_config::ConfigDocument::read(&profile_path).expect("parse profile");
    let proxy = one_proxy(&document);
    let tcp_target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = VmessNodeSpec::from_proxy_json(&proxy, tcp_target).expect("map proxy to vmess spec");
    assert!(spec.reality.is_some(), "reality-opts must parse");
    assert!(spec.udp, "profile carries udp: true");

    // TCP-фаза: VMess AEAD-хендшейк + данные сквозь REALITY-туннель.
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_vmess_reality(
            &spec,
            std::time::Instant::now() + Duration::from_secs(20),
            None,
        ),
    )
    .await
    .expect("connect_vmess_reality within timeout")
    .expect("connect_vmess_reality over real xray");

    echo_round_trip!(session, b"vmess-over-reality-echo", "vmess+reality tcp");
    drop(session);

    // UDP-фаза: VMess-ассоциация (команда 2) — датаграммы ЧАНКАМИ внутри
    // туннеля (Xray VMess-инбаунд поддерживает обе команды; XUDP-фреймы —
    // отдельная история, oracle-proven на wire-уровне).
    let (udp_echo_port, udp_echo_handle) = spawn_udp_echo().await;
    let udp_target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: udp_echo_port,
    };
    let udp_spec = VmessNodeSpec::from_proxy_json(&proxy, udp_target).expect("udp vmess spec");
    let mut udp_session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_vmess_reality_udp(
            &udp_spec,
            std::time::Instant::now() + Duration::from_secs(20),
            None,
        ),
    )
    .await
    .expect("connect_vmess_reality_udp within timeout")
    .expect("connect_vmess_reality_udp over real xray");

    // Две датаграммы: малая + граничная (прецедент `vmess_interop.rs`).
    for i in 0..2u8 {
        let payload = vec![i; 64 + usize::from(i)];
        udp_session.send(&payload).await.expect("send udp datagram");
        let echoed = tokio::time::timeout(Duration::from_secs(30), udp_session.recv())
            .await
            .expect("recv udp within timeout")
            .expect("recv udp datagram");
        assert_eq!(echoed, payload, "vmess+reality udp datagram {i} echo");
    }

    dest_accept.abort();
    echo_handle.abort();
    udp_echo_handle.abort();
}

// ---------------------------------------------------------------------------
// Trojan+REALITY (TCP + UDP-ассоциация)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn trojan_reality_interop() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    let (priv_b64, pub_b64) = reality_keys();
    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (echo_port, echo_handle) = spawn_tcp_echo().await;
    let (port, _server) = start_xray(&dir, &bin, |port| {
        reality_xray_config(port, dest_port, &priv_b64, &trojan_inbound_block())
    })
    .await;

    let profile_path = write_profile(
        &dir,
        "test-trojan-reality",
        // A1-нюанс полей: trojan-карты несут SNI в `sni` (НЕ
        // `servername` — разделение адаптеров mihomo, Aeris
        // зеркалит; прецедент `trojan_interop.rs`).
        &format!(
            "    type: trojan\n    server: 127.0.0.1\n    port: {port}\n    password: \"{TROJAN_PASSWORD}\"\n    tls: true\n    sni: localhost\n    network: tcp\n    udp: true\n    reality-opts:\n      public-key: \"{pub_b64}\"\n      short-id: \"{SHORT_ID_HEX}\"\n"
        ),
    );
    let document = aeris_config::ConfigDocument::read(&profile_path).expect("parse profile");
    let proxy = one_proxy(&document);
    let tcp_target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = TrojanNodeSpec::from_proxy_json(&proxy, tcp_target).expect("map proxy");
    assert!(spec.reality.is_some(), "reality-opts must parse");
    assert!(spec.udp, "profile carries udp: true");

    // TCP-фаза: trojan-хендшейк + данные сквозь REALITY-туннель.
    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_trojan_reality(
            &spec,
            std::time::Instant::now() + Duration::from_secs(20),
            None,
        ),
    )
    .await
    .expect("connect_trojan_reality within timeout")
    .expect("connect_trojan_reality over real xray");

    echo_round_trip!(session, b"trojan-over-reality-echo", "trojan+reality tcp");
    drop(session);

    // UDP-фаза: trojan-ассоциация (команда 3) — ПЕР-ПАКЕТНАЯ адресация
    // датаграмм стрим-чанками внутри туннеля (прецедент
    // `trojan_interop.rs`: 17 / 4096 байт, wire-потолок 8192).
    let (udp_echo_port, udp_echo_handle) = spawn_udp_echo().await;
    let udp_target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: udp_echo_port,
    };
    let udp_spec = TrojanNodeSpec::from_proxy_json(&proxy, udp_target).expect("udp trojan spec");
    let mut udp_session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_trojan_reality_udp(
            &udp_spec,
            std::time::Instant::now() + Duration::from_secs(20),
            None,
        ),
    )
    .await
    .expect("connect_trojan_reality_udp within timeout")
    .expect("connect_trojan_reality_udp over real xray");

    let small = b"trojan-udp-over-reality"; // 25 B — в пределах 17/4096-гейта
    udp_session.send(small).await.expect("send small");
    let (_, sport, payload) = tokio::time::timeout(Duration::from_secs(30), udp_session.recv())
        .await
        .expect("recv within timeout")
        .expect("recv datagram");
    assert_eq!(payload, small, "trojan+reality udp small echo");
    assert_eq!(
        sport, udp_echo_port,
        "trojan+reality udp echoed source port"
    );
    // (source-адрес — взгляд эхо-сервера; адрес-кодек trojan покрыт
    // `trojan_interop.rs` — здесь важен путь ЧЕРЕЗ туннель.)

    let big = vec![0xabu8; 4096];
    udp_session.send(&big).await.expect("send big");
    let (_, _, payload) = tokio::time::timeout(Duration::from_secs(30), udp_session.recv())
        .await
        .expect("recv big within timeout")
        .expect("recv big datagram");
    assert_eq!(payload, big, "trojan+reality udp big echo");

    dest_accept.abort();
    echo_handle.abort();
    udp_echo_handle.abort();
}

// ---------------------------------------------------------------------------
// SS2022+REALITY (TCP; ×3 метода + неверный PSK)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ss2022_reality_interop() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let (priv_b64, pub_b64) = reality_keys();
    let (dest_port, dest_accept) = spawn_camo_dest().await;

    // A1-гейт схемы: `reality-opts` на ss-карточке принимается
    // `aeris-config` (расширение сверх mihomo-поверхности по
    // Xray-эталону) — этот тест доказывает его сквозным путём.
    // Дизайн-гейт A1: TCP-эхо ×3 метода + неверный PSK.
    // NOTE: каталог — НА итерацию: `XrayServer::drop` сносит свой
    // `dir` (remove_dir_all), переиспользование между CASES убило бы
    // последующие записи конфига (NotFound, а не транзиентный сбой).
    for case in &CASES {
        let ctx = format!("ss2022+reality ({})", case.method);
        let dir = temp_dir();
        let psk = psk_b64(case.fill, case.key_len);
        let (echo_port, echo_handle) = spawn_tcp_echo().await;
        let (port, _server) = start_xray(&dir, &bin, |port| {
            reality_xray_config(
                port,
                dest_port,
                &priv_b64,
                &ss_inbound_block(case.method, &psk),
            )
        })
        .await;

        let profile_path = write_profile(
            &dir,
            "test-ss2022-reality",
            &format!(
                "    type: ss2022\n    server: 127.0.0.1\n    port: {port}\n    cipher: {}\n    password: \"{psk}\"\n    tls: true\n    servername: localhost\n    reality-opts:\n      public-key: \"{pub_b64}\"\n      short-id: \"{SHORT_ID_HEX}\"\n",
                case.method
            ),
        );
        let target = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        };
        let document = aeris_config::ConfigDocument::read(&profile_path).expect("parse profile");
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(&one_proxy(&document), target)
            .expect("map proxy to ss2022 spec");
        assert!(spec.reality.is_some(), "{ctx}: reality-opts must parse");
        assert!(spec.tls, "{ctx}: tls: true required by the composition");

        let mut session = tokio::time::timeout(
            Duration::from_secs(30),
            connect_shadowsocks2022_reality(
                &spec,
                std::time::Instant::now() + Duration::from_secs(20),
                None,
            ),
        )
        .await
        .expect("connect_shadowsocks2022_reality within timeout")
        .expect("connect_shadowsocks2022_reality over real xray");

        echo_round_trip!(session, b"ss2022-over-reality-echo", &ctx);
        // Большой payload — чанкинг сквозь pump-туннель (64KiB write-
        // труба / 16KiB read-чанки).
        let big = vec![0xcdu8; 40_000];
        echo_round_trip!(session, &big, &format!("{ctx} big"));
        drop(session);

        // Неверный PSK (валидной длины, иные байты): REALITY-туннель
        // устанавливается (ключи валидны), но SIP022-хендшейк
        // отвергается сервером — валидный ответ NEVER возможен
        // (прецедент `ss2022_interop.rs::
        // connect_ss2022_tcp_rejects_wrong_psk_all_methods`).
        let wrong_psk = psk_b64(case.wrong_fill, case.key_len);
        let wrong_profile = write_profile(
            &dir,
            "test-ss2022-reality-wrong-psk",
            &format!(
                "    type: ss2022\n    server: 127.0.0.1\n    port: {port}\n    cipher: {}\n    password: \"{wrong_psk}\"\n    tls: true\n    servername: localhost\n    reality-opts:\n      public-key: \"{pub_b64}\"\n      short-id: \"{SHORT_ID_HEX}\"\n",
                case.method
            ),
        );
        let wrong_document =
            aeris_config::ConfigDocument::read(&wrong_profile).expect("parse wrong-psk profile");
        // Цель — discard-порт: отвержение происходит ДО данных.
        let wrong_spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &one_proxy(&wrong_document),
            TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 9,
            },
        )
        .expect("map wrong-psk proxy");
        let outcome = tokio::time::timeout(Duration::from_secs(15), async {
            let mut session = match connect_shadowsocks2022_reality(
                &wrong_spec,
                std::time::Instant::now() + Duration::from_secs(10),
                None,
            )
            .await
            {
                Ok(session) => session,
                Err(_) => return false,
            };
            let mut buf = [0u8; 64];
            session.read(&mut buf).await.is_ok()
        })
        .await;
        assert!(
            matches!(outcome, Err(_) | Ok(false)),
            "{ctx}: wrong PSK must be rejected (no valid response)"
        );

        echo_handle.abort();
    }

    dest_accept.abort();
}

// ---------------------------------------------------------------------------
// SS2022+TLS (TCP; ×3 метода)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ss2022_tls_interop() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    // Дизайн-гейт A1: TCP-эхо ×3 метода (SNI/доверие от метода не
    // зависят — но сертификат ПЕРЕЗАПИСЫВАЕТСЯ в каталог каждой
    // итерации: `XrayServer::drop` сносит свой `dir`).
    for case in &CASES {
        let ctx = format!("ss2022+tls ({})", case.method);
        let dir = temp_dir();
        let cert_path = dir.join("server.pem");
        let key_path = dir.join("server-key.pem");
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
        std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
        let cert_der: CertificateDer<'static> = certified.cert.der().clone();
        let psk = psk_b64(case.fill, case.key_len);
        let (echo_port, echo_handle) = spawn_tcp_echo().await;
        let (port, _server) = start_xray(&dir, &bin, |port| {
            ss_tls_xray_config(
                port,
                &json_path(&cert_path),
                &json_path(&key_path),
                case.method,
                &psk,
            )
        })
        .await;

        let profile_path = write_profile(
            &dir,
            "test-ss2022-tls",
            &format!(
                "    type: ss2022\n    server: 127.0.0.1\n    port: {port}\n    cipher: {}\n    password: \"{psk}\"\n    tls: true\n    servername: localhost\n",
                case.method
            ),
        );
        let target = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        };
        let document = aeris_config::ConfigDocument::read(&profile_path).expect("parse profile");
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(&one_proxy(&document), target)
            .expect("map proxy to ss2022 spec");
        assert!(spec.reality.is_none(), "{ctx}: TLS-композиция без REALITY");

        let transport = default_transport().expect("default transport");
        let mut session = tokio::time::timeout(
            Duration::from_secs(30),
            connect_shadowsocks2022_tls(&spec, &transport, test_tls_config(cert_der.clone()), None),
        )
        .await
        .expect("connect_shadowsocks2022_tls within timeout")
        .expect("connect_shadowsocks2022_tls over real xray");

        echo_round_trip!(session, b"ss2022-over-tls-echo", &ctx);

        echo_handle.abort();
    }
}
