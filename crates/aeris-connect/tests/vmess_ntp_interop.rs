//! End-to-end interop of the A3 VMess NTP-time slice against a REAL Xray
//! server (парити-программа Aeris-Core, срез A3).
//!
//! Proves the offset store reaches the wire and the server gates on it:
//!
//! 1. **Correct time via the sync service** — a local fake NTP responder
//!    (skew 0) drives `aeris_ntp::service`; once the offset settles,
//!    `connect_vmess` succeeds (the wiring never breaks the default path);
//! 2. **Skew rejection** — offset ±150 s (beyond the Xray VMess AEAD window
//!    ±120 s, `proxy/vmess/aead/authid.go:110`) → the server rejects the
//!    auth timestamp and closes the connection (the VMess client completes
//!    `connect` after sending the request; the rejection surfaces on the
//!    first I/O); offset 0 → success. This is the injection proof: the
//!    ONLY changed variable is the offset store that feeds
//!    `HandshakeMaterial::generate_with_time` through `aeris_ntp::now_unix()`;
//! 3. **REALITY `maxTimeDiff`** — an Xray REALITY inbound gated at 30 s
//!    (`realitySettings.maxTimeDiff`, server policy `xtls/reality tls.go`,
//!    default 0 = disabled) rejects the session-ID timestamp sealed with a
//!    -60 s offset (server falls back to `dest` → the client handshake
//!    fails); offset 0 → success. Parity: mihomo seals the session-ID
//!    timestamp through `ntp.Now` (`component/tls/reality.go`).
//!
//! The global offset store is process-global (mihomo parity), so the tests
//! serialize through an async-aware mutex; the orchestrator additionally
//! runs the file with `--test-threads=1`.
//!
//! Provenance: the server binary is built from the pinned Xray-core
//! baseline by `tools/run-xray-interop.ps1` (see `upstream/sources.json`).
//! Reference code is a black-box server only; nothing is ported.
//!
//! Skipped when `AERIS_XRAY_BIN` is unset (CI has no Go toolchain). Run
//! locally via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{
    TargetSpec, VmessNodeSpec, connect_vmess, connect_vmess_reality, default_transport,
};
use aeris_ntp::{NtpServiceConfig, get_offset_nanos, set_offset, spawn as ntp_spawn};
use base64::Engine as _;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use torajs_crypto::x25519::SecretKey as X25519SecretKey;

/// Synthetic UUID (documented test account, same as the other interops).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";
/// Fixed test server key vector (any 32 bytes are valid; RFC 7748 clamps).
const SERVER_PRIVATE_KEY: [u8; 32] = [0x5d; 32];
const SHORT_ID_HEX: &str = "0123456789abcdef";

/// Serializes the tests (global offset store + ephemeral-port contention).
static SERIAL: Mutex<()> = Mutex::const_new(());

/// The VMess AEAD window (Xray `aead/authid.go:110`: |t - now| > 120 s).
/// The skew proof sits deliberately beyond it.
const VMESS_WINDOW_SECS: i64 = 120;
/// Skew used in the rejection proof (window + margin).
const SKEW_SECS: i64 = VMESS_WINDOW_SECS + 30;
/// REALITY server gate used in scenario 3 (milliseconds).
const REALITY_MAX_TIME_DIFF_MS: i64 = 30_000;
/// REALITY session-ID skew (beyond the 30 s gate).
const REALITY_SKEW_SECS: i64 = 60;

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-vmess-ntp-interop-{}-{nanos}",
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

/// Xray config: VMess inbound (AEAD-only client, alterId 0) over TLS +
/// freedom outbound with an explicit loopback firewall allow (same shape as
/// `vmess_interop.rs`).
fn vmess_tls_xray_config(port: u16, cert: &str, key: &str) -> String {
    format!(
        r#"{{
  "log": {{ "loglevel": "info" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vmess",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}", "alterId": 0, "level": 0 }}]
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
}}"#
    )
}

/// Xray config: VMess inbound under a REALITY stream wrapper gated by
/// `maxTimeDiff` (milliseconds; same shape as `reality_compose_interop.rs`,
/// gate tightened from 120 s to 30 s for the skew proof).
fn reality_xray_config(port: u16, dest_port: u16, priv_b64: &str) -> String {
    format!(
        r#"{{
  "log": {{ "loglevel": "debug" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vmess",
    "settings": {{ "clients": [ {{ "id": "{ACCOUNT_UUID}" }} ] }},
    "streamSettings": {{
      "network": "raw",
      "security": "reality",
      "realitySettings": {{
        "show": true,
        "dest": "127.0.0.1:{dest_port}",
        "serverNames": ["localhost"],
        "privateKey": "{priv_b64}",
        "shortIds": ["{SHORT_ID_HEX}"],
        "maxTimeDiff": {REALITY_MAX_TIME_DIFF_MS}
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

/// Start the Xray server with the bind-retry loop (transient Windows
/// ephemeral-port collisions must not flake the suite; same rationale as
/// `reality_compose_interop.rs`).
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
            .expect("spawn xray");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let ready = wait_ready(addr, std::time::Instant::now() + Duration::from_secs(3)).await;
        if ready && matches!(child.try_wait(), Ok(None)) {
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
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("xray failed to bind after 12 retries");
}

/// Readiness probe: connects until the deadline passes.
async fn wait_ready(addr: SocketAddr, deadline: std::time::Instant) -> bool {
    loop {
        match timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(_)) => return true,
            Ok(Err(_)) | Err(_) if std::time::Instant::now() < deadline => continue,
            _ => return false,
        }
    }
}

/// REALITY server keypair (same vector as `reality_compose_interop.rs`).
fn reality_keys() -> (String, String) {
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pub);
    (priv_b64, pub_b64)
}

/// Bind a loopback listener, retrying on address collision (same rationale
/// as `reality_compose_interop.rs`).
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

/// TCP echo server on loopback.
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

/// Wait until `pred` holds or the deadline passes.
async fn wait_until(pred: impl Fn() -> bool, dur: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + dur;
    loop {
        if pred() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Current Unix time in seconds (test-side system clock).
fn now_unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs(),
    )
    .unwrap_or(i64::MAX)
}

/// Q32.32 encoding of whole seconds since the NTP epoch.
fn q32_secs(since_1900: i64) -> [u8; 8] {
    let secs = u32::try_from(since_1900).expect("test timestamp fits u32");
    (u64::from(secs) << 32).to_be_bytes()
}

/// Spawn a local fake NTP responder answering with `now + skew_secs`
/// (whole seconds; the quantization tolerance in the assertions absorbs
/// the sub-second jitter).
async fn spawn_fake_ntp(skew_secs: i64) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind fake ntp");
    let addr = socket.local_addr().expect("fake ntp addr");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if n < 48 || buf[0] & 0x07 != 3 || (buf[0] >> 3) & 0x07 != 4 {
                continue;
            }
            let now = now_unix_secs() + skew_secs;
            let mut resp = [0u8; 48];
            resp[0] = 0x24; // leap=0, version=4, mode=4 (server)
            resp[1] = 2; // stratum 2
            // RFC 5905 layout: ReceiveTime bytes 32..=39, TransmitTime
            // bytes 40..=47; seconds since the NTP epoch.
            resp[32..40].copy_from_slice(&q32_secs(now + aeris_ntp::sntp::NTP_EPOCH_TO_UNIX_SECS));
            resp[40..48].copy_from_slice(&q32_secs(now + aeris_ntp::sntp::NTP_EPOCH_TO_UNIX_SECS));
            if socket.send_to(&resp, peer).await.is_err() {
                break;
            }
        }
    });
    (addr, task)
}

/// Mihomo-style YAML profile with one VMess node (TCP, no REALITY).
fn write_vmess_profile(dir: &std::path::Path, port: u16) -> PathBuf {
    let profile_path = dir.join("profile.yaml");
    let profile = format!(
        "mixed-port: 7890\nproxies:\n  - name: test-vmess-node\n    type: vmess\n    server: localhost\n    port: {port}\n    uuid: {ACCOUNT_UUID}\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: localhost\n    network: tcp\n    udp: false\n"
    );
    std::fs::write(&profile_path, &profile).expect("write profile");
    profile_path
}

/// Mihomo-style YAML profile with one VMess+REALITY node.
fn write_vmess_reality_profile(dir: &std::path::Path, port: u16, pub_b64: &str) -> PathBuf {
    let profile_path = dir.join("profile.yaml");
    let profile = format!(
        "mixed-port: 7890\nproxies:\n  - name: test-vmess-reality\n    type: vmess\n    server: 127.0.0.1\n    port: {port}\n    uuid: {ACCOUNT_UUID}\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: localhost\n    network: tcp\n    udp: false\n    reality-opts:\n      public-key: \"{pub_b64}\"\n      short-id: \"{SHORT_ID_HEX}\"\n"
    );
    std::fs::write(&profile_path, &profile).expect("write profile");
    profile_path
}

fn spec_from_profile(profile_path: &std::path::Path, target: TargetSpec) -> VmessNodeSpec {
    let document = aeris_config::ConfigDocument::read(profile_path).expect("parse profile");
    let proxies = document.proxies().expect("proxies array present");
    assert_eq!(proxies.len(), 1, "expected exactly one proxy");
    VmessNodeSpec::from_proxy_json(&proxies[0], target).expect("map proxy to vmess spec")
}

fn test_tls_config(cert_der: CertificateDer<'static>) -> std::sync::Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root");
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// One echo round-trip through a typed session (VMess-сессии имеют
/// inherent `write`/`read`, НЕ общий трейт — макрос, как в
/// `reality_compose_interop.rs`).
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
        assert_eq!(echoed, $payload, "{}: echo mismatch", $ctx);
    }};
}

// ---------------------------------------------------------------------------
// Scenario 1: correct time via the sync service — the wiring never breaks
// the default path (mihomo parity: ntp.Now is wired unconditionally, the
// offset defaults to 0).
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn vmess_ntp_correct_time_connects() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let _guard = SERIAL.lock().await;
    set_offset(0);

    // Fake NTP with zero skew + the sync service (immediate first update).
    let (ntp_addr, ntp_task) = spawn_fake_ntp(0).await;
    let handle = ntp_spawn(NtpServiceConfig {
        server: ntp_addr,
        interval_minutes: 60,
    })
    .expect("service spawns with positive interval");

    // Wait for the first update to settle the offset near zero.
    let settled = wait_until(
        || get_offset_nanos().abs() <= 2_000_000_000,
        Duration::from_secs(10),
    )
    .await;
    assert!(
        settled,
        "offset never settled near zero: {}",
        get_offset_nanos()
    );

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let bin_path = PathBuf::from(&bin);
    let (port, _server) = start_xray(&dir, &bin_path, |port| {
        vmess_tls_xray_config(port, &json_path(&cert_path), &json_path(&key_path))
    })
    .await;

    let (echo_port, echo_task) = spawn_tcp_echo().await;
    let profile_path = write_vmess_profile(&dir, port);
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = spec_from_profile(&profile_path, target);

    let transport = default_transport().expect("default transport");
    let mut session = timeout(
        Duration::from_secs(30),
        connect_vmess(&spec, &transport, test_tls_config(cert_der.clone()), None),
    )
    .await
    .expect("connect_vmess within timeout")
    .expect("connect_vmess with correct NTP time");

    echo_round_trip!(session, b"vmess-ntp-correct-time", "correct time");
    drop(session);

    // Service stop resets the offset (parity defer SetOffset(0)).
    handle.stop().await;
    assert_eq!(get_offset_nanos(), 0, "stop must reset the offset");

    ntp_task.abort();
    echo_task.abort();
    set_offset(0);
}

// ---------------------------------------------------------------------------
// Scenario 2: skew rejection — the offset store feeds the auth timestamp on
// the wire; Xray's ±120 s AEAD window gates it.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn vmess_ntp_skew_rejected_then_correct_passes() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let _guard = SERIAL.lock().await;
    set_offset(0);

    let dir = temp_dir();
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write server cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write server key");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let bin_path = PathBuf::from(&bin);
    let (port, _server) = start_xray(&dir, &bin_path, |port| {
        vmess_tls_xray_config(port, &json_path(&cert_path), &json_path(&key_path))
    })
    .await;

    let (echo_port, echo_task) = spawn_tcp_echo().await;
    let profile_path = write_vmess_profile(&dir, port);
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = spec_from_profile(&profile_path, target);
    let transport = default_transport().expect("default transport");
    let tls = test_tls_config(cert_der.clone());

    // Phase 1: +SKEW (beyond the +VMESS_WINDOW window: SKEW 150 > 120) →
    // rejection. The VMess client completes `connect` after SENDING the
    // request (the server response is not awaited at connect time); the
    // server-side rejection ("invalid timestamp, perhaps unsynchronized
    // time", `aead/authid.go:110`) surfaces as connection close on the
    // first I/O.
    set_offset(SKEW_SECS * 1_000_000_000);
    let mut session = timeout(
        Duration::from_secs(30),
        connect_vmess(&spec, &transport, tls.clone(), None),
    )
    .await
    .expect("connect within timeout (phase +skew)")
    .expect("connect (the rejection is server-side)");
    let mut tmp = [0u8; 64];
    match timeout(Duration::from_secs(10), session.read(&mut tmp)).await {
        Ok(Ok(0)) => eprintln!("rejected (+{SKEW_SECS}s): EOF (server closed)"),
        Ok(Ok(n)) => {
            panic!("+{SKEW_SECS}s offset: got {n} bytes despite the AEAD window rejection")
        }
        Ok(Err(err)) => eprintln!("rejected (+{SKEW_SECS}s): {err}"),
        Err(_) => panic!("+{SKEW_SECS}s offset: read hung instead of EOF"),
    }
    drop(session);

    // Phase 2: -SKEW (beyond the -VMESS_WINDOW window) → rejection.
    set_offset(-SKEW_SECS * 1_000_000_000);
    let mut session = timeout(
        Duration::from_secs(30),
        connect_vmess(&spec, &transport, tls.clone(), None),
    )
    .await
    .expect("connect within timeout (phase -skew)")
    .expect("connect (the rejection is server-side)");
    match timeout(Duration::from_secs(10), session.read(&mut tmp)).await {
        Ok(Ok(0)) => eprintln!("rejected (-{SKEW_SECS}s): EOF (server closed)"),
        Ok(Ok(n)) => {
            panic!("-{SKEW_SECS}s offset: got {n} bytes despite the AEAD window rejection")
        }
        Ok(Err(err)) => eprintln!("rejected (-{SKEW_SECS}s): {err}"),
        Err(_) => panic!("-{SKEW_SECS}s offset: read hung instead of EOF"),
    }
    drop(session);

    // Phase 3: offset 0 → success (the default path is intact).
    set_offset(0);
    let mut session = timeout(
        Duration::from_secs(30),
        connect_vmess(&spec, &transport, tls, None),
    )
    .await
    .expect("connect_vmess within timeout")
    .expect("connect_vmess with zero offset after skew phases");

    echo_round_trip!(session, b"vmess-ntp-zero-offset", "zero offset");
    drop(session);

    echo_task.abort();
    set_offset(0);
}

// ---------------------------------------------------------------------------
// Scenario 3: REALITY maxTimeDiff gates the session-ID timestamp sealed
// through the offset store (parity: mihomo reality.go uses ntp.Now).
// ---------------------------------------------------------------------------

/// Static TLS 1.3 camouflage flight for the REALITY dest scan (byte layout
/// mirrors `reality_compose_interop.rs::build_camo_flight`).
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

/// Camouflage dest: answers the dest scan so the Xray fallback path has a
/// well-formed (but non-REALITY) peer.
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

#[tokio::test(flavor = "multi_thread")]
async fn reality_max_time_diff_gates_session_timestamp() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let _guard = SERIAL.lock().await;
    set_offset(0);

    let dir = temp_dir();
    let (priv_b64, pub_b64) = reality_keys();
    let (dest_port, dest_task) = spawn_camo_dest().await;
    let (echo_port, echo_task) = spawn_tcp_echo().await;

    let bin_path = PathBuf::from(&bin);
    let (port, _server) = start_xray(&dir, &bin_path, |port| {
        reality_xray_config(port, dest_port, &priv_b64)
    })
    .await;

    let profile_path = write_vmess_reality_profile(&dir, port, &pub_b64);
    let target = TargetSpec {
        host: "127.0.0.1".to_owned(),
        port: echo_port,
    };
    let spec = spec_from_profile(&profile_path, target);
    assert!(spec.reality.is_some(), "reality-opts must parse");

    // Phase 1: -REALITY_SKEW (60 s > the 30 s gate) → the server rejects
    // the session-ID timestamp and falls back to `dest`; the client
    // handshake then fails (it never completes a REALITY tunnel).
    set_offset(-REALITY_SKEW_SECS * 1_000_000_000);
    let outcome = timeout(
        Duration::from_secs(30),
        connect_vmess_reality(
            &spec,
            std::time::Instant::now() + Duration::from_secs(20),
            None,
        ),
    )
    .await;
    match outcome {
        Ok(Ok(_)) => {
            panic!("-{REALITY_SKEW_SECS}s session-ID timestamp must be rejected (maxTimeDiff gate)")
        }
        Ok(Err(err)) => eprintln!("rejected (-{REALITY_SKEW_SECS}s): {err}"),
        Err(_) => {
            // A timeout is also a rejection outcome: the server forwarded
            // the hello to `dest` and the client never completes the
            // tunnel; the handshake deadline fires instead of an error.
            eprintln!("rejected (-{REALITY_SKEW_SECS}s): handshake deadline fired (fallback path)");
        }
    }

    // Phase 2: offset 0 → the REALITY tunnel completes and VMess echoes.
    set_offset(0);
    let mut session = timeout(
        Duration::from_secs(30),
        connect_vmess_reality(
            &spec,
            std::time::Instant::now() + Duration::from_secs(20),
            None,
        ),
    )
    .await
    .expect("connect_vmess_reality within timeout")
    .expect("connect_vmess_reality with zero offset");

    echo_round_trip!(session, b"vmess-reality-ntp-zero", "reality zero offset");
    drop(session);

    dest_task.abort();
    echo_task.abort();
    set_offset(0);
}
