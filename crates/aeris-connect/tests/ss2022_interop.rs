//! End-to-end interop of the Shadowsocks 2022 dispatch slice against a REAL
//! Xray server (PROTO-02, P1 slice C).
//!
//! Drives the full connect path through `aeris_connect::connect_shadowsocks2022`
//! / `connect_shadowsocks2022_udp` — Mihomo-style YAML profile → `aeris-config`
//! parse → `Shadowsocks2022NodeSpec::from_proxy_json` → DNS resolve → raw
//! aeris-transport (TCP stream / bound UDP socket) → ss2022 handshake → typed
//! session. NO TLS layer: SIP022 carries its own AEAD (reference parity —
//! neither reference ever wraps ss2022 in TLS).
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! by `tools/run-xray-interop.ps1` (see `upstream/sources.json`). Reference
//! code is a black-box server only; nothing is ported. Wire-format parity is
//! proven separately by the committed oracle vectors in the
//! `aeris-shadowsocks2022` crate (Mihomo sing-shadowsocks2 v0.2.8 primary
//! oracle + Xray cb0b20e secondary + independent Python verification).
//!
//! Coverage: the three standard 2022 methods (AES-128-GCM, AES-256-GCM,
//! ChaCha20-Poly1305) over TCP echo and UDP echo round-trips, plus the
//! fail-closed rejection paths (wrong PSK on TCP/UDP, missing `udp: true`).
//!
//! Skipped when `AERIS_XRAY_BIN` is unset (CI has no Go toolchain). Run
//! locally via `tools/run-xray-interop.ps1`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_connect::{
    TargetSpec, connect_shadowsocks2022, connect_shadowsocks2022_udp, default_transport,
};
use aeris_shadowsocks2022::{Addr, AddrPort};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// One standard ss2022 method case: name, key length and the byte patterns
/// for the valid PSK and the wrong (rejected) PSK. The patterns are
/// documented TEST constants — never real credentials (AGENTS §2).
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

/// The test PSK (strict base64 of the method key length — Mihomo parsing
/// semantics; Xray accepts base64 or raw, we exercise the strict path).
fn psk_b64(fill: u8, key_len: usize) -> String {
    base64::engine::general_purpose::STANDARD.encode([fill; 32].split_at(key_len).0)
}

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-ss2022-interop-{}-{nanos}",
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

/// Xray config: ss2022 inbound (single user) + freedom outbound with an
/// explicit loopback firewall allow (Xray 26.x default private-address block
/// would otherwise refuse the echo target). `password` maps to the proto
/// `key` field (infra/conf ShadowsocksServerConfig.Build →
/// shadowsocks_2022.ServerConfig).
///
/// `network` MUST be explicit: the JSON config layer resolves an absent
/// `network` to TCP-only (`NetworkList.Build()` nil-case, infra/conf
/// common.go) — the Go-side TCP+UDP default never applies through JSON.
/// Without the UDP listener the client datagrams draw ICMP port-unreachable
/// (Windows surfaces WSAECONNRESET on the next recv).
fn xray_config(port: u16, method: &str, psk: &str) -> String {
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
      "network": ["tcp", "udp"]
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
/// `trojan_interop.rs`).
async fn start_xray(
    dir: &std::path::Path,
    bin: &str,
    method: &str,
    psk: &str,
) -> (u16, XrayServer) {
    let config_path = dir.join("config.json");
    let mut started: Option<(u16, Child)> = None;
    for attempt in 0..12 {
        let port = free_port();
        let config = xray_config(port, method, psk);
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

/// Mihomo-style YAML profile with one ss2022 node; parsed with aeris-config's
/// own decoder (parser parity), mapped through the dispatch slice. Mihomo
/// spells the method field `cipher` (ShadowSocksOption, af0c8cd6).
fn write_profile(dir: &std::path::Path, port: u16, method: &str, psk: &str, udp: bool) -> PathBuf {
    let profile_path = dir.join("profile.yaml");
    let profile = format!(
        "mixed-port: 7890\nproxies:\n  - name: test-ss2022-node\n    type: ss2022\n    server: 127.0.0.1\n    port: {port}\n    cipher: {method}\n    password: \"{psk}\"\n    udp: {udp}\n"
    );
    std::fs::write(&profile_path, &profile).expect("write profile");
    profile_path
}

fn spec_from_profile(
    profile_path: &std::path::Path,
    target: TargetSpec,
) -> aeris_connect::Shadowsocks2022NodeSpec {
    let document = aeris_config::ConfigDocument::read(profile_path).expect("parse profile");
    let proxies = document.proxies().expect("proxies array present");
    assert_eq!(proxies.len(), 1, "expected exactly one proxy");
    aeris_connect::Shadowsocks2022NodeSpec::from_proxy_json(&proxies[0], target)
        .expect("map proxy to ss2022 spec")
}

/// TCP echo server on loopback (same pattern as `trojan_interop.rs`).
async fn spawn_tcp_echo() -> (u16, tokio::task::JoinHandle<()>) {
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

/// UDP echo server on loopback (datagram in → same datagram out).
async fn spawn_udp_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let udp_echo = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind udp echo");
    let udp_echo_port = udp_echo.local_addr().expect("udp echo port").port();
    let task = tokio::spawn(async move {
        // Buffer covers the full ss2022 wire ceiling (MAX_DATAGRAM_LEN) or
        // datagrams truncate silently on recv_from.
        let mut buf = [0u8; 65535];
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

/// Send one datagram and receive the reply; on a missed reply (UDP listener
/// startup race — the TCP accept does not prove the UDP socket is bound
/// yet) retry the send once. Packet ids increment per encode and the server
/// window accepts sequential ids, so the retry is wire-safe.
async fn udp_round_trip(
    conn: &mut aeris_connect::Shadowsocks2022UdpConnection,
    payload: &[u8],
) -> (AddrPort, Vec<u8>) {
    for attempt in 0..2 {
        conn.send(payload).await.expect("send datagram");
        let mut buf = vec![0u8; 65535];
        match tokio::time::timeout(Duration::from_secs(5), conn.recv(&mut buf)).await {
            Ok(Ok((dest, len))) => {
                buf.truncate(len);
                return (dest, buf);
            }
            Ok(Err(err)) => panic!("udp reply decode failed: {err}"),
            Err(_) if attempt == 0 => {
                eprintln!("udp reply missed on attempt {attempt}; retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(_) => panic!("no udp reply after 2 attempts"),
        }
    }
    unreachable!("loop either returns or panics")
}

#[tokio::test]
async fn connect_ss2022_tcp_echo_all_methods_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    for case in &CASES {
        let ctx = format!("ss2022 tcp echo ({})", case.method);
        let dir = temp_dir();
        let psk = psk_b64(case.fill, case.key_len);
        let (port, _server) = start_xray(&dir, &bin, case.method, &psk).await;

        let (echo_port, echo_task) = spawn_tcp_echo().await;
        let profile_path = write_profile(&dir, port, case.method, &psk, false);
        let target = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        };
        let spec = spec_from_profile(&profile_path, target);
        assert_eq!(spec.server, "127.0.0.1");
        assert_eq!(spec.port, port);

        let transport = default_transport().expect("default transport");
        let mut session = tokio::time::timeout(
            Duration::from_secs(30),
            connect_shadowsocks2022(&spec, &transport, None),
        )
        .await
        .expect("connect_shadowsocks2022 within timeout")
        .expect("connect_shadowsocks2022 from config file");

        // Two round-trips: small + boundary-sized (within the framed-chunk
        // write ceiling; the codec chunks at STREAM_CHUNK_MAX).
        let small = b"ss2022-tcp-echo-payload";
        session.write(small).await.expect("write small");
        session.flush().await.expect("flush small");
        let mut echoed = Vec::new();
        let mut tmp = [0u8; 64];
        while echoed.len() < small.len() {
            let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
                .await
                .expect("read echo within timeout")
                .expect("read echo");
            assert!(n > 0, "{ctx}: unexpected EOF before full echo");
            echoed.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&echoed, small, "{ctx}: small echo");

        let big = vec![0xcdu8; 40_000];
        session.write(&big).await.expect("write big");
        session.flush().await.expect("flush big");
        let mut echoed = Vec::new();
        while echoed.len() < big.len() {
            let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
                .await
                .expect("read big echo within timeout")
                .expect("read big echo");
            assert!(n > 0, "{ctx}: unexpected EOF before full big echo");
            echoed.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(echoed, big, "{ctx}: big echo");

        echo_task.abort();
    }
}

#[tokio::test]
async fn connect_ss2022_udp_echo_all_methods_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    for case in &CASES {
        let ctx = format!("ss2022 udp echo ({})", case.method);
        let dir = temp_dir();
        let psk = psk_b64(case.fill, case.key_len);
        let (port, _server) = start_xray(&dir, &bin, case.method, &psk).await;
        // Give the inbound's UDP listener a moment behind the proven TCP
        // accept (the two bind together; the retry in udp_round_trip covers
        // the residual race).
        tokio::time::sleep(Duration::from_millis(300)).await;

        let (echo_port, echo_task) = spawn_udp_echo().await;
        let profile_path = write_profile(&dir, port, case.method, &psk, true);
        let target = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: echo_port,
        };
        let spec = spec_from_profile(&profile_path, target);
        assert!(spec.udp, "{ctx}: profile carries udp: true");

        let transport = default_transport().expect("default transport");
        let mut conn = tokio::time::timeout(
            Duration::from_secs(30),
            connect_shadowsocks2022_udp(&spec, &transport, None),
        )
        .await
        .expect("connect_shadowsocks2022_udp within timeout")
        .expect("connect_shadowsocks2022_udp from config file");

        // Small datagram: payload + echoed destination (the server echoes the
        // target address it forwarded to — the echo server here).
        let small = b"ss2022-udp-payload";
        let (dest, echoed) = udp_round_trip(&mut conn, small).await;
        assert_eq!(echoed, small, "{ctx}: small echo");
        assert_eq!(
            dest,
            AddrPort::new(Addr::Ipv4([127, 0, 0, 1]), echo_port),
            "{ctx}: echoed destination"
        );

        // Boundary-sized datagram (non-53 port → no padding; well within the
        // 65535 wire ceiling).
        let big = vec![0xefu8; 4096];
        let (_, echoed) = udp_round_trip(&mut conn, &big).await;
        assert_eq!(echoed, big, "{ctx}: big echo");

        echo_task.abort();
    }
}

#[tokio::test]
async fn connect_ss2022_tcp_rejects_wrong_psk_all_methods() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    for case in &CASES {
        let ctx = format!("ss2022 tcp wrong-psk ({})", case.method);
        let dir = temp_dir();
        let server_psk = psk_b64(case.fill, case.key_len);
        let (port, _server) = start_xray(&dir, &bin, case.method, &server_psk).await;

        // Client profile carries a DIFFERENT valid PSK (same length, different
        // bytes): the wire-level AEAD rejection is what is proven here.
        let wrong_psk = psk_b64(case.wrong_fill, case.key_len);
        let profile_path = write_profile(&dir, port, case.method, &wrong_psk, false);
        let spec = spec_from_profile(
            &profile_path,
            TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 9,
            },
        );

        let transport = default_transport().expect("default transport");
        // Rejection surfaces either as a connect failure (the server RSTs on
        // AEAD failure — SIP022 §3.1.4 SO_LINGER discipline) or as a failed
        // lazy response read (EOF). A successful response must never occur.
        let outcome = tokio::time::timeout(Duration::from_secs(15), async {
            let mut session = match connect_shadowsocks2022(&spec, &transport, None).await {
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
    }
}

#[tokio::test]
async fn connect_ss2022_udp_rejects_wrong_psk_all_methods() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };

    for case in &CASES {
        let ctx = format!("ss2022 udp wrong-psk ({})", case.method);
        let dir = temp_dir();
        let server_psk = psk_b64(case.fill, case.key_len);
        let (port, _server) = start_xray(&dir, &bin, case.method, &server_psk).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        let wrong_psk = psk_b64(case.wrong_fill, case.key_len);
        let profile_path = write_profile(&dir, port, case.method, &wrong_psk, true);
        let spec = spec_from_profile(
            &profile_path,
            TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 9,
            },
        );

        let transport = default_transport().expect("default transport");
        let mut conn = connect_shadowsocks2022_udp(&spec, &transport, None)
            .await
            .expect("bind udp connection");
        conn.send(b"ss2022-wrong-psk-probe")
            .await
            .expect("send probe");
        let mut buf = vec![0u8; 65535];
        // The server silently drops undecryptable datagrams (processUDP
        // continue-on-error): the proof is the ABSENCE of a reply (timeout).
        match tokio::time::timeout(Duration::from_secs(3), conn.recv(&mut buf)).await {
            Err(_) => {} // timeout: the expected silent drop
            Ok(Ok(_)) => panic!("{ctx}: wrong PSK must produce no reply"),
            Ok(Err(err)) => panic!("{ctx}: unexpected recv outcome: {err}"),
        }
    }
}

#[tokio::test]
async fn connect_ss2022_udp_requires_udp_flag() {
    // No server needed: the flag check is connect-time fail-closed (before
    // any bind).
    let dir = temp_dir();
    let case = &CASES[1];
    let psk = psk_b64(case.fill, case.key_len);
    let profile_path = write_profile(&dir, 1, case.method, &psk, false);
    let spec = spec_from_profile(
        &profile_path,
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 9,
        },
    );
    assert!(!spec.udp);
    let transport = default_transport().expect("default transport");
    // (match, not unwrap_err: the connection type is not Debug.)
    let err = match connect_shadowsocks2022_udp(&spec, &transport, None).await {
        Ok(_) => panic!("expected Unsupported for udp without udp: true"),
        Err(e) => e,
    };
    assert!(
        matches!(err, aeris_connect::ConnectError::Unsupported(_)),
        "expected Unsupported, got {err:?}"
    );
}
