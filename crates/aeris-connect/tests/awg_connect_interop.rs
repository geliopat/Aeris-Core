//! End-to-end WireGuard connect slice against the owner's AmneziaWG stand
//! (PROTO-03, stage 6; D-37: prod-shape run after every wire-changing slice).
//!
//! Env-gated on `AERIS_AWG_CONFIG` (wg-quick shape, "Оригинальный формат
//! AmneziaWG"): deterministic skip in CI. The wg-quick conf is converted to
//! the Mihomo-style proxy JSON the connect layer consumes, then the FULL
//! path runs: proxy JSON → `WireGuardNodeSpec::from_proxy_json` →
//! `handshake` (resolve → UDP → obfuscated Noise_XX → first tunnel packet).
//!
//! Secrets are never logged: only handshake outcome and packet sizes.

use std::time::{Duration, Instant};

use aeris_connect::WireGuardNodeSpec;
use serde_json::json;

/// Minimal wg-quick conf reader for the connect-path fields (the full
/// parser lives in aeris-wireguard's interop test; duplication accepted
/// per stage-5 convention — different consumption shape).
fn proxy_json_from_conf(text: &str) -> serde_json::Value {
    let mut section = "interface";
    let mut private_key = String::new();
    let mut public_key = String::new();
    let mut preshared = String::new();
    let mut endpoint_host = String::new();
    let mut endpoint_port = String::new();
    let mut allowed_ips = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line.trim_matches(|c| c == '[' || c == ']');
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match (section, key) {
            ("Interface", "PrivateKey") => private_key = value.to_owned(),
            ("Peer", "PublicKey") => public_key = value.to_owned(),
            ("Peer", "PresharedKey") if !value.is_empty() => preshared = value.to_owned(),
            ("Peer", "AllowedIPs") => allowed_ips = value.to_owned(),
            ("Peer", "Endpoint") => {
                let (host, port) = value.rsplit_once(':').expect("host:port");
                endpoint_host = host.to_owned();
                endpoint_port = port.to_owned();
            }
            _ => {}
        }
    }
    let mut obj = json!({
        "name": "awg-stand",
        "type": "wireguard",
        "server": endpoint_host,
        "port": endpoint_port.parse::<u64>().expect("numeric port"),
        "private-key": private_key,
        "public-key": public_key,
        "allowed-ips": allowed_ips,
    });
    // PSK forwarded exactly as the direct gate does: the stand enforces it
    // (observed 23.12: without PSK the server replies, boringtun fails
    // InvalidAeadTag; with a valid conf PSK the handshake completes).
    if !preshared.is_empty() {
        obj.as_object_mut()
            .expect("obj")
            .insert("preshared-key".into(), json!(preshared));
    }
    // HeaderProtectionKey from [Interface]: the stand REQUIRES header
    // protection — without it the initiation is dropped silently (observed
    // 23.12: canonical type bytes on the wire, no reply).
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("HeaderProtectionKey")
            && let Some((_, value)) = rest.split_once('=')
        {
            obj.as_object_mut()
                .expect("obj")
                .insert("header-protection-key".into(), json!(value.trim()));
        }
    }
    // Classic AWG obfuscation params from [Interface] (the connect layer
    // expects them on the proxy entry; the stand rejects bare initiations).
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if matches!(
            key,
            "Jc" | "Jmin" | "Jmax" | "S1" | "S2" | "S3" | "S4" | "H1" | "H2" | "H3" | "H4"
        ) && let Ok(n) = value.parse::<u64>()
        {
            let json_key = key.to_lowercase();
            obj.as_object_mut().expect("obj").insert(json_key, json!(n));
        }
        // AWG 2.0 string fields forwarded verbatim so the prod gate
        // exercises the full JSON surface (chains, trailers, cookies,
        // timing ranges) through from_proxy_json.
        if matches!(
            key,
            "I1" | "I2"
                | "I3"
                | "I4"
                | "I5"
                | "RandomTrailers"
                | "DisableCookies"
                | "RekeyAfterTime"
                | "RekeyTimeout"
                | "RejectAfterTime"
                | "KeepaliveTimeout"
                | "MaxHandshakeAttempts"
        ) {
            let json_key: String = match key {
                "RandomTrailers" => "random-trailers".to_owned(),
                "DisableCookies" => "disable-cookies".to_owned(),
                "RekeyAfterTime" => "rekey-after-time".to_owned(),
                "RekeyTimeout" => "rekey-timeout".to_owned(),
                "RejectAfterTime" => "reject-after-time".to_owned(),
                "KeepaliveTimeout" => "keepalive-timeout".to_owned(),
                "MaxHandshakeAttempts" => "max-handshake-attempts".to_owned(),
                _ => key.to_lowercase(), // i1..i5
            };
            obj.as_object_mut()
                .expect("obj")
                .insert(json_key, json!(value));
        }
    }
    obj
}

/// Real ICMP echo request with CORRECT IPv4 header + ICMP checksums.
///
/// Prod diagnosis 23.12: the stand's kernel validates the IPv4 header
/// checksum in ip_rcv and drops bad packets BEFORE FORWARD (observed:
/// awg0 RX counted, FORWARD stayed 0, no reply). A checksum-less probe
/// silently died server-side; with correct checksums the echo reply
/// comes back through the tunnel on both stands (fl, nt).
fn icmp_ping(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16) -> Vec<u8> {
    let payload = b"AerisAWG";
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20] = 8;
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..28 + payload.len()].copy_from_slice(payload);
    // ICMP checksum.
    let mut sum: u32 = 0;
    for chunk in pkt[20..].chunks(2) {
        let mut word = [0u8; 2];
        word[..chunk.len()].copy_from_slice(chunk);
        sum += u16::from_be_bytes(word) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    pkt[22..24].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    // IPv4 header checksum.
    let mut hsum: u32 = 0;
    for chunk in pkt[..20].chunks(2) {
        hsum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while hsum >> 16 != 0 {
        hsum = (hsum & 0xffff) + (hsum >> 16);
    }
    pkt[10..12].copy_from_slice(&(!(hsum as u16)).to_be_bytes());
    pkt
}

#[test]
#[ignore = "network gate: requires owner's AWG stand + AERIS_AWG_CONFIG"]
fn connect_path_handshake_against_owner_stand() {
    let path = std::env::var("AERIS_AWG_CONFIG").unwrap_or_else(|_| {
        format!(
            "{}\\Desktop\\amnezia_for_awg.conf",
            std::env::var("USERPROFILE").unwrap()
        )
    });
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let proxy = proxy_json_from_conf(&text);

    let spec = WireGuardNodeSpec::from_proxy_json(&proxy).expect("conf must map to a valid spec");
    // Fail-closed sanity: keys parsed, endpoint present (any owner stand).
    assert!(!spec.config.server.is_empty(), "endpoint missing");
    assert!(spec.config.port > 0, "port missing");

    // Traffic gate (owner, 23.12: "пока трафик не пойдёт = не работает"):
    // a real ICMP ping with valid checksums must come BACK through the
    // tunnel — handshake alone is not enough.
    // Tunnel source IP comes from [Interface] Address = a.b.c.d/32.
    let ping_src: [u8; 4] = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Address"))
        .and_then(|rest| rest.split_once('=').map(|(_, v)| v.trim().to_owned()))
        .and_then(|cidr| cidr.split('/').next().map(str::to_owned))
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
        .map(|ip| ip.octets())
        .expect("IPv4 Interface Address required for the traffic gate");
    let data = icmp_ping(ping_src, [1, 1, 1, 1], 0x4b1f, 1);
    let result =
        tokio_runtime_block_on(spec.handshake(&data, Instant::now() + Duration::from_secs(12)));
    match result {
        Ok(Some(payload)) => {
            assert!(payload.len() >= 28, "reply too short: {}", payload.len());
            assert_eq!(payload[9], 1, "reply must be ICMP");
            assert_eq!(payload[20], 0, "reply must be echo-reply (type 0)");
            assert_eq!(
                &payload[24..26],
                &0x4b1fu16.to_be_bytes(),
                "reply id mismatch"
            );
            eprintln!(
                "TRAFFIC GATE PASS (connect path): ICMP echo reply {} bytes from {}.{}.{}.{}",
                payload.len(),
                payload[12],
                payload[13],
                payload[14],
                payload[15]
            );
        }
        Ok(None) => panic!(
            "traffic gate FAILED: handshake completed but no tunnel reply — \
             probe never forwarded/answered by the stand"
        ),
        Err(e) => panic!("connect path failed: {e}"),
    }
}

/// Tiny block_on without pulling in a full runtime feature set.
fn tokio_runtime_block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(fut)
}
