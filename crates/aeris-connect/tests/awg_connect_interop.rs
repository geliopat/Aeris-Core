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
    }
    obj
}

/// Minimal valid IPv4 packet with deterministic payload.
fn minimal_ipv4(payload_len: usize) -> Vec<u8> {
    let mut pkt = vec![0u8; 20 + payload_len];
    pkt[0] = 0x45;
    let total = (20 + payload_len) as u16;
    pkt[2..4].copy_from_slice(&total.to_be_bytes());
    pkt[12..16].copy_from_slice(&[127, 0, 0, 1]);
    for (i, byte) in pkt[20..].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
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

    let data = minimal_ipv4(32);
    let result =
        tokio_runtime_block_on(spec.handshake(&data, Instant::now() + Duration::from_secs(12)));
    match result {
        Ok(Some(payload)) => {
            eprintln!(
                "HANDSHAKE+FIRST PACKET OK: {} bytes decrypted",
                payload.len()
            );
            assert!(!payload.is_empty(), "tunnel payload must not be empty");
        }
        Ok(None) => {
            // Interop gate: handshake completed (confirm sent, peer response
            // consumed cleanly). The stand has no echo route back to our
            // ephemeral source, so a tunnel reply is not required (owner,
            // 23.12 — mirrors the direct gate semantics).
            eprintln!("HANDSHAKE OK (confirm sent; no tunnel reply expected on this stand)");
        }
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
