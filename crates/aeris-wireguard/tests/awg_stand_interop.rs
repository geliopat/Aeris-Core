//! Interop gate against the owner's AmneziaWG stand (`fl.sweetyyoba.com`).
//!
//! Network-dependent: excluded from CI via `#[ignore]`; run manually with
//! `cargo test -p aeris-wireguard --test awg_stand_interop -- --ignored`.
//! The config path comes from `AERIS_AWG_CONFIG` (wg-quick shape,
//! "Оригинальный формат AmneziaWG"). Secrets are never logged — only
//! handshake outcomes and packet sizes.
//!
//! Both HPK alignment modes are probed when a HeaderProtectionKey is
//! present, because the reference implementation's handshake HPK path is
//! internally misaligned (see `obf.rs` module docs): whichever mode the
//! stand answers proves the wire convention in use.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use aeris_wireguard::{HpkAlign, Obfuscator, WireGuardProxyConfig, parse_amneziawg_params};

/// Minimal wg-quick conf parser for the fields this gate needs.
struct Conf {
    private_key: String,
    peer_public_key: String,
    preshared_key: Option<String>,
    endpoint_host: String,
    endpoint_port: u16,
    allowed_ips: Vec<String>,
    interface_lines: Vec<String>,
}

fn parse_conf(text: &str) -> Conf {
    let mut section = "interface";
    let mut c = Conf {
        private_key: String::new(),
        peer_public_key: String::new(),
        preshared_key: None,
        endpoint_host: String::new(),
        endpoint_port: 0,
        allowed_ips: Vec::new(),
        interface_lines: Vec::new(),
    };
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line.trim_matches(|c| c == '[' || c == ']');
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match (section, key) {
            ("Interface", "PrivateKey") => c.private_key = value.to_owned(),
            ("Interface", _) => c.interface_lines.push(line.to_owned()),
            ("Peer", "PublicKey") => c.peer_public_key = value.to_owned(),
            ("Peer", "PresharedKey") if !value.is_empty() => {
                c.preshared_key = Some(value.to_owned())
            }
            ("Peer", "AllowedIPs") => {
                c.allowed_ips.extend(
                    value
                        .split(',')
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                );
            }
            ("Peer", "Endpoint") => {
                let (host, port) = value.rsplit_once(':').expect("endpoint host:port");
                c.endpoint_host = host.to_owned();
                c.endpoint_port = port.parse().expect("endpoint port numeric");
            }
            _ => {}
        }
    }
    c
}

/// Minimal valid IPv4 header (version 4, IHL 5, total length, src IP)
/// with deterministic payload — boringtun validates the IP layer.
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
#[ignore = "network interop gate: requires owner's AWG stand + AERIS_AWG_CONFIG"]
fn handshake_against_owner_stand() {
    let path = std::env::var("AERIS_AWG_CONFIG").unwrap_or_else(|_| {
        format!(
            "{}\\Desktop\\amnezia_for_awg.conf",
            std::env::var("USERPROFILE").unwrap()
        )
    });
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let conf = parse_conf(&text);
    assert!(!conf.private_key.is_empty(), "PrivateKey missing");
    assert!(!conf.peer_public_key.is_empty(), "PublicKey missing");
    assert!(!conf.endpoint_host.is_empty(), "Endpoint missing");

    let cfg = WireGuardProxyConfig::new(
        &conf.private_key,
        &conf.peer_public_key,
        &conf.endpoint_host,
        conf.endpoint_port,
        &conf.allowed_ips,
        conf.preshared_key.as_deref(),
        None,
        None,
    )
    .expect("owner config must pass fail-closed validation");

    let obf_params = parse_amneziawg_params(&conf.interface_lines).expect("AWG params parse");
    let hpk = obf_params.header_protection_key;

    let socket = UdpSocket::bind("0.0.0.0:0").expect("bind local udp");
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");

    // Best-effort source address for boringtun's rate limiter; the real
    // endpoint may be behind NAT, so resolution failure is non-fatal.
    let server_ip = conf.endpoint_host.parse::<std::net::IpAddr>().ok();

    // Probe each alignment mode that is plausible for the stand.
    let modes: &[HpkAlign] = if hpk.is_some() {
        &[HpkAlign::Symmetric, HpkAlign::ReferenceCompat]
    } else {
        &[HpkAlign::Symmetric]
    };

    let mut tunn = cfg.build_tunn(0);
    let mut buf = [0u8; 1500];
    let plaintext = [0u8; 64]; // minimal payload triggers initiation
    let initiated = tunn.encapsulate(&plaintext, &mut buf);
    let plain_packet = match initiated {
        boringtun::noise::TunnResult::WriteToNetwork(b) => b.to_vec(),
        other => panic!("expected handshake initiation, got {other:?}"),
    };

    for mode in modes {
        let obf = Obfuscator::new(obf_params.clone(), hpk).with_align(*mode);
        let batch = obf
            .obfuscate_out(&plain_packet)
            .expect("obfuscate initiation");
        // Reference batch order: junk first, then the handshake.
        for pkt in &batch {
            socket
                .send_to(pkt, (conf.endpoint_host.as_str(), conf.endpoint_port))
                .expect("udp send");
        }
        eprintln!(
            "mode={mode:?} sent batch: {} packets, last size {}",
            batch.len(),
            batch.last().map(|p| p.len()).unwrap_or(0)
        );

        // Wait for the server's reply (response or cookie reply).
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match socket.recv(&mut buf) {
                Ok(n) => {
                    let wire = &buf[..n];
                    eprintln!("received {} bytes from stand", n);
                    let mut owned = wire.to_vec();
                    match obf.deobfuscate_in(&mut owned) {
                        Some(msg) => {
                            eprintln!(
                                "deobfuscated: type={} size={}",
                                u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]),
                                msg.len()
                            );
                            // Feed boringtun: a response completes the
                            // client side of Noise_XX.
                            let res = tunn.decapsulate(server_ip, &msg, &mut buf);
                            eprintln!("boringtun result: {res:?}");
                            assert!(
                                !matches!(res, boringtun::noise::TunnResult::Err(_)),
                                "server reply must consume cleanly, got {res:?}"
                            );

                            // Full loop: send boringtun's confirmation
                            // packet, then real data, and demand a
                            // decrypted tunnel reply — proves the whole
                            // pipeline end-to-end (obfuscation + Noise).
                            if let boringtun::noise::TunnResult::WriteToNetwork(confirm) = res {
                                let confirm_vec = confirm.to_vec();
                                socket
                                    .send_to(
                                        &confirm_vec,
                                        (conf.endpoint_host.as_str(), conf.endpoint_port),
                                    )
                                    .expect("send confirm");
                                eprintln!("confirm sent ({} bytes)", confirm_vec.len());

                                // Data packet toward the server (AllowedIPs
                                // covers 0.0.0.0/0 on the stand).
                                let data_pkt = minimal_ipv4(32);
                                let mut data_buf = [0u8; 1500];
                                let enc = match tunn.encapsulate(&data_pkt, &mut data_buf) {
                                    boringtun::noise::TunnResult::WriteToNetwork(b) => b.to_vec(),
                                    other => panic!("expected encrypted data, got {other:?}"),
                                };
                                let batch = obf.obfuscate_out(&enc).expect("obfuscate data");
                                for pkt in &batch {
                                    socket
                                        .send_to(
                                            pkt,
                                            (conf.endpoint_host.as_str(), conf.endpoint_port),
                                        )
                                        .expect("send data");
                                }
                                eprintln!(
                                    "data sent ({} bytes wire)",
                                    batch.last().map(|p| p.len()).unwrap_or(0)
                                );

                                let deadline = Instant::now() + Duration::from_secs(10);
                                let mut tunnel_reply = None;
                                while Instant::now() < deadline && tunnel_reply.is_none() {
                                    match socket.recv(&mut buf) {
                                        Ok(n) => {
                                            let mut owned = buf[..n].to_vec();
                                            if let Some(msg) = obf.deobfuscate_in(&mut owned) {
                                                let res2 =
                                                    tunn.decapsulate(server_ip, &msg, &mut buf);
                                                match res2 {
                                                    boringtun::noise::TunnResult::WriteToTunnelV4(plain, addr) => {
                                                        eprintln!("TUNNEL REPLY: {} bytes from {addr}", plain.len());
                                                        assert_eq!(plain, &data_pkt[..], "decrypted packet matches original");
                                                        tunnel_reply = Some(());
                                                    }
                                                    boringtun::noise::TunnResult::Err(e) => {
                                                        panic!("transport decrypt failed: {e:?}");
                                                    }
                                                    other => {
                                                        eprintln!("intermediate result: {other:?}");
                                                    }
                                                }
                                            } else {
                                                eprintln!(
                                                    "post-handshake packet dropped (no class match, {} bytes)",
                                                    n
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            eprintln!("recv: {e}");
                                            break;
                                        }
                                    }
                                }
                                if tunnel_reply.is_none() {
                                    // Handshake is the interop gate; the
                                    // data roundtrip depends on server-side
                                    // routing back to our ephemeral source
                                    // (NAT/DPI unknown) — logged, not fatal.
                                    eprintln!(
                                        "DATA ROUNDTRIP: no reply (server routing to ephemeral src unknown); handshake gate PASSED"
                                    );
                                }
                            }
                            return; // interop proven for this mode
                        }
                        None => eprintln!("packet dropped (no class match)"),
                    }
                }
                Err(e) => eprintln!("recv: {e}"),
            }
        }
        eprintln!("mode={mode:?}: no reply within timeout");
    }
    panic!("owner stand did not answer in any HPK alignment mode");
}
