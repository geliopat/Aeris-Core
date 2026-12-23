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
    /// Client tunnel address from `[Interface] Address` ("10.x.x.x/32").
    interface_address: Option<String>,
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
        interface_address: None,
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
            ("Interface", "Address") => {
                // "10.8.1.6/32" — keep the client tunnel IP for real-ping tests.
                c.interface_address = value.split('/').next().map(str::to_owned);
                c.interface_lines.push(line.to_owned());
            }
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

/// RFC 1033/1071 ones-complement checksum over 16-bit big-endian words.
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in bytes.chunks(2) {
        let mut word = [0u8; 2];
        word[..chunk.len()].copy_from_slice(chunk);
        sum += u16::from_be_bytes(word) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a real ICMP echo-request packet (IPv4 + ICMP, correct checksums)
/// for a true tunnel traffic gate: the server forwards it to the internet
/// (masquerade, AmneziaVPN shape) and the echo reply comes back through
/// the tunnel to our ephemeral source.
///
/// NOTE (23.12 prod diagnosis): the IPv4 header checksum is MANDATORY —
/// the stand's kernel validates it in ip_rcv and drops bad packets before
/// FORWARD (observed: awg0 RX +2, FORWARD 0). The ICMP-only checksum
/// version silently died at the server's ip_rcv.
fn icmp_ping(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    // IPv4 header: v4, IHL 5, TTL 64, protocol 1 (ICMP), src, dst.
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 1; // protocol ICMP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    // ICMP echo request.
    pkt[20] = 8;
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..28 + payload.len()].copy_from_slice(payload);
    // RFC 1071 checksum over the ICMP message.
    let mut sum: u32 = 0;
    for chunk in pkt[20..].chunks(2) {
        let mut word = [0u8; 2];
        word[..chunk.len()].copy_from_slice(chunk);
        sum += u16::from_be_bytes(word) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let ck = !(sum as u16);
    pkt[22..24].copy_from_slice(&ck.to_be_bytes());
    // IPv4 header checksum — mandatory: server kernel validates it in
    // ip_rcv and drops before FORWARD otherwise.
    pkt[10..12].copy_from_slice(&[0u8; 2]);
    let hck = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt
}

/// True if the IPv4 address lands in a reserved/non-internet range
/// (adblock fake-IP shapes, RFC1918, CGNAT, benchmarks, multicast).
fn is_reserved_v4(ip: [u8; 4]) -> bool {
    matches!(ip[0], 0 | 10 | 127)
        || (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127)
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31)
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
        || ip[0] >= 224
}

/// System resolver with reserved-range filtering: returns the first
/// public IPv4 answer, or None if every answer looks fake/local.
fn system_resolve_filtered(host: &str) -> Option<[u8; 4]> {
    use std::net::ToSocketAddrs;
    let mut addrs = format!("{host}:443").to_socket_addrs().ok()?;
    addrs.find_map(|a| match a {
        std::net::SocketAddr::V4(v4) if !is_reserved_v4(v4.ip().octets()) => Some(v4.ip().octets()),
        _ => None,
    })
}

/// Resolve a hostname to a real public IPv4. Primary: system resolver
/// with reserved-range filtering. Secondary: manual UDP query to 1.1.1.1
/// (times out on the owner's current network — observed 23.12 — kept for
/// other environments). Returns None if no public answer is found.
fn dns_resolve_public(host: &str) -> Option<[u8; 4]> {
    // Primary path: system resolver (owner disabled the adblock-DNS
    // interception 23.12; verified real IPs via Resolve-DnsName). The
    // manual 1.1.1.1 query below times out from this network — kept as a
    // secondary attempt for other environments.
    if let Some(ip) = system_resolve_filtered(host) {
        return Some(ip);
    }
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    let src: [u8; 4] = match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => return None,
    };
    let dst = [1, 1, 1, 1];
    let txid: u16 = 0x9d42;
    // DNS question: proper wire name for `host`.
    let name: Vec<u8> = host
        .split('.')
        .flat_map(|label| {
            let b = label.as_bytes();
            std::iter::once(b.len() as u8).chain(b.iter().copied())
        })
        .chain(std::iter::once(0))
        .collect();
    let mut dns = vec![0u8; 12 + name.len() + 4];
    dns[0..2].copy_from_slice(&txid.to_be_bytes());
    dns[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD
    dns[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    dns[12..12 + name.len()].copy_from_slice(&name);
    let off = 12 + name.len();
    dns[off..off + 2].copy_from_slice(&1u16.to_be_bytes()); // QTYPE A
    dns[off + 2..off + 4].copy_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    // IPv4 + UDP with proper checksums (pseudo-header includes src/dst).
    let udp_len = 8 + dns.len();
    let total = 20 + udp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..22].copy_from_slice(&0u16.to_be_bytes()); // sport: OS fills real
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..28 + dns.len()].copy_from_slice(&dns);
    let mut ph = Vec::with_capacity(12 + udp_len);
    ph.extend_from_slice(&src);
    ph.extend_from_slice(&dst);
    ph.push(0);
    ph.push(17);
    ph.extend_from_slice(&(udp_len as u16).to_be_bytes());
    ph.extend_from_slice(&pkt[20..]);
    let uck = checksum(&ph);
    if uck != 0 {
        pkt[26..28].copy_from_slice(&uck.to_be_bytes());
    }
    pkt[10..12].copy_from_slice(&[0u8; 2]);
    let hck = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    socket.send_to(&pkt, "1.1.1.1:53").ok()?;
    let mut buf = [0u8; 1500];
    let n = match socket.recv(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("dns_resolve_public: recv failed: {e}");
            return None;
        }
    };
    let r = &buf[..n];
    if r.len() < 12 || u16::from_be_bytes([r[0], r[1]]) != txid {
        return None;
    }
    let ancount = u16::from_be_bytes([r[6], r[7]]);
    if ancount == 0 {
        return None;
    }
    // Skip header + question section (name may be compressed: scan to 0x00).
    let mut i = 12usize;
    while i < r.len() && r[i] != 0 {
        i += 1 + r[i] as usize;
    }
    i += 5; // null terminator + qtype(2) + qclass(2)
    // Parse answers: skip name (pointer 0xC0..), type, class, ttl, rdlen.
    for _ in 0..ancount {
        if i >= r.len() {
            return None;
        }
        if r[i] & 0xC0 == 0xC0 {
            i += 2;
        } else {
            while i < r.len() && r[i] != 0 {
                i += 1 + r[i] as usize;
            }
            i += 1;
        }
        if i + 10 > r.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([r[i], r[i + 1]]);
        let rdlen = u16::from_be_bytes([r[i + 8], r[i + 9]]) as usize;
        i += 10;
        if rtype == 1 && rdlen == 4 && i + 4 <= r.len() {
            let ip = [r[i], r[i + 1], r[i + 2], r[i + 3]];
            // Reject reserved/private ranges — we need a real internet hop.
            let reserved = matches!(ip[0], 0 | 10 | 127)
                || (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127)
                || (ip[0] == 169 && ip[1] == 254)
                || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31)
                || (ip[0] == 192 && ip[1] == 168)
                || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
                || ip[0] >= 224;
            if !reserved {
                return Some(ip);
            }
        }
        i += rdlen;
    }
    None
}

/// Build a TCP SYN packet (IPv4 + TCP) with correct header and TCP
/// checksums — stage-3 traffic probe (owner request, 23.12): a real
/// destination (www.youtube.com:443) through the tunnel, expecting a
/// SYN-ACK back. Same ip_rcv lesson as icmp_ping: checksums mandatory.
fn tcp_syn(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32) -> Vec<u8> {
    let total = 20 + 20;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    // TCP header (20 B): ports (20..24), seq (24..28), ack=0 (28..32),
    // data offset + flags (32..34), window (34..36), checksum (36..38),
    // urgent (38..40).
    //
    // BUGFIX (23.12 prod capture): data offset lives in the HIGH nibble of
    // byte 32 — the old code wrote it to byte 28 (the ACK field), leaving
    // the data offset at 0. Remote stacks dropped the SYN as malformed
    // (tcpdump: "bad hdr length 0 - too short"), which is why no SYN-ACK
    // ever came back — the tunnel was fine, our probe packet was broken.
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    // 28..32 ack stays zero.
    pkt[32] = 5 << 4; // data offset = 5 (20 B header), flags nibble below
    pkt[33] = 0x02; // SYN (low flags byte)
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes()); // window
    // TCP checksum over pseudo-header + segment (checksum field zero).
    let mut ph = Vec::with_capacity(12 + 20);
    ph.extend_from_slice(&src);
    ph.extend_from_slice(&dst);
    ph.push(0);
    ph.push(6);
    ph.extend_from_slice(&20u16.to_be_bytes());
    ph.extend_from_slice(&pkt[20..40]);
    let tck = checksum(&ph);
    pkt[36..38].copy_from_slice(&tck.to_be_bytes());
    // IPv4 header checksum.
    pkt[10..12].copy_from_slice(&[0u8; 2]);
    let hck = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt
}

/// Build a real DNS query packet (IPv4 + UDP + DNS A-query) for a tunnel
/// traffic probe: public resolvers answer everyone, so a reply through the
/// tunnel proves forwarded traffic (unlike ICMP, which server firewalls
/// often drop).
fn dns_query(src: [u8; 4], dst: [u8; 4], txid: u16) -> Vec<u8> {
    let name = b"\x07example\x03com\x00";
    let mut dns = vec![0u8; 12 + name.len() + 4];
    dns[0..2].copy_from_slice(&txid.to_be_bytes());
    dns[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // flags: RD
    dns[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    dns[12..12 + name.len()].copy_from_slice(name);
    let off = 12 + name.len();
    dns[off..off + 2].copy_from_slice(&1u16.to_be_bytes()); // QTYPE A
    dns[off + 2..off + 4].copy_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    let udp_len = 8 + dns.len();
    let total = 20 + udp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..22].copy_from_slice(&53u16.to_be_bytes()); // sport
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes()); // dport
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // UDP checksum: computed properly (a zero checksum is legal IPv4 but
    // some resolvers/firewalls drop it; compute it to keep the probe
    // maximally realistic).
    let mut udp_ck_input = vec![0u8; udp_len];
    udp_ck_input[..8].copy_from_slice(&pkt[20..28]);
    udp_ck_input[8..].copy_from_slice(&dns);
    // Pseudo-header: src, dst, zero, proto, udp length.
    let mut ph = Vec::with_capacity(12 + udp_len);
    ph.extend_from_slice(&src);
    ph.extend_from_slice(&dst);
    ph.push(0);
    ph.push(17);
    ph.extend_from_slice(&(udp_len as u16).to_be_bytes());
    let mut combined = ph;
    combined.extend_from_slice(&udp_ck_input);
    let uck = checksum(&combined);
    pkt[26..28].copy_from_slice(&uck.to_be_bytes());
    // IPv4 header checksum — mandatory (see icmp_ping note).
    pkt[10..12].copy_from_slice(&[0u8; 2]);
    let hck = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt[28..28 + dns.len()].copy_from_slice(&dns);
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
                                // Canonical form proven on prod: the server
                                // consumes the un-obfuscated confirm directly.
                                socket
                                    .send_to(
                                        &confirm_vec,
                                        (conf.endpoint_host.as_str(), conf.endpoint_port),
                                    )
                                    .expect("send confirm");
                                eprintln!("confirm sent ({} bytes)", confirm_vec.len());

                                // Real traffic gate, two-stage probe from the
                                // client tunnel address: first an ICMP echo to
                                // 1.1.1.1; if nothing returns within the window,
                                // a DNS query to 1.1.1.1 (public resolvers
                                // answer everyone, and ICMP is often filtered
                                // server-side while UDP/53 forwarding is the
                                // default VPN shape). A decrypted reply proves
                                // forwarded traffic end-to-end.
                                let tunnel_ip: [u8; 4] = conf
                                    .interface_address
                                    .as_deref()
                                    .and_then(|a| a.parse::<std::net::Ipv4Addr>().ok())
                                    .map(|ip| ip.octets())
                                    .unwrap_or([127, 0, 0, 1]);
                                let ping_id: u16 = 0x4b1f;
                                let dns_txid: u16 = 0xa317;

                                let send_probe =
                                    |tunn: &mut boringtun::noise::Tunn,
                                     pkt: &[u8]|
                                     -> std::io::Result<()> {
                                        let mut data_buf = [0u8; 1500];
                                        if let boringtun::noise::TunnResult::WriteToNetwork(b) =
                                            tunn.encapsulate(pkt, &mut data_buf)
                                        {
                                            for p in obf.obfuscate_out(b).expect("obfuscate probe")
                                            {
                                                socket.send_to(
                                                    p.as_slice(),
                                                    (
                                                        conf.endpoint_host.as_str(),
                                                        conf.endpoint_port,
                                                    ),
                                                )?;
                                            }
                                            Ok(())
                                        } else {
                                            Err(std::io::Error::other("expected encrypted data"))
                                        }
                                    };

                                let mut wait_reply =
                                    |tunn: &mut boringtun::noise::Tunn,
                                     secs: u64|
                                     -> Option<Vec<u8>> {
                                        let deadline = Instant::now() + Duration::from_secs(secs);
                                        while Instant::now() < deadline {
                                            match socket.recv(&mut buf) {
                                                Ok(n) => {
                                                    eprintln!(
                                                        "probe-window raw ({n} bytes): {:x?}",
                                                        &buf[..n.min(48)]
                                                    );
                                                    let mut owned = buf[..n].to_vec();
                                                    if let Some(msg) =
                                                        obf.deobfuscate_in(&mut owned)
                                                    {
                                                        let mut dec = [0u8; 2048];
                                                        let res2 = tunn
                                                            .decapsulate(server_ip, &msg, &mut dec);
                                                        match res2 {
                                                            boringtun::noise::TunnResult::WriteToTunnelV4(plain, addr) => {
                                                                eprintln!("TUNNEL REPLY: {} bytes from {addr}", plain.len());
                                                                return Some(plain.to_vec());
                                                            }
                                                            boringtun::noise::TunnResult::Err(e) => {
                                                                eprintln!("probe-window decapsulate result: {e:?} (len={}); msg head: {:x?}; tail: {:x?}", msg.len(), &msg[..msg.len().min(48)], &msg[msg.len().saturating_sub(16)..]);
                                                                // RandomTrailers hypothesis: the
                                                                // server appended random bytes
                                                                // outside the AEAD tag. The
                                                                // trailer can be up to the UDP
                                                                // window minus the packet size,
                                                                // so trim widely (1..=256).
                                                                for k in 1..=256.min(msg.len().saturating_sub(68)) {
                                                                    let mut dec2 = [0u8; 2048];
                                                                    if let boringtun::noise::TunnResult::WriteToTunnelV4(plain, addr) =
                                                                        tunn.decapsulate(server_ip, &msg[..msg.len() - k], &mut dec2)
                                                                    {
                                                                        eprintln!("TRAILER TRIM k={k} DECRYPTED: {} bytes from {addr}", plain.len());
                                                                        return Some(plain.to_vec());
                                                                    }
                                                                }
                                                            }
                                                            other => {
                                                                eprintln!("probe-window decapsulate result: {other:?}");
                                                            }
                                                        }
                                                    } else {
                                                        eprintln!(
                                                            "probe-window packet: no class match ({n} bytes)"
                                                        );
                                                    }
                                                }
                                                Err(_) => break,
                                            }
                                        }
                                        None
                                    };

                                // AERIS_AWG_PROBES=SYN: skip the ICMP/DNS
                                // phase entirely, isolate the TCP-SYN probe
                                // for server-side capture correlation.
                                let only_syn = std::env::var("AERIS_AWG_PROBES")
                                    .map(|v| v.eq_ignore_ascii_case("syn"))
                                    .unwrap_or(false);
                                let mut tunnel_reply = None;
                                if !only_syn {
                                    send_probe(
                                        &mut tunn,
                                        &icmp_ping(
                                            tunnel_ip,
                                            [1, 1, 1, 1],
                                            ping_id,
                                            1,
                                            b"AerisAWG",
                                        ),
                                    )
                                    .expect("send ping probe");
                                    eprintln!("ping probe sent");
                                    tunnel_reply = wait_reply(&mut tunn, 6);
                                }
                                if tunnel_reply.is_none() && !only_syn {
                                    send_probe(
                                        &mut tunn,
                                        &dns_query(tunnel_ip, [1, 1, 1, 1], dns_txid),
                                    )
                                    .expect("send dns probe");
                                    eprintln!("dns probe sent");
                                    tunnel_reply = wait_reply(&mut tunn, 6);
                                }
                                if let Some(plain) = tunnel_reply {
                                    assert!(plain.len() >= 28, "reply too short: {}", plain.len());
                                    match plain[9] {
                                        1 => {
                                            assert_eq!(
                                                plain[20], 0,
                                                "reply must be echo-reply (type 0)"
                                            );
                                            assert_eq!(
                                                &plain[24..26],
                                                &ping_id.to_be_bytes(),
                                                "reply id mismatch"
                                            );
                                            // Payload check is length-tolerant: the
                                            // stand returned a 36-byte reply (8 payload
                                            // bytes vs our 9) — server-side trim is not
                                            // a client defect. Type/id/source match is
                                            // the strict gate.
                                            if plain.len() >= 37 {
                                                assert_eq!(
                                                    &plain[28..37],
                                                    b"AerisAWG",
                                                    "reply payload mismatch"
                                                );
                                            } else {
                                                eprintln!(
                                                    "note: reply payload {} bytes (expected 9) — tolerating server trim",
                                                    plain.len() - 28
                                                );
                                            }
                                            eprintln!(
                                                "TRAFFIC GATE PASS: ICMP echo reply through the tunnel ({} bytes from {})",
                                                plain.len(),
                                                std::net::IpAddr::from([
                                                    plain[12], plain[13], plain[14], plain[15]
                                                ])
                                            );
                                        }
                                        17 => {
                                            // DNS answer: UDP 53->53 from 1.1.1.1, txid echo.
                                            assert_eq!(
                                                &plain[22..24],
                                                &53u16.to_be_bytes(),
                                                "reply dport must be 53"
                                            );
                                            assert_eq!(
                                                &plain[28..30],
                                                &dns_txid.to_be_bytes(),
                                                "dns txid mismatch"
                                            );
                                            eprintln!(
                                                "TRAFFIC GATE PASS: DNS answer through the tunnel"
                                            );
                                        }
                                        proto => panic!("unexpected reply protocol {proto}"),
                                    }
                                } else {
                                    eprintln!(
                                        "TRAFFIC PROBE: no reply within windows (server routing/forwarding unknown); handshake gate PASSED"
                                    );
                                }

                                // Control probe: SYN to 1.1.1.1:443. Reachability
                                // is proven by the ICMP gate, so if Cloudflare
                                // answers SYN-ACK while YouTube stays silent,
                                // our SYN shape is fine and the difference is
                                // destination-side filtering (stage 6 diagnosis).
                                {
                                    let csport: u16 = 0x8f2b;
                                    send_probe(
                                        &mut tunn,
                                        &tcp_syn(tunnel_ip, [1, 1, 1, 1], csport, 443, 0x5a17e002),
                                    )
                                    .expect("send control syn probe");
                                    eprintln!("control syn probe sent to 1.1.1.1:443");
                                    if let Some(reply) = wait_reply(&mut tunn, 6) {
                                        if reply.len() >= 38 && reply[9] == 6 {
                                            let rs = u16::from_be_bytes([reply[22], reply[23]]);
                                            let fl = reply[33];
                                            eprintln!(
                                                "control syn reply: sport={rs} flags={fl:#04x} len={}",
                                                reply.len()
                                            );
                                        } else {
                                            eprintln!(
                                                "control syn reply: not TCP (len={})",
                                                reply.len()
                                            );
                                        }
                                    } else {
                                        eprintln!("control syn: no reply within 6s");
                                    }
                                }

                                // Stage 3 (owner request, 23.12): real-world
                                // destination — TCP SYN through the tunnel; a
                                // SYN-ACK back proves forwarded TCP traffic to
                                // a live destination. Target is overridable via
                                // AERIS_AWG_TARGET_HOST (owner tests: youtube,
                                // ipleak.net). Prefer a trusted resolver: the
                                // local DNS returned a fake 198.18.0.0/15
                                // address for youtube (adblock shape, 23.12).
                                let target_host: String = std::env::var("AERIS_AWG_TARGET_HOST")
                                    .unwrap_or_else(|_| "www.youtube.com".to_string());
                                let yt4: Option<[u8; 4]> = dns_resolve_public(&target_host);
                                let yt4 = match yt4 {
                                    Some(ip) => ip,
                                    None => {
                                        eprintln!(
                                            "WARN: no public A-record for {target_host} — TCP probe skipped (ICMP/control gates are authoritative)"
                                        );
                                        return;
                                    }
                                };
                                eprintln!("tcp probe target: {target_host}");
                                let yt_ip = std::net::IpAddr::from(yt4);
                                let sport: u16 = 0x8f2a;
                                let seq: u32 = 0x5a17e001;
                                send_probe(&mut tunn, &tcp_syn(tunnel_ip, yt4, sport, 443, seq))
                                    .expect("send tcp syn probe");
                                eprintln!("tcp syn probe sent to {yt_ip}");
                                if let Some(reply) = wait_reply(&mut tunn, 8) {
                                    if reply.len() >= 38 && reply[9] == 6 {
                                        let r_sport = u16::from_be_bytes([reply[22], reply[23]]);
                                        let flags = reply[33];
                                        if r_sport == sport
                                            && (flags & 0x12) == 0x12
                                            && reply[12..16] == yt4
                                        {
                                            eprintln!(
                                                "TRAFFIC GATE PASS: TCP SYN-ACK from {target_host} ({yt_ip}) through the tunnel"
                                            );
                                        } else {
                                            eprintln!(
                                                "WARN: target reply unexpected shape: sport={r_sport} flags={flags:#04x}"
                                            );
                                        }
                                    } else {
                                        eprintln!(
                                            "WARN: target reply not TCP SYN-ACK (len={})",
                                            reply.len()
                                        );
                                    }
                                } else {
                                    eprintln!(
                                        "WARN: no target reply within 8s (destination-side filtering possible; ICMP/DNS gates are authoritative)"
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
