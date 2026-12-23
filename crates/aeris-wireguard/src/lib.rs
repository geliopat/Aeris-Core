//! WireGuard proxy support (ROADMAP stage 6, PROTO-03).
//!
//! Typed configuration for WireGuard proxies (Mihomo `type: wireguard`
//! shape) with fail-closed validation, plus assembly of the boringtun
//! `Tunn` protocol object. The fork lives in `third_party/boringtun`
//! (upstream cloudflare/boringtun 0.7.1, commit
//! 051c9d47dc9c5cb36e461b7d36dcd673820dc98b, BSD-3-Clause) with `ring`
//! removed from the runtime tree per D-30.
//!
//! AmneziaWG obfuscation parameters (Jc/Jmin/Jmax/S1-S4/H1-H4) are NOT
//! accepted here yet: the clean-room obfuscation layer lands after the
//! plain WireGuard interop gate (D-26 sources: amneziawg-go ea49d58).

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use boringtun::noise::Tunn;
use boringtun::x25519;
use thiserror::Error;

/// One WireGuard proxy as presented by Mihomo-style configuration.
///
/// All key material is base64 (32 bytes for X25519 keys, 3 bytes for the
/// reserved field). Validation is fail-closed: any malformed field aborts
/// proxy construction with a typed error; no silent fallbacks.
#[derive(Debug, Clone)]
pub struct WireGuardProxyConfig {
    /// Client static private key (X25519, 32 bytes).
    pub private_key: [u8; 32],
    /// Server static public key (X25519, 32 bytes).
    pub peer_public_key: [u8; 32],
    /// Optional preshared key (Noise PSK, 32 bytes).
    pub preshared_key: Option<[u8; 32]>,
    /// Server endpoint host (DNS name or IP literal).
    pub server: String,
    /// Server endpoint port.
    pub port: u16,
    /// Allowed IP ranges (CIDR strings), validated individually.
    pub allowed_ips: Vec<String>,
    /// PersistentKeepalive interval in seconds, if set.
    pub persistent_keepalive: Option<u16>,
    /// Mihomo `reserved` field (3 bytes, base64 or "a,b,c" form).
    pub reserved: Option<[u8; 3]>,
}

/// Fail-closed validation errors for [`WireGuardProxyConfig`].
#[derive(Debug, Clone, Error)]
pub enum WireGuardConfigError {
    /// base64 decoding failed for a key field.
    #[error("field `{field}`: invalid base64")]
    BadBase64 { field: &'static str },
    /// Decoded key length differs from the protocol requirement.
    #[error("field `{field}`: decoded length {got}, expected {expected}")]
    BadLength {
        field: &'static str,
        got: usize,
        expected: usize,
    },
    /// Server endpoint host is empty.
    #[error("server: endpoint host must not be empty")]
    EmptyServer,
    /// A CIDR entry in allowed-ips failed to parse.
    #[error("allowed-ips[{index}]: invalid CIDR '{value}'")]
    BadAllowedIp { index: usize, value: String },
    /// The reserved field has a bad shape (neither base64 nor a,b,c).
    #[error("reserved: expected 3 base64 bytes or a comma-separated triple")]
    BadReserved,
}

/// Decode a fixed-size base64 field with typed errors.
fn decode_key(
    field: &'static str,
    value: &str,
    expected: usize,
) -> Result<[u8; 32], WireGuardConfigError> {
    let raw = B64
        .decode(value.trim())
        .map_err(|_| WireGuardConfigError::BadBase64 { field })?;
    if raw.len() != expected {
        return Err(WireGuardConfigError::BadLength {
            field,
            got: raw.len(),
            expected,
        });
    }
    let mut out = [0u8; 32];
    out[..expected].copy_from_slice(&raw);
    Ok(out)
}

impl WireGuardProxyConfig {
    /// Build and validate a config from raw Mihomo-style fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        private_key_b64: &str,
        peer_public_key_b64: &str,
        server: &str,
        port: u16,
        allowed_ips: &[String],
        preshared_key_b64: Option<&str>,
        reserved_b64: Option<&str>,
        persistent_keepalive: Option<u16>,
    ) -> Result<Self, WireGuardConfigError> {
        let private_key = decode_key("private-key", private_key_b64, 32)?;
        let peer_public_key = decode_key("peer-public-key", peer_public_key_b64, 32)?;
        let preshared_key = match preshared_key_b64 {
            Some(v) if !v.trim().is_empty() => Some(decode_key("preshared-key", v, 32)?),
            _ => None,
        };
        if server.trim().is_empty() {
            return Err(WireGuardConfigError::EmptyServer);
        }
        for (index, cidr) in allowed_ips.iter().enumerate() {
            if parse_cidr(cidr).is_none() {
                return Err(WireGuardConfigError::BadAllowedIp {
                    index,
                    value: cidr.clone(),
                });
            }
        }
        let reserved = match reserved_b64 {
            Some(v) if !v.trim().is_empty() => Some(parse_reserved(v)?),
            _ => None,
        };
        Ok(Self {
            private_key,
            peer_public_key,
            preshared_key,
            server: server.trim().to_owned(),
            port,
            allowed_ips: allowed_ips.iter().map(|s| s.trim().to_owned()).collect(),
            persistent_keepalive,
            reserved,
        })
    }

    /// Assemble the boringtun protocol object for this config.
    ///
    /// `index` is the peer slot id (0 for a single-peer proxy); the rate
    /// limiter stays internal (default policy) until the device layer
    /// lands in stage 9 (TUN integration).
    pub fn build_tunn(&self, index: u32) -> Tunn {
        let secret = x25519::StaticSecret::from(self.private_key);
        Tunn::new(
            secret,
            x25519::PublicKey::from(self.peer_public_key),
            self.preshared_key,
            self.persistent_keepalive,
            index,
            None,
        )
    }
}

/// Minimal CIDR sanity check: `prefix/prefix_len` with numeric octets.
/// Full range semantics belong to the routing layer (stage 9); here we
/// only reject malformed entries fail-closed.
fn parse_cidr(value: &str) -> Option<()> {
    let (addr, prefix) = value.split_once('/')?;
    let prefix: u8 = prefix.trim().parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let octets: Vec<&str> = addr.trim().split('.').collect();
    match octets.len() {
        4 => {
            for o in &octets {
                // u8 parse rejects out-of-range and non-numeric in one pass.
                let _: u8 = o.parse().ok()?;
            }
            if prefix > 32 {
                return None;
            }
        }
        _ => {
            // IPv6 literals: defer to prefix bound only (stage 9 refines).
            if !addr.contains(':') {
                return None;
            }
        }
    }
    Some(())
}

/// Parse the Mihomo `reserved` field: 3 base64 bytes or "a,b,c".
fn parse_reserved(value: &str) -> Result<[u8; 3], WireGuardConfigError> {
    let trimmed = value.trim();
    // Base64 triple form first (match-with-guard avoids a nested if);
    // comma-separated triple below.
    match B64.decode(trimmed) {
        Ok(raw) if raw.len() == 3 => return Ok([raw[0], raw[1], raw[2]]),
        _ => {}
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() == 3 {
        let mut out = [0u8; 3];
        for (i, p) in parts.iter().enumerate() {
            let n: u8 = p.parse().map_err(|_| WireGuardConfigError::BadReserved)?;
            out[i] = n;
        }
        return Ok(out);
    }
    Err(WireGuardConfigError::BadReserved)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "gNzV4mUxLrJd0kXw9uFqMnZ1yH4tC6eB8sV2pQ0Rk3M="; // 32B b64
    const KEY_B: &str = "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=";

    fn valid() -> WireGuardProxyConfig {
        WireGuardProxyConfig::new(
            KEY_A,
            KEY_B,
            "162.159.192.1",
            2916,
            &[String::from("0.0.0.0/0")],
            None,
            None,
            None,
        )
        .expect("valid config")
    }

    #[test]
    fn valid_config_parses_and_builds_tunn() {
        let cfg = valid();
        assert_eq!(cfg.port, 2916);
        // build_tunn must not panic with well-formed keys.
        let _tunn = cfg.build_tunn(0);
    }

    #[test]
    fn bad_base64_fails_closed() {
        let err = WireGuardProxyConfig::new(
            "!!!not-base64!!!",
            KEY_B,
            "1.2.3.4",
            1,
            &[],
            None,
            None,
            None,
        )
        .expect_err("bad base64 must fail");
        assert!(matches!(err, WireGuardConfigError::BadBase64 { .. }));
    }

    #[test]
    fn wrong_key_length_fails_closed() {
        let short = B64.encode([7u8; 16]);
        let err = WireGuardProxyConfig::new(&short, KEY_B, "1.2.3.4", 1, &[], None, None, None)
            .expect_err("16-byte key must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::BadLength { expected: 32, .. }
        ));
    }

    #[test]
    fn bad_cidr_fails_closed() {
        let err = WireGuardProxyConfig::new(
            KEY_A,
            KEY_B,
            "1.2.3.4",
            1,
            &[String::from("not-a-cidr")],
            None,
            None,
            None,
        )
        .expect_err("bad CIDR must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::BadAllowedIp { index: 0, .. }
        ));
    }

    #[test]
    fn empty_server_fails_closed() {
        let err = WireGuardProxyConfig::new(KEY_A, KEY_B, "  ", 1, &[], None, None, None)
            .expect_err("empty server must fail");
        assert!(matches!(err, WireGuardConfigError::EmptyServer));
    }

    #[test]
    fn reserved_triple_form_parses() {
        let cfg =
            WireGuardProxyConfig::new(KEY_A, KEY_B, "1.2.3.4", 1, &[], None, Some("1,2,3"), None)
                .expect("reserved triple");
        assert_eq!(cfg.reserved, Some([1, 2, 3]));
    }

    #[test]
    fn reserved_garbage_fails_closed() {
        let err =
            WireGuardProxyConfig::new(KEY_A, KEY_B, "1.2.3.4", 1, &[], None, Some("1,2"), None)
                .expect_err("2-part reserved must fail");
        assert!(matches!(err, WireGuardConfigError::BadReserved));
    }

    /// Loopback handshake + transport proof: two Tunn instances exchange
    /// Noise_XX handshake and encrypted data without any network stack.
    /// This is the protocol-level interop gate before the real-server run
    /// (owner's AmneziaWG stand on host `fl`).
    ///
    /// Key pairing note: X25519 public keys are derived from the secret
    /// WITH scalar clamping (`PublicKey::from(&StaticSecret)`), so the
    /// peer field must carry the derived public key — raw base64 bytes
    /// would not survive the clamp round-trip and mac1 verification
    /// would fail (observed in development, 23.12).
    #[test]
    fn loopback_noise_handshake_and_transport() {
        let pub_a = B64
            .encode(x25519::PublicKey::from(&x25519::StaticSecret::from([0xAAu8; 32])).as_bytes());
        let pub_b = B64
            .encode(x25519::PublicKey::from(&x25519::StaticSecret::from([0xBBu8; 32])).as_bytes());

        let client = WireGuardProxyConfig::new(
            &B64.encode([0xAAu8; 32]),
            &pub_b,
            "127.0.0.1",
            1,
            &[],
            None,
            None,
            None,
        )
        .expect("client config");
        let server_cfg = WireGuardProxyConfig::new(
            &B64.encode([0xBBu8; 32]),
            &pub_a,
            "127.0.0.1",
            1,
            &[],
            None,
            None,
            None,
        )
        .expect("server mirror config");

        let mut a = client.build_tunn(0);
        let mut b = server_cfg.build_tunn(0);

        // Drain helper: decapsulate until Done, collecting outbound bytes.
        fn drain_addr(
            tunn: &mut Tunn,
            datagram: &[u8],
            buf: &mut [u8; 256],
            src: &mut Option<std::net::IpAddr>,
        ) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let mut current = datagram;
            loop {
                let res = tunn.decapsulate(src.take(), current, buf);
                if !matches!(res, boringtun::noise::TunnResult::WriteToNetwork(_)) {
                    eprintln!("drain stopped with: {res:?}");
                }
                match res {
                    boringtun::noise::TunnResult::WriteToNetwork(bytes) => {
                        out.push(bytes.to_vec());
                        current = &[]; // repeated-call drain per boringtun docs
                    }
                    _ => break,
                }
            }
            out
        }
        let drain = |t: &mut Tunn, d: &[u8], b: &mut [u8; 256]| {
            let mut none = None;
            drain_addr(t, d, b, &mut none)
        };

        // Client initiates: encapsulate triggers handshake initiation.
        let plaintext = [0u8; 64];
        let mut buf = [0u8; 256];
        let out = a.encapsulate(&plaintext, &mut buf);
        let init_bytes = match out {
            boringtun::noise::TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            other => panic!("expected handshake initiation, got {other:?}"),
        };

        // Server receives initiation -> responds. src_addr required by the
        // rate limiter's replay window.
        let mut resp_buf = [0u8; 256];
        let mut server_src: Option<std::net::IpAddr> =
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let resp = drain_addr(&mut b, &init_bytes, &mut resp_buf, &mut server_src);
        let resp_bytes = resp
            .into_iter()
            .next()
            .expect("server must emit handshake response");

        // Client receives response -> session established.
        let mut data_buf = [0u8; 256];
        let _after = drain(&mut a, &resp_bytes, &mut data_buf);

        // Minimal valid IPv4 header (version 4, IHL 5, total length, src IP)
        // — the decapsulator validates the IP layer, so payloads must be
        // real IP packets, not raw bytes.
        fn minimal_ipv4(payload_len: usize) -> Vec<u8> {
            let mut pkt = vec![0u8; 20 + payload_len];
            pkt[0] = 0x45;
            let total = (20 + payload_len) as u16;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[12..16].copy_from_slice(&[127, 0, 0, 1]);
            for (i, b) in pkt[20..].iter().enumerate() {
                let _ = i;
                let _ = b;
            }
            for (i, byte) in pkt[20..].iter_mut().enumerate() {
                *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
            }
            pkt
        }

        // Initiator confirms: first data packet establishes the responder's
        // session (WireGuard: responder session appears on first inbound
        // data after the handshake response).
        let confirm_pkt = minimal_ipv4(16);
        let mut confirm_buf = [0u8; 256];
        let confirm = a.encapsulate(&confirm_pkt, &mut confirm_buf);
        match confirm {
            boringtun::noise::TunnResult::WriteToNetwork(bytes) => {
                let mut srv_dec = [0u8; 256];
                let mut srv_src: Option<std::net::IpAddr> =
                    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                let r = drain_addr(&mut b, bytes, &mut srv_dec, &mut srv_src);
                let _ = r;
            }
            other => panic!("expected confirm data packet, got {other:?}"),
        }

        // Server sends encrypted data; client decrypts it.
        let reply_pkt = minimal_ipv4(32);
        let reply = b.encapsulate(&reply_pkt, &mut buf);
        let enc = match reply {
            boringtun::noise::TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            other => panic!("expected encrypted data packet, got {other:?}"),
        };
        let mut dec_buf = [0u8; 256];
        let dec = a.decapsulate(None, &enc, &mut dec_buf);
        match dec {
            boringtun::noise::TunnResult::WriteToTunnelV4(plain, addr) => {
                assert_eq!(plain, &reply_pkt[..]);
                assert_eq!(addr, std::net::Ipv4Addr::LOCALHOST);
            }
            other => panic!("expected decrypted tunnel payload, got {other:?}"),
        }
    }
}
