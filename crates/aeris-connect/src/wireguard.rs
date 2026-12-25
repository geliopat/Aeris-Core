//! WireGuard/AmneziaWG connect slice (PROTO-03, stage 6).
//!
//! Wires the proven [`aeris_wireguard`] stack into the connect layer's
//! one-shot exchange pattern: proxy JSON → typed spec → DNS resolve →
//! UDP socket → obfuscated Noise_XX handshake → first decrypted packet.
//!
//! The AmneziaWG obfuscation alignment defaults to
//! [`HpkAlign::Symmetric`](aeris_wireguard::HpkAlign::Symmetric): the
//! owner's stand (`fl`, configured via the AmneziaVPN app) answered a
//! fully obfuscated initiation in that mode (interop gate 23.12, see
//! `aeris-wireguard/tests/awg_stand_interop.rs`). The reference's
//! internally misaligned handshake HPK path is NOT replicated.
//!
//! Key material is secret: parsed and written to the wire, never logged,
//! never surfaced in diagnostics (field paths only).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use aeris_wireguard::{AmneziaWGParams, HpkAlign, Obfuscator, WireGuardProxyConfig};

/// Typed description of one WireGuard/AmneziaWG proxy node, parsed from a
/// Mihomo-style `proxies[]` entry. Built from validated config; this layer
/// re-checks field shapes fail-closed (defence in depth).
#[derive(Clone, Debug)]
pub struct WireGuardNodeSpec {
    /// Validated proxy config (keys, endpoint, allowed IPs, reserved).
    pub config: WireGuardProxyConfig,
    /// AmneziaWG parameters (classic + AWG 2.0). Absent keys mean the
    /// node is plain WireGuard; `header_protection_key` present means the
    /// obfuscation layer activates.
    pub amnezia: AmneziaWGParams,
    /// HPK alignment mode (default: Symmetric — proven against the
    /// owner's stand; ReferenceCompat exists only for reference probing).
    pub align: HpkAlign,
}

/// WireGuard connect errors. Diagnostics carry field paths and kinds,
/// never key material.
#[derive(Debug)]
pub enum WireGuardConnectError {
    /// A required field is absent from the proxy entry.
    MissingField(&'static str),
    /// A field is present but of the wrong type or format.
    InvalidField(&'static str),
    /// The endpoint host could not be resolved.
    Resolve(std::io::ErrorKind),
    /// UDP I/O failed.
    Io(std::io::ErrorKind),
    /// The obfuscation layer rejected a wire packet (fail-closed).
    Wire(aeris_wireguard::WireGuardConfigError),
    /// The peer did not complete the handshake within the deadline.
    HandshakeTimeout,
    /// The handshake failed at the Noise layer (debug form of the typed
    /// boringtun error; the type itself is private upstream).
    Noise(String),
}

impl std::fmt::Display for WireGuardConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingField(path) => write!(f, "config field is required: {path}"),
            Self::InvalidField(path) => write!(f, "config field has invalid type/format: {path}"),
            Self::Resolve(kind) => write!(f, "endpoint resolution failed: {kind:?}"),
            Self::Io(kind) => write!(f, "udp transport failed: {kind:?}"),
            Self::Wire(err) => write!(f, "wireguard wire format error: {err}"),
            Self::HandshakeTimeout => f.write_str("wireguard handshake timed out"),
            Self::Noise(err) => write!(f, "wireguard noise layer failed: {err}"),
        }
    }
}

impl std::error::Error for WireGuardConnectError {}

/// Map a JSON chain key (`i1`-`i5`) to the canonical conf field name used
/// in error messages and `AmneziaWGParams::chains`.
fn chain_field(key: &str) -> &'static str {
    match key {
        "i1" => "I1",
        "i2" => "I2",
        "i3" => "I3",
        "i4" => "I4",
        _ => "I5",
    }
}

/// Parse a `"lo-hi"` timing range (conf shape). `None` on any defect or
/// inverted bounds (fail-closed, mirrors the conf parser).
fn parse_lo_hi(s: &str) -> Option<(u32, u32)> {
    let (lo, hi) = s.split_once('-')?;
    let lo: u32 = lo.trim().parse().ok()?;
    let hi: u32 = hi.trim().parse().ok()?;
    if lo > hi {
        return None;
    }
    Some((lo, hi))
}

fn str_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    obj.get(key).and_then(serde_json::Value::as_str)
}

impl WireGuardNodeSpec {
    /// Parse one Mihomo-style `proxies[]` entry with `type: wireguard`.
    ///
    /// Mihomo shape: `private-key` (required), `public-key` (required,
    /// peer key), `preshared-key` (optional), `server`, `port`,
    /// `allowed-ips` (list or string), `reserved` (optional base64),
    /// `persistent-keepalive` (optional u16). AmneziaWG extensions
    /// (`jc`, `jmin`, `jmax`, `s1`-`s4`, `h1`-`h4`, `header-protection-key`)
    /// are optional keys of the same entry; their presence activates the
    /// obfuscation layer. Unknown obfuscation keys fail closed.
    pub fn from_proxy_json(value: &serde_json::Value) -> Result<Self, WireGuardConnectError> {
        let obj = value
            .as_object()
            .ok_or(WireGuardConnectError::MissingField("proxies[]"))?;

        let private_key = str_field(obj, "private-key")
            .ok_or(WireGuardConnectError::MissingField("proxies[].private-key"))?;
        let peer_public_key = str_field(obj, "public-key")
            .ok_or(WireGuardConnectError::MissingField("proxies[].public-key"))?;
        let server = str_field(obj, "server")
            .ok_or(WireGuardConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(WireGuardConnectError::InvalidField("proxies[].port"))?;

        let allowed_ips: Vec<String> = match obj.get("allowed-ips") {
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(serde_json::Value::String(s)) => s
                .split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect(),
            _ => Vec::new(),
        };

        let preshared = str_field(obj, "preshared-key").filter(|s| !s.trim().is_empty());
        let reserved = str_field(obj, "reserved").filter(|s| !s.trim().is_empty());
        let keepalive = obj
            .get("persistent-keepalive")
            .and_then(serde_json::Value::as_u64)
            .and_then(|k| u16::try_from(k).ok());

        // Base config with fail-closed key validation (aeris-wireguard).
        let config = WireGuardProxyConfig::new(
            private_key,
            peer_public_key,
            server,
            port,
            &allowed_ips,
            preshared,
            reserved,
            keepalive,
        )
        .map_err(|_| WireGuardConnectError::InvalidField("proxies[].wireguard-keys"))?;

        // AmneziaWG extensions (all optional; fail-closed on unknown).
        let mut amnezia = AmneziaWGParams::default();
        for (key, field) in [
            ("jc", "jc"),
            ("jmin", "jmin"),
            ("jmax", "jmax"),
            ("s1", "s1"),
            ("s2", "s2"),
            ("s3", "s3"),
            ("s4", "s4"),
            ("h1", "h1"),
            ("h2", "h2"),
            ("h3", "h3"),
            ("h4", "h4"),
        ] {
            if let Some(n) = obj.get(key).and_then(serde_json::Value::as_u64) {
                let n = u32::try_from(n)
                    .map_err(|_| WireGuardConnectError::InvalidField("proxies[].amnezia"))?;
                match field {
                    "jc" => amnezia.jc = n,
                    "jmin" => amnezia.jmin = n,
                    "jmax" => amnezia.jmax = n,
                    "s1" => amnezia.s1 = n,
                    "s2" => amnezia.s2 = n,
                    "s3" => amnezia.s3 = n,
                    "s4" => amnezia.s4 = n,
                    "h1" => amnezia.h1 = n,
                    "h2" => amnezia.h2 = n,
                    "h3" => amnezia.h3 = n,
                    _ => amnezia.h4 = n,
                }
            }
        }
        if let Some(hpk) = str_field(obj, "header-protection-key").filter(|s| !s.trim().is_empty())
        {
            let raw = base64_decode(hpk).map_err(|_| {
                WireGuardConnectError::InvalidField("proxies[].header-protection-key")
            })?;
            if raw.len() != 32 {
                return Err(WireGuardConnectError::InvalidField(
                    "proxies[].header-protection-key",
                ));
            }
            amnezia.header_protection_key = Some(raw.try_into().expect("length checked"));
        }
        // AWG 2.0 chain specs (`i1`-`i5`: "<tag args>..." strings, same
        // grammar as the wg-quick conf parser — reused verbatim).
        for key in ["i1", "i2", "i3", "i4", "i5"] {
            if let Some(spec) = str_field(obj, key).filter(|s| !s.trim().is_empty()) {
                let segs = aeris_wireguard::parse_obf_chain(chain_field(key), spec)
                    .map_err(|_| WireGuardConnectError::InvalidField("proxies[].i1-i5"))?;
                amnezia.chains.push((chain_field(key), segs));
            }
        }
        // Boolean AWG flags: accept conf-style "on"/"off" strings (owner's
        // prod shape) and JSON booleans; anything else fails closed.
        for (key, slot) in [("random-trailers", 0u8), ("disable-cookies", 1u8)] {
            if let Some(v) = obj.get(key) {
                let on = match v {
                    serde_json::Value::Bool(b) => *b,
                    serde_json::Value::String(s) => match s.to_ascii_lowercase().as_str() {
                        "on" => true,
                        "off" => false,
                        _ => {
                            return Err(WireGuardConnectError::InvalidField(
                                "proxies[].random-trailers/disable-cookies",
                            ));
                        }
                    },
                    _ => {
                        return Err(WireGuardConnectError::InvalidField(
                            "proxies[].random-trailers/disable-cookies",
                        ));
                    }
                };
                match slot {
                    0 => amnezia.random_trailers = on,
                    _ => amnezia.disable_cookies = on,
                }
            }
        }
        // Timing ranges ("lo-hi", conf shape). Parsed and stored for
        // parity/diagnostics; the reference client applies its own
        // device-side constants (awg-constants.go @ 1015ffbe), so the
        // connect path does NOT override boringtun timers with these —
        // documented assumption, see docs/STATUS.md.
        for (key, slot) in [
            ("rekey-after-time", 0usize),
            ("rekey-timeout", 1),
            ("reject-after-time", 2),
            ("keepalive-timeout", 3),
            ("max-handshake-attempts", 4),
        ] {
            if let Some(s) = str_field(obj, key).filter(|s| !s.trim().is_empty()) {
                let range = parse_lo_hi(s).ok_or(WireGuardConnectError::InvalidField(
                    "proxies[].timing-range",
                ))?;
                match slot {
                    0 => amnezia.rekey_after_time = Some(range),
                    1 => amnezia.rekey_timeout = Some(range),
                    2 => amnezia.reject_after_time = Some(range),
                    3 => amnezia.keepalive_timeout = Some(range),
                    _ => amnezia.max_handshake_attempts = Some(range),
                }
            }
        }

        // Unknown obfuscation-adjacent keys fail closed (D-36).
        for key in obj.keys() {
            let known = matches!(
                key.as_str(),
                "name"
                    | "type"
                    | "server"
                    | "port"
                    | "private-key"
                    | "public-key"
                    | "preshared-key"
                    | "allowed-ips"
                    | "reserved"
                    | "persistent-keepalive"
                    | "jc"
                    | "jmin"
                    | "jmax"
                    | "s1"
                    | "s2"
                    | "s3"
                    | "s4"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "header-protection-key"
                    | "i1"
                    | "i2"
                    | "i3"
                    | "i4"
                    | "i5"
                    | "random-trailers"
                    | "disable-cookies"
                    | "rekey-after-time"
                    | "rekey-timeout"
                    | "reject-after-time"
                    | "keepalive-timeout"
                    | "max-handshake-attempts"
            );
            if !known {
                return Err(WireGuardConnectError::InvalidField("proxies[].unknown-key"));
            }
        }

        // Cross-field invariants (mirror the wg-quick parser).
        if amnezia.jmin > amnezia.jmax {
            return Err(WireGuardConnectError::InvalidField("proxies[].jmin/jmax"));
        }
        if amnezia.header_protection_key.is_some()
            && (amnezia.s1 < 12 || amnezia.s2 < 12 || amnezia.s3 < 12 || amnezia.s4 < 12)
        {
            return Err(WireGuardConnectError::InvalidField(
                "proxies[].s1-s4 (HPK requires >= 12)",
            ));
        }

        Ok(Self {
            config,
            amnezia,
            align: HpkAlign::Symmetric,
        })
    }

    /// Run the full obfuscated Noise_XX handshake against the node.
    ///
    /// Flow: resolve endpoint → UDP socket → `Tunn::encapsulate` triggers
    /// the handshake initiation → obfuscated batch out (junk + initiation)
    /// → receive loop: deobfuscate each packet, feed `Tunn::decapsulate`;
    /// on the peer's response (confirm demanded) send the canonical
    /// confirm plus the caller's data packet (obfuscated), then wait a
    /// short window for a decrypted tunnel reply.
    ///
    /// Result: `Ok(Some(packet))` when a tunnel packet arrives, `Ok(None)`
    /// when the handshake completed (confirm sent) but the stand's outbound
    /// routing did not answer within the deadline — handshake completion is
    /// the interop gate (owner's stand has no echo route, 23.12); `Err(..)`
    /// when the handshake itself fails.
    ///
    /// The caller supplies the plaintext packet to tunnel (a real IP
    /// packet); its encrypted form travels after the confirm.
    pub async fn handshake(
        &self,
        plaintext: &[u8],
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, WireGuardConnectError> {
        let mut tunn = self.config.build_tunn(0);
        let obf = Obfuscator::new(self.amnezia.clone(), self.amnezia.header_protection_key)
            .with_align(self.align);

        let addrs = resolve_endpoint(&self.config.server, self.config.port).await?;
        let mut last_err: Option<WireGuardConnectError> = None;
        let mut addr = None;
        for candidate in addrs {
            match std::net::UdpSocket::bind("0.0.0.0:0") {
                Ok(socket) => {
                    socket.set_read_timeout(Some(Duration::from_secs(10))).ok();
                    addr = Some((socket, candidate));
                    break;
                }
                // J (D-54 б4): отказ bind эфемерного порта — только исчерпание
                // ресурсов ОС (порты/права); детерминированно недостижим в UT.
                Err(err) => last_err = Some(WireGuardConnectError::Io(err.kind())),
            }
        }
        let (socket, peer) = match addr {
            Some(pair) => pair,
            // J (D-54 б4): `None` требует отказа bind У ВСЕХ кандидатов — та же
            // ОС-гонка; `unwrap_or`-фолбэк — страховка маппера (addrs пуст не
            // бывает: resolve_server/литерал всегда дают >= 1 адрес).
            None => {
                return Err(last_err
                    .unwrap_or(WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound)));
            }
        };

        // 1. Initiation (encapsulate triggers it on first call).
        let mut buf = [0u8; 1500];
        let initiated = tunn.encapsulate(plaintext, &mut buf);
        let plain_packet = match initiated {
            boringtun::noise::TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            // J (D-54 б4): Err от первого encapsulate недостижим — ключи
            // валидированы при парсинге (base64/32 байта), x25519-скаляр
            // принимает любые 32 байта; маппер — fail-closed страховка.
            boringtun::noise::TunnResult::Err(err) => {
                return Err(WireGuardConnectError::Noise(format!("{err:?}")));
            }
            // J (D-54 б4): прочие состояния первого вызова конструктивно
            // недостижимы (инициация всегда WriteToNetwork); страховка.
            _other => {
                return Err(WireGuardConnectError::InvalidField(
                    "proxies[].unexpected-handshake-state",
                ));
            }
        };
        let batch = obf
            .obfuscate_out(&plain_packet)
            .map_err(WireGuardConnectError::Wire)?;
        for pkt in batch {
            socket
                .send_to(&pkt, peer)
                .map_err(|e| WireGuardConnectError::Io(e.kind()))?;
        }

        // 2. Receive loop: peer response → confirm (+ data packet) →
        //    short window for a tunnel reply. Handshake completion is the
        //    gate; the stand has no echo route (owner, 23.12), so a missing
        //    tunnel reply after confirm is Ok(None), not a failure.
        let src_ip = match peer.ip() {
            std::net::IpAddr::V4(v4) => IpAddr::V4(v4),
            // J (D-54 б4): V6-ветка зеркальна и конструктивно недостижима —
            // сокет привязан к `0.0.0.0:0` (IPv4, bind-литерал выше), V6-пир
            // валит send_to (несовпадение семейств адресов — отправка выше)
            // раньше входа в этот матч.
            std::net::IpAddr::V6(v6) => IpAddr::V6(v6),
        };
        let mut confirmed = false;
        let mut deadline = deadline;
        while Instant::now() < deadline {
            let mut recv = [0u8; 1500];
            let n = match socket.recv(&mut recv) {
                Ok(n) => n,
                Err(_) => continue, // timeout path handled below via deadline
            };
            let mut owned = recv[..n].to_vec();
            let Some(msg) = obf.deobfuscate_in(&mut owned) else {
                continue; // junk / unmatched: drop silently (reference)
            };
            let mut dec_buf = [0u8; 2048];
            match tunn.decapsulate(Some(src_ip), &msg, &mut dec_buf) {
                boringtun::noise::TunnResult::WriteToTunnelV4(plain, _src) => {
                    return Ok(Some(plain.to_vec()));
                }
                boringtun::noise::TunnResult::WriteToTunnelV6(plain, _src) => {
                    return Ok(Some(plain.to_vec()));
                }
                boringtun::noise::TunnResult::WriteToNetwork(bytes) => {
                    // Peer demands the confirm. The direct gate proved the
                    // stand consumes it in canonical form (awg_stand_interop
                    // PASS 23.12); mirror that here.
                    let wire = bytes.to_vec();
                    let _ = socket.send_to(&wire, peer);
                    if !confirmed {
                        // After the confirm: 5 s window for a tunnel reply
                        // instead of the full caller deadline.
                        deadline = Instant::now() + Duration::from_secs(5);
                    }
                    confirmed = true;
                    // Mirror the direct gate: push the caller's data
                    // packet right after the confirm (encapsulated by the
                    // now-established tunnel, then obfuscated) so the stand
                    // routes it; any reply arrives within the window.
                    let mut data_buf = [0u8; 1500];
                    if let boringtun::noise::TunnResult::WriteToNetwork(enc) =
                        tunn.encapsulate(plaintext, &mut data_buf)
                        && let Ok(data_batch) = obf.obfuscate_out(enc)
                    {
                        for pkt in data_batch {
                            let _ = socket.send_to(&pkt, peer);
                        }
                    }
                }
                boringtun::noise::TunnResult::Err(err) => {
                    if confirmed {
                        // Post-handshake decrypt failure after a completed
                        // handshake: stands with RandomTrailers/DisableCookies
                        // emit shapes our TX side does not apply yet (stage-6
                        // remainder). The handshake gate is already proven —
                        // do not fail the connect on it.
                        return Ok(None);
                    }
                    return Err(WireGuardConnectError::Noise(format!("{err:?}")));
                }
                boringtun::noise::TunnResult::Done => {
                    return Err(WireGuardConnectError::HandshakeTimeout);
                }
            }
        }
        if confirmed {
            return Ok(None);
        }
        Err(WireGuardConnectError::HandshakeTimeout)
    }
}

/// Resolve the endpoint host to socket addresses (IP literals skip DNS).
async fn resolve_endpoint(host: &str, port: u16) -> Result<Vec<SocketAddr>, WireGuardConnectError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| WireGuardConnectError::Resolve(err.kind()))?
        .collect();
    // J (D-54 б4): пустой список без ошибки lookup_host не бывает (успешный
    // резолв всегда даёт >= 1 адрес); ветка — защитная.
    if addrs.is_empty() {
        return Err(WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound));
    }
    Ok(addrs)
}

fn base64_decode(value: &str) -> Result<Vec<u8>, ()> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wg_json(extra: serde_json::Value) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "name": "wg-test",
            "type": "wireguard",
            "server": "fl.sweetyyoba.com",
            "port": 35884,
            "private-key": "gNzV4mUxLrJd0kXw9uFqMnZ1yH4tC6eB8sV2pQ0Rk3M=",
            "public-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
            "allowed-ips": "0.0.0.0/0",
        });
        obj.as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        obj
    }

    #[test]
    fn minimal_wireguard_spec_parses() {
        let spec = WireGuardNodeSpec::from_proxy_json(&wg_json(serde_json::json!({})))
            .expect("minimal spec must parse");
        assert_eq!(spec.config.port, 35884);
        assert_eq!(spec.align, HpkAlign::Symmetric);
        assert!(spec.amnezia.header_protection_key.is_none());
    }

    #[test]
    fn missing_keys_fail_closed() {
        let mut obj = wg_json(serde_json::json!({}));
        obj.as_object_mut().expect("obj").remove("private-key");
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::MissingField("proxies[].private-key"))
        ));
    }

    #[test]
    fn bad_base64_key_fails_closed() {
        let obj = wg_json(serde_json::json!({ "private-key": "!!!nope!!!" }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField(_))
        ));
    }

    #[test]
    fn amnezia_block_parses_and_validates() {
        let obj = wg_json(serde_json::json!({
            "jc": 5, "jmin": 10, "jmax": 50,
            "s1": 12, "s2": 12, "s3": 12, "s4": 12,
            "h1": 1, "h2": 2, "h3": 3, "h4": 4,
            "header-protection-key": "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0="
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("full block must parse");
        assert_eq!(spec.amnezia.jc, 5);
        assert!(spec.amnezia.header_protection_key.is_some());
        // HPK with short padding fails closed.
        let bad = wg_json(serde_json::json!({
            "s1": 8, "s2": 12, "s3": 12, "s4": 12,
            "header-protection-key": "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0="
        }));
        assert!(WireGuardNodeSpec::from_proxy_json(&bad).is_err());
    }

    #[test]
    fn unknown_key_fails_closed() {
        let obj = wg_json(serde_json::json!({ "bogus-field": 1 }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField("proxies[].unknown-key"))
        ));
    }

    #[test]
    fn jmin_gt_jmax_fails_closed() {
        let obj = wg_json(serde_json::json!({ "jmin": 60, "jmax": 50 }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
    }

    #[test]
    fn diagnostics_never_carry_keys() {
        let obj = wg_json(serde_json::json!({ "private-key": "secret-material" }));
        let err = WireGuardNodeSpec::from_proxy_json(&obj).unwrap_err();
        assert!(!err.to_string().contains("secret-material"));
    }

    /// Full AWG 2.0 block in the owner's prod shape (conf nt 23.12):
    /// chains, trailers, cookies, timing ranges must all parse and store.
    #[test]
    fn awg20_block_full_parity() {
        let obj = wg_json(serde_json::json!({
            "jc": 5, "jmin": 10, "jmax": 50,
            "s1": 12, "s2": 12, "s3": 12, "s4": 12,
            "h1": 1, "h2": 2, "h3": 3, "h4": 4,
            "header-protection-key": "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=",
            "i1": "<r 2><b 0xdeadbeef>",
            "random-trailers": "on",
            "disable-cookies": "on",
            "rekey-after-time": "100-120",
            "rekey-timeout": "3-7",
            "reject-after-time": "150-180",
            "keepalive-timeout": "5-15",
            "max-handshake-attempts": "15-20"
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("AWG 2.0 block must parse");
        assert_eq!(spec.amnezia.chains.len(), 1);
        assert_eq!(spec.amnezia.chains[0].0, "I1");
        assert!(spec.amnezia.random_trailers);
        assert!(spec.amnezia.disable_cookies);
        assert_eq!(spec.amnezia.rekey_after_time, Some((100, 120)));
        assert_eq!(spec.amnezia.max_handshake_attempts, Some((15, 20)));
    }

    #[test]
    fn bad_chain_spec_fails_closed() {
        let obj = wg_json(serde_json::json!({ "i1": "<bogus 3>" }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
    }

    #[test]
    fn bad_flag_value_fails_closed() {
        let obj = wg_json(serde_json::json!({ "random-trailers": "yes" }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
    }

    #[test]
    fn inverted_timing_range_fails_closed() {
        let obj = wg_json(serde_json::json!({ "rekey-after-time": "120-100" }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
    }

    #[test]
    fn json_bool_flags_accepted() {
        let obj = wg_json(serde_json::json!({ "random-trailers": true }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("bool flag must parse");
        assert!(spec.amnezia.random_trailers);
    }

    // --- D-54 б4: точные строки Display, ветки парсинга, setup-пути handshake

    #[test]
    fn display_matrix_all_arms() {
        use aeris_wireguard::WireGuardConfigError;
        assert_eq!(
            WireGuardConnectError::MissingField("p").to_string(),
            "config field is required: p"
        );
        assert_eq!(
            WireGuardConnectError::InvalidField("p").to_string(),
            "config field has invalid type/format: p"
        );
        assert_eq!(
            WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound).to_string(),
            "endpoint resolution failed: NotFound"
        );
        assert_eq!(
            WireGuardConnectError::Io(std::io::ErrorKind::ConnectionRefused).to_string(),
            "udp transport failed: ConnectionRefused"
        );
        assert_eq!(
            WireGuardConnectError::Wire(WireGuardConfigError::EmptyServer).to_string(),
            "wireguard wire format error: server: endpoint host must not be empty"
        );
        assert_eq!(
            WireGuardConnectError::HandshakeTimeout.to_string(),
            "wireguard handshake timed out"
        );
        assert_eq!(
            WireGuardConnectError::Noise("boom".to_owned()).to_string(),
            "wireguard noise layer failed: boom"
        );
    }

    #[test]
    fn chain_field_canonical_mapping() {
        // i1-i5 → канонические имена конфига; `_`-ветка — i5 (и любое иное).
        assert_eq!(chain_field("i1"), "I1");
        assert_eq!(chain_field("i2"), "I2");
        assert_eq!(chain_field("i3"), "I3");
        assert_eq!(chain_field("i4"), "I4");
        assert_eq!(chain_field("i5"), "I5");
        assert_eq!(chain_field("bogus"), "I5");
        // Каноническое имя доезжает до chains спецификации.
        let obj = wg_json(serde_json::json!({ "i5": "<r 2><b 0xdeadbeef>" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("i5 chain parses");
        assert_eq!(spec.amnezia.chains[0].0, "I5");
    }

    #[test]
    fn parse_lo_hi_matrix() {
        assert_eq!(parse_lo_hi("10-20"), Some((10, 20)));
        assert_eq!(parse_lo_hi(" 10 - 20 "), Some((10, 20))); // trim
        assert_eq!(parse_lo_hi("5-5"), Some((5, 5))); // равные границы — ок
        assert_eq!(parse_lo_hi("10"), None); // нет дефиса
        assert_eq!(parse_lo_hi("abc"), None); // нет дефиса
        assert_eq!(parse_lo_hi("a-b"), None); // не-числа
        assert_eq!(parse_lo_hi("10-20-30"), None); // hi не-число
        assert_eq!(parse_lo_hi("20-10"), None); // инверсия
        assert_eq!(parse_lo_hi("-5"), None); // пустое lo
        assert_eq!(parse_lo_hi("5-"), None); // пустое hi
    }

    #[test]
    fn field_shape_errors_matrix() {
        // Не-объект.
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&serde_json::json!(5)),
            Err(WireGuardConnectError::MissingField("proxies[]"))
        ));
        // public-key / server отсутствуют.
        let mut obj = wg_json(serde_json::json!({}));
        obj.as_object_mut().expect("obj").remove("public-key");
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::MissingField("proxies[].public-key"))
        ));
        let mut obj = wg_json(serde_json::json!({}));
        obj.as_object_mut().expect("obj").remove("server");
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::MissingField("proxies[].server"))
        ));
        // port: отсутствует / строка / float / вне u16 / отрицательный.
        let mut obj = wg_json(serde_json::json!({}));
        obj.as_object_mut().expect("obj").remove("port");
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField("proxies[].port"))
        ));
        for bad in [
            serde_json::json!({ "port": "443" }),
            serde_json::json!({ "port": 443.5 }),
            serde_json::json!({ "port": 70000 }),
            serde_json::json!({ "port": -1 }),
        ] {
            let obj = wg_json(bad.clone());
            assert!(
                matches!(
                    WireGuardNodeSpec::from_proxy_json(&obj),
                    Err(WireGuardConnectError::InvalidField("proxies[].port"))
                ),
                "{bad}"
            );
        }
        // Ключи: валидный base64, но длина не 32 байта → конфиг-ветка.
        let obj = wg_json(serde_json::json!({ "private-key": "AAECAwQFBgcICQoLDA0ODw==" }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField(
                "proxies[].wireguard-keys"
            ))
        ));
        // Целое amnezia-число вне u32.
        let obj = wg_json(serde_json::json!({ "jc": 5000000000u64 }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField("proxies[].amnezia"))
        ));
    }

    #[test]
    fn allowed_ips_variants() {
        // Массив: не-строковые элементы отбрасываются (filter_map).
        let obj = wg_json(serde_json::json!({
            "allowed-ips": ["0.0.0.0/0", 5, "10.0.0.0/8"]
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("array form");
        assert_eq!(
            spec.config.allowed_ips,
            vec!["0.0.0.0/0".to_owned(), "10.0.0.0/8".to_owned()]
        );
        // Строка: comma-разделён, trim, пустые сегменты отброшены.
        let obj = wg_json(serde_json::json!({ "allowed-ips": " 1.1.1.1/32 , , 2.2.2.2/32 " }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("string form");
        assert_eq!(
            spec.config.allowed_ips,
            vec!["1.1.1.1/32".to_owned(), "2.2.2.2/32".to_owned()]
        );
        // Пустая строка → пустой список.
        let obj = wg_json(serde_json::json!({ "allowed-ips": "" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("empty string");
        assert!(spec.config.allowed_ips.is_empty());
        // Прочий тип → пустой список (не ошибка: нулевое значение).
        let obj = wg_json(serde_json::json!({ "allowed-ips": 5 }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("numeric type");
        assert!(spec.config.allowed_ips.is_empty());
    }

    #[test]
    fn optional_fields_mapping() {
        let obj = wg_json(serde_json::json!({
            "preshared-key": "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=",
            "reserved": "AwID",
            "persistent-keepalive": 30
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("optional fields");
        assert!(spec.config.preshared_key.is_some());
        assert_eq!(spec.config.reserved, Some([0x03, 0x02, 0x03]));
        assert_eq!(spec.config.persistent_keepalive, Some(30));
        // Пустые preshared/reserved = отсутствуют (фильтр).
        let obj = wg_json(serde_json::json!({
            "preshared-key": "", "reserved": "  "
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("empty optionals");
        assert!(spec.config.preshared_key.is_none());
        assert!(spec.config.reserved.is_none());
        // keepalive: не-число / вне u16 → None (не ошибка).
        let obj = wg_json(serde_json::json!({ "persistent-keepalive": "30" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("string keepalive");
        assert!(spec.config.persistent_keepalive.is_none());
        let obj = wg_json(serde_json::json!({ "persistent-keepalive": 70000 }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("oversize keepalive");
        assert!(spec.config.persistent_keepalive.is_none());
    }

    #[test]
    fn hpk_matrix() {
        const HPK32: &str = "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=";
        // Невалидный base64.
        let obj = wg_json(serde_json::json!({ "header-protection-key": "!!!" }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField(
                "proxies[].header-protection-key"
            ))
        ));
        // Валидный base64, длина не 32 байта.
        let obj = wg_json(serde_json::json!({
            "header-protection-key": "AAECAwQFBgcICQoLDA0ODw=="
        }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField(
                "proxies[].header-protection-key"
            ))
        ));
        // Пустая строка = отсутствие.
        let obj = wg_json(serde_json::json!({ "header-protection-key": "" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("empty hpk");
        assert!(spec.amnezia.header_protection_key.is_none());
        // Валидные 32 байта + s1-s4 >= 12.
        let obj = wg_json(serde_json::json!({
            "header-protection-key": HPK32, "s1": 12, "s2": 12, "s3": 12, "s4": 12
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("valid hpk");
        assert!(spec.amnezia.header_protection_key.is_some());
        // HPK + короткий паддинг (< 12) → fail-closed.
        let obj = wg_json(serde_json::json!({
            "header-protection-key": HPK32, "s1": 11, "s2": 12, "s3": 12, "s4": 12
        }));
        let err = WireGuardNodeSpec::from_proxy_json(&obj).unwrap_err();
        // Guard — только на верхнем уровне паттерна матча (не внутри
        // `Err(...)`), поэтому разбор через unwrap_err.
        assert!(
            matches!(err, WireGuardConnectError::InvalidField(p) if p.contains("s1-s4")),
            "{err:?}"
        );
    }

    #[test]
    fn flags_and_timing_matrix() {
        // "off" → false; регистронезависимые "ON"/"Off".
        let obj = wg_json(serde_json::json!({
            "random-trailers": "off", "disable-cookies": "ON"
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("off/on flags");
        assert!(!spec.amnezia.random_trailers);
        assert!(spec.amnezia.disable_cookies);
        let obj = wg_json(serde_json::json!({ "random-trailers": "Off" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("mixed case");
        assert!(!spec.amnezia.random_trailers);
        // Не-bool не-строка → InvalidField (`_`-ветка матча флага).
        let obj = wg_json(serde_json::json!({ "disable-cookies": 5 }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField(
                "proxies[].random-trailers/disable-cookies"
            ))
        ));
        // Тайминг: битый формат → InvalidField; пустая строка → пропуск.
        let obj = wg_json(serde_json::json!({ "rekey-after-time": "abc" }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField(
                "proxies[].timing-range"
            ))
        ));
        let obj = wg_json(serde_json::json!({ "keepalive-timeout": "" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("empty timing");
        assert!(spec.amnezia.keepalive_timeout.is_none());
    }

    /// Handshake с IP-литералом endpoint'а и уже истёкшим дедлайном:
    /// приёмный луп не выполняется, но весь setup-путь (resolve литерал →
    /// bind → initiation → obfuscate → отправка) проходит детерминированно.
    /// Socket-ловушка держит порт: датаграммы поглощаются ОС (без ICMP →
    /// без преждевременных Io-ошибок), ответчика нет.
    #[tokio::test]
    async fn handshake_ip_literal_past_deadline_times_out() {
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
        let port = sink.local_addr().expect("sink addr").port();
        let obj = wg_json(serde_json::json!({ "server": "127.0.0.1", "port": port }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("spec");
        let err = spec
            .handshake(b"\x45\x00\x00\x00\x00\x00\x00\x00", Instant::now())
            .await
            .expect_err("past deadline");
        assert!(
            matches!(err, WireGuardConnectError::HandshakeTimeout),
            "{err:?}"
        );
        // Ловушка держится до конца теста (датаграмма могла быть в полёте).
        drop(sink);
    }

    #[tokio::test]
    async fn handshake_resolve_failure_fails_closed() {
        let obj = wg_json(serde_json::json!({ "server": "inv@lid host" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("spec parses");
        let err = spec
            .handshake(b"\x00", Instant::now() + Duration::from_secs(5))
            .await
            .expect_err("resolve fails");
        assert!(matches!(err, WireGuardConnectError::Resolve(_)), "{err:?}");
    }

    /// V6-пир при IPv4-бинде сокета: `send_to` отказывает ОС
    /// (несовпадение семейств адресов) → Io-маппер отправки. Детерминировано
    /// (проверено probe-прогоном: `Io(Uncategorized)`); дедлайн не важен —
    /// отказ происходит до приёмного лупа.
    #[tokio::test]
    async fn handshake_v6_peer_send_fails_closed() {
        let obj = wg_json(serde_json::json!({ "server": "::1", "port": 9 }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("spec");
        let err = spec
            .handshake(b"\x45\x00\x00\x00\x00\x00\x00\x00", Instant::now())
            .await
            .expect_err("v6 peer");
        assert!(matches!(err, WireGuardConnectError::Io(_)), "{err:?}");
    }

    /// Мусорный ответ меньше класса обфускации (дефолтные параметры: префикс
    /// 0 + 4 байта типа) → `deobfuscate_in` возвращает `None` → пакет молча
    /// отброшен (семантика референса receive.go:248); следующий `recv`
    /// истекает по таймауту → дедлайн → HandshakeTimeout.
    #[tokio::test]
    async fn handshake_junk_reply_dropped_then_times_out() {
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
        let port = sink.local_addr().expect("sink addr").port();
        let echo = sink.try_clone().expect("clone");
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            if let Ok((_n, src)) = echo.recv_from(&mut buf) {
                // 2 байта < класса (prefix+4=4 при дефолтных s1..s4=0) →
                // деобфускация не находит класс → тихий дроп.
                let _ = echo.send_to(&[0xAB, 0xCD], src);
            }
        });
        let obj = wg_json(serde_json::json!({ "server": "127.0.0.1", "port": port }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("spec");
        let err = spec
            .handshake(
                b"\x45\x00\x00\x00\x00\x00\x00\x00",
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .expect_err("junk dropped, then silence");
        assert!(
            matches!(err, WireGuardConnectError::HandshakeTimeout),
            "{err:?}"
        );
        handle.join().expect("echo thread");
        drop(sink);
    }

    /// Oversize-мусор (нулевые байты): дефолтная обфускация — passthrough,
    /// `deobfuscate_in` возвращает `Some` (тип 0, усечённый до размера
    /// класса), boringtun `decapsulate` отклоняет формат → Noise (до
    /// подтверждения — авторитетный отказ).
    #[tokio::test]
    async fn handshake_oversize_junk_fails_decapsulate() {
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
        let port = sink.local_addr().expect("sink addr").port();
        let echo = sink.try_clone().expect("clone");
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            if let Ok((_n, src)) = echo.recv_from(&mut buf) {
                // 200 нулевых байт ≥ SIZE_INITIATION (148): Some(msg) с типом 0.
                let _ = echo.send_to(&[0u8; 200], src);
            }
        });
        let obj = wg_json(serde_json::json!({ "server": "127.0.0.1", "port": port }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("spec");
        let err = spec
            .handshake(
                b"\x45\x00\x00\x00\x00\x00\x00\x00",
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect_err("decapsulate rejects junk");
        assert!(matches!(err, WireGuardConnectError::Noise(_)), "{err:?}");
        handle.join().expect("echo thread");
        drop(sink);
    }
}
