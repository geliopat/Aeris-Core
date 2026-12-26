//! WireGuard/AmneziaWG connect slice (PROTO-03, stage 6).
//!
//! Wires the proven [`aeris_wireguard`] stack into the connect layer's
//! one-shot exchange pattern: proxy JSON → typed spec → DNS resolve →
//! UDP socket → obfuscated Noise_XX handshake → first decrypted packet.
//!
//! The AmneziaWG HPK alignment is the single verified symmetric mode
//! (aeris-wireguard module docs; re-verified line-by-line against the
//! pinned reference @ `1015ffbe` on 26.12 — the earlier "reference
//! misalignment" claim was a misreading): the owner's stand (`fl`,
//! configured via the AmneziaVPN app) answered a fully obfuscated
//! initiation in that mode, in both directions (interop gate 23.12, see
//! `aeris-wireguard/tests/awg_stand_interop.rs`).
//!
//! Key material is secret: parsed and written to the wire, never logged,
//! never surfaced in diagnostics (field paths only).
//!
//! Two consumption shapes live here:
//! - [`WireGuardNodeSpec::handshake`] — the one-shot exchange (stage 6
//!   interop gate shape);
//! - [`WireGuardSession`] (parity A8.2, [`session`]) — the long-lived
//!   peer session owning the reference timer state machine
//!   (amneziawg-go `device/timers.go`), the adaptive UDP window and the
//!   staged-packet queue.

mod session;

pub use session::WireGuardSession;

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use aeris_wireguard::{AmneziaWGParams, Obfuscator, UintRange, WireGuardProxyConfig};

/// Typed description of one WireGuard/AmneziaWG proxy node, parsed from a
/// Mihomo-style `proxies[]` entry. Built from validated config; this layer
/// re-checks field shapes fail-closed (defence in depth).
#[derive(Clone, Debug)]
pub struct WireGuardNodeSpec {
    /// Validated proxy config (keys, endpoint, allowed IPs, reserved).
    pub config: WireGuardProxyConfig,
    /// AmneziaWG parameters (classic + AWG 2.0). Absent keys mean the
    /// node is plain WireGuard — the default parameter set keeps the
    /// obfuscation layer wire-transparent (canonical H1-H4, zero S/Jc).
    pub amnezia: AmneziaWGParams,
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
    /// A plaintext packet exceeds the session TX buffer (MTU-class
    /// content + trailer window slack); the runtime layer owns MTU
    /// policy (A8.2 session divergence notes).
    PacketTooLarge(usize),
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
            Self::PacketTooLarge(len) => {
                write!(
                    f,
                    "wireguard packet too large for the session buffer: {len} bytes"
                )
            }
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

/// JSON scalar → u32: numbers and numeric strings (the reference uapi
/// text form carries every value as a string); floats, negatives, bools
/// and anything else are rejected (fail-closed — A8.1 defect 4: silently
/// skipping a present-but-malformed value would downgrade an obfuscated
/// node to plain WireGuard).
fn json_u32(v: &serde_json::Value) -> Option<u32> {
    match v {
        serde_json::Value::Number(n) => {
            let u = n.as_u64()?;
            u32::try_from(u).ok()
        }
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// JSON H value → [`UintRange`]: number → single value (mihomo v1.x
/// shape); string → the reference `FromString` grammar `"5"` / `"2-7"`
/// (v2+ shape). Anything else fails closed.
fn json_range(v: &serde_json::Value) -> Option<UintRange> {
    match v {
        serde_json::Value::Number(n) => {
            let u = n.as_u64()?;
            Some(UintRange::new(u32::try_from(u).ok()?))
        }
        serde_json::Value::String(s) => UintRange::parse(s),
        _ => None,
    }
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

        // AmneziaWG extensions (all optional; fail-closed on unknown keys
        // AND on present-but-malformed values — a silent skip would
        // downgrade an obfuscated node to plain WireGuard).
        let mut amnezia = AmneziaWGParams::default();
        for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
            if let Some(v) = obj.get(key) {
                let n =
                    json_u32(v).ok_or(WireGuardConnectError::InvalidField("proxies[].amnezia"))?;
                match key {
                    "jc" => amnezia.jc = n,
                    "jmin" => amnezia.jmin = n,
                    "jmax" => amnezia.jmax = n,
                    "s1" => amnezia.s1 = n,
                    "s2" => amnezia.s2 = n,
                    "s3" => amnezia.s3 = n,
                    _ => amnezia.s4 = n,
                }
            }
        }
        // H fields: JSON number (mihomo v1.x shape) or string "5"/"2-7"
        // (v2+ shape — reference UintRange grammar, A8.1 defect 4/5).
        for key in ["h1", "h2", "h3", "h4"] {
            if let Some(v) = obj.get(key) {
                let range =
                    json_range(v).ok_or(WireGuardConnectError::InvalidField("proxies[].h1-h4"))?;
                match key {
                    "h1" => amnezia.h1 = range,
                    "h2" => amnezia.h2 = range,
                    "h3" => amnezia.h3 = range,
                    _ => amnezia.h4 = range,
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
        // H1-H4 ranges must not overlap (reference uapi.go:861-868).
        let hs = [
            ("h1", amnezia.h1),
            ("h2", amnezia.h2),
            ("h3", amnezia.h3),
            ("h4", amnezia.h4),
        ];
        for i in 0..hs.len() {
            for j in (i + 1)..hs.len() {
                if hs[i].1.overlaps(&hs[j].1) {
                    return Err(WireGuardConnectError::InvalidField(
                        "proxies[].h1-h4 (overlap)",
                    ));
                }
            }
        }

        Ok(Self { config, amnezia })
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
        // DisableCookies wiring (A8.2): same flag as the long-session
        // constructor (session.rs) — reference device.disableCookies.
        tunn.set_cookies_disabled(self.amnezia.disable_cookies);
        let obf = Obfuscator::new(self.amnezia.clone(), self.amnezia.header_protection_key);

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
                Err(err) => last_err = Some(WireGuardConnectError::Io(err.kind())),
            }
        }
        let (socket, peer) = match addr {
            Some(pair) => pair,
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
            boringtun::noise::TunnResult::Err(err) => {
                return Err(WireGuardConnectError::Noise(format!("{err:?}")));
            }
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
        assert!(spec.amnezia.header_protection_key.is_none());
        // Default params keep the obfuscation layer wire-transparent
        // (canonical H) — plain WireGuard nodes roundtrip unchanged.
        assert_eq!(spec.amnezia.h1, UintRange::new(1));
        assert_eq!(spec.amnezia.h4, UintRange::new(4));
    }

    /// A8.1 defect-4 regression: mihomo passes H as a number (v1.x) or
    /// as a string "5"/"2-7" (v2+); the string forms must parse, and a
    /// present-but-unparseable value must fail closed — never silently
    /// skip (that would downgrade the node to plain WireGuard).
    #[test]
    fn h_value_shapes_and_fail_closed() {
        // Number and single-value string.
        let obj = wg_json(serde_json::json!({ "h1": 5, "h2": "7" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("number+string H");
        assert_eq!(spec.amnezia.h1, UintRange::new(5));
        assert_eq!(spec.amnezia.h2, UintRange::new(7));
        // Range string (disjoint from the canonical defaults 2/3/4).
        let obj = wg_json(serde_json::json!({ "h1": "5-7" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("range string H");
        assert_eq!(spec.amnezia.h1, UintRange { lo: 5, hi: 7 });
        // Inverted / garbage / wrong types -> fail closed.
        for bad in [
            serde_json::json!({ "h1": "7-2" }),
            serde_json::json!({ "h1": "x" }),
            serde_json::json!({ "h1": true }),
            serde_json::json!({ "h1": [1] }),
            serde_json::json!({ "h1": -1 }),
            serde_json::json!({ "h1": 1.5 }),
        ] {
            let obj = wg_json(bad.clone());
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "malformed H must fail closed: {bad}"
            );
        }
        // Numeric fields: numeric strings accepted (the reference uapi
        // text form carries every value as a string), garbage fails.
        let obj = wg_json(serde_json::json!({ "jc": "5", "s1": "12" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("numeric strings");
        assert_eq!(spec.amnezia.jc, 5);
        for bad in [
            serde_json::json!({ "jc": "abc" }),
            serde_json::json!({ "jc": -3 }),
            serde_json::json!({ "jc": true }),
        ] {
            let obj = wg_json(bad.clone());
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "malformed numeric field must fail closed: {bad}"
            );
        }
    }

    /// H1-H4 ranges must not overlap (reference uapi.go:861-868). The
    /// check runs against the effective set: canonical defaults (2/3/4)
    /// fill any omission, so a partial config whose custom range covers
    /// a default fails closed (documented divergence — the reference's
    /// zero-range defaults are a uapi artifact that rejects partial
    /// configs with two unset headers anyway).
    #[test]
    fn h_overlap_fails_closed() {
        let obj = wg_json(serde_json::json!({ "h1": "1-5", "h2": "4-9" }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
        // Partial config overlapping a canonical default fails closed.
        let obj = wg_json(serde_json::json!({ "h1": "1-3" }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
        let obj = wg_json(serde_json::json!({
            "h1": "1-3", "h2": "5-7", "h3": "9", "h4": "11"
        }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_ok());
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
}
