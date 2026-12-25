//! WireGuard proxy support (ROADMAP stage 6, PROTO-03).
//!
//! Typed configuration for WireGuard proxies (Mihomo `type: wireguard`
//! shape) with fail-closed validation, plus assembly of the boringtun
//! `Tunn` protocol object. The fork lives in `third_party/boringtun`
//! (upstream cloudflare/boringtun 0.7.1, commit
//! 051c9d47dc9c5cb36e461b7d36dcd673820dc98b, BSD-3-Clause) with `ring`
//! removed from the runtime tree per D-30.
//!
//! AmneziaWG obfuscation layer (classic S1-S4/Jc/H1-H4 + AWG 2.0 HPK)
//! lives in [`obf`]; clean-room semantics per the pinned reference
//! `amneziawg-go` `1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11` (D-26).
//!
//! Safety contract: `#![forbid(unsafe_code)]` (D-30/D-35 pattern shared
//! with the sibling protocol crates); all randomness comes from `rand`.

#![forbid(unsafe_code)]

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use boringtun::noise::Tunn;
use boringtun::x25519;
use thiserror::Error;

pub mod obf;
pub use obf::{HpkAlign, Obfuscator};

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

/// Classic AmneziaWG obfuscation parameters (v1 wire format + AWG 2.0
/// extensions).
///
/// Clean-room semantics from the pinned reference `amneziawg-go`
/// `1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11` (MIT). Validation is
/// fail-closed: unknown fields, inverted ranges, bad on/off values and
/// HPK-with-short-padding are rejected explicitly; nothing is silently
/// stripped. The wire layer applying these params lives in [`obf`].
#[derive(Debug, Clone, Default)]
pub struct AmneziaWGParams {
    /// Jc: number of junk packets injected before the handshake.
    pub jc: u32,
    /// Jmin/Jmax: junk packet size range in bytes (Jmin <= Jmax).
    pub jmin: u32,
    pub jmax: u32,
    /// S1-S4: random-garbage lengths injected at fixed handshake offsets.
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    /// H1-H4: fake header byte patterns replacing handshake header fields.
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    /// AWG 2.0: HeaderProtectionKey (32 bytes) — ChaCha20 header cipher.
    pub header_protection_key: Option<[u8; 32]>,
    /// AWG 2.0: RandomTrailers — random-size tails on handshake messages.
    pub random_trailers: bool,
    /// AWG 2.0: DisableCookies — skip MAC2/cookie challenge on RX.
    pub disable_cookies: bool,
    /// AWG 2.0: jitter range fields, parsed and validated (lo <= hi);
    /// enforcement belongs to the device layer (stage 9).
    pub rekey_after_time: Option<(u32, u32)>,
    pub rekey_timeout: Option<(u32, u32)>,
    pub reject_after_time: Option<(u32, u32)>,
    pub keepalive_timeout: Option<(u32, u32)>,
    pub max_handshake_attempts: Option<(u32, u32)>,
    /// AWG 2.0: pre-handshake obfuscation chains (I1-I5), syntax-validated.
    pub chains: Vec<(&'static str, Vec<ObfChainSegment>)>,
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
    /// Jmin exceeded Jmax (reference rejects: underflow of junk size).
    #[error("amneziawg: Jmin ({jmin}) must not exceed Jmax ({jmax})")]
    JminExceedsJmax { jmin: u32, jmax: u32 },
    /// A negative numeric obfuscation parameter was supplied.
    #[error("amneziawg field `{field}`: negative value rejected")]
    NegativeObfField { field: String },
    /// An unknown [Interface] field appeared in an AmneziaWG config.
    #[error("amneziawg: unknown interface field '{field}'")]
    UnknownInterfaceField { field: String },
    /// An outgoing/incoming wire packet carries an unknown message type.
    #[error("wire packet: unknown message type (len {len})")]
    BadWirePacket { len: usize },
    /// HeaderProtectionKey requires every S1-S4 to be >= 12 bytes
    /// (reference uapi.go: header cipher nonce consumes 12 prefix bytes).
    #[error("amneziawg: HeaderProtectionKey requires S1-S4 >= 12 (got S{field} = {got})")]
    HpkNeedsPadding { field: &'static str, got: u32 },
    /// A range-valued field ("lo-hi") is malformed or inverted.
    #[error("amneziawg field `{field}`: invalid range '{value}'")]
    BadRange { field: &'static str, value: String },
    /// A boolean field ("on"/"off") carries an unsupported value.
    #[error("amneziawg field `{field}`: expected 'on' or 'off', got '{value}'")]
    BadOnOff { field: &'static str, value: String },
    /// An obfuscation chain (I1-I5) contains an unsupported tag.
    #[error("amneziawg: unsupported obfuscation chain tag '<{tag}>' in {field}")]
    UnsupportedObfTag { field: &'static str, tag: String },
    /// An I1-I5 chain `<b ...>` segment carries malformed hex.
    #[error("amneziawg: chain {field}: malformed literal hex")]
    BadChainHex { field: &'static str },
}

/// One segment of an AWG 2.0 obfuscation chain (`<tag args>` syntax).
/// Full tag set per the reference obf.go obfBuilders @ 1015ffbe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObfChainSegment {
    /// `<b ...>`: literal bytes (hex payload, optional `0x` prefix).
    LiteralBytes(String),
    /// `<r N>`: N random bytes.
    RandomBytes(u32),
    /// `<rc N>`: N random letters (a-zA-Z).
    RandomChars(u32),
    /// `<rd N>`: N random digits (0-9).
    RandomDigits(u32),
    /// `<t>`: Unix timestamp, 4 bytes big-endian.
    Timestamp,
    /// `<d>`: passthrough of the source packet (length-dependent).
    Data,
    /// `<ds>`: base64 (raw std) of the source packet (length-dependent).
    DataString,
    /// `<dz N>`: N bytes holding the source length (length-dependent).
    DataSize(u32),
}

/// Parse an AWG 2.0 chain spec (`<r 2><b 8580...>`). Fail-closed on
/// unknown tags; argument validation is minimal for this slice (the
/// full chain engine lands with the interop gate).
/// Parse one AWG 2.0 chain spec (`<tag args>...`) for a given field name.
/// Public so the connect layer can reuse the exact reference grammar
/// (fail-closed on unknown tags).
pub fn parse_obf_chain(
    field: &'static str,
    spec: &str,
) -> Result<Vec<ObfChainSegment>, WireGuardConfigError> {
    let mut out = Vec::new();
    let mut rest = spec;
    while let Some(start) = rest.find('<') {
        let Some(end_off) = rest[start..].find('>') else {
            return Err(WireGuardConfigError::BadRange {
                field,
                value: spec.to_owned(),
            });
        };
        let tag_src = &rest[start + 1..start + end_off];
        let mut parts = tag_src.split_whitespace();
        let tag = parts
            .next()
            .ok_or_else(|| WireGuardConfigError::UnsupportedObfTag {
                field,
                tag: String::new(),
            })?;
        match tag {
            "b" => {
                let arg = parts.next().ok_or_else(|| WireGuardConfigError::BadRange {
                    field,
                    value: spec.to_owned(),
                })?;
                out.push(ObfChainSegment::LiteralBytes(arg.to_owned()));
            }
            "r" => {
                let arg = parts.next().ok_or_else(|| WireGuardConfigError::BadRange {
                    field,
                    value: spec.to_owned(),
                })?;
                let n: u32 = arg.parse().map_err(|_| WireGuardConfigError::BadRange {
                    field,
                    value: spec.to_owned(),
                })?;
                out.push(ObfChainSegment::RandomBytes(n));
            }
            "t" => out.push(ObfChainSegment::Timestamp),
            "rc" | "rd" | "dz" => {
                let arg = parts.next().ok_or_else(|| WireGuardConfigError::BadRange {
                    field,
                    value: spec.to_owned(),
                })?;
                let n: u32 = arg.parse().map_err(|_| WireGuardConfigError::BadRange {
                    field,
                    value: spec.to_owned(),
                })?;
                match tag {
                    "rc" => out.push(ObfChainSegment::RandomChars(n)),
                    "rd" => out.push(ObfChainSegment::RandomDigits(n)),
                    _ => out.push(ObfChainSegment::DataSize(n)),
                }
            }
            "d" => out.push(ObfChainSegment::Data),
            "ds" => out.push(ObfChainSegment::DataString),
            _ => {
                return Err(WireGuardConfigError::UnsupportedObfTag {
                    field,
                    tag: tag.to_owned(),
                });
            }
        }
        rest = &rest[start + end_off + 1..];
    }
    Ok(out)
}

/// Parse a `lo-hi` range field; single values allowed as `v-v`.
fn parse_range(field: &'static str, value: &str) -> Result<(u32, u32), WireGuardConfigError> {
    let (lo, hi) = value
        .split_once('-')
        .ok_or_else(|| WireGuardConfigError::BadRange {
            field,
            value: value.to_owned(),
        })?;
    let lo: u32 = lo
        .trim()
        .parse()
        .map_err(|_| WireGuardConfigError::BadRange {
            field,
            value: value.to_owned(),
        })?;
    let hi: u32 = hi
        .trim()
        .parse()
        .map_err(|_| WireGuardConfigError::BadRange {
            field,
            value: value.to_owned(),
        })?;
    if lo > hi {
        return Err(WireGuardConfigError::BadRange {
            field,
            value: value.to_owned(),
        });
    }
    Ok((lo, hi))
}

/// Parse classic AmneziaWG `[Interface]` obfuscation parameters from
/// wg-quick conf lines (`Key = Value`). Fail-closed: unknown interface
/// keys are rejected (D-36: no silent ignoring of protocol fields);
/// negative values rejected per the reference parser; Jmin > Jmax
/// rejected per reference commit 08fe3d33.
pub fn parse_amneziawg_params(lines: &[String]) -> Result<AmneziaWGParams, WireGuardConfigError> {
    let mut params = AmneziaWGParams::default();
    for line in lines {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        // Key membership FIRST (fail-closed on unknown fields), numeric
        // parse only for known numeric keys — otherwise non-numeric known
        // keys (Address/DNS) would leak as numeric-parse errors.
        match key {
            "Jc" | "Jmin" | "Jmax" | "S1" | "S2" | "S3" | "S4" | "H1" | "H2" | "H3" | "H4" => {
                let num: u32 =
                    value
                        .parse()
                        .map_err(|_| WireGuardConfigError::NegativeObfField {
                            field: key.to_owned(),
                        })?;
                match key {
                    "Jc" => params.jc = num,
                    "Jmin" => params.jmin = num,
                    "Jmax" => params.jmax = num,
                    "S1" => params.s1 = num,
                    "S2" => params.s2 = num,
                    "S3" => params.s3 = num,
                    "S4" => params.s4 = num,
                    "H1" => params.h1 = num,
                    "H2" => params.h2 = num,
                    "H3" => params.h3 = num,
                    _ => params.h4 = num,
                }
            }
            "Address" | "DNS" | "PrivateKey" | "Table" | "MTU" => {}
            "HeaderProtectionKey" => {
                let raw = B64
                    .decode(value)
                    .map_err(|_| WireGuardConfigError::BadBase64 {
                        field: "HeaderProtectionKey",
                    })?;
                if raw.len() != 32 {
                    return Err(WireGuardConfigError::BadLength {
                        field: "HeaderProtectionKey",
                        got: raw.len(),
                        expected: 32,
                    });
                }
                params.header_protection_key = Some(raw.try_into().expect("32 bytes"));
            }
            "RandomTrailers" => {
                params.random_trailers = match value.to_ascii_lowercase().as_str() {
                    "on" => true,
                    "off" => false,
                    _ => {
                        return Err(WireGuardConfigError::BadOnOff {
                            field: "RandomTrailers",
                            value: value.to_owned(),
                        });
                    }
                };
            }
            "DisableCookies" => {
                params.disable_cookies = match value.to_ascii_lowercase().as_str() {
                    "on" => true,
                    "off" => false,
                    _ => {
                        return Err(WireGuardConfigError::BadOnOff {
                            field: "DisableCookies",
                            value: value.to_owned(),
                        });
                    }
                };
            }
            "RekeyAfterTime" => {
                params.rekey_after_time = Some(parse_range("RekeyAfterTime", value)?);
            }
            "RekeyTimeout" => {
                params.rekey_timeout = Some(parse_range("RekeyTimeout", value)?);
            }
            "RejectAfterTime" => {
                params.reject_after_time = Some(parse_range("RejectAfterTime", value)?);
            }
            "KeepaliveTimeout" => {
                params.keepalive_timeout = Some(parse_range("KeepaliveTimeout", value)?);
            }
            "MaxHandshakeAttempts" => {
                params.max_handshake_attempts = Some(parse_range("MaxHandshakeAttempts", value)?);
            }
            "I1" | "I2" | "I3" | "I4" | "I5" => {
                let field: &'static str = match key {
                    "I1" => "I1",
                    "I2" => "I2",
                    "I3" => "I3",
                    "I4" => "I4",
                    _ => "I5",
                };
                params.chains.push((field, parse_obf_chain(field, value)?));
            }
            _ => {
                return Err(WireGuardConfigError::UnknownInterfaceField {
                    field: key.to_owned(),
                });
            }
        }
    }
    if params.jmin > params.jmax {
        return Err(WireGuardConfigError::JminExceedsJmax {
            jmin: params.jmin,
            jmax: params.jmax,
        });
    }
    // HPK nonce consumes 12 prefix bytes (reference uapi.go constraint).
    if params.header_protection_key.is_some() {
        for (field, got) in [
            ("1", params.s1),
            ("2", params.s2),
            ("3", params.s3),
            ("4", params.s4),
        ] {
            if got < 12 {
                return Err(WireGuardConfigError::HpkNeedsPadding { field, got });
            }
        }
    }
    Ok(params)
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

    fn conf_lines(pairs: &[(&str, &str)]) -> Vec<String> {
        pairs.iter().map(|(k, v)| format!("{k} = {v}")).collect()
    }

    #[test]
    fn amneziawg_classic_params_parse() {
        let lines = conf_lines(&[
            ("Jc", "5"),
            ("Jmin", "10"),
            ("Jmax", "50"),
            ("S1", "12"),
            ("S2", "12"),
            ("S3", "12"),
            ("S4", "12"),
            ("H1", "1"),
            ("H2", "2"),
            ("H3", "3"),
            ("H4", "4"),
            ("Address", "10.8.1.9/32"),
            ("DNS", "8.8.8.8"),
        ]);
        let p = parse_amneziawg_params(&lines).expect("classic params must parse");
        assert_eq!((p.jc, p.jmin, p.jmax), (5, 10, 50));
        assert_eq!((p.s1, p.s4), (12, 12));
        assert_eq!((p.h1, p.h4), (1, 4));
    }

    #[test]
    fn amneziawg_jmin_gt_jmax_rejected() {
        let lines = conf_lines(&[("Jmin", "60"), ("Jmax", "50")]);
        let err = parse_amneziawg_params(&lines).expect_err("jmin>jmax must fail");
        assert!(matches!(err, WireGuardConfigError::JminExceedsJmax { .. }));
    }

    #[test]
    fn amneziawg_negative_rejected() {
        let lines = conf_lines(&[("Jc", "-3")]);
        let err = parse_amneziawg_params(&lines).expect_err("negative must fail");
        assert!(matches!(err, WireGuardConfigError::NegativeObfField { .. }));
    }

    #[test]
    fn amneziawg_unknown_field_rejected_fail_closed() {
        let lines = conf_lines(&[("BogusField", "42")]);
        let err = parse_amneziawg_params(&lines).expect_err("unknown field must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::UnknownInterfaceField { .. }
        ));
    }

    /// Owner's stand config shape (23.12): classic params + AWG 2.0
    /// extensions. Secret values are stubs — shape only.
    #[test]
    fn amneziawg_2_0_full_shape_parses() {
        let lines = conf_lines(&[
            ("Address", "10.8.1.9/32"),
            ("DNS", "179.198.50.176, 8.8.8.8"),
            ("Jc", "5"),
            ("Jmin", "10"),
            ("Jmax", "50"),
            ("S1", "12"),
            ("S2", "12"),
            ("S3", "12"),
            ("S4", "12"),
            ("H1", "1"),
            ("H2", "2"),
            ("H3", "3"),
            ("H4", "4"),
            (
                "I1",
                "<r 2><b 858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>",
            ),
            (
                "HeaderProtectionKey",
                "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=",
            ),
            ("RekeyAfterTime", "100-120"),
            ("RekeyTimeout", "3-7"),
            ("RejectAfterTime", "150-180"),
            ("KeepaliveTimeout", "5-15"),
            ("MaxHandshakeAttempts", "15-20"),
            ("RandomTrailers", "on"),
            ("DisableCookies", "on"),
        ]);
        let p = parse_amneziawg_params(&lines).expect("owner config shape must parse");
        assert_eq!(p.jc, 5);
        let expected_hpk = B64
            .decode("lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=")
            .expect("stub b64");
        assert_eq!(
            p.header_protection_key.as_ref().map(|k| k.as_slice()),
            Some(expected_hpk.as_slice())
        );
        assert!(p.random_trailers && p.disable_cookies);
        assert_eq!(p.rekey_after_time, Some((100, 120)));
        assert_eq!(p.max_handshake_attempts, Some((15, 20)));
        assert_eq!(p.chains.len(), 1);
        assert_eq!(p.chains[0].0, "I1");
        assert!(matches!(p.chains[0].1[0], ObfChainSegment::RandomBytes(2)));
        assert!(matches!(p.chains[0].1[1], ObfChainSegment::LiteralBytes(_)));
    }

    #[test]
    fn hpk_without_padding_rejected() {
        let lines = conf_lines(&[
            ("S1", "8"),
            (
                "HeaderProtectionKey",
                "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=",
            ),
        ]);
        let err = parse_amneziawg_params(&lines).expect_err("S<12 with HPK must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::HpkNeedsPadding { field: "1", got: 8 }
        ));
    }

    #[test]
    fn hpk_bad_length_rejected() {
        let lines = conf_lines(&[("HeaderProtectionKey", "aGVsbG8=")]); // 5 bytes
        let err = parse_amneziawg_params(&lines).expect_err("short HPK must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::BadLength {
                field: "HeaderProtectionKey",
                ..
            }
        ));
    }

    #[test]
    fn bad_range_and_onoff_rejected() {
        let err = parse_amneziawg_params(&conf_lines(&[("RekeyAfterTime", "120-100")]))
            .expect_err("inverted range must fail");
        assert!(matches!(err, WireGuardConfigError::BadRange { .. }));
        let err = parse_amneziawg_params(&conf_lines(&[("RandomTrailers", "yes")]))
            .expect_err("non on/off must fail");
        assert!(matches!(err, WireGuardConfigError::BadOnOff { .. }));
    }

    #[test]
    fn unsupported_chain_tag_rejected() {
        let err = parse_amneziawg_params(&conf_lines(&[("I1", "<x 5>")]))
            .expect_err("unknown chain tag must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::UnsupportedObfTag { field: "I1", .. }
        ));
    }

    #[test]
    fn bad_base64_hpk_rejected() {
        let err = parse_amneziawg_params(&conf_lines(&[("HeaderProtectionKey", "!!!")]))
            .expect_err("malformed base64 HPK must fail");
        assert!(matches!(err, WireGuardConfigError::BadBase64 { .. }));
    }

    /// Full reference tag set (obf.go @ 1015ffbe): one chain carrying all
    /// eight tags must parse into the matching segment sequence.
    #[test]
    fn all_chain_tags_parse() {
        let p = parse_amneziawg_params(&conf_lines(&[(
            "I1",
            "<b 0xaabb><r 3><rc 2><rd 2><t><d><ds><dz 4>",
        )]))
        .expect("full tag set must parse");
        use ObfChainSegment as S;
        let segs = &p.chains[0].1;
        assert_eq!(segs.len(), 8);
        assert!(matches!(segs[0], S::LiteralBytes(ref h) if h == "0xaabb"));
        assert!(matches!(segs[1], S::RandomBytes(3)));
        assert!(matches!(segs[2], S::RandomChars(2)));
        assert!(matches!(segs[3], S::RandomDigits(2)));
        assert!(matches!(segs[4], S::Timestamp));
        assert!(matches!(segs[5], S::Data));
        assert!(matches!(segs[6], S::DataString));
        assert!(matches!(segs[7], S::DataSize(4)));
    }

    #[test]
    fn reserved_garbage_fails_closed() {
        let err =
            WireGuardProxyConfig::new(KEY_A, KEY_B, "1.2.3.4", 1, &[], None, Some("1,2"), None)
                .expect_err("2-part reserved must fail");
        assert!(matches!(err, WireGuardConfigError::BadReserved));
    }

    #[test]
    fn chain_spec_unclosed_angle_rejected() {
        // `<` without a closing `>`: fail-closed BadRange carrying the
        // whole spec as value.
        let err = parse_obf_chain("I1", "<r 2").expect_err("unclosed tag must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::BadRange { field: "I1", .. }
        ));
    }

    #[test]
    fn chain_empty_tag_rejected() {
        // `<>`: no tag name at all -> UnsupportedObfTag with empty tag.
        let err = parse_obf_chain("I2", "<>").expect_err("empty tag must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::UnsupportedObfTag {
                field: "I2",
                ref tag
            } if tag.is_empty()
        ));
    }

    #[test]
    fn chain_arg_tags_without_arg_rejected() {
        // `<b>`, `<r>`, `<rc>`, `<rd>`, `<dz>` — every arg-carrying tag
        // demands its argument.
        for spec in ["<b>", "<r>", "<rc>", "<rd>", "<dz>"] {
            let err = parse_obf_chain("I1", spec).expect_err("missing arg must fail");
            assert!(
                matches!(err, WireGuardConfigError::BadRange { field: "I1", .. }),
                "spec {spec}: got {err:?}"
            );
        }
    }

    #[test]
    fn chain_arg_tags_with_non_numeric_arg_rejected() {
        // `<r xx>`, `<rc xyz>`, `<rd 1.5>`, `<dz -1>` — the argument must
        // parse as u32; anything else is fail-closed.
        for spec in ["<r xx>", "<rc xyz>", "<rd 1.5>", "<dz -1>"] {
            let err = parse_obf_chain("I3", spec).expect_err("bad arg must fail");
            assert!(matches!(
                err,
                WireGuardConfigError::BadRange { field: "I3", .. }
            ));
        }
    }

    #[test]
    fn range_field_requires_dash_and_numeric_endpoints() {
        // No dash at all.
        let err = parse_amneziawg_params(&conf_lines(&[("RekeyAfterTime", "100")]))
            .expect_err("range without dash must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::BadRange {
                field: "RekeyAfterTime",
                ..
            }
        ));
        // Non-numeric endpoints on either side (including empty).
        for value in ["abc-120", "100-xyz", " -5", "10-"] {
            let err = parse_amneziawg_params(&conf_lines(&[("KeepaliveTimeout", value)]))
                .expect_err("bad range endpoints must fail");
            assert!(
                matches!(err, WireGuardConfigError::BadRange { .. }),
                "value {value:?}: got {err:?}"
            );
        }
    }

    #[test]
    fn malformed_conf_lines_are_skipped() {
        // A line without `=` and lines with empty values are skipped
        // (tolerant scanning); the valid params still parse.
        let lines = vec![
            "garbage without equals".to_string(),
            "Jc = ".to_string(),
            "Jc = 5".to_string(),
            "S1 = ".to_string(),
        ];
        let p = parse_amneziawg_params(&lines).expect("malformed lines must skip");
        assert_eq!(p.jc, 5);
        assert_eq!(p.s1, 0);
    }

    #[test]
    fn onoff_off_values_accepted_case_insensitive() {
        let lines = conf_lines(&[("RandomTrailers", "off"), ("DisableCookies", "OFF")]);
        let p = parse_amneziawg_params(&lines).expect("off values must parse");
        assert!(!p.random_trailers);
        assert!(!p.disable_cookies);
    }

    #[test]
    fn disable_cookies_bad_onoff_rejected() {
        let err = parse_amneziawg_params(&conf_lines(&[("DisableCookies", "maybe")]))
            .expect_err("non on/off must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::BadOnOff {
                field: "DisableCookies",
                value: ref v
            } if v == "maybe"
        ));
    }

    #[test]
    fn all_chain_fields_i1_to_i5_parsed() {
        let lines = conf_lines(&[
            ("I1", "<t>"),
            ("I2", "<d>"),
            ("I3", "<ds>"),
            ("I4", "<b 0xaa>"),
            ("I5", "<r 1>"),
        ]);
        let p = parse_amneziawg_params(&lines).expect("I1-I5 must parse");
        let fields: Vec<&str> = p.chains.iter().map(|(f, _)| *f).collect();
        assert_eq!(fields, ["I1", "I2", "I3", "I4", "I5"]);
        use ObfChainSegment as S;
        assert!(matches!(p.chains[0].1.as_slice(), [S::Timestamp]));
        assert!(matches!(p.chains[1].1.as_slice(), [S::Data]));
        assert!(matches!(p.chains[2].1.as_slice(), [S::DataString]));
        assert!(matches!(p.chains[3].1.as_slice(), [S::LiteralBytes(_)]));
        assert!(matches!(p.chains[4].1.as_slice(), [S::RandomBytes(1)]));
    }

    #[test]
    fn preshared_key_decoded_and_blank_treated_as_absent() {
        let psk = B64.encode([0x11u8; 32]);
        let cfg =
            WireGuardProxyConfig::new(KEY_A, KEY_B, "1.2.3.4", 1, &[], Some(&psk), None, None)
                .expect("psk config must parse");
        assert_eq!(cfg.preshared_key, Some([0x11u8; 32]));
        // build_tunn must accept the PSK (Noise PSK32 extension).
        let _tunn = cfg.build_tunn(0);
        // Whitespace-only PSK counts as absent.
        let cfg2 =
            WireGuardProxyConfig::new(KEY_A, KEY_B, "1.2.3.4", 1, &[], Some("   "), None, None)
                .expect("blank psk must pass");
        assert_eq!(cfg2.preshared_key, None);
    }

    #[test]
    fn bad_preshared_key_fails_closed_without_leaking() {
        let err = WireGuardProxyConfig::new(
            KEY_A,
            KEY_B,
            "1.2.3.4",
            1,
            &[],
            Some("not-base64!!"),
            None,
            None,
        )
        .expect_err("bad psk must fail");
        let msg = err.to_string();
        assert!(
            !msg.contains("not-base64"),
            "error must not echo the supplied secret: {msg}"
        );
        assert!(matches!(err, WireGuardConfigError::BadBase64 { .. }));
    }

    #[test]
    fn validation_errors_do_not_echo_key_material() {
        // Fail-closed contract: typed errors carry field names and
        // lengths, never the supplied secret bytes.
        let short = B64.encode([0x5au8; 16]);
        let err = WireGuardProxyConfig::new(&short, KEY_B, "1.2.3.4", 1, &[], None, None, None)
            .expect_err("16-byte key must fail");
        let msg = err.to_string();
        assert!(
            !msg.contains(&short),
            "error must not echo the supplied key: {msg}"
        );
        assert!(matches!(err, WireGuardConfigError::BadLength { .. }));
    }

    #[test]
    fn cidr_bounds_and_malformed_entries_fail_closed() {
        // prefix > 128 (either family), IPv4 prefix > 32, wrong octet
        // counts, non-numeric octets, empty prefix, hostnames.
        for bad in [
            "10.0.0.0/200",
            "fe80::/200",
            "10.0.0.0/64",
            "example.com/24",
            "1.2.3.4.5/24",
            "10.0.0/24",
            "256.0.0.1/24",
            "1.2.3.4/",
        ] {
            let err = WireGuardProxyConfig::new(
                KEY_A,
                KEY_B,
                "1.2.3.4",
                1,
                &[String::from(bad)],
                None,
                None,
                None,
            )
            .expect_err("bad cidr must fail");
            assert!(
                matches!(err, WireGuardConfigError::BadAllowedIp { index: 0, .. }),
                "{bad}: got {err:?}"
            );
        }
    }

    #[test]
    fn cidr_boundary_values_accepted() {
        // v4 /0 and /32, v6 /0 and /128 — inclusive bounds of the
        // minimal sanity check (full range semantics belong to stage 9).
        let ok = [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "192.168.0.1/32",
            "::/0",
            "2001:db8::/32",
            "fe80::1/128",
        ];
        let owned: Vec<String> = ok.iter().map(|s| s.to_string()).collect();
        let cfg = WireGuardProxyConfig::new(KEY_A, KEY_B, "1.2.3.4", 1, &owned, None, None, None)
            .expect("boundary cidrs must pass");
        assert_eq!(cfg.allowed_ips.len(), ok.len());
    }

    #[test]
    fn reserved_base64_triple_accepted() {
        // 3 raw bytes in base64 (4 chars, no padding): "AAEC" == [0,1,2].
        let cfg =
            WireGuardProxyConfig::new(KEY_A, KEY_B, "1.2.3.4", 1, &[], None, Some("AAEC"), None)
                .expect("b64 triple reserved must parse");
        assert_eq!(cfg.reserved, Some([0, 1, 2]));
        // 4-byte base64 is not a reserved shape -> falls through to the
        // comma form -> BadReserved.
        let err = WireGuardProxyConfig::new(
            KEY_A,
            KEY_B,
            "1.2.3.4",
            1,
            &[],
            None,
            Some("AAECAQ=="),
            None,
        )
        .expect_err("4-byte b64 reserved must fail");
        assert!(matches!(err, WireGuardConfigError::BadReserved));
    }

    /// Pins the boringtun contract the loopback harness relies on: a
    /// second encapsulate while the handshake is already in progress
    /// must NOT emit a second initiation — boringtun queues the payload
    /// and answers Done (mod.rs: format_handshake_initiation short-circuits).
    /// This is why the harness match panic arms are defensive: within the
    /// controlled flow WriteToNetwork is the only observable variant.
    #[test]
    fn duplicate_encapsulate_during_handshake_returns_done() {
        let client = WireGuardProxyConfig::new(KEY_A, KEY_B, "127.0.0.1", 1, &[], None, None, None)
            .expect("client config");
        let mut a = client.build_tunn(0);
        let mut buf1 = [0u8; 256];
        let first = a.encapsulate(&[0u8; 64], &mut buf1);
        assert!(
            matches!(first, boringtun::noise::TunnResult::WriteToNetwork(_)),
            "fresh Tunn must initiate: {first:?}"
        );
        let mut buf2 = [0u8; 256];
        let second = a.encapsulate(&[0u8; 32], &mut buf2);
        assert!(
            matches!(second, boringtun::noise::TunnResult::Done),
            "handshake in progress must suppress duplicate initiation: {second:?}"
        );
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
            // J (D-54 б3): defensive arm — a fresh Tunn without an
            // in-progress handshake always answers encapsulate with
            // WriteToNetwork (boringtun mod.rs: encapsulate ->
            // format_handshake_initiation); the harness feeds no fault
            // state, so Done/Err/WriteToTunnel are unreachable here.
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
            // J (D-54 б3): defensive arm — the session is established by
            // this point, so encapsulate takes the format_packet_data
            // path which only yields WriteToNetwork (boringtun mod.rs);
            // Done would require an in-progress handshake, Err a broken
            // session state — neither reachable in the controlled flow.
            other => panic!("expected confirm data packet, got {other:?}"),
        }

        // Server sends encrypted data; client decrypts it.
        let reply_pkt = minimal_ipv4(32);
        let reply = b.encapsulate(&reply_pkt, &mut buf);
        let enc = match reply {
            boringtun::noise::TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            // J (D-54 б3): defensive arm — same reasoning as the confirm
            // arm above: the responder session exists, the encrypted
            // data path yields WriteToNetwork exclusively.
            other => panic!("expected encrypted data packet, got {other:?}"),
        };
        let mut dec_buf = [0u8; 256];
        let dec = a.decapsulate(None, &enc, &mut dec_buf);
        match dec {
            boringtun::noise::TunnResult::WriteToTunnelV4(plain, addr) => {
                assert_eq!(plain, &reply_pkt[..]);
                assert_eq!(addr, std::net::Ipv4Addr::LOCALHOST);
            }
            // J (D-54 б3): defensive arm — `enc` is freshly produced by
            // the peer Tunn with the matching session keys, so AEAD
            // verification succeeds and the IPv4 payload path is taken;
            // Err would require a corrupted MAC, which this harness
            // never produces.
            other => panic!("expected decrypted tunnel payload, got {other:?}"),
        }
    }
}
