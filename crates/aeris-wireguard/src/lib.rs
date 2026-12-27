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

#![forbid(unsafe_code)]

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use boringtun::noise::Tunn;
use boringtun::x25519;
use std::fmt;
use thiserror::Error;

pub mod obf;
pub use obf::Obfuscator;

/// One WireGuard proxy as presented by Mihomo-style configuration.
///
/// All key material is base64 (32 bytes for X25519 keys, 3 bytes for the
/// reserved field). Validation is fail-closed: any malformed field aborts
/// proxy construction with a typed error; no silent fallbacks.
///
/// `Debug` is hand-implemented with key redaction (audit WG-SEC-1 /
/// TD-7): the derived form would print `private_key`/`preshared_key`
/// verbatim, making every `{:?}`/panic dump a secret leak. The public
/// peer key stays visible (public material, diagnostic value).
#[derive(Clone)]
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

impl fmt::Debug for WireGuardProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardProxyConfig")
            .field("private_key", &"[REDACTED]")
            .field(
                "peer_public_key",
                &self
                    .peer_public_key
                    .iter()
                    .fold(String::new(), |acc, b| format!("{acc}{b:02x}")),
            )
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("server", &self.server)
            .field("port", &self.port)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("reserved", &self.reserved)
            .finish()
    }
}

/// One inclusive `[lo, hi]` range of u32 header values — clean-room
/// equivalent of the reference `UintRange` (noise-types.go @ 1015ffbe).
/// A single value is stored as `v-v`; `FromString`/`Contains`/`PickOne`
/// semantics are mirrored exactly (see methods).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UintRange {
    pub lo: u32,
    pub hi: u32,
}

impl UintRange {
    /// Single-value range `v-v`.
    pub fn new(v: u32) -> Self {
        Self { lo: v, hi: v }
    }

    /// Inclusive containment check (reference `Contains`).
    pub fn contains(&self, v: u32) -> bool {
        self.lo <= v && v <= self.hi
    }

    /// Pairwise overlap (reference `Overlap`: `l_lo <= r_hi && r_lo <= l_hi`;
    /// touching bounds count as overlap — the reference rejects them).
    pub fn overlaps(&self, other: &Self) -> bool {
        self.lo <= other.hi && other.lo <= self.hi
    }

    /// Uniform random value within `[lo, hi]` (reference `PickOne`:
    /// `lo + fastrandn(hi - lo + 1)`, where `fastrandn(n) ∈ [0, n-1]`).
    pub fn pick_one(&self) -> u32 {
        use rand::Rng as _;
        rand::rngs::OsRng.gen_range(self.lo..=self.hi)
    }

    /// Parse the reference string form (`FromString`, noise-types.go:106-131):
    /// `"5"` (single value) or `"2-7"` (inclusive range). More than two
    /// `-`-separated parts, non-numeric parts and `hi < lo` are rejected
    /// (fail-closed). Surrounding whitespace is trimmed — consistent with
    /// the conf line parser.
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split('-');
        let lo_s = parts.next()?.trim();
        let hi_s = match parts.next() {
            Some(hi) => {
                if parts.next().is_some() {
                    return None;
                }
                hi.trim()
            }
            None => lo_s,
        };
        let lo: u32 = lo_s.parse().ok()?;
        let hi: u32 = hi_s.parse().ok()?;
        if hi < lo {
            return None;
        }
        Some(Self { lo, hi })
    }
}

impl std::fmt::Display for UintRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.lo == self.hi {
            write!(f, "{}", self.lo)
        } else {
            write!(f, "{}-{}", self.lo, self.hi)
        }
    }
}

/// Upper bound for the numeric AmneziaWG obfuscation fields (`Jc`,
/// `Jmin`, `Jmax`, `S1`-`S4`) — the official references bound exactly
/// these fields to u16 (WG-DOS-1):
/// - amneziawg-tools `src/config.c` @ `ee0f0a9a`: `parse_uint16` for
///   `Jc`/`Jmin`/`Jmax`/`S1`-`S4` (both the wg-quick-line and the CLI
///   paths) rejects anything above `UINT16_MAX`;
/// - amneziawg-linux-kernel-module `src/netlink.c` @ `63ed35de`: the
///   netlink policy for `WGDEVICE_A_JC/JMIN/JMAX/S1-S4` is `NLA_U16`,
///   and the device stores/returns them as u16 (`nla_get_u16` /
///   `nla_put_u16`).
///
/// (`amneziawg-go` `device/uapi.go` @ `1015ffbe` parses `jc`/`jmin`/
/// `jmax` as u32 — the looser form; the stricter config/kernel bound
/// governs, and `s1`-`s4` are u16 there as well.)
///
/// An unbounded `Jc` turns a config into a memory/CPU DoS vector:
/// [`Obfuscator::junk_packets`] pre-allocates `jc` buffers, so a remote
/// (subscription) config with a huge Jc could OOM the process at load.
/// Both config ingress points ([`parse_amneziawg_params`] and the
/// connect-layer resolver) fail closed above this bound.
pub const MAX_OBF_FIELD: u32 = u16::MAX as u32;

/// Classic AmneziaWG obfuscation parameters (v1 wire format + AWG 2.0
/// extensions).
///
/// Clean-room semantics from the pinned reference `amneziawg-go`
/// `1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11` (MIT). Validation is
/// fail-closed: unknown fields, inverted ranges, bad on/off values,
/// out-of-bound numeric fields and HPK-with-short-padding are rejected
/// explicitly; nothing is silently stripped. The wire layer applying
/// these params lives in [`obf`].
#[derive(Debug, Clone)]
pub struct AmneziaWGParams {
    /// Jc: number of junk packets injected before the handshake.
    /// Bounded by [`MAX_OBF_FIELD`] (the official u16 limit) at every
    /// config ingress — WG-DOS-1.
    pub jc: u32,
    /// Jmin/Jmax: junk packet size range in bytes (Jmin <= Jmax).
    pub jmin: u32,
    pub jmax: u32,
    /// S1-S4: random-garbage lengths injected at fixed handshake offsets.
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    /// H1-H4: fake header type values replacing the canonical WireGuard
    /// message types on the wire. Each field is an inclusive range
    /// (reference `UintRange`): TX draws one value uniformly per packet
    /// (`PickOne`), RX accepts any value inside the range (`Contains`).
    /// The canonical defaults (1/2/3/4) keep the obfuscation layer
    /// wire-transparent, so a default param set behaves as plain
    /// WireGuard (the derived-`0` default previously corrupted the type
    /// bytes of every packet).
    pub h1: UintRange,
    pub h2: UintRange,
    pub h3: UintRange,
    pub h4: UintRange,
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
    /// AWG v1.5: controlled junk chains (J1-J3) — the reference
    /// `HandshakeHandler.ControlledJunk` (device_v1 `uapi.go`:416-429,
    /// same tag grammar as the I1-I5 chains). Sent on handshake
    /// initiations while the special junk is suppressed by [`Self::itime`]
    /// (reference `send.go`:136-140). Removed in AWG v2+; accepted for
    /// v1.5 backward compatibility (ROADMAP stage 6).
    pub controlled_chains: Vec<(&'static str, Vec<ObfChainSegment>)>,
    /// AWG v1.5: `Itime` — the special-junk repetition interval in
    /// seconds (reference `HandshakeHandler.ITimeout`, device_v1
    /// `uapi.go`:430-443; `nextItime = now + ITimeout` after each
    /// special-junk generation, `special_handshake_handler.go`:55-62).
    /// `None`/`0` = the reference default: special junk on every
    /// initiation. Removed in AWG v2+.
    pub itime: Option<u64>,
}

impl Default for AmneziaWGParams {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            // Canonical WireGuard message types: the default parameter
            // set must leave the wire format untouched (plain-WireGuard
            // parity), unlike a derived-`0` default.
            h1: UintRange::new(1),
            h2: UintRange::new(2),
            h3: UintRange::new(3),
            h4: UintRange::new(4),
            header_protection_key: None,
            random_trailers: false,
            disable_cookies: false,
            rekey_after_time: None,
            rekey_timeout: None,
            reject_after_time: None,
            keepalive_timeout: None,
            max_handshake_attempts: None,
            chains: Vec::new(),
            // v1.5 backward-compat fields: empty/unset = the reference
            // defaults (no controlled junk; special junk on every
            // initiation) — the wire stays byte-identical to the
            // pre-A8.5 behaviour.
            controlled_chains: Vec::new(),
            itime: None,
        }
    }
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
    /// A numeric obfuscation field exceeds the official u16 bound
    /// ([`MAX_OBF_FIELD`]: reference tools `parse_uint16` / kernel
    /// `NLA_U16`) — WG-DOS-1 fail-closed.
    #[error("amneziawg field `{field}`: value {value} exceeds maximum {max}")]
    ObfFieldTooLarge { field: String, value: u32, max: u32 },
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
    /// Two H1-H4 ranges overlap (reference uapi.go:861-868 rejects with
    /// "headers must not overlap" — overlapping ranges make the RX type
    /// detection ambiguous).
    #[error("amneziawg: H ranges must not overlap ({left} vs {right})")]
    HeadersOverlap {
        left: &'static str,
        right: &'static str,
    },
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
///
/// The v1.5-only keys (`J1`-`J3`, `Itime`) are accepted for backward
/// compatibility (ROADMAP stage 6 «актуальные версии с обратной
/// совместимостью»): the reference device still parses them through the
/// same tag grammar (device_v1 `uapi.go`:416-443), though the protocol
/// removed them in v2+.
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
            "Jc" | "Jmin" | "Jmax" | "S1" | "S2" | "S3" | "S4" => {
                let num: u32 =
                    value
                        .parse()
                        .map_err(|_| WireGuardConfigError::NegativeObfField {
                            field: key.to_owned(),
                        })?;
                // WG-DOS-1: the official parsers/kernel bound these
                // fields to u16 (see [`MAX_OBF_FIELD`]); above the bound
                // refuse fail-closed instead of pre-allocating junk
                // buffers for an unbounded count.
                if num > MAX_OBF_FIELD {
                    return Err(WireGuardConfigError::ObfFieldTooLarge {
                        field: key.to_owned(),
                        value: num,
                        max: MAX_OBF_FIELD,
                    });
                }
                match key {
                    "Jc" => params.jc = num,
                    "Jmin" => params.jmin = num,
                    "Jmax" => params.jmax = num,
                    "S1" => params.s1 = num,
                    "S2" => params.s2 = num,
                    "S3" => params.s3 = num,
                    _ => params.s4 = num,
                }
            }
            "H1" | "H2" | "H3" | "H4" => {
                // H fields carry inclusive ranges — a single value ("5")
                // or "lo-hi" ("2-7"), the reference UintRange::FromString
                // grammar. Fail-closed on any other shape.
                let field: &'static str = match key {
                    "H1" => "H1",
                    "H2" => "H2",
                    "H3" => "H3",
                    _ => "H4",
                };
                let range =
                    UintRange::parse(value).ok_or_else(|| WireGuardConfigError::BadRange {
                        field,
                        value: value.to_owned(),
                    })?;
                match field {
                    "H1" => params.h1 = range,
                    "H2" => params.h2 = range,
                    "H3" => params.h3 = range,
                    _ => params.h4 = range,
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
            // AWG v1.5 backward compatibility (ROADMAP stage 6): the
            // controlled-junk chains share the I1-I5 tag grammar (the
            // reference parses both through one
            // `ParseTagJunkGenerator`, device_v1 `uapi.go`:403-429).
            "J1" | "J2" | "J3" => {
                let field: &'static str = match key {
                    "J1" => "J1",
                    "J2" => "J2",
                    _ => "J3",
                };
                params
                    .controlled_chains
                    .push((field, parse_obf_chain(field, value)?));
            }
            "Itime" => {
                // Seconds (reference `uapi.go`:436-442: ParseInt then
                // `time.Duration(itime) * time.Second`); negatives fail
                // closed through the shared numeric-obf error shape.
                let secs: u64 =
                    value
                        .parse()
                        .map_err(|_| WireGuardConfigError::NegativeObfField {
                            field: key.to_owned(),
                        })?;
                params.itime = Some(secs);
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
    // H1-H4 ranges must not overlap (reference uapi.go:861-868). The
    // check runs against the effective set: canonical defaults fill any
    // omission, so a partial config whose custom range covers a default
    // fails closed. Documented divergence: the reference's zero-range
    // defaults are a uapi transport artifact — there, two unset headers
    // (0-0 vs 0-0) overlap and ANY partial config is rejected, so the
    // effective strictness is equivalent for full configs and stricter
    // (never looser) for partial ones.
    let hs = [
        ("H1", params.h1),
        ("H2", params.h2),
        ("H3", params.h3),
        ("H4", params.h4),
    ];
    for i in 0..hs.len() {
        for j in (i + 1)..hs.len() {
            if hs[i].1.overlaps(&hs[j].1) {
                return Err(WireGuardConfigError::HeadersOverlap {
                    left: hs[i].0,
                    right: hs[j].0,
                });
            }
        }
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
    /// `index` is the peer slot id (0 for a single-peer proxy). The
    /// `DisableCookies` wiring (A8.2) is the CALLER's job — this method
    /// has no access to [`AmneziaWGParams`]; apply
    /// [`boringtun::noise::Tunn::set_cookies_disabled`] right after
    /// building (the connect layer does so in `handshake()` and in the
    /// long-session constructor).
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
    fn debug_redacts_private_and_preshared_keys() {
        // Audit WG-SEC-1 / TD-7: the derived Debug would print key
        // material verbatim; the hand-implemented form must redact the
        // private and preshared keys while keeping diagnostics usable.
        let mut cfg = valid();
        cfg.preshared_key = Some([0xCD; 32]);
        let private_bytes = B64.decode(KEY_A).expect("key a decodes");
        let debug = format!("{cfg:?}");
        // The derived-style decimal dump of the private key must not appear.
        let derived_private = format!(
            "[{}]",
            private_bytes
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert!(
            !debug.contains(&derived_private),
            "private key bytes must never appear in Debug output"
        );
        // Preshared key must be redacted too.
        assert!(
            !debug.contains("205, 205"),
            "preshared key bytes must not appear in Debug output"
        );
        assert!(debug.contains("[REDACTED]"), "keys must show as redacted");
        // Public material stays visible for diagnostics.
        assert!(debug.contains("162.159.192.1"), "server should be visible");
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
        assert_eq!(p.h1, UintRange::new(1));
        assert_eq!(p.h4, UintRange::new(4));
    }

    /// A8.5: v1.5 backward-compat keys (ROADMAP stage 6) — J1-J3 share
    /// the I1-I5 tag grammar; Itime is seconds.
    #[test]
    fn amneziawg_v15_keys_parse() {
        let lines = conf_lines(&[
            ("Jc", "5"),
            ("I1", "<r 2><b 0xdeadbeef>"),
            ("J1", "<b 0xdeadbeef>"),
            ("J2", "<rc 4>"),
            ("J3", "<rd 3>"),
            ("Itime", "9"),
        ]);
        let p = parse_amneziawg_params(&lines).expect("v1.5 keys must parse");
        assert_eq!(p.chains.len(), 1);
        assert_eq!(p.chains[0].0, "I1");
        assert_eq!(p.controlled_chains.len(), 3);
        assert_eq!(p.controlled_chains[0].0, "J1");
        assert_eq!(p.controlled_chains[1].0, "J2");
        assert_eq!(p.controlled_chains[2].0, "J3");
        assert_eq!(p.itime, Some(9));
    }

    #[test]
    fn amneziawg_v15_bad_values_rejected() {
        // Negative / non-numeric itime fails closed (the shared numeric
        // obf error shape).
        let err = parse_amneziawg_params(&conf_lines(&[("Itime", "-1")]))
            .expect_err("negative itime must fail");
        assert!(matches!(err, WireGuardConfigError::NegativeObfField { .. }));
        let err = parse_amneziawg_params(&conf_lines(&[("Itime", "x")]))
            .expect_err("non-numeric itime must fail");
        assert!(matches!(err, WireGuardConfigError::NegativeObfField { .. }));
        // Unknown tag inside a controlled chain fails closed.
        let err = parse_amneziawg_params(&conf_lines(&[("J2", "<x 1>")]))
            .expect_err("unknown tag must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::UnsupportedObfTag { .. }
        ));
    }

    /// H fields accept the reference UintRange grammar: single value or
    /// inclusive "lo-hi" range (A8.1 defect 5 — ranges were unrepresented).
    #[test]
    fn amneziawg_h_ranges_parse() {
        let lines = conf_lines(&[("H1", "2-7"), ("H2", "9"), ("H3", "11-11"), ("H4", "20-30")]);
        let p = parse_amneziawg_params(&lines).expect("H ranges must parse");
        assert_eq!(p.h1, UintRange { lo: 2, hi: 7 });
        assert_eq!(p.h2, UintRange::new(9));
        assert_eq!(p.h3, UintRange::new(11));
        assert_eq!(p.h4, UintRange { lo: 20, hi: 30 });
        assert_eq!(p.h1.to_string(), "2-7");
        assert_eq!(p.h3.to_string(), "11");
    }

    #[test]
    fn amneziawg_h_bad_shapes_rejected() {
        // Inverted range.
        let err = parse_amneziawg_params(&conf_lines(&[("H1", "7-2")]))
            .expect_err("inverted H range must fail");
        assert!(matches!(err, WireGuardConfigError::BadRange { .. }));
        // Non-numeric.
        let err = parse_amneziawg_params(&conf_lines(&[("H1", "x")]))
            .expect_err("non-numeric H must fail");
        assert!(matches!(err, WireGuardConfigError::BadRange { .. }));
        // Three parts ("1-2-3") — more than the reference allows.
        let err = parse_amneziawg_params(&conf_lines(&[("H1", "1-2-3")]))
            .expect_err("three-part H must fail");
        assert!(matches!(err, WireGuardConfigError::BadRange { .. }));
    }

    /// H1-H4 ranges must not overlap (reference uapi.go:861-868).
    #[test]
    fn amneziawg_h_overlap_rejected() {
        let err = parse_amneziawg_params(&conf_lines(&[("H1", "1-5"), ("H2", "4-9")]))
            .expect_err("overlapping H ranges must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::HeadersOverlap {
                left: "H1",
                right: "H2"
            }
        ));
        // Touching bounds overlap per the reference `Overlap` predicate.
        let err = parse_amneziawg_params(&conf_lines(&[("H3", "5-9"), ("H4", "9-12")]))
            .expect_err("touching H bounds must fail");
        assert!(matches!(
            err,
            WireGuardConfigError::HeadersOverlap {
                left: "H3",
                right: "H4"
            }
        ));
        // Disjoint ranges parse. All four explicit: the check runs
        // against the effective set (canonical defaults H2=2/H3=3/H4=4
        // fill any omission, so a partial "H1=1-3" would overlap the
        // default H3=3 and fail closed — documented divergence: the
        // reference's zero-range defaults are a uapi transport artifact
        // that rejects any partial config with two unset headers).
        let p = parse_amneziawg_params(&conf_lines(&[
            ("H1", "1-3"),
            ("H2", "5-7"),
            ("H3", "9"),
            ("H4", "11"),
        ]))
        .expect("disjoint ranges must parse");
        assert!(!p.h1.overlaps(&p.h2));
    }

    #[test]
    fn uint_range_grammar() {
        assert_eq!(UintRange::parse("5"), Some(UintRange::new(5)));
        assert_eq!(UintRange::parse(" 5 "), Some(UintRange::new(5)));
        assert_eq!(UintRange::parse("2-7"), Some(UintRange { lo: 2, hi: 7 }));
        assert_eq!(UintRange::parse("7-7"), Some(UintRange::new(7)));
        assert_eq!(UintRange::parse("7-2"), None);
        assert_eq!(UintRange::parse(""), None);
        assert_eq!(UintRange::parse("-3"), None);
        assert_eq!(UintRange::parse("1-2-3"), None);
        assert_eq!(UintRange::parse("x"), None);
        assert_eq!(UintRange::parse("4294967296"), None); // > u32
        // PickOne stays inside the range (statistical spot-check).
        let r = UintRange { lo: 10, hi: 12 };
        for _ in 0..64 {
            assert!((10..=12).contains(&r.pick_one()));
        }
        assert_eq!(UintRange::new(3).pick_one(), 3);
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

    /// WG-DOS-1 regression: the numeric obfuscation fields are bounded
    /// by the official u16 limit (tools `parse_uint16` / kernel
    /// `NLA_U16`); above it — typed refusal, the boundary itself passes.
    #[test]
    fn amneziawg_obf_numeric_fields_u16_bounded() {
        // Boundary: the official tools accept UINT16_MAX.
        let p = parse_amneziawg_params(&conf_lines(&[
            ("Jc", "65535"),
            ("Jmin", "10"),
            ("Jmax", "65535"),
            ("S1", "65535"),
            ("S2", "65535"),
            ("S3", "65535"),
            ("S4", "65535"),
        ]))
        .expect("boundary values must parse");
        assert_eq!(p.jc, 65535);
        assert_eq!(p.s4, 65535);
        // One above the bound: per-field typed refusal (fail closed).
        for field in ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"] {
            let err = parse_amneziawg_params(&conf_lines(&[(field, "65536")]))
                .expect_err("above the official u16 bound must refuse");
            match err {
                WireGuardConfigError::ObfFieldTooLarge {
                    field: f,
                    value,
                    max,
                } => {
                    assert_eq!(f, field);
                    assert_eq!(value, 65536);
                    assert_eq!(max, 65535);
                }
                other => panic!("field {field}: unexpected error {other:?}"),
            }
        }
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
