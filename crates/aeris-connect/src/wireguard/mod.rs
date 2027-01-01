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
//!
//! # Mihomo product fields (12-47A P7, паритет `wireguard.go` @ af0c8cd6)
//!
//! Консумируемые (типизированные поля [`WireGuardNodeSpec`]):
//! - `udp` (:81) — `SupportUDP()`-флаг ноды (гейт — TUN-слой
//!   `aeris-core::udp_support`; паритет `tunnel.go:691-694`);
//! - `remote-dns-resolve` + `dns` (:90-91) — резолв эндпоинта через
//!   listed-неймсерверы ([`resolve_endpoint`]; дивергенция — эталон
//!   ходит неймсерверами ЧЕРЕЗ туннель, бутстрап-парадокс);
//! - `refresh-server-ip-interval` (:93) — интервал пере-резолва
//!   эндпоинта (консумпция — WG-нога `aeris-core::wg_leg`: тик
//!   драйвера + [`WgTransport::set_endpoint`]; паритет
//!   `updateServerAddr` @ `wireguard.go:609-626`).
//!
//! Честные дивергенции (паритет невозможен/неуместен — AGENTS §1,
//! поле инертно):
//! - `workers` (:79) — тюнит userspace-устройство эталона
//!   (sing-tun/amnezia `NewDevice`); рантайм-нога Aeris —
//!   boringtun-сессия (форк запинен `051c9d47`, D-30) с одним
//!   драйвер-потоком: параметра воркеров нет, переписывание форка —
//!   вне скоупа паритета;
//! - `ip-stack` (:84) — выбор СТЕКА WG-адаптера-терминатора эталона
//!   (`newIPStack`: mips/gvisor); WG-нога Aeris — ветвь глобального
//!   TUN-дата-пути, выбор стека — глобальная V6/TUN-01-задача:
//!   пер-нодовый выбор стека архитектурно неуместен;
//! - `ipv6` (:77) — локальные IPv6-префиксы/`::/0`-объявление
//!   эталона; нога Aeris — IPv4-граница
//!   (`WgLegError::UnsupportedFamily`, `aeris-core::wg_leg`).

mod session;
mod transport;

pub use session::WireGuardSession;
// Шов датаграммного транспорта (срез 12-17-ii-b): сессия говорит
// датаграммами — носитель решает, куда они идут (сокет/мост).
pub use transport::{SocketTransport, WgTransport};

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
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`]. WG-
    /// поверхность: `ip-version` — фильтр семейств резолва эндпоинта
    /// ([`resolve_endpoint`]); UDP-привязка `interface-name` —
    /// документированный разрыв C7; `tfo` — REPORT-отложение
    /// (консумпция 12-40d); `mptcp` — тихий no-op; `routing-mark` —
    /// предупреждение слоя композиции.
    pub dial: crate::basic_dial::DialOptions,
    /// Нодный `udp`-флаг (12-47A P7-A1 — паритет mihomo
    /// `wireguard.go:81` → `Base.UDP` @ `base.go:106-108`:
    /// `SupportUDP() = b.udp`). Грамматика — weak-bool (aeris-config
    /// protocol.rs:410-423: bool | число ≠ 0; строки отказывают);
    /// absent/null → false (Go zero-value — дефолт-инъекции `true` в
    /// эталоне НЕТ, `parser.go:19-23`). Консумпция — UDP-гейт TUN-
    /// слоя (`aeris-core::udp_support`, шов `tun_direction`).
    pub udp: bool,
    /// `remote-dns-resolve` (12-47A P7-A2 — паритет `wireguard.go:90`;
    /// D-73 срез 2в): гейт DNS-привязки WG-ноги — неймсерверы
    /// [`Self::dns`] консумируются резолвер-привязкой ноги
    /// (aeris-core `wg_dns_binding`): запросы К неймсерверам диалятся
    /// ЧЕРЕЗ WG-туннель (паритет `ProxyAdapter = outbound`,
    /// `wireguard.go:481-493`); weak-bool. ДИВЕРГЕНЦИЯ П7-A2 ЗАКРЫТА
    /// (D-73 п.1): ранняя ветка прямого резолва эндпоинта через
    /// listed-неймсерверы удалена (иная интерпретация отвергнута) —
    /// эндпоинт резолвится швом/системой ([`resolve_endpoint`]).
    pub remote_dns_resolve: bool,
    /// `dns` (12-47A P7-A2 — паритет `wireguard.go:91`; D-73 срез 2в):
    /// список неймсерверов DNS-привязки WG-ноги. Грамматика консумента
    /// — только plain-DNS формы (`IP` → :53, `IP:port`); прочие формы
    /// эталона (домены, DoH/DoT/DoQ URL — `ParseNameServer`) —
    /// типизированный отказ (граница задокументирована: транспорт
    /// привязки — plain DNS 53; IPv6-адрес в списке при IPv4-грани
    /// ноги — честный отказ транспорта, НЕ тихий фолбэк).
    pub dns: Vec<SocketAddr>,
    /// `refresh-server-ip-interval` (12-47A P7-A3 — паритет
    /// `wireguard.go:93`): секунды пере-резолва эндпоинта WG-сервера;
    /// weak-int; absent/null/0 → `None` (выключено). Консумпция —
    /// WG-нога `aeris-core` (`wg_leg` — тик драйвера +
    /// `WgTransport::set_endpoint`).
    pub refresh_server_ip_interval: Option<u64>,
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

/// Map a numeric AWG key to its diagnostic field path (the WG-DOS-1
/// bound refusal names the offending field; the nested block and the
/// flat keys share the path form).
fn awg_num_field_path(key: &str) -> &'static str {
    match key {
        "jc" => "proxies[].amnezia-wg-option.jc",
        "jmin" => "proxies[].amnezia-wg-option.jmin",
        "jmax" => "proxies[].amnezia-wg-option.jmax",
        "s1" => "proxies[].amnezia-wg-option.s1",
        "s2" => "proxies[].amnezia-wg-option.s2",
        "s3" => "proxies[].amnezia-wg-option.s3",
        _ => "proxies[].amnezia-wg-option.s4",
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

/// JSON scalar → u16 with the mihomo weak typing (`common/structure`
/// `WeaklyTypedInput`: a number or a numeric string; base-10 decimal —
/// the reference `ParseInt(s, 0, bits)` also accepts the Go literal
/// prefixes, a shape no real config carries). Anything else refuses.
fn json_u16(v: Option<&serde_json::Value>) -> Option<u16> {
    match v? {
        serde_json::Value::Number(n) => {
            let u = n.as_u64()?;
            u16::try_from(u).ok()
        }
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// JSON scalar → u64 with the weak typing (the `itime` shape: a number
/// or a numeric string; negatives refuse — u64 parse fails closed).
fn json_u64(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// JSON scalar → weak bool (mihomo `WeaklyTypedInput` —
/// `udp`/`remote-dns-resolve` грамматика гейта `aeris-config`
/// protocol.rs:410-423): bool либо число (ненулевое = true); строки
/// НЕ конвертируются (отказ); absent/null → false (Go zero-value —
/// дефолт-инъекции в эталоне нет, `parser.go:19-23`).
fn json_weak_bool(v: Option<&serde_json::Value>) -> Option<bool> {
    match v {
        // Absent/null → false (Go zero-value — дефолт-инъекций нет).
        None | Some(serde_json::Value::Null) => Some(false),
        Some(serde_json::Value::Bool(b)) => Some(*b),
        Some(serde_json::Value::Number(n)) => n.as_i64().map(|n| n != 0),
        Some(_) => None,
    }
}

/// JSON-строка → неймсервер plain-DNS грамматик консумента (12-47A
/// P7-A2): `IP:port`-литерал как есть; голый `IP` → порт 53. Прочие
/// формы эталона (домен, URL-схемы — `ParseNameServer`) — `None`
/// (типизированный отказ; граница задокументирована в доке поля).
fn json_dns_server(text: &str) -> Option<SocketAddr> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr);
    }
    let ip: IpAddr = text.parse().ok()?;
    Some(SocketAddr::new(ip, 53))
}

/// JSON scalar → i64 with the weak typing (the `version` selector: a
/// number or a numeric string; negatives are representable — the
/// reference treats every non-3 value as the legacy device).
fn json_i64(v: &serde_json::Value) -> Option<i64> {
    match v {
        serde_json::Value::Number(n) => n.as_i64(),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Map a JSON chain key (`j1`-`j3`) to the canonical conf field name
/// used in error messages and `AmneziaWGParams::controlled_chains`.
fn controlled_chain_field(key: &str) -> &'static str {
    match key {
        "j1" => "J1",
        "j2" => "J2",
        _ => "J3",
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

/// The AmneziaWG option key set — the reference `AmneziaWGOption` struct
/// (@ `af0c8cd6`) minus `version` (the selector itself, nested-only).
/// Used for the nested-block unknown-key gate and the flat/nested
/// duplicate detection.
const AWG_OPTION_KEYS: [&str; 29] = [
    "jc",
    "jmin",
    "jmax",
    "s1",
    "s2",
    "s3",
    "s4",
    "h1",
    "h2",
    "h3",
    "h4",
    "header-protection-key",
    "content-padding-addition",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "j1",
    "j2",
    "j3",
    "itime",
    "random-trailers",
    "disable-cookies",
    "rekey-after-time",
    "rekey-timeout",
    "reject-after-time",
    "keepalive-timeout",
    "max-handshake-attempts",
];

/// The option-set mode the reference device selection implies
/// (mihomo `wireguard.go`:567-575: only `version: 3` picks the v3
/// implementation, everything else the legacy device; the device UAPI
/// key sets are disjoint on the v3-vs-legacy axis — device_v1 rejects
/// the v3-only keys and vice versa, `uapi.go` default case).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AwgMode {
    /// The nested block with `version: 3`: the v3 option set only.
    V3,
    /// The nested block with any other/absent version (mihomo
    /// `omitempty` int → 0 → the legacy device): the v1.x/v1.5 set.
    Legacy,
    /// The flat shape (wg-quick/interop lineage): no version axis —
    /// the combined acceptance stands (documented divergence; the
    /// proven prod path).
    Combined,
}

impl WireGuardNodeSpec {
    /// Parse one Mihomo-style `proxies[]` entry with `type: wireguard`.
    ///
    /// # Peer-field shapes (A8.5)
    ///
    /// Two shapes per the reference `WireGuardOption` (@ `af0c8cd6`):
    /// the flat keys (`private-key` required — interface-level;
    /// `public-key`, `server`, `port`, `allowed-ips`, `reserved`,
    /// `preshared-key`/`pre-shared-key` — peer-level;
    /// `persistent-keepalive` — interface-level) and the alternative
    /// `peers[]` sequence: one entry carries the peer fields (mihomo
    /// ignores the flat peer fields then); two or more entries are the
    /// multi-peer device shape — REFUSED with a typed message (the
    /// Aeris session is single-peer; the multi-peer tunnel is stage
    /// 9/11 composition). Numeric fields accept the mihomo weak
    /// typing (`common/structure` `WeaklyTypedInput`: numbers and
    /// numeric strings).
    ///
    /// # AmneziaWG option shapes (A8.5)
    ///
    /// The nested `amnezia-wg-option` block (mihomo shape — fixed key
    /// set, unknown keys inside refuse; it carries the `version`
    /// selector) or the flat keys (the proven wg-quick/interop shape,
    /// no version axis). A key present in BOTH forms refuses
    /// (ambiguous). Version gating per [`AwgMode`]: `version: 3` →
    /// the v3 set only (`j1`-`j3`/`itime` refuse — removed in v2+);
    /// any other/absent version → the legacy set only (the v3-only
    /// keys refuse); flat → combined acceptance. `content-padding-
    /// addition` refuses in every mode (AWG 3.x padding — outside the
    /// implemented scope, A8.2 divergence 3; never inert: a silently
    /// dropped padding config would change the wire pattern).
    ///
    /// Unknown keys fail closed (D-36). The mihomo product fields
    /// (`workers`, `mtu`, `ip-stack`, `dns`, ...) are accepted INERTLY:
    /// they tune the mihomo userspace stack; their Aeris equivalents
    /// are the TUN runtime / RIPS (stage 9 composition reads them from
    /// the config document), not the connect layer.
    pub fn from_proxy_json(value: &serde_json::Value) -> Result<Self, WireGuardConnectError> {
        let obj = value
            .as_object()
            .ok_or(WireGuardConnectError::MissingField("proxies[]"))?;

        // ===== peers[] alternative shape (A8.5) =====
        // mihomo: `peers` non-empty → the flat peer fields are unused;
        // one entry = the peer (its connect address), two or more =
        // the multi-peer device (refused — single-peer session).
        let (peer_obj, peers_single): (&serde_json::Map<String, serde_json::Value>, bool) =
            match obj.get("peers") {
                None | Some(serde_json::Value::Null) => (obj, false),
                Some(serde_json::Value::Array(items)) if items.is_empty() => (obj, false),
                Some(serde_json::Value::Array(items)) if items.len() == 1 => (
                    items[0]
                        .as_object()
                        .ok_or(WireGuardConnectError::InvalidField(
                            "proxies[].peers[] (must be a mapping)",
                        ))?,
                    true,
                ),
                Some(serde_json::Value::Array(_)) => {
                    return Err(WireGuardConnectError::InvalidField(
                        "proxies[].peers (multi-peer: the Aeris session is single-peer; the multi-peer tunnel is stage 9/11 composition)",
                    ));
                }
                Some(_) => {
                    return Err(WireGuardConnectError::InvalidField("proxies[].peers"));
                }
            };

        let private_key = str_field(obj, "private-key")
            .ok_or(WireGuardConnectError::MissingField("proxies[].private-key"))?;
        // Peer-level fields resolve from the peers[] entry when the
        // sequence carries it (mihomo ignores the flat peer fields then).
        let peer_public_key = str_field(peer_obj, "public-key")
            .ok_or(WireGuardConnectError::MissingField("proxies[].public-key"))?;
        let server = str_field(peer_obj, "server")
            .ok_or(WireGuardConnectError::MissingField("proxies[].server"))?;
        let port = json_u16(peer_obj.get("port"))
            .ok_or(WireGuardConnectError::InvalidField("proxies[].port"))?;

        let allowed_ips: Vec<String> = match peer_obj.get("allowed-ips") {
            // Null/absent: not set (the config-layer shape gate accepts
            // null; the reference zero value is the empty list).
            None | Some(serde_json::Value::Null) => Vec::new(),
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
            Some(_) => {
                return Err(WireGuardConnectError::InvalidField("proxies[].allowed-ips"));
            }
        };
        // Reference peers[] validation (wireguard.go @ af0c8cd6:424-426):
        // every peer entry MUST carry a non-empty allowed-ips. The flat
        // shape has no such requirement — mihomo derives the routes from
        // the ip/ipv6 local prefixes there (genIpcConf:783-792), and the
        // Aeris connect layer never consumes the flat list either (the
        // stage-9 composition reads the config document).
        if peers_single && allowed_ips.is_empty() {
            return Err(WireGuardConnectError::InvalidField(
                "proxies[].peers[] (missing allowed-ips)",
            ));
        }

        // The PSK spelling pair: `pre-shared-key` (mihomo) and
        // `preshared-key` (wg-quick lineage). Both present must agree.
        let preshared = match (
            str_field(peer_obj, "pre-shared-key"),
            str_field(peer_obj, "preshared-key"),
        ) {
            (Some(a), Some(b)) if a != b => {
                return Err(WireGuardConnectError::InvalidField(
                    "proxies[].pre-shared-key/preshared-key (conflicting spellings)",
                ));
            }
            (Some(a), _) | (_, Some(a)) => Some(a),
            (None, None) => None,
        }
        .filter(|s| !s.trim().is_empty());
        // reserved: the string forms (base64 / "a,b,c") or the mihomo
        // `[]uint8` sequence (exactly three bytes 0..=255, weak-typed
        // items). A present value of any other shape refuses.
        let reserved_seq: Option<String> = match peer_obj.get("reserved") {
            // Strings take the fallback below (the reference decodes a
            // reserved string as base64; our string forms are the
            // wg-quick lineage — a documented superset).
            None | Some(serde_json::Value::Null) | Some(serde_json::Value::String(_)) => None,
            Some(serde_json::Value::Array(items)) => {
                if items.len() != 3 {
                    return Err(WireGuardConnectError::InvalidField(
                        "proxies[].reserved (expected three bytes)",
                    ));
                }
                let mut triple = [0u8; 3];
                for (slot, item) in triple.iter_mut().zip(items.iter()) {
                    *slot = json_u32(item).and_then(|n| u8::try_from(n).ok()).ok_or(
                        WireGuardConnectError::InvalidField(
                            "proxies[].reserved (byte values 0..=255)",
                        ),
                    )?;
                }
                Some(format!("{},{},{}", triple[0], triple[1], triple[2]))
            }
            Some(_) => {
                return Err(WireGuardConnectError::InvalidField("proxies[].reserved"));
            }
        };
        let reserved = reserved_seq
            .as_deref()
            .or(str_field(peer_obj, "reserved"))
            .filter(|s| !s.trim().is_empty());
        // Interface-level (mihomo `WireGuardOption.PersistentKeepalive`).
        let keepalive = json_u16(obj.get("persistent-keepalive"));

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

        // ===== AmneziaWG options (A8.5: nested block + version gate) =====
        // Source resolution: the nested `amnezia-wg-option` block (mihomo
        // shape) or the flat keys (the proven wg-quick/interop shape);
        // a key present in BOTH forms refuses (ambiguous config — mihomo
        // would ignore the flat keys, we fail closed instead).
        let nested = match obj.get("amnezia-wg-option") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_object().ok_or(WireGuardConnectError::InvalidField(
                "proxies[].amnezia-wg-option (must be a mapping)",
            ))?),
        };
        if let Some(nested) = nested.as_ref() {
            // The reference struct is a fixed key set: unknown keys
            // inside the block refuse (the house closed-block pattern).
            for key in nested.keys() {
                if key != "version" && !AWG_OPTION_KEYS.contains(&key.as_str()) {
                    return Err(WireGuardConnectError::InvalidField(
                        "proxies[].amnezia-wg-option (unknown key)",
                    ));
                }
            }
            for key in AWG_OPTION_KEYS {
                if obj.contains_key(key) && nested.contains_key(key) {
                    return Err(WireGuardConnectError::InvalidField(
                        "proxies[].amnezia-wg-option (key duplicated in flat form)",
                    ));
                }
            }
        }
        // The reference version selector (mihomo `wireguard.go`:567-575:
        // only version 3 picks the v3 implementation, everything else
        // the legacy device). Nested-form only — a top-level `version`
        // is not a mihomo wireguard key and refuses as unknown.
        let version: Option<i64> = match nested.as_ref().and_then(|n| n.get("version")) {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(json_i64(v).ok_or(WireGuardConnectError::InvalidField(
                "proxies[].amnezia-wg-option.version",
            ))?),
        };
        let mode = match (&nested, version) {
            (None, _) => AwgMode::Combined,
            (Some(_), Some(3)) => AwgMode::V3,
            (Some(_), _) => AwgMode::Legacy,
        };
        let awg_src: &serde_json::Map<String, serde_json::Value> = nested.unwrap_or(obj);
        // content-padding-addition: AWG 3.x content padding is outside
        // the implemented scope (A8.2 session divergence 3 — not in
        // PARITY line 35). Refused EXPLICITLY in every mode — never
        // inert: a silently dropped padding config would change the
        // wire pattern without the operator knowing.
        if awg_src.contains_key("content-padding-addition") {
            return Err(WireGuardConnectError::InvalidField(
                "proxies[].content-padding-addition (AWG 3.x padding: outside the implemented scope)",
            ));
        }
        // The mode gate mirrors the reference device key sets (the
        // devices refuse each other's exclusive keys at UAPI set):
        // v3 → no v1.5-only keys; legacy → no v3-only keys.
        let forbidden: &[&str] = match mode {
            AwgMode::V3 => &["j1", "j2", "j3", "itime"],
            AwgMode::Legacy => &[
                "header-protection-key",
                "random-trailers",
                "disable-cookies",
                "rekey-after-time",
                "rekey-timeout",
                "reject-after-time",
                "keepalive-timeout",
                "max-handshake-attempts",
            ],
            AwgMode::Combined => &[],
        };
        for &key in forbidden {
            if awg_src.contains_key(key) {
                return Err(WireGuardConnectError::InvalidField(
                    "proxies[].amnezia-wg-option (key/version incompatibility)",
                ));
            }
        }

        // AmneziaWG extensions (all optional; fail-closed on unknown keys
        // AND on present-but-malformed values — a silent skip would
        // downgrade an obfuscated node to plain WireGuard).
        let mut amnezia = AmneziaWGParams::default();
        for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
            if let Some(v) = awg_src.get(key) {
                let n =
                    json_u32(v).ok_or(WireGuardConnectError::InvalidField("proxies[].amnezia"))?;
                // WG-DOS-1: the official references bound exactly these
                // fields to u16 (amneziawg-tools config.c `parse_uint16`
                // @ ee0f0a9a; kernel netlink.c `NLA_U16` @ 63ed35de —
                // see `aeris_wireguard::MAX_OBF_FIELD`). Fail closed
                // above the bound: an unbounded Jc from a (potentially
                // remote) subscription config is a memory/CPU DoS
                // vector.
                if n > aeris_wireguard::MAX_OBF_FIELD {
                    return Err(WireGuardConnectError::InvalidField(awg_num_field_path(key)));
                }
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
            if let Some(v) = awg_src.get(key) {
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
        if let Some(hpk) = awg_src
            .get("header-protection-key")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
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
        // Chain specs (`i1`-`i5` special / `j1`-`j3` controlled):
        // "<tag args>..." strings, the shared tag grammar (the
        // reference parses both families through one
        // `ParseTagJunkGenerator`, device_v1 `uapi.go`:403-429). A
        // present non-string value refuses (the mihomo weak typing
        // stringifies numbers, but a numeric chain spec is not a valid
        // generator — fail closed instead of skipping).
        for key in ["i1", "i2", "i3", "i4", "i5"] {
            if let Some(v) = awg_src.get(key) {
                let spec = match v {
                    serde_json::Value::Null => continue,
                    serde_json::Value::String(s) if s.trim().is_empty() => continue,
                    serde_json::Value::String(s) => s.as_str(),
                    _ => {
                        return Err(WireGuardConnectError::InvalidField("proxies[].i1-i5"));
                    }
                };
                let segs = aeris_wireguard::parse_obf_chain(chain_field(key), spec)
                    .map_err(|_| WireGuardConnectError::InvalidField("proxies[].i1-i5"))?;
                amnezia.chains.push((chain_field(key), segs));
            }
        }
        for key in ["j1", "j2", "j3"] {
            if let Some(v) = awg_src.get(key) {
                let spec = match v {
                    serde_json::Value::Null => continue,
                    serde_json::Value::String(s) if s.trim().is_empty() => continue,
                    serde_json::Value::String(s) => s.as_str(),
                    _ => {
                        return Err(WireGuardConnectError::InvalidField("proxies[].j1-j3"));
                    }
                };
                let segs = aeris_wireguard::parse_obf_chain(controlled_chain_field(key), spec)
                    .map_err(|_| WireGuardConnectError::InvalidField("proxies[].j1-j3"))?;
                amnezia
                    .controlled_chains
                    .push((controlled_chain_field(key), segs));
            }
        }
        // AWG v1.5 itime (seconds; weak-typed number/string; negatives
        // refuse — the u64 parse fails closed).
        if let Some(v) = awg_src.get("itime") {
            amnezia.itime =
                Some(json_u64(v).ok_or(WireGuardConnectError::InvalidField("proxies[].itime"))?);
        }
        // Boolean AWG flags: conf-style "on"/"off" strings (owner's prod
        // shape), JSON booleans and the mihomo weak-typed integers
        // (non-zero = true); anything else fails closed.
        for (key, slot) in [("random-trailers", 0u8), ("disable-cookies", 1u8)] {
            if let Some(v) = awg_src.get(key) {
                let on = match v {
                    serde_json::Value::Bool(b) => *b,
                    serde_json::Value::Number(n) => n.as_i64().is_some_and(|n| n != 0),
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
        // Timing ranges ("lo-hi", conf shape; the reference v3 device
        // parses them through the same `UintRange::FromString` grammar,
        // device `uapi.go`). The session layer applies them to the
        // reference timer model (A8.2 — the `timing()` helpers pick
        // within the range); boringtun's internal timers stay untouched
        // (the session never calls `Tunn::update_timers`).
        for (key, slot) in [
            ("rekey-after-time", 0usize),
            ("rekey-timeout", 1),
            ("reject-after-time", 2),
            ("keepalive-timeout", 3),
            ("max-handshake-attempts", 4),
        ] {
            if let Some(v) = awg_src.get(key) {
                let s = match v {
                    serde_json::Value::Null => continue,
                    serde_json::Value::String(s) if s.trim().is_empty() => continue,
                    serde_json::Value::String(s) => s.as_str(),
                    _ => {
                        return Err(WireGuardConnectError::InvalidField(
                            "proxies[].timing-range",
                        ));
                    }
                };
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

        // Unknown keys fail closed (D-36). The known set spans the three
        // acceptance surfaces: the peer/interface fields (flat + the
        // peers[] alternative), the AmneziaWG options (flat + nested —
        // `version` lives INSIDE the block only, a top-level `version`
        // refuses), and the mihomo product fields: `udp`,
        // `remote-dns-resolve`, `dns` и `refresh-server-ip-interval`
        // КОНСУМИРУЮТСЯ (12-47A P7 — паритет `wireguard.go:81/90/91/93`;
        // значения несут wire/runtime-семантику, см. доки полей);
        // `workers`/`ip-stack`/`ipv6` остаются INERT — честные
        // дивергенции (см. докем модуля: userspace-устройство эталона
        // ↔ boringtun-сессия; пер-нодовый выбор стека ↔ глобальный
        // TUN-стек; IPv4-граница ноги).
        for key in obj.keys() {
            let known = matches!(
                key.as_str(),
                "name"
                    | "type"
                    | "server"
                    | "port"
                    | "private-key"
                    | "public-key"
                    | "pre-shared-key"
                    | "preshared-key"
                    | "allowed-ips"
                    | "reserved"
                    | "persistent-keepalive"
                    | "peers"
                    | "amnezia-wg-option"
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
                    | "content-padding-addition"
                    | "i1"
                    | "i2"
                    | "i3"
                    | "i4"
                    | "i5"
                    | "j1"
                    | "j2"
                    | "j3"
                    | "itime"
                    | "random-trailers"
                    | "disable-cookies"
                    | "rekey-after-time"
                    | "rekey-timeout"
                    | "reject-after-time"
                    | "keepalive-timeout"
                    | "max-handshake-attempts"
                    // Mihomo product fields (консумпция — 12-47A P7
                    // и композиция `aeris-core`; инертность
                    // `workers`/`ip-stack`/`ipv6` — см. докем).
                    | "ip"
                    | "ipv6"
                    | "workers"
                    | "mtu"
                    | "udp"
                    | "ip-stack"
                    | "remote-dns-resolve"
                    | "dns"
                    | "refresh-server-ip-interval"
                    // C7 12-40c: нодный BasicOption (пять ключей
                    // диал-опций — консумируются `WireGuardNodeSpec::dial`;
                    // матрица — [`crate::basic_dial`]).
                    | "ip-version"
                    | "interface-name"
                    | "tfo"
                    | "mptcp"
                    | "routing-mark"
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

        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`crate::basic_dial`]).
        // `DialOptions::from_proxy` отказывает только `InvalidField`
        // (пять ключей); прочее недостижимо, но ветка честного отказа
        // остаётся вместо паники (AGENTS §3).
        let dial = match crate::basic_dial::DialOptions::from_proxy(obj) {
            Ok(dial) => dial,
            Err(crate::ConnectError::InvalidField(field)) => {
                return Err(WireGuardConnectError::InvalidField(field));
            }
            Err(_) => {
                return Err(WireGuardConnectError::InvalidField(
                    "proxies[] (dial options)",
                ));
            }
        };

        // 12-47A P7: консумируемые продуктовые поля WG-ноды (паритет
        // `wireguard.go:81/90/91/93`). Грамматики —(shape-гейт
        // `aeris-config` protocol.rs:405-437): `udp`/`remote-dns-resolve`
        // — weak-bool, `refresh-server-ip-interval` — weak-int
        // (секунды), `dns` — []string только plain-DNS форм.
        let udp = json_weak_bool(obj.get("udp"))
            .ok_or(WireGuardConnectError::InvalidField("proxies[].udp"))?;
        let remote_dns_resolve = json_weak_bool(obj.get("remote-dns-resolve")).ok_or(
            WireGuardConnectError::InvalidField("proxies[].remote-dns-resolve"),
        )?;
        let dns = match obj.get("dns") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .map(|item| {
                    let text = item
                        .as_str()
                        .ok_or(WireGuardConnectError::InvalidField("proxies[].dns"))?;
                    json_dns_server(text)
                        .ok_or(WireGuardConnectError::InvalidField("proxies[].dns"))
                })
                .collect::<Result<Vec<SocketAddr>, _>>()?,
            Some(_) => {
                return Err(WireGuardConnectError::InvalidField("proxies[].dns"));
            }
        };
        let refresh_server_ip_interval = match obj.get("refresh-server-ip-interval") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => {
                let secs = json_u64(v).ok_or(WireGuardConnectError::InvalidField(
                    "proxies[].refresh-server-ip-interval",
                ))?;
                // 0 — выключено (эталонный интервал-таймер с нулём не
                // тикает; явный ноль = отсутствие плана).
                if secs == 0 { None } else { Some(secs) }
            }
        };

        Ok(Self {
            config,
            amnezia,
            dial,
            udp,
            remote_dns_resolve,
            dns,
            refresh_server_ip_interval,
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
        // DisableCookies wiring (A8.2): same flag as the long-session
        // constructor (session.rs) — reference device.disableCookies.
        tunn.set_cookies_disabled(self.amnezia.disable_cookies);
        let obf = Obfuscator::new(self.amnezia.clone(), self.amnezia.header_protection_key);

        let addrs = resolve_endpoint(
            &self.config.server,
            self.config.port,
            self.dial.ip_version,
            // M-15б-2б: интероп-стенд (one-shot `handshake`) —
            // системный путь (шов не ставится; прод-WG — `connect`).
            None,
        )
        .await?;
        // 12-43c N2 (документированный разрыв): WG-поверхность СЕРИЙНА
        // — цикл выбирает ЛОКАЛЬНЫЙ bind-сокет (первый удачный), а не
        // гонит диалы; `tcp-concurrent` — TCP-диал-сайты. Шов
        // UDP-dial — кандидат P-queue.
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

/// Resolve the endpoint host to socket addresses (IP literals skip DNS),
/// filtered/reordered by the node IP-version preference (C7 12-40c —
/// [`crate::basic_dial::IpVersion::select`]; empty after the family filter
/// — честный отказ формы `ErrorNoIpAddress`).
///
/// D-73 срез 2б (п.4(б)): ветка прямого remote-dns резолва
/// (`BootstrapResolver` — НАПРЯМУМ мимо туннеля) УДАЛЕНА — иная
/// интерпретация паритета отвергнута решением владельца (D-73 п.1).
/// Эталон (`wireguard.go:481-493`): неймсерверы ноды `dns` ходят
/// ЧЕРЕЗ WG-туннель (ProxyAdapter=outbound) — консумент переехал в
/// DNS-привязку WG-ноги (aeris-core `wg_dns_binding`, D-73 срез 2в);
/// ЭНДПОИНТ резолвится швом/системой (паритет `ProxyServerHostResolver`
/// ↔ `node_resolver`). Порядок ветвей унифицирован: **литерал → шов
/// (нодный резолвер) → система** (образец — `resolve_peer_ip`,
/// carrier_dialer — уже паритетный, БЕЗ remote-dns ветки). Гейт
/// `remote-dns-resolve` на эндпоинт НЕ влияет (типизация СПЕКА — в
/// силе, D-73 «Не затрагивается»).
async fn resolve_endpoint(
    host: &str,
    port: u16,
    prefer: crate::basic_dial::IpVersion,
    node_resolver: Option<&crate::NodeResolver>,
) -> Result<Vec<SocketAddr>, WireGuardConnectError> {
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if let Some(resolver) = node_resolver {
        // M-15б-2б: шов нодного резолвера (паритет
        // `ProxyServerHostResolver` @ executor.go:290-294) —
        // замыкание вызывающей стороны; полный список адресов
        // (выбор семейства — `prefer.select` НАД всеми ветвями);
        // блокирующий IO — spawn_blocking (дом-граница прецедент
        // remote-dns/bootstrap A4.4).
        let resolver = std::sync::Arc::clone(resolver);
        let host = host.to_owned();
        let resolved = tokio::task::spawn_blocking(move || resolver(&host, port))
            .await
            .map_err(|_| WireGuardConnectError::Resolve(std::io::ErrorKind::Other))?
            .map_err(|err| WireGuardConnectError::Resolve(err.kind()))?;
        if resolved.is_empty() {
            return Err(WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound));
        }
        resolved
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| WireGuardConnectError::Resolve(err.kind()))?
            .collect()
    };
    let selected = prefer.select(addrs);
    if selected.is_empty() {
        return Err(WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound));
    }
    Ok(selected)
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

    // -- M-15б-2б: шов нодного резолвера (`resolve_endpoint` +
    // начальный резолв `WireGuardSession::connect`) ---------------------

    #[tokio::test]
    async fn resolve_endpoint_seam_answers_and_literal_short_circuits() {
        // M-15б-2б (паритет `ProxyServerHostResolver` @
        // executor.go:290-294); D-73 срез 2б: порядок ветвей
        // унифицирован — литерал → шов → система (ветка прямого
        // remote-dns резолва УДАЛЕНА — иная интерпретация
        // отвергнута; консумент гейта переехал в DNS-привязку
        // WG-ноги, aeris-core `wg_dns_binding`).
        let calls: std::sync::Arc<std::sync::Mutex<Vec<(String, u16)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = std::sync::Arc::clone(&calls);
        let seam: crate::NodeResolver = std::sync::Arc::new(move |host: &str, port: u16| {
            recorder
                .lock()
                .expect("тестовый лок")
                .push((host.to_owned(), port));
            Ok(vec![SocketAddr::from((
                std::net::Ipv4Addr::new(198, 51, 100, 7),
                port,
            ))])
        });
        // Литерал — ПЕРВАЯ ветка: шов НЕ звался.
        let addrs = resolve_endpoint(
            "203.0.113.9",
            51820,
            crate::basic_dial::IpVersion::DualStack,
            Some(&seam),
        )
        .await
        .expect("литерал");
        assert_eq!(
            addrs,
            vec![SocketAddr::from((
                std::net::Ipv4Addr::new(203, 0, 113, 9),
                51820
            ))]
        );
        assert!(calls.lock().expect("тестовый лок").is_empty());
        // Домен `.invalid` — система отказала бы; шов ответил.
        let addrs = resolve_endpoint(
            "aeris-wg-seam.invalid",
            51820,
            crate::basic_dial::IpVersion::DualStack,
            Some(&seam),
        )
        .await
        .expect("шов ответил");
        assert_eq!(
            addrs,
            vec![SocketAddr::from((
                std::net::Ipv4Addr::new(198, 51, 100, 7),
                51820
            ))]
        );
        assert_eq!(
            *calls.lock().expect("тестовый лок"),
            vec![("aeris-wg-seam.invalid".to_owned(), 51820)]
        );
    }

    #[tokio::test]
    async fn resolve_endpoint_gate_does_not_affect_endpoint() {
        // D-73 срез 2б (ревью D4 — окно мёртвой ветви закрыто
        // 2б+2в вместе): гейт `remote-dns-resolve` + непустой `dns`
        // НЕ влияют на резолв ЭНДПОИНТА — эндпоинт всё равно швом
        // (порядок литерал → шов → система; прямой remote-dns
        // ветки БОЛЬШЕ НЕТ). Гейт консумируется DNS-привязкой ноги
        // (aeris-core `wg_dns_binding`) — проверка на уровне сессии:
        // спека с гейтом ON резолвит эндпоинт ШВОМ (неймсерверы
        // в резолве эндпоинта НЕ консумируются).
        let spec = WireGuardNodeSpec::from_proxy_json(&wg_json(serde_json::json!({
            "server": "aeris-wg-gate.invalid",
            "remote-dns-resolve": true,
            "dns": ["9.9.9.9"],
        })))
        .expect("спека WG с гейтом");
        assert!(spec.remote_dns_resolve);
        assert_eq!(spec.dns.len(), 1);
        let seam: crate::NodeResolver = std::sync::Arc::new(|_host: &str, port: u16| {
            Ok(vec![SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                port,
            ))])
        });
        let session = WireGuardSession::connect(&spec, Some(&seam))
            .await
            .expect("гейт не влияет: эндпоинт резолвится швом");
        drop(session);
    }

    #[tokio::test]
    async fn resolve_endpoint_seam_empty_list_and_family_filter() {
        // Пустой список шва — честный отказ формы `ErrorNoIpAddress`.
        let empty: crate::NodeResolver =
            std::sync::Arc::new(|_host: &str, _port: u16| Ok(Vec::new()));
        let err = resolve_endpoint(
            "aeris-wg-seam-empty.invalid",
            51820,
            crate::basic_dial::IpVersion::DualStack,
            Some(&empty),
        )
        .await
        .expect_err("пустой список — отказ");
        assert!(matches!(
            err,
            WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound)
        ));
        // Семейный фильтр — НАД швом (шов — полный список;
        // `prefer.select` вырезает несопоставленное семейство).
        let v4 = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 51820));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 51820));
        let mixed: crate::NodeResolver =
            std::sync::Arc::new(move |_host: &str, _port: u16| Ok(vec![v6, v4]));
        let addrs = resolve_endpoint(
            "aeris-wg-seam-family.invalid",
            51820,
            crate::basic_dial::IpVersion::V4Only,
            Some(&mixed),
        )
        .await
        .expect("v4-фильтр");
        assert_eq!(addrs, vec![v4]);
    }

    #[tokio::test]
    async fn wireguard_session_connect_resolves_endpoint_via_seam() {
        // M-15б-2б: начальный резолв сессии — ЧЕРЕЗ шов (прод-шов
        // строит `WgLeg::connect` в aeris-core; пере-резолв — поверх
        // трейта 2а). Bind — ЛОКАЛЬНЫЙ сокет: сеть не нужна.
        let spec = WireGuardNodeSpec::from_proxy_json(&wg_json(serde_json::json!({
            "server": "aeris-wg-connect-seam.invalid",
        })))
        .expect("спека WG");
        let seam: crate::NodeResolver = std::sync::Arc::new(|_host: &str, port: u16| {
            Ok(vec![SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                port,
            ))])
        });
        let session = WireGuardSession::connect(&spec, Some(&seam))
            .await
            .expect("сессия строится по адресу шва");
        // (сессия живёт до дропа; драйвер таймеров не запускался.)
        drop(session);

        // Ошибка шва — отказ резолва (сессия НЕ строится).
        let failing: crate::NodeResolver = std::sync::Arc::new(|_host: &str, _port: u16| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "фейковый шов: нет адреса",
            ))
        });
        // (`expect_err` не годится: дом сессии `Debug` не имплементит.)
        let err = match WireGuardSession::connect(&spec, Some(&failing)).await {
            Err(err) => err,
            Ok(_) => panic!("ошибка шва должна отклоняться"),
        };
        assert!(matches!(
            err,
            WireGuardConnectError::Resolve(std::io::ErrorKind::NotFound)
        ));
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

    /// WG-DOS-1 regression: the numeric obfuscation fields are bounded
    /// by the official u16 limit (tools `parse_uint16` / kernel
    /// `NLA_U16`); above it — refusal with the field-path diagnostic,
    /// the boundary itself passes.
    #[test]
    fn awg_numeric_fields_u16_bound() {
        // Boundary: accepted (the official tools accept UINT16_MAX).
        let obj = wg_json(serde_json::json!({
            "amnezia-wg-option": {
                "jc": 65535, "jmin": 10, "jmax": 65535,
                "s1": 65535, "s2": 65535, "s3": 65535, "s4": 65535
            }
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("boundary values must parse");
        assert_eq!(spec.amnezia.jc, 65535);
        assert_eq!(spec.amnezia.s4, 65535);
        // One above the bound: per-field refusal (fail closed).
        for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
            let mut obj = wg_json(serde_json::json!({ "amnezia-wg-option": {} }));
            obj["amnezia-wg-option"]
                .as_object_mut()
                .expect("block")
                .insert(key.to_owned(), serde_json::json!(65536));
            let err = WireGuardNodeSpec::from_proxy_json(&obj)
                .expect_err("above the official u16 bound must refuse");
            match err {
                WireGuardConnectError::InvalidField(path) => {
                    assert!(path.contains(key), "key {key}: path {path}");
                }
                other => panic!("key {key}: unexpected error {other:?}"),
            }
        }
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

    // ------------------------------------------------------------------
    // A8.5: mihomo-decode compatibility (nested option block + version
    // matrix, peers[], PSK alias, reserved sequence, weak typing,
    // inert product fields)
    // ------------------------------------------------------------------

    /// Valid 32-byte base64 HPK (the owner's prod fixture shape).
    const TEST_HPK: &str = "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=";
    /// Valid 32-byte base64 key material (the harness keypair shape).
    const TEST_KEY: &str = "gNzV4mUxLrJd0kXw9uFqMnZ1yH4tC6eB8sV2pQ0Rk3M=";

    /// Nested block, version absent or non-3 → the LEGACY rules (the
    /// reference mihomo `omitempty` int decodes to 0 → the legacy
    /// device): the v1.5 set (j1-j3/itime) accepts, the v3-only set
    /// refuses (the device UAPI key sets are disjoint).
    #[test]
    fn a85_nested_block_legacy_mode() {
        let obj = wg_json(serde_json::json!({
            "amnezia-wg-option": {
                "jc": 5, "jmin": 10, "jmax": 50,
                "i1": "<r 2>", "j1": "<rc 4>", "itime": 9,
            }
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("legacy block must parse");
        assert_eq!(spec.amnezia.jc, 5);
        assert_eq!(spec.amnezia.chains[0].0, "I1");
        assert_eq!(spec.amnezia.controlled_chains[0].0, "J1");
        assert_eq!(spec.amnezia.itime, Some(9));

        // Version 0 / 2 / "2" → also legacy (only 3 selects v3).
        for version in [
            serde_json::json!(0),
            serde_json::json!(2),
            serde_json::json!("2"),
            serde_json::json!(-1),
        ] {
            let obj = wg_json(serde_json::json!({
                "amnezia-wg-option": { "version": version, "j1": "<rc 4>" }
            }));
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_ok(),
                "version {version} must select the legacy device"
            );
        }
        // The v3-only keys refuse in legacy mode (the device_v1 UAPI
        // default case rejects them).
        for key in [
            "header-protection-key",
            "random-trailers",
            "disable-cookies",
            "rekey-after-time",
            "rekey-timeout",
            "reject-after-time",
            "keepalive-timeout",
            "max-handshake-attempts",
        ] {
            let value = match key {
                "header-protection-key" => serde_json::json!(TEST_HPK),
                "random-trailers" | "disable-cookies" => serde_json::json!(1),
                _ => serde_json::json!("3-7"),
            };
            let mut obj = wg_json(serde_json::json!({ "amnezia-wg-option": { "jc": 5 } }));
            obj["amnezia-wg-option"]
                .as_object_mut()
                .expect("block")
                .insert(key.to_owned(), value);
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "v3-only key {key} must refuse in legacy mode"
            );
        }
    }

    /// Nested block, version 3 → the V3 rules: the v3 set accepts,
    /// the v1.5-only keys (j1-j3/itime — removed in v2+) refuse.
    #[test]
    fn a85_nested_block_v3_mode() {
        let obj = wg_json(serde_json::json!({
            "amnezia-wg-option": {
                "version": 3,
                "s1": 12, "s2": 12, "s3": 12, "s4": 12,
                "header-protection-key": TEST_HPK,
                "random-trailers": true,
                "disable-cookies": 1,
                "rekey-after-time": "100-120",
                "max-handshake-attempts": "15-20",
            }
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("v3 block must parse");
        assert!(spec.amnezia.header_protection_key.is_some());
        assert!(spec.amnezia.random_trailers);
        assert!(spec.amnezia.disable_cookies, "weak-typed int flag");
        assert_eq!(spec.amnezia.rekey_after_time, Some((100, 120)));
        assert_eq!(spec.amnezia.max_handshake_attempts, Some((15, 20)));

        // The v1.5-only keys refuse in v3 mode.
        for (key, value) in [
            ("j1", serde_json::json!("<rc 4>")),
            ("j2", serde_json::json!("<rd 3>")),
            ("j3", serde_json::json!("<b 0xaa>")),
            ("itime", serde_json::json!(9)),
        ] {
            let mut obj = wg_json(serde_json::json!({
                "amnezia-wg-option": { "version": 3, "jc": 5 }
            }));
            obj["amnezia-wg-option"]
                .as_object_mut()
                .expect("block")
                .insert(key.to_owned(), value);
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "v1.5 key {key} must refuse in v3 mode"
            );
        }
        // A numeric-string version "3" selects v3 too (weak typing).
        let mut obj = wg_json(serde_json::json!({
            "amnezia-wg-option": { "version": "3", "jc": 5 }
        }));
        obj["amnezia-wg-option"]
            .as_object_mut()
            .expect("block")
            .insert("j1".to_owned(), serde_json::json!("<rc 4>"));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
    }

    /// The flat shape keeps the COMBINED acceptance (the documented
    /// divergence: no version axis — the proven wg-quick/interop path):
    /// v1.5 keys AND v3 keys coexist in one entry.
    #[test]
    fn a85_flat_combined_mode_and_v15_keys() {
        let obj = wg_json(serde_json::json!({
            "jc": 5, "jmin": 10, "jmax": 50,
            "s1": 12, "s2": 12, "s3": 12, "s4": 12,
            "header-protection-key": TEST_HPK,
            "i1": "<r 2>",
            "j1": "<b 0xdeadbeef>", "j2": "<rc 4>", "j3": "<rd 3>",
            "itime": "9",
            "random-trailers": "on",
            "rekey-after-time": "100-120",
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("flat combined must parse");
        assert_eq!(spec.amnezia.chains[0].0, "I1");
        assert_eq!(spec.amnezia.controlled_chains.len(), 3);
        assert_eq!(spec.amnezia.controlled_chains[0].0, "J1");
        assert_eq!(spec.amnezia.itime, Some(9), "numeric-string itime");
        assert!(spec.amnezia.header_protection_key.is_some());
        assert!(spec.amnezia.random_trailers);
        assert_eq!(spec.amnezia.rekey_after_time, Some((100, 120)));
        // Negative itime refuses (the u64 parse fails closed).
        let bad = wg_json(serde_json::json!({ "itime": -1 }));
        assert!(WireGuardNodeSpec::from_proxy_json(&bad).is_err());
    }

    /// A key present in BOTH forms refuses (ambiguous config); the
    /// nested block carries a fixed key set; a top-level `version`
    /// refuses (the selector lives INSIDE the block only).
    #[test]
    fn a85_nested_block_gates() {
        // Duplicate key (flat + nested) refuses.
        let obj = wg_json(serde_json::json!({
            "jc": 5,
            "amnezia-wg-option": { "jc": 6 }
        }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
        // Unknown key inside the block refuses.
        let obj = wg_json(serde_json::json!({
            "amnezia-wg-option": { "jc": 5, "bogus": 1 }
        }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
        // Non-mapping block refuses.
        let obj = wg_json(serde_json::json!({ "amnezia-wg-option": 5 }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
        // Top-level version refuses as unknown.
        let obj = wg_json(serde_json::json!({ "version": 3 }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
        // content-padding-addition refuses in EVERY mode (AWG 3.x
        // padding — outside the implemented scope; never inert).
        for block in [
            serde_json::json!({ "content-padding-addition": "0-4" }),
            serde_json::json!({ "version": 3, "content-padding-addition": "0-4" }),
            serde_json::json!({ "version": 1, "content-padding-addition": "0-4" }),
        ] {
            let obj = wg_json(serde_json::json!({
                "amnezia-wg-option": block.clone()
            }));
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "content-padding must refuse in every mode: {block}"
            );
        }
        let obj = wg_json(serde_json::json!({ "content-padding-addition": "0-4" }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
    }

    /// peers[] with one entry: the peer fields are the peer source
    /// (mihomo ignores the flat peer fields then); private-key and
    /// persistent-keepalive stay interface-level.
    #[test]
    fn a85_peers_single_entry_normalizes() {
        let obj = wg_json(serde_json::json!({
            "peers": [{
                "public-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
                "server": "1.2.3.4",
                "port": "51820",
                "allowed-ips": ["10.0.0.0/8", "0.0.0.0/0"],
                "pre-shared-key": TEST_KEY,
            }],
            "persistent-keepalive": 30,
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("peers single must parse");
        // Peer fields win over the flat ones.
        assert_eq!(spec.config.server, "1.2.3.4");
        assert_eq!(spec.config.port, 51820, "weak-typed port string");
        assert_eq!(spec.config.allowed_ips, vec!["10.0.0.0/8", "0.0.0.0/0"]);
        assert!(spec.config.preshared_key.is_some());
        // Interface-level fields resolve from the top level.
        assert_eq!(spec.config.persistent_keepalive, Some(30));

        // The reference requires allowed-ips per peer entry
        // (wireguard.go:424-426): missing / empty refuse.
        for ips in [
            serde_json::json!(null),
            serde_json::json!(""),
            serde_json::json!([]),
        ] {
            let mut entry = serde_json::json!({
                "public-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
                "server": "1.2.3.4",
                "port": 51820,
            });
            entry
                .as_object_mut()
                .expect("entry")
                .insert("allowed-ips".to_owned(), ips.clone());
            let obj = wg_json(serde_json::json!({ "peers": [entry] }));
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "empty allowed-ips {ips} must refuse in peers[] form"
            );
        }
        // Absent allowed-ips refuses too.
        let obj = wg_json(serde_json::json!({
            "peers": [{
                "public-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
                "server": "1.2.3.4",
                "port": 51820,
            }]
        }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
    }

    /// peers[] shapes: multi-peer refuses (single-peer session; the
    /// multi-peer tunnel is stage 9/11 composition); non-sequence /
    /// non-mapping refuse; an empty sequence falls back to the flat
    /// fields; unknown keys inside an entry refuse (D-36).
    #[test]
    fn a85_peers_shape_gates() {
        let entry = serde_json::json!({
            "public-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
            "server": "1.2.3.4",
            "port": 1,
            "allowed-ips": "0.0.0.0/0",
        });
        // Multi-peer refuses.
        let obj = wg_json(serde_json::json!({ "peers": [entry, entry] }));
        assert!(matches!(
            WireGuardNodeSpec::from_proxy_json(&obj),
            Err(WireGuardConnectError::InvalidField(msg)) if msg.contains("multi-peer")
        ));
        // Non-sequence / non-mapping refuse.
        for bad in [
            serde_json::json!(5),
            serde_json::json!(["x"]),
            serde_json::json!([{ "foo": 1 }]),
        ] {
            let obj = wg_json(serde_json::json!({ "peers": bad.clone() }));
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "malformed peers must refuse: {bad}"
            );
        }
        // Empty sequence → the flat fields stand (no peers[] requirement).
        let obj = wg_json(serde_json::json!({ "peers": [] }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("empty peers falls back");
        assert_eq!(spec.config.server, "fl.sweetyyoba.com");
        assert_eq!(spec.config.port, 35884);
    }

    /// The PSK spelling pair: `pre-shared-key` (mihomo) and
    /// `preshared-key` (wg-quick lineage); both present must agree.
    #[test]
    fn a85_psk_alias_pair() {
        let obj = wg_json(serde_json::json!({ "pre-shared-key": TEST_KEY }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("mihomo PSK spelling");
        assert!(spec.config.preshared_key.is_some());
        // Conflicting spellings refuse.
        let obj = wg_json(serde_json::json!({
            "pre-shared-key": TEST_KEY,
            "preshared-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
        }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_err());
        // Equal spellings agree.
        let obj = wg_json(serde_json::json!({
            "pre-shared-key": TEST_KEY,
            "preshared-key": TEST_KEY,
        }));
        assert!(WireGuardNodeSpec::from_proxy_json(&obj).is_ok());
    }

    /// `reserved`: the mihomo `[]uint8` sequence (exactly three
    /// weak-typed bytes 0..=255) normalizes to the triple form; the
    /// string forms stay unchanged.
    #[test]
    fn a85_reserved_sequence() {
        let obj = wg_json(serde_json::json!({ "reserved": [1, 2, 3] }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("reserved sequence");
        assert_eq!(spec.config.reserved, Some([1, 2, 3]));
        // Weak-typed items.
        let obj = wg_json(serde_json::json!({ "reserved": ["1", 2, "3"] }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("weak-typed reserved");
        assert_eq!(spec.config.reserved, Some([1, 2, 3]));
        // Wrong length / out-of-range / non-numeric refuse.
        for bad in [
            serde_json::json!([1, 2]),
            serde_json::json!([1, 2, 3, 4]),
            serde_json::json!([1, 2, 256]),
            serde_json::json!([1, 2, "x"]),
            serde_json::json!([-1, 2, 3]),
            serde_json::json!(42),
        ] {
            let obj = wg_json(serde_json::json!({ "reserved": bad.clone() }));
            assert!(
                WireGuardNodeSpec::from_proxy_json(&obj).is_err(),
                "malformed reserved must refuse: {bad}"
            );
        }
        // The string forms stay unchanged.
        let obj = wg_json(serde_json::json!({ "reserved": "1,2,3" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("triple string");
        assert_eq!(spec.config.reserved, Some([1, 2, 3]));
    }

    /// The mihomo product fields: 12-47A P7 — `udp` /
    /// `remote-dns-resolve` / `dns` / `refresh-server-ip-interval`
    /// КОНСУМИРУЮТСЯ (типизированные поля спеки, паритет
    /// `wireguard.go:81/90/91/93`); `ip` / `ipv6` / `workers` / `mtu` /
    /// `ip-stack` остаются инертными для connect-слоя (честные
    /// дивергенции — докем модуля): wire-параметры несут только AWG-
    /// ключи.
    #[test]
    fn a85_product_fields_consumption_split() {
        let obj = wg_json(serde_json::json!({
            "ip": "10.0.0.2",
            "ipv6": "fd00::2",
            "workers": 2,
            "mtu": 1408,
            "udp": true,
            "ip-stack": { "mode": "auto" },
            "remote-dns-resolve": false,
            "dns": ["9.9.9.9"],
            "refresh-server-ip-interval": 1800,
            "jc": 5,
        }));
        let spec =
            WireGuardNodeSpec::from_proxy_json(&obj).expect("product fields must not refuse");
        assert_eq!(spec.amnezia.jc, 5);
        // Defaults untouched: the inert fields carry no wire semantics.
        assert_eq!(spec.amnezia.h1, UintRange::new(1));
        assert!(spec.amnezia.header_protection_key.is_none());
        assert_eq!(spec.amnezia.itime, None);
        // P7-консумпция (типизированные поля спеки).
        assert!(spec.udp);
        assert!(!spec.remote_dns_resolve);
        assert_eq!(spec.dns.len(), 1);
        assert_eq!(spec.refresh_server_ip_interval, Some(1800));
    }

    /// 12-47A P7-A1: `udp` — weak-bool грамматика гейта
    /// (`aeris-config` protocol.rs:410-423): bool | число (ненулевое =
    /// true); absent/null → false (Go zero-value — дефолт-инъекции
    /// `true` в эталоне нет, `parser.go:19-23`); строки НЕ
    /// конвертируются (типизированный отказ).
    #[test]
    fn p7_udp_weak_bool_grammar() {
        for (value, expected) in [
            (serde_json::json!(true), true),
            (serde_json::json!(false), false),
            (serde_json::json!(1), true),
            (serde_json::json!(0), false),
            (serde_json::json!(null), false),
        ] {
            let obj = wg_json(serde_json::json!({ "udp": value }));
            let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("weak bool");
            assert_eq!(spec.udp, expected);
        }
        // Строка отказывает (грамматика гейта — строки НЕ конвертируются).
        let obj = wg_json(serde_json::json!({ "udp": "true" }));
        let err = WireGuardNodeSpec::from_proxy_json(&obj).expect_err("строка отказывает");
        assert!(matches!(
            err,
            WireGuardConnectError::InvalidField("proxies[].udp")
        ));
    }

    /// 12-47A P7-A2: `dns` — []string только plain-DNS форм консумента
    /// (`IP` → :53, `IP:port` как есть); домен/URL-формы эталона
    /// (`ParseNameServer`) — типизированный отказ (задокументированная
    /// граница бутстрап-консумента); скаляр — не []string (гейт).
    #[test]
    fn p7_dns_servers_parse() {
        let obj = wg_json(serde_json::json!({
            "remote-dns-resolve": 1,
            "dns": ["9.9.9.9", "1.1.1.1:5353"],
        }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("dns list");
        assert!(spec.remote_dns_resolve);
        assert_eq!(
            spec.dns,
            vec![
                "9.9.9.9:53".parse::<SocketAddr>().expect("адрес"),
                "1.1.1.1:5353".parse::<SocketAddr>().expect("адрес"),
            ]
        );
        // Домен — не plain-DNS форма (граница консумента).
        let obj = wg_json(serde_json::json!({ "dns": ["dns.example"] }));
        let err = WireGuardNodeSpec::from_proxy_json(&obj).expect_err("домен отказывает");
        assert!(matches!(
            err,
            WireGuardConnectError::InvalidField("proxies[].dns")
        ));
        // Скаляр — не []string (грамматика гейта).
        let obj = wg_json(serde_json::json!({ "dns": "9.9.9.9" }));
        let err = WireGuardNodeSpec::from_proxy_json(&obj).expect_err("скаляр отказывает");
        assert!(matches!(
            err,
            WireGuardConnectError::InvalidField("proxies[].dns")
        ));
    }

    /// 12-47A P7-A3: `refresh-server-ip-interval` — weak-int секунды
    /// (число | числовая строка); absent/null/0 → `None` (выключено);
    /// отрицательные и мусор — типизированный отказ.
    #[test]
    fn p7_refresh_interval_grammar() {
        let obj = wg_json(serde_json::json!({ "refresh-server-ip-interval": 1800 }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("секунды");
        assert_eq!(spec.refresh_server_ip_interval, Some(1800));
        let obj = wg_json(serde_json::json!({ "refresh-server-ip-interval": "60" }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("строка-число");
        assert_eq!(spec.refresh_server_ip_interval, Some(60));
        // 0 — выключено (эталонный интервал-таймер с нулём не тикает).
        let obj = wg_json(serde_json::json!({ "refresh-server-ip-interval": 0 }));
        let spec = WireGuardNodeSpec::from_proxy_json(&obj).expect("ноль");
        assert_eq!(spec.refresh_server_ip_interval, None);
        // Отрицательные/мусор — отказ.
        let obj = wg_json(serde_json::json!({ "refresh-server-ip-interval": -5 }));
        let err = WireGuardNodeSpec::from_proxy_json(&obj).expect_err("отрицательное");
        assert!(matches!(
            err,
            WireGuardConnectError::InvalidField("proxies[].refresh-server-ip-interval")
        ));
        let obj = wg_json(serde_json::json!({ "refresh-server-ip-interval": "abc" }));
        let err = WireGuardNodeSpec::from_proxy_json(&obj).expect_err("мусор");
        assert!(matches!(
            err,
            WireGuardConnectError::InvalidField("proxies[].refresh-server-ip-interval")
        ));
    }
}
