//! Structural schema for protocol fields inside `proxies[]` entries.
//!
//! Client YAML shape reference: Mihomo v1.19.35 (`af0c8cd6`) —
//! `adapter/outbound/vless.go` (`VlessOption`, `XHTTPOptions`,
//! `XHTTPReuseSettings`, `XHTTPDownloadSettings`),
//! `adapter/outbound/vmess.go` (`WSOptions`, `HTTPOptions`),
//! `adapter/outbound/reality.go`
//! (`RealityOptions`, `RealityMaxShortIDLen = 8`) and `component/tls/utls.go`
//! (`GetFingerprint`). Server-side protocol reference: Xray-core (`7f6bd90`).
//!
//! Aeris is deliberately stricter than the reference (fail-closed): unknown
//! keys inside protocol blocks and protocol fields placed on the wrong proxy
//! type are rejected, where the reference silently ignores them. Every
//! divergence is documented in docs/CONFIGURATION.md section 3. Diagnostics
//! carry field paths only, never supplied values.
//!
//! Schema validation is not runtime support: protocol behaviour activates only
//! with the corresponding interop tests (SPECIFICATION, PROTO-01).

use serde_json::{Map, Value};

use crate::{Error, mapping, nonempty, sequence, shape};

/// `network` values the reference dispatches on (`Vless.StreamConnContext`;
/// an absent value takes the default `tcp` branch). Case-sensitive: the
/// reference switches on the exact string. `mkcp`/`kcp` — mKCP-транспорт
/// (Mihomo `vmess.go dialContext`; носитель — только vmess: carrier-гейт
/// на уровне connect-слоя, прецедент h2/trojan).
const NETWORKS: &[&str] = &["tcp", "ws", "http", "h2", "grpc", "xhttp", "mkcp", "kcp"];

/// `flow` values for VLESS. The reference accepts only `xtls-rprx-vision`
/// (`vless.XRV`) once the field reaches 16 bytes and silently drops shorter
/// values; Aeris admits exactly the empty default and the Vision flow.
const FLOWS: &[&str] = &["", "xtls-rprx-vision"];

/// `client-fingerprint` names the references resolve — the FULL union of the
/// two reference matrices (owner directive 2026-12-23, PARITY.md §3):
///
/// - Xray `transport/internet/tls/tls.go` @ `cb0b20e` `GetFingerprint`
///   (case-sensitive, Preset → Modern → Other):
///   - `PresetFingerprints` (lines 265–279): chrome, firefox, safari, ios,
///     android, edge, 360, qq, random, randomized, randomizednoalpn, unsafe;
///   - `ModernFingerprints` (281–289, `random`-pool, all carry
///     X25519MLKEM768 before optional X25519 — REALITY servers ≥ 26.9.9
///     reject a ClientHello without the hybrid entry): hellofirefox_148,
///     hellochrome_131/133/155, hellosafari_26_3;
///   - `OtherFingerprints` (291–342): golang/randomized/auto variants,
///     firefox 55–120, chrome 58–120 (+shuffle/psk/pq betas), ios 11–14,
///     android 11 okhttp, edge 85/106, safari 16/auto, 360 7.5/11,
///     qq 11.1/auto;
/// - Mihomo `component/tls/utls.go` @ `af0c8cd6` (v1.19.35): the same core
///   set plus unprefixed short names (chrome120, firefox120, safari16) and
///   `randomized`.
///
/// Deprecated reference names (the psk/pq family, marked "should not be used"
/// in both references) are deliberately EXCLUDED per owner directive
/// 2026-12-23 (PARITY.md §3). Empty and `none` disable the fingerprint
/// (reference semantics). Unknown names fail closed (Aeris policy; the
/// references warn-and-default, Aeris rejects rather than silently downgrade).
const CLIENT_FINGERPRINTS: &[&str] = &[
    "",
    "none",
    // --- Xray PresetFingerprints ---
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "randomizednoalpn",
    "unsafe",
    // --- Xray ModernFingerprints (random-pool; MLKEM-bearing) ---
    "hellofirefox_148",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "hellosafari_26_3",
    // --- Xray OtherFingerprints ---
    "hellogolang",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
    "hellofirefox_auto",
    "hellofirefox_55",
    "hellofirefox_56",
    "hellofirefox_63",
    "hellofirefox_65",
    "hellofirefox_99",
    "hellofirefox_102",
    "hellofirefox_105",
    "hellofirefox_120",
    "hellochrome_auto",
    "hellochrome_58",
    "hellochrome_62",
    "hellochrome_70",
    "hellochrome_72",
    "hellochrome_83",
    "hellochrome_87",
    "hellochrome_96",
    "hellochrome_100",
    "hellochrome_102",
    "hellochrome_106_shuffle",
    "hellochrome_120",
    "helloios_auto",
    "helloios_11_1",
    "helloios_12_1",
    "helloios_13",
    "helloios_14",
    "helloandroid_11_okhttp",
    "helloedge_85",
    "helloedge_106",
    "helloedge_auto",
    "hellosafari_16_0",
    "hellosafari_auto",
    "hello360_auto",
    "hello360_7_5",
    "hello360_11_0",
    "helloqq_auto",
    "helloqq_11_1",
    // Chrome betas (Xray OtherFingerprints tail).
    "hellochrome_100_psk",
    "hellochrome_112_psk_shuf",
    "hellochrome_114_padding_psk_shuf",
    "hellochrome_115_pq",
    "hellochrome_115_pq_psk",
    "hellochrome_120_pq",
    // --- Mihomo short names ---
    "chrome120",
    "firefox120",
    "safari16",
];

/// `xhttp-opts.mode` values (Mihomo `transport/xhttp`). An absent or empty
/// mode means `auto`.
const XHTTP_MODES: &[&str] = &["auto", "packet-up", "stream-up", "stream-one"];

/// Keys of `reality-opts` (Mihomo `RealityOptions`).
const REALITY_FIELDS: &[&str] = &["public-key", "short-id", "support-x25519mlkem768"];

/// `XHTTPOptions` plain-string fields (Mihomo v1.19.35).
const XHTTP_STRING_FIELDS: &[&str] = &[
    "path",
    "host",
    "x-padding-bytes",
    "x-padding-key",
    "x-padding-header",
    "x-padding-placement",
    "x-padding-method",
    "uplink-http-method",
    "session-placement",
    "session-key",
    "session-table",
    "session-length",
    "seq-placement",
    "seq-key",
    "uplink-data-placement",
    "uplink-data-key",
    "uplink-chunk-size",
    "sc-max-each-post-bytes",
    "sc-min-posts-interval-ms",
];

/// `XHTTPOptions` strict-boolean fields.
const XHTTP_BOOL_FIELDS: &[&str] = &["no-grpc-header", "x-padding-obfs-mode"];

/// `XHTTPOptions` integer fields.
const XHTTP_INT_FIELDS: &[&str] = &["max-receive-buffer-per-stream"];

/// `XHTTPOptions` block fields validated by dedicated functions.
const XHTTP_BLOCK_FIELDS: &[&str] = &["mode", "headers", "reuse-settings", "download-settings"];

/// `XHTTPReuseSettings` (XMUX) string fields. The reference types the numeric
/// XMUX knobs as strings (Xray-style), except `h-keep-alive-period` (int).
const XMUX_STRING_FIELDS: &[&str] = &[
    "max-concurrency",
    "max-connections",
    "c-max-reuse-times",
    "h-max-request-times",
    "h-max-reusable-secs",
];

/// `XHTTPReuseSettings` integer fields.
const XMUX_INT_FIELDS: &[&str] = &["h-keep-alive-period"];

/// `XHTTPDownloadSettings` plain-string fields.
const DOWNLOAD_STRING_FIELDS: &[&str] = &[
    "path",
    "host",
    "server",
    "name-cert-verify",
    "fingerprint",
    "certificate",
    "private-key",
    "servername",
];

/// `XHTTPDownloadSettings` strict-boolean fields.
const DOWNLOAD_BOOL_FIELDS: &[&str] = &["tls", "skip-cert-verify"];

/// `XHTTPDownloadSettings` integer fields.
const DOWNLOAD_INT_FIELDS: &[&str] = &["port", "max-receive-buffer-per-stream"];

/// `XHTTPDownloadSettings` fields validated by dedicated functions.
const DOWNLOAD_SPECIAL_FIELDS: &[&str] = &[
    "headers",
    "reuse-settings",
    "reality-opts",
    "client-fingerprint",
    "alpn",
];

/// `XHTTPDownloadSettings` nested TLS-extension blocks. Their schemas are
/// outside the PROTO-01 scope; they are shape-checked as mappings only.
const DOWNLOAD_NESTED_BLOCKS: &[&str] = &["ech-opts", "shadow-tls-opts", "restls-opts", "jls-opts"];

/// Synthetic 32-byte X25519 public key used by the tests (base64url, no pad).
#[cfg(test)]
const TEST_PUBLIC_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// `WSOptions` plain-string fields (Mihomo `adapter/outbound/vmess.go` @
/// `af0c8cd6`: `Path`, `EarlyDataHeaderName`).
const WS_STRING_FIELDS: &[&str] = &["path", "early-data-header-name"];

/// `WSOptions` strict-boolean fields.
const WS_BOOL_FIELDS: &[&str] = &["v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"];

/// `WSOptions` integer fields.
const WS_INT_FIELDS: &[&str] = &["max-early-data"];

/// `WSOptions` block fields validated by dedicated functions.
const WS_BLOCK_FIELDS: &[&str] = &["headers"];

/// `HTTPOptions` plain-string fields (Mihomo `HTTPOptions.Method`).
const HTTP_STRING_FIELDS: &[&str] = &["method"];

/// `HTTPOptions` block fields (`Path []string`, `Headers map[string][]string`).
const HTTP_BLOCK_FIELDS: &[&str] = &["path", "headers"];

/// `GrpcOptions` plain-string fields (Mihomo `adapter/outbound/vmess.go` @
/// `af0c8cd6`: `GrpcServiceName`, `GrpcUserAgent`).
const GRPC_STRING_FIELDS: &[&str] = &["grpc-service-name", "grpc-user-agent"];

/// `GrpcOptions` integer fields (Go `int`: `PingInterval`, `MaxConnections`,
/// `MinStreams`, `MaxStreams`). Shape-level check only — negatives and
/// out-of-`u32` values are rejected by the connect layer's parser (stricter
/// than the reference; precedent `max-early-data`).
const GRPC_INT_FIELDS: &[&str] = &[
    "ping-interval",
    "max-connections",
    "min-streams",
    "max-streams",
];

/// `HTTP2Options` plain-string fields (Mihomo `adapter/outbound/vmess.go` @
/// `af0c8cd6`: `Path`; носители — vless/vmess, у trojan h2-транспорта нет).
const H2_STRING_FIELDS: &[&str] = &["path"];

/// `HTTP2Options` sequence fields (`Host []string` — кандидаты
/// `:authority`; оркл выбирает случайный элемент на стрим).
const H2_BLOCK_FIELDS: &[&str] = &["host"];

/// `MKCPOptions` plain-string fields (Mihomo `adapter/outbound/vmess.go` @
/// `af0c8cd6`: `Seed`, `Header`; носитель — только vmess: у vless/trojan
/// kcp-блока нет). `seed` — секрет: схема проверяет только форму, значение
/// в диагностику не выводится.
const MKCP_STRING_FIELDS: &[&str] = &["seed", "header"];

/// `MKCPOptions` integer fields (Go `uint32`: `MTU`, `TTI`, `UplinkCapacity`,
/// `DownlinkCapacity`, `WriteBuffer`, `ReadBuffer`). Shape-level check only
/// — диапазоны инвариантов оркл (tti 1..=1000, mtu 21..=65535, буферы не
/// меньше mtu) валидирует connect-слой (`MkcpConfig::validate`);
/// отрицательные и вне-`u32` значения отклоняются здесь (строго,
/// прецедент `max-early-data`).
const MKCP_INT_FIELDS: &[&str] = &[
    "mtu",
    "tti",
    "uplink-capacity",
    "downlink-capacity",
    "write-buffer",
    "read-buffer",
];

/// `MKCPOptions` bool fields (Go `bool`: `Congestion`).
const MKCP_BOOL_FIELDS: &[&str] = &["congestion"];

/// Validates the protocol-specific fields of one `proxies[]` entry. `kind` is
/// the already-checked `type` value. Called after the common shape checks
/// (name/type/server/port/dialer-proxy) in `ConfigDocument::check`.
pub(super) fn check_proxy(p: &Map<String, Value>, kind: &str) -> Result<(), Error> {
    let is_vless = kind == "vless";
    // The reference carries these blocks on vless/vmess/trojan only.
    let tls_transport = matches!(kind, "vless" | "vmess" | "trojan");

    if is_vless {
        // `uuid` is the VLESS credential; the reference types it without
        // `omitempty`. A present value must be a string; UUID format is
        // validated by the VLESS codec at connect time.
        match p.get("uuid") {
            Some(Value::String(_)) => {}
            _ => return Err(shape("proxies[].uuid")),
        }
        // 12-44 P2 (XUDP-сессия): the mihomo `vless` option carries the
        // UDP-encoding trio (`VlessOption` @ vless.go:68-70:
        // `packet-addr`/`xudp`/`packet-encoding`). Shape checks only —
        // the sugar semantics (`packetaddr`/`packet` vs. the default
        // XUDP branch, vless.go:476-487) are enforced fail-closed at
        // connect time (aeris-connect NodeSpec parse — vless precedent).
        optional_string_at(p, "packet-encoding", "proxies[]")?;
        for field in ["xudp", "packet-addr"] {
            bool_field_at(p, field, &format!("proxies[].{field}"))?;
        }
    }

    if kind == "vmess" {
        // Mihomo `vmess` options consumed by the connect dispatcher
        // (aeris-connect::vmess). Shape checks only — the config layer stays
        // permissive exactly like the other protocol kinds (a minimal vmess
        // entry is accepted; `network` values are validated at connect time),
        // and every value semantic is enforced fail-closed at connect time
        // (uuid resolution incl. the UUIDv5 fallback, the cipher/packet-
        // encoding acceptance sets, the alterId range — defence in depth,
        // vless precedent).
        //
        // `uuid` is optional here (unlike VLESS, where the reference types it
        // without `omitempty`): a present value must be a string; absence
        // fails closed at connect time (MissingField).
        optional_string_at(p, "uuid", "proxies[]")?;
        // Mihomo spells the legacy alter-id `alterId` (Go `int`).
        optional_int_at(p, "alterId", "proxies[]")?;
        optional_string_at(p, "cipher", "proxies[]")?;
        for field in [
            "udp",
            "xudp",
            "packet-addr",
            "global-padding",
            "authenticated-length",
        ] {
            bool_field_at(p, field, &format!("proxies[].{field}"))?;
        }
        optional_string_at(p, "packet-encoding", "proxies[]")?;
    }

    if kind == "wireguard" {
        // Mihomo `wireguard` options: private-key and public-key are the
        // X25519 credential pair (required strings; format validated by
        // the connect layer fail-closed). preshared-key/reserved are
        // optional strings; allowed-ips accepts string or sequence.
        for field in ["private-key", "public-key"] {
            match p.get(field) {
                Some(Value::String(_)) => {}
                _ => return Err(shape(&format!("proxies[].{field}"))),
            }
        }
        optional_string_at(p, "preshared-key", "proxies[]")?;
        match p.get("allowed-ips") {
            None | Some(Value::Null) | Some(Value::String(_)) | Some(Value::Array(_)) => {}
            Some(_) => return Err(shape("proxies[].allowed-ips")),
        }

        // ===== A8.5: mihomo-decode compatibility (ROADMAP stage 6) =====
        // Shapes follow the reference structs (@ af0c8cd6:
        // `WireGuardOption`, `WireGuardPeerOption`, `AmneziaWGOption`,
        // `IPStackOption`) and the `common/structure` weak typing; the
        // connect layer (`aeris-connect` `from_proxy_json`) is the
        // semantic authority — this gate rejects wrong shapes early
        // (fail-closed, the house schema pattern). Diagnostics carry
        // field paths only, never supplied values.
        //
        // `pre-shared-key` — the mihomo PSK spelling (the alias pair is
        // resolved, and conflicts refused, by the connect layer).
        optional_string_at(p, "pre-shared-key", "proxies[]")?;
        // `peers[]` alternative shape: a sequence of mappings. NOTE: the
        // COMMON gate still requires the top-level server/port for every
        // proxy (lib.rs); the connect layer resolves the peer-level
        // values from the single entry when the sequence carries one.
        if let Some(value) = p.get("peers").filter(|v| !v.is_null()) {
            for entry in sequence(value, "proxies[].peers[]")? {
                check_wireguard_peer_entry(entry)?;
            }
        }
        // `reserved`: the string forms OR exactly three weak-typed byte
        // items (mihomo `[]uint8`; the reference validates the length at
        // wireguard.go:370-376, the byte range at the connect layer).
        if let Some(value) = p.get("reserved").filter(|v| !v.is_null()) {
            check_wireguard_reserved(value, "proxies[].reserved")?;
        }
        // AWG v1.5 flat keys (ROADMAP stage 6): controlled chains are
        // tag-grammar strings; itime is a weak-typed integer.
        for field in ["j1", "j2", "j3"] {
            optional_string_at(p, field, "proxies[]")?;
        }
        optional_weak_int_at(p, "itime", "proxies[]")?;
        // The nested `amnezia-wg-option` block (mihomo shape).
        if let Some(value) = p.get("amnezia-wg-option").filter(|v| !v.is_null()) {
            check_amnezia_wg_option(value)?;
        }
        // Mihomo product fields — INERT at the connect layer (they tune
        // the mihomo userspace stack; the Aeris equivalents are the TUN
        // runtime / RIPS — the stage-9 composition reads them from the
        // config document). Shape gate per the Go types @ af0c8cd6.
        optional_string_at(p, "ip", "proxies[]")?;
        optional_string_at(p, "ipv6", "proxies[]")?;
        optional_weak_int_at(p, "workers", "proxies[]")?;
        optional_weak_int_at(p, "mtu", "proxies[]")?;
        optional_weak_int_at(p, "refresh-server-ip-interval", "proxies[]")?;
        // Weak-typed booleans: the reference admits booleans and
        // integers (non-zero = true); strings are NOT converted.
        for field in ["udp", "remote-dns-resolve"] {
            match p.get(field) {
                None | Some(Value::Null) | Some(Value::Bool(_)) | Some(Value::Number(_)) => {}
                Some(_) => return Err(shape(&format!("proxies[].{field}"))),
            }
        }
        // `dns` — the reference `[]string` (no scalar conversion).
        if let Some(value) = p.get("dns").filter(|v| !v.is_null()) {
            for entry in sequence(value, "proxies[].dns")? {
                if !entry.is_string() {
                    return Err(shape("proxies[].dns[]"));
                }
            }
        }
        // `ip-stack` — the reference `IPStackOption` struct: a mapping
        // with the two optional string fields (no scalar conversion).
        if let Some(value) = p.get("ip-stack").filter(|v| !v.is_null()) {
            let stack = mapping(value, "proxies[].ip-stack")?;
            for key in stack.keys() {
                if key != "mode" && key != "congestion-controller" {
                    return Err(shape("proxies[].ip-stack"));
                }
            }
            optional_string_at(stack, "mode", "proxies[].ip-stack")?;
            optional_string_at(stack, "congestion-controller", "proxies[].ip-stack")?;
        }
    }

    // `tls` is a plain bool wherever the reference defines it.
    bool_field_at(p, "tls", "proxies[].tls")?;

    if let Some(value) = p.get("network").filter(|v| !v.is_null()) {
        if !tls_transport {
            return Err(shape("proxies[].network"));
        }
        let value = value.as_str().ok_or_else(|| shape("proxies[].network"))?;
        if !NETWORKS.contains(&value) {
            return Err(shape("proxies[].network"));
        }
    }

    if let Some(value) = p.get("flow").filter(|v| !v.is_null()) {
        if !is_vless {
            return Err(shape("proxies[].flow"));
        }
        let value = value.as_str().ok_or_else(|| shape("proxies[].flow"))?;
        if !FLOWS.contains(&value) {
            return Err(shape("proxies[].flow"));
        }
    }

    if let Some(value) = p.get("client-fingerprint").filter(|v| !v.is_null()) {
        check_fingerprint(value, "proxies[].client-fingerprint")?;
    }

    if let Some(value) = p.get("reality-opts").filter(|v| !v.is_null()) {
        // A1: ss-карточки несут `reality-opts` тоже (Xray-паритет:
        // REALITY — dialer-level обёртка,
        // `proxy/shadowsocks/client.go:70` `parent.Transport.Dial`;
        // ss2022-срез консумирует). mihomo `ShadowSocksOption` фичи
        // не имеет — задокументированное расширение сверх
        // mihomo-поверхности (основание — Xray-эталон AGENTS §2).
        // Shape-проверка единая; семантика (требование `tls: true`) —
        // connect-time (у ss `tls` дефолт false = raw SIP022,
        // поэтому именно connect-time, не здесь).
        if !tls_transport && kind != "ss" {
            return Err(shape("proxies[].reality-opts"));
        }
        check_reality_opts(value, "proxies[].reality-opts")?;
        // REALITY wraps TLS: an explicit `tls: false` contradicts it.
        if p.get("tls").is_some_and(|v| v == &Value::Bool(false)) {
            return Err(shape("proxies[].reality-opts"));
        }
    }

    if let Some(value) = p.get("xhttp-opts").filter(|v| !v.is_null()) {
        if !is_vless {
            return Err(shape("proxies[].xhttp-opts"));
        }
        check_xhttp_opts(value)?;
    }

    if let Some(value) = p.get("ws-opts").filter(|v| !v.is_null()) {
        // The reference carries `ws-opts` on vless/vmess/trojan only
        // (`VlessOption`/`VmessOption`/`TrojanOption`; the gost-rerelay
        // variant is out of scope).
        if !tls_transport {
            return Err(shape("proxies[].ws-opts"));
        }
        check_ws_opts(value, "proxies[].ws-opts")?;
    }

    if let Some(value) = p.get("http-opts").filter(|v| !v.is_null()) {
        // The reference carries `http-opts` on vless/vmess only: the trojan
        // adapter has ws-opts/grpc-opts but no HTTP transport options.
        if !matches!(kind, "vless" | "vmess") {
            return Err(shape("proxies[].http-opts"));
        }
        check_http_opts(value, "proxies[].http-opts")?;
    }

    if let Some(value) = p.get("grpc-opts").filter(|v| !v.is_null()) {
        // The reference carries `grpc-opts` on vless/vmess/trojan only
        // (`VlessOption`/`VmessOption`/`TrojanOption`; the gost-rerelay
        // variant is out of scope).
        if !tls_transport {
            return Err(shape("proxies[].grpc-opts"));
        }
        check_grpc_opts(value, "proxies[].grpc-opts")?;
    }

    if let Some(value) = p.get("h2-opts").filter(|v| !v.is_null()) {
        // The reference carries `h2-opts` on vless/vmess only
        // (`VlessOption`/`VmessOption`.HTTP2Opts): the trojan adapter has
        // no h2 transport (its network dispatch is ws/grpc/tcp-default).
        if !matches!(kind, "vless" | "vmess") {
            return Err(shape("proxies[].h2-opts"));
        }
        check_h2_opts(value, "proxies[].h2-opts")?;
    }

    if let Some(value) = p.get("mkcp-opts").filter(|v| !v.is_null()) {
        // The reference carries `mkcp-opts` on vmess only
        // (`VmessOption`.MKCPOpts): vless/trojan adapters have no kcp
        // branch (mihomo их network dispatch тихо падает в TCP-default —
        // Aeris несоответствие носителя отклоняет на connect-слое).
        if kind != "vmess" {
            return Err(shape("proxies[].mkcp-opts"));
        }
        check_mkcp_opts(value, "proxies[].mkcp-opts")?;
    }

    Ok(())
}

fn check_fingerprint(value: &Value, path: &str) -> Result<(), Error> {
    let value = value.as_str().ok_or_else(|| shape(path))?;
    if !CLIENT_FINGERPRINTS.contains(&value) {
        return Err(shape(path));
    }
    Ok(())
}

fn check_reality_opts(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        if !REALITY_FIELDS.contains(&key.as_str()) {
            return Err(shape(prefix));
        }
    }
    // The reference silently disables REALITY when `public-key` is empty; a
    // present `reality-opts` block means REALITY is requested, so Aeris
    // requires the key (fail-closed).
    let public_key = opts
        .get("public-key")
        .and_then(Value::as_str)
        .ok_or_else(|| shape(&format!("{prefix}.public-key")))?;
    check_public_key(public_key, prefix)?;
    if let Some(short_id) = opts.get("short-id").filter(|v| !v.is_null()) {
        check_short_id(
            short_id
                .as_str()
                .ok_or_else(|| shape(&format!("{prefix}.short-id")))?,
            prefix,
        )?;
    }
    bool_field_at(
        opts,
        "support-x25519mlkem768",
        &format!("{prefix}.support-x25519mlkem768"),
    )?;
    Ok(())
}

fn check_public_key(key: &str, prefix: &str) -> Result<(), Error> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    // The reference decodes with Go's base64.RawURLEncoding and requires
    // exactly 32 bytes for the X25519 public key. URL_SAFE_NO_PAD rejects
    // padding, invalid characters and non-canonical trailing bits — the last
    // one is slightly stricter than the reference, and real keys are
    // canonical. Curve-point validity belongs to the REALITY runtime, not
    // to the config schema.
    let bytes = URL_SAFE_NO_PAD
        .decode(key)
        .map_err(|_| shape(&format!("{prefix}.public-key")))?;
    if bytes.len() != 32 {
        return Err(shape(&format!("{prefix}.public-key")));
    }
    Ok(())
}

fn check_short_id(value: &str, prefix: &str) -> Result<(), Error> {
    // Hex-encoded, even length, at most RealityMaxShortIDLen = 8 bytes
    // (16 hex characters) per the reference.
    if value.len() > 16
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(shape(&format!("{prefix}.short-id")));
    }
    Ok(())
}

fn check_xhttp_opts(value: &Value) -> Result<(), Error> {
    const PREFIX: &str = "proxies[].xhttp-opts";
    let opts = mapping(value, PREFIX)?;
    for key in opts.keys() {
        let known = XHTTP_STRING_FIELDS.contains(&key.as_str())
            || XHTTP_BOOL_FIELDS.contains(&key.as_str())
            || XHTTP_INT_FIELDS.contains(&key.as_str())
            || XHTTP_BLOCK_FIELDS.contains(&key.as_str());
        if !known {
            return Err(shape(PREFIX));
        }
    }
    if let Some(mode) = opts.get("mode").filter(|v| !v.is_null()) {
        let mode = mode
            .as_str()
            .ok_or_else(|| shape(&format!("{PREFIX}.mode")))?;
        // Absent or empty mode means `auto` in the reference.
        if !mode.is_empty() && !XHTTP_MODES.contains(&mode) {
            return Err(shape(&format!("{PREFIX}.mode")));
        }
    }
    for field in XHTTP_STRING_FIELDS {
        optional_string_at(opts, field, PREFIX)?;
    }
    for field in XHTTP_BOOL_FIELDS {
        bool_field_at(opts, field, &format!("{PREFIX}.{field}"))?;
    }
    for field in XHTTP_INT_FIELDS {
        optional_int_at(opts, field, PREFIX)?;
    }
    if let Some(headers) = opts.get("headers").filter(|v| !v.is_null()) {
        check_string_map(headers, &format!("{PREFIX}.headers"))?;
    }
    if let Some(reuse) = opts.get("reuse-settings").filter(|v| !v.is_null()) {
        check_xmux(reuse, &format!("{PREFIX}.reuse-settings"))?;
    }
    if let Some(download) = opts.get("download-settings").filter(|v| !v.is_null()) {
        check_download_settings(download, &format!("{PREFIX}.download-settings"))?;
    }
    Ok(())
}

fn check_ws_opts(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        let known = WS_STRING_FIELDS.contains(&key.as_str())
            || WS_BOOL_FIELDS.contains(&key.as_str())
            || WS_INT_FIELDS.contains(&key.as_str())
            || WS_BLOCK_FIELDS.contains(&key.as_str());
        if !known {
            return Err(shape(prefix));
        }
    }
    for field in WS_STRING_FIELDS {
        optional_string_at(opts, field, prefix)?;
    }
    for field in WS_BOOL_FIELDS {
        bool_field_at(opts, field, &format!("{prefix}.{field}"))?;
    }
    for field in WS_INT_FIELDS {
        optional_int_at(opts, field, prefix)?;
    }
    if let Some(headers) = opts.get("headers").filter(|v| !v.is_null()) {
        check_string_map(headers, &format!("{prefix}.headers"))?;
    }
    Ok(())
}

fn check_http_opts(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        let known =
            HTTP_STRING_FIELDS.contains(&key.as_str()) || HTTP_BLOCK_FIELDS.contains(&key.as_str());
        if !known {
            return Err(shape(prefix));
        }
    }
    for field in HTTP_STRING_FIELDS {
        optional_string_at(opts, field, prefix)?;
    }
    // Candidate paths the reference picks from randomly per connection; an
    // empty entry would produce an invalid request line (fail-closed).
    if let Some(path) = opts.get("path").filter(|v| !v.is_null()) {
        for item in sequence(path, &format!("{prefix}.path"))? {
            nonempty(item, &format!("{prefix}.path[]"))?;
        }
    }
    if let Some(headers) = opts.get("headers").filter(|v| !v.is_null()) {
        check_multi_value_headers(headers, &format!("{prefix}.headers"))?;
    }
    Ok(())
}

fn check_grpc_opts(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        let known =
            GRPC_STRING_FIELDS.contains(&key.as_str()) || GRPC_INT_FIELDS.contains(&key.as_str());
        if !known {
            return Err(shape(prefix));
        }
    }
    for field in GRPC_STRING_FIELDS {
        optional_string_at(opts, field, prefix)?;
    }
    for field in GRPC_INT_FIELDS {
        optional_int_at(opts, field, prefix)?;
    }
    Ok(())
}

fn check_h2_opts(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        let known =
            H2_STRING_FIELDS.contains(&key.as_str()) || H2_BLOCK_FIELDS.contains(&key.as_str());
        if !known {
            return Err(shape(prefix));
        }
    }
    for field in H2_STRING_FIELDS {
        optional_string_at(opts, field, prefix)?;
    }
    // Candidate `:authority` values the reference picks from randomly per
    // stream; an empty entry would produce an invalid `:authority`
    // (fail-closed). An EMPTY list is valid: the Mihomo `Default()` quirk
    // fills it with `www.example.com` (vless.go/vmess.go @ af0c8cd6) —
    // the connect layer applies the same default.
    if let Some(host) = opts.get("host").filter(|v| !v.is_null()) {
        for item in sequence(host, &format!("{prefix}.host"))? {
            nonempty(item, &format!("{prefix}.host[]"))?;
        }
    }
    Ok(())
}

fn check_mkcp_opts(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        let known = MKCP_STRING_FIELDS.contains(&key.as_str())
            || MKCP_INT_FIELDS.contains(&key.as_str())
            || MKCP_BOOL_FIELDS.contains(&key.as_str());
        if !known {
            return Err(shape(prefix));
        }
    }
    for field in MKCP_STRING_FIELDS {
        optional_string_at(opts, field, prefix)?;
    }
    for field in MKCP_INT_FIELDS {
        optional_uint32_at(opts, field, prefix)?;
    }
    for field in MKCP_BOOL_FIELDS {
        bool_field_at(opts, field, &format!("{prefix}.{field}"))?;
    }
    // Диапазонные инварианты оркл (tti 1..=1000, mtu 21..=65535, буферы
    // >= mtu) — на уровне connect-слоя (`MkcpConfig::validate`); здесь —
    // только форма (прецедент GRPC_INT_FIELDS).
    Ok(())
}

/// Header map with multi-value semantics (Mihomo `HTTPOptions.Headers`,
/// `map[string][]string`): non-empty keys, values are sequences of strings.
/// Unlike [`check_string_map`], a plain string value is rejected — the
/// reference unmarshals the field as a slice, and Aeris does not coerce.
fn check_multi_value_headers(value: &Value, path: &str) -> Result<(), Error> {
    let map = mapping(value, path)?;
    for (key, item) in map {
        if key.trim().is_empty() {
            return Err(shape(path));
        }
        for entry in sequence(item, path)? {
            if !entry.is_string() {
                return Err(shape(path));
            }
        }
    }
    Ok(())
}

fn check_xmux(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        if !XMUX_STRING_FIELDS.contains(&key.as_str()) && !XMUX_INT_FIELDS.contains(&key.as_str()) {
            return Err(shape(prefix));
        }
    }
    for field in XMUX_STRING_FIELDS {
        optional_string_at(opts, field, prefix)?;
    }
    for field in XMUX_INT_FIELDS {
        optional_int_at(opts, field, prefix)?;
    }
    Ok(())
}

fn check_download_settings(value: &Value, prefix: &str) -> Result<(), Error> {
    let opts = mapping(value, prefix)?;
    for key in opts.keys() {
        let known = DOWNLOAD_STRING_FIELDS.contains(&key.as_str())
            || DOWNLOAD_BOOL_FIELDS.contains(&key.as_str())
            || DOWNLOAD_INT_FIELDS.contains(&key.as_str())
            || DOWNLOAD_SPECIAL_FIELDS.contains(&key.as_str())
            || DOWNLOAD_NESTED_BLOCKS.contains(&key.as_str());
        if !known {
            return Err(shape(prefix));
        }
    }
    for field in DOWNLOAD_STRING_FIELDS {
        optional_string_at(opts, field, prefix)?;
    }
    for field in DOWNLOAD_BOOL_FIELDS {
        bool_field_at(opts, field, &format!("{prefix}.{field}"))?;
    }
    for field in DOWNLOAD_INT_FIELDS {
        optional_int_at(opts, field, prefix)?;
    }
    if let Some(value) = opts.get("client-fingerprint").filter(|v| !v.is_null()) {
        check_fingerprint(value, &format!("{prefix}.client-fingerprint"))?;
    }
    if let Some(alpn) = opts.get("alpn").filter(|v| !v.is_null()) {
        for item in sequence(alpn, &format!("{prefix}.alpn"))? {
            nonempty(item, &format!("{prefix}.alpn[]"))?;
        }
    }
    if let Some(headers) = opts.get("headers").filter(|v| !v.is_null()) {
        check_string_map(headers, &format!("{prefix}.headers"))?;
    }
    if let Some(reuse) = opts.get("reuse-settings").filter(|v| !v.is_null()) {
        check_xmux(reuse, &format!("{prefix}.reuse-settings"))?;
    }
    if let Some(reality) = opts.get("reality-opts").filter(|v| !v.is_null()) {
        check_reality_opts(reality, &format!("{prefix}.reality-opts"))?;
    }
    for field in DOWNLOAD_NESTED_BLOCKS {
        if let Some(block) = opts.get(*field).filter(|v| !v.is_null()) {
            mapping(block, &format!("{prefix}.{field}"))?;
        }
    }
    Ok(())
}

/// Header-like map: non-empty keys, string values (empty values allowed).
fn check_string_map(value: &Value, path: &str) -> Result<(), Error> {
    let map = mapping(value, path)?;
    for (key, item) in map {
        if key.trim().is_empty() || !item.is_string() {
            return Err(shape(path));
        }
    }
    Ok(())
}

/// Path-aware bool check. Null reads as NOT SET — parity with the
/// reference weak decoder (structure.go:54-59: null data sets
/// nothing; node fields keep their default/zero) — D-66 п.1
/// (owner 30.12, proxies C4). Present non-null values must be
/// booleans; fail-closed otherwise.
fn bool_field_at(map: &Map<String, Value>, field: &str, path: &str) -> Result<(), Error> {
    if map
        .get(field)
        .is_some_and(|v| !v.is_null() && !v.is_boolean())
    {
        return Err(shape(path));
    }
    Ok(())
}

/// Path-aware optional-string check: absent/null is not set, present values
/// must be strings; the empty string is allowed (reference zero value).
fn optional_string_at(map: &Map<String, Value>, field: &str, prefix: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value) if value.is_string() => Ok(()),
        Some(_) => Err(shape(&format!("{prefix}.{field}"))),
    }
}

/// Path-aware optional-integer check. The reference unmarshals these as Go
/// `int`: a YAML float or a quoted number fails there too.
fn optional_int_at(map: &Map<String, Value>, field: &str, prefix: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value) if value.as_i64().is_some() => Ok(()),
        Some(_) => Err(shape(&format!("{prefix}.{field}"))),
    }
}

/// Path-aware optional-uint32 check. The reference unmarshals `MKCPOptions`
/// numerics as Go `uint32`: negatives, floats and quoted numbers fail there
/// too (строго, чем [`optional_int_at`] — соответствие оркл-типу).
fn optional_uint32_at(map: &Map<String, Value>, field: &str, prefix: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(value) if value.as_u64().is_some() => Ok(()),
        Some(_) => Err(shape(&format!("{prefix}.{field}"))),
    }
}

/// A8.5: weak-typed integer shape — the reference `common/structure`
/// `WeaklyTypedInput` for Go int fields admits a number or a NUMERIC
/// STRING (quoted scalar). Decimal only: the connect layer (the
/// semantic authority) parses decimal strings; the Go base-0 literal
/// forms (`0x…`) fail there too, so the gate mirrors that boundary.
/// Range/parsability validation lives in the connect layer.
fn optional_weak_int_at(map: &Map<String, Value>, field: &str, prefix: &str) -> Result<(), Error> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(()),
        // Integrality only (the house precedent of `optional_int_at`:
        // YAML floats fail); range/parsability is the connect layer's.
        // The i64/u64 union covers the full integer span (the fields
        // below are i64/u32/u64 at the connect layer).
        Some(Value::Number(n)) if n.as_i64().is_some() || n.as_u64().is_some() => Ok(()),
        Some(Value::String(s)) if !s.trim().is_empty() && s.trim().parse::<i64>().is_ok() => Ok(()),
        Some(_) => Err(shape(&format!("{prefix}.{field}"))),
    }
}

/// A8.5: one `peers[]` entry — the reference `WireGuardPeerOption`
/// fixed key set (@ af0c8cd6:96-103) plus the wg-quick-lineage
/// `preshared-key` alias the connect layer resolves. Fail-closed on
/// unknown keys (the house schema pattern). The presence/emptiness of
/// allowed-ips is a SEMANTIC decision (the reference requires a
/// non-empty list per peer entry, wireguard.go:424-426) — enforced by
/// the connect layer, not here.
fn check_wireguard_peer_entry(value: &Value) -> Result<(), Error> {
    const PATH: &str = "proxies[].peers[]";
    let map = mapping(value, PATH)?;
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "public-key"
                | "server"
                | "port"
                | "pre-shared-key"
                | "preshared-key"
                | "reserved"
                | "allowed-ips"
        ) {
            return Err(shape(PATH));
        }
    }
    for field in ["public-key", "server", "pre-shared-key", "preshared-key"] {
        optional_string_at(map, field, PATH)?;
    }
    optional_weak_int_at(map, "port", PATH)?;
    if let Some(value) = map.get("reserved").filter(|v| !v.is_null()) {
        check_wireguard_reserved(value, PATH)?;
    }
    // The wg-quick-lineage string form is a documented connect-layer
    // superset (the reference carries a list only).
    match map.get("allowed-ips") {
        None | Some(Value::Null) | Some(Value::String(_)) | Some(Value::Array(_)) => {}
        Some(_) => return Err(shape(&format!("{PATH}.allowed-ips"))),
    }
    Ok(())
}

/// A8.5: the `reserved` shapes — the string forms (the wg-quick triple /
/// base64 lineage, validated by the connect layer) OR exactly three
/// weak-typed byte items (mihomo `[]uint8`): numbers or numeric strings
/// in 0..=255 (the reference length validation, wireguard.go:370-376).
fn check_wireguard_reserved(value: &Value, path: &str) -> Result<(), Error> {
    if value.is_string() {
        return Ok(());
    }
    let items = sequence(value, path)?;
    if items.len() != 3 {
        return Err(shape(path));
    }
    for item in items {
        let n = match item {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        };
        match n {
            Some(n) if n <= 255 => {}
            _ => return Err(shape(path)),
        }
    }
    Ok(())
}

/// The nested `amnezia-wg-option` fixed key set — mirrors the connect
/// layer's `AWG_OPTION_KEYS` plus the `version` selector. Deliberately
/// duplicated: the crates are decoupled (the config gate never depends
/// on the connect crate); a divergence fails closed at the earlier gate.
const AWG_OPTION_GATE_KEYS: &[&str] = &[
    "version",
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

/// A8.5: the nested `amnezia-wg-option` block (mihomo shape — the
/// reference `AmneziaWGOption` struct @ af0c8cd6:105-144). Fixed key
/// set; the value shapes mirror the reference weak typing AND the
/// connect-layer acceptance (the semantic authority validates ranges
/// and grammars):
/// - int fields (`version`, `jc`-`jmax`, `s1`-`s4`, `itime`): number or
///   numeric string;
/// - H fields: number or string (the connect layer validates the
///   `UintRange` grammar);
/// - chain specs (`i1`-`i5`, `j1`-`j3`), HPK, content-padding-addition
///   and the timing ranges: strings;
/// - bool flags: booleans, integers, or the wg-quick-lineage `on`/`off`
///   strings (the connect layer validates the string content).
///
/// The version-axis key-set gating (v3 vs legacy vs the flat-combined
/// mode) and the `content-padding-addition` refusal are SEMANTIC
/// decisions — they live in the connect layer, not here.
fn check_amnezia_wg_option(value: &Value) -> Result<(), Error> {
    const PATH: &str = "proxies[].amnezia-wg-option";
    let map = mapping(value, PATH)?;
    for key in map.keys() {
        if !AWG_OPTION_GATE_KEYS.contains(&key.as_str()) {
            return Err(shape(PATH));
        }
    }
    for field in [
        "version", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "itime",
    ] {
        optional_weak_int_at(map, field, PATH)?;
    }
    for field in ["h1", "h2", "h3", "h4"] {
        match map.get(field) {
            None | Some(Value::Null) | Some(Value::Number(_)) | Some(Value::String(_)) => {}
            Some(_) => return Err(shape(&format!("{PATH}.{field}"))),
        }
    }
    for field in [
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
        "rekey-after-time",
        "rekey-timeout",
        "reject-after-time",
        "keepalive-timeout",
        "max-handshake-attempts",
    ] {
        optional_string_at(map, field, PATH)?;
    }
    for field in ["random-trailers", "disable-cookies"] {
        match map.get(field) {
            None
            | Some(Value::Null)
            | Some(Value::Bool(_))
            | Some(Value::Number(_))
            | Some(Value::String(_)) => {}
            Some(_) => return Err(shape(&format!("{PATH}.{field}"))),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base(kind: &str) -> Value {
        let mut map = Map::new();
        map.insert("name".into(), json!("Example"));
        map.insert("type".into(), json!(kind));
        map.insert("server".into(), json!("proxy.example"));
        map.insert("port".into(), json!(443));
        if kind == "vless" {
            map.insert("uuid".into(), json!("00000000-0000-4000-8000-000000000000"));
        }
        Value::Object(map)
    }

    fn with(proxy: &Value, field: &str, value: Value) -> Value {
        let mut map = proxy.as_object().expect("object").clone();
        map.insert(field.to_owned(), value);
        Value::Object(map)
    }

    fn check(proxy: &Value, kind: &str) -> Result<(), Error> {
        let map = proxy.as_object().expect("object").clone();
        check_proxy(&map, kind)
    }

    fn reality() -> Value {
        json!({
            "public-key": TEST_PUBLIC_KEY,
            "short-id": "6ba85179f3a2b4c5",
            "support-x25519mlkem768": true,
        })
    }

    #[test]
    fn wireguard_schema_requires_key_pair() {
        let wg = json!({
            "name": "wg",
            "type": "wireguard",
            "server": "fl.example",
            "port": 35884,
            "private-key": "gNzV4mUxLrJd0kXw9uFqMnZ1yH4tC6eB8sV2pQ0Rk3M=",
            "public-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
            "allowed-ips": "0.0.0.0/0",
        });
        assert!(check(&wg, "wireguard").is_ok());
        // Missing public-key fails closed.
        let mut no_pub = wg.as_object().expect("obj").clone();
        no_pub.remove("public-key");
        assert!(matches!(
            check_proxy(&no_pub, "wireguard"),
            Err(Error::Shape(path)) if path == "proxies[].public-key"
        ));
        // Non-string reserved fails; string/sequence allowed-ips pass.
        let bad_reserved = with(&wg, "reserved", json!(42));
        assert!(check(&bad_reserved, "wireguard").is_err());
        let seq_ips = with(&wg, "allowed-ips", json!(["0.0.0.0/0", "::/0"]));
        assert!(check(&seq_ips, "wireguard").is_ok());
        let bad_ips = with(&wg, "allowed-ips", json!(42));
        assert!(check(&bad_ips, "wireguard").is_err());
        // WireGuard fields do not leak into other protocol checks.
        assert!(check(&with(&base("ss"), "private-key", json!("x")), "ss").is_ok());
    }

    /// A full mihomo-shaped wireguard entry: the nested option block,
    /// the peers[] alternative, the v1.5 flat keys and the product
    /// fields must all pass the shape gate.
    #[test]
    fn wireguard_a85_shapes_accepted() {
        let wg = json!({
            "name": "wg",
            "type": "wireguard",
            "server": "fl.example",
            "port": 35884,
            "private-key": "gNzV4mUxLrJd0kXw9uFqMnZ1yH4tC6eB8sV2pQ0Rk3M=",
            "public-key": "Q1xR2zN8vL5mK0jH3fD7aP9sG6tY4bW1cE0nI2uO5xQ=",
            "pre-shared-key": "9RavwGz1JqQ0jZ5nZl0J1A==",
            "reserved": [1, 2, 3],
            "allowed-ips": ["0.0.0.0/0"],
            "amnezia-wg-option": {
                "version": 1,
                "jc": 5, "jmin": 10, "jmax": 50,
                "s1": 12, "s4": 12,
                "h1": 1, "h4": "2-4",
                "i1": "<r 2><b 0xdeadbeef>",
                "j1": "<rc 4>",
                "itime": "9",
                "random-trailers": "on",
                "disable-cookies": 0,
                "rekey-after-time": "100-120",
            },
            "j1": "<b 0xfeedface>",
            "itime": 9,
            "ip": "10.0.0.2",
            "ipv6": "fd00::2",
            "workers": 2,
            "mtu": 1408,
            "udp": true,
            "remote-dns-resolve": 0,
            "dns": ["9.9.9.9"],
            "refresh-server-ip-interval": 1800,
            "ip-stack": { "mode": "auto", "congestion-controller": "bbr" },
        });
        assert!(check(&wg, "wireguard").is_ok());
        // The weak-typed int forms and the weak-typed bool forms.
        let weak = json!({
            "name": "wg", "type": "wireguard",
            "server": "fl.example", "port": 35884,
            "private-key": "k=", "public-key": "k=",
            "workers": "2", "mtu": "1408", "udp": 1,
        });
        assert!(check(&weak, "wireguard").is_ok());
    }

    #[test]
    fn wireguard_a85_peers_shape_gated() {
        let wg = json!({
            "name": "wg", "type": "wireguard",
            "server": "fl.example", "port": 35884,
            "private-key": "k=", "public-key": "k=",
        });
        // A well-formed peers[] sequence passes.
        let ok = with(
            &wg,
            "peers",
            json!([
                {
                    "public-key": "peer.example",
                    "server": "1.2.3.4",
                    "port": "51820",
                    "pre-shared-key": "psk",
                    "reserved": [1, 2, 3],
                    "allowed-ips": "0.0.0.0/0",
                }
            ]),
        );
        assert!(check(&ok, "wireguard").is_ok());
        // Non-sequence peers / non-mapping entries / unknown entry keys
        // fail closed.
        for bad in [
            json!(42),
            json!({"server": "1.2.3.4"}),
            json!(["1.2.3.4"]),
            json!([{ "server": "1.2.3.4", "foo": 1 }]),
            json!([{ "port": true }]),
            json!([{ "reserved": [1, 2] }]),
        ] {
            let obj = with(&wg, "peers", bad.clone());
            assert!(
                check(&obj, "wireguard").is_err(),
                "malformed peers must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn wireguard_a85_reserved_shapes() {
        let wg = json!({
            "name": "wg", "type": "wireguard",
            "server": "fl.example", "port": 35884,
            "private-key": "k=", "public-key": "k=",
        });
        // The string forms pass; three weak-typed byte items pass.
        for reserved in [
            json!("1,2,3"),
            json!("AAECAw=="),
            json!([1, 2, 3]),
            json!(["1", "2", 3]),
        ] {
            let obj = with(&wg, "reserved", reserved.clone());
            assert!(
                check(&obj, "wireguard").is_ok(),
                "reserved shape must pass: {reserved}"
            );
        }
        // Wrong length / out-of-range byte / non-numeric item fail.
        for bad in [
            json!([1, 2]),
            json!([1, 2, 3, 4]),
            json!([1, 2, 256]),
            json!([-1, 2, 3]),
            json!(["x", 2, 3]),
            json!(42),
        ] {
            let obj = with(&wg, "reserved", bad.clone());
            assert!(
                check(&obj, "wireguard").is_err(),
                "malformed reserved must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn wireguard_a85_nested_option_block_gated() {
        let wg = json!({
            "name": "wg", "type": "wireguard",
            "server": "fl.example", "port": 35884,
            "private-key": "k=", "public-key": "k=",
        });
        // Non-mapping block / unknown key / malformed value fail.
        for bad_block in [
            json!("jc=5"),
            json!([1, 2]),
            json!({ "foo": 1 }),
            json!({ "jc": true }),
            json!({ "h1": [1] }),
            json!({ "i1": 5 }),
            json!({ "itime": "x" }),
            json!({ "version": 1.5 }),
        ] {
            let obj = with(&wg, "amnezia-wg-option", bad_block.clone());
            assert!(
                check(&obj, "wireguard").is_err(),
                "malformed block must fail closed: {bad_block}"
            );
        }
        // The v3-only keys and the timing ranges are shape strings.
        let ok = with(
            &wg,
            "amnezia-wg-option",
            json!({
                "version": 3,
                "header-protection-key": "lZ7BufdcnB2986TB8nkyiWIjjzNdEv3/8WGlvABHuQ0=",
                "content-padding-addition": "0-4",
                "random-trailers": true,
                "rekey-after-time": "100-120",
                "max-handshake-attempts": "15-20",
            }),
        );
        assert!(check(&ok, "wireguard").is_ok());
    }

    #[test]
    fn wireguard_a85_product_fields_gated() {
        let wg = json!({
            "name": "wg", "type": "wireguard",
            "server": "fl.example", "port": 35884,
            "private-key": "k=", "public-key": "k=",
        });
        // Weak-typed bools refuse strings; dns refuses non-string items;
        // ip-stack refuses scalars and unknown keys.
        for (field, bad) in [
            ("udp", json!("on")),
            ("remote-dns-resolve", json!("yes")),
            ("workers", json!(true)),
            ("mtu", json!("abc")),
            ("dns", json!("9.9.9.9")),
            ("dns", json!([1])),
            ("ip-stack", json!("auto")),
            ("ip-stack", json!({ "mode": 1 })),
            ("ip-stack", json!({ "foo": "auto" })),
            ("ip", json!(42)),
            ("refresh-server-ip-interval", json!([1])),
        ] {
            let obj = with(&wg, field, bad.clone());
            assert!(
                check(&obj, "wireguard").is_err(),
                "malformed {field} must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn accepts_minimal_proxies_without_protocol_fields() {
        for kind in ["vless", "vmess", "trojan", "ss", "socks5", "http"] {
            assert!(check(&base(kind), kind).is_ok(), "{kind}");
        }
    }

    #[test]
    fn requires_uuid_string_for_vless() {
        let mut without = base("vless").as_object().expect("object").clone();
        without.remove("uuid");
        assert!(matches!(
            check_proxy(&without, "vless"),
            Err(Error::Shape(path)) if path == "proxies[].uuid"
        ));
        let numeric = with(&base("vless"), "uuid", json!(123));
        assert!(check(&numeric, "vless").is_err());
        let null = with(&base("vless"), "uuid", Value::Null);
        assert!(check(&null, "vless").is_err());
        // Other protocols are not required to carry `uuid` here.
        assert!(check(&base("vmess"), "vmess").is_ok());
    }

    #[test]
    fn vmess_option_fields_are_shape_checked() {
        // The minimal vmess entry is accepted: value semantics (uuid
        // resolution, cipher/packet-encoding acceptance, alterId range) are
        // the connect layer's job (aeris-connect::vmess, fail-closed).
        assert!(check(&base("vmess"), "vmess").is_ok());
        // uuid: absent/null passes this layer, present values must be strings.
        assert!(matches!(
            check(&with(&base("vmess"), "uuid", json!(123)), "vmess"),
            Err(Error::Shape(path)) if path == "proxies[].uuid"
        ));
        assert!(check(&with(&base("vmess"), "uuid", json!("any-string")), "vmess").is_ok());
        // Mihomo spells the legacy alter-id `alterId` (Go `int`).
        assert!(check(&with(&base("vmess"), "alterId", json!(2)), "vmess").is_ok());
        assert!(matches!(
            check(&with(&base("vmess"), "alterId", json!("2")), "vmess"),
            Err(Error::Shape(path)) if path == "proxies[].alterId"
        ));
        // cipher/packet-encoding: string shapes only.
        assert!(check(&with(&base("vmess"), "cipher", json!("auto")), "vmess").is_ok());
        assert!(check(&with(&base("vmess"), "cipher", json!(42)), "vmess").is_err());
        assert!(
            check(
                &with(&base("vmess"), "packet-encoding", json!("xudp")),
                "vmess"
            )
            .is_ok()
        );
        assert!(
            check(
                &with(&base("vmess"), "packet-encoding", json!(true)),
                "vmess"
            )
            .is_err()
        );
        // Session option flags: strict booleans.
        for field in [
            "udp",
            "xudp",
            "packet-addr",
            "global-padding",
            "authenticated-length",
        ] {
            assert!(
                check(&with(&base("vmess"), field, json!(true)), "vmess").is_ok(),
                "{field}"
            );
            assert!(
                check(&with(&base("vmess"), field, json!("yes")), "vmess").is_err(),
                "{field}"
            );
        }
        // VMess fields do not leak into other protocol checks.
        assert!(check(&with(&base("ss"), "alterId", json!("x")), "ss").is_ok());
        assert!(check(&with(&base("vless"), "udp", json!("yes")), "vless").is_ok());
    }

    #[test]
    fn tls_boolean_null_discipline() {
        assert!(check(&with(&base("vless"), "tls", json!(true)), "vless").is_ok());
        assert!(check(&with(&base("vless"), "tls", json!(false)), "vless").is_ok());
        assert!(check(&with(&base("vless"), "tls", json!("yes")), "vless").is_err());
        // D-66 п.1 (owner 30.12, паритет «мягко»): null в булевом
        // поле — НЕ задано (эталонный weak-декодер на null-данных
        // ничего не устанавливает — structure.go:54-59; дефолт
        // сохраняется). Прежняя строгость ОТМЕНЕНА.
        assert!(check(&with(&base("vless"), "tls", Value::Null), "vless").is_ok());
    }

    #[test]
    fn network_enum_and_placement() {
        for network in NETWORKS {
            let proxy = with(&base("vless"), "network", json!(network));
            assert!(check(&proxy, "vless").is_ok(), "{network}");
        }
        // vmess/trojan carry `network` in the reference too.
        assert!(check(&with(&base("vmess"), "network", json!("ws")), "vmess").is_ok());
        // Misplacement and wrong values fail closed.
        assert!(check(&with(&base("ss"), "network", json!("ws")), "ss").is_err());
        assert!(check(&with(&base("vless"), "network", json!("quic")), "vless").is_err());
        assert!(check(&with(&base("vless"), "network", json!(123)), "vless").is_err());
        assert!(check(&with(&base("vless"), "network", Value::Null), "vless").is_ok());
    }

    #[test]
    fn flow_is_vision_only_for_vless() {
        assert!(
            check(
                &with(&base("vless"), "flow", json!("xtls-rprx-vision")),
                "vless"
            )
            .is_ok()
        );
        assert!(check(&with(&base("vless"), "flow", json!("")), "vless").is_ok());
        assert!(
            check(
                &with(&base("vless"), "flow", json!("xtls-rprx-direct")),
                "vless"
            )
            .is_err()
        );
        assert!(check(&with(&base("vless"), "flow", json!(123)), "vless").is_err());
        assert!(
            check(
                &with(&base("vmess"), "flow", json!("xtls-rprx-vision")),
                "vmess"
            )
            .is_err()
        );
    }

    #[test]
    fn client_fingerprint_enum_is_case_sensitive() {
        for name in CLIENT_FINGERPRINTS {
            let proxy = with(&base("vless"), "client-fingerprint", json!(name));
            assert!(check(&proxy, "vless").is_ok(), "{name}");
        }
        assert!(
            check(
                &with(&base("vless"), "client-fingerprint", json!("Chrome")),
                "vless"
            )
            .is_err()
        );
        assert!(
            check(
                &with(&base("vless"), "client-fingerprint", json!("bogus")),
                "vless"
            )
            .is_err()
        );
        // Universal field: valid on other protocols too.
        assert!(
            check(
                &with(&base("socks5"), "client-fingerprint", json!("firefox")),
                "socks5"
            )
            .is_ok()
        );
    }

    /// Union-coverage lock: every representative name of the two reference
    /// matrices (Xray `tls.go` Preset/Modern/Other @ `cb0b20e`, Mihomo
    /// `utls.go` @ `af0c8cd6`) must stay in the accepted set — a dropped
    /// name would silently fail closed on valid reference configs.
    #[test]
    fn client_fingerprint_union_covers_both_reference_matrices() {
        const REPRESENTATIVES: &[&str] = &[
            // Xray Preset
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "randomizednoalpn",
            "unsafe",
            // Xray Modern (MLKEM random-pool)
            "hellofirefox_148",
            "hellochrome_131",
            "hellochrome_133",
            "hellochrome_155",
            "hellosafari_26_3",
            // Xray Other (representative across families)
            "hellogolang",
            "hellorandomizedalpn",
            "hellofirefox_55",
            "hellofirefox_120",
            "hellochrome_auto",
            "hellochrome_106_shuffle",
            "hellochrome_120",
            "helloios_11_1",
            "helloios_14",
            "helloandroid_11_okhttp",
            "helloedge_85",
            "helloedge_auto",
            "hellosafari_16_0",
            "hello360_7_5",
            "helloqq_11_1",
            // Xray Chrome betas
            "hellochrome_100_psk",
            "hellochrome_112_psk_shuf",
            "hellochrome_114_padding_psk_shuf",
            "hellochrome_115_pq",
            "hellochrome_115_pq_psk",
            "hellochrome_120_pq",
            // Mihomo short names
            "chrome120",
            "firefox120",
            "safari16",
        ];
        for name in REPRESENTATIVES {
            assert!(
                CLIENT_FINGERPRINTS.contains(name),
                "reference fingerprint dropped: {name}"
            );
        }
        // Deprecated reference names are excluded per owner directive
        // 2026-12-23: they must fail closed.
        for name in [
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
        ] {
            assert!(
                !CLIENT_FINGERPRINTS.contains(&name),
                "deprecated fingerprint accepted: {name}"
            );
            assert!(
                check(
                    &with(&base("vless"), "client-fingerprint", json!(name)),
                    "vless"
                )
                .is_err(),
                "deprecated fingerprint must be rejected: {name}"
            );
        }
        // No duplicates; empty/none present (reference disable semantics).
        let mut sorted: Vec<&str> = CLIENT_FINGERPRINTS.to_vec();
        sorted.sort_unstable();
        for pair in sorted.windows(2) {
            assert_ne!(pair[0], pair[1], "duplicate fingerprint entry");
        }
        assert!(CLIENT_FINGERPRINTS.contains(&""));
        assert!(CLIENT_FINGERPRINTS.contains(&"none"));
    }

    #[test]
    fn reality_opts_schema() {
        let vless = with(&base("vless"), "reality-opts", reality());
        assert!(check(&vless, "vless").is_ok());
        // vless/vmess/trojan carry reality-opts in the reference; ss —
        // A1-расширение сверх mihomo-поверхности по Xray-эталону
        // (dialer-level обёртка, ss2022-срез консумирует).
        assert!(check(&with(&base("trojan"), "reality-opts", reality()), "trojan").is_ok());
        assert!(check(&with(&base("ss"), "reality-opts", reality()), "ss").is_ok());
        // ss + явный `tls: false` — контрадикция (REALITY оборачивает
        // TLS); у ss `tls` отсутствует по умолчанию — это НЕ ошибка
        // формы (требование `tls: true` — connect-time семантика).
        assert!(
            check(
                &with(
                    &with(&base("ss"), "reality-opts", reality()),
                    "tls",
                    json!(false)
                ),
                "ss"
            )
            .is_err()
        );
        assert!(
            check(
                &with(
                    &with(&base("ss"), "reality-opts", reality()),
                    "tls",
                    json!(true)
                ),
                "ss"
            )
            .is_ok()
        );
        // Шейп-проверка блока единая для всех носителей.
        assert!(
            check(
                &with(&base("ss"), "reality-opts", json!({ "short-id": "ab" })),
                "ss"
            )
            .is_err()
        );
        // Прочие носители, не несущие reality-opts в референсе, —
        // по-прежнему отклоняются (граница неизменна).
        assert!(check(&with(&base("socks5"), "reality-opts", reality()), "socks5").is_err());
        // Null block is not set; a non-mapping block fails.
        assert!(check(&with(&base("vless"), "reality-opts", Value::Null), "vless").is_ok());
        assert!(check(&with(&base("vless"), "reality-opts", json!([])), "vless").is_err());
    }

    #[test]
    fn reality_public_key_must_be_raw_url_base64_of_32_bytes() {
        // The test vector is the base64url encoding of bytes 0..32.
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        assert_eq!(
            URL_SAFE_NO_PAD.encode((0u8..32).collect::<Vec<u8>>()),
            TEST_PUBLIC_KEY
        );

        let cases = [
            json!(format!("{TEST_PUBLIC_KEY}= ")), // padding/space rejected
            json!("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh"), // 42 chars -> 31 bytes
            json!("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh888"), // 45 chars -> 33 bytes
            json!("not base64!!"),
            json!(""),
        ];
        for key in cases {
            let proxy = with(&base("vless"), "reality-opts", json!({ "public-key": key }));
            assert!(check(&proxy, "vless").is_err(), "key {key:?}");
        }
        // Missing public-key fails closed (the reference silently disables).
        let proxy = with(&base("vless"), "reality-opts", json!({ "short-id": "ab" }));
        assert!(matches!(
            check(&proxy, "vless"),
            Err(Error::Shape(path)) if path == "proxies[].reality-opts.public-key"
        ));
        // Non-string public-key fails.
        let proxy = with(&base("vless"), "reality-opts", json!({ "public-key": 123 }));
        assert!(check(&proxy, "vless").is_err());
    }

    #[test]
    fn reality_short_id_is_hex_at_most_8_bytes() {
        for short_id in ["", "a", "ab", "6ba85179f3a2b4c5", "AABBCCDD"] {
            let proxy = with(
                &base("vless"),
                "reality-opts",
                json!({ "public-key": TEST_PUBLIC_KEY, "short-id": short_id }),
            );
            let expected = short_id.len() <= 16 && short_id.len() % 2 == 0;
            assert_eq!(
                check(&proxy, "vless").is_ok(),
                expected,
                "short-id {short_id:?}"
            );
        }
        let proxy = with(
            &base("vless"),
            "reality-opts",
            json!({ "public-key": TEST_PUBLIC_KEY, "short-id": "zz" }),
        );
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(
            &base("vless"),
            "reality-opts",
            json!({ "public-key": TEST_PUBLIC_KEY, "short-id": "6ba85179f3a2b4c50" }),
        );
        assert!(check(&proxy, "vless").is_err()); // 17 chars
    }

    #[test]
    fn reality_rejects_unknown_keys_and_tls_contradiction() {
        // Typo'd key: the reference would silently disable REALITY.
        let proxy = with(
            &base("vless"),
            "reality-opts",
            json!({ "pubic-key": TEST_PUBLIC_KEY }),
        );
        assert!(check(&proxy, "vless").is_err());
        // Explicit `tls: false` contradicts REALITY.
        let proxy = with(
            &with(&base("vless"), "reality-opts", reality()),
            "tls",
            json!(false),
        );
        assert!(check(&proxy, "vless").is_err());
        // Absent tls is fine: REALITY implies TLS.
        let proxy = with(&base("vless"), "reality-opts", reality());
        assert!(check(&proxy, "vless").is_ok());
        // support-x25519mlkem768 must be a bool.
        let proxy = with(
            &base("vless"),
            "reality-opts",
            json!({ "public-key": TEST_PUBLIC_KEY, "support-x25519mlkem768": "yes" }),
        );
        assert!(check(&proxy, "vless").is_err());
    }

    #[test]
    fn xhttp_opts_schema_and_placement() {
        let opts = json!({
            "mode": "packet-up",
            "host": "example.org",
            "path": "/xhttp",
            "headers": { "Host": "example.org", "X-Custom": "" },
            "no-grpc-header": true,
            "max-receive-buffer-per-stream": 1024,
            "reuse-settings": {
                "max-concurrency": "4",
                "h-keep-alive-period": 30,
            },
            "download-settings": {
                "server": "download.example",
                "port": 8443,
                "tls": true,
                "client-fingerprint": "chrome",
                "alpn": ["h2"],
                "reality-opts": { "public-key": TEST_PUBLIC_KEY },
                "ech-opts": {},
            },
        });
        let proxy = with(&base("vless"), "xhttp-opts", opts.clone());
        assert!(check(&proxy, "vless").is_ok());
        // vless-only in the reference.
        assert!(check(&with(&base("vmess"), "xhttp-opts", opts.clone()), "vmess").is_err());
        // Null block is not set.
        assert!(check(&with(&base("vless"), "xhttp-opts", Value::Null), "vless").is_ok());
        assert!(check(&with(&base("vless"), "xhttp-opts", json!("tcp")), "vless").is_err());
    }

    #[test]
    fn xhttp_mode_and_unknown_keys() {
        for mode in ["auto", "packet-up", "stream-up", "stream-one", ""] {
            let proxy = with(&base("vless"), "xhttp-opts", json!({ "mode": mode }));
            assert!(check(&proxy, "vless").is_ok(), "mode {mode:?}");
        }
        for bad in ["AUTO", "packet", "stream", "auto "] {
            let proxy = with(&base("vless"), "xhttp-opts", json!({ "mode": bad }));
            assert!(check(&proxy, "vless").is_err(), "mode {bad:?}");
        }
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "mode": "auto", "typo-field": 1 }),
        );
        assert!(check(&proxy, "vless").is_err());
    }

    #[test]
    fn xhttp_headers_and_int_fields() {
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "headers": { "": "empty key" } }),
        );
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(&base("vless"), "xhttp-opts", json!({ "headers": [] }));
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "max-receive-buffer-per-stream": "1024" }),
        );
        assert!(check(&proxy, "vless").is_err()); // string, not int
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "no-grpc-header": "true" }),
        );
        assert!(check(&proxy, "vless").is_err()); // string, not bool
    }

    #[test]
    fn xmux_and_download_settings_types() {
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "reuse-settings": { "h-keep-alive-period": "30" } }),
        );
        assert!(check(&proxy, "vless").is_err()); // string, not int
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "reuse-settings": { "max-conn": "4" } }),
        );
        assert!(check(&proxy, "vless").is_err()); // unknown key
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "download-settings": { "port": "443" } }),
        );
        assert!(check(&proxy, "vless").is_err()); // string, not int
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "download-settings": { "client-fingerprint": "Chrome" } }),
        );
        assert!(check(&proxy, "vless").is_err()); // case-sensitive enum
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "download-settings": { "alpn": ["h2", ""] } }),
        );
        assert!(check(&proxy, "vless").is_err()); // empty alpn entry
        let proxy = with(
            &base("vless"),
            "xhttp-opts",
            json!({ "download-settings": { "ech-opts": [] } }),
        );
        assert!(check(&proxy, "vless").is_err()); // nested block must map
    }

    #[test]
    fn ws_opts_schema_and_placement() {
        let opts = json!({
            "path": "/ws",
            "headers": { "Host": "cdn.example", "X-Custom": "" },
            "max-early-data": 2048,
            "early-data-header-name": "X-Aeris-Early",
            "v2ray-http-upgrade": true,
            "v2ray-http-upgrade-fast-open": false,
        });
        // The reference carries ws-opts on vless/vmess/trojan.
        for kind in ["vless", "vmess", "trojan"] {
            let proxy = with(&base(kind), "ws-opts", opts.clone());
            assert!(check(&proxy, kind).is_ok(), "{kind}");
        }
        // Other protocol kinds: misplacement fails closed.
        assert!(check(&with(&base("ss"), "ws-opts", opts.clone()), "ss").is_err());
        assert!(check(&with(&base("socks5"), "ws-opts", opts), "socks5").is_err());
        // Null block is not set; a non-mapping block fails.
        assert!(check(&with(&base("vless"), "ws-opts", Value::Null), "vless").is_ok());
        assert!(check(&with(&base("vless"), "ws-opts", json!("ws")), "vless").is_err());
        // Minimal block: empty ws-opts is accepted (reference zero value).
        assert!(check(&with(&base("vless"), "ws-opts", json!({})), "vless").is_ok());
    }

    #[test]
    fn ws_opts_field_types() {
        // path: string only.
        let proxy = with(&base("vless"), "ws-opts", json!({ "path": 42 }));
        assert!(check(&proxy, "vless").is_err());
        // max-early-data: int only (YAML float/quoted number fails, as in Go).
        let proxy = with(
            &base("vless"),
            "ws-opts",
            json!({ "max-early-data": "2048" }),
        );
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(&base("vless"), "ws-opts", json!({ "max-early-data": 2048 }));
        assert!(check(&proxy, "vless").is_ok());
        // v2ray-http-upgrade / fast-open: strict booleans.
        let proxy = with(
            &base("vless"),
            "ws-opts",
            json!({ "v2ray-http-upgrade": "true" }),
        );
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(
            &base("vless"),
            "ws-opts",
            json!({ "v2ray-http-upgrade-fast-open": 1 }),
        );
        assert!(check(&proxy, "vless").is_err());
        // headers: string map (empty values allowed, empty key rejected).
        let proxy = with(&base("vless"), "ws-opts", json!({ "headers": { "": "v" } }));
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(
            &base("vless"),
            "ws-opts",
            json!({ "headers": { "Host": 1 } }),
        );
        assert!(check(&proxy, "vless").is_err());
        // Unknown key: typo'd field fails closed (reference ignores).
        let proxy = with(&base("vless"), "ws-opts", json!({ "max_early_data": 2048 }));
        assert!(check(&proxy, "vless").is_err());
    }

    #[test]
    fn http_opts_schema_and_placement() {
        let opts = json!({
            "method": "GET",
            "path": ["/download", "/update"],
            "headers": { "Host": ["cdn.example"], "X-Multi": ["a", "b"] },
        });
        // The reference carries http-opts on vless/vmess only.
        for kind in ["vless", "vmess"] {
            let proxy = with(&base(kind), "http-opts", opts.clone());
            assert!(check(&proxy, kind).is_ok(), "{kind}");
        }
        // Trojan has no HTTP transport options in the reference.
        assert!(check(&with(&base("trojan"), "http-opts", opts.clone()), "trojan").is_err());
        assert!(check(&with(&base("ss"), "http-opts", opts), "ss").is_err());
        assert!(check(&with(&base("vless"), "http-opts", Value::Null), "vless").is_ok());
        assert!(check(&with(&base("vless"), "http-opts", json!([])), "vless").is_err());
        // Minimal block accepted.
        assert!(check(&with(&base("vless"), "http-opts", json!({})), "vless").is_ok());
    }

    #[test]
    fn http_opts_field_types() {
        // method: string only.
        let proxy = with(&base("vless"), "http-opts", json!({ "method": 42 }));
        assert!(check(&proxy, "vless").is_err());
        // path: sequence of non-empty strings; a plain string is not coerced.
        let proxy = with(&base("vless"), "http-opts", json!({ "path": "/single" }));
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(&base("vless"), "http-opts", json!({ "path": ["/ok", ""] }));
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(&base("vless"), "http-opts", json!({ "path": ["/ok", 42] }));
        assert!(check(&proxy, "vless").is_err());
        // headers: map[string][]string; a plain string value is not coerced.
        let proxy = with(
            &base("vless"),
            "http-opts",
            json!({ "headers": { "Host": "cdn.example" } }),
        );
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(
            &base("vless"),
            "http-opts",
            json!({ "headers": { "Host": [1] } }),
        );
        assert!(check(&proxy, "vless").is_err());
        // Empty header value entries are allowed (reference semantics).
        let proxy = with(
            &base("vless"),
            "http-opts",
            json!({ "headers": { "X-Empty": [""] } }),
        );
        assert!(check(&proxy, "vless").is_ok());
        // Unknown key fails closed.
        let proxy = with(&base("vless"), "http-opts", json!({ "paths": ["/a"] }));
        assert!(check(&proxy, "vless").is_err());
    }

    #[test]
    fn grpc_opts_schema_and_placement() {
        let opts = json!({
            "grpc-service-name": "GunService",
            "grpc-user-agent": "grpc-go/1.36.0",
            "ping-interval": 60,
            "max-connections": 4,
            "min-streams": 0,
            "max-streams": 0,
        });
        // The reference carries grpc-opts on vless/vmess/trojan.
        for kind in ["vless", "vmess", "trojan"] {
            let proxy = with(&base(kind), "grpc-opts", opts.clone());
            assert!(check(&proxy, kind).is_ok(), "{kind}");
        }
        // Other protocol kinds: misplacement fails closed.
        assert!(check(&with(&base("ss"), "grpc-opts", opts.clone()), "ss").is_err());
        assert!(check(&with(&base("socks5"), "grpc-opts", opts), "socks5").is_err());
        // Null block is not set; a non-mapping block fails.
        assert!(check(&with(&base("vless"), "grpc-opts", Value::Null), "vless").is_ok());
        assert!(check(&with(&base("vless"), "grpc-opts", json!("grpc")), "vless").is_err());
        // Minimal block: empty grpc-opts is accepted (reference zero value).
        assert!(check(&with(&base("vless"), "grpc-opts", json!({})), "vless").is_ok());
    }

    #[test]
    fn grpc_opts_field_types() {
        // grpc-service-name / grpc-user-agent: string only.
        let proxy = with(
            &base("vless"),
            "grpc-opts",
            json!({ "grpc-service-name": 42 }),
        );
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(
            &base("vless"),
            "grpc-opts",
            json!({ "grpc-user-agent": true }),
        );
        assert!(check(&proxy, "vless").is_err());
        // Int fields: int only (YAML float/quoted number fails, as in Go).
        let proxy = with(
            &base("vless"),
            "grpc-opts",
            json!({ "ping-interval": "60" }),
        );
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(&base("vless"), "grpc-opts", json!({ "max-connections": 4 }));
        assert!(check(&proxy, "vless").is_ok());
        let proxy = with(&base("vless"), "grpc-opts", json!({ "min-streams": 1.5 }));
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(&base("vless"), "grpc-opts", json!({ "max-streams": 8 }));
        assert!(check(&proxy, "vless").is_ok());
        // Unknown key: typo'd field fails closed (reference ignores).
        let proxy = with(&base("vless"), "grpc-opts", json!({ "ping_interval": 60 }));
        assert!(check(&proxy, "vless").is_err());
    }

    #[test]
    fn h2_opts_schema_and_placement() {
        let opts = json!({
            "host": ["a.example", "b.example"],
            "path": "/tunnel",
        });
        // The reference carries h2-opts on vless/vmess only (trojan has no
        // h2 transport — `VlessOption`/`VmessOption`.HTTP2Opts).
        for kind in ["vless", "vmess"] {
            let proxy = with(&base(kind), "h2-opts", opts.clone());
            assert!(check(&proxy, kind).is_ok(), "{kind}");
        }
        // Trojan: misplacement fails closed (h2-транспорт отсутствует).
        assert!(check(&with(&base("trojan"), "h2-opts", opts.clone()), "trojan").is_err());
        // Other protocol kinds: misplacement fails closed.
        assert!(check(&with(&base("ss"), "h2-opts", opts.clone()), "ss").is_err());
        assert!(check(&with(&base("socks5"), "h2-opts", opts), "socks5").is_err());
        // Null block is not set; a non-mapping block fails.
        assert!(check(&with(&base("vless"), "h2-opts", Value::Null), "vless").is_ok());
        assert!(check(&with(&base("vless"), "h2-opts", json!("h2")), "vless").is_err());
        // Minimal block: empty h2-opts is accepted (reference zero value;
        // пустой host-список допустим — кривая mihomo `Default()`).
        assert!(check(&with(&base("vless"), "h2-opts", json!({})), "vless").is_ok());
        assert!(
            check(
                &with(&base("vless"), "h2-opts", json!({ "host": [] })),
                "vless"
            )
            .is_ok()
        );
    }

    #[test]
    fn h2_opts_field_types() {
        // path: string only.
        let proxy = with(&base("vless"), "h2-opts", json!({ "path": 42 }));
        assert!(check(&proxy, "vless").is_err());
        // host: sequence of strings (plain string fails — как у
        // multi-value полей: референс типизирует срез).
        let proxy = with(&base("vless"), "h2-opts", json!({ "host": "a.example" }));
        assert!(check(&proxy, "vless").is_err());
        // Пустая запись host: невалидный :authority — fail-closed.
        let proxy = with(&base("vless"), "h2-opts", json!({ "host": [""] }));
        assert!(check(&proxy, "vless").is_err());
        let proxy = with(&base("vless"), "h2-opts", json!({ "host": [42] }));
        assert!(check(&proxy, "vless").is_err());
        // Валидный список.
        let proxy = with(
            &base("vmess"),
            "h2-opts",
            json!({ "host": ["a.example", "b.example"], "path": "" }),
        );
        assert!(check(&proxy, "vmess").is_ok());
        // Unknown key: опечатка отклоняется (референс игнорирует).
        let proxy = with(&base("vless"), "h2-opts", json!({ "hosts": ["a.example"] }));
        assert!(check(&proxy, "vless").is_err());
    }

    #[test]
    fn mkcp_opts_schema_and_placement() {
        let opts = json!({
            "mtu": 1350,
            "tti": 50,
            "uplink-capacity": 5,
            "downlink-capacity": 20,
            "congestion": false,
            "write-buffer": 2097152,
            "read-buffer": 2097152,
            "seed": "",
            "header": "",
        });
        // The reference carries mkcp-opts on vmess only
        // (`VmessOption`.MKCPOpts): vless/trojan kcp-веток не имеют.
        assert!(check(&with(&base("vmess"), "mkcp-opts", opts.clone()), "vmess").is_ok());
        // VLESS/Trojan: misplacement fails closed (kcp-транспорт
        // отсутствует — носитель только vmess).
        assert!(check(&with(&base("vless"), "mkcp-opts", opts.clone()), "vless").is_err());
        assert!(check(&with(&base("trojan"), "mkcp-opts", opts.clone()), "trojan").is_err());
        // Other protocol kinds: misplacement fails closed.
        assert!(check(&with(&base("ss"), "mkcp-opts", opts.clone()), "ss").is_err());
        // Null block is not set; a non-mapping block fails.
        assert!(check(&with(&base("vmess"), "mkcp-opts", Value::Null), "vmess").is_ok());
        assert!(check(&with(&base("vmess"), "mkcp-opts", json!("mkcp")), "vmess").is_err());
        // Minimal block: пустой mkcp-opts допустим (все поля — оркл-
        // дефолты; нулевые значения интерпретирует connect-слой).
        assert!(check(&with(&base("vmess"), "mkcp-opts", json!({})), "vmess").is_ok());
    }

    #[test]
    fn mkcp_opts_field_types() {
        // seed/header: string only.
        assert!(
            check(
                &with(&base("vmess"), "mkcp-opts", json!({ "seed": 42 })),
                "vmess"
            )
            .is_err()
        );
        assert!(
            check(
                &with(&base("vmess"), "mkcp-opts", json!({ "header": true })),
                "vmess"
            )
            .is_err()
        );
        // Числовые поля: строгий uint32 (отрицательные/дробные/строки —
        // fail; оркл-тип Go uint32).
        for bad in [
            json!({ "mtu": -1 }),
            json!({ "tti": 1.5 }),
            json!({ "mtu": "1350" }),
            json!({ "write-buffer": -5 }),
            json!({ "uplink-capacity": true }),
        ] {
            assert!(
                check(&with(&base("vmess"), "mkcp-opts", bad.clone()), "vmess").is_err(),
                "{bad}"
            );
        }
        // congestion: строгий bool (D-66 п.1: null — НЕ задано,
        // паритет weak-декодера structure.go:54-59; строка — отказ).
        assert!(
            check(
                &with(&base("vmess"), "mkcp-opts", json!({ "congestion": "yes" })),
                "vmess"
            )
            .is_err()
        );
        assert!(
            check(
                &with(&base("vmess"), "mkcp-opts", json!({ "congestion": null })),
                "vmess"
            )
            .is_ok()
        );
        // Null-значения числовых/строковых полей — не установлены
        // (оркл-дефолты применит connect-слой).
        let proxy = with(
            &base("vmess"),
            "mkcp-opts",
            json!({ "mtu": null, "seed": null, "header": null }),
        );
        assert!(check(&proxy, "vmess").is_ok());
        // Unknown key: опечатка отклоняется (референс игнорирует).
        let proxy = with(&base("vmess"), "mkcp-opts", json!({ "mtp": 1 }));
        assert!(check(&proxy, "vmess").is_err());
        // Полный валидный блок.
        let proxy = with(
            &base("vmess"),
            "mkcp-opts",
            json!({
                "mtu": 1200,
                "tti": 30,
                "uplink-capacity": 10,
                "downlink-capacity": 40,
                "congestion": true,
                "write-buffer": 1048576,
                "read-buffer": 1048576,
                "seed": "s",
                "header": "srtp"
            }),
        );
        assert!(check(&proxy, "vmess").is_ok());
    }
}
