//! TUIC v5 node dispatch slice (PROTO-02, P1 slice E remainder).
//!
//! Wires the proven [`aeris_tuic`] crate — which owns the full transport
//! stack (QUIC quinn + TLS rustls + TUIC v5 framing + RFC 5705 exporter
//! auth + TCP/UDP sessions + heartbeat) — into the connect layer:
//! `TuicNodeSpec` (fail-closed field parsing from one decoded `proxies[]`
//! JSON value) → DNS resolve → crate `connect` (QUIC handshake + auth
//! frame, address by address) → typed tunnel.
//!
//! Unlike the Trojan/VMess/ss2022 slices the dispatcher performs NO TLS
//! upgrade itself: the crate owns the whole stack (the QUIC endpoint and
//! the auth exporter ride below the dispatcher). The dispatcher's role is
//! node configuration (Mihomo fields → crate options), DNS resolution,
//! error mapping and session lifecycle.
//!
//! # Transport surface (slice E remainder)
//!
//! Proven and served here:
//!
//! * **QUIC connect + auth** — [`connect_tuic`] resolves the node server
//!   (or the `ip` dial override) and calls the crate `connect` per
//!   resolved address. The crate auth is fire-and-forget (Mihomo
//!   semantics: write → FIN; the server validates asynchronously and
//!   closes/rejects later), so connect-time errors are transport-class
//!   ([`aeris_tuic::ErrorKind::Io`], incl. handshake timeouts): those try
//!   the next address (Happy-Eye-Balls style, `dial_transport`
//!   precedent); every other kind is authoritative on a reachable
//!   address (Trojan precedent).
//! * **TCP tunnel** — [`connect_tuic_tcp`] = connect + `dial_tcp`
//!   (Connect command → server response → raw duplex bytes), wrapped in
//!   [`TuicTcpTunnel`]. The connection owns the QUIC endpoint and MUST
//!   outlive the session — the wrapper enforces that ownership.
//! * **UDP** — server-driven, not config-driven: Mihomo hardcodes
//!   `UDP: true` on tuic cards (`af0c8cd6` `NewTuic`), the crate always
//!   exposes `TuicConnection::udp` → `UdpSessionManager::new_session`
//!   (Native = QUIC datagrams with fragmentation, Quic = unidirectional
//!   streams per packet — the `udp-relay-mode` mapping below). The
//!   server echoes the FIRST session's relay mode (SPEC §UDP relaying).
//!   No dispatcher-level gate — Mihomo parity.
//!
//! Fail-closed on what the stack cannot honour (Mihomo `TuicOption` @
//! `af0c8cd6`; срез A5 — полный паритет конфиг-поверхности):
//!
//! * `token` (TUIC v4 auth) — this slice is v5-only (crate surface) →
//!   [`ConnectError::Unsupported`] when present with content (D-A5-1).
//! * `fast-open` (TFO), `reduce-rtt` (0-RTT), `udp-over-stream` (UoT
//!   wrapping) — у quinn/крейта поверхности НЕТ →
//!   [`ConnectError::Unsupported`] when active (D-A5-2/D-A5-3/D-A5-5).
//! * `tls: false` — QUIC TLS is inherent to the protocol →
//!   [`ConnectError::Unsupported`] (Trojan precedent).
//! * TLS trust/profile fields (`skip-cert-verify`, `fingerprint`,
//!   `certificate`, `private-key`, `name-cert-verify`) — not consumed:
//!   the TLS configuration comes from the caller (`Arc<ClientConfig>`,
//!   Trojan/VMess precedent; прод-путь вызывающей стороны —
//!   [`tuic_client_tls`]); aeris-config shape-checks them.
//!
//! Implemented in A5 (полный паритет, D-A5-4..D-A5-8):
//!
//! * `disable-sni` — [`tuic_client_tls`]: `enable_sni = false` (SNI-
//!   расширение отсутствует) + skip-verify верификатор (Go-семантика
//!   tuic.go:230-233: `ServerName = ""` + `InsecureSkipVerify = true`,
//!   БЕЗУСЛОВНО после SNI-фолбэка).
//! * `ech-opts` — общий [`crate::ech`] парсер (паритет A4.4); ECH
//!   входит в TLS-конструкцию ([`tuic_client_tls`]).
//! * `congestion-controller` / `cwnd` / `bbr-profile` — карта на
//!   quinn-нативные CC ([`aeris_tuic::TransportTuning`], D-A5-6).
//! * `recv-window-conn` / `recv-window` / `max-open-streams` /
//!   `disable-mtu-discovery` / `max-udp-relay-packet-size` /
//!   `max-datagram-frame-size` — эффективные mihomo-значения →
//!   [`aeris_tuic::TransportTuning`] (D-A5-7).
//! * `udp-over-stream-version` — БЕЗУСЛОВНАЯ доменная валидация
//!   (паритет tuic.go:240-246; инертна — D-A5-5).
//!
//! # Mihomo field mapping (TuicOption, af0c8cd6)
//!
//! * `uuid` + `password` → the v5 credentials (secrets — never logged,
//!   Debug redacted). The UUID must be canonical `8-4-4-4-12` (the crate
//!   parser validates at spec time — fail before DNS).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / certificate name (empty/absent → `server`, Mihomo
//!   semantics).
//! * `ip` → dial-address override: the node server is resolved instead
//!   of `server` (Mihomo: `addr = JoinHostPort(option.Ip, port)`); the
//!   SNI still falls back to `server` (NOT `ip` — Mihomo semantics).
//! * `udp-relay-mode`: `"quic"` → [`UdpRelayMode::Quic`] (unidirectional
//!   streams); `""`/absent/`"native"` → [`UdpRelayMode::Native`]
//!   (QUIC datagrams). Documented strictness deviation: Mihomo silently
//!   maps ANY other string to NATIVE; this slice fails closed on unknown
//!   values (vmess `xudp` precedent — no hidden fallbacks).
//! * `alpn` (string array) → `ConnectOptions::alpn`; absent/null → the
//!   crate default `["h3"]` (Mihomo: nil → `["h3"]`); an EMPTY array is
//!   present and meaningful (Mihomo yaml decode keeps `alpn: []`
//!   distinct from absent → no ALPN extension).
//! * `heartbeat-interval` (int MILLISECONDS) → `ConnectOptions::
//!   heartbeat_interval`; absent/0 → 10s — the Mihomo default
//!   (`HeartbeatInterval <= 0 → 10000`), NOT the crate default 3s
//!   (documented deviation: Mihomo parity wins; Mihomo never disables
//!   the heartbeat). Negative/float → [`ConnectError::InvalidField`].
//!
//! # A5 parity (Mihomo `TuicOption` → крейт/rustls; D-A5-4..D-A5-8)
//!
//! * `disable-sni` (bool) → [`TuicNodeSpec::disable_sni`] — [`tuic_
//!   client_tls`]: нет SNI-расширения + skip-verify верификатор
//!   (БЕЗУСЛОВНО после SNI-фолбэка — переопределяет `sni`-поле,
//!   mihomo-семантика). false/отсутствие инертны.
//! * `ech-opts` (Mihomo `enable`-keyed gate) → [`TuicNodeSpec::ech`] —
//!   общий [`crate::ech::parse_ech`] (паритет A4.4); ECH входит в
//!   TLS-конструкцию ([`tuic_client_tls`]).
//! * `congestion-controller` (string) → [`TuicNodeSpec::cc`] (D-A5-6):
//!   `""`/отсутствие/неизвестное → `None` (NO-OP — паритет mihomo:
//!   switch без default-ветки сохраняет дефолт; РАСХОЖДЕНИЕ: дефолт
//!   mihomo = cubic с гибридным reno-стартом, дефолт quinn = чистый
//!   cubic); `cubic` → Cubic; `new_reno` → NewReno; `bbr`/`bbr_meta_v1`/
//!   `bbr_meta_v2` → Bbr. Не-строка → [`ConnectError::InvalidField`]
//!   (шейп-строгость — mihomo yaml-decode строг по типам).
//! * `cwnd` (int) → [`TuicNodeSpec::cwnd`] (0/отсутствие → 32 —
//!   mihomo-дефолт; отрицательный/float → InvalidField — строгость,
//!   прецедент heartbeat). Используется ТОЛЬКО в BBR-ветви (начальное
//!   окно = cwnd×1280 — D-A5-6).
//! * `bbr-profile` (string) — шейп-валидация (не-строка →
//!   InvalidField); значения {conservative, standard, aggressive} —
//!   ИНЕРТНЫ (у quinn нет концепции профиля; прецедент A4.1 hy2).
//! * `disable-mtu-discovery` (bool) → [`TuicNodeSpec::mtu_discovery_disabled`]
//!   (D-A5-7: у quinn дискавери ВКЛЮЧЁН по умолчанию — true отключает).
//! * `max-open-streams` (int; 0/отсутствие → 100) → эффективный
//!   incoming-лимит 1.1× (`n + ceil(n/10)`, tuic.go:204-205; дефолт
//!   100 → 110) → [`TuicNodeSpec::max_streams_incoming`]. Клиентский
//!   пул 0.9× (tuic.go:267-276) — в крейте пула НЕТ (архитектура
//!   mihomo, не фича протокола) — задокументировано.
//! * `recv-window-conn` (int; 0/отсутствие → 15728640) →
//!   [`TuicNodeSpec::stream_window`]; `recv-window` (int; 0/отсутствие
//!   → 67108864) → [`TuicNodeSpec::conn_window`] (D-A5-7 КОРРЕКЦИЯ:
//!   имена полей mihomo обманчивы — `recv-window-conn` есть quic-go
//!   STREAM-окно, `recv-window` — CONNECTION-окно; у quinn ОДИН VarInt
//!   на окно — MAX-семантика, initial/auto-tune — внутреннее дело
//!   quinn; РАСХОЖДЕНИЕ задокументировано).
//! * `max-udp-relay-packet-size` (0/отсутствие → 1252) +
//!   `max-datagram-frame-size` (0/отсутствие → relay+27; клэмп ≤1400) →
//!   эффективный кадр [`TuicNodeSpec::datagram_frame`] (D-A5-7:
//!   потолок Native-отправки = min(ёмкость path-MTU, кадр); дефолт
//!   1279; РАСХОЖДЕНИЕ сайзинга чанков — wire-совместимо).
//! * `udp-over-stream-version` (int; 0→1, {1,2} валидны, иное →
//!   InvalidField — БЕЗУСЛОВНО, паритет tuic.go:240-246) →
//!   [`TuicNodeSpec::uot_version`] (валидирован, инертен).
//!
//! Int-поля A5 (cwnd/окна/стримы/кадры): отрицательные/float →
//! [`ConnectError::InvalidField`] (задокументированное ужесточение:
//! mihomo молча конвертирует отрицательные в uint64-wrap — прецедент
//! heartbeat-строгости; D-A5-10 шейп-валидация fail-closed).
//!
//! Inert / not consumed (documented, no crate effect):
//!
//! * `request-timeout` — Mihomo v4-only knob (the v5 client ignores it);
//!   this slice is v5-only, so the field is inert exactly as in Mihomo
//!   v5 mode (not consumed, not rejected).
//! * `udp-over-stream-version` — валидируется БЕЗУСЛОВНО (D-A5-5);
//!   консумируется только когда UoT-поддержка приедет.
//! * `bbr-profile` — значения инертны (шейп валидируется; quinn без
//!   профилей).
//!
//! # Secret hygiene
//!
//! The UUID and the password are credential material: they are parsed
//! and used but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7; only field paths appear in errors; the
//! spec `Debug` is redacted).
//!
//! [`UdpRelayMode`]: aeris_tuic::UdpRelayMode

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use aeris_tuic::{
    CongestionController, ConnectOptions, ErrorKind, TransportTuning, TuicConnection, UdpRelayMode,
};
use rustls::ClientConfig;

use crate::ech::EchSpec;
use crate::{ConnectError, TargetSpec};

/// Mihomo default TUIC heartbeat interval (`HeartbeatInterval <= 0 →
/// 10000` ms, `af0c8cd6` `NewTuic`). The crate default (3s) is
/// deliberately overridden — Mihomo parity (module docs).
const MIHOMO_HEARTBEAT_DEFAULT: Duration = Duration::from_secs(10);

// --- A5 оракл-константы (mihomo `af0c8cd6` + metacubex/sing v0.5.9;
// значения вербатим из разведки 26.12 — журнал «A5 ИТОГИ РАЗВЕДКИ»): ---

/// Mihomo-дефолт `cwnd` (tuic.go:185-187: 0 → 32 датаграмм).
const MIHOMO_CWND_DEFAULT: u64 = 32;
/// Mihomo-дефолт `max-udp-relay-packet-size` (tuic.go:177-179: 0 → 1252).
const MIHOMO_MAX_UDP_RELAY_PACKET_DEFAULT: u64 = 1252;
/// Mihomo-дефолт `max-open-streams` (tuic.go:181-183: 0 → 100).
const MIHOMO_MAX_OPEN_STREAMS_DEFAULT: u64 = 100;
/// TUIC PacketOverHead v4 = v5 = 27 байт (оракул: CommandHead 2 +
/// ASSOC_ID 4 + LEN 2 + IPv6-ADDR 19, пустые поля).
const PACKET_OVER_HEAD: u64 = 27;
/// Клэмп `max-datagram-frame-size` (tuic.go:198-200: > 1400 → 1400).
const MIHOMO_MAX_DATAGRAM_FRAME_CLAMP: u64 = 1400;
/// quic-go дефолт STREAM-окна приёма (congestion.go:12 — MAX-семантика;
/// initial = max/10 — внутреннее дело quinn).
const MIHOMO_DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 15_728_640;
/// quic-go дефолт CONNECTION-окна приёма (congestion.go:13).
const MIHOMO_DEFAULT_CONNECTION_RECEIVE_WINDOW: u64 = 67_108_864;
/// BBR initial-packet-size константа (congestion.go:
/// `InitialMaxDatagramSize`; cwnd в датаграммах → initial_window в
/// байтах = cwnd×1280).
const MIHOMO_BBR_INITIAL_PACKET_SIZE: u64 = 1280;
/// UoT-версии (metacubex/sing@v0.5.9 `common/uot/protocol.go:12-14`).
const UOT_LEGACY_VERSION: u8 = 1;
/// UoT актуальная версия.
const UOT_VERSION: u8 = 2;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one TUIC v5 proxy node, sufficient to
/// establish a connection and tunnels. Built from validated config by
/// the caller; this layer does not re-validate the config schema (that
/// is `aeris-config`'s job) but re-checks field shapes fail-closed
/// (defence in depth, `TrojanNodeSpec` precedent).
#[derive(Clone)]
pub struct TuicNodeSpec {
    /// Client UUID credential (secret; never surfaced in diagnostics).
    uuid: String,
    /// Auth password (secret; never surfaced in diagnostics).
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at
    /// connect (also the SNI fallback — NOT the `ip` override).
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// TLS SNI / certificate name (Mihomo `sni`). `None` (or empty)
    /// defaults to [`Self::server`] (Mihomo semantics).
    pub server_name: Option<String>,
    /// Dial-address override (Mihomo `ip`): when set, this host is
    /// resolved and dialed instead of [`Self::server`]; the SNI still
    /// falls back to `server` (Mihomo semantics).
    pub dial_host: Option<String>,
    /// UDP relay mode (Mihomo `udp-relay-mode`; strict mapping, module
    /// docs).
    pub udp_relay_mode: UdpRelayMode,
    /// TLS ALPN protocols (Mihomo `alpn`). `None` → the crate default
    /// `["h3"]`; `Some(empty)` → no ALPN extension (Mihomo yaml decode
    /// keeps `alpn: []` distinct from absent).
    pub alpn: Option<Vec<String>>,
    /// TUIC heartbeat interval (Mihomo `heartbeat-interval` ms; Mihomo
    /// default 10s applied at parse time — module docs).
    pub heartbeat_interval: Duration,
    /// `disable-sni` (D-A5-4): [`tuic_client_tls`] — нет SNI-расширения
    /// и skip-verify верификатор (Go: `ServerName = ""` +
    /// `InsecureSkipVerify = true`, БЕЗУСЛОВНО после SNI-фолбэка).
    /// false/отсутствие инертны.
    pub disable_sni: bool,
    /// `ech-opts` (D-A5-8): общий [`crate::ech`] парсер (паритет
    /// A4.4); ECH входит в TLS-конструкцию ([`tuic_client_tls`]).
    pub ech: Option<EchSpec>,
    /// `congestion-controller` карта (D-A5-6): `None` — NO-OP (дефолт
    /// mihomo/quinn сохраняется; РАСХОЖДЕНИЕ: mihomo-дефолт = cubic с
    /// гибридным reno-стартом — задокументировано).
    pub cc: Option<CongestionController>,
    /// `cwnd` эффективное (0/отсутствие → 32 — mihomo-дефолт;
    /// отрицательный/float отклонены на разборе — строгость).
    /// Используется ТОЛЬКО в BBR-ветви (начальное окно = cwnd×1280).
    pub cwnd: u64,
    /// `recv-window-conn` эффективное (0/отсутствие → 15728640):
    /// quic-go STREAM-окно приёма (имена полей mihomo обманчивы —
    /// D-A5-7 КОРРЕКЦИЯ; у quinn ОДИН VarInt — MAX-семантика).
    pub stream_window: u64,
    /// `recv-window` эффективное (0/отсутствие → 67108864): quic-go
    /// CONNECTION-окно приёма (дефолт quinn = VarInt::MAX —
    /// выставляется ВСЕГДА для паритета).
    pub conn_window: u64,
    /// Эффективный incoming-лимит стримов (1.1× `max-open-streams`:
    /// n + ceil(n/10); дефолт 100 → 110 — tuic.go:204-205). Клиентский
    /// пул 0.9× — в крейте пула нет (задокументировано).
    pub max_streams_incoming: u32,
    /// `disable-mtu-discovery` (D-A5-7): у quinn дискавери ВКЛЮЧЁН по
    /// умолчанию — true отключает.
    pub mtu_discovery_disabled: bool,
    /// Эффективный размер кадра датаграммы (D-A5-7):
    /// `max-datagram-frame-size` или relay+27, клэмп ≤1400 (дефолт
    /// 1279). Потолок Native-отправки крейта = min(ёмкость path-MTU,
    /// кадр); РАСХОЖДЕНИЕ сайзинга чанков — wire-совместимо.
    pub datagram_frame: usize,
    /// `udp-over-stream-version` эффективное (валидирован, инертен —
    /// D-A5-5: 0→1, {1,2} валидны, иное отклонено на разборе).
    pub uot_version: u8,
    /// TLS-trust поля верхнего уровня (срез 12-40b, дефект C6 —
    /// паритет mihomo `component/ca`): `skip-cert-verify`/
    /// `fingerprint`/`name-cert-verify`/`certificate`/`private-key`
    /// ([`crate::tls_trust`]). Применяются в [`tuic_client_tls`] с
    /// композицией `disable-sni` (явный trust-верификатор
    /// приоритетнее skip-верификатора disable-sni — паритет Go
    /// `VerifyConnection` vs `InsecureSkipVerify`). Инертны при
    /// отсутствии. `Debug` редуцирует mTLS-пару.
    pub trust: crate::tls_trust::TrustFields,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`] (QUIC-
    /// поверхность: `ip-version` — фильтр резолва; `interface-name` —
    /// документированный разрыв C7).
    pub dial: crate::basic_dial::DialOptions,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for TuicNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the UUID and the password are credential material
        // (AGENTS §2).
        f.debug_struct("TuicNodeSpec")
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("dial_host", &self.dial_host)
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("alpn", &self.alpn)
            .field("heartbeat_interval", &self.heartbeat_interval)
            // A5 (не секретные — тюнинг/гейты; EchSpec сам печатает
            // длину ECHConfigList вместо байтов):
            .field("disable_sni", &self.disable_sni)
            .field("ech", &self.ech)
            .field("cc", &self.cc)
            .field("cwnd", &self.cwnd)
            .field("stream_window", &self.stream_window)
            .field("conn_window", &self.conn_window)
            .field("max_streams_incoming", &self.max_streams_incoming)
            .field("mtu_discovery_disabled", &self.mtu_discovery_disabled)
            .field("datagram_frame", &self.datagram_frame)
            .field("uot_version", &self.uot_version)
            // TrustFields сам печатает наличия (СЕКРЕТ — §2: mTLS-ключ).
            .field("trust", &self.trust)
            .field("dial", &self.dial)
            .field("target", &self.target)
            .finish()
    }
}

impl TuicNodeSpec {
    /// Build a [`TuicNodeSpec`] from one already-decoded `proxies[]`
    /// JSON value (as exposed by `aeris-config::ConfigDocument::proxies`).
    /// The destination `target` is supplied by the caller — routing is a
    /// separate concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): a missing/
    /// empty or non-canonical `uuid`, an empty `password`, a `token`
    /// (v4), an unknown `udp-relay-mode`, or a feature request the crate
    /// cannot honour (TFO/0-RTT/UoT/CC/quic-go tuning/ECH, `tls: false`)
    /// are rejected rather than silently downgraded.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // UUID: required canonical 8-4-4-4-12 string (the crate parser
        // validates — fail at spec time, before any DNS).
        let uuid = obj
            .get("uuid")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].uuid"))?;
        if uuid.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].uuid"));
        }
        aeris_tuic::wire::parse_uuid(uuid)
            .map_err(|_| ConnectError::InvalidField("proxies[].uuid"))?;

        // Password: required non-empty string (credential; the crate
        // surfaces an empty password only as a server-side rejection —
        // Aeris rejects it at parse time as a misconfiguration signal,
        // Trojan precedent).
        let password = obj
            .get("password")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].password"))?;
        if password.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].password"));
        }

        // Server identity (re-checked here; aeris-config validated the shape).
        let server = obj
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(ConnectError::InvalidField("proxies[].port"))?;

        // SNI (Mihomo: serverName = sni, fallback server; empty = absent).
        let server_name = crate::optional_nonempty_str(obj, "sni", "proxies[].sni")?;

        // Dial-address override (Mihomo `ip`; empty = absent → server).
        let dial_host = crate::optional_nonempty_str(obj, "ip", "proxies[].ip")?;

        // UDP relay mode (strict enum; module docs).
        let udp_relay_mode = parse_udp_relay_mode(obj)?;

        // ALPN (absent → crate default h3; empty array = present).
        let alpn = crate::optional_str_array(obj, "alpn", "proxies[].alpn")?;

        // Heartbeat (int ms; Mihomo default 10s at absent/zero).
        let heartbeat_interval = parse_heartbeat_interval(obj)?;

        // --- A5: паритет конфиг-поверхности (порядок — паритет
        // mihomo NewTuic: числовые поля → гейты → CC → UoT-версия →
        // ECH; при множественных ошибках приоритет почти совпадает) ---

        // Кадр датаграмм (D-A5-7, tuic.go:177-201): relay0 (0→1252) →
        // frame0 (0→relay0+27) → клэмп ≤1400.
        let relay0 = parse_positive_or_default(
            obj,
            "max-udp-relay-packet-size",
            MIHOMO_MAX_UDP_RELAY_PACKET_DEFAULT,
            "proxies[].max-udp-relay-packet-size",
        )?;
        let frame0 = parse_positive_or_default(
            obj,
            "max-datagram-frame-size",
            relay0 + PACKET_OVER_HEAD,
            "proxies[].max-datagram-frame-size",
        )?;
        // После клэмпса ≤1400 — граница usize достижима только на
        // 16-битных платформах (честный fail-closed).
        let datagram_frame = usize::try_from(frame0.min(MIHOMO_MAX_DATAGRAM_FRAME_CLAMP))
            .map_err(|_| ConnectError::InvalidField("proxies[].max-datagram-frame-size"))?;

        // Incoming-лимит стримов (tuic.go:181-183,204-205): n (0→100) →
        // 1.1× (n + ceil(n/10)). Граница u32 — garbage-guard
        // (mihomo int64 нигде не ограничен; нереалистичные значения —
        // задокументированное ужесточение).
        let max_open_streams = parse_positive_or_default(
            obj,
            "max-open-streams",
            MIHOMO_MAX_OPEN_STREAMS_DEFAULT,
            "proxies[].max-open-streams",
        )?;
        let max_streams_incoming = u32::try_from(max_open_streams + max_open_streams.div_ceil(10))
            .map_err(|_| ConnectError::InvalidField("proxies[].max-open-streams"))?;

        // cwnd (D-A5-6): mihomo-дефолт 32; консумируется только BBR-
        // ветвью (в connect_options).
        let cwnd = parse_positive_or_default(obj, "cwnd", MIHOMO_CWND_DEFAULT, "proxies[].cwnd")?;

        // Окна приёма (D-A5-7 КОРРЕКЦИЯ: recv-window-conn = STREAM,
        // recv-window = CONNECTION; дефолты — MAX-значения quic-go).
        let stream_window = parse_positive_or_default(
            obj,
            "recv-window-conn",
            MIHOMO_DEFAULT_STREAM_RECEIVE_WINDOW,
            "proxies[].recv-window-conn",
        )?;
        let conn_window = parse_positive_or_default(
            obj,
            "recv-window",
            MIHOMO_DEFAULT_CONNECTION_RECEIVE_WINDOW,
            "proxies[].recv-window",
        )?;

        // Bool-гейты (D-A5-4/D-A5-7): false/отсутствие инертны.
        let disable_sni = bool_gate(obj, "disable-sni", "proxies[].disable-sni")?;
        let mtu_discovery_disabled = bool_gate(
            obj,
            "disable-mtu-discovery",
            "proxies[].disable-mtu-discovery",
        )?;

        // CC-карта (D-A5-6) + bbr-profile шейп (значения инертны).
        let cc = parse_congestion_controller(obj)?;
        match obj.get("bbr-profile") {
            None | Some(serde_json::Value::Null) | Some(serde_json::Value::String(_)) => {}
            Some(_) => {
                return Err(ConnectError::InvalidField("proxies[].bbr-profile"));
            }
        }

        // UoT-версия (D-A5-5): БЕЗУСЛОВНАЯ доменная валидация.
        let uot_version = parse_uot_version(obj)?;

        // ech-opts (D-A5-8): общий парсер (паритет A4.4).
        let ech = crate::ech::parse_ech(obj)?;

        // C6 (срез 12-40b): TLS-trust поля верхнего уровня (паритет
        // `GetTLSConfig`; шейп/загрузка пары — на разборе, как у
        // референса).
        let trust = crate::tls_trust::TrustFields::parse(obj)?;
        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`crate::basic_dial`]).
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        // Feature requests the crate cannot honour (fail-closed, module docs).
        reject_unsupported(obj)?;

        // TLS: QUIC TLS is inherent to the protocol; plaintext is a
        // contradiction (Trojan precedent). Raw-value match: a non-bool
        // `tls` fails closed (no silent type downgrade).
        match obj.get("tls") {
            None | Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(true)) => {}
            Some(serde_json::Value::Bool(false)) => {
                return Err(ConnectError::Unsupported("tls (plaintext)"));
            }
            Some(_) => return Err(ConnectError::InvalidField("proxies[].tls")),
        }

        Ok(Self {
            uuid: uuid.to_owned(),
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            dial_host,
            udp_relay_mode,
            alpn,
            heartbeat_interval,
            disable_sni,
            ech,
            cc,
            cwnd,
            stream_window,
            conn_window,
            max_streams_incoming,
            mtu_discovery_disabled,
            datagram_frame,
            uot_version,
            trust,
            dial,
            target,
        })
    }

    /// The crate connect options (SNI fallback = server, Mihomo semantics;
    /// relay mode / ALPN / heartbeat overrides + A5 transport tuning).
    /// The spec parser already validated the credentials, so construction
    /// cannot fail in practice; the error path stays mapped for defence
    /// in depth.
    pub(crate) fn connect_options(&self) -> Result<ConnectOptions, ConnectError> {
        let mut opts = ConnectOptions::new(
            self.server_name
                .clone()
                .unwrap_or_else(|| self.server.clone()),
            &self.uuid,
            self.password.clone(),
        )
        .map_err(ConnectError::Tuic)?;
        opts = opts.with_udp_relay_mode(self.udp_relay_mode);
        if let Some(alpn) = &self.alpn {
            opts = opts.with_alpn(alpn.clone());
        }
        // Always set: the Mihomo default (10s) replaces the crate default
        // (3s) — module docs.
        opts = opts.with_heartbeat(self.heartbeat_interval);
        // A5 тюнинг: ЭФФЕКТИВНЫЕ mihomo-значения — выставляются
        // ВСЕГДА (паритет: mihomo выставляет эти параметры `quic.Config`
        // всегда; дефолты quinn иначе — D-A5-6/D-A5-7).
        let tuning = TransportTuning {
            congestion_controller: self.cc,
            // cwnd консумируется ТОЛЬКО в BBR-ветви (паритет mihomo:
            // cubic/new_reno-ветки cwnd игнорируют): начальное окно
            // (байты) = cwnd × 1280 (константа InitialMaxDatagramSize;
            // v2-приближение psz→1280 — задокументировано).
            bbr_initial_window: matches!(self.cc, Some(CongestionController::Bbr))
                .then(|| self.cwnd.saturating_mul(MIHOMO_BBR_INITIAL_PACKET_SIZE)),
            stream_receive_window: Some(self.stream_window),
            connection_receive_window: Some(self.conn_window),
            max_concurrent_streams: Some(self.max_streams_incoming),
            disable_mtu_discovery: self.mtu_discovery_disabled,
            max_datagram_frame_size: Some(self.datagram_frame),
        };
        opts = opts.with_tuning(tuning);
        Ok(opts)
    }

    /// The host to resolve and dial (Mihomo `ip` override, else `server`).
    pub(crate) fn dial_identity(&self) -> &str {
        self.dial_host.as_deref().unwrap_or(&self.server)
    }

    /// Активны ли TLS-переопределения узла (M-16е — паритет-программа:
    /// публичный гейт для вызывающей стороны, прецедент
    /// [`crate::hysteria2::Hysteria2NodeSpec::tls_overrides_active`] /
    /// [`crate::anytls::AnytlsNodeSpec::tls_overrides_active`] —
    /// решение владельца 01.01.2027): НЕактивный набор = общий
    /// TLS-конфиг вызывающей стороны — нулевое изменение поведения;
    /// активный (ECH/trust-поля/`disable-sni`) — пер-нода конфиг
    /// [`tuic_client_tls`]. TUIC-ОСОБЕННОСТЬ гейта: `disable-sni`
    /// КОНСТРУИРУЕТ TLS-конфиг иначе (SNI-расширение отключено +
    /// skip-верификатор — D-A5-4), поэтому входит в гейт (в отличие
    /// от Hysteria2/AnyTLS — там shadow-tls-колонки нет вовсе).
    #[must_use]
    pub fn tls_overrides_active(&self) -> bool {
        self.ech.is_some() || self.trust.is_active() || self.disable_sni
    }
}

// ---------------------------------------------------------------------------
// Config-shape helpers (static diagnostic paths — ConnectError discipline)
// ---------------------------------------------------------------------------

/// Strict bool field for feature gates: absent/null → false; present must
/// be a JSON bool (defence in depth over the aeris-config shape check).
fn bool_gate(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Неотрицательное int-поле (A5, D-A5-7/D-A5-10): отсутствующее/null/0 →
/// `default` (дефолт референса); положительное → значение;
/// отрицательное/float → [`ConnectError::InvalidField`] по `path`
/// (задокументированное ужесточение: mihomo молча конвертирует
/// отрицательные в uint64-wrap — прецедент heartbeat-строгости).
fn parse_positive_or_default(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    default: u64,
    path: &'static str,
) -> Result<u64, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(0) => Ok(default),
            Some(v) if v > 0 => Ok(v as u64),
            Some(_) | None => Err(ConnectError::InvalidField(path)),
        },
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Mihomo `congestion-controller` карта (D-A5-6): `""`/отсутствие/
/// неизвестное → `None` (NO-OP — паритет mihomo: switch без
/// default-ветки сохраняет дефолт quic-go; РАСХОЖДЕНИЕ: mihomo-дефолт
/// = cubic с гибридным reno-стартом, quinn-дефолт = чистый cubic);
/// известные значения → quinn-нативные CC. Не-строка →
/// [`ConnectError::InvalidField`] (шейп-строгость — mihomo
/// yaml-decode строг по типам).
fn parse_congestion_controller(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<CongestionController>, ConnectError> {
    match obj.get("congestion-controller") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => match s.as_str() {
            "cubic" => Ok(Some(CongestionController::Cubic)),
            "new_reno" => Ok(Some(CongestionController::NewReno)),
            "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => Ok(Some(CongestionController::Bbr)),
            // Неизвестное/пустое — NO-OP (паритет mihomo).
            _ => Ok(None),
        },
        Some(_) => Err(ConnectError::InvalidField(
            "proxies[].congestion-controller",
        )),
    }
}

/// Mihomo `udp-over-stream-version` (D-A5-5): БЕЗУСЛОВНАЯ доменная
/// валидация (паритет tuic.go:240-246 — mihomo валидирует при
/// конструировании НЕЗАВИСИМО от `udp-over-stream`-флага):
/// отсутствующее/null/0 → LegacyVersion (1); 1/2 — валидны;
/// иное → [`ConnectError::InvalidField`] (mihomo — ошибка
/// конструирования). Версия инертна (UoT сам отклонён) —
/// консумируется, когда UoT-поддержка приедет.
fn parse_uot_version(obj: &serde_json::Map<String, serde_json::Value>) -> Result<u8, ConnectError> {
    match obj.get("udp-over-stream-version") {
        None | Some(serde_json::Value::Null) => Ok(UOT_LEGACY_VERSION),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(0) | Some(1) => Ok(UOT_LEGACY_VERSION),
            Some(2) => Ok(UOT_VERSION),
            Some(_) | None => Err(ConnectError::InvalidField(
                "proxies[].udp-over-stream-version",
            )),
        },
        Some(_) => Err(ConnectError::InvalidField(
            "proxies[].udp-over-stream-version",
        )),
    }
}

/// Mihomo `udp-relay-mode` (strict enum): `"quic"` → Quic (unidirectional
/// streams); `""`/absent/`"native"` → Native (QUIC datagrams). Unknown
/// strings fail closed — documented strictness deviation from Mihomo's
/// silent fallback (module docs).
fn parse_udp_relay_mode(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<UdpRelayMode, ConnectError> {
    match obj.get("udp-relay-mode") {
        None | Some(serde_json::Value::Null) => Ok(UdpRelayMode::Native),
        Some(serde_json::Value::String(s)) => match s.as_str() {
            "" | "native" => Ok(UdpRelayMode::Native),
            "quic" => Ok(UdpRelayMode::Quic),
            _ => Err(ConnectError::InvalidField("proxies[].udp-relay-mode")),
        },
        Some(_) => Err(ConnectError::InvalidField("proxies[].udp-relay-mode")),
    }
}

/// Mihomo `heartbeat-interval` (int ms): absent/0 → the Mihomo default
/// 10s (`HeartbeatInterval <= 0 → 10000`); positive → the value;
/// negative/float → [`ConnectError::InvalidField`] (documented strictness
/// over Mihomo's silent clamp — a negative interval is a misconfiguration
/// signal).
fn parse_heartbeat_interval(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Duration, ConnectError> {
    match obj.get("heartbeat-interval") {
        None | Some(serde_json::Value::Null) => Ok(MIHOMO_HEARTBEAT_DEFAULT),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(v) if v > 0 => Ok(Duration::from_millis(v as u64)),
            Some(0) => Ok(MIHOMO_HEARTBEAT_DEFAULT),
            Some(_) => Err(ConnectError::InvalidField("proxies[].heartbeat-interval")),
            None => Err(ConnectError::InvalidField("proxies[].heartbeat-interval")),
        },
        Some(_) => Err(ConnectError::InvalidField("proxies[].heartbeat-interval")),
    }
}

/// Reject feature requests the stack cannot honour (fail-closed, module
/// docs; срез A5 — список сокращён: `disable-sni`/CC-тюнинг/окна/
/// MTUD/ECH реализованы с паритетом, см. module docs «A5 parity»).
/// Inert values (absent/null/empty strings/zero ints) pass. Field paths
/// are static literals (`ConnectError` discipline — no formatted
/// diagnostics).
fn reject_unsupported(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), ConnectError> {
    // TUIC v4 auth: this slice is v5-only (D-A5-1).
    if let Some(value) = obj.get("token") {
        match value {
            serde_json::Value::Null => {}
            serde_json::Value::String(s) if s.is_empty() => {}
            serde_json::Value::String(_) => {
                return Err(ConnectError::Unsupported("token (TUIC v4)"));
            }
            _ => return Err(ConnectError::InvalidField("proxies[].token")),
        }
    }
    // Bool feature requests без поверхности у quinn/крейта
    // (TFO / 0-RTT / UoT — D-A5-2/D-A5-3/D-A5-5): (key, message,
    // type-error path).
    for (key, msg, type_path) in [
        ("fast-open", "fast-open (TFO)", "proxies[].fast-open"),
        ("reduce-rtt", "reduce-rtt (0-RTT)", "proxies[].reduce-rtt"),
        (
            "udp-over-stream",
            "udp-over-stream (UoT)",
            "proxies[].udp-over-stream",
        ),
    ] {
        if bool_gate(obj, key, type_path)? {
            return Err(ConnectError::Unsupported(msg));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Connect paths (the crate owns the transport; dispatch owns config+DNS)
// ---------------------------------------------------------------------------

/// Establish and authenticate a TUIC v5 connection to `spec` using the
/// caller-supplied TLS configuration `tls`.
///
/// Flow: resolve the dial identity (`ip` override, else `server`) → crate
/// `connect` per resolved address (QUIC + TLS + auth frame). The crate
/// auth is fire-and-forget (Mihomo semantics), so connect-time errors are
/// transport-class ([`ErrorKind::Io`], incl. handshake timeouts): those
/// try the next address; every other kind is authoritative (module docs).
/// The returned connection owns the QUIC endpoint: it MUST outlive every
/// session derived from it (TCP tunnels via [`connect_tuic_tcp`], UDP via
/// [`TuicConnection::udp`]).
///
/// M-16е: шов нодного резолвера (`Option<&NodeResolver>` — профиль
/// `connect_node`, прецедент `hysteria2.rs`/`anytls.rs`/`trojan.rs`).
pub async fn connect_tuic(
    spec: &TuicNodeSpec,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&crate::NodeResolver>,
) -> Result<TuicConnection, ConnectError> {
    let opts = spec.connect_options()?;
    // C7 12-40c: фильтр семейств резолва (`ip-version`); QUIC-привязка
    // интерфейса — документированный разрыв C7. M-16е: шов нодного
    // резолвера (профиль `connect_node`).
    let addrs = crate::resolve_server_with(
        spec.dial_identity(),
        spec.port,
        spec.dial.ip_version,
        node_resolver,
    )
    .await?;
    // 12-43c N2 (документированный разрыв): QUIC-поверхность СЕРИЙНА —
    // `aeris-tuic` не имеет шва dial/handshake, гонка слитых QUIC-
    // хендшейков исказила бы семантику (авторитетный протокольный
    // отказ на доступном адресе). `tcp-concurrent` — TCP-поверхность;
    // шов dial/handshake — кандидат P-queue.
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        match aeris_tuic::connect(addr, Arc::clone(&tls), &opts).await {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if err.kind() != ErrorKind::Io {
                    // Protocol/config-class — authoritative on a reachable
                    // address (Trojan precedent).
                    return Err(ConnectError::Tuic(err));
                }
                last_err = Some(ConnectError::Tuic(err));
            }
        }
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// A TUIC TCP tunnel: connection + session. The connection owns the QUIC
/// endpoint (it MUST outlive the session); the wrapper enforces that
/// ownership — dropping the tunnel tears down both (session close is
/// best-effort, then the connection close).
pub struct TuicTcpTunnel {
    conn: TuicConnection,
    session: aeris_tuic::TcpSession,
}

impl TuicTcpTunnel {
    /// The underlying connection (UDP manager via [`TuicConnection::udp`],
    /// diagnostics).
    #[must_use]
    pub fn conn(&self) -> &TuicConnection {
        &self.conn
    }

    /// The tunnel session: duplex target bytes (`read`/`write`).
    #[must_use]
    pub fn session(&mut self) -> &mut aeris_tuic::TcpSession {
        &mut self.session
    }

    /// Gracefully close the session (idempotent). The connection stays
    /// usable for further tunnels.
    pub fn close(&mut self) {
        self.session.close();
    }
}

/// Establish a TUIC v5 TCP tunnel to `spec.target`: connect + `dial_tcp`
/// (Connect command → server response → raw duplex bytes).
///
/// A server dial refusal surfaces through the session-establishment error
/// (the tunnel already rides an established connection) — authoritative,
/// no cross-address retry. M-16е: шов нодного резолвера — прецедент
/// [`connect_tuic`].
pub async fn connect_tuic_tcp(
    spec: &TuicNodeSpec,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&crate::NodeResolver>,
) -> Result<TuicTcpTunnel, ConnectError> {
    let conn = connect_tuic(spec, tls, node_resolver).await?;
    let addr = tuic_target_address(&spec.target)?;
    let session = conn.dial_tcp(&addr).await.map_err(ConnectError::Tuic)?;
    Ok(TuicTcpTunnel { conn, session })
}

// ---------------------------------------------------------------------------
// TLS construction (A5: прод-путь вызывающей стороны — D-A5-4/D-A5-8)
// ---------------------------------------------------------------------------

/// Собрать TLS-конфиг дата-плоскости TUIC (прод-путь вызывающей
/// стороны; прецедент [`crate::hysteria2::hysteria2_client_tls`]):
/// браузерный профиль (порядки шифров/расширений) + ECH-режим (если
/// `ech-opts` активен — D-A5-8, общий [`crate::ech`]) + системный
/// траст-стек (fail-closed) + TLS-trust поля верхнего уровня
/// (срез 12-40b, C6 — [`crate::tls_trust`]).
///
/// `disable-sni` (D-A5-4; mihomo tuic.go:230-233): `enable_sni = false`
/// (SNI-расширение НЕ отправляется — публичное поле форка rustls) +
/// подмена верификатора на
/// [`crate::skip_verify::SkipVerifyDelegatedSignatures`] (Go
/// `InsecureSkipVerify = true`: цепь/имя не проверяются, подписи
/// делегированы провайдеру).
///
/// # Композиция с C6 trust-полями (паритет приоритета Go)
///
/// Go-конструкция: `GetTLSConfig` ставит `VerifyConnection`
/// (пин/имя-верификатор) + `InsecureSkipVerify = true`; `disable-sni`
/// добавляет `ServerName = ""`. Приоритет: `VerifyConnection`
/// ВЫПОЛНЯЕТСЯ даже при `InsecureSkipVerify` — явный trust-верификатор
/// (fingerprint/name-cert-verify/skip-cert-verify) ПРИОРИТЕТЕН над
/// skip-верификатором disable-sni. Имя сверки пина при `disable-sni` —
/// ПУСТОЕ (паритет `ServerName = ""`: проверка имени пропускается —
/// паритет x509-пустого DNSName).
///
/// QUIC-параметр транспорт-плоскости `server_name` (крейтовый
/// `ConnectOptions`) остаётся валидным (quinn требует валидное имя на
/// коннект); `enable_sni = false` глушит ТОЛЬКО TLS-расширение —
/// конфликт не возникает.
///
/// Краевой кейс (задокументирован): ECH + `disable-sni` — применены
/// ОБА механизма (форк: inner CH SNI гейтится `enable_sni`, outer CH
/// SNI = cover-name); mihomo-семантика той же комбинации так же
/// неоднозначна (Go `ServerName = ""` + ECH `ClientHandle` клонирует
/// конфиг). Стенд-раунд комбинацию не покрывает (честная фиксация).
///
/// # Errors
/// Ошибки [`crate::ech::resolve_ech_mode`] (см. там) +
/// [`aeris_tls::Error`] (траст-стоп/сборка) + [`crate::tls_trust`]
/// (траст-механизм) → [`ConnectError::Tls`] (сообщение несёт
/// категорию ошибки сборки, без секретов).
pub async fn tuic_client_tls(
    spec: &TuicNodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    // Имя DNS-вопроса динамического пути (D-A4.4-2): query-server-name
    // ?? sni ?? server (паритет mihomo `tlsConfig.ServerName` = sni ??
    // host).
    let fallback = spec.server_name.as_deref().unwrap_or(&spec.server);
    let ech_mode = crate::ech::resolve_ech_mode(spec.ech.as_ref(), fallback).await?;
    // C6: trust-поля верхнего уровня. Имя сверки пина при disable-sni
    // — ПУСТОЕ (паритет Go `ServerName = ""` — проверка имени
    // пропускается).
    let verify_name = if spec.disable_sni { "" } else { fallback };
    let trust = crate::tls_trust::build_trust(&spec.trust, verify_name)?;
    let mut tls = aeris_tls::system_client_config_with_trust(profile, shuffle, ech_mode, trust)
        .map_err(|e| ConnectError::Tls(std::io::Error::other(e.to_string())))?;
    if spec.disable_sni {
        // D-A5-4 (паритет tuic.go:230-233): SNI-расширение отключено.
        tls.enable_sni = false;
        // C6-композиция: skip-верификатор disable-sni — только если
        // явных trust-полей НЕТ (паритет приоритета: Go
        // `VerifyConnection` выполняется даже при
        // `InsecureSkipVerify = true` — trust-верификатор
        // приоритетнее; InsecureSkipVerify disable-sni влияет лишь на
        // путь дефолтной верификации).
        let has_trust_verifier = spec.trust.fingerprint.is_some()
            || spec.trust.name_cert_verify.is_some()
            || spec.trust.skip_cert_verify;
        if !has_trust_verifier {
            // D-30: провайдер выбирается явно (aws-lc-rs); алгоритмы
            // подписей — из того же провайдера.
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            tls.dangerous().set_certificate_verifier(Arc::new(
                crate::skip_verify::SkipVerifyDelegatedSignatures {
                    algorithms: provider.signature_verification_algorithms,
                },
            ));
        }
    }
    Ok(Arc::new(tls))
}

/// The target as a TUIC wire [`aeris_tuic::wire::Address`] (domain /
/// IPv4 / bracketed IPv6 + port — the crate parser validates; Mihomo
/// `JoinHostPort` semantics).
///
/// M-16е: публичный + реэкспорт — TUN-диалер консумирует строковое
/// назначение (прецедент [`crate::hysteria2::hysteria2_target_addr`]).
pub fn tuic_target_address(target: &TargetSpec) -> Result<aeris_tuic::wire::Address, ConnectError> {
    if target.host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    let joined = if target.host.parse::<Ipv6Addr>().is_ok() {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    aeris_tuic::wire::parse_host_port(&joined).map_err(ConnectError::Tuic)
}

// ---------------------------------------------------------------------------
// Tests (config-shape validation; no network required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target() -> TargetSpec {
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    /// Canonical test UUID (not a credential).
    const TEST_UUID: &str = "00000000-0000-0000-0000-000000000001";

    fn tuic_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("uuid".into(), json!(TEST_UUID));
        map.insert("password".into(), json!("test-password"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(443));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn minimal_spec_parses() {
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert!(spec.dial_host.is_none());
        assert_eq!(spec.udp_relay_mode, UdpRelayMode::Native);
        assert!(spec.alpn.is_none());
        // Mihomo default (10s), NOT the crate default (3s).
        assert_eq!(spec.heartbeat_interval, Duration::from_secs(10));
        assert_eq!(spec.dial_identity(), "node.example");
        // A5 эффективные дефолты (mihomo-паритет; D-A5-6/D-A5-7):
        assert!(!spec.disable_sni);
        assert!(spec.ech.is_none());
        assert_eq!(spec.cc, None); // NO-OP (дефолт сохраняется).
        assert_eq!(spec.cwnd, 32); // tuic.go:185-187.
        assert_eq!(spec.stream_window, 15_728_640); // 15 MB (MAX).
        assert_eq!(spec.conn_window, 67_108_864); // 64 MB (MAX).
        assert_eq!(spec.max_streams_incoming, 110); // 100 + ceil(100/10).
        assert!(!spec.mtu_discovery_disabled);
        assert_eq!(spec.datagram_frame, 1279); // 1252 + 27.
        assert_eq!(spec.uot_version, 1); // 0 → LegacyVersion.
    }

    /// M-16е: гейт `tls_overrides_active` — инертный набор молчит
    /// (нулевое изменение поведения — общий TLS вызывающей стороны);
    /// активный (ECH/trust-поле/`disable-sni`) — гейт срабатывает
    /// (пер-нода конфиг — гибрид вызывающей стороны; прецедент
    /// [`crate::hysteria2::Hysteria2NodeSpec::tls_overrides_active`]).
    /// TUIC-ОСОБЕННОСТЬ: `disable-sni` КОНСТРУИРУЕТ TLS иначе (D-A5-4)
    /// — входит в гейт.
    #[test]
    fn tls_overrides_gate_detects_active_set() {
        let inert = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert!(!inert.tls_overrides_active());

        let ech = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .expect("ech парсится");
        assert!(ech.tls_overrides_active());

        let trust = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "skip-cert-verify": true })),
            target(),
        )
        .expect("trust парсится");
        assert!(trust.tls_overrides_active());

        // TUIC-особЕННОСТЬ: disable-sni — активный гейт.
        let sni_off =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "disable-sni": true })), target())
                .expect("disable-sni парсится");
        assert!(sni_off.tls_overrides_active());
    }

    #[test]
    fn uuid_required_canonical() {
        let err = TuicNodeSpec::from_proxy_json(
            &json!({ "password": "p", "server": "n", "port": 443 }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        // Empty string.
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "uuid": "" })), target()).unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Non-canonical forms (no dashes, wrong length, trailing char).
        let trailing = format!("{TEST_UUID}x");
        for bad in [
            "not-a-uuid",
            "00000000000000000000000000000001",
            trailing.as_str(),
        ] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "uuid": bad })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::InvalidField(_)), "{bad}");
        }
    }

    #[test]
    fn password_required_nonempty() {
        let err = TuicNodeSpec::from_proxy_json(
            &json!({ "uuid": TEST_UUID, "server": "n", "port": 443 }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "password": "" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn sni_and_ip_mapping() {
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "sni": "cdn.example", "ip": "1.2.3.4" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
        assert_eq!(spec.dial_host.as_deref(), Some("1.2.3.4"));
        // The SNI fallback stays `server`, the dial identity is `ip`
        // (Mihomo semantics).
        assert_eq!(spec.dial_identity(), "1.2.3.4");
        // Empty ip = absent.
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "ip": "" })), target()).expect("ok");
        assert!(spec.dial_host.is_none());
    }

    #[test]
    fn udp_relay_mode_strict() {
        for (value, expected) in [
            ("quic", UdpRelayMode::Quic),
            ("native", UdpRelayMode::Native),
            ("", UdpRelayMode::Native),
        ] {
            let spec = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "udp-relay-mode": value })),
                target(),
            )
            .expect("ok");
            assert_eq!(spec.udp_relay_mode, expected, "{value}");
        }
        // Absent → Native (Mihomo default).
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.udp_relay_mode, UdpRelayMode::Native);
        // Unknown string fails closed (documented strictness deviation).
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "udp-relay-mode": "turbo" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Non-string fails closed.
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "udp-relay-mode": 1 })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn alpn_mapping() {
        // Absent → None (crate default ["h3"]).
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert!(spec.alpn.is_none());
        // Present list.
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "alpn": ["h3", "h3-29"] })), target())
                .expect("ok");
        assert_eq!(spec.alpn, Some(vec!["h3".to_owned(), "h3-29".to_owned()]));
        // Empty array is present (Mihomo yaml decode keeps it distinct).
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "alpn": [] })), target()).expect("ok");
        assert_eq!(spec.alpn, Some(vec![]));
        // Non-string element fails closed.
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "alpn": ["h3", 5] })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn heartbeat_interval_mapping() {
        // Positive ms.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "heartbeat-interval": 5000 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.heartbeat_interval, Duration::from_millis(5000));
        // 0 → Mihomo default 10s.
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "heartbeat-interval": 0 })), target())
                .expect("ok");
        assert_eq!(spec.heartbeat_interval, Duration::from_secs(10));
        // Negative fails closed (documented strictness).
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "heartbeat-interval": -1 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn token_v4_rejected() {
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "token": "legacy-token" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Empty token is inert.
        TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "token": "" })), target())
            .expect("inert token");
    }

    #[test]
    fn tls_plaintext_rejected() {
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        // Non-bool tls fails closed (no silent type downgrade).
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "tls": "false" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn unsupported_features_rejected() {
        // A5: BOЛЬШЕ не отклоняются (реализованы с паритетом — см.
        // a5_* тесты): disable-sni, disable-mtu-discovery,
        // congestion-controller, bbr-profile, макс-поля, окна, кадры,
        // udp-over-stream-version, ech-opts.
        // Bool feature requests без поверхности у quinn/крейта
        // (D-A5-2/D-A5-3/D-A5-5).
        for field in ["fast-open", "reduce-rtt", "udp-over-stream"] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: true })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
            // false is inert.
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: false })), target())
                .expect("inert bool");
            // Non-bool fails closed.
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: "true" })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::InvalidField(_)), "{field}");
        }
        // ech-opts активный — больше не отклоняется (парсится в EchSpec;
        // юнит-векторы парсинга — в crate::ech, здесь — проводка).
        TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .expect("ech parsed");
    }

    #[test]
    fn debug_redacts_secrets() {
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        let dbg = format!("{spec:?}");
        assert!(
            !dbg.contains(TEST_UUID),
            "spec debug must redact the uuid: {dbg}"
        );
        assert!(
            !dbg.contains("test-password"),
            "spec debug must redact the password: {dbg}"
        );
    }

    #[test]
    fn target_address_forms() {
        let v6 = TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        };
        let addr = tuic_target_address(&v6).expect("ok");
        assert!(matches!(addr, aeris_tuic::wire::Address::Ipv6(_, 443)));
        let v4 = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        };
        let addr = tuic_target_address(&v4).expect("ok");
        assert!(matches!(addr, aeris_tuic::wire::Address::Ipv4(_, 80)));
        let domain = TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        };
        let addr = tuic_target_address(&domain).expect("ok");
        assert!(matches!(addr, aeris_tuic::wire::Address::Domain { .. }));
        let empty = TargetSpec {
            host: String::new(),
            port: 80,
        };
        assert!(matches!(
            tuic_target_address(&empty),
            Err(ConnectError::InvalidTarget)
        ));
    }

    #[test]
    fn connect_options_built() {
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({
                "sni": "cdn.example",
                "udp-relay-mode": "quic",
                "alpn": ["h3"],
                "heartbeat-interval": 7000
            })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.server_name, "cdn.example");
        assert_eq!(opts.udp_relay_mode, UdpRelayMode::Quic);
        assert_eq!(opts.alpn, vec!["h3".to_owned()]);
        assert_eq!(opts.heartbeat_interval, Duration::from_millis(7000));
        // The password round-trips into the options (crate uses it for the
        // exporter; never logged).
        assert_eq!(opts.password, "test-password");
        // A5 тюнинг компонуется ВСЕГДА (эффективные mihomo-значения).
        assert_eq!(
            opts.tuning,
            aeris_tuic::TransportTuning {
                congestion_controller: None,
                bbr_initial_window: None,
                stream_receive_window: Some(15_728_640),
                connection_receive_window: Some(67_108_864),
                max_concurrent_streams: Some(110),
                disable_mtu_discovery: false,
                max_datagram_frame_size: Some(1279),
            }
        );
    }

    // --- A5: паритет конфиг-поверхности TuicOption (D-A5-4..D-A5-8,
    // D-54: буквально каждая ветка парсинга/деривации) ---

    /// [`TuicNodeSpec::cc`] — карта `congestion-controller` (D-A5-6):
    /// известные значения → quinn-нативные CC; `""`/отсутствие/
    /// неизвестное → None (NO-OP паритет); не-строка → InvalidField.
    #[test]
    fn a5_congestion_controller_mapping() {
        for (value, expected) in [
            ("cubic", Some(CongestionController::Cubic)),
            ("new_reno", Some(CongestionController::NewReno)),
            ("bbr", Some(CongestionController::Bbr)),
            ("bbr_meta_v1", Some(CongestionController::Bbr)),
            ("bbr_meta_v2", Some(CongestionController::Bbr)),
            // NO-OP ветви (паритет mihomo: switch без default-кейса).
            ("", None),
            ("xqc", None),
            ("CUBIC", None), // регистр значим (паритет Go-сравнения).
        ] {
            let spec = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "congestion-controller": value })),
                target(),
            )
            .expect("ok");
            assert_eq!(spec.cc, expected, "{value:?}");
        }
        // Absent/null → None.
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.cc, None);
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "congestion-controller": null })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.cc, None);
        // Не-строка → InvalidField (шейп-строгость).
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "congestion-controller": 1 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].congestion-controller")
        ));
    }

    /// `cwnd` (D-A5-6): 0/отсутствие → 32 (mihomo-дефолт); положительное
    /// → значение; отрицательное/float → InvalidField (строгость).
    #[test]
    fn a5_cwnd_mapping() {
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.cwnd, 32);
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "cwnd": 0 })), target()).expect("ok");
        assert_eq!(spec.cwnd, 32);
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "cwnd": 64 })), target()).expect("ok");
        assert_eq!(spec.cwnd, 64);
        for bad in [json!(-1), json!(1.5), json!("32")] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "cwnd": bad })), target())
                .unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].cwnd")),
                "{bad}"
            );
        }
    }

    /// BBR initial window — деривация ТОЛЬКО в BBR-ветви (паритет:
    /// mihomo cwnd консумируется BBR-sender-ами; cubic/new_reno cwnd
    /// игнорируют): initial = cwnd × 1280 (D-A5-6).
    #[test]
    fn a5_bbr_initial_window_derivation() {
        // BBR + cwnd=10 → 12800 байт.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "congestion-controller": "bbr", "cwnd": 10 })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.tuning.bbr_initial_window, Some(10 * 1280));
        // bbr_meta_v1 — та же деривация (оракул-константа 1280).
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "congestion-controller": "bbr_meta_v1", "cwnd": 7 })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.tuning.bbr_initial_window, Some(7 * 1280));
        // Не-BBR ветки: cwnd игнорируется (None даже при cwnd≠32).
        for cc in ["cubic", "new_reno"] {
            let spec = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "congestion-controller": cc, "cwnd": 10 })),
                target(),
            )
            .expect("ok");
            let opts = spec.connect_options().expect("options");
            assert_eq!(opts.tuning.bbr_initial_window, None, "{cc}");
        }
        // BBR без явного cwnd → дефолт 32 × 1280.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "congestion-controller": "bbr" })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.tuning.bbr_initial_window, Some(32 * 1280));
        // cc=None → bbr_initial_window=None (даже при cwnd≠32).
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "cwnd": 10 })), target()).expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.tuning.bbr_initial_window, None);
    }

    /// bbr-profile — шейп-валидация; значения инертны (D-A5-6: у quinn
    /// нет концепции профиля; прецедент A4.1).
    #[test]
    fn a5_bbr_profile_shape_inert() {
        // Любая строка принимается (включая неизвестные значения —
        // mihomo-паритет: Profile(profile) — тип-строка, конфиг
        // default-ветка).
        for value in ["conservative", "standard", "aggressive", "whatever"] {
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "bbr-profile": value })), target())
                .expect("shape ok");
        }
        // Пустая строка — инертна (паритет нулевого значения).
        TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "bbr-profile": "" })), target())
            .expect("empty inert");
        // Не-строка → InvalidField.
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "bbr-profile": 1 })), target())
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].bbr-profile")
        ));
    }

    /// Окна приёма (D-A5-7 КОРРЕКЦИЯ): recv-window-conn → STREAM,
    /// recv-window → CONNECTION; 0/отсутствие → MAX-дефолты (15/64 MB);
    /// отрицательное/float → InvalidField.
    #[test]
    fn a5_receive_windows_mapping() {
        // Явные значения (initial=max=значение — mihomo-ветка ненулевого
        // поля; quinn — один VarInt MAX-семантики).
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "recv-window-conn": 2_097_152, "recv-window": 8_388_608 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.stream_window, 2_097_152);
        assert_eq!(spec.conn_window, 8_388_608);
        // 0 → дефолты (MAX-значения quic-go).
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "recv-window-conn": 0, "recv-window": 0 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.stream_window, 15_728_640);
        assert_eq!(spec.conn_window, 67_108_864);
        // Отрицательные/float → InvalidField (строгость).
        for field in ["recv-window-conn", "recv-window"] {
            for bad in [json!(-1), json!(1.5), json!("x")] {
                let err = TuicNodeSpec::from_proxy_json(
                    &tuic_json(json!({ field: bad.clone() })),
                    target(),
                )
                .unwrap_err();
                assert!(
                    matches!(
                        err,
                        ConnectError::InvalidField(p)
                            if p == format!("proxies[].{field}").as_str()
                    ),
                    "{field} {bad}"
                );
            }
        }
        // Тюнинг получает эффективные значения ВСЕГДА.
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.tuning.stream_receive_window, Some(15_728_640));
        assert_eq!(opts.tuning.connection_receive_window, Some(67_108_864));
    }

    /// D-54 граница: огромные значения окон. Диспетчер принимает любое
    /// положительное i64 ( сквозной пропуск — защита в глубину: крейт
    /// `aeris-tuic` fail-closed'ится на границе VarInt при коннекте);
    /// за i64::MAX → `InvalidField` (serde_json хранит большие целые как
    /// u64, `as_i64` = None).
    #[test]
    fn a5_receive_windows_huge_values() {
        // Граница QUIC VarInt = 2^62−1.
        const VARINT_MAX: u64 = 4_611_686_018_427_387_903;
        // На границе и +1: диспетчер принимает, пропускает в тюнинг
        // (отказ — на стороне крейта при коннекте, InvalidConfig).
        for value in [VARINT_MAX, VARINT_MAX + 1] {
            let spec = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "recv-window-conn": value, "recv-window": value })),
                target(),
            )
            .expect("dispatcher accepts");
            assert_eq!(spec.stream_window, value, "value={value}");
            assert_eq!(spec.conn_window, value, "value={value}");
            let opts = spec.connect_options().expect("options");
            assert_eq!(opts.tuning.stream_receive_window, Some(value));
            assert_eq!(opts.tuning.connection_receive_window, Some(value));
        }
        // i64::MAX — последний положительный i64: принят.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "recv-window-conn": i64::MAX })),
            target(),
        )
        .expect("i64::MAX accepted");
        assert_eq!(spec.stream_window, i64::MAX as u64);
        // За i64::MAX → InvalidField (оба поля, обе границы).
        for field in ["recv-window-conn", "recv-window"] {
            for bad in [i64::MAX as u64 + 1, u64::MAX] {
                let err =
                    TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: bad })), target())
                        .unwrap_err();
                assert!(
                    matches!(
                        err,
                        ConnectError::InvalidField(p)
                            if p == format!("proxies[].{field}").as_str()
                    ),
                    "{field} {bad}"
                );
            }
        }
    }

    /// max-open-streams → incoming-лимит 1.1× (n + ceil(n/10);
    /// дефолт 100 → 110; tuic.go:204-205). Граница u32 —
    /// задокументированный garbage-guard.
    #[test]
    fn a5_max_open_streams_mapping() {
        // Absent → 100 → 110.
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.max_streams_incoming, 110);
        // Точные векторы формулы (оракул): n → n + ceil(n/10).
        for (n, expected) in [
            (1u64, 2u32),
            (7, 8),
            (10, 11),
            (50, 55),
            (99, 109),
            (100, 110),
        ] {
            let spec = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "max-open-streams": n })),
                target(),
            )
            .expect("ok");
            assert_eq!(spec.max_streams_incoming, expected, "n={n}");
        }
        // Отрицательное/float → InvalidField.
        for bad in [json!(-1), json!(1.5)] {
            let err = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "max-open-streams": bad })),
                target(),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                ConnectError::InvalidField("proxies[].max-open-streams")
            ));
        }
        // Garbage-guard: 1.1× за границей u32 → InvalidField
        // (математически: n > u32::MAX × 10/11).
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "max-open-streams": u64::MAX })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].max-open-streams")
        ));
    }

    /// Кадр датаграмм (D-A5-7, tuic.go:177-201): relay0 (0→1252) →
    /// frame0 (0→relay0+27) → клэмп ≤1400; дефолт 1279.
    #[test]
    fn a5_datagram_frame_mapping() {
        // Дефолт: 1252 + 27 = 1279.
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.datagram_frame, 1279);
        // relay=1000, frame absent → 1000 + 27 = 1027 (< 1400).
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "max-udp-relay-packet-size": 1000 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.datagram_frame, 1027);
        // relay=2000 (большой), frame absent → 2027 → клэмп 1400.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "max-udp-relay-packet-size": 2000 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.datagram_frame, 1400);
        // frame=5000 → клэмп 1400 (пере-дивация relay не консумируется
        // Native-отправкой крейта — задокументировано).
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "max-datagram-frame-size": 5000 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.datagram_frame, 1400);
        // frame=1400 — граница клэмпса (принимается как есть).
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "max-datagram-frame-size": 1400 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.datagram_frame, 1400);
        // frame=1401 → клэмп 1400.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "max-datagram-frame-size": 1401 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.datagram_frame, 1400);
        // Отрицательные/float → InvalidField (оба поля).
        for field in ["max-udp-relay-packet-size", "max-datagram-frame-size"] {
            for bad in [json!(-1), json!(1.5)] {
                let err = TuicNodeSpec::from_proxy_json(
                    &tuic_json(json!({ field: bad.clone() })),
                    target(),
                )
                .unwrap_err();
                assert!(
                    matches!(
                        err,
                        ConnectError::InvalidField(p) if p == format!("proxies[].{field}").as_str()
                    ),
                    "{field} {bad}"
                );
            }
        }
    }

    /// Bool-гейты A5: disable-sni (D-A5-4) + disable-mtu-discovery
    /// (D-A5-7) — true → поле спеки, false/отсутствие инертны,
    /// не-булев → InvalidField.
    #[test]
    fn a5_bool_gates() {
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "disable-sni": true, "disable-mtu-discovery": true })),
            target(),
        )
        .expect("ok");
        assert!(spec.disable_sni);
        assert!(spec.mtu_discovery_disabled);
        // false — инертно.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "disable-sni": false, "disable-mtu-discovery": false })),
            target(),
        )
        .expect("ok");
        assert!(!spec.disable_sni);
        assert!(!spec.mtu_discovery_disabled);
        // Не-булевы → InvalidField.
        for field in ["disable-sni", "disable-mtu-discovery"] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: "true" })), target())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::InvalidField(p) if p == format!("proxies[].{field}").as_str()
                ),
                "{field}"
            );
        }
        // MTU-тюнинг доходит до крейта.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "disable-mtu-discovery": true })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options().expect("options");
        assert!(opts.tuning.disable_mtu_discovery);
    }

    /// udp-over-stream-version (D-A5-5): БЕЗУСЛОВНАЯ доменная
    /// валидация (паритет tuic.go:240-246): 0/отсутствие → 1 (Legacy);
    /// 1/2 валидны; иное → InvalidField.
    #[test]
    fn a5_uot_version_domain() {
        // Absent/null/0 → LegacyVersion.
        for value in [json!(null), json!(0)] {
            let spec = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "udp-over-stream-version": value })),
                target(),
            )
            .expect("ok");
            assert_eq!(spec.uot_version, 1, "{value}");
        }
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.uot_version, 1);
        // 1/2 — валидны.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "udp-over-stream-version": 1 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.uot_version, 1);
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "udp-over-stream-version": 2 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.uot_version, 2);
        // Иное доменное/шейп → InvalidField.
        for bad in [json!(3), json!(-1), json!(1.5), json!("1")] {
            let err = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "udp-over-stream-version": bad })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::InvalidField("proxies[].udp-over-stream-version")
                ),
                "{bad}"
            );
        }
    }

    /// ech-opts WIRING (D-A5-8): активный блок → [`EchSpec`] (общий
    /// парсер A4.4); инертные варианты → None. Юнит-векторы парсинга —
    /// в `crate::ech`.
    #[test]
    fn a5_ech_wiring() {
        // Инертные варианты.
        for extra in [
            json!({}),
            json!({ "ech-opts": null }),
            json!({ "ech-opts": { "enable": false } }),
            json!({ "ech-opts": {} }),
        ] {
            let spec =
                TuicNodeSpec::from_proxy_json(&tuic_json(extra.clone()), target()).expect("inert");
            assert!(spec.ech.is_none(), "expected inert for {extra}");
        }
        // Активный блок со статикой.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "ech-opts": { "enable": true, "config": "YWJjZA==" } })),
            target(),
        )
        .expect("ok");
        let ech = spec.ech.expect("active");
        assert_eq!(ech.config, Some(b"abcd".to_vec()));
    }

    /// [`TuicNodeSpec`] Debug: A5-поля видны, секреты — по-прежнему
    /// redacted (гигиена §2).
    #[test]
    fn a5_debug_shows_tuning_redacts_secrets() {
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({
                "congestion-controller": "bbr",
                "cwnd": 10,
                "disable-sni": true
            })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        // debug_struct печатает имена полей без кавычек.
        assert!(dbg.contains("Bbr"));
        assert!(dbg.contains("cwnd: 10"));
        assert!(dbg.contains("disable_sni: true"));
        assert!(!dbg.contains(TEST_UUID));
        assert!(!dbg.contains("test-password"));
    }

    // --- A5: tuic_client_tls (D-A5-4/D-A5-8; прод-путь вызывающей
    // стороны — прецедент a44_hysteria2_client_tls_* тестов) ---

    /// Валидный рукоделный EchConfigList — тот же лэйаут, что фикстур
    /// в `crate::ech`/`aeris-tls` (V18 0xFE0D, kem P256 0x0010,
    /// HKDF-SHA256 0x0001, AES-128-GCM 0x0001, public_name
    /// "example.com", без расширений). Дублирование фикстура —
    /// тестовое (не API).
    fn ech_fixture() -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(0x00); // config_id
        contents.extend_from_slice(&[0x00, 0x10]); // kem: DHKEM_P256_HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x41]); // public_key length: 65
        contents.push(0x04); // uncompressed P-256 point format
        contents.extend(std::iter::repeat_n(0u8, 64)); // placeholder key bytes
        contents.extend_from_slice(&[0x00, 0x04]); // suites list length: 4
        contents.extend_from_slice(&[0x00, 0x01]); // kdf: HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x01]); // aead: AES_128_GCM
        contents.push(0x00); // maximum_name_length
        contents.push(0x0B); // public_name length: 11
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&[0x00, 0x00]); // no extensions
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0xFE, 0x0D]); // EchVersion::V18
        payload.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        payload.extend_from_slice(&contents);
        let mut list = Vec::new();
        list.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        list.extend_from_slice(&payload);
        list
    }

    #[tokio::test]
    async fn a5_tuic_client_tls_inert_builds_plain() {
        // Инертный спек → обычный конфиг (браузерный пресет применён);
        // SNI включён (дефолт форка).
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        let tls = tuic_client_tls(&spec, None, false).await.expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
        assert!(!tls.browser_grease);
        assert!(tls.enable_sni);
    }

    #[tokio::test]
    async fn a5_tuic_client_tls_disable_sni_builds() {
        // D-A5-4: disable-sni → enable_sni=false (SNI-расширение
        // отсутствует) + подмена верификатора (напрямую
        // не наблюдаема — конструируемость проверена здесь,
        // семантика skip — паритет A4.3 realm). БЕЗУСЛОВНО после
        // SNI-фолбэка (переопределяет sni-поле).
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "disable-sni": true, "sni": "cdn.example" })),
            target(),
        )
        .expect("ok");
        let tls = tuic_client_tls(&spec, None, false).await.expect("build");
        assert!(!tls.enable_sni);
    }

    #[tokio::test]
    async fn a5_tuic_client_tls_static_ech_builds() {
        // D-A5-8: активный ech-opts со статикой → конфиг собран С ECH
        // (без DNS-пути); TLS 1.3-пин — гарантия форка (with_ech).
        use base64::Engine as _;
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(ech_fixture());
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "ech-opts": { "enable": true, "config": config_b64 } })),
            target(),
        )
        .expect("parse");
        let tls = tuic_client_tls(&spec, None, false).await.expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
    }

    #[tokio::test]
    async fn a5_tuic_client_tls_disable_sni_with_ech_builds() {
        // Краевой кейс (задокументирован): ECH + disable-sni — оба
        // механизма применены (конструируемость).
        use base64::Engine as _;
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(ech_fixture());
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({
                "disable-sni": true,
                "ech-opts": { "enable": true, "config": config_b64 }
            })),
            target(),
        )
        .expect("parse");
        let tls = tuic_client_tls(&spec, None, false).await.expect("build");
        assert!(!tls.enable_sni);
    }

    // --- C6 (срез 12-40b): TLS-trust поля верхнего уровня спеки
    // (паритет mihomo `component/ca` — `crate::tls_trust`).

    /// Валидный 32-байтный SHA-256 пин (64 hex-нуля).
    const C6_FP32: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    /// Trust-ключи разобраны через `from_proxy_json` (шейп/загрузка
    /// пары — на разборе конфига; паритет Go `GetTLSConfig`).
    #[test]
    fn c6_trust_fields_parse() {
        // skip-cert-verify: строгий bool.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "skip-cert-verify": true })),
            target(),
        )
        .expect("ок");
        assert!(spec.trust.skip_cert_verify);
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "skip-cert-verify": 1 })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // fingerprint: браузерный ключ отклонён на разборе; валидный
        // hex принят.
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "fingerprint": "firefox" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "fingerprint": C6_FP32 })), target())
                .expect("ок");
        assert_eq!(spec.trust.fingerprint, Some([0u8; 32]));
        // mTLS-пара + несовпадение ключа сертификату (паритет
        // Go `X509KeyPair` — падение на загрузке конфига).
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let key_b = rcgen::KeyPair::generate().expect("rcgen key");
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({
                "certificate": certified.cert.pem(),
                "private-key": key_b.serialize_pem(),
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Tls(_)));
    }

    /// TLS-билдер с trust-полями (пин + mTLS-пара) → конфиг собран.
    #[tokio::test]
    async fn c6_tuic_client_tls_builds_with_trust() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({
                "fingerprint": C6_FP32,
                "certificate": certified.cert.pem(),
                "private-key": certified.signing_key.serialize_pem(),
            })),
            target(),
        )
        .expect("parse");
        let tls = tuic_client_tls(&spec, None, false).await.expect("build");
        assert!(tls.enable_sni);
    }

    /// Композиция `disable-sni` + trust-поля (паритет приоритета Go:
    /// `VerifyConnection` выполняется даже при `InsecureSkipVerify` —
    /// явный trust-верификатор приоритетнее skip-верификатора
    /// disable-sni): билд успешен, SNI-расширение отключено.
    #[tokio::test]
    async fn c6_tuic_client_tls_disable_sni_with_trust_builds() {
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "disable-sni": true, "fingerprint": C6_FP32 })),
            target(),
        )
        .expect("parse");
        let tls = tuic_client_tls(&spec, None, false).await.expect("build");
        assert!(!tls.enable_sni);
    }
}
