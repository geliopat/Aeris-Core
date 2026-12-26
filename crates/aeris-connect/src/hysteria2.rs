//! Hysteria2 node dispatch slice (PROTO-02, P1 slice D remainder).
//!
//! Wires the proven [`aeris_hysteria2`] crate — which owns the full
//! transport stack (QUIC quinn + TLS rustls + auth h3 + obfuscation
//! salamander/gecko + CC brutal/bbr/reno + TCP/UDP sessions) — into the
//! connect layer: `Hysteria2NodeSpec` (fail-closed field parsing from one
//! decoded `proxies[]` JSON value) → DNS resolve → crate `connect`
//! (QUIC handshake + auth, address by address) → typed tunnel.
//!
//! Unlike the Trojan/VMess/ss2022 slices the dispatcher performs NO TLS
//! upgrade itself: the crate owns the whole stack (the UDP socket is
//! created inside the crate and the obfuscation wrapper sits below QUIC).
//! The dispatcher's role is node configuration (Mihomo fields → crate
//! options), DNS resolution, error mapping and session lifecycle.
//!
//! # Transport surface (slice D remainder)
//!
//! Proven and served here:
//!
//! * **QUIC connect + auth** — [`connect_hysteria2`] resolves the node
//!   server and calls the crate `connect` per resolved address.
//!   Transport-class errors ([`aeris_hysteria2::ErrorKind::Io`] — which
//!   includes handshake timeouts, the crate folds them into Io) try the
//!   next address (Happy-Eye-Balls style, `dial_transport` precedent);
//!   protocol-class errors (`AuthFailed`, `Unsupported`, `InvalidConfig`,
//!   …) are authoritative on a reachable address (no cross-family retry,
//!   Trojan precedent).
//! * **TCP tunnel** — [`connect_hysteria2_tcp`] = connect + `dial_tcp`
//!   (request/response `0x401` handshake + raw duplex bytes), wrapped in
//!   [`Hysteria2TcpTunnel`]. The connection owns the QUIC endpoint and
//!   MUST outlive the session — the wrapper enforces that ownership.
//! * **UDP** — server-driven, not config-driven: Mihomo hardcodes
//!   `UDP: true` on hysteria2 cards (`af0c8cd6` `NewHysteria2`), the real
//!   gate is the auth response (`Hysteria-UDP` → `AuthInfo::udp_enabled`).
//!   Access: [`Hysteria2Connection::udp`] → `UdpSessionManager::
//!   new_session` → per-datagram addressing (`UdpSession::send(data,
//!   "host:port")` / `recv() -> UdpRecv`). No dispatcher-level gate —
//!   Mihomo parity.
//!
//! Fail-closed on everything else (Mihomo `Hysteria2Option` @ `af0c8cd6`):
//!
//! * `ports` / `hop-interval` (port hopping) — срез A4.2: парсятся с
//!   ТОЧНЫМ паритетом mihomo (`utils.NewUnsignedRanges[uint16]` +
//!   `NewUnsignedRange[uint64]` + клэмп-нормализация @ `af0c8cd6`
//!   `hysteria2.go:237-268`; [`parse_port_union`] / [`parse_hop_interval`]);
//!   невалидное содержимое → [`ConnectError::InvalidField`]. Отклонение
//!   (задокументировано): интервал > 100 лет → ошибка (в Go
//!   `time.Duration` переполнился бы отрицательным значением).
//!   `realm-opts` активен + порты → взаимоисключение (sing-quic
//!   `client.go:116-118`) → [`ConnectError::InvalidField`] на `ports`.
//! * `realm-opts` — срез A4.3: Mihomo `enable`-keyed gate (`af0c8cd6`:
//!   active ONLY when `enable: true`; `enable: false`/absent = inert);
//!   активный блок парсится в [`RealmSpec`] и проводится через
//!   [`connect_hysteria2`] → [`aeris_hysteria2::connect_realm`] (NAT-
//!   traversal; см. «Realm-режим (A4.3)» ниже).
//! * `ech-opts` — срез A4.4: Mihomo `enable`-keyed gate (`af0c8cd6`:
//!   active ONLY when `enable: true`); активный блок парсится в
//!   [`EchSpec`] и проводится через [`hysteria2_client_tls`] (ECH
//!   входит в КОНСТРУКЦИЮ `ClientConfig` — пост-фактум-инъекция
//!   невозможна в rustls-форке; см. «ECH-режим (A4.4)» ниже).
//! * `tls: false` — QUIC TLS is inherent to the protocol →
//!   [`ConnectError::Unsupported`] (Trojan precedent).
//! * TLS trust/profile fields УЗЛА (`skip-cert-verify`, `fingerprint`,
//!   `certificate`, `private-key`, `name-cert-verify`, `alpn`) — not
//!   consumed: the QUIC TLS configuration comes from the caller
//!   (`Arc<ClientConfig>`, Trojan/VMess precedent; the crate forces the
//!   protocol-mandated `h3` ALPN); aeris-config shape-checks them.
//!   ВЛОЖЕННЫЕ поля `realm-opts.*` (sni/skip-cert-verify/alpn/...) —
//!   консумируются: контроль-канал realm (см. «Realm-режим (A4.3)»).
//!
//! # Mihomo field mapping (Hysteria2Option, af0c8cd6)
//!
//! * `password` → the auth password (secret — never logged, Debug
//!   redacted).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / certificate name (empty/absent → `server`, Mihomo
//!   semantics).
//! * `obfs` (`""`/absent → none; `salamander`/`gecko`) + `obfs-password`
//!   (required non-empty when obfs is set — Mihomo errors "missing obfs
//!   password") + `obfs-min-packet-size` / `obfs-max-packet-size` (gecko;
//!   0/absent → crate defaults) → [`ObfsConfig`]. The obfuscation PSK is
//!   SEPARATE from the auth password (official config semantics).
//! * `handshake-timeout` (int seconds) → `ConnectOptions::
//!   handshake_timeout`; absent/0 → crate default 10s (Mihomo Go zero
//!   value = default); negative → [`ConnectError::InvalidField`].
//! * `up` / `down` (Mihomo `utils.StringToBps` @ `af0c8cd6`
//!   `common/utils/mbps.go`) → bytes/s: `up` → `CcConfig::max_tx`
//!   (brutal TX; референс `SendBPS`), `down` → `ConnectOptions::
//!   client_rx` (`Hysteria-CC-RX`). Парсер — точный паритет семантики
//!   референса (см. [`string_to_bps`]); невалидная строка → 0 = «не
//!   задано» (семантика референса, не ошибка).
//! * `cwnd` (int; Mihomo 0 → 32 датаграмм, `congestion.go:17-19`) →
//!   `CcConfig::cwnd_packets` (BBR initial window крейта = cwnd × MTU —
//!   та же единица измерения, референс `NewBbrSender`).
//! * `bbr-profile` (string) — валидируется как набор референса
//!   {conservative, standard, aggressive} (пусто = отсутствует); в нашем
//!   стеке ИНЕРТНО: quinn-proto `BbrConfig` не экспонирует профили
//!   (отклонение 4 доки `aeris-hysteria2::cc`; CC — локальное решение
//!   отправителя, на wire не влияет). Неизвестное значение — как у
//!   референса (`configForProfile` default-ветка = standard): принимается.
//! * `udp-mtu` (int; 0/absent → `None` = адаптивный путь крейта) →
//!   `ConnectOptions::udp_mtu` (проактивная фрагментация UDP-сессий).
//! * `initial/max-stream-receive-window`, `initial/max-connection-
//!   receive-window` (int; 0/absent → `None` = дефолт quinn) →
//!   `ConnectOptions::stream_receive_window` / `connection_receive_window`:
//!   quinn — одно значение на окно (нет initial/max-авто тюнинга quic-go);
//!   маппинг: max первым, затем initial (задокументированное приближение).
//!
//! # Realm-режим (A4.3): `realm-opts` → NAT-traversal
//!
//! Активный `realm-opts` (`enable: true`) парсится в [`RealmSpec`]
//! (mihomo `Hysteria2RealmOption` @ `af0c8cd6`) и проводиться через
//! [`connect_hysteria2`] → [`aeris_hysteria2::connect_realm`]:
//!
//! * **Парсинг** ([`parse_realm`], D-A4.3-3): `server-url` — валидация
//!   паритетом Go `net/url.Parse` (оракул-векторы; схема строго
//!   http/https — задокументированное ужесточение: Go падает позже, на
//!   dial); `realm-id` — обязательный непустой; `token` — любая строка
//!   (пуст допустим — паритет: сервер ответит 401); `stun-servers` —
//!   []string, разбор записей паритетом [`aeris_hysteria2::parse_stun_server`]
//!   (дефолт 3478); `sni`/`skip-cert-verify`/`alpn` — контроль-TLS;
//!   `fingerprint`/`name-cert-verify`/`certificate`/`private-key` —
//!   шейп-гейты + D-A4.3-2 (ниже). `IPVersion` mihomo не экспонирует → 0.
//! * **D-A4.3-2 (TLS контроль-канала)**: `http` — без TLS (полная
//!   поддержка; официальный realm-сервер без сертификата = plain HTTP);
//!   `https` — системный траст-стек (`rustls-native-certs`, fail-closed
//!   при пустом), `sni` (пусто → хост URL) как ServerName, `alpn`
//!   (не задан → `["http/1.1"]`; согласованный ≠ http/1.1 → крейтовый
//!   fail-closed гейт). `skip-cert-verify` — верификатор: цепь/имя не
//!   проверяются, хендшейк-подписи — делегированы алгоритмам провайдера
//!   (паритет Go `InsecureSkipVerify`: подписи Go проверяет всегда).
//!   `fingerprint` (шейп: не браузерный ключ, hex после срезания ':' →
//!   ровно 32 байта — паритет `NewFingerprintVerifier`, ошибка на
//!   загрузке конфига при ЛЮБОЙ схеме), `name-cert-verify`,
//!   `certificate`, `private-key`: при `https` и непустом значении →
//!   [`ConnectError::Unsupported`] с путём поля (ВИДИМЫЙ задокументированный
//!   разрыв: leaf-pinning/имя/PEM-механизм mihomo — скваозный, в workspace
//!   не существует; rustls-pemfile НЕ в локе — D-35). При `http` —
//!   инертны (паритет: mihomo TLS-конфиг для http-схемы не применяется;
//!   отклонение: PEM-шейп `certificate`/`private-key` mihomo валидирует
//!   и при http — физический блокер, см. выше).
//! * **Подключение** ([`connect_hysteria2_realm`]): адрес узла НЕ
//!   диалится (паритет `offerNewRealm`: QUIC — на peer-адрес из punch);
//!   резолв control-хоста + STUN-серверов (порядок записей сохранён;
//!   семейственный фильтр — внутри крейта) → [`aeris_hysteria2::RealmConfig`]
//!   → крейт. Ошибки крейта → [`ConnectError::Hysteria2`] (единая
//!   попытка: итерация control-адресов — внутри крейтового транспорта).
//! * **Взаимоисключение** с портами (sing-quic `client.go:116-118`):
//!   активный realm + порты → [`ConnectError::InvalidField`] (`ports`)
//!   — проверяется ДО парсинга realm.
//! * **Секреты**: `token` — не логируется и не входит в диагностику
//!   (Debug [`RealmSpec`] скрывает токен).
//!
//! # ECH-режим (A4.4): `ech-opts` → Encrypted Client Hello
//!
//! Активный `ech-opts` (`enable: true`) парсится в [`EchSpec`]
//! (mihomo `ECHOptions` @ `af0c8cd6` `adapter/outbound/ech.go`):
//!
//! * **Парсинг** ([`parse_ech`], D-A4.4-1): `config` — строка
//!   (base64-декод ПРИ ПАРСИНГЕ, ранняя валидация; невалидный base64 →
//!   [`ConnectError::InvalidField`]; пустая строка → `None` = динамический
//!   путь, паритет `!= ""`-гейта mihomo); `query-server-name` — строка
//!   (пустая → `None`, паритет-перекрытие имени DNS-вопроса).
//!   ECHConfigList — публичные данные DNS-зоны (не секрет), но Debug
//!   [`EchSpec`] печатает только длину (гигиена диагностики).
//! * **Источник байтов** (D-A4.4-2, приоритет mihomo): `config` непустой
//!   → статика; иначе → DNS HTTPS/SVCB (тип 65) запрос по имени
//!   `query-server-name ?? server_name ?? server` (паритет
//!   `tlsConfig.ServerName` = sni ?? host mihomo; БЕЗ port-префикса
//!   RFC 9460 §9.1 — задокументированное расхождение). DNS-механика —
//!   [`aeris_dns::resolve_ech_config`] (узел connect→dns, D-A4.4-3;
//!   прод-паритет mihomo ProxyServerHostResolver — интеграция A8).
//! * **Инъекция** (D-A4.4-4): [`resolve_ech_mode`] → байты →
//!   `EchConfig::new(list, ALL_SUPPORTED_SUITES)` → `EchMode::Enable`
//!   (GREASE не экспонируется — mihomo не использует);
//!   [`hysteria2_client_tls`] компует режим + [`aeris_tls::
//!   system_client_config_with_ech`] (TLS 1.3-only — автоматически,
//!   паритет mihomo-бампа версий). Ошибка резолва ECH — фатальна
//!   (паритет mihomo: `resolve ECH config error`).
//! * **Контракт подключения НЕ меняется**: `connect_hysteria2`/
//!   `connect_hysteria2_tcp`/`connect_hysteria2_realm` получают готовый
//!   `tls: Arc<ClientConfig>`; ECH входит в его конструкцию.
//!   Realm-контроль-канал — БЕЗ ECH (паритет: mihomo применяет
//!   `ClientHandle` только в `QuicDialerFunc` = QUIC-путь).
//!
//! # Async caveat
//!
//! The crate `connect` takes `&mut dyn Rng` (auth padding); the
//! dispatcher supplies [`aeris_hysteria2::OsRng`] internally. The
//! resulting future is `!Send` (the trait object is not declared Send) —
//! await it inline or on a `LocalSet` (slice D harness precedent).
//!
//! # Secret hygiene
//!
//! The auth password and the obfuscation PSK are secret material: they
//! are parsed and used but never logged and never included in error
//! diagnostics (AGENTS §2, SPECIFICATION §7; only field paths appear in
//! errors; the spec `Debug` is redacted).

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aeris_hysteria2::{
    ConnectOptions, ErrorKind, HopConfig, Hysteria2Connection, ObfsConfig, RealmConfig,
    RealmControlConfig, RealmOptions,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;

use crate::{ConnectError, TargetSpec};

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one Hysteria2 proxy node, sufficient to
/// establish a connection and tunnels. Built from validated config by the
/// caller; this layer does not re-validate the config schema (that is
/// `aeris-config`'s job) but re-checks field shapes fail-closed (defence
/// in depth, `TrojanNodeSpec` precedent).
#[derive(Clone)]
pub struct Hysteria2NodeSpec {
    /// Auth password (secret; never surfaced in diagnostics).
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// TLS SNI / certificate name (Mihomo `sni`). `None` (or empty)
    /// defaults to [`Self::server`] (Mihomo semantics).
    pub server_name: Option<String>,
    /// Wire obfuscation (Mihomo `obfs`/`obfs-password`/gecko sizes). The
    /// crate `Debug` redacts the obfuscation password.
    pub obfs: ObfsConfig,
    /// QUIC handshake + auth timeout override (Mihomo `handshake-timeout`
    /// seconds). `None` → crate default 10s.
    pub handshake_timeout: Option<Duration>,
    /// Client TX limit in bytes/s (Mihomo `up` → референс `SendBPS` →
    /// brutal TX). 0 = «не задано» (семантика [`string_to_bps`]).
    pub up_bps: u64,
    /// Client RX limit in bytes/s (Mihomo `down` → референс `ReceiveBPS`
    /// → `Hysteria-CC-RX`). 0 = «не задано» (серверная детекция).
    pub down_bps: u64,
    /// BBR initial window in datagrams (Mihomo `cwnd`). `None` → crate
    /// default 32 (Mihomo 0 → 32 паритет).
    pub cwnd_packets: Option<u64>,
    /// BBR profile (Mihomo `bbr-profile`): валидированная строка из
    /// {conservative, standard, aggressive} (или иное — как у референса,
    /// default-ветка = standard). ИНЕРТНА в нашем стеке (см. док модуля).
    pub bbr_profile: Option<String>,
    /// UDP session proactive fragmentation threshold (Mihomo `udp-mtu`).
    /// `None` → крейтовый адаптивный путь.
    pub udp_mtu: Option<usize>,
    /// QUIC stream receive window (Mihomo initial/max-stream-receive-
    /// window; max первым). `None` → дефолт quinn.
    pub stream_receive_window: Option<u64>,
    /// QUIC connection receive window (Mihomo initial/max-connection-
    /// receive-window; max первым). `None` → дефолт quinn.
    pub connection_receive_window: Option<u64>,
    /// Port hopping (Mihomo `ports` + `hop-interval`; срез A4.2):
    /// материализованный юнион портов + клэмп-нормализованные интервалы.
    /// `None` = без хопа (поля отсутствуют/пусты — семантика референса).
    pub hop: Option<HopConfig>,
    /// Realm (Mihomo `realm-opts`; срез A4.3): NAT-traversal подключение
    /// через realm-сервер. `None` = выключен (блок отсутствует /
    /// `enable: false` — семантика референса). Взаимоисключается с
    /// [`Self::hop`] (гейт парсинга, sing-quic `client.go:116-118`).
    pub realm: Option<RealmSpec>,
    /// ECH (Mihomo `ech-opts`; срез A4.4): Encrypted Client Hello.
    /// `None` = выключен (блок отсутствует / `enable: false` —
    /// семантика референса). Активный блок — [`EchSpec`]; ECH входит в
    /// КОНСТРУКЦИЮ TLS-конфига ([`hysteria2_client_tls`],
    /// D-A4.4-4).
    pub ech: Option<EchSpec>,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for Hysteria2NodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the auth password is secret material (AGENTS §2);
        // ObfsConfig's Debug redacts the obfuscation password itself.
        f.debug_struct("Hysteria2NodeSpec")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("obfs", &self.obfs)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("up_bps", &self.up_bps)
            .field("down_bps", &self.down_bps)
            .field("cwnd_packets", &self.cwnd_packets)
            .field("bbr_profile", &self.bbr_profile)
            .field("udp_mtu", &self.udp_mtu)
            .field("stream_receive_window", &self.stream_receive_window)
            .field("connection_receive_window", &self.connection_receive_window)
            .field("hop", &self.hop)
            .field("realm", &self.realm)
            .field("ech", &self.ech)
            .field("target", &self.target)
            .finish()
    }
}

/// ECH spec (Mihomo `ECHOptions` @ `af0c8cd6` `adapter/outbound/ech.go`;
/// срез A4.4): активен ТОЛЬКО при `enable: true` (гейт —
/// [`crate::enable_gated`]); иначе инертен (`None` — семантика
/// референса: поля игнорируются при выключенном блоке).
///
/// Приоритет источника байтов (D-A4.4-2, паритет mihomo):
/// непустой `config` (декодированный ECHConfigList) → статика;
/// `None` → динамический DNS-путь (HTTPS/SVCB, тип 65).
#[derive(Clone, Default)]
pub struct EchSpec {
    /// Декодированный ECHConfigList (Mihomo `config`, base64 std —
    /// декод при парсинге, D-A4.4-1). `None` (пустая/отсутствующая
    /// строка — паритет `!= ""`-гейта mihomo) → DNS-путь. Публичные
    /// данные DNS-зоны (не секрет), но объёмные — Debug печатает
    /// только длину.
    pub config: Option<Vec<u8>>,
    /// Перекрытие имени DNS-вопроса (Mihomo `query-server-name`);
    /// пустая строка = нет перекрытия (паритет `!= ""` mihomo).
    pub query_server_name: Option<String>,
}

impl std::fmt::Debug for EchSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // ECHConfigList — не секрет (публичные данные DNS-зоны), но
        // объёмный: диагностика печатает длину только (гигиена §2).
        f.debug_struct("EchSpec")
            .field(
                "config",
                &self.config.as_ref().map(|c| format!("<{} bytes>", c.len())),
            )
            .field("query_server_name", &self.query_server_name)
            .finish()
    }
}

impl Hysteria2NodeSpec {
    /// Build a [`Hysteria2NodeSpec`] from one already-decoded `proxies[]`
    /// JSON value (as exposed by `aeris-config::ConfigDocument::proxies`).
    /// The destination `target` is supplied by the caller — routing is a
    /// separate concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): a missing/
    /// empty `password`, an `obfs` type without its password, невалидный
    /// base64 в `ech-opts.config` (срез A4.4), или `tls: false` are
    /// rejected rather than silently downgraded. Активный `realm-opts`
    /// (срез A4.3) — парсится в [`RealmSpec`] (гейты полей —
    /// [`parse_realm`]); активный `ech-opts` — в [`EchSpec`] (гейты
    /// полей — [`parse_ech`], см. «ECH-режим (A4.4)»).
    /// Bandwidth (`up`/`down`), BBR tuning (`cwnd`, `bbr-profile`), `udp-mtu`,
    /// QUIC-окна и port hopping (`ports`/`hop-interval` — срез A4.2,
    /// mihomo-паритет) — парсятся.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Password: required non-empty string (the auth credential; the
        // crate surfaces an empty password only as a server-side auth
        // failure — Aeris rejects it at parse time as a misconfiguration
        // signal, Trojan precedent).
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

        // Obfuscation (Mihomo flat fields; the obfuscation PSK is separate
        // from the auth password — official config semantics).
        let obfs = parse_obfs(obj)?;

        // handshake-timeout (int seconds): absent/0 → crate default;
        // negative → fail-closed.
        let handshake_timeout =
            positive_seconds(obj, "handshake-timeout", "proxies[].handshake-timeout")?
                .map(Duration::from_secs);

        // --- A4.1: полосы / BBR-тюнинг / udp-mtu / QUIC-окна (док модуля) ---
        // up/down: точный паритет StringToBps; невалидная строка → 0 =
        // «не задано» (семантика референса — не ошибка).
        let up_bps = optional_rate(obj, "up", "proxies[].up")?;
        let down_bps = optional_rate(obj, "down", "proxies[].down")?;

        // cwnd (Go int; референс 0 → 32 применяет крейт): отрицательное —
        // fail-closed (отрицательное начальное окно ломает референсный
        // sender), 0/absent → None (крейтовый дефолт 32).
        let cwnd_packets = match nonneg_int(obj, "cwnd", "proxies[].cwnd")? {
            0 => None,
            v => Some(v as u64),
        };

        // bbr-profile: любая непустая строка (референс `configForProfile`
        // default-ветка = standard для неизвестных); инертна в нашем стеке
        // (док модуля).
        let bbr_profile =
            crate::optional_nonempty_str(obj, "bbr-profile", "proxies[].bbr-profile")?;

        // udp-mtu: 0/absent → None (крейтовый адаптивный путь).
        let udp_mtu = match nonneg_int(obj, "udp-mtu", "proxies[].udp-mtu")? {
            0 => None,
            v => Some(v),
        };

        // QUIC-окна: quinn — одно значение на окно (нет initial/max-авто
        // тюнинга quic-go); маппинг max первым, затем initial (док модуля).
        let stream_receive_window = window_pair(
            obj,
            "max-stream-receive-window",
            "initial-stream-receive-window",
        )?;
        let connection_receive_window = window_pair(
            obj,
            "max-connection-receive-window",
            "initial-connection-receive-window",
        )?;

        // --- A4.2: port hopping (mihomo hysteria2.go:237-268 паритет) ---
        // ports: юнион-парсер + материализация (дубликаты сохранены);
        // hop-interval: парсится ТОЛЬКО при непустых портах (гейт
        // референса `len(serverPorts) > 0`) + клэмп-нормализация.
        let hop = parse_hop(obj)?;
        // mihomo hysteria2.go:266-268: `Port == 0 && len(serverPorts) == 0`
        // → «invalid port» (порт без хоп-портов обязателен).
        if port == 0 && hop.as_ref().is_none_or(|h| h.ports.is_empty()) {
            return Err(ConnectError::InvalidField("proxies[].port"));
        }
        // sing-quic client.go:116-118: realm и port hopping
        // взаимоисключаются — ошибка парсинга (проверяется ДО
        // parse_realm: активный realm + порты → это сообщение, а не
        // ошибки полей realm).
        if hop.is_some() && crate::enable_gated(obj, "realm-opts", "realm-opts")? {
            return Err(ConnectError::InvalidField("proxies[].ports"));
        }

        // --- A4.3: realm-opts (enable-гейт; инерт без `enable: true`) ---
        let realm = parse_realm(obj)?;

        // --- A4.4: ech-opts (enable-гейт; инерт без `enable: true`) ---
        let ech = parse_ech(obj)?;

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
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            obfs,
            handshake_timeout,
            up_bps,
            down_bps,
            cwnd_packets,
            bbr_profile,
            udp_mtu,
            stream_receive_window,
            connection_receive_window,
            hop,
            realm,
            ech,
            target,
        })
    }

    /// The crate connect options (SNI fallback = server, Mihomo semantics;
    /// obfuscation + handshake timeout overrides; A4.1 wiring — bandwidth,
    /// BBR tuning, udp-mtu, QUIC windows; A4.2 — port hopping).
    pub(crate) fn connect_options(&self) -> ConnectOptions {
        let mut opts = ConnectOptions::new(
            self.server_name
                .clone()
                .unwrap_or_else(|| self.server.clone()),
            self.password.clone(),
        );
        opts = opts.with_obfs(self.obfs.clone());
        if let Some(timeout) = self.handshake_timeout {
            // Pub field (no builder on the crate surface for this one).
            opts.handshake_timeout = timeout;
        }
        // up → brutal TX (референс `SendBPS` → `actualTx = min(serverRx,
        // sendBPS)`); down → `Hysteria-CC-RX` (референс `ReceiveBPS`).
        opts.cc.max_tx = self.up_bps;
        opts.cc.cwnd_packets = self.cwnd_packets;
        opts.client_rx = self.down_bps;
        opts.udp_mtu = self.udp_mtu;
        opts.stream_receive_window = self.stream_receive_window;
        opts.connection_receive_window = self.connection_receive_window;
        // A4.2: hop-конфигурация (нормализация выполнена при парсинге —
        // клэмп-гейт крейта `HopSocket::new` — защита в глубину).
        opts.hop = self.hop.clone();
        opts
    }
}

// ---------------------------------------------------------------------------
// Config-shape helpers (static diagnostic paths — ConnectError discipline)
// ---------------------------------------------------------------------------

/// Non-negative integer field: absent/null/0 → 0 (crate default); positive
/// → the value as `usize`; negative/float/non-integer →
/// [`ConnectError::InvalidField`] at `path`.
fn nonneg_int(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<usize, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(ConnectError::InvalidField(path)),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Optional positive integer field (seconds): absent/null/0 → `None`
/// (Mihomo Go zero value = "use default"); positive → the value; negative/
/// float/non-integer → [`ConnectError::InvalidField`] at `path`.
fn positive_seconds(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<u64>, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(v) if v > 0 => Ok(Some(v as u64)),
            Some(0) => Ok(None),
            Some(_) | None => Err(ConnectError::InvalidField(path)),
        },
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Mihomo bandwidth string field (`up`/`down`): absent/null/empty → 0;
/// string → [`string_to_bps`] (невалидная строка → 0 — семантика референса,
/// не ошибка); не-строка (число/bool/массив) → [`ConnectError::
/// InvalidField`] (Go `string`-поле: YAML-число в mihomo — ошибка декода).
fn optional_rate(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<u64, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::String(s)) if s.is_empty() => Ok(0),
        Some(serde_json::Value::String(s)) => Ok(string_to_bps(s)),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// QUIC receive-window pair (Mihomo `*-window` поля): quinn — одно значение
/// на окно (нет initial/max-авто тюнинга quic-go); маппинг: max первым,
/// затем initial; оба 0/absent → `None` (дефолт quinn).
fn window_pair(
    obj: &serde_json::Map<String, serde_json::Value>,
    max_key: &str,
    initial_key: &str,
) -> Result<Option<u64>, ConnectError> {
    let max_path: &'static str = match max_key {
        "max-stream-receive-window" => "proxies[].max-stream-receive-window",
        _ => "proxies[].max-connection-receive-window",
    };
    let initial_path: &'static str = match initial_key {
        "initial-stream-receive-window" => "proxies[].initial-stream-receive-window",
        _ => "proxies[].initial-connection-receive-window",
    };
    let max = nonneg_int(obj, max_key, max_path)?;
    if max != 0 {
        return Ok(Some(max as u64));
    }
    let initial = nonneg_int(obj, initial_key, initial_path)?;
    Ok(if initial != 0 {
        Some(initial as u64)
    } else {
        None
    })
}

// ---------------------------------------------------------------------------
// StringToBps parity (Mihomo `utils.StringToBps` @ af0c8cd6,
// `common/utils/mbps.go`) — срез A4.1
// ---------------------------------------------------------------------------

const MEGA: u64 = 1_000_000;

/// Mihomo `utils.StringToBps` — ТОЧНЫЙ паритет (оракул-векторы — тесты;
/// Go-исходник запиненной ревизии `af0c8cd6`):
///
/// 1. `""` → 0.
/// 2. Голое знаковое целое (семантика Go `strconv.Atoi`: необязательный
///    `+`/`-`, ASCII-цифры, диапазон i64) → трактуется как Mbps →
///    рекурсия с "{v} Mbps". Отрицательное → рекурсивная строка не
///    матчится регуляркой → 0.
/// 3. Регулярка `^(\d+)\s*([KMGT]?)([Bb])ps$` (классы Go regexp: `\d` =
///    ASCII-цифры, `\s` = [\t\n\v\f\r ]): множитель K/M/G/T — каскада
///    ×1000 (10³/10⁶/10⁹/10¹²); цифры → Go `strconv.ParseUint` (при
///    переполнении — клампинг в `u64::MAX`, ошибка на вызывающей стороне
///    игнорируется); строчная `b` → ÷8 (биты → байты), заглавная `B` —
///    уже байты.
/// 4. Не сматчилось / невалидное значение → 0 («не задано»; референс не
///    считает это ошибкой).
///
/// Умножение — wrapping (семантика Go uint64); деление — truncate (как Go).
pub(crate) fn string_to_bps(s: &str) -> u64 {
    if s.is_empty() {
        return 0;
    }
    // Ветка 2 (референс): голое целое → Mbps ("{v} Mbps" → M-каскада 10⁶,
    // строчная 'b' → ÷8).
    if let Some(v) = go_atoi_i64(s) {
        return match u64::try_from(v) {
            Ok(uv) => uv.wrapping_mul(MEGA) / 8,
            // Отрицательное: референсная рекурсия "-N Mbps" не матчится
            // регуляркой (`\d+` не принимает '-') → 0.
            Err(_) => 0,
        };
    }
    // Ветка 3 (референс): регулярка ^(\d+)\s*([KMGT]?)([Bb])ps$
    rate_pattern(s).unwrap_or(0)
}

/// Go `strconv.Atoi` семантика (знаковое i64-целое, диапазон
/// [i64::MIN, i64::MAX]; переполнение → ошибка → вызывающая сторона
/// уходит в регулярку). Whitespace/пустые цифры — ошибка.
fn go_atoi_i64(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let (sign, digits) = match b.first() {
        Some(b'+') => (1i128, &b[1..]),
        Some(b'-') => (-1i128, &b[1..]),
        _ => (1i128, b),
    };
    if digits.is_empty() || !digits.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // Ранний выход: модуль больше 2⁶³ недостижим для валидного i64
    // (i64::MIN = −2⁶³) — и i128 не переполняется.
    const LIMIT: i128 = 1i128 << 63;
    let mut acc: i128 = 0;
    for &c in digits {
        acc = acc * 10 + i128::from(c - b'0');
        if acc > LIMIT {
            return None;
        }
    }
    let v = acc * sign;
    if v < i64::MIN as i128 || v > i64::MAX as i128 {
        return None;
    }
    Some(v as i64)
}

/// Go `strconv.ParseUint(digits, 10, 64)` семантика: при переполнении —
/// значению `u64::MAX` (клампинг + ErrRange; референс ошибку игнорирует —
/// `v, _ :=`). Leading zeros допустимы.
fn go_parse_uint_clamped(digits: &[u8]) -> u64 {
    let mut acc: u64 = 0;
    for &c in digits {
        let d = u64::from(c - b'0');
        match acc.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(v) => acc = v,
            // Дальнейшие цифры только увеличивают — кламп монотонен.
            None => return u64::MAX,
        }
    }
    acc
}

/// Regular-expression branch: `^(\d+)\s*([KMGT]?)([Bb])ps$` с классами Go
/// regexp (`\d` = ASCII-цифры; `\s` = [\t\n\v\f\r ]).
fn rate_pattern(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let digits = &b[..i];
    while i < b.len() && matches!(b[i], b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b' ') {
        i += 1;
    }
    // [KMGT]? — каскада множителей (K=10³, M=10⁶, G=10⁹, T=10¹²).
    let mult = match b.get(i) {
        Some(b'K') => {
            i += 1;
            1_000u64
        }
        Some(b'M') => {
            i += 1;
            MEGA
        }
        Some(b'G') => {
            i += 1;
            1_000_000_000
        }
        Some(b'T') => {
            i += 1;
            1_000_000_000_000
        }
        _ => 1,
    };
    // [Bb]ps — суффикс; строчная 'b' → биты (÷8).
    let bits = match b.get(i) {
        Some(b'b') => true,
        Some(b'B') => false,
        _ => return None,
    };
    if b.get(i + 1..i + 3) != Some(&b"ps"[..]) {
        return None;
    }
    i += 3;
    if i != b.len() {
        return None; // якорь `$`
    }
    let v = go_parse_uint_clamped(digits);
    Some(if bits {
        v.wrapping_mul(mult) / 8
    } else {
        v.wrapping_mul(mult)
    })
}

/// Obfuscation PSK: required non-empty string when obfs is set (Mihomo
/// "missing obfs password"); absent → [`ConnectError::MissingField`],
/// empty → [`ConnectError::InvalidField`].
fn obfs_password(obj: &serde_json::Map<String, serde_json::Value>) -> Result<String, ConnectError> {
    match obj.get("obfs-password") {
        None => Err(ConnectError::MissingField("proxies[].obfs-password")),
        Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(ConnectError::InvalidField("proxies[].obfs-password")),
    }
}

/// Mihomo flat obfuscation fields (`obfs` type + `obfs-password` + gecko
/// sizes) → [`ObfsConfig`]. Unknown type strings fail closed (Mihomo
/// errors "unknown obfs type").
fn parse_obfs(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<ObfsConfig, ConnectError> {
    let obfs_type = match obj.get("obfs") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => return Err(ConnectError::InvalidField("proxies[].obfs")),
    };
    match obfs_type {
        "" => Ok(ObfsConfig::None),
        "salamander" => Ok(ObfsConfig::Salamander {
            password: obfs_password(obj)?,
        }),
        "gecko" => Ok(ObfsConfig::Gecko {
            password: obfs_password(obj)?,
            min_packet_size: nonneg_int(
                obj,
                "obfs-min-packet-size",
                "proxies[].obfs-min-packet-size",
            )?,
            max_packet_size: nonneg_int(
                obj,
                "obfs-max-packet-size",
                "proxies[].obfs-max-packet-size",
            )?,
        }),
        _ => Err(ConnectError::InvalidField("proxies[].obfs")),
    }
}

/// Разбор блока `ech-opts` (mihomo `ECHOptions` @ `af0c8cd6`): активен
/// ТОЛЬКО при `enable: true` (гейт референса — [`crate::enable_gated`]);
/// иначе инертен (`None` — поля игнорируются, семантика референса).
///
/// Base64-декод `config` — ПРИ ПАРСИНГЕ (ранняя валидация, D-A4.4-1):
/// невалидный base64 (включая отсутствие паддинга — паритет Go
/// `base64.StdEncoding`, проверено эмпирически 26.12) →
/// [`ConnectError::InvalidField`]. Пустая строка → `None` (динамический
/// DNS-путь, паритет `!= ""`-гейта mihomo).
///
/// # Errors
/// [`ConnectError::InvalidField`] — шейп/тип полей (`config`,
/// `query-server-name` — строки; не-булев `enable` — гейт).
fn parse_ech(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<EchSpec>, ConnectError> {
    if !crate::enable_gated(obj, "ech-opts", "ech-opts")? {
        return Ok(None);
    }
    // `enable: true` ⇒ блок — объект (иначе enable_gated уже вернул
    // InvalidField).
    let block = obj
        .get("ech-opts")
        .and_then(serde_json::Value::as_object)
        .expect("enable_gated(true) ⇒ объект");

    // config: строка (base64 std-декод; пустая → None = DNS-путь).
    // Невалидный base64 → InvalidField (ранняя валидация).
    let config = match block.get("config") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => {
            use base64::Engine as _;
            Some(
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .map_err(|_| ConnectError::InvalidField("proxies[].ech-opts.config"))?,
            )
        }
        Some(_) => {
            return Err(ConnectError::InvalidField("proxies[].ech-opts.config"));
        }
    };

    // query-server-name: строка (пустая → None — паритет `!= ""`
    // mihomo: перекрытие имени DNS-вопроса).
    let query_server_name = match block.get("query-server-name") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ConnectError::InvalidField(
                "proxies[].ech-opts.query-server-name",
            ));
        }
    };

    Ok(Some(EchSpec {
        config,
        query_server_name,
    }))
}

// ---------------------------------------------------------------------------
// Port hopping parsers (A4.2 — точный паритет mihomo)
// ---------------------------------------------------------------------------

/// Минимальный интервал хопа (mihomo `minHopInterval` @ hysteria2.go:29).
const MIN_HOP_INTERVAL_SECS: u64 = 5;
/// Дефолтный интервал хопа (mihomo `defaultHopInterval` @ hysteria2.go:30;
/// клэмп `start == 0 → 30`).
const DEFAULT_HOP_INTERVAL_SECS: u64 = 30;
/// Garbage-guard: максимум 100 лет в секундах. Отклонение от Go: там
/// `time.Duration(start) * time.Second` переполнился бы отрицательным
/// значением (интервал < 0 — UB-семантика таймера); мы отклоняем
/// fail-closed. Зеркало крейтового гейта (`aeris_hysteria2::hop`).
const HOP_INTERVAL_MAX_SECS: u64 = 3_153_600_000;

/// Port hopping из `ports` + `hop-interval` (mihomo hysteria2.go:237-268):
/// юнион портов + клэмп-нормализованные интервалы. `None` — поля
/// отсутствуют/пусты (инертная семантика референса: хоп-поля НЕ
/// активируются без портов).
fn parse_hop(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<HopConfig>, ConnectError> {
    // Тип-гейт (mihomo yaml: обе поля — string; не-string — ошибка типа,
    // паритет прежнему поведению reject_unsupported).
    let ports_str = match obj.get("ports") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(ConnectError::InvalidField("proxies[].ports")),
    };
    let hop_interval_str = match obj.get("hop-interval") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(ConnectError::InvalidField("proxies[].hop-interval")),
    };
    let ports = match ports_str {
        None => Vec::new(),
        Some(s) => parse_port_union(s)?,
    };
    if ports.is_empty() {
        // Гейт референса `len(serverPorts) > 0`: hop-interval без портов
        // ИНЕРТЕН (даже невалидный — не парсится).
        return Ok(None);
    }
    // Пустой/отсутствующий hop-interval → NewUnsignedRange("") = Range(0,0)
    // → клэмп 0→30, end<start→end=start → (30s, 30s).
    let (interval, interval_max) = match hop_interval_str {
        None => (
            Duration::from_secs(DEFAULT_HOP_INTERVAL_SECS),
            Duration::from_secs(DEFAULT_HOP_INTERVAL_SECS),
        ),
        Some(s) => parse_hop_interval(s)?,
    };
    Ok(Some(HopConfig {
        ports,
        interval,
        interval_max,
    }))
}

/// [`parse_port_union`] — точный паритет mihomo
/// `utils.NewUnsignedRanges[uint16]` + `Range()` материализации
/// (ranges.go/range.go @ af0c8cd6):
///
/// 1. `TrimSpace`; пусто или `"*"` → нет диапазонов (инертно);
/// 2. `"," → "/"` сплит; > 28 частей → ошибка;
/// 3. пустые части пропускаются; каждая — `newIntRange`-паритет:
///    `Trim`, `"-"` сплит (≤ 2 части), u64-парсинг с УСЕЧЕНИЕМ до u16
///    (Go `parseUnsigned[uint16]`: `T(val)`), `NewRange` меняет местами
///    start > end;
/// 4. инклюзивная экспансия (dубликаты СОХРАНЯЮТСЯ — `Range()` без дедупа).
fn parse_port_union(s: &str) -> Result<Vec<u16>, ConnectError> {
    let expected = s.trim();
    if expected.is_empty() || expected == "*" {
        return Ok(Vec::new());
    }
    let normalized = expected.replace(',', "/");
    let list: Vec<&str> = normalized.split('/').collect();
    if list.len() > 28 {
        return Err(ConnectError::InvalidField("proxies[].ports"));
    }
    let mut ports = Vec::new();
    for part in list {
        if part.is_empty() {
            continue;
        }
        let (start, end) = parse_u16_range(part)?;
        // Инклюзивная экспансия: u16::MAX как end достижим (диапазон
        // 0..=u16::MAX валиден; Go-гард `i+1 < i` эквивалентен
        // достижимости end при start ≤ end после NewRange-свапа).
        for port in start..=end {
            ports.push(port);
        }
    }
    Ok(ports)
}

/// Один диапазон портов — паритет mihomo `newIntRange` + `parseUnsigned`
/// (@ ranges.go/range.go): u64-парсинг с усечением до u16, своп при
/// start > end (`NewRange`).
fn parse_u16_range(part: &str) -> Result<(u16, u16), ConnectError> {
    let invalid = || ConnectError::InvalidField("proxies[].ports");
    let s = part.trim();
    if s.is_empty() {
        // newIntRange: пустая строка → Range(0, 0).
        return Ok((0, 0));
    }
    let status: Vec<&str> = s.split('-').collect();
    if status.len() > 2 {
        return Err(invalid());
    }
    // Go: strings.Trim(status[i], "[] ") — обрезка '[', ' ' и ']'
    // (см. [`trim_range_chars`]).
    let start = parse_u16_trunc(trim_range_chars(status[0])).ok_or_else(invalid)?;
    let end = if status.len() == 2 {
        parse_u16_trunc(trim_range_chars(status[1])).ok_or_else(invalid)?
    } else {
        start
    };
    // NewRange: start > end → своп.
    if start > end {
        Ok((end, start))
    } else {
        Ok((start, end))
    }
}

/// `parseUnsigned[uint16]` паритет: u64-парсинг (знак/пробелы/переполнение
/// u64 — ошибка) с усечением до u16 (Go `T(val)`).
fn parse_u16_trunc(s: &str) -> Option<u16> {
    parse_go_uint(s).map(|v| v as u16)
}

/// Go `strconv.ParseUint(s, 10, 64)` паритет: ТОЛЬКО ASCII-цифры.
/// Отклонение от Rust `parse`: Rust принимает ведущий '+' (`"+5".parse()`
/// = Ok(5)), Go — нет (оракул: вектор `"+5"` → ошибка).
fn parse_go_uint(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Go `strings.Trim(s, "[] ")` паритет: обрезка символов '[', ' ' и ']'
/// с обоих концов (байты эталона: 5B 20 5D — три символа, визуально
/// «[ ]»; оракул подтвердил: `[10]` → `10`).
fn trim_range_chars(p: &str) -> &str {
    p.trim_matches(|c| c == '[' || c == ']' || c == ' ')
}

/// [`parse_hop_interval`] — паритет mihomo `NewUnsignedRange[uint64]`
/// (БЕЗ усечения — T = u64) + клэмп-нормализация hysteria2.go:252-260:
/// `start == 0 → 30`; `start < 5 → 5`; `end < start → end = start`.
/// Garbage-guard: > 100 лет → ошибка (отклонение, [`HOP_INTERVAL_MAX_SECS`]).
fn parse_hop_interval(s: &str) -> Result<(Duration, Duration), ConnectError> {
    let invalid = || ConnectError::InvalidField("proxies[].hop-interval");
    let s = s.trim();
    let (start, end) = if s.is_empty() {
        // newIntRange: пустая строка → Range(0, 0).
        (0u64, 0u64)
    } else {
        let status: Vec<&str> = s.split('-').collect();
        if status.len() > 2 {
            return Err(invalid());
        }
        let start = parse_go_uint(trim_range_chars(status[0])).ok_or_else(invalid)?;
        let end = if status.len() == 2 {
            parse_go_uint(trim_range_chars(status[1])).ok_or_else(invalid)?
        } else {
            start
        };
        // NewRange: start > end → своп.
        if start > end {
            (end, start)
        } else {
            (start, end)
        }
    };
    // Клэмп-нормализация референса (порядок важен: start сначала).
    let start = if start == 0 {
        DEFAULT_HOP_INTERVAL_SECS
    } else if start < MIN_HOP_INTERVAL_SECS {
        MIN_HOP_INTERVAL_SECS
    } else {
        start
    };
    let end = if end < start { start } else { end };
    if start > HOP_INTERVAL_MAX_SECS || end > HOP_INTERVAL_MAX_SECS {
        return Err(invalid());
    }
    Ok((Duration::from_secs(start), Duration::from_secs(end)))
}

// ---------------------------------------------------------------------------
// Realm (срез A4.3): realm-opts парсинг + контроль-канал
// (mihomo `Hysteria2RealmOption` @ af0c8cd6; решения D-A4.3-1…7)
// ---------------------------------------------------------------------------

/// Таймаут TCP+TLS dial control-канала на адрес (mihomo
/// `TLSHandshakeTimeout` 10s — realm-ветка hysteria2.go @ af0c8cd6).
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Результат разбора server-url (D-A4.3-3; оракул-векторы — тесты).
#[derive(Clone, Debug)]
struct ParsedServerUrl {
    /// Схема `https` (TLS контроль-канала; `http` = plain).
    https: bool,
    /// Хост для DNS/SNI (декодированный, без скобок, без порта).
    host: String,
    /// Явный порт (`None` → дефолт схемы 80/443).
    port: Option<u16>,
    /// Заголовок `Host` (паритет Go `URL.Host`): декодированный хост
    /// (+ скобки для v6) + явный `:port` КАК НАПИСАН.
    host_header: String,
}

/// Realm-спецификация (mihomo `Hysteria2RealmOption` @ af0c8cd6).
/// Токен — СЕКРЕТ: не логируется, Debug редACTED (AGENTS §2).
#[derive(Clone)]
pub struct RealmSpec {
    /// URL контроль-сервера (КАК НАПИСАН; валидирован — D-A4.3-3).
    server_url: String,
    /// Разбор URL (хост/порт/host_header/схема).
    url: ParsedServerUrl,
    /// Bearer-токен контроль-канала (СЕКРЕТ — не логируется).
    token: String,
    /// ID realm (непустой; `PathEscape` на wire).
    realm_id: String,
    /// STUN-серверы: (хост, порт) — разобраны при парсинге,
    /// разрешены при подключении (порядок записей сохранён).
    stun_servers: Vec<(String, u16)>,
    /// TLS SNI контроль-канала (пусто → хост URL).
    sni: Option<String>,
    /// `skip-cert-verify` (паритет Go `InsecureSkipVerify`).
    skip_cert_verify: bool,
    /// ALPN контроль-канала (не задан → `["http/1.1"]`).
    alpn: Option<Vec<String>>,
}

impl std::fmt::Debug for RealmSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Токен — СЕКРЕТ (AGENTS §2): не печатается.
        f.debug_struct("RealmSpec")
            .field("server_url", &self.server_url)
            .field("token", &"<redacted>")
            .field("realm_id", &self.realm_id)
            .field("stun_servers", &self.stun_servers)
            .field("sni", &self.sni)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("alpn", &self.alpn)
            .finish()
    }
}

/// Разбор блока `realm-opts` (mihomo `Hysteria2RealmOption`): активен
/// ТОЛЬКО при `enable: true` (гейт референса — [`crate::enable_gated`]);
/// иначе инертен (`None` — поля игнорируются, семантика референса).
///
/// # Errors
/// [`ConnectError::MissingField`] — нет `server-url`/`realm-id`;
/// [`ConnectError::InvalidField`] — шейп/тип поля или валидация
/// (D-A4.3-3, шейп fingerprint); [`ConnectError::Unsupported`] —
/// D-A4.3-2 гейт (https + непустое TLS-опционное поле).
fn parse_realm(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<RealmSpec>, ConnectError> {
    if !crate::enable_gated(obj, "realm-opts", "realm-opts")? {
        return Ok(None);
    }
    // `enable: true` ⇒ блок — objeto (иначе enable_gated уже вернул
    // InvalidField).
    let block = obj
        .get("realm-opts")
        .and_then(serde_json::Value::as_object)
        .expect("enable_gated(true) ⇒ объект");

    // server-url (обязателен; валидация D-A4.3-3 — оракул-паритет).
    let server_url = match block.get("server-url") {
        None | Some(serde_json::Value::Null) => {
            return Err(ConnectError::MissingField("realm-opts.server-url"));
        }
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => return Err(ConnectError::InvalidField("realm-opts.server-url")),
    };
    if server_url.is_empty() {
        return Err(ConnectError::InvalidField("realm-opts.server-url"));
    }
    let url = parse_server_url(server_url)?;

    // token (любая строка; пуст допустим — паритет: сервер ответит
    // 401 — видимый сигнал; ужесточение не применяем).
    let token = match block.get("token") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(_) => return Err(ConnectError::InvalidField("realm-opts.token")),
    };

    // realm-id (обязателен непустой — прецедент пустого password).
    let realm_id = match block.get("realm-id") {
        None | Some(serde_json::Value::Null) => {
            return Err(ConnectError::MissingField("realm-opts.realm-id"));
        }
        Some(serde_json::Value::String(s)) if s.is_empty() => {
            return Err(ConnectError::InvalidField("realm-opts.realm-id"));
        }
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(_) => return Err(ConnectError::InvalidField("realm-opts.realm-id")),
    };

    // stun-servers ([]string; разбор записей — паритет
    // `aeris_hysteria2::parse_stun_server`; DNS-резолв — при
    // подключении, D-A4.3-1).
    let stun_servers = match block.get("stun-servers") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let entry = item
                    .as_str()
                    .ok_or(ConnectError::InvalidField("realm-opts.stun-servers"))?;
                let (host, port) = aeris_hysteria2::parse_stun_server(entry)
                    .map_err(|_| ConnectError::InvalidField("realm-opts.stun-servers"))?;
                out.push((host, port));
            }
            out
        }
        Some(_) => return Err(ConnectError::InvalidField("realm-opts.stun-servers")),
    };

    // TLS-поля контроль-канала (D-A4.3-2).
    let sni = crate::optional_nonempty_str(block, "sni", "realm-opts.sni")?;
    let skip_cert_verify = match block.get("skip-cert-verify") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ConnectError::InvalidField("realm-opts.skip-cert-verify"));
        }
    };
    let alpn = crate::optional_str_array(block, "alpn", "realm-opts.alpn")?;

    // TLS-опционные поля (D-A4.3-2): шейп-гейты + https-гейт.
    // fingerprint — шейп-паритет `NewFingerprintVerifier` (ошибка
    // конфига при ЛЮБОЙ схеме — mihomo валидирует до применения).
    let fingerprint = crate::optional_nonempty_str(block, "fingerprint", "realm-opts.fingerprint")?;
    if let Some(fp) = &fingerprint
        && !fingerprint_shape_ok(fp)
    {
        return Err(ConnectError::InvalidField("realm-opts.fingerprint"));
    }
    let name_cert_verify =
        crate::optional_nonempty_str(block, "name-cert-verify", "realm-opts.name-cert-verify")?;
    let certificate = crate::optional_nonempty_str(block, "certificate", "realm-opts.certificate")?;
    let private_key = crate::optional_nonempty_str(block, "private-key", "realm-opts.private-key")?;

    // D-A4.3-2 гейт: https + непустое TLS-опционное поле →
    // Unsupported (видимый задокументированный разрыв: механизм
    // mihomo-TLS-опций — скваозный, в workspace не существует;
    // rustls-pemfile НЕ в локе — D-35). При http — инертны.
    if url.https {
        if fingerprint.is_some() {
            return Err(ConnectError::Unsupported("realm-opts.fingerprint"));
        }
        if name_cert_verify.is_some() {
            return Err(ConnectError::Unsupported("realm-opts.name-cert-verify"));
        }
        if certificate.is_some() {
            return Err(ConnectError::Unsupported("realm-opts.certificate"));
        }
        if private_key.is_some() {
            return Err(ConnectError::Unsupported("realm-opts.private-key"));
        }
    }

    Ok(Some(RealmSpec {
        server_url: server_url.to_owned(),
        url,
        token,
        realm_id,
        stun_servers,
        sni,
        skip_cert_verify,
        alpn,
    }))
}

/// Hex-цифра → значение (0..=15).
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Шейп `fingerprint` — паритет mihomo `NewFingerprintVerifier`
/// (ошибка на загрузке конфига при ЛЮБОЙ схеме): браузерные ключи
/// отклоняются; порядок операций паритета — `TrimSpace(Replace(s,
/// ":", ""))` (сначала срезание ':', потом трим); далее hex-декод
/// (смешанный регистр, чётная длина) → ровно 32 байта (SHA-256).
fn fingerprint_shape_ok(fp: &str) -> bool {
    // Браузерные ключи (паритет: референс отклоняет — сообщение
    // сбивчивое, но отклонение — поведение).
    if matches!(
        fp,
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    ) {
        return false;
    }
    // Порядок паритета: Replace(':') → TrimSpace.
    let without_colons: String = fp.chars().filter(|&c| c != ':').collect();
    let cleaned = without_colons.trim();
    let bytes = cleaned.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return false; // нечётная длина → ошибка декода.
    }
    if !bytes
        .chunks(2)
        .all(|c| c[0].is_ascii_hexdigit() && c[1].is_ascii_hexdigit())
    {
        return false;
    }
    bytes.len() / 2 == 32
}

/// userinfo-валидация — паритет `validUserinfo` (набор символов) +
/// процент-формат (`unescape` encodeUserPassword: `%XX` — две
/// hex-цифры; ASCII-ограничения, как у хоста, НЕТ).
fn valid_userinfo(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || hex_val(bytes[i + 1]).is_none()
                || hex_val(bytes[i + 2]).is_none()
            {
                return false;
            }
            i += 3;
        } else {
            let b = bytes[i];
            if !(b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b':'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b'@'
                ))
            {
                return false;
            }
            i += 1;
        }
    }
    true
}

/// `validOptionalPort` паритет: `""` или `:` + ТОЛЬКО ASCII-цифры;
/// возвращает подстроку порта без ':' (`""` = порта нет). Диапазон
/// ≤ 65535 — задокументированное ужесточение вызывающей стороны
/// (Go диапазон не проверяет — падает на dial).
fn optional_port(colon_port: &str) -> Option<&str> {
    if colon_port.is_empty() {
        return Some("");
    }
    let digits = colon_port.strip_prefix(':')?;
    if digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(digits)
    } else {
        None
    }
}

/// `unescape(host, encodeHost)` паритет: процент-декод с хост-правилами:
/// * `%XX` — две hex-цифры; ASCII-эскейпы (%00-%7F) отклоняются,
///   КРОМЕ `%25` (паритет правила RFC 3986/6874);
/// * сырые ASCII-байты — разрешённое множество (алфавитно-цифровые +
///   sub-delims `!'()*+,;=` + `:` `[]<>`"` + `-_.~`); прочие →
///   ошибка (паритет `shouldEscape(encodeHost)` / InvalidHostError);
/// * сырые байты ≥ 0x80 — разрешены (паритет: проверка только < 0x80).
///
/// Отклонение (задокументировано): результат — валидный UTF-8 (Go
/// держит произвольные байты; ужесточение fail-closed — реалистичные
/// IDN-домены UTF-8/punycode).
fn decode_host(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || hex_val(bytes[i + 1]).is_none()
                || hex_val(bytes[i + 2]).is_none()
            {
                return None; // паритет EscapeError.
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            let value = hi << 4 | lo;
            // ASCII-эскейп отклоняется, кроме %25 (паритет правила).
            if value < 0x80 && &s[i..i + 3] != "%25" {
                return None;
            }
            out.push(value);
            i += 3;
        } else if bytes[i] < 0x80 {
            let b = bytes[i];
            if b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                        | b'['
                        | b']'
                        | b'<'
                        | b'>'
                        | b'"'
                        | b'-'
                        | b'_'
                        | b'.'
                        | b'~'
                )
            {
                out.push(b);
            } else {
                return None; // паритет InvalidHostError.
            }
            i += 1;
        } else {
            // Байты ≥ 0x80: посимвольно; валидность UTF-8 проверит
            // from_utf8 (см. модуль-док — отклонение).
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Валидация server-url (D-A4.3-3): паритет Go `net/url.Parse`
/// (оракул-векторы — `Temp\opencode\oracle-a43\url_oracle`, тесты).
///
/// Задокументированные отклонения (ужесточения fail-closed — Go
/// падает ПОЗЖЕ, на dial): схема строго http/https; `//` после схемы
/// обязательна; порт ≤ 65535; хост непустой; зоны v6 (`%25`) в
/// скобках не поддерживаются (недостижимы в realm-контексте — доки
/// крейта); хост-байты после декода — UTF-8.
fn parse_server_url(raw: &str) -> Result<ParsedServerUrl, ConnectError> {
    let invalid = || ConnectError::InvalidField("realm-opts.server-url");
    // 1. CTL-байты по всей строке (паритет `stringContainsCTLByte`).
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(invalid());
    }
    // 2. Схема: `[a-zA-Z][a-zA-Z0-9+-.]*` до ПЕРВОГО ':' (который
    //    должен предшествовать первым '/', '?', '#'); lower
    //    (паритет `getScheme`).
    let colon = raw.find(':').ok_or_else(invalid)?;
    if let Some(delim) = raw.find(['/', '?', '#'])
        && delim < colon
    {
        // Схема отсутствует (`//host`, `host:9000` — opaque-форма).
        return Err(invalid());
    }
    let scheme = &raw[..colon];
    let mut scheme_bytes = scheme.bytes();
    match scheme_bytes.next() {
        Some(b) if b.is_ascii_alphabetic() => {}
        _ => return Err(invalid()),
    }
    if !scheme_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return Err(invalid());
    }
    let https = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return Err(invalid()),
    };
    // 3. `//` + authority (до первого '/', '?', '#').
    let rest = &raw[colon + 1..];
    let after_slashes = rest.strip_prefix("//").ok_or_else(invalid)?;
    let authority = match after_slashes.find(['/', '?', '#']) {
        Some(i) => &after_slashes[..i],
        None => after_slashes,
    };
    // 4. userinfo: сплит по ПОСЛЕДНЕМУ '@' (паритет `parseAuthority`);
    //    набор символов + процент-формат — валидация (значимости нет:
    //    контроль-канал Go-клиентом не используется — userinfo
    //    отбрасывается).
    let hostport = match authority.rfind('@') {
        Some(i) => {
            if !valid_userinfo(&authority[..i]) {
                return Err(invalid());
            }
            &authority[i + 1..]
        }
        None => authority,
    };
    // 5. host[:port] (паритет `parseHost`).
    if hostport.is_empty() {
        return Err(invalid());
    }
    let (host_decoded, port_digits, host_header) = if hostport.starts_with('[') {
        // IP-literal в скобках: ']' — ПОСЛЕДНИЙ индекс (паритет
        // LastIndex); после ']' — только пустое или `:`+цифры.
        let close = hostport.rfind(']').ok_or_else(invalid)?;
        let colon_port = &hostport[close + 1..];
        let digits = optional_port(colon_port).ok_or_else(invalid)?;
        // Внутренность: процент-декод + Ipv6Addr-валидация (паритет
        // `netip.ParseAddr`; v4-в-скобках и зоны — см. док).
        let decoded = decode_host(&hostport[1..close]).ok_or_else(invalid)?;
        if decoded.parse::<Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        (
            decoded.clone(),
            digits.to_owned(),
            format!("[{decoded}]{colon_port}"),
        )
    } else {
        // '[' не в начале → паритет «invalid IP-literal».
        if hostport.contains('[') {
            return Err(invalid());
        }
        // Правило двоеточия (http/https — строгое): НЕ БОЛЕЕ ОДНОГО
        // ':' (паритет: второй ':' ломает validOptionalPort).
        let (host_raw, colon_port) = match hostport.find(':') {
            Some(i) => {
                let tail = &hostport[i + 1..];
                if tail.contains(':') {
                    return Err(invalid());
                }
                (&hostport[..i], format!(":{tail}"))
            }
            None => (hostport, String::new()),
        };
        let digits = optional_port(&colon_port).ok_or_else(invalid)?;
        let decoded = decode_host(host_raw).ok_or_else(invalid)?;
        (
            decoded.clone(),
            digits.to_owned(),
            format!("{decoded}{colon_port}"),
        )
    };
    // Хост непустой (D-A4.3-3, ужесточение: Go принимает `http://:9000`
    // с пустым hostname — падает позже, на диале).
    if host_decoded.is_empty() {
        return Err(invalid());
    }
    // Порт: диапазон ≤ 65535 (ужесточение; ведущие нули допустимы —
    // паритет ParseUint-семантики Go-диала).
    let port = match port_digits.as_str() {
        "" => None,
        d => Some(d.parse::<u16>().map_err(|_| invalid())?),
    };
    Ok(ParsedServerUrl {
        https,
        host: host_decoded,
        port,
        host_header,
    })
}

/// Верификатор `skip-cert-verify` (паритет Go `InsecureSkipVerify`):
/// цепь/имя НЕ проверяются; хендшейк-подписи — делегированы
/// алгоритмам провайдера (Go при InsecureSkipVerify подписи всё равно
/// проверяет публичным ключом — паритет поведения, не послабление).
#[derive(Debug)]
struct SkipVerifyDelegatedSignatures {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for SkipVerifyDelegatedSignatures {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Цепь/имя не проверяются (паритет InsecureSkipVerify).
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Системный траст-стек (fail-closed: пустой стек → ошибка —
/// дисциплина aeris-tls; контроль-плоскость — Go/mihomo-семантика:
/// системный траст, браузерная эмуляция не применяется).
fn system_root_store() -> Result<rustls::RootCertStore, ConnectError> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        return Err(ConnectError::Tls(std::io::Error::other(
            "platform trust store yielded no usable root certificates",
        )));
    }
    let mut added = 0usize;
    for cert in loaded.certs {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return Err(ConnectError::Tls(std::io::Error::other(
            "no platform root certificate could be added to the verifier store",
        )));
    }
    Ok(roots)
}

/// Конструкция TLS контроль-канала (D-A4.3-2): `http` → без TLS;
/// `https` → системный траст-стек (или `skip-cert-verify` верификатор),
/// ServerName (`sni` ?? хост URL), ALPN (не задан → `["http/1.1"]`;
/// согласованный ≠ http/1.1 → fail-closed гейт крейтового транспорта).
fn build_control_tls(
    realm: &RealmSpec,
) -> Result<(Option<Arc<ClientConfig>>, Option<ServerName<'static>>), ConnectError> {
    if !realm.url.https {
        return Ok((None, None));
    }
    // ServerName: sni ?? хост URL (IP-literal → IpAddress — паритет
    // Go: ServerName-IP ⇒ IP-SAN верификация, SNI не отправляется).
    let name = realm.sni.as_deref().unwrap_or(&realm.url.host);
    let server_name =
        ServerName::try_from(name.to_owned()).map_err(|_| ConnectError::InvalidTarget)?;
    // D-30: провайдер выбирается явно (aws-lc-rs).
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions");
    let mut config = if realm.skip_cert_verify {
        // Паттерн форка: `.dangerous().with_custom_certificate_verifier`.
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerifyDelegatedSignatures {
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(system_root_store()?)
            .with_no_client_auth()
    };
    // ALPN (D-A4.3-2): точный pass-through `realm-opts.alpn`; не задан
    // → ["http/1.1"] (решение дизайна A4.3 — h2-транспорт вне скоупа).
    config.alpn_protocols = match &realm.alpn {
        Some(list) => list.iter().map(|p| p.as_bytes().to_vec()).collect(),
        None => vec![b"http/1.1".to_vec()],
    };
    Ok((Some(Arc::new(config)), Some(server_name)))
}

/// Резолв realm-эндпоинтов (D-A4.3-1: DNS — забота диспетчера):
/// control-хост + STUN-серверы. Порядок STUN-записей сохранён
/// (паритет `ResolveSTUNServers` — результаты в порядке входа);
/// семейственный фильтр — внутри крейта (IPVersion 0 → нужны обе
/// семьи). Пустой список STUN → пустой результат → крейтовый поток
/// падает на дискавери («realm STUN discovery»; Go падает раньше —
/// «no STUN servers resolved»; исход идентичен).
async fn resolve_realm_endpoints(
    realm: &RealmSpec,
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>), ConnectError> {
    // Control-хост (порт: явный или дефолт схемы 80/443).
    let control_port = realm
        .url
        .port
        .unwrap_or(if realm.url.https { 443 } else { 80 });
    let addresses = crate::resolve_server(&realm.url.host, control_port).await?;
    // STUN-серверы (порядок записей; каждый — resolve_server).
    let mut stun_servers = Vec::new();
    for (host, port) in &realm.stun_servers {
        stun_servers.extend(crate::resolve_server(host, *port).await?);
    }
    Ok((addresses, stun_servers))
}

// ---------------------------------------------------------------------------
// ECH TLS construction (A4.4 — D-A4.4-4)
// ---------------------------------------------------------------------------

/// Resolve the ECH mode for a node (D-A4.4-4). `None` — ech-opts инертен
/// (TLS без ECH; семантика референса). Иначе байты (статика `config` /
/// динамический DNS-путь) → `EchConfig::new(list, ALL_SUPPORTED_SUITES)`
/// → `EchMode::Enable`. GREASE НЕ экспонируется (механизм форка; mihomo
/// не использует — задокументировано).
///
/// `server_name` — имя-DNS-вопроса для динамического пути:
/// `ech.query_server_name ?? server_name` (вызывающая сторона передаёт
/// `sni ?? server` — паритет mihomo `tlsConfig.ServerName`).
///
/// Блокирующий DNS-резолв — внутри `spawn_blocking` (aeris-dns —
/// blocking std IO; прецедент transports-дока).
///
/// # Errors
/// [`ConnectError::InvalidField`] (`proxies[].ech-opts.config`) —
/// невалидный/несовместимый ECHConfigList (ошибка конфиг-формы,
/// обнаруженная на коннекте; источник байтов — статика или DNS — на
/// маппинг не влияет); [`ConnectError::Resolve`] — DNS-провал/нет
/// записи (маппинг: NoConfig→NotFound, NoServers→AddrNotAvailable,
/// AllServersFailed/JoinError→Other — по образцу `resolve_server`).
pub async fn resolve_ech_mode(
    ech: Option<&EchSpec>,
    server_name: &str,
) -> Result<Option<rustls::client::EchMode>, ConnectError> {
    let Some(ech) = ech else {
        return Ok(None);
    };
    let bytes: Vec<u8> = match ech.config.as_deref() {
        // Статический путь: готовые байты спеки (паритет mihomo
        // `config != ""` → статика; декод выполнен при парсинге).
        Some(bytes) => bytes.to_vec(),
        // Динамический путь: DNS HTTPS/SVCB (тип 65) по имени
        // query-server-name ?? server_name (D-A4.4-2).
        None => {
            let name = ech
                .query_server_name
                .as_deref()
                .unwrap_or(server_name)
                .to_owned();
            tokio::task::spawn_blocking(move || aeris_dns::resolve_ech_config(&name))
                .await
                // JoinError — паника внутри резолва (баг, не сетевой
                // сбой): fail-closed как провал резолва, никогда — тихий
                // успех.
                .map_err(|_| ConnectError::Resolve(std::io::ErrorKind::Other))?
                .map_err(map_ech_resolve_error)?
        }
    };
    let config = rustls::client::EchConfig::new(
        rustls::pki_types::EchConfigListBytes::from(bytes),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(|_| ConnectError::InvalidField("proxies[].ech-opts.config"))?;
    Ok(Some(rustls::client::EchMode::Enable(config)))
}

/// [`aeris_dns::EchResolveError`] → [`ConnectError::Resolve`] (образец
/// `resolve_server`: типизированный io::ErrorKind; текст паритета
/// «no ECH config found in DNS records» живёт в DNS-крейте).
fn map_ech_resolve_error(err: aeris_dns::EchResolveError) -> ConnectError {
    match err {
        aeris_dns::EchResolveError::NoConfig => ConnectError::Resolve(std::io::ErrorKind::NotFound),
        aeris_dns::EchResolveError::NoServers => {
            ConnectError::Resolve(std::io::ErrorKind::AddrNotAvailable)
        }
        aeris_dns::EchResolveError::AllServersFailed(_) => {
            ConnectError::Resolve(std::io::ErrorKind::Other)
        }
    }
}

/// Собрать TLS-конфиг дата-плоскости Hysteria2 (D-A4.4-4): браузерный
/// профиль (порядки шифров/расширений) + ECH-режим (если `ech-opts`
/// активен). Прод-путь вызывающей стороны: системный траст-стек
/// ([`aeris_tls::system_client_config_with_ech`]); ECH входит в
/// КОНСТРУКЦИЮ конфига (пост-фактум-инъекция невозможна в форке —
/// D-A4.4-4). Контракт `connect_hysteria2*` НЕ меняется — вызывающая
/// сторона передаёт конфиг как прежде.
///
/// Имя DNS-вопроса динамического пути (D-A4.4-2):
/// `query-server-name ?? sni ?? server` (паритет mihomo
/// `tlsConfig.ServerName` = sni ?? host).
///
/// # Errors
/// Ошибки [`resolve_ech_mode`] (см. там) + [`aeris_tls::Error`]
/// (траст-стоп/сборка) → [`ConnectError::Tls`] (единаый TLS-вариант
/// `ConnectError`; сообщение несёт категорию ошибки сборки, без
/// секретов).
pub async fn hysteria2_client_tls(
    spec: &Hysteria2NodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    let fallback = spec.server_name.as_deref().unwrap_or(&spec.server);
    let ech_mode = resolve_ech_mode(spec.ech.as_ref(), fallback).await?;
    aeris_tls::system_client_config_with_ech(profile, shuffle, ech_mode)
        .map(Arc::new)
        .map_err(|e| ConnectError::Tls(std::io::Error::other(e.to_string())))
}

// ---------------------------------------------------------------------------
// Connect paths (the crate owns the transport; dispatch owns config+DNS)
// ---------------------------------------------------------------------------

/// Establish and authenticate a Hysteria2 connection to `spec` using the
/// caller-supplied TLS configuration `tls`.
///
/// Flow: resolve the server → crate `connect` per resolved address (QUIC +
/// TLS + auth h3). Transport-class errors ([`ErrorKind::Io`], including
/// handshake timeouts) try the next address; protocol-class errors are
/// authoritative (module docs). The returned connection owns the QUIC
/// endpoint: it MUST outlive every session derived from it (TCP tunnels via
/// [`connect_hysteria2_tcp`], UDP via [`Hysteria2Connection::udp`]).
///
/// The future is `!Send` (the crate `connect` takes `&mut dyn Rng`) —
/// await inline or on a `LocalSet` (module docs).
pub async fn connect_hysteria2(
    spec: &Hysteria2NodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<Hysteria2Connection, ConnectError> {
    // A4.3: активный realm-режим — адрес узла НЕ диалится (паритет
    // `offerNewRealm`: QUIC — на peer-адрес из punch-гонки).
    if let Some(realm) = &spec.realm {
        return connect_hysteria2_realm(spec, realm, tls).await;
    }
    let opts = spec.connect_options();
    let addrs = crate::resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        // OsRng: production randomness for the auth padding (the crate
        // injects Rng for testability; dispatch always uses the OS CSPRNG).
        let mut rng = aeris_hysteria2::OsRng;
        match aeris_hysteria2::connect(addr, Arc::clone(&tls), &opts, &mut rng).await {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if err.kind() != ErrorKind::Io {
                    // Protocol-class (auth/capability/config) — authoritative
                    // on a reachable address (Trojan precedent).
                    return Err(ConnectError::Hysteria2(err));
                }
                last_err = Some(ConnectError::Hysteria2(err));
            }
        }
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// Realm-подключение (срез A4.3): NAT-traversal через realm-сервер
/// ([`aeris_hysteria2::connect_realm`]; паритет `offerNewRealm`).
///
/// Поток (модуль-док «Realm-режим (A4.3)»): адрес узла НЕ диалится;
/// резолв control-хоста + STUN-серверов (DNS — забота диспетчера,
/// D-A4.3-1) → TLS-конфиг контроль-канала (D-A4.3-2: системный траст
/// или `skip-cert-verify` верификатор; `http` — без TLS) → крейт
/// (STUN-дискавери + punch-гонка + QUIC+TLS+auth на победившем
/// сокете). `IPVersion` mihomo не экспонирует → 0 (обе семьи).
///
/// Ошибки крейта → [`ConnectError::Hysteria2`] ЕДИНОЙ попыткой
/// (итерация control-адресов — внутри крейтового транспорта;
/// диалет-цикл по адресам узла здесь неприменим — узел не диалится).
///
/// The future is `!Send` (крейтовый `connect_realm` принимает
/// `&mut dyn Rng`) — тот же caveat, что у [`connect_hysteria2`].
pub async fn connect_hysteria2_realm(
    spec: &Hysteria2NodeSpec,
    realm: &RealmSpec,
    tls: Arc<ClientConfig>,
) -> Result<Hysteria2Connection, ConnectError> {
    // hop гарантированно `None` (гейт взаимоисключения — при парсинге;
    // крейтовый гейт — защита в глубину).
    let opts = spec.connect_options();
    let (control_addresses, stun_addresses) = resolve_realm_endpoints(realm).await?;
    let (control_tls, server_name) = build_control_tls(realm)?;
    let config = RealmConfig {
        control: RealmControlConfig {
            addresses: control_addresses,
            tls: control_tls,
            server_name,
            host_header: realm.url.host_header.clone(),
            connect_timeout: CONTROL_CONNECT_TIMEOUT,
        },
        realm: RealmOptions {
            server_url: realm.server_url.clone(),
            token: realm.token.clone(),
            realm_id: realm.realm_id.clone(),
            stun_servers: stun_addresses,
            // mihomo `Hysteria2RealmOption` IPVersion не экспонирует —
            // паритет: 0 (обе семьи).
            ip_version: 0,
        },
    };
    let mut rng = aeris_hysteria2::OsRng;
    aeris_hysteria2::connect_realm(config, tls, &opts, &mut rng)
        .await
        .map_err(ConnectError::Hysteria2)
}

/// A Hysteria2 TCP tunnel: connection + session. The connection owns the
/// QUIC endpoint (it MUST outlive the session); the wrapper enforces that
/// ownership — dropping the tunnel tears down both (session close is
/// best-effort FIN/stop, then the connection close).
pub struct Hysteria2TcpTunnel {
    conn: Hysteria2Connection,
    session: aeris_hysteria2::TcpSession,
}

impl Hysteria2TcpTunnel {
    /// The underlying connection (UDP manager via [`Hysteria2Connection::udp`],
    /// auth info, diagnostics).
    #[must_use]
    pub fn conn(&self) -> &Hysteria2Connection {
        &self.conn
    }

    /// The tunnel session: duplex target bytes (`read`/`write`).
    #[must_use]
    pub fn session(&mut self) -> &mut aeris_hysteria2::TcpSession {
        &mut self.session
    }

    /// Gracefully close the session (FIN on send, stop on receive;
    /// idempotent). The connection stays usable for further tunnels.
    pub fn close(&mut self) {
        self.session.close();
    }
}

/// Establish a Hysteria2 TCP tunnel to `spec.target`: connect + `dial_tcp`
/// (request/response `0x401` handshake, then raw duplex bytes).
///
/// A server dial refusal ([`aeris_hysteria2::ErrorKind::DialFailed`], the
/// server's message travels in the error context) is authoritative — the
/// tunnel already rides an established connection.
pub async fn connect_hysteria2_tcp(
    spec: &Hysteria2NodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<Hysteria2TcpTunnel, ConnectError> {
    let conn = connect_hysteria2(spec, tls).await?;
    let addr = hysteria2_target_addr(&spec.target)?;
    let mut rng = aeris_hysteria2::OsRng;
    let session = conn
        .dial_tcp(&addr, &mut rng)
        .await
        .map_err(ConnectError::Hysteria2)?;
    Ok(Hysteria2TcpTunnel { conn, session })
}

/// The target as a hysteria2 wire address string ("host:port"; IPv6
/// literals bracketed — Mihomo `JoinHostPort` semantics). The string is
/// opaque on the wire (the server hands it to its dialer).
fn hysteria2_target_addr(target: &TargetSpec) -> Result<String, ConnectError> {
    if target.host.parse::<Ipv6Addr>().is_ok() {
        return Ok(format!("[{}]:{}", target.host, target.port));
    }
    if target.host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    Ok(format!("{}:{}", target.host, target.port))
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

    fn hy2_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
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
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert_eq!(spec.obfs, ObfsConfig::None);
        assert!(spec.handshake_timeout.is_none());
    }

    #[test]
    fn sni_maps_to_server_name() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "sni": "cdn.example" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
        // Empty sni = absent (Mihomo semantics: fallback to server).
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "sni": "" })), target())
            .expect("ok");
        assert!(spec.server_name.is_none());
    }

    #[test]
    fn password_required_nonempty() {
        let err =
            Hysteria2NodeSpec::from_proxy_json(&json!({ "server": "n", "port": 443 }), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_salamander_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "obfs-psk" })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Salamander {
                password: "obfs-psk".to_owned()
            }
        );
        // Missing obfs password (Mihomo "missing obfs password").
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        // Empty obfs password fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_gecko_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko",
                "obfs-password": "obfs-psk",
                "obfs-min-packet-size": 200,
                "obfs-max-packet-size": 1400
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Gecko {
                password: "obfs-psk".to_owned(),
                min_packet_size: 200,
                max_packet_size: 1400,
            }
        );
        // Sizes absent/0 → crate defaults (0).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "gecko", "obfs-password": "p" })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Gecko {
                password: "p".to_owned(),
                min_packet_size: 0,
                max_packet_size: 0,
            }
        );
        // Negative size fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko", "obfs-password": "p", "obfs-min-packet-size": -1
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_unknown_type_rejected() {
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "xor", "obfs-password": "p" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Empty obfs type = none, password not required.
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "obfs": "" })), target())
            .expect("ok");
        assert_eq!(spec.obfs, ObfsConfig::None);
    }

    #[test]
    fn handshake_timeout_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": 15 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.handshake_timeout, Some(Duration::from_secs(15)));
        // 0 = Mihomo Go zero value → crate default.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": 0 })),
            target(),
        )
        .expect("ok");
        assert!(spec.handshake_timeout.is_none());
        // Negative fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": -5 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn tls_plaintext_rejected() {
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Absent tls is fine (QUIC TLS is inherent).
        Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        // Non-bool tls fails closed (no silent type downgrade).
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "tls": "false" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn unsupported_features_rejected() {
        // Port hopping (срез A4.2) БОЛЬШЕ не отклоняется — парсится с
        // mihomo-паритетом (см. a42_* тесты).
        // A4.1 поля (up/down/cwnd/bbr-profile/udp-mtu/quic-окна) БОЛЬШЕ
        // не отклоняются — парсятся (см. a41_* тесты).
        // Addon blocks (Mihomo `enable`-keyed gate).
        // A4.3: активный realm-opts БОЛЬШЕ не отклоняется — парсится в
        // `RealmSpec`; без обязательных полей — MissingField (не
        // Unsupported).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::MissingField("realm-opts.server-url")
        ));
        // A4.4: активный ech-opts БОЛЬШЕ не отклоняется — парсится в
        // `EchSpec`. "abc" — НЕвалидный base64 (отсутствие паддинга —
        // паритет Go `base64.StdEncoding`, проверено эмпирически
        // 26.12: Go rejects "abc", crate STANDARD RequireCanonical
        // тоже) → InvalidField при парсинге (ранняя валидация).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": "abc" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.config")
        ));
        // Inert addon blocks pass: `enable: false`, empty objects, absent.
        Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": false }, "ech-opts": {} })),
            target(),
        )
        .expect("inert addons");
        // A null addon block is inert (Mihomo zero-value struct).
        Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "realm-opts": null })), target())
            .expect("null addon");
        // Non-bool `enable` fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": "true" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    // --- A4.4: ech-opts парсинг + ECH TLS-конструкция (D-54) ---

    /// Валидный рукоделный EchConfigList — тот же лэйаут, что фикстур
    /// в aeris-tls (V18 0xFE0D, kem P256 0x0010, HKDF-SHA256 0x0001,
    /// AES-128-GCM 0x0001, public_name "example.com", без расширений;
    /// конструкция валидирует совместимость юит, не ключи).
    /// Дублирование фикстура между крейтами — тестовое (не API).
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

    /// X448-вариант фикстура (kem 0x0021 — НЕТ в ALL_SUPPORTED_SUITES
    /// форка) → NoCompatibleConfig при конструкции.
    fn ech_fixture_x448() -> Vec<u8> {
        let mut bytes = ech_fixture();
        // kem_id: байты [2..4] содержимого — сдвиг: list(2) + version(2)
        // + contents_len(2) + config_id(1) = позиция kem.
        bytes[7..9].copy_from_slice(&[0x00, 0x21]);
        bytes
    }

    #[test]
    fn a44_ech_parse_inert_variants() {
        // absent / null / enable:false / пустой блок / контент без
        // enable — всё инертно (None; семантика референса).
        for extra in [
            json!({}),
            json!({ "ech-opts": null }),
            json!({ "ech-opts": { "enable": false } }),
            json!({ "ech-opts": {} }),
            json!({ "ech-opts": { "config": "YWJjZA==" } }),
        ] {
            let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(extra.clone()), target())
                .expect("inert");
            assert!(spec.ech.is_none(), "expected inert for {extra}");
        }
    }

    #[test]
    fn a44_ech_parse_static_config() {
        // "YWJjZA==" → байты "abcd" (декод при парсинге, D-A4.4-1).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": "YWJjZA==" } })),
            target(),
        )
        .expect("ok");
        let ech = spec.ech.expect("active");
        assert_eq!(ech.config, Some(b"abcd".to_vec()));
        assert_eq!(ech.query_server_name, None);
    }

    #[test]
    fn a44_ech_parse_empty_config_is_dns_path() {
        // Пустая строка → None (динамический путь; паритет != "" mihomo).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": "" } })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.ech.expect("active").config, None);
        // Отсутствующий config → тоже None.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.ech.expect("active").config, None);
        // null config → None.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": null } })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.ech.expect("active").config, None);
    }

    #[test]
    fn a44_ech_parse_query_server_name() {
        // Строка → Some; пустая → None (паритет != ""); не-строка →
        // InvalidField.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(
                json!({ "ech-opts": { "enable": true, "query-server-name": "ech.example" } }),
            ),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.ech.expect("active").query_server_name,
            Some("ech.example".to_owned())
        );
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "query-server-name": "" } })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.ech.expect("active").query_server_name, None);
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "query-server-name": 42 } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.query-server-name")
        ));
    }

    #[test]
    fn a44_ech_parse_invalid_base64_rejected() {
        // Паритет Go base64.StdEncoding (проверено эмпирически 26.12):
        // "abc" (нет паддинга), "!!!!" (алфавит), "YQ" (длина 2 без
        // паддинга) — ВСЕ невалидны → InvalidField при парсинге.
        for bad in ["abc", "!!!!", "YQ"] {
            let err = Hysteria2NodeSpec::from_proxy_json(
                &hy2_json(json!({ "ech-opts": { "enable": true, "config": bad } })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].ech-opts.config")),
                "expected InvalidField for {bad:?}, got {err:?}"
            );
        }
        // Валидный с паддингом — ок.
        Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": "abc=" } })),
            target(),
        )
        .expect("padded base64 ok");
        // Не-строка config → InvalidField.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": 123 } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.config")
        ));
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_inert() {
        // Инертный спек → None (обычный TLS без ECH).
        assert!(
            resolve_ech_mode(None, "node.example")
                .await
                .expect("inert")
                .is_none()
        );
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_static_valid() {
        // Статические байты (валидный фикстур) → Some(EchMode).
        let ech = EchSpec {
            config: Some(ech_fixture()),
            query_server_name: None,
        };
        let mode = resolve_ech_mode(Some(&ech), "node.example")
            .await
            .expect("valid fixture");
        assert!(mode.is_some());
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_static_invalid() {
        // Мусорные байты → EchConfig::new отклоняет → InvalidField.
        let ech = EchSpec {
            config: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            query_server_name: None,
        };
        let err = resolve_ech_mode(Some(&ech), "node.example")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.config")
        ));
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_incompatible_suite() {
        // X448-юита вне ALL_SUPPORTED_SUITES → NoCompatibleConfig →
        // InvalidField (ошибка конфиг-формы).
        let ech = EchSpec {
            config: Some(ech_fixture_x448()),
            query_server_name: None,
        };
        let err = resolve_ech_mode(Some(&ech), "node.example")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.config")
        ));
    }

    #[test]
    fn a44_map_ech_resolve_error_kinds() {
        // DNS-ошибки → Resolve-вариант (образец resolve_server).
        assert!(matches!(
            map_ech_resolve_error(aeris_dns::EchResolveError::NoConfig),
            ConnectError::Resolve(std::io::ErrorKind::NotFound)
        ));
        assert!(matches!(
            map_ech_resolve_error(aeris_dns::EchResolveError::NoServers),
            ConnectError::Resolve(std::io::ErrorKind::AddrNotAvailable)
        ));
        assert!(matches!(
            map_ech_resolve_error(aeris_dns::EchResolveError::AllServersFailed("x".into())),
            ConnectError::Resolve(std::io::ErrorKind::Other)
        ));
    }

    #[tokio::test]
    async fn a44_hysteria2_client_tls_inert_builds_plain() {
        // Инертный спек → обычный конфиг (без DNS, без ECH);
        // браузерный пресет применён.
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        let tls = hysteria2_client_tls(&spec, None, false)
            .await
            .expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
        assert!(!tls.browser_grease);
    }

    #[tokio::test]
    async fn a44_hysteria2_client_tls_static_ech_builds() {
        // Активный ech-opts со статикой → конфиг собран С ECH (без
        // DNS-пути); TLS 1.3-пин — гарантия форка (with_ech).
        use base64::Engine as _;
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(ech_fixture());
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": config_b64 } })),
            target(),
        )
        .expect("parse");
        let tls = hysteria2_client_tls(&spec, None, false)
            .await
            .expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
    }

    // --- A4.2: port hopping — оракул-паритет mihomo ---

    /// Оракул-векторы Go-референса (запинная ревизия `af0c8cd6`,
    /// `common/utils/{ranges,range}.go` + `hysteria2.go:237-268`; прогон
    /// — Temp\opencode\hop_oracle, вербатим-копия функций — D-47
    /// прецедент): точный паритет всех ветвей, включая усечение до u16,
    /// своп NewRange, пропуск пустых частей, порт 0 из пробельной части,
    /// лимит 28 диапазонов и отклонение '+' (Go ParseUint).
    #[test]
    fn a42_port_union_oracle_vectors() {
        // Точные векторы (малые выходы): вход → материализованный юнион.
        const EXACT: &[(&str, &[u16])] = &[
            ("", &[]),
            (" ", &[]),
            ("*", &[]),
            ("80,443", &[80, 443]),
            ("80/443", &[80, 443]),
            ("1-3/7", &[1, 2, 3, 7]),
            ("10-12", &[10, 11, 12]),
            ("65530-65535", &[65530, 65531, 65532, 65533, 65534, 65535]),
            ("0-10", &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
            // NewRange-своп (start > end).
            ("5-3", &[3, 4, 5]),
            // Trim("[ ]") на частях: пробелы вокруг цифр.
            (" 10 - 20 ", &[10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]),
            // Пустые части пропускаются; пробельная часть → Range(0,0)
            // → порт 0 (точная паритетная дикость референса).
            ("1,,2", &[1, 2]),
            ("1/ /2", &[1, 0, 2]),
            // Дубликаты сохранены (Range() без дедупа).
            ("1/1/2", &[1, 1, 2]),
            // Усечение до u16 (Go `T(val)`): 70000 mod 65536 = 4464.
            ("70000", &[4464]),
            ("65536", &[0]),
            ("18446744073709551615", &[65535]),
            // Trim("[ ]"): скобки вокруг числа.
            ("[10]", &[10]),
            ("[ 10 ]", &[10]),
            // compose: диапазон + одиночный порт.
            (
                "10-20/30",
                &[10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 30],
            ),
            ("100,200,300-302", &[100, 200, 300, 301, 302]),
            ("0", &[0]),
            ("0-0", &[0]),
        ];
        for (input, expected) in EXACT {
            let got = parse_port_union(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
            assert_eq!(&got, expected, "вектор {input:?}");
        }

        // Large-вектор: счётчик + границы + непрерывность (10001 порт).
        let big = parse_port_union("20000-30000").unwrap();
        assert_eq!(big.len(), 10001);
        assert_eq!(big.first(), Some(&20000));
        assert_eq!(big.last(), Some(&30000));
        assert!(big.windows(2).all(|w| w[1] == w[0] + 1));

        // 28 частей — максимум референса; 29 — ошибка.
        let ok28 = "1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17/18/19/20/21/22/23/24/25/26/27/28";
        assert_eq!(parse_port_union(ok28).unwrap().len(), 28);
        let err29 = "1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17/18/19/20/21/22/23/24/25/26/27/28/29";
        assert!(matches!(
            parse_port_union(err29),
            Err(ConnectError::InvalidField("proxies[].ports"))
        ));

        // Ошибочные входы (оракул: err=True).
        for input in [
            "1-2-3",                // > 2 частей после '-'
            "abc",                  // не-цифры
            "-5",                   // '-' — не u64
            "+5",                   // '+' отклоняется (Go ParseUint; Rust parse принял бы)
            "18446744073709551616", // u64-переполнение
        ] {
            assert!(
                matches!(
                    parse_port_union(input),
                    Err(ConnectError::InvalidField("proxies[].ports"))
                ),
                "вектор {input:?} должен быть ошибкой"
            );
        }
    }

    /// [`parse_hop_interval`] — оракул-векторы (клэмп-нормализация
    /// hysteria2.go:252-260) + задокументированное отклонение
    /// (garbage-guard > 100 лет — в Go `time.Duration` переполнился бы).
    #[test]
    fn a42_hop_interval_oracle_vectors() {
        const OK: &[(&str, u64, u64)] = &[
            ("", 30, 30),      // пустая → Range(0,0) → клэмп 30/30
            ("30", 30, 30),    // одиночный
            ("10-20", 10, 20), // диапазон
            ("20-10", 10, 20), // NewRange-своп
            ("3", 5, 5),       // клэмп start < 5 → 5
            ("0", 30, 30),     // клэмп start == 0 → 30
            ("0-10", 30, 30),  // 0→30; end 10 < 30 → 30
            ("3-2", 5, 5),     // 3→5; end 2 < 5 → 5
            ("5-5", 5, 5),     // граница минимума
            ("100-200", 100, 200),
            (" 15 - 25 ", 15, 25), // пробелы вокруг цифр
            ("1-0", 30, 30),       // своп (0,1) → 0→30 → end<start → 30
            ("0-0", 30, 30),       // (0,0) → 30/30
        ];
        for (input, start, end) in OK {
            let (got_start, got_end) =
                parse_hop_interval(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
            assert_eq!(
                (got_start, got_end),
                (Duration::from_secs(*start), Duration::from_secs(*end)),
                "вектор {input:?}"
            );
        }
        // Ошибочные входы (оракул: err=True).
        for input in ["abc", "1-2-3", "-5"] {
            assert!(
                matches!(
                    parse_hop_interval(input),
                    Err(ConnectError::InvalidField("proxies[].hop-interval"))
                ),
                "вектор {input:?} должен быть ошибкой"
            );
        }
        // Garbage-guard (ОТКЛОНЕНИЕ от Go: оракул отдаёт сырые значения,
        // мы отклоняем > 100 лет — HOP_INTERVAL_MAX_SECS).
        for input in ["99999999999", "18446744073709551615"] {
            assert!(
                matches!(
                    parse_hop_interval(input),
                    Err(ConnectError::InvalidField("proxies[].hop-interval"))
                ),
                "вектор {input:?} — garbage guard"
            );
        }
        // Граница гейта: ровно 100 лет — принимается.
        let max = HOP_INTERVAL_MAX_SECS;
        assert!(parse_hop_interval(&max.to_string()).is_ok());
        assert!(parse_hop_interval(&format!("{max}-{}", max + 1)).is_err());
    }

    /// Проводка A4.2 в спеку: поля → `HopConfig`, инертная семантика
    /// (пустые/отсутствующие поля → None), гейт «порт без хоп-портов»,
    /// взаимоисключение realm+порты, типы.
    #[test]
    fn a42_hop_wiring_from_proxy_json() {
        // Полная конфигурация: ports + hop-interval.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ports": "20000-20002", "hop-interval": "10-20" })),
            target(),
        )
        .expect("ok");
        let hop = spec.hop.as_ref().expect("hop");
        assert_eq!(hop.ports, vec![20000, 20001, 20002]);
        assert_eq!(hop.interval, Duration::from_secs(10));
        assert_eq!(hop.interval_max, Duration::from_secs(20));

        // Пустой hop-interval с портами → дефолт 30/30 (клэмп референса).
        let spec =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "ports": "443" })), target())
                .expect("ok");
        let hop = spec.hop.as_ref().expect("hop");
        assert_eq!(hop.interval, Duration::from_secs(30));
        assert_eq!(hop.interval_max, Duration::from_secs(30));

        // Инерты: отсутствующие / пустые / "*" поля → None (хоп-поля без
        // портов не активируются — гейт референса).
        for extra in [
            json!({}),
            json!({ "ports": "" }),
            json!({ "ports": "*" }),
            json!({ "hop-interval": "10-20" }), // интервал БЕЗ портов — инертен
        ] {
            let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(extra.clone()), target())
                .unwrap_or_else(|e| panic!("{extra}: {e}"));
            assert!(spec.hop.is_none(), "{extra} должен быть инертен");
        }
        // "1/ /2" — активный юнион с порт 0 (паритет референса).
        let spec =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "ports": "1/ /2" })), target())
                .expect("ok");
        assert_eq!(spec.hop.as_ref().expect("hop").ports, vec![1, 0, 2]);

        // Порт 0 без хоп-портов → «invalid port» (hysteria2.go:266-268).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &json!({
                "password": "p", "server": "n", "port": 0
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("proxies[].port")));
        // Порт 0 С хоп-портами — допустим (серверный адрес строится из портов).
        Hysteria2NodeSpec::from_proxy_json(
            &json!({
                "password": "p", "server": "n", "port": 0, "ports": "443"
            }),
            target(),
        )
        .expect("порт 0 с хоп-портами");

        // Взаимоисключение: realm-opts активен + порты → InvalidField(ports)
        // (sing-quic client.go:116-118) — РАНЬШЕ Unsupported(realm-opts).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "ports": "443",
                "realm-opts": { "enable": true }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("proxies[].ports")));
        // realm-opts активен БЕЗ портов → парсится (A4.3 реализован);
        // без обязательных полей — MissingField (не Unsupported).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::MissingField("realm-opts.server-url")
        ));
        // realm-opts инертен (enable: false) + порты — хоп работает.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "ports": "443",
                "realm-opts": { "enable": false }
            })),
            target(),
        )
        .expect("инертный realm + порты");
        assert!(spec.hop.is_some());

        // Тип-гейт: не-string ports/hop-interval → InvalidField.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "ports": 443 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("proxies[].ports")));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ports": "443", "hop-interval": 30 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].hop-interval")
        ));

        // connect_options переносит hop в крейтовые опции.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ports": "500-501", "hop-interval": "7" })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options();
        let hop = opts.hop.as_ref().expect("hop в опциях");
        assert_eq!(hop.ports, vec![500, 501]);
        assert_eq!(hop.interval, Duration::from_secs(7));
        // Без полей — None.
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        assert!(spec.connect_options().hop.is_none());
    }

    /// Debug спеки не раскрывает секреты и содержит hop-сводку.
    #[test]
    fn a42_spec_debug_redacts_and_reports_hop() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ports": "443", "hop-interval": "10" })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("test-password"), "{dbg}");
        assert!(dbg.contains("hop"), "{dbg}");
    }

    // --- A4.1: StringToBps parity + парсинг полей ---

    /// Оракул-векторы Go-референса (запиненная ревизия `af0c8cd6`,
    /// `common/utils/mbps.go`; прогон — Temp\opencode\bps_oracle):
    /// точный паритет всех ветвей, включая клампинг ParseUint,
    /// Atoi-ветку, регекс-классы и переполнение с wrapping.
    #[test]
    fn string_to_bps_oracle_vectors() {
        const VECTORS: &[(&str, u64)] = &[
            ("", 0),
            ("0", 0),
            ("1", 125_000),
            ("5", 625_000),
            ("100", 12_500_000),
            ("1000000", 125_000_000_000),
            ("+5", 625_000),
            ("-5", 0),
            (" 5", 0),
            ("5 ", 0),
            ("+0", 0),
            ("-0", 0),
            ("9223372036854775807", 2_305_843_009_213_568_952),
            ("9223372036854775808", 0),
            ("-9223372036854775808", 0),
            ("99999999999999999999", 0),
            ("1 Kbps", 125),
            ("1 kbps", 0),
            ("1KBps", 1000),
            ("1kBps", 0),
            ("1 Mbps", 125_000),
            ("1mbps", 0),
            ("1Mbps", 125_000),
            ("1MBps", 1_000_000),
            ("100 Mbps", 12_500_000),
            ("100  Mbps", 12_500_000),
            ("100\tMbps", 12_500_000),
            ("1 Gbps", 125_000_000),
            ("1gbps", 0),
            ("1GBps", 1_000_000_000),
            ("1 Tbps", 125_000_000_000),
            ("1Tbps", 125_000_000_000),
            ("1TBps", 1_000_000_000_000),
            ("1 bps", 0),
            ("1 Bps", 1),
            ("1bps", 0),
            ("1Bps", 1),
            ("100 bps", 12),
            ("1024 bps", 128),
            ("1025 bps", 128),
            ("12 bps", 1),
            ("100 Bps", 100),
            ("1025 Bps", 1025),
            ("1.5 Mbps", 0),
            ("10e3 Mbps", 0),
            ("1Xbps", 0),
            ("1 Mps", 0),
            ("1 mbps", 0),
            ("mbps", 0),
            ("100 M bps", 0),
            ("100Mbps!", 0),
            ("!100Mbps", 0),
            ("100 MBp s", 0),
            ("1e3", 0),
            ("18446744073709551615 bps", 2_305_843_009_213_693_951),
            ("18446744073709551615 Bps", 18_446_744_073_709_551_615),
            ("18446744073709551615 Kbps", 2_305_843_009_213_693_827),
            ("99999999999999999999 Kbps", 2_305_843_009_213_693_827),
            ("10000000000000000 Kbps", 1_250_000_000_000_000_000),
            ("1000000 Tbps", 125_000_000_000_000_000),
        ];
        for (input, expected) in VECTORS {
            assert_eq!(string_to_bps(input), *expected, "input={input:?}");
        }
    }

    #[test]
    fn a41_bandwidth_fields_parse() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "up": "100 Mbps", "down": "10 Mbps" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.up_bps, 12_500_000);
        assert_eq!(spec.down_bps, 1_250_000);
        // absent/пусто/невалид → 0 («не задано» — семантика референса).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "up": "", "down": "nonsense" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.up_bps, 0);
        assert_eq!(spec.down_bps, 0);
        // Число в строковом поле (Go `string` декод mihomo отвергает) —
        // fail-closed.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "up": 100 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn a41_bbr_tuning_fields_parse() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "cwnd": 64, "bbr-profile": "aggressive" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.cwnd_packets, Some(64));
        assert_eq!(spec.bbr_profile.as_deref(), Some("aggressive"));
        // 0/absent → None (крейтовый дефолт 32 = паритет Mihomo 0→32).
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "cwnd": 0 })), target())
            .expect("ok");
        assert_eq!(spec.cwnd_packets, None);
        // Неизвестный профиль принимается (референс `configForProfile`
        // default-ветка = standard); инертен в нашем стеке (док модуля).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "bbr-profile": "experimental-xyz" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.bbr_profile.as_deref(), Some("experimental-xyz"));
        // Отрицательный cwnd / не-строковый профиль — fail-closed.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "cwnd": -1 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "bbr-profile": 64 })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn a41_udp_mtu_and_windows_parse() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "udp-mtu": 1400,
                "initial-stream-receive-window": 1048576,
                "max-stream-receive-window": 8388608,
                "initial-connection-receive-window": 2097152,
                "max-connection-receive-window": 20971520
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.udp_mtu, Some(1400));
        // Маппинг: max первым (quinn — одно значение на окно).
        assert_eq!(spec.stream_receive_window, Some(8_388_608));
        assert_eq!(spec.connection_receive_window, Some(20_971_520));
        // Только initial → он.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "initial-stream-receive-window": 4194304 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.stream_receive_window, Some(4_194_304));
        // Все нули/absent → None (дефолт quinn).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "udp-mtu": 0, "max-stream-receive-window": 0 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.udp_mtu, None);
        assert_eq!(spec.stream_receive_window, None);
        // Отрицательные / не-числовые — fail-closed.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "udp-mtu": -1 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "max-stream-receive-window": "8388608" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn a41_connect_options_wiring() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "up": "100 Mbps",
                "down": "50 Mbps",
                "cwnd": 48,
                "bbr-profile": "conservative",
                "udp-mtu": 1197,
                "max-stream-receive-window": 8388608,
                "max-connection-receive-window": 20971520
            })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options();
        // up → brutal TX (референс SendBPS); down → Hysteria-CC-RX.
        assert_eq!(opts.cc.max_tx, 12_500_000);
        assert_eq!(opts.client_rx, 6_250_000);
        assert_eq!(opts.cc.cwnd_packets, Some(48));
        assert_eq!(opts.udp_mtu, Some(1197));
        assert_eq!(opts.stream_receive_window, Some(8_388_608));
        assert_eq!(opts.connection_receive_window, Some(20_971_520));
        // Дефолты: 0/absent → нули/None ( крейт применяет свои дефолты).
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        let opts = spec.connect_options();
        assert_eq!(opts.cc.max_tx, 0);
        assert_eq!(opts.client_rx, 0);
        assert_eq!(opts.cc.cwnd_packets, None);
        assert_eq!(opts.udp_mtu, None);
        assert_eq!(opts.stream_receive_window, None);
        assert_eq!(opts.connection_receive_window, None);
    }

    #[test]
    fn debug_redacts_secrets() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "obfs-psk-secret" })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(
            !dbg.contains("test-password"),
            "spec debug must redact the auth password: {dbg}"
        );
        assert!(
            !dbg.contains("obfs-psk-secret"),
            "spec debug must redact the obfs password: {dbg}"
        );
    }

    #[test]
    fn target_addr_brackets_ipv6() {
        let v6 = TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        };
        assert_eq!(hysteria2_target_addr(&v6).unwrap(), "[::1]:443");
        let v4 = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        };
        assert_eq!(hysteria2_target_addr(&v4).unwrap(), "127.0.0.1:80");
        let domain = TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        };
        assert_eq!(hysteria2_target_addr(&domain).unwrap(), "example.com:443");
        let empty = TargetSpec {
            host: String::new(),
            port: 80,
        };
        assert!(matches!(
            hysteria2_target_addr(&empty),
            Err(ConnectError::InvalidTarget)
        ));
    }

    // --- A4.3: realm-opts — парсинг, гейты, оракульные векторы (D-54) ---

    /// Полный прокси-объект ([`hy2_json`] база) с `realm-opts` блоком:
    /// базовый набор полей realm (полный — все поля → [`RealmSpec`];
    /// паритет mihomo `Hysteria2RealmOption` @ af0c8cd6) +
    /// `extra`-переопределения/дополнения.
    fn realm_json(extra: serde_json::Value) -> serde_json::Value {
        let base = json!({
            "enable": true,
            "server-url": "https://realm.example.com:8443/ctrl",
            "token": "secret-realm-token",
            "realm-id": "my-realm",
            "stun-servers": ["stun.example.com", "1.2.3.4:3479", "[::1]:5343"],
            "sni": "ctrl.example.com",
            "skip-cert-verify": true,
            "alpn": ["h2", "http/1.1"],
        });
        let mut map = match base {
            serde_json::Value::Object(m) => m,
            _ => unreachable!(),
        };
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        hy2_json(json!({ "realm-opts": serde_json::Value::Object(map) }))
    }

    #[test]
    fn a43_realm_full_parse() {
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(realm_json(json!({}))), target())
            .expect("полный realm-блок");
        let realm = spec.realm.expect("активный realm");
        assert_eq!(realm.server_url, "https://realm.example.com:8443/ctrl");
        assert!(realm.url.https);
        assert_eq!(realm.url.host, "realm.example.com");
        assert_eq!(realm.url.port, Some(8443));
        assert_eq!(realm.url.host_header, "realm.example.com:8443");
        assert_eq!(realm.token, "secret-realm-token");
        assert_eq!(realm.realm_id, "my-realm");
        // STUN-записи: разбор паритетом `parse_stun_server` (дефолт
        // 3478; v6-скобки; порядок сохранён).
        assert_eq!(
            realm.stun_servers,
            vec![
                ("stun.example.com".to_string(), 3478),
                ("1.2.3.4".to_string(), 3479),
                ("::1".to_string(), 5343),
            ]
        );
        assert_eq!(realm.sni.as_deref(), Some("ctrl.example.com"));
        assert!(realm.skip_cert_verify);
        assert_eq!(
            realm.alpn,
            Some(vec!["h2".to_string(), "http/1.1".to_string()])
        );
    }

    #[test]
    fn a43_realm_defaults() {
        // Минимальный активный блок: токен пуст (паритет: сервер
        // ответит 401), STUN пуст, TLS-поля — дефолты.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "realm-opts": {
                    "enable": true,
                    "server-url": "http://h:9000",
                    "realm-id": "r",
                }
            })),
            target(),
        )
        .expect("минимальный realm");
        let realm = spec.realm.expect("активный realm");
        assert!(!realm.url.https);
        assert_eq!(realm.url.host, "h");
        assert_eq!(realm.url.port, Some(9000));
        assert_eq!(realm.url.host_header, "h:9000");
        assert!(realm.token.is_empty());
        assert!(realm.stun_servers.is_empty());
        assert!(realm.sni.is_none());
        assert!(!realm.skip_cert_verify);
        assert!(realm.alpn.is_none());
        // Порт отсутствует → `None` (дефолт схемы — на этапе резолва).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "realm-opts": {
                    "enable": true,
                    "server-url": "https://h",
                    "realm-id": "r",
                }
            })),
            target(),
        )
        .expect("без порта");
        let realm = spec.realm.expect("активный realm");
        assert_eq!(realm.url.port, None);
        assert_eq!(realm.url.host_header, "h");
    }

    #[test]
    fn a43_realm_enable_gate_inert() {
        // `enable: false` / отсутствует / null / пустой блок — инертны
        // (поля ИГНОРИРУЮТСЯ, включая невалидные — паритет михOMO).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(
                json!({ "realm-opts": { "enable": false, "server-url": "!!!", "realm-id": "" } }),
            ),
            target(),
        )
        .expect("inert realm");
        assert!(spec.realm.is_none());
        // Блок без `enable` — инертен.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "server-url": "!!!" } })),
            target(),
        )
        .expect("без enable");
        assert!(spec.realm.is_none());
        // Блок — не объект: fail-closed (типо-гейт `enable_gated`).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": "realm-opts" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("realm-opts")));
    }

    #[test]
    fn a43_realm_field_errors() {
        // server-url: отсутствует / null / не-строка / пустая.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "realm-id": "r" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::MissingField("realm-opts.server-url")
        ));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(
                json!({ "realm-opts": { "enable": true, "server-url": null, "realm-id": "r" } }),
            ),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::MissingField("realm-opts.server-url")
        ));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(
                json!({ "realm-opts": { "enable": true, "server-url": 443, "realm-id": "r" } }),
            ),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.server-url")
        ));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(
                json!({ "realm-opts": { "enable": true, "server-url": "", "realm-id": "r" } }),
            ),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.server-url")
        ));
        // realm-id: отсутствует / пустой / не-строка.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::MissingField("realm-opts.realm-id")
        ));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.realm-id")
        ));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": 7 } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.realm-id")
        ));
        // token: не-строка (пустой/отсутствующий — допустимы).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "token": true } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.token")
        ));
        // stun-servers: не-массив / не-строковый элемент / битый порт.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "stun-servers": "stun.example.com" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.stun-servers")
        ));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "stun-servers": [42] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.stun-servers")
        ));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "stun-servers": ["host:abc"] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.stun-servers")
        ));
        // skip-cert-verify: не-bool.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "skip-cert-verify": "true" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.skip-cert-verify")
        ));
        // sni: не-строка (пустая = отсутствует — optional_nonempty_str).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "sni": 1 } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("realm-opts.sni")));
        // alpn: не-массив / не-строковый элемент.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "alpn": "h2" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("realm-opts.alpn")));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true, "server-url": "http://h", "realm-id": "r", "alpn": [1] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("realm-opts.alpn")));
    }

    #[test]
    fn a43_realm_ports_mutual_exclusion() {
        // Активный realm + порты → InvalidField("proxies[].ports")
        // (sing-quic client.go:116-118); гейт — ДО парсинга realm:
        // сообщение о портах побеждает ошибки полей realm.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "ports": "443",
                "realm-opts": { "enable": true } // без server-url — не важно
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("proxies[].ports")));
        // `enable: false` — взаимоисключения нет: хоп парсится, realm инертен.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "ports": "443",
                "realm-opts": { "enable": false, "server-url": "!!!" }
            })),
            target(),
        )
        .expect("инертный realm + порты");
        assert!(spec.hop.is_some());
        assert!(spec.realm.is_none());
    }

    #[test]
    fn a43_fingerprint_shape() {
        // Шейп-паритет `NewFingerprintVerifier`: валидный hex (32 байта,
        // с/без «:», смешанный регистр) — ОК при ЛЮБОЙ схеме; браузерный
        // ключ / не-hex / нечётная длина / иной размер — ошибка конфига
        // при ЛЮБОЙ схеме ( шейп-гейт ДО https-гейта).
        let ok_hex = "A1B2c3d4E5f6A7b8c9d0e1f2a3b4c5d6e7f80910a1b2c3d4e5f6a7b8c9d0e1f2";
        assert!(ok_hex.len() == 64 && fingerprint_shape_ok(ok_hex));
        // Колон-формат (порядок паритета: срезание ':' → трим → hex).
        let coloned: String = ok_hex
            .as_bytes()
            .chunks(2)
            .map(|c| format!("{}:", String::from_utf8_lossy(c)))
            .collect::<String>()
            .trim_end_matches(':')
            .to_string();
        assert!(fingerprint_shape_ok(&coloned));
        // Браузерные ключи отклоняются.
        for key in [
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
        ] {
            assert!(!fingerprint_shape_ok(key), "браузерный ключ {key}");
        }
        // Нечётная длина / не-hex / иной размер.
        assert!(!fingerprint_shape_ok(&ok_hex[..63]));
        assert!(!fingerprint_shape_ok(&format!("{ok_hex}ab")));
        assert!(!fingerprint_shape_ok(
            "z1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80910a1b2c3d4e5f6a7b8c9d0e1f2"
        ));
        // Через диспетчер: http + валидный — инертен (OK); http +
        // браузерный ключ — InvalidField (шейп при ЛЮБОЙ схеме).
        Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(realm_json(
                json!({ "server-url": "http://h:9000", "fingerprint": ok_hex }),
            )),
            target(),
        )
        .expect("валидный fingerprint при http — инертен");
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(realm_json(
                json!({ "server-url": "http://h:9000", "fingerprint": "chrome" }),
            )),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.fingerprint")
        ));
    }

    #[test]
    fn a43_da432_https_gates() {
        // https + непустое TLS-опционное поле → Unsupported с путём
        // (видимый задокументированный разрыв D-A4.3-2).
        for field in [
            "fingerprint",
            "name-cert-verify",
            "certificate",
            "private-key",
        ] {
            let value = if field == "fingerprint" {
                json!("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80910a1b2c3d4e5f6a7b8c9d0e1f2")
            } else {
                json!("some-value")
            };
            // Динамический ключ: собираем extra-объект вручную.
            let mut extra = serde_json::Map::new();
            extra.insert(field.to_string(), value);
            let err = Hysteria2NodeSpec::from_proxy_json(
                &hy2_json(realm_json(serde_json::Value::Object(extra))),
                target(),
            )
            .unwrap_err();
            let path = format!("realm-opts.{field}");
            assert!(
                matches!(err, ConnectError::Unsupported(p) if p == path),
                "{field}: {err:?}"
            );
        }
        // http + те же поля — ИНЕРТНЫ (паритет: mihomo TLS-конфиг для
        // http-схемы не применяется).
        let fp = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f80910a1b2c3d4e5f6a7b8c9d0e1f2";
        Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(realm_json(json!({
                "server-url": "http://h:9000",
                "fingerprint": fp,
                "name-cert-verify": "n",
                "certificate": "c",
                "private-key": "k",
            }))),
            target(),
        )
        .expect("http + TLS-опции — инертны");
        // Шейп-гейт приоритетнее https-гейта: https + браузерный ключ →
        // InvalidField (ошибка шейпа при ЛЮБОЙ схеме).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(realm_json(json!({ "fingerprint": "chrome" }))),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("realm-opts.fingerprint")
        ));
    }

    #[test]
    fn a43_debug_redacts_token() {
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(realm_json(json!({}))), target())
            .expect("realm");
        let dbg = format!("{spec:?}");
        assert!(
            !dbg.contains("secret-realm-token"),
            "спецификация должна скрывать токен: {dbg}"
        );
        assert!(dbg.contains("redacted"), "редация помечена: {dbg}");
        // сам RealmSpec тоже редACTED.
        let realm = spec.realm.expect("realm");
        let dbg = format!("{realm:?}");
        assert!(!dbg.contains("secret-realm-token"));
    }

    #[test]
    fn a43_server_url_oracle_vectors() {
        // Оракульные векторы Go `net/url` (D-47): handoff
        // `url_vectors.txt` + `url_vectors2.txt` (оракул
        // `oracle-a43/url_oracle`). Ожидаемые — ПОСЛЕ задокументированных
        // ужесточений D-A4.3-3: схема строго http/https; хост непустой;
        // порт ≤ 65535; зоны v6 не поддерживаются.
        // (вектор, https, хост, порт, Host-заголовок).
        const OK: &[(&str, bool, &str, Option<u16>, &str)] = &[
            // url_vectors.txt
            (
                "http://127.0.0.1:9000",
                false,
                "127.0.0.1",
                Some(9000),
                "127.0.0.1:9000",
            ),
            (
                "http://127.0.0.1:9000/",
                false,
                "127.0.0.1",
                Some(9000),
                "127.0.0.1:9000",
            ),
            (
                "http://127.0.0.1:9000/base",
                false,
                "127.0.0.1",
                Some(9000),
                "127.0.0.1:9000",
            ),
            (
                "https://realm.example.com",
                true,
                "realm.example.com",
                None,
                "realm.example.com",
            ),
            (
                "https://realm.example.com:8443/path",
                true,
                "realm.example.com",
                Some(8443),
                "realm.example.com:8443",
            ),
            (
                "HTTP://Example.COM:8080/Path",
                false,
                "Example.COM",
                Some(8080),
                "Example.COM:8080",
            ),
            ("http://[::1]:9000", false, "::1", Some(9000), "[::1]:9000"),
            ("http://[::1]", false, "::1", None, "[::1]"),
            ("http://host", false, "host", None, "host"),
            ("http://host:", false, "host", None, "host:"),
            ("http://host:0", false, "host", Some(0), "host:0"),
            (
                "http://user:pass@host:9000/p",
                false,
                "host",
                Some(9000),
                "host:9000",
            ),
            ("http://host/p?a=b#c", false, "host", None, "host"),
            ("http://host/a/b", false, "host", None, "host"),
            (
                "http://host:65535",
                false,
                "host",
                Some(65535),
                "host:65535",
            ),
            ("http://]host:80", false, "]host", Some(80), "]host:80"),
            ("http://1.2.3.4.5", false, "1.2.3.4.5", None, "1.2.3.4.5"),
            (
                "http://256.256.256.256",
                false,
                "256.256.256.256",
                None,
                "256.256.256.256",
            ),
            ("http://host:09000", false, "host", Some(9000), "host:09000"),
            // url_vectors2.txt
            ("http://\"host\"", false, "\"host\"", None, "\"host\""),
            (
                "http://h%C3%B6st",
                false,
                "h\u{00F6}st",
                None,
                "h\u{00F6}st",
            ),
            (
                "http://h\u{043E}st",
                false,
                "h\u{043E}st",
                None,
                "h\u{043E}st",
            ),
            ("http://user@host", false, "host", None, "host"),
            ("http://user:@host", false, "host", None, "host"),
            ("http://@host", false, "host", None, "host"),
            ("http://a@b@c:80", false, "c", Some(80), "c:80"),
            (
                "https://[2001:db8::1]:443",
                true,
                "2001:db8::1",
                Some(443),
                "[2001:db8::1]:443",
            ),
            (
                "http://HOST.EXAMPLE.COM",
                false,
                "HOST.EXAMPLE.COM",
                None,
                "HOST.EXAMPLE.COM",
            ),
            ("http://host:80/", false, "host", Some(80), "host:80"),
            ("http://host:0/", false, "host", Some(0), "host:0"),
            ("http://host:00", false, "host", Some(0), "host:00"),
            ("http://.", false, ".", None, "."),
            ("http://..", false, "..", None, ".."),
            ("http://host./p", false, "host.", None, "host."),
        ];
        for (raw, https, host, port, host_header) in OK {
            let parsed = parse_server_url(raw)
                .unwrap_or_else(|e| panic!("вектор {raw:?} должен парситься: {e:?}"));
            assert_eq!(parsed.https, *https, "схема {raw:?}");
            assert_eq!(parsed.host, *host, "хост {raw:?}");
            assert_eq!(parsed.port, *port, "порт {raw:?}");
            assert_eq!(parsed.host_header, *host_header, "Host {raw:?}");
        }
        // Ошибки: паритет Go + задокументированные ужесточения.
        const ERR: &[(&str, &str)] = &[
            // Битые схемы/форма (ужесточение: строго http/https, `//` обязательно).
            ("ftp://host", "схема не http/https"),
            ("ws://host", "схема не http/https"),
            ("//host", "нет схемы"),
            ("host:9000", "схема 'host' не http/https"),
            ("", "пустая строка"),
            // CTL-байты (паритет `stringContainsCTLByte`).
            ("http://ho\tst", "CTL \\t"),
            ("http://ho\nst", "CTL \\n"),
            ("http://ho\rst", "CTL \\r"),
            ("http://ho\u{0}st", "CTL NUL"),
            ("http://ho\u{7F}st", "CTL DEL"),
            // Недопустимые символы хоста (паритет InvalidHostError).
            ("http://ho\\st", "символ '\\'"),
            ("http://ho|st", "символ '|'"),
            ("http://ho^st", "символ '^'"),
            ("http://host name", "пробел в хосте"),
            // Порт (паритет validOptionalPort + ужесточение ≤ 65535).
            ("http://host:abc", "буквы в порту"),
            ("http://host:-1", "минус в порту"),
            ("http://host:+9000", "'+' в порту"),
            ("http://host:9000:1", "два ':' в host:port"),
            ("http://host:99999", "порт > 65535 (ужесточение)"),
            ("http://host:65536", "порт > 65535 (ужесточение)"),
            ("http://host:%39", "процент в порту"),
            ("http://host:9_0", "подчёркивание в порту"),
            // Пустой хост (ужесточение D-A4.3-3).
            ("http://:9000", "пустой хост"),
            ("http://", "пустой хост"),
            ("https://", "пустой хост"),
            ("http://host@", "пустой хост после userinfo"),
            // IP-literals / зоны (ужесточение: зоны не поддерживаются).
            ("http://[fe80::1%25eth0]:80", "зона v6 (ужесточение)"),
            ("http://[::1", "незакрытая скобка"),
            ("http://host[", "'[' не в начале"),
            ("http://[]:80", "пустой IP-literal"),
            ("http://[]", "пустой IP-literal"),
            ("http://[::1]x:80", "мусор после ']'"),
        ];
        for (raw, why) in ERR {
            let err =
                parse_server_url(raw).expect_err(&format!("вектор {raw:?} ({why}) должен падать"));
            assert!(
                matches!(err, ConnectError::InvalidField("realm-opts.server-url")),
                "{raw:?} ({why}): {err:?}"
            );
        }
        // userinfo-шейп (вне оракула: набор символов + %-формат).
        for bad in [
            "http://us er@host",
            "http://u%zz@host",
            "http://us%41@host\x01@h",
        ] {
            assert!(
                parse_server_url(bad).is_err(),
                "битый userinfo {bad:?} должен падать"
            );
        }
        // Валидный %-формат userinfo — ОК (значение отбрасывается).
        assert!(parse_server_url("http://u%41ser:p%40ss@host").is_ok());
    }

    #[test]
    fn a43_build_control_tls_http_and_verifier() {
        // http → без TLS (полная поддержка plain HTTP).
        let realm = parse_realm(
            &hy2_json(realm_json(json!({ "server-url": "http://h:9000" })))
                .as_object()
                .cloned()
                .unwrap(),
        )
        .expect("realm")
        .expect("активный");
        let (tls, name) = build_control_tls(&realm).expect("http — без TLS");
        assert!(tls.is_none());
        assert!(name.is_none());
        // https + skip-cert-verify → кастомный верификатор (руты НЕ
        // загружаются); ServerName = sni; ALPN по умолчанию http/1.1.
        let realm = parse_realm(
            &hy2_json(realm_json(json!({})))
                .as_object()
                .cloned()
                .unwrap(),
        )
        .expect("realm")
        .expect("активный");
        let (tls, name) = build_control_tls(&realm).expect("skip-cert-verify");
        assert!(tls.is_some());
        assert_eq!(
            tls.as_ref().unwrap().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "ALPN — точный pass-through"
        );
        let name = name.expect("ServerName");
        assert_eq!(
            name,
            rustls::pki_types::ServerName::try_from("ctrl.example.com".to_owned()).expect("DNS")
        );
        // ALPN не задан → ["http/1.1"] (решение дизайна A4.3).
        let realm = parse_realm(
            &hy2_json(realm_json(json!({ "alpn": null })))
                .as_object()
                .cloned()
                .unwrap(),
        )
        .expect("realm")
        .expect("активный");
        let (tls, _) = build_control_tls(&realm).expect("skip-cert-verify");
        assert_eq!(
            tls.as_ref().unwrap().alpn_protocols,
            vec![b"http/1.1".to_vec()]
        );
        // Невалидный SNI → InvalidTarget (до загрузки рут).
        let realm = parse_realm(
            &hy2_json(realm_json(json!({ "sni": "bad sni" })))
                .as_object()
                .cloned()
                .unwrap(),
        )
        .expect("realm")
        .expect("активный");
        assert!(matches!(
            build_control_tls(&realm),
            Err(ConnectError::InvalidTarget)
        ));
    }

    #[test]
    fn a43_build_control_tls_system_roots() {
        // https БЕЗ skip-cert-verify → системный траст-стек
        // (rustls-native-certs; fail-closed при пустом). На платформе с
        // пустым системным трастом — Tls-ошибка (документированное
        // поведение, не паника).
        let realm = parse_realm(
            &hy2_json(realm_json(
                json!({ "skip-cert-verify": false, "sni": null, "alpn": null }),
            ))
            .as_object()
            .cloned()
            .unwrap(),
        )
        .expect("realm")
        .expect("активный");
        match build_control_tls(&realm) {
            Ok((tls, name)) => {
                assert!(tls.is_some());
                // sni пуст → хост URL.
                let name = name.expect("ServerName");
                assert_eq!(
                    name,
                    rustls::pki_types::ServerName::try_from("realm.example.com".to_owned())
                        .expect("DNS")
                );
                assert_eq!(
                    tls.as_ref().unwrap().alpn_protocols,
                    vec![b"http/1.1".to_vec()]
                );
            }
            Err(ConnectError::Tls(_)) => { /* пустой системный траст-стек */
            }
            Err(e) => panic!("ожидался Ok или Tls (пустой траст), получен {e:?}"),
        }
    }

    #[tokio::test]
    async fn a43_resolve_realm_endpoints_literals() {
        // Резолв на IP-литералах (без DNS): порт control — явный или
        // дефолт схемы (80/443); STUN — порядок записей сохранён,
        // дефолт 3478.
        let realm = parse_realm(
            &hy2_json(json!({
                "realm-opts": {
                    "enable": true,
                    "server-url": "http://127.0.0.1",
                    "realm-id": "r",
                    "stun-servers": ["127.0.0.2:3478", "127.0.0.3"],
                }
            }))
            .as_object()
            .cloned()
            .unwrap(),
        )
        .expect("realm")
        .expect("активный");
        let (control, stun) = resolve_realm_endpoints(&realm).await.expect("литералы");
        assert_eq!(
            control,
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], 80))]
        );
        assert_eq!(
            stun,
            vec![
                std::net::SocketAddr::from(([127, 0, 0, 2], 3478)),
                std::net::SocketAddr::from(([127, 0, 0, 3], 3478)),
            ]
        );
        // https-дефолт 443.
        let realm = parse_realm(
            &hy2_json(json!({
                "realm-opts": {
                    "enable": true,
                    "server-url": "https://127.0.0.1",
                    "realm-id": "r",
                }
            }))
            .as_object()
            .cloned()
            .unwrap(),
        )
        .expect("realm")
        .expect("активный");
        let (control, stun) = resolve_realm_endpoints(&realm).await.expect("литералы");
        assert_eq!(
            control,
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], 443))]
        );
        assert!(stun.is_empty());
    }
}
