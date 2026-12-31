//! Trojan node dispatch slice (PROTO-02, P1 slice B).
//!
//! Wires the proven [`aeris_trojan`] codec/session crate into the connect
//! layer: `TrojanNodeSpec` (fail-closed field parsing from one decoded
//! `proxies[]` JSON value) → DNS resolve → [`aeris_transport`] TCP → rustls
//! TLS upgrade → Trojan request header → typed session (TCP stream / UDP
//! datagram association).
//!
//! # Transport surface (slice B + P2 срезы H, I)
//!
//! Proven and served here: **TCP + TLS** (the `connect_node` pattern,
//! mirrored function-by-function) with both session commands (TCP header +
//! raw stream; UDP association with per-datagram framing), plus the P2
//! срез H **WebSocket** transport (`network: ws`, включая `v2ray-http-
//! upgrade`), plus the P2 срез I **GUN** transport (`network: grpc`,
//! [`aeris_gun`]). Fail-closed on everything else:
//!
//! * `network` other than `tcp`/`ws`/`grpc` (http/h2/mkcp/quic) —
//!   [`ConnectError::Unsupported`]. NOTE: `network: http` и `network: h2` —
//!   mihomo-курёзности (trojan-адаптер проваливает их в ветку tcp: его
//!   network-диспетчер — только ws/grpc/tcp-дефолт, h2-транспорта у trojan
//!   в mihomo нет); Aeris отклоняет явно (строже, документированное
//!   отклонение). Mihomo transport parity (mkcp/quic) — очередь P2
//!   (PARITY §8); h2-транспорт закрыт срезом J для vless/vmess
//!   (`aeris-h2`), trojan его не имеет.
//! * `tls: false` (plaintext) — [`ConnectError::Unsupported`], mirroring the
//!   VLESS/VMess slice precedent (TLS is mandatory on this surface).
//! * `reality-opts` на Trojan-узле — ОБСЛУЖИВАЕТСЯ (A1):
//!   Trojan+REALITY композиция поверх TCP ([`connect_trojan_reality`]
//!   и UDP-ветка; пумп-туннель [`aeris_reality::reality_dial`];
//!   `ss-opts` разрешён — SSOpts независим от securityModes,
//!   паритет trojan.go:346-358). Взаимоисключения (паритет
//!   trojan.go:329-344): `shadow-tls-opts`/`ech-opts` с
//!   `reality-opts` — [`ConnectError::Unsupported`] (ECH+REALITY —
//!   строгее mihomo: [`aeris_reality::RealityConfig`] ECH-поверхности
//!   не имеет; честная фиксация D-36). `network` ≠ tcp с
//!   `reality-opts` — отклоняется.
//! * `ss-opts` (A7-2) — ОБСЛУЖИВАЕТСЯ: классический слой Shadowsocks
//!   ([`aeris_shadowsocks_core`], чистая комната mihomo
//!   `transport/shadowsocks` @ `af0c8cd6`); проводка —
//!   [`TrojanDataStream`] (после network-апгрейда, ПЕРЕД trojan-заголовком
//!   — паритет `streamConnContext`). Реестр — полный T1+T2 (A2, решение
//!   владельца :5514-5522): ss-opts наследует его целиком (паритет
//!   mihomo PickCipher); отложенные семейства T3 (CCM/CHACHA8/экзоты —
//!   задокументированное расхождение, решение владельца :5519-5522) +
//!   неизвестные имена — fail-closed (`Unsupported`, строгее mihomo,
//!   D-36).
//! * Mihomo-only Trojan add-ons — `restls-opts`, `jls-opts` —
//!   [`ConnectError::Unsupported`]: transport-level add-ons outside the
//!   protocol codec; парити-очередь A7 (см. журнал «A7 ДИЗАЙН»:
//!   restls — физический блокер D-36, jls — форк-ворк-айтем).
//! * `shadow-tls-opts` (A7-3) — ОБСЛУЖИВАЕТСЯ: [`parse_shadow_tls_opts`]
//!   → [`aeris_shadowtls_core::Spec`] (чистая комната mihomo
//!   `transport/shadowtls` @ `af0c8cd6`). v1 — passthrough-хендшейк с
//!   TLS 1.2-пином ([`aeris_tls::system_client_config_tls12`], пароль не
//!   используется); v2 — tee-хеш рукопожатия + app-data фрейминг
//!   ([`aeris_shadowtls_core::HashTee`] / `V2Stream` в пути
//!   [`crate::dial_transport`]). v3 — ОТЛОЖЕН (форк-ворк-айтем, та же
//!   очередь, что jls): `version: 3` — fail-closed [`Unsupported`]
//!   (строже mihomo, D-36 честная фиксация). ECH при активном
//!   shadow-tls игнорируется без ошибки (приоритет ShadowTLS — D-A7-3).
//! * `ech-opts` (A7-1) — ОБСЛУЖИВАЕТСЯ: общий [`crate::ech`] парсер
//!   (паритет A4.4/A5/A6) → [`TrojanNodeSpec::ech`]; прод-путь
//!   [`trojan_client_tls`] (ECH НА БИЛД-ТАЙМЕ). mihomo проводил ECH
//!   во все три ветки (tcp/ws/grpc — `TLSConfig.ECH`); наш
//!   [`trojan_client_tls`] — единый билдер конфига (применим ко
//!   всем сетям: вызывающая сторона передаёт его в `connect_trojan*`).
//! * `skip-cert-verify` is not wired anywhere in the connect layer (the
//!   caller supplies the TLS configuration; production uses the system
//!   store with full verification — there is no downgrade path).
//!
//! # Mihomo field mapping (TrojanOption, af0c8cd6)
//!
//! * `password` → the wire key input (SHA-224 hex derivation lives in the
//!   codec; secret — never logged, never surfaced in diagnostics).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / verification name (NOTE: Trojan cards use `sni`,
//!   while VMess cards use `servername` — both references keep this split;
//!   Aeris mirrors it field-for-field).
//! * `udp` → UDP associations allowed on the node.
//! * `client-fingerprint` (A1): профиль формовки `ClientHello`
//!   REALITY-хендшейка ([`TrojanNodeSpec::fingerprint`] →
//!   [`aeris_reality::RealityConfig`]); TLS-путь вне REALITY-
//!   композиции не потребляет — TLS-конфигурация приходит от
//!   вызывающей стороны ([`trojan_client_tls`], профиль передаётся
//!   вызовом). `alpn` — потребляется P2 срезом H ALPN-матрицей
//!   (ws → нодный `alpn` ?? `DefaultWebsocketALPN`; grpc →
//!   хардкод `["h2"]`, нодный `alpn` игнорируется; tcp → профиль
//!   вызывающей стороны без изменений).
//!
//! # Secret hygiene
//!
//! The password and the derived wire key are secret material: they are
//! parsed and used but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7; only field paths appear in errors).

use std::sync::Arc;

use aeris_transport::Transport;
use rustls::ClientConfig;

use crate::ech::EchSpec;
use crate::{ConnectError, GrpcOpts, NodeNetwork, NodeResolver, TargetSpec, WsOpts};

// ---------------------------------------------------------------------------
// Session type aliases over the transport stream (P2 срез H)
// ---------------------------------------------------------------------------

/// TLS-upgraded transport stream variant (TCP + TLS, без апгрейда).
pub type TrojanTlsStream = tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>;

/// Транспортный стрим после network-апгрейда (без SS-слоя): TCP+TLS или
/// WS/HTTPUpgrade-дуплекс ([`crate::TransportStream`]; plain HTTP
/// trojan-транспортом не является — mihomo-курёзность отклоняется на
/// разборе).
pub type TrojanStream = crate::TransportStream;

/// Дата-плоскость Trojan-сессии: транспортный стрим ПОСЛЕ network-апгрейда
/// и (опционально, A7-2) СЛОЕШНЫЙ Shadowsocks classic поверх него.
///
/// Паритет mihomo `streamConnContext` (trojan.go @ `af0c8cd6`:180-195):
/// `ssCipher.StreamConn(c)` применяется К УЖЕ апгрейденному стриму и ДО
/// `trojan.WriteHeader` — т.е. SS-кадры инкапсулируют и заголовок, и
/// application-байты сессии. [`TrojanDataStream::Plain`] — инертный путь
/// (ss-opts отсутствует/выключен): нулевое число ветвлений на вызов.
///
/// A1: обобщён по внутреннему стриму (`S = TrojanStream` по умолчанию —
/// существующие алиасы и пути не меняются): REALITY-композиция
/// ставит внутрь [`aeris_reality::RealityTunnel`] (туннель
/// `reality_dial`), SS-слой (если `ss-opts` активен) оборачивает УЖЕ
/// туннель — тот же паритет `streamConnContext` (SS-кадры
/// инкапсулируют trojan-заголовок; mihomo: SSOpts независим от
/// securityModes, trojan.go:346-358).
///
/// Оба варианта забксированы (`clippy::large_enum_variant`:
/// [`TrojanStream`] ≥ 1320 B — WS-вариант; `SsStream` вложенно держит
/// внутренний стрим + буферы). Одно выделение на соединение — не на
/// операцию; прецедент `TransportStream::Gun`/`H2`.
///
/// Делегирует [`tokio::io::AsyncRead`] / [`AsyncWrite`] (и авто-`Unpin`:
/// оба варианта Unpin при Unpin внутреннего стрима), поэтому сессии
/// `aeris_trojan` (generic-ные над стримом) принимают его без изменений.
pub enum TrojanDataStream<S = TrojanStream> {
    /// Апгрейденный транспортный стрим (ss-opts инертен).
    Plain(Box<S>),
    /// Shadowsocks classic слой (A7-2) поверх внутреннего стрима.
    Ss(Box<aeris_shadowsocks_core::SsStream<S, aeris_shadowsocks_core::OsRng>>),
}

impl<S> tokio::io::AsyncRead for TrojanDataStream<S>
where
    S: tokio::io::AsyncRead + Unpin,
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Оба варианта — Unpin (SsStream авто-Unpin при Unpin внутреннего
        // стрима: все поля — Vec/Option/булевы/Cipher/Rng).
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            Self::Ss(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl<S> tokio::io::AsyncWrite for TrojanDataStream<S>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            Self::Ss(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            Self::Ss(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            Self::Ss(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

/// TCP stream session (Trojan command 1: header + raw bidirectional bytes).
pub type TrojanTcpSession = aeris_trojan::TrojanTcpSession<TrojanDataStream>;
/// UDP datagram association session (Trojan command 3).
pub type TrojanUdpSession = aeris_trojan::TrojanUdpSession<TrojanDataStream>;

/// TCP read-половина сплита сессии (M-16в — паритет-программа;
/// транспортное семейство).
pub type TrojanTcpReadHalf = aeris_trojan::TrojanTcpReadHalf<TrojanDataStream>;
/// TCP write-половина сплита сессии (M-16в; транспортное семейство).
pub type TrojanTcpWriteHalf = aeris_trojan::TrojanTcpWriteHalf<TrojanDataStream>;
/// UDP send-половина сплита ассоциации (M-16в; транспортное семейство).
pub type TrojanUdpSendHalf = aeris_trojan::TrojanUdpSendHalf<TrojanDataStream>;
/// UDP recv-половина сплита ассоциации (M-16в; транспортное семейство).
pub type TrojanUdpRecvHalf = aeris_trojan::TrojanUdpRecvHalf<TrojanDataStream>;

/// Дата-плоскость Trojan-сессии поверх REALITY-туннеля (A1:
/// Trojan+REALITY композиция; [`aeris_reality::reality_dial`]).
pub type TrojanRealityDataStream = TrojanDataStream<aeris_reality::RealityTunnel>;
/// TCP-сессия (команда 1) поверх REALITY-туннеля.
pub type TrojanRealityTcpSession = aeris_trojan::TrojanTcpSession<TrojanRealityDataStream>;
/// UDP-ассоциация (команда 3) поверх REALITY-туннеля.
pub type TrojanRealityUdpSession = aeris_trojan::TrojanUdpSession<TrojanRealityDataStream>;

/// TCP read-половина сплита сессии (M-16в; REALITY семейство).
pub type TrojanRealityTcpReadHalf = aeris_trojan::TrojanTcpReadHalf<TrojanRealityDataStream>;
/// TCP write-половина сплита сессии (M-16в; REALITY семейство).
pub type TrojanRealityTcpWriteHalf = aeris_trojan::TrojanTcpWriteHalf<TrojanRealityDataStream>;
/// UDP send-половина сплита ассоциации (M-16в; REALITY семейство).
pub type TrojanRealityUdpSendHalf = aeris_trojan::TrojanUdpSendHalf<TrojanRealityDataStream>;
/// UDP recv-половина сплита ассоциации (M-16в; REALITY семейство).
pub type TrojanRealityUdpRecvHalf = aeris_trojan::TrojanUdpRecvHalf<TrojanRealityDataStream>;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one Trojan proxy node, sufficient to establish a
/// session. Built from validated config by the caller; this layer does not
/// re-validate the config schema (that is `aeris-config`'s job) but re-checks
/// field shapes fail-closed (defence in depth, `NodeSpec` precedent).
#[derive(Clone)]
pub struct TrojanNodeSpec {
    /// Node password (wire key input). Secret; never surfaced in diagnostics.
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port (TLS port for the TCP transport).
    pub port: u16,
    /// TLS SNI / certificate-verification name (Mihomo `sni`). `None`
    /// defaults to [`Self::server`].
    pub server_name: Option<String>,
    /// `reality-opts` (A1): REALITY-композиция Trojan+REALITY (TCP) —
    /// паритет mihomo `trojan.go` `reality-opts` + Xray
    /// `streamSettings`. Взаимоисключения securityModes (mihomo
    /// trojan.go:329-344): `shadow-tls-opts` и `ech-opts` с
    /// `reality-opts` — [`ConnectError::Unsupported`]; `ss-opts`
    /// РАЗРЕШЁН (mihomo: SSOpts независим от securityModes,
    /// trojan.go:346-358 — SS-кадры инкапсулируют trojan-заголовок
    /// поверх туннеля).
    pub reality: Option<crate::RealityOpts>,
    /// `client-fingerprint` (A1): профиль формовки `ClientHello`
    /// REALITY-хендшейка ([`aeris_reality::RealityConfig`]).
    /// Инертен вне REALITY-композиции (TLS-конфиг приходит от
    /// вызывающей стороны — [`trojan_client_tls`]).
    pub fingerprint: Option<String>,
    /// `udp`: the node accepts UDP associations.
    pub udp: bool,
    /// Transport network (`proxies[].network`): `tcp` (default), `ws` или
    /// `grpc`; всё прочее (включая mihomo-курёзность `http` → tcp-ветка)
    /// отклоняется на разборе.
    pub network: NodeNetwork,
    /// `ws-opts` (используется только при `network == Ws`; при другом
    /// транспорте инертен — семантика mihomo).
    pub ws_opts: Option<WsOpts>,
    /// `grpc-opts` (используется только при `network == Grpc`; при другом
    /// транспорте инертен — семантика mihomo).
    pub grpc_opts: Option<GrpcOpts>,
    /// Нодный `alpn` (ALPN-матрица — [`crate::transport_alpn`]: trojan ws →
    /// нодный `alpn` ?? `DefaultWebsocketALPN`; tcp → профиль вызывающей
    /// стороны без изменений).
    pub alpn: Option<Vec<String>>,
    /// `ech-opts` (A7-1): общий [`crate::ech`] парсер (паритет A4.4/A5/
    /// A6); ECH входит в TLS-конструкцию ([`trojan_client_tls`],
    /// НА БИЛД-ТАЙМЕ — форк `with_ech`, TLS 1.3-пин автоматически).
    pub ech: Option<EchSpec>,
    /// `ss-opts` (A7-2): Shadowsocks classic stream layer —
    /// [`aeris_shadowsocks_core::Cipher`] (KDF-ключ СЕКРЕТЕН; Debug
    /// редуцирует). Проводка — [`TrojanDataStream`] (после
    /// network-апгрейда, ПЕРЕД trojan-заголовком — паритет mihomo
    /// `streamConnContext`). Инертен при отсутствии/`enabled: false`.
    pub ss_cipher: Option<aeris_shadowsocks_core::Cipher>,
    /// `shadow-tls-opts` (A7-3): [`aeris_shadowtls_core::Spec`]
    /// (пароль СЕКРЕТЕН — `Spec`'s Debug редуцирует). v1 — TLS-конфиг
    /// с TLS 1.2-пином ([`trojan_client_tls`]); v2 — tee-хеш +
    /// фрейминг в [`crate::dial_transport`]. Инертен при отсутствии
    /// блока; гейта `enabled` НЕТ (асимметрия с ss-opts — паритет
    /// оркл `ShadowTLSOptions.Parse`: инертность = `password == ""`
    /// И `version == 0`).
    pub shadow_tls: Option<aeris_shadowtls_core::Spec>,
    /// TLS-trust поля верхнего уровня (срез 12-40b, дефект C6 —
    /// паритет mihomo `component/ca`): `skip-cert-verify`/
    /// `fingerprint`/`name-cert-verify`/`certificate`/`private-key`
    /// ([`crate::tls_trust`]). Применяются в [`trojan_client_tls`]
    /// (единый TLSConfig для всех сетей — паритет: mihomo строит один
    /// `GetTLSConfig` для опции узла); REALITY-ветки
    /// (`connect_trojan_reality*`) `ClientConfig` НЕ принимают — поля
    /// на них НЕ распространяются (модуль-док). Инертны при
    /// отсутствии. `Debug` редуцирует mTLS-пару.
    ///
    ///_NE_ путаница с [`Self::fingerprint`]: тот — `client-fingerprint`
    /// (uTLS-профиль REALITY-хендшейка), этот — SHA-256 пин
    /// сертификата (mihomo-паритет `fingerprint`).
    pub trust: crate::tls_trust::TrustFields,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`].
    pub dial: crate::basic_dial::DialOptions,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for TrojanNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the password is secret material (AGENTS §2).
        f.debug_struct("TrojanNodeSpec")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("udp", &self.udp)
            // RealityOpts::Debug редуцирует оба поля (СЕКРЕТ — §2).
            .field("reality", &self.reality)
            // EchSpec сам печатает длину ECHConfigList вместо байтов
            // (публичные данные DNS-зоны, объёмные — гигиена §2).
            .field("ech", &self.ech)
            // Cipher::Debug редуцирует KDF-ключ (СЕКРЕТ — §2).
            .field("ss_cipher", &self.ss_cipher)
            // Spec::Debug редуцирует пароль (СЕКРЕТ — §2).
            .field("shadow_tls", &self.shadow_tls)
            // TrustFields сам печатает наличия (СЕКРЕТ — §2: mTLS-ключ).
            .field("trust", &self.trust)
            .field("dial", &self.dial)
            .field("target", &self.target)
            .finish()
    }
}

impl TrojanNodeSpec {
    /// Build a [`TrojanNodeSpec`] from one already-decoded `proxies[]` JSON
    /// value (as exposed by `aeris-config::ConfigDocument::proxies`). The
    /// destination `target` is supplied by the caller — routing is a separate
    /// concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): Trojan over
    /// TCP, WebSocket or GUN with TLS is served; a `network` outside that set
    /// (включая mihomo-курёзность `http`), `tls: false`, взаимоисключающие
    /// securityMode-комбинации (`reality-opts`+`shadow-tls-opts`/`ech-opts`),
    /// the Mihomo-only add-on blocks, or a missing/empty `password` are
    /// rejected rather than silently downgraded. `reality-opts` на
    /// `network: tcp` — обслуживается A1-композицией
    /// ([`connect_trojan_reality`]).
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Password: required non-empty string (the wire key derivation is
        // SHA-224 over the password bytes; an empty password is a valid but
        // degenerate configuration the references accept — Aeris rejects it
        // fail-closed as a misconfiguration signal, mirroring the non-empty
        // uuid discipline of the VMess slice).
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

        // Network: `tcp` (default), `ws` и `grpc` имеют проверенные
        // connect-пути (P2 срез I добавил grpc). `http` — mihomo-курёзность
        // (trojan-адаптер проваливает http в ветку tcp); Aeris отклоняет
        // явно (строже, документированное отклонение). h2/mkcp/quic —
        // очередь P2 (PARITY §8).
        let network = match obj
            .get("network")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp")
        {
            "tcp" => NodeNetwork::Tcp,
            "ws" => NodeNetwork::Ws,
            "grpc" => NodeNetwork::Grpc,
            _ => return Err(ConnectError::Unsupported("network")),
        };

        // TLS: mandatory on this surface (plaintext fails closed, VLESS/VMess
        // precedent). REALITY composition (A1) additionally REQUIRES
        // `tls: true` — mihomo «requires TLS» семантика
        // (trojan.go securityMode-гейт); этот гейт его уже покрывает.
        match obj.get("tls").and_then(serde_json::Value::as_bool) {
            Some(true) => {}
            Some(false) => return Err(ConnectError::Unsupported("tls (plaintext)")),
            None => return Err(ConnectError::MissingField("proxies[].tls")),
        }
        // A1: `reality-opts` УБРАН из списка отказов —
        // ОБСЛУЖИВАЕТСЯ ([`crate::parse_reality_opts`] ниже;
        // композция Trojan+REALITY, TCP). restls/jls остаются
        // fail-closed (форк-ворк-айтемы — очередь A7).
        for addon in ["restls-opts", "jls-opts"] {
            if let Some(v) = obj.get(addon) {
                // An explicitly disabled/empty block is not a feature
                // request: empty objects pass; anything with content fails
                // closed.
                // A7-3: `shadow-tls-opts` ТОЖЕ УБРАН — обслуживается
                // [`parse_shadow_tls_opts`] (гейта `enabled` НЕТ — паритет
                // оркл `ShadowTLSOptions.Parse`; инертность = нулевая
                // пара password/version).
                if crate::addon_enabled(v) {
                    return Err(ConnectError::Unsupported("trojan addon block"));
                }
            }
        }
        // A1: REALITY-композиция (единый парсер; транспорт — только
        // TCP:/ws/grpc-сети отклоняются вместо молчаливого отката —
        // дисциплина VLESS/VMess-гейтов).
        let reality = crate::parse_reality_opts(obj)?;
        if reality.is_some() && network != NodeNetwork::Tcp {
            return Err(ConnectError::Unsupported(
                "reality-opts over non-tcp network (trojan)",
            ));
        }
        // A1: профиль формовки ClientHello REALITY (единый парсер —
        // реестр [`aeris_tls::profile_for_fingerprint`], fail-closed).
        let fingerprint = crate::parse_client_fingerprint(obj)?;

        // ech-opts (A7-1): общий парсер (паритет A4.4/A5/A6).
        let ech = crate::ech::parse_ech(obj)?;

        // ss-opts (A7-2): Shadowsocks classic слой (гейт `enabled` —
        // паритет mihomo `TrojanSSOption`; семейство → [`Cipher::pick`]).
        let ss_cipher = parse_ss_opts(obj)?;

        // shadow-tls-opts (A7-3): паритет mihomo `ShadowTLSOptions.Parse`
        // (гейта `enabled` НЕТ; нормализация версии 0→2; v3 — отложен,
        // fail-closed `Unsupported`).
        let shadow_tls = parse_shadow_tls_opts(obj)?;

        // A1: взаимоисключения securityModes (паритет mihomo
        // trojan.go:329-344 — ShadowTLS/Restls/JLS/REALITY >1 →
        // ошибка; restls/jls уже fail-closed выше). ECH+REALITY:
        // [`aeris_reality::RealityConfig`] ECH-поверхности не имеет —
        // Aeris отклоняет (СТРОЖЕ mihomo, который передаёт оба в
        // TLSConfig; рантайм-поведение ECH+Reality в mihomo не
        // верифицировалось — честная фиксация, D-36). `ss-opts` в
        // securityModes НЕ входит (trojan.go:346-358 — SSOpts
        // независим) — РАЗРЕШЁН.
        if reality.is_some() && shadow_tls.is_some() {
            return Err(ConnectError::Unsupported(
                "reality-opts with shadow-tls-opts",
            ));
        }
        if reality.is_some() && ech.is_some() {
            return Err(ConnectError::Unsupported("reality-opts with ech-opts"));
        }

        // SNI (Trojan cards use `sni`; VMess cards use `servername` — the
        // references keep this split, Aeris mirrors it).
        let server_name = obj
            .get("sni")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        // `udp` (absent/null → false, strict bool type).
        let udp = match obj.get("udp") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp")),
        };

        // Transport option blocks (P2 срез H + I): ws-opts/grpc-opts
        // разбираются fail-closed независимо от `network` (при network=tcp
        // инертен — семантика mihomo); http-opts у trojan-носителя нет
        // (mihomo trojan-адаптер: только ws-opts + grpc-opts).
        let ws_opts = crate::parse_ws_opts(obj)?;
        let grpc_opts = crate::parse_grpc_opts(obj)?;
        let alpn = crate::optional_str_array(obj, "alpn", "proxies[].alpn")?;

        // C6 (срез 12-40b): TLS-trust поля верхнего уровня (паритет
        // `GetTLSConfig`; шейп/загрузка пары — на разборе, как у
        // референса). `fingerprint` (пин) НЕ конфликтует с
        // `client-fingerprint` ([`Self::fingerprint`] — uTLS-профиль
        // REALITY): разные YAML-ключи.
        let trust = crate::tls_trust::TrustFields::parse(obj)?;
        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`crate::basic_dial`]).
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        Ok(Self {
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            reality,
            fingerprint,
            udp,
            network,
            ws_opts,
            grpc_opts,
            alpn,
            ech,
            ss_cipher,
            shadow_tls,
            trust,
            dial,
            target,
        })
    }

    /// The resolved codec client (wire key derived from the password).
    pub(crate) fn client(&self) -> aeris_trojan::TrojanClient {
        aeris_trojan::TrojanClient::new(&self.password)
    }

    /// Активны ли TLS-переопределения узла (M-16г — паритет-программа:
    /// публичный гейт для вызывающей стороны, прецедент
    /// [`crate::vmess::VmessNodeSpec::tls_overrides_active`] — решение
    /// владельца 31.12): НЕактивный набор = общий TLS-конфиг
    /// вызывающей стороны — нулевое изменение поведения; активный —
    /// пер-нода конфиг [`trojan_client_tls`]. REALITY-композиция
    /// `ClientConfig` НЕ принимает — на ней поля НЕ распространяются
    /// (прецедент C6; граница — доки полей).
    #[must_use]
    pub fn tls_overrides_active(&self) -> bool {
        self.ech.is_some() || self.shadow_tls.is_some() || self.trust.is_active()
    }
}

// ---------------------------------------------------------------------------
// ss-opts parsing (A7-2)
// ---------------------------------------------------------------------------

/// `ss-opts` (A7-2): Shadowsocks classic stream слой — паритет mihomo
/// `TrojanSSOption` (trojan.go @ `af0c8cd6`:72-76, 346-358):
///
/// * гейт — ключ `enabled` (Go bool; отсутствующий/`false` → инертен).
///   Это НЕ контент-гейт: блок с контентом, но без `enabled: true`,
///   инертен (нулевое значение Go `Enabled`) — расхождение с другими
///   аддонами ([`crate::addon_enabled`]), задокументированное (D-A7-2,
///   кандидат фап-фикса);
/// * `enabled: true` + пустой/отсутствующий `password` → ошибка (паритет
///   "empty password"; пароль — вход KDF, СЕКРЕТ);
/// * `method` отсутствующий/пустой → "AES-128-GCM" (паритет
///   trojan.go:350-352);
/// * метод → [`aeris_shadowsocks_core::Cipher::pick`] (UPPER + алиасы +
///   KDF MD5-каскад); реестр — полный T1+T2 (A2, решение владельца
///   :5514-5522, включая расширение `RC4` :5517): ss-opts наследует
///   его целиком (паритет mihomo PickCipher); отложенные семейства T3
///   (CCM/CHACHA8/экзоты — задокументированное расхождение :5519-5522) +
///   неизвестные имена — fail-closed [`ConnectError::Unsupported`]
///   (строже mihomo, D-36).
///
/// # Errors
/// [`ConnectError::InvalidField`] — шейп/тип полей (блок — объект,
/// `enabled` — bool, `method`/`password` — строки);
/// [`ConnectError::MissingField`] — `password` отсутствует при
/// `enabled: true`; [`ConnectError::Unsupported`] — метод вне реестра/
/// графа.
fn parse_ss_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<aeris_shadowsocks_core::Cipher>, ConnectError> {
    // Шейп блока: объект, либо отсутствие/null (нулевое значение Go →
    // инертен).
    let Some(value) = obj.get("ss-opts") else {
        return Ok(None);
    };
    let Some(block) = value.as_object() else {
        return match value {
            serde_json::Value::Null => Ok(None),
            _ => Err(ConnectError::InvalidField("proxies[].ss-opts")),
        };
    };

    // Гейт — ключ `enabled` (паритет Go bool; не-булев → fail-closed).
    let enabled = match block.get("enabled") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ConnectError::InvalidField("proxies[].ss-opts.enabled"));
        }
    };
    if !enabled {
        return Ok(None);
    }

    // password: обязателен и непуст (паритет "empty password"; типизация —
    // fail-closed).
    let password = match block.get("password") {
        None | Some(serde_json::Value::Null) => {
            return Err(ConnectError::MissingField("proxies[].ss-opts.password"));
        }
        Some(serde_json::Value::String(s)) if s.is_empty() => {
            return Err(ConnectError::InvalidField("proxies[].ss-opts.password"));
        }
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(ConnectError::InvalidField("proxies[].ss-opts.password"));
        }
    };

    // method: отсутствующий/пустой → AES-128-GCM (паритет
    // trojan.go:350-352).
    let method = match block.get("method") {
        None | Some(serde_json::Value::Null) => "AES-128-GCM",
        Some(serde_json::Value::String(s)) if s.is_empty() => "AES-128-GCM",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(ConnectError::InvalidField("proxies[].ss-opts.method"));
        }
    };

    // PickCipher-паритет: имя метода — конфиг-поле, не секрет; KDF-ключ
    // не surface'ится (ошибка крейта несёт лишь имя метода).
    aeris_shadowsocks_core::Cipher::pick(method, password)
        .map(Some)
        .map_err(|e| match e {
            aeris_shadowsocks_core::Error::CipherNotSupported(_) => {
                ConnectError::Unsupported("ss-opts method")
            }
            _ => ConnectError::InvalidField("proxies[].ss-opts.method"),
        })
}

// ---------------------------------------------------------------------------
// shadow-tls-opts parsing (A7-3)
// ---------------------------------------------------------------------------

/// `shadow-tls-opts` (A7-3): паритет mihomo `ShadowTLSOptions` +
/// `ShadowTLSOptions.Parse` (adapter/outbound/shadowtls.go @ `af0c8cd6`)
/// + `shadowtls.NewConfig`/`checkVersion` (transport/shadowtls/client.go):
///
/// * гейта `enabled` НЕТ (асимметрия с ss-opts — паритет оркл: у
///   `ShadowTLSOptions` нет булева поля);
/// * инертность = нулевая пара: `password == ""` И `version == 0` →
///   `None` (паритет `Parse`: `return nil, nil`);
/// * нормализация версии: `version == 0` → 2 (паритет `NewConfig`;
///   достижима лишь при непустом password — активная пара);
/// * диапазон 1..3 (паритет `checkVersion`): v1/v2 — [`Version`];
///   **v3 — ОТЛОЖЕН** (форк-ворк-айтем, та же очередь, что jls: хуки
///   session-id/raw ServerHello в форке не экспонируются, D-33) →
///   [`ConnectError::Unsupported`] (СТРОЖЕ mihomo — документированное
///   отклонение, D-36 честная фиксация); версия вне 1..3 →
///   [`ConnectError::InvalidField`] (паритет ошибки диапазона оркл);
/// * пароль — СЕКРЕТ: в ошибки попадает лишь путь поля, не значение
///   (AGENTS §2); `Spec`'s Debug редуцирует.
///
/// # Errors
/// [`ConnectError::InvalidField`] — шейп/тип (блок — объект,
/// `password` — строка, `version` — целое в диапазоне);
/// [`ConnectError::Unsupported`] — `version: 3` (отложен).
///
/// Срез 12-43d P4: парсер СТАЛ ОБЩИМ (`pub(crate)`) — потребители
/// trojan/vless/vmess (единый парсер `ShadowTLSOptions.Parse`).
pub(crate) fn parse_shadow_tls_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<aeris_shadowtls_core::Spec>, ConnectError> {
    // Шейп блока: объект, либо отсутствие/null (нулевое значение Go →
    // инертен).
    let Some(value) = obj.get("shadow-tls-opts") else {
        return Ok(None);
    };
    let Some(block) = value.as_object() else {
        return match value {
            serde_json::Value::Null => Ok(None),
            _ => Err(ConnectError::InvalidField("proxies[].shadow-tls-opts")),
        };
    };

    // password: строка либо отсутствие/null (нулевое значение Go → "").
    // Значение — СЕКРЕТ: в ошибки не surface'ится (лишь путь поля).
    let password = match block.get("password") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(ConnectError::InvalidField(
                "proxies[].shadow-tls-opts.password",
            ));
        }
    };

    // version: целое либо отсутствие/null (нулевое значение Go → 0).
    let version_raw = match block.get("version") {
        None | Some(serde_json::Value::Null) => 0,
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(v) => v,
            // Дробное/внедиапазонное целое — не парсится как Go `int`
            // (fail-closed, строгее молчаливого срезания).
            None => {
                return Err(ConnectError::InvalidField(
                    "proxies[].shadow-tls-opts.version",
                ));
            }
        },
        Some(_) => {
            return Err(ConnectError::InvalidField(
                "proxies[].shadow-tls-opts.version",
            ));
        }
    };

    // Инертность нулевой пары (паритет `Parse`: nil, nil).
    if password.is_empty() && version_raw == 0 {
        return Ok(None);
    }

    // Нормализация + диапазон (паритет `NewConfig` + `checkVersion`).
    let version = if version_raw == 0 { 2 } else { version_raw };
    let version = match version {
        1 => aeris_shadowtls_core::Version::V1,
        2 => aeris_shadowtls_core::Version::V2,
        3 => {
            // v3 ОТЛОЖЕН (форк-ворк-айтем — модуль-док крейта);
            // fail-closed строже mihomo (D-36).
            return Err(ConnectError::Unsupported("shadow-tls version 3"));
        }
        _ => {
            return Err(ConnectError::InvalidField(
                "proxies[].shadow-tls-opts.version",
            ));
        }
    };

    Ok(Some(aeris_shadowtls_core::Spec::new(
        version,
        password.to_owned(),
    )))
}

// ---------------------------------------------------------------------------
// TLS construction (A7: прод-путь вызывающей стороны — D-A7-1)
// ---------------------------------------------------------------------------

/// Собрать TLS-конфиг дата-плоскости Trojan (прод-путь вызывающей
/// стороны; прецедент [`crate::anytls::anytls_client_tls`] /
/// [`crate::tuic::tuic_client_tls`]): браузерный профиль (порядки
/// шифров/расширений) + ECH-режим (если `ech-opts` активен — D-A7-1,
/// общий [`crate::ech`]) + системный траст-стек (fail-closed).
///
/// A7-3 (`shadow-tls-opts`): при активном shadow-tls приоритет у
/// ShadowTLS — ECH игнорируется БЕЗ ошибки (D-A7-3; паритет: оркл
/// ws-ветка аддонов `TLSConfig` вообще без ECH-поля, trojan.go:112-124,
/// а камуфляжный хендшейк принадлежит shadowtls-транспорту). v1
/// дополнительно пинит TLS 1.2 ([`aeris_tls::system_client_config_tls12`]
/// — паритет `NewShadowTLS` Min/MaxVersion; пароль клиентом не
/// используется); v2/инерт — обычный конфиг (v2-хендшейк — обычная
/// TLS-сессия; tee-хеш и фрейминг — забота диал-пути
/// [`crate::dial_transport`]).
///
/// mihomo проводил ECH во все три ветки transport (tcp/ws/grpc —
/// `TLSConfig.ECH`); этот билдер — ЕДИНЫЙ конфиг для всех сетей
/// (вызывающая сторона передаёт его в [`connect_trojan`] и
/// [`connect_trojan_udp`] независимо от `network`).
///
/// TLS-trust поля спеки (`skip-cert-verify`/`fingerprint`/
/// `name-cert-verify`/`certificate`/`private-key` — срез 12-40b, C6,
/// [`crate::tls_trust`]) применяются К ВСЕМ веткам этого билдера
/// (паритет: mihomo строит один `GetTLSConfig` для опции узла — в
/// т.ч. камуфляжный хендшейк shadow-tls v1 несёт те же поля).
/// REALITY-ветки (`connect_trojan_reality*`) `ClientConfig` НЕ
/// принимают (рекорд-слой torajs-tls в aeris-reality) — траст-поля
/// на них НЕ распространяются (задокументировано). Профиль
/// `client-fingerprint` → профиль — забота вызывающей стороны
/// (параметр `profile`).
///
/// # Errors
/// Ошибки [`crate::ech::resolve_ech_mode`] (см. там) +
/// [`aeris_tls::Error`] (траст-стоп/сборка) + [`crate::tls_trust`]
/// (траст-механизм) → [`ConnectError::Tls`] (сообщение несёт
/// категорию ошибки сборки, без секретов).
pub async fn trojan_client_tls(
    spec: &TrojanNodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    // Имя DNS-вопроса динамического пути (D-A4.4-2): query-server-name
    // ?? sni ?? server (паритет mihomo `option.SNI = sni ?: server`,
    // trojan.go:286-288); то же имя — имя сверки пина ([`crate::tls_trust`]).
    // Срез 12-43d: тело — общая композиция [`crate::addon_client_tls`]
    // (единый билдер trojan/vless/vmess; семантика веток — в доке
    // билдера и здесь: A7-3 приоритет ShadowTLS над ECH, v1 —
    // TLS 1.2-пин, C6 — trust-поля ко всем веткам).
    let fallback = spec.server_name.as_deref().unwrap_or(&spec.server);
    crate::addon_client_tls(
        spec.ech.as_ref(),
        spec.shadow_tls.as_ref(),
        &spec.trust,
        fallback,
        profile,
        shuffle,
    )
    .await
}

// ---------------------------------------------------------------------------
// Connect paths (transport per node network; mirrors the connect_node pattern)
// ---------------------------------------------------------------------------

/// Represent the target host as a Trojan wire address (domain validation per
/// the codec: charset enforced on parse, length on construction).
fn trojan_target_address(host: &str) -> Result<aeris_trojan::Address, ConnectError> {
    if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(aeris_trojan::Address::V4(ipv4.octets()));
    }
    if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
        return Ok(aeris_trojan::Address::V6(ipv6.octets()));
    }
    // Domain: the codec validates the character set/length on encode; reject
    // empty here for a clear connect-time error.
    if host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    aeris_trojan::Address::domain(host).map_err(|_| ConnectError::InvalidTarget)
}

/// Resolve the node server, connect over the transport (dual-stack, address
/// by address) и выполнить апгрейд по транспортной сети узла (TCP+TLS или
/// WS/HTTPUpgrade — [`crate::dial_transport`]). Протокольный отказ на
/// доступном адресе авторитетен (без cross-family retry), matching
/// `connect_node`.
///
/// SNI/Host-семантика (mihomo trojan.go + transport/trojan/websocket.go +
/// GUN-ветка trojan.go @ `af0c8cd6`): TLS ServerName = `sni` ?? хост узла
/// (оркл дефолтит SNI сервером на инициализации, trojan.go:286-287; отката
/// на кастомный Host из ws-opts НЕТ, в отличие от vless/vmess); WS Host
/// (дефолт апгрейда) = `sni` ?? хост узла (`wsOpts.Host`), кастомный `Host`
/// из ws-opts.headers переопределяет в хендшейке; GUN Host (`:authority`) =
/// тот же разрешённый `sni` ?? хост узла (оркл GUN-ветка: `option.SNI`
/// после дефолта).
async fn dial_stream(
    spec: &TrojanNodeSpec,
    transport: &Transport,
    tls: &Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<TrojanStream, ConnectError> {
    // TLS SNI: ws и grpc — `sni` ?? хост узла (оркл-дефолт SNI = сервер);
    // tcp — существующая семантика (`server_name_for`: сервер → перекрытие;
    // пустая строка → InvalidTarget).
    let tls_sni = match spec.network {
        NodeNetwork::Ws | NodeNetwork::Grpc => {
            let name = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.server);
            rustls::pki_types::ServerName::try_from(name.to_owned())
                .map_err(|_| ConnectError::InvalidTarget)?
        }
        NodeNetwork::Tcp => crate::server_name_for(&spec.server, spec.server_name.as_deref())?,
        // Отсекается на разборе (from_proxy_json): только tcp/ws/grpc
        // (mihomo trojan-адаптер h2-транспорт не имеет — http/h2 провали
        // в default TCP-ветку оркл; kcp-ветки у trojan тоже нет —
        // Aeris отклоняет явно, строже — документированное отклонение,
        // прецедент среза H).
        NodeNetwork::Http | NodeNetwork::XHttp | NodeNetwork::H2 | NodeNetwork::Mkcp => {
            return Err(ConnectError::Unsupported("network"));
        }
    };
    // ALPN-матрица: trojan ws → нодный alpn ?? DefaultWebsocketALPN
    // (["http/1.1"]); grpc → хардкод ["h2"] (нодный alpn игнорируется);
    // tcp → профиль вызывающей стороны без изменений.
    // A7-3: ws + активный аддон (shadow-tls) → ALPN хардкод
    // ["http/1.1"], нодный `alpn` ПЕРЕКРЫВАЕТСЯ (паритет trojan.go:111-120:
    // ветка аддонов `NextProtos: []string{"http/1.1"}`); tcp/grpc —
    // без изменений (паритет: аддон-флаг на них не влияет).
    let tls_cfg = crate::tls_with_alpn(
        tls,
        crate::transport_alpn(
            spec.network,
            true,
            spec.shadow_tls.is_some(),
            spec.alpn.as_deref(),
        ),
    );
    // WS-опции апгрейда (дефолт Host = sni ?? хост узла — wsOpts.Host).
    let ws_options = match spec.network {
        NodeNetwork::Ws => {
            let host = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.server)
                .to_owned();
            Some(crate::upgrade_options(host, spec.ws_opts.as_ref()))
        }
        _ => None,
    };
    // GUN-параметры (оркл trojan.go GUN-ветка: gun Host = `option.SNI` —
    // после оркл-дефолта SNI = сервер; тот же разрешённый путь, что и TLS
    // SNI; фолбэка на кастомный Host нет).
    let gun = match spec.network {
        NodeNetwork::Grpc => {
            let opts = spec.grpc_opts.clone().unwrap_or_default();
            let host = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.server)
                .to_owned();
            Some(aeris_gun::GunConfig {
                service_name: opts.service_name,
                user_agent: opts.user_agent,
                host,
                ping_interval_secs: opts.ping_interval,
            })
        }
        _ => None,
    };
    crate::dial_transport(
        transport,
        &spec.server,
        spec.port,
        &spec.dial,
        spec.network,
        tls_sni,
        &tls_cfg,
        crate::TransportUpgrade {
            ws: ws_options.as_ref(),
            http: None,
            gun,
            // h2: trojan-адаптер mihomo h2-транспорт не имеет (отсекается
            // на разборе — см. выше).
            h2: None,
            // mKCP: kcp-ветки у trojan-адаптера mihomo нет (отсекается на
            // разборе — см. выше).
            mkcp: None,
        },
        // A7-3: shadow-tls-спека (v1 — конфиг уже запинен
        // `trojan_client_tls`, здесь инертна; v2 — tee-хеш + фрейминг
        // в диал-пути).
        spec.shadow_tls.as_ref(),
        // M-16в (паритет-программа): шов нодного резолвера проведён
        // (профиль `connect_node` — M-15б-2б/M-16а/M-16б дисциплина);
        // `None` — системный путь (DNS выключен).
        node_resolver,
    )
    .await
}

/// Establish a Trojan TCP stream session (command 1) to `spec` using
/// `transport` and the caller-supplied TLS configuration `tls`.
///
/// Flow: target address → resolve → transport TCP connect → TLS upgrade →
/// Trojan request header. The session owns the upgraded stream; the caller
/// reads and writes the target's bytes through it (the protocol has no
/// response header — raw bytes after the request header).
pub async fn connect_trojan(
    spec: &TrojanNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<TrojanTcpSession, ConnectError> {
    let address = trojan_target_address(&spec.target.host)?;
    let stream = dial_stream(spec, transport, &tls, node_resolver).await?;
    // A7-2: SS classic слой — ПОСЛЕ network-апгрейда, ПЕРЕД trojan-
    // заголовком (паритет mihomo streamConnContext:180-183).
    let stream = match spec.ss_cipher.clone() {
        Some(cipher) => TrojanDataStream::Ss(Box::new(cipher.wrap(stream))),
        None => TrojanDataStream::Plain(Box::new(stream)),
    };
    spec.client()
        .connect_tcp(stream, &address, spec.target.port)
        .await
        .map_err(ConnectError::Trojan)
}

/// Establish a Trojan UDP association (command 3): datagrams ride the same
/// connection with per-packet address framing (fixed destination = the
/// association target, Mihomo client semantics). Requires the node's `udp`
/// flag (reference: UDP associations resolve only on nodes with UDP).
pub async fn connect_trojan_udp(
    spec: &TrojanNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<TrojanUdpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let address = trojan_target_address(&spec.target.host)?;
    let stream = dial_stream(spec, transport, &tls, node_resolver).await?;
    // A7-2: SS classic слой (тот же паритет streamConnContext —
    // UDP-ассоциация тоже обёрнута; mihomo применяет StreamConn к обоим
    // командам).
    let stream = match spec.ss_cipher.clone() {
        Some(cipher) => TrojanDataStream::Ss(Box::new(cipher.wrap(stream))),
        None => TrojanDataStream::Plain(Box::new(stream)),
    };
    spec.client()
        .connect_udp(stream, &address, spec.target.port)
        .await
        .map_err(ConnectError::Trojan)
}

// ---------------------------------------------------------------------------
// REALITY connect paths (A1: Trojan+REALITY композиция, TCP)
// ---------------------------------------------------------------------------

/// Задиспаться REALITY-туннелем узла (A1): resolve → TCP-соединение
/// (dual-stack, адрес за адресом) → [`aeris_reality::reality_dial`]
/// (пумп-задача: хендшейк + копирующая петля рекорд-слоя) → SS-слой
/// (если `ss-opts` активен) ПОВЕРХ туннеля (паритет mihomo
/// `streamConnContext`: SS-кадры инкапсулируют trojan-заголовок;
/// SSOpts независим от securityModes — trojan.go:346-358).
///
/// Протокольный отказ на доступном адресе авторитетен (без
/// cross-family retry) — паритет [`crate::connect_reality`].
/// `deadline` ограничивает ТОЛЬКО хендшейк REALITY.
async fn dial_reality_stream(
    spec: &TrojanNodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<TrojanRealityDataStream, ConnectError> {
    let reality = spec
        .reality
        .as_ref()
        .ok_or(ConnectError::Unsupported("reality-opts"))?;
    let reality_config = crate::build_reality_config(
        reality,
        &spec.server,
        spec.server_name.as_deref(),
        spec.fingerprint.as_deref(),
    );
    // M-16в: шов нодного резолвера (адресная фаза до REALITY-туннеля —
    // профиль `connect_node`; прецедент M-16а/M-16б).
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent` —
    // [`crate::dial_policy`]); хендшейк-фаза после ПОБЕДИТЕЛЯ (отказ
    // авторитетен на первом доступном адресе).
    let tcp = crate::basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let dial = spec.dial.clone();
        async move { crate::basic_dial::connect_node_stream(addr, &dial).await }
    })
    .await?;
    // Хендшейк-фаза: отказ авторитетен на первом доступном адресе.
    let tunnel = aeris_reality::reality_dial(tcp, reality_config, deadline)
        .await
        .map_err(ConnectError::Reality)?;
    // A7-2: SS classic слой — над туннелем, ПЕРЕД trojan-заголовком.
    Ok(match spec.ss_cipher.clone() {
        Some(cipher) => TrojanDataStream::Ss(Box::new(cipher.wrap(tunnel))),
        None => TrojanDataStream::Plain(Box::new(tunnel)),
    })
}

/// Установить Trojan TCP-сессию (команда 1) поверх REALITY-туннеля
/// (A1: Trojan+REALITY, паритет mihomo `trojan.go` `reality-opts`).
///
/// Flow: адрес назначения → resolve → TCP → `reality_dial`
/// (рекорд-слой REALITY) → [SS-слой] → Trojan-заголовок.
/// `deadline` ограничивает хендшейк REALITY; сессия владеет
/// туннелем.
pub async fn connect_trojan_reality(
    spec: &TrojanNodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<TrojanRealityTcpSession, ConnectError> {
    let address = trojan_target_address(&spec.target.host)?;
    let stream = dial_reality_stream(spec, deadline, node_resolver).await?;
    spec.client()
        .connect_tcp(stream, &address, spec.target.port)
        .await
        .map_err(ConnectError::Trojan)
}

/// Установить Trojan UDP-ассоциацию (команда 3) поверх
/// REALITY-туннеля (A1). Датаграммы едут С ПЕР-ПАКЕТНОЙ
/// адресацией внутри туннеля (семантика команды 3); требуется
/// флаг `udp` узла (прецедент [`connect_trojan_udp`]).
pub async fn connect_trojan_reality_udp(
    spec: &TrojanNodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<TrojanRealityUdpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let address = trojan_target_address(&spec.target.host)?;
    let stream = dial_reality_stream(spec, deadline, node_resolver).await?;
    spec.client()
        .connect_udp(stream, &address, spec.target.port)
        .await
        .map_err(ConnectError::Trojan)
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

    fn trojan_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("password".into(), json!("test-password"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(443));
        map.insert("tls".into(), json!(true));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    /// Валидный 32-байтный REALITY-ключ (64 hex-нуля — парсер
    /// [`aeris_reality::RealityConfig::parse_key32`] принимает hex и
    /// base64url без паддинга).
    const TEST_REALITY_KEY: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn minimal_spec_parses() {
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert!(!spec.udp);
    }

    /// M-16г: гейт `tls_overrides_active` — инертный набор молчит
    /// (нулевое изменение поведения — общий TLS вызывающей стороны);
    /// активный (ECH/shadow-tls/trust-поле) — гейт срабатывает
    /// (пер-нода конфиг — гибрид вызывающей стороны; прецедент
    /// [`crate::vmess::VmessNodeSpec`]).
    #[test]
    fn tls_overrides_gate_detects_active_set() {
        let inert = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("ok");
        assert!(!inert.tls_overrides_active());

        let ech = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .expect("ech парсится");
        assert!(ech.tls_overrides_active());

        let shadow = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "shadow-tls-opts": { "password": "pw", "version": 2 }
            })),
            target(),
        )
        .expect("shadow-tls парсится");
        assert!(shadow.tls_overrides_active());

        let trust = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "skip-cert-verify": true })),
            target(),
        )
        .expect("trust парсится");
        assert!(trust.tls_overrides_active());
    }

    #[test]
    fn sni_maps_to_server_name() {
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "sni": "cdn.example" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
    }

    #[test]
    fn udp_flag_strict() {
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "udp": true })), target())
            .expect("ok");
        assert!(spec.udp);
        let err = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "udp": "yes" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn password_required_nonempty() {
        let err = TrojanNodeSpec::from_proxy_json(
            &json!({
                "server": "n", "port": 443, "tls": true
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn tls_mandatory() {
        let err = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        let err = TrojanNodeSpec::from_proxy_json(
            &json!({
                "password": "p", "server": "n", "port": 443
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
    }

    #[test]
    fn unsupported_networks_rejected() {
        // P2 срез I: подаются tcp/ws/grpc. `http` — mihomo-курёзность
        // (trojan-адаптер проваливает http в ветку tcp); Aeris отклоняет
        // явно (строже, документированное отклонение). h2/gun/quic/mkcp —
        // очередь P2 (PARITY §8).
        for net in ["http", "h2", "gun", "quic", "mkcp"] {
            let err =
                TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "network": net })), target())
                    .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "network={net}");
        }
    }

    #[test]
    fn ws_network_parses_with_opts_and_alpn() {
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "network": "ws",
                "ws-opts": { "path": "/trojan", "v2ray-http-upgrade": true },
                "alpn": ["h2"]
            })),
            target(),
        )
        .expect("ws");
        assert_eq!(spec.network, NodeNetwork::Ws);
        assert!(spec.ws_opts.expect("ws-opts").v2ray_http_upgrade);
        assert_eq!(spec.alpn, Some(vec!["h2".to_owned()]));
        // tcp по умолчанию.
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("tcp");
        assert_eq!(spec.network, NodeNetwork::Tcp);
    }

    #[test]
    fn grpc_network_parses_with_opts() {
        // P2 срез I: grpc принимается; grpc-opts парсятся (инертны при
        // чужой сети — семантика mihomo).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "network": "grpc",
                "grpc-opts": { "grpc-service-name": "TrojanSvc", "max-streams": 4 }
            })),
            target(),
        )
        .expect("grpc");
        assert_eq!(spec.network, NodeNetwork::Grpc);
        let opts = spec.grpc_opts.expect("grpc-opts");
        assert_eq!(opts.service_name, "TrojanSvc");
        assert_eq!(opts.max_streams, 4);
        // Пустой grpc-opts блок отсутствует → None (дефолты на диале).
        let spec =
            TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "network": "grpc" })), target())
                .expect("grpc bare");
        assert!(spec.grpc_opts.is_none());
    }

    #[test]
    fn addon_blocks_rejected_when_enabled() {
        // A1: `reality-opts` БОЛЬШЕ НЕ отклоняется — активный блок
        // парсится в RealityOpts (проводка — `a1_reality_wiring`);
        // шейп-ошибки fail-closed там же (здесь — дым: не-32-байтный
        // ключ → InvalidField, а не «аддон-блок»).
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "reality-opts": { "public-key": "x" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].reality-opts.public-key")
        ));
        // inert blocks pass: disabled ss-opts, empty ech-opts
        TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ss-opts": { "enabled": false } })),
            target(),
        )
        .expect("inert ss-opts");
        TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "ech-opts": {} })), target())
            .expect("empty ech-opts");
        // A7-1: `ech-opts` БОЛЬШЕ НЕ отклоняется — активный блок
        // парсится в EchSpec (проводка — `a7_ech_wiring`), инертные
        // варианты покрыты там же.
        // A7-2: `ss-opts` ТОЖЕ БОЛЬШЕ НЕ отклоняется — активный блок
        // парсится в Cipher (проводка — `a7_ss_opts_wiring`); шейп-
        // ошибки (включая не-булев `enabled`) покрыты там же.
    }

    #[test]
    fn client_key_derivation_matches_codec() {
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("ok");
        // The codec derives hex(SHA-224(password)); the dispatch never
        // touches the key material beyond handing the password over.
        let client = spec.client();
        // Smoke: Debug is redacted (no key material in diagnostics).
        let dbg = format!("{client:?}");
        assert!(dbg.contains("redacted"), "debug must redact: {dbg}");
        // The spec Debug redacts the password too.
        let spec_dbg = format!("{spec:?}");
        assert!(
            !spec_dbg.contains("test-password"),
            "spec debug must redact the password: {spec_dbg}"
        );
    }

    /// ech-opts WIRING (A7-1, D-A7-1): активный блок → [`EchSpec`]
    /// (общий парсер A4.4; юнит-векторы парсинга — в `crate::ech`);
    /// инертные варианты → None.
    #[test]
    fn a7_ech_wiring() {
        // Инертные варианты.
        for extra in [
            json!({}),
            json!({ "ech-opts": null }),
            json!({ "ech-opts": { "enable": false } }),
            json!({ "ech-opts": {} }),
        ] {
            let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(extra.clone()), target())
                .expect("inert");
            assert!(spec.ech.is_none(), "expected inert for {extra}");
        }
        // Активный блок со статикой (base64 → байты ПРИ ПАРСИНГЕ).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ech-opts": { "enable": true, "config": "YWJjZA==" } })),
            target(),
        )
        .expect("ok");
        let ech = spec.ech.expect("active");
        assert_eq!(ech.config, Some(b"abcd".to_vec()));
        assert!(ech.query_server_name.is_none());
        // Активный блок БЕЗ конфига → динамический DNS-путь (паритет
        // `!= ""`-гейта mihomo).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .expect("ok");
        assert!(spec.ech.expect("active dns path").config.is_none());
        // Перекрытие имени DNS-вопроса.
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "ech-opts": { "enable": true, "query-server-name": "dns.example" }
            })),
            target(),
        )
        .expect("ok");
        let ech = spec.ech.expect("active");
        assert_eq!(ech.query_server_name.as_deref(), Some("dns.example"));
        // Пустой query-server-name = нет перекрытия (паритет mihomo).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ech-opts": { "enable": true, "query-server-name": "" } })),
            target(),
        )
        .expect("ok");
        assert!(spec.ech.expect("active").query_server_name.is_none());
        // Невалидный base64 → InvalidField (ранняя валидация, паритет
        // Go StdEncoding — проверено эмпирически в A4.4).
        for bad in ["!!!!", "abc", "YQ"] {
            let err = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({ "ech-opts": { "enable": true, "config": bad } })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].ech-opts.config")),
                "{bad}"
            );
        }
        // Debug: длина вместо байтов (публичные данные объёмные — §2).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ech-opts": { "enable": true, "config": "YWJjZA==" } })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<4 bytes>"), "{dbg}");
        assert!(!dbg.contains("test-password"));
    }

    // --- A7-2: ss-opts WIRING (D-A7-2; паритет mihomo TrojanSSOption
    // trojan.go @ af0c8cd6:72-76, 346-358 + streamConnContext:180-183) ---

    /// Гейт `enabled` (не контент-гейт), дефолтный метод, дисциплина
    /// пароля, шейп-ошибки, отложенные семейства — fail-closed.
    #[test]
    fn a7_ss_opts_wiring() {
        use aeris_shadowsocks_core::{AeadMethod, Method, StreamMethod};

        // Инертные варианты (паритет: нулевое значение Go `Enabled` —
        // контент БЕЗ `enabled: true` инертен; расхождение с контент-
        // гейтом [`crate::addon_enabled`] задокументировано — D-A7-2).
        for extra in [
            json!({}),
            json!({ "ss-opts": null }),
            json!({ "ss-opts": {} }),
            json!({ "ss-opts": { "enabled": false } }),
            json!({ "ss-opts": { "method": "AES-256-GCM", "password": "pw" } }),
        ] {
            let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(extra.clone()), target())
                .expect("inert");
            assert!(spec.ss_cipher.is_none(), "expected inert for {extra}");
        }

        // Активный БЕЗ method → AES-128-GCM (паритет trojan.go:350-352);
        // пустой method → тот же дефолт.
        for method in [None, Some("")] {
            let mut block = serde_json::Map::new();
            block.insert("enabled".into(), json!(true));
            block.insert("password".into(), json!("ss-pw"));
            if let Some(m) = method {
                block.insert("method".into(), json!(m));
            }
            let spec = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({ "ss-opts": serde_json::Value::Object(block) })),
                target(),
            )
            .expect("ok");
            let cipher = spec.ss_cipher.expect("active");
            assert_eq!(
                cipher.method(),
                Method::Aead(AeadMethod::Aes128Gcm),
                "method={method:?}"
            );
            assert_eq!(cipher.key_len(), 16);
        }

        // Реестр методов: UPPER + алиасы + длины ключей (KDF-результат).
        for (name, expect, len) in [
            ("aes-256-gcm", Method::Aead(AeadMethod::Aes256Gcm), 32usize),
            ("AES-192-GCM", Method::Aead(AeadMethod::Aes192Gcm), 24),
            (
                "AEAD_CHACHA20_POLY1305",
                Method::Aead(AeadMethod::ChaCha20Poly1305),
                32,
            ),
            ("aes-128-ctr", Method::Stream(StreamMethod::Aes128Ctr), 16),
            (
                "chacha20-ietf",
                Method::Stream(StreamMethod::ChaCha20Ietf),
                32,
            ),
            // A2 (решение владельца :5514-5522): T2-реестр — полный;
            // ss-opts наследует его (включая расширение RC4 :5517).
            ("RC4-MD5", Method::Stream(StreamMethod::Rc4Md5), 16),
            ("AES-128-CFB", Method::Stream(StreamMethod::Aes128Cfb), 16),
            ("CHACHA20", Method::Stream(StreamMethod::ChaCha20Legacy), 32),
            ("RC4", Method::Stream(StreamMethod::Rc4), 16),
            (
                "xchacha20",
                Method::Stream(StreamMethod::XChaCha20Stream),
                32,
            ),
            ("DUMMY", Method::Dummy, 0),
        ] {
            let spec = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({
                    "ss-opts": { "enabled": true, "method": name, "password": "ss-pw" }
                })),
                target(),
            )
            .expect("ok");
            let cipher = spec.ss_cipher.expect("active");
            assert_eq!(cipher.method(), expect, "метод {name}");
            assert_eq!(cipher.key_len(), len, "длина {name}");
        }

        // password: отсутствующий → MissingField; пустой → InvalidField
        // (паритет mihomo "empty password", trojan.go:347-349).
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ss-opts": { "enabled": true } })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ConnectError::MissingField("proxies[].ss-opts.password")
            ),
            "{err:?}"
        );
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ss-opts": { "enabled": true, "password": "" } })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ConnectError::InvalidField("proxies[].ss-opts.password")
            ),
            "{err:?}"
        );

        // Шейп-ошибки — fail-closed (строже YAML-декода Go).
        for (extra, path) in [
            (
                json!({ "ss-opts": { "enabled": "false", "password": "pw" } }),
                "proxies[].ss-opts.enabled",
            ),
            (
                json!({ "ss-opts": { "enabled": true, "method": 123, "password": "pw" } }),
                "proxies[].ss-opts.method",
            ),
            (
                json!({ "ss-opts": { "enabled": true, "method": "AES-256-GCM", "password": 1 } }),
                "proxies[].ss-opts.password",
            ),
            (json!({ "ss-opts": "aes-256-gcm" }), "proxies[].ss-opts"),
        ] {
            let err =
                TrojanNodeSpec::from_proxy_json(&trojan_json(extra.clone()), target()).unwrap_err();
            assert!(
                matches!(&err, ConnectError::InvalidField(p) if *p == path),
                "{extra} → {err:?}"
            );
        }

        // Отложенные семейства T3 (решение владельца :5519-5522 —
        // задокументированное расхождение) + имена вне реестра
        // (не алиасы) → Unsupported. T2-имена (RC4-MD5/CFB/CHACHA20)
        // с A2 ОБСЛУЖИВАЮТСЯ (см. список выше).
        for name in ["AES-256-CCM", "XCHACHA20-POLY1305", "BOGUS-CIPHER"] {
            let err = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({
                    "ss-opts": { "enabled": true, "method": name, "password": "pw" }
                })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::Unsupported("ss-opts method")),
                "{name} → {err:?}"
            );
        }

        // Debug: KDF-ключ редуцирован (СЕКРЕТ — §2); метод виден.
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "ss-opts": { "enabled": true, "method": "AES-256-GCM", "password": "ss-secret-pw" }
            })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("ss-secret-pw"), "{dbg}");
    }

    // --- A7: trojan_client_tls (D-A7-1; прод-путь вызывающей стороны —
    // прецедент a6_anytls_client_tls_* / a5_tuic_client_tls_* тестов) ---

    /// Валидный рукоделный EchConfigList — тот же лэйаут, что фикстур
    /// в `crate::ech`/`aeris-tls`/`tuic.rs`/`anytls.rs` (V18 0xFE0D,
    /// kem P256 0x0010, HKDF-SHA256 0x0001, AES-128-GCM 0x0001,
    /// public_name "example.com", без расширений). Дублирование
    /// фикстура — тестовое (не API).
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
    async fn a7_trojan_client_tls_inert_builds_plain() {
        // Инертный спек → обычный конфиг (браузерный пресет применён);
        // SNI включён (дефолт форка).
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("ok");
        let tls = trojan_client_tls(&spec, None, false).await.expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
        assert!(!tls.browser_grease);
        assert!(tls.enable_sni);
    }

    #[tokio::test]
    async fn a7_trojan_client_tls_static_ech_builds() {
        // D-A7-1: активный ech-opts со статикой → конфиг собран С ECH
        // (без DNS-пути); TLS 1.3-пин — гарантия форка (with_ech).
        use base64::Engine as _;
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(ech_fixture());
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ech-opts": { "enable": true, "config": config_b64 } })),
            target(),
        )
        .expect("parse");
        let tls = trojan_client_tls(&spec, None, false).await.expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
    }

    /// A1: Trojan+REALITY проводка (слой разбора спеки; паритет
    /// mihomo `trojan.go` `reality-opts` + securityModes-гейты).
    #[test]
    fn a1_reality_wiring() {
        // Активный блок + `network: tcp` (дефолт фикстуры) →
        // композиция; ключи разобраны (единый парсер).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "reality-opts": { "public-key": TEST_REALITY_KEY, "short-id": "6ba85179f3a2b4c5" }
            })),
            target(),
        )
        .expect("reality");
        let reality = spec.reality.expect("reality");
        assert_eq!(reality.public_key, [0u8; 32]);
        assert_eq!(
            reality.short_id,
            [0x6b, 0xa8, 0x51, 0x79, 0xf3, 0xa2, 0xb4, 0xc5]
        );

        // `reality-opts` при `network` ≠ tcp → отклонение (дисциплина
        // VLESS/VMess-гейтов; trojan-сети — только tcp/ws/grpc).
        for net in ["ws", "grpc"] {
            let err = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({
                    "network": net,
                    "reality-opts": { "public-key": TEST_REALITY_KEY }
                })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::Unsupported("reality-opts over non-tcp network (trojan)")
                ),
                "network={net} → {err:?}"
            );
        }

        // Взаимоисключение securityModes (паритет trojan.go:329-344):
        // активный shadow-tls + reality → отклонение.
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "shadow-tls-opts": { "password": "pw" },
                "reality-opts": { "public-key": TEST_REALITY_KEY }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Unsupported("reality-opts with shadow-tls-opts")
        ));

        // ECH + REALITY: `RealityConfig` ECH-поверхности не имеет —
        // Aeris отклоняет (СТРОЖЕ mihomo; честная фиксация D-36).
        use base64::Engine as _;
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(ech_fixture());
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "ech-opts": { "enable": true, "config": config_b64 },
                "reality-opts": { "public-key": TEST_REALITY_KEY }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Unsupported("reality-opts with ech-opts")
        ));

        // `ss-opts` РАЗРЕШЁН с reality (паритет mihomo: SSOpts
        // независим от securityModes, trojan.go:346-358 — SS-кадры
        // инкапсулируют trojan-заголовок поверх туннеля).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "reality-opts": { "public-key": TEST_REALITY_KEY },
                "ss-opts": { "enabled": true, "password": "ss-pw" }
            })),
            target(),
        )
        .expect("reality + ss-opts");
        assert!(spec.reality.is_some());
        assert!(spec.ss_cipher.is_some());

        // Шейп-ошибки блока — fail-closed (единый парсер).
        assert!(matches!(
            TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({ "reality-opts": { "short-id": "ab" } })),
                target(),
            ),
            Err(ConnectError::MissingField(
                "proxies[].reality-opts.public-key"
            ))
        ));

        // `client-fingerprint`: реестр fail-closed (единый парсер).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "client-fingerprint": "chrome" })),
            target(),
        )
        .expect("fingerprint");
        assert_eq!(spec.fingerprint.as_deref(), Some("chrome"));
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "client-fingerprint": "no-such-browser" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Unsupported("client-fingerprint (unknown name)")
        ));

        // Debug: ключи редуцированы (СЕКРЕТ — §2).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "reality-opts": { "public-key": TEST_REALITY_KEY } })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains(TEST_REALITY_KEY), "{dbg}");
    }

    // --- A7-3: shadow-tls-opts WIRING (D-A7-3; паритет mihomo
    // ShadowTLSOptions.Parse + shadowtls.NewConfig/checkVersion @
    // af0c8cd6 + аддон-ветки trojan.go:111-124) ---

    /// Гейта `enabled` НЕТ (асимметрия с ss-opts), инертность = нулевая
    /// пара, нормализация 0→2, диапазон 1..3 (v3 отложен — fail-closed),
    /// дисциплина шейпа, Debug-редкция пароля, субсампшн взаимоисключения.
    #[test]
    fn a7_shadow_tls_wiring() {
        use aeris_shadowtls_core::Version;

        // Инертные варианты (паритет `Parse`: password=="" && version==0
        // → nil, nil; пустой блок/отсутствие/null — тоже инерт).
        for extra in [
            json!({}),
            json!({ "shadow-tls-opts": null }),
            json!({ "shadow-tls-opts": {} }),
            json!({ "shadow-tls-opts": { "password": "" } }),
            json!({ "shadow-tls-opts": { "version": 0 } }),
            json!({ "shadow-tls-opts": { "password": "", "version": 0 } }),
        ] {
            let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(extra.clone()), target())
                .expect("inert");
            assert!(spec.shadow_tls.is_none(), "expected inert for {extra}");
        }

        // Активные варианты: пароль БЕЗ версии → V2 (нормализация 0→2 —
        // паритет `NewConfig`); версия БЕЗ пароля → V1 (пароль "" — v1
        // клиентом не используется); явная пара; явный нулевой версии с
        // паролем → V2.
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "shadow-tls-opts": { "password": "st-pw" } })),
            target(),
        )
        .expect("password-only");
        let st = spec.shadow_tls.expect("active");
        assert_eq!(st.version, Version::V2, "0→2 нормализация");
        assert_eq!(st.password(), "st-pw");

        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "shadow-tls-opts": { "version": 1 } })),
            target(),
        )
        .expect("version-only");
        let st = spec.shadow_tls.expect("active");
        assert_eq!(st.version, Version::V1);
        assert_eq!(st.password(), "", "v1 пароль не используется");

        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "shadow-tls-opts": { "version": 2, "password": "pw" } })),
            target(),
        )
        .expect("explicit v2");
        assert_eq!(spec.shadow_tls.expect("active").version, Version::V2);

        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "shadow-tls-opts": { "version": 0, "password": "pw" } })),
            target(),
        )
        .expect("zero version");
        assert_eq!(spec.shadow_tls.expect("active").version, Version::V2);

        // v3 — ОТЛОЖЕН (форк-ворк-айтем): fail-closed `Unsupported`
        // (строже mihomo — D-36 честная фиксация).
        for block in [
            json!({ "version": 3, "password": "pw" }),
            json!({ "version": 3 }),
        ] {
            let err = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({ "shadow-tls-opts": block.clone() })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::Unsupported("shadow-tls version 3")),
                "{block} → {err:?}"
            );
        }

        // Вне диапазона 1..3 → InvalidField (паритет ошибки диапазона
        // оркл `checkVersion`).
        for version in [4i64, 5, -1] {
            let err = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({
                    "shadow-tls-opts": { "version": version, "password": "pw" }
                })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    ConnectError::InvalidField("proxies[].shadow-tls-opts.version")
                ),
                "version={version} → {err:?}"
            );
        }

        // Шейп-ошибки — fail-closed (строже YAML-декода Go).
        for (extra, path) in [
            (
                json!({ "shadow-tls-opts": "v2" }),
                "proxies[].shadow-tls-opts",
            ),
            (
                json!({ "shadow-tls-opts": { "password": 123 } }),
                "proxies[].shadow-tls-opts.password",
            ),
            (
                json!({ "shadow-tls-opts": { "password": "pw", "version": "2" } }),
                "proxies[].shadow-tls-opts.version",
            ),
            (
                json!({ "shadow-tls-opts": { "password": "pw", "version": 2.5 } }),
                "proxies[].shadow-tls-opts.version",
            ),
            (
                json!({ "shadow-tls-opts": { "version": true } }),
                "proxies[].shadow-tls-opts.version",
            ),
        ] {
            let err =
                TrojanNodeSpec::from_proxy_json(&trojan_json(extra.clone()), target()).unwrap_err();
            assert!(
                matches!(&err, ConnectError::InvalidField(p) if *p == path),
                "{extra} → {err:?}"
            );
        }

        // Сосуществование с ech-opts и ss-opts: на разборе ошибок НЕТ —
        // приоритет ShadowTLS над ECH применяется при построении TLS
        // (D-A7-3), ss-ortho — поверх стрима (`streamConnContext`).
        use base64::Engine as _;
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(ech_fixture());
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "shadow-tls-opts": { "password": "pw" },
                "ech-opts": { "enable": true, "config": config_b64 },
                "ss-opts": { "enabled": true, "password": "ss-pw" }
            })),
            target(),
        )
        .expect("coexist");
        assert!(spec.shadow_tls.is_some());
        assert!(spec.ech.is_some());
        assert!(spec.ss_cipher.is_some());

        // Субсампшн взаимоисключения оркл (ShadowTLS/Restls/JLS/REALITY
        // >1 → ошибка): restls/jls fail-closed на разборе — активный
        // shadow-tls + любой из них → `Unsupported`. A1:
        // `reality-opts` вышел из аддон-цикла (обслуживается) — его
        // взаимоисключение с shadow-tls проверяется отдельным гейтом
        // (ниже, в `a1_reality_wiring`); здесь — валидный ключ, чтобы
        // дойти именно до гейта взаимоисключения.
        for addon in ["restls-opts", "jls-opts"] {
            let err = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({
                    "shadow-tls-opts": { "password": "pw" },
                    addon: { "public-key": "x" }
                })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::Unsupported("trojan addon block")),
                "{addon} → {err:?}"
            );
        }
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "shadow-tls-opts": { "password": "pw" },
                "reality-opts": { "public-key": TEST_REALITY_KEY }
            })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ConnectError::Unsupported("reality-opts with shadow-tls-opts")
            ),
            "reality+shadow-tls → {err:?}"
        );

        // Debug: пароль редуцирован (СЕКРЕТ — §2); версия видна.
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "shadow-tls-opts": { "password": "st-secret-pw" } })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        // Редуцированы ОБА пароля: узла (`TrojanNodeSpec::Debug`) и
        // shadow-tls (`Spec::Debug`).
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("st-secret-pw"), "{dbg}");
        assert!(!dbg.contains("test-password"), "{dbg}");
    }

    /// D-A7-3: активный shadow-tls → ECH игнорируется БЕЗ ошибки
    /// (приоритет ShadowTLS). Дифференциал: тот же ДИНАМИЧЕСКИЙ
    /// ech-opts (DNS-путь; `.invalid` — детерминированный провал по
    /// RFC 6761) без shadow-tls даёт `Resolve`, а с ним — `Ok`
    /// (`resolve_ech_mode` не вызывается — DNS-пути нет).
    #[tokio::test]
    async fn a7_trojan_client_tls_shadow_tls_overrides_ech() {
        let ech_block = || {
            json!({
                "enable": true,
                "query-server-name": "ech-priority.invalid"
            })
        };

        // Без shadow-tls: динамический ECH → DNS `.invalid` → Resolve.
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ech-opts": ech_block() })),
            target(),
        )
        .expect("parse");
        let err = trojan_client_tls(&spec, None, false).await.unwrap_err();
        assert!(matches!(err, ConnectError::Resolve(_)), "{err:?}");

        // С shadow-tls (v1 и v2): ECH игнорируется → конфиг собран.
        for version in [1, 2] {
            let spec = TrojanNodeSpec::from_proxy_json(
                &trojan_json(json!({
                    "ech-opts": ech_block(),
                    "shadow-tls-opts": { "password": "pw", "version": version }
                })),
                target(),
            )
            .expect("parse");
            let tls = trojan_client_tls(&spec, None, false)
                .await
                .expect("shadow-tls wins");
            assert_eq!(
                tls.browser_extension_order,
                aeris_tls::CHROMIUM_EXTENSION_ORDER,
                "version={version}"
            );
        }
    }

    /// v1/v2/инерт — все три пути [`trojan_client_tls`] собирают конфиг
    /// с браузерным пресетом. Собственно TLS 1.2-пин v1 доказан
    /// функциональным дифференциалом в `aeris-tls` (tests/interop.rs:
    /// TLS12×TLS12 успех / TLS12×TLS13 провал); аксессора версий у
    /// форка нет (D-33 — не добавлять), поэтому на уровне wiring
    /// фиксируется выбор конструктора (код-матч) + сборка.
    #[tokio::test]
    async fn a7_trojan_client_tls_shadow_tls_versions_build() {
        for block in [
            json!({ "shadow-tls-opts": { "version": 1 } }),
            json!({ "shadow-tls-opts": { "password": "pw" } }),
            json!({}),
        ] {
            let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(block.clone()), target())
                .expect("parse");
            let tls = trojan_client_tls(&spec, None, false)
                .await
                .unwrap_or_else(|e| panic!("{block} → {e}"));
            assert_eq!(
                tls.browser_extension_order,
                aeris_tls::CHROMIUM_EXTENSION_ORDER,
                "{block}"
            );
        }
    }

    // --- C6 (срез 12-40b): TLS-trust поля верхнего уровня спеки
    // (паритет mihomo `component/ca` — [`crate::tls_trust`]).

    /// Валидный 32-байтный SHA-256 пин (64 hex-нуля).
    const C6_FP32: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    /// Trust-ключи разобраны через `from_proxy_json` (шейп/загрузка
    /// пары — на разборе конфига; паритет Go `GetTLSConfig`).
    #[test]
    fn c6_trust_fields_parse() {
        // skip-cert-verify: строгий bool.
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "skip-cert-verify": true })),
            target(),
        )
        .expect("ok");
        assert!(spec.trust.skip_cert_verify);
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "skip-cert-verify": "yes" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // fingerprint: браузерный ключ отклонён на разборе (шейп-гейт
        // `NewFingerprintVerifier`); валидный hex принят.
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "fingerprint": "chrome" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "fingerprint": C6_FP32 })),
            target(),
        )
        .expect("ок");
        assert_eq!(spec.trust.fingerprint, Some([0u8; 32]));
        // name-cert-verify.
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "name-cert-verify": "cdn.example" })),
            target(),
        )
        .expect("ок");
        assert_eq!(spec.trust.name_cert_verify.as_deref(), Some("cdn.example"));
        // mTLS-пара (PEM-текст — первый путь загрузки).
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "certificate": certified.cert.pem(),
                "private-key": certified.signing_key.serialize_pem(),
            })),
            target(),
        )
        .expect("ок");
        assert!(spec.trust.client_pair.is_some());
        // Несовпадение ключа сертификату — падение на загрузке конфига
        // (паритет Go `X509KeyPair`).
        let key_b = rcgen::KeyPair::generate().expect("rcgen key");
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "certificate": certified.cert.pem(),
                "private-key": key_b.serialize_pem(),
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Tls(_)));
    }

    /// TLS-билдер с trust-полями (пин + пара) → конфиг собран;
    /// рантайм-семантика верификатора — юнит-тесты [`crate::tls_trust`].
    #[tokio::test]
    async fn c6_trojan_client_tls_builds_with_trust() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "fingerprint": C6_FP32,
                "certificate": certified.cert.pem(),
                "private-key": certified.signing_key.serialize_pem(),
            })),
            target(),
        )
        .expect("parse");
        let tls = trojan_client_tls(&spec, None, false).await.expect("build");
        assert!(tls.enable_sni);
    }

    /// shadow-tls v1-ветка + trust-поля — единый TLSConfig для всех
    /// сетей (паритет: mihomo строит один `GetTLSConfig` на опцию
    /// узла; камуфляжный хендшейк v1 несёт те же поля).
    #[tokio::test]
    async fn c6_trojan_client_tls_shadow_tls_v1_with_trust_builds() {
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "shadow-tls-opts": { "version": 1 },
                "fingerprint": C6_FP32,
            })),
            target(),
        )
        .expect("parse");
        let tls = trojan_client_tls(&spec, None, false).await.expect("build");
        assert!(tls.enable_sni);
    }
}
