//! VMess node dispatch slice (PROTO-02, stage 6, P1 slice A).
//!
//! Wires the proven [`aeris_vmess`] codec/session crate into the connect
//! layer: `VmessNodeSpec` (fail-closed field parsing from one decoded
//! `proxies[]` JSON value) → DNS resolve → [`aeris_transport`] TCP → rustls
//! TLS upgrade → VMess handshake → typed session (TCP stream / UDP datagram /
//! packet-addr / XUDP-Mux).
//!
//! # Transport surface (slice A + P2 срезы H, I, J, K)
//!
//! Proven and served here: **TCP + TLS** (the `connect_node` pattern, mirrored
//! function-by-function) with all four VMess session commands, plus the P2
//! срез H transports: **WebSocket** (`network: ws`, включая `v2ray-http-
//! upgrade`) и **plain HTTP** (`network: http`, Mihomo `StreamHTTPConn`
//! семантика), plus the P2 срез I transport: **GUN** (`network: grpc`,
//! `aeris-gun`), plus the P2 срез J transport: **h2** (`network: h2`,
//! `aeris-h2`), plus the P2 срез K transport: **mKCP** (`network:
//! mkcp`/`kcp`, `aeris-kcp`; TLS **сверх** KCP-соединения — семантика
//! оркл `vmess.go dialContext` + default-ветка `StreamConnContext`).
//! Fail-closed on everything else:
//!
//! * `network` other than `tcp`/`ws`/`http`/`grpc`/`h2`/`mkcp`
//!   (mekya/quic) — [`ConnectError::Unsupported`]; Mihomo transport parity
//!   is the P2 queue (PARITY §8), the gap is Aeris-level and identical
//!   across protocols.
//! * `tls: false` (plaintext) — ЛЕГАЛЕН с AUD-T3A-09, ПОВЕРХНОСТЬ
//!   расширена AUD-Q12 (CONFIGURATION дефолт `false`; паритет
//!   mihomo `streamTLSConn` @ `vmess.go:346-379`: `if v.option.TLS
//!   {...}` — иначе сырой конн): сырой TCP без хендшейка; апгрейды
//!   (ws/http/grpc/h2) ложатся на СЫРОЙ конн, mkcp — UDP → KCP без
//!   TLS-обёртки ([`dial_stream`; паритет `dialContext` +
//!   `StreamConnContext`: TLS-звено условно). Security-режимы
//!   (reality/shadow-tls/ech) ТРЕБУЮТ `tls: true` (mihomo «requires
//!   TLS» @ `vmess.go:558-560`).
//! * `reality-opts` на VMess-узле — ОБСЛУЖИВАЕТСЯ (A1): VMess+REALITY
//!   композиция поверх TCP ([`connect_vmess_reality`] и UDP-семейство;
//!   пумп-туннель [`aeris_reality::reality_dial`] — owned-дуплекс
//!   хендл поверх рекорд-слоя). `reality-opts` при `network` ≠ tcp —
//!   [`ConnectError::Unsupported`] (прецедент VLESS: отклонять, а не
//!   молчаливо откатывать). VMess+XHTTP+REALITY — P2-очередь
//!   транспортов (h2-обмен Aeris one-shot ≠ долгоживущий туннель;
//!   [`aeris_reality::RealityTunnel`] разблокирует P2-срез),
//!   документированная фиксация D-36.
//! * VMess over XHTTP — Xray-only combination (Mihomo has no xhttp VMess
//!   network); P2 transport-parity queue.
//!
//! # User-id resolution (reference parity)
//!
//! sing-vmess (the Mihomo VMess backend) resolves the node `uuid` exactly
//! like this (client.go L37-40 + gofrs/uuid v5.4.0, the version the Mihomo
//! baseline resolves): try a strict text parse (32-hex / canonical 36 /
//! `{…}` braces / `urn:uuid:` forms — gofrs acceptance), and on any parse
//! failure derive `UUIDv5(namespace = Nil, name = user id)` (SHA-1 of the 16
//! zero bytes ‖ UTF-8 name, first 16 bytes, version-5 + RFC 4122 variant
//! bits). Xray's `uuid.ParseString` derives identically for its 1..30-char
//! short-string path (cross-checked byte-for-byte against gofrs in the module
//! tests). The derivation runs on the D-30 backend (aws-lc-rs SHA-1) — no new
//! dependency node.
//!
//! # Secret hygiene
//!
//! The user id and the derived command key are secret material: they are
//! parsed and used but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7; only field paths appear in errors).

use std::sync::Arc;

use aeris_transport::Transport;
use rustls::ClientConfig;

use crate::{
    ConnectError, GrpcOpts, H2Opts, HttpOpts, MkcpOpts, NodeNetwork, NodeResolver, TargetSpec,
    WsOpts,
};

// ---------------------------------------------------------------------------
// Session type aliases over the transport stream (P2 срез H)
// ---------------------------------------------------------------------------

/// TLS-upgraded transport stream variant (TCP + TLS, без апгрейда).
pub type VmessTlsStream = tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>;

/// Стрим, над которым работает VMess-сессия (транспортная поверхность P2
/// среза H): TCP+TLS, WS/HTTPUpgrade-дуплекс или plain HTTP
/// ([`crate::TransportStream`]).
pub type VmessStream = crate::TransportStream;

/// TCP stream session (VMess command 1).
pub type VmessTcpSession = aeris_vmess::VmessTcpSession<VmessStream, aeris_vmess::OsRng>;
/// UDP datagram session (VMess command 2).
pub type VmessUdpSession = aeris_vmess::VmessUdpSession<VmessStream, aeris_vmess::OsRng>;
/// packet-addr session (command 2 + magic header destination, per-datagram
/// address framing).
pub type VmessPacketAddrSession =
    aeris_vmess::VmessPacketAddrSession<VmessStream, aeris_vmess::OsRng>;
/// XUDP/Mux session (VMess command 3).
pub type VmessXudpSession = aeris_vmess::VmessXudpSession<VmessStream, aeris_vmess::OsRng>;

// M-16б (паритет-программа): сплит-половины сессий (TUN-мост требует
// конкурентных направлений; тела — единые реализации `aeris-vmess`).
/// Read-половина [`VmessTcpSession`].
pub type VmessTcpReadHalf = aeris_vmess::VmessTcpReadHalf<VmessStream>;
/// Write-половина [`VmessTcpSession`].
pub type VmessTcpWriteHalf = aeris_vmess::VmessTcpWriteHalf<VmessStream, aeris_vmess::OsRng>;
/// Send-половина [`VmessUdpSession`].
pub type VmessUdpSendHalf = aeris_vmess::VmessUdpSendHalf<VmessStream, aeris_vmess::OsRng>;
/// Recv-половина [`VmessUdpSession`].
pub type VmessUdpRecvHalf = aeris_vmess::VmessUdpRecvHalf<VmessStream>;
/// Send-половина [`VmessPacketAddrSession`].
pub type VmessPacketAddrSendHalf =
    aeris_vmess::VmessPacketAddrSendHalf<VmessStream, aeris_vmess::OsRng>;
/// Recv-половина [`VmessPacketAddrSession`].
pub type VmessPacketAddrRecvHalf = aeris_vmess::VmessPacketAddrRecvHalf<VmessStream>;
/// Send-половина [`VmessXudpSession`].
pub type VmessXudpSendHalf = aeris_vmess::VmessXudpSendHalf<VmessStream, aeris_vmess::OsRng>;
/// Recv-половина [`VmessXudpSession`].
pub type VmessXudpRecvHalf = aeris_vmess::VmessXudpRecvHalf<VmessStream>;

// ---------------------------------------------------------------------------
// REALITY compositions (A1): туннель вместо транспортно-TLS стрима
// ---------------------------------------------------------------------------

/// Стрим VMess-сессии поверх REALITY-туннеля (A1: VMess+REALITY
/// композиция; [`aeris_reality::reality_dial`] — owned-дуплекс
/// хендл поверх рекорд-слоя).
pub type VmessRealityStream = aeris_reality::RealityTunnel;
/// TCP-сессия (команда 1) поверх REALITY-туннеля.
pub type VmessRealityTcpSession =
    aeris_vmess::VmessTcpSession<VmessRealityStream, aeris_vmess::OsRng>;
/// UDP-датаграммная сессия (команда 2) поверх REALITY-туннеля.
pub type VmessRealityUdpSession =
    aeris_vmess::VmessUdpSession<VmessRealityStream, aeris_vmess::OsRng>;
/// packet-addr сессия (команда 2 + magic-заголовок назначения)
/// поверх REALITY-туннеля.
pub type VmessRealityPacketAddrSession =
    aeris_vmess::VmessPacketAddrSession<VmessRealityStream, aeris_vmess::OsRng>;
/// XUDP/Mux сессия (команда 3) поверх REALITY-туннеля.
pub type VmessRealityXudpSession =
    aeris_vmess::VmessXudpSession<VmessRealityStream, aeris_vmess::OsRng>;

// M-16б: сплит-половины REALITY-семейства (дисциплина транспорт-
// алиасов выше).
/// Read-половина [`VmessRealityTcpSession`].
pub type VmessRealityTcpReadHalf = aeris_vmess::VmessTcpReadHalf<VmessRealityStream>;
/// Write-половина [`VmessRealityTcpSession`].
pub type VmessRealityTcpWriteHalf =
    aeris_vmess::VmessTcpWriteHalf<VmessRealityStream, aeris_vmess::OsRng>;
/// Send-половина [`VmessRealityUdpSession`].
pub type VmessRealityUdpSendHalf =
    aeris_vmess::VmessUdpSendHalf<VmessRealityStream, aeris_vmess::OsRng>;
/// Recv-половина [`VmessRealityUdpSession`].
pub type VmessRealityUdpRecvHalf = aeris_vmess::VmessUdpRecvHalf<VmessRealityStream>;
/// Send-половина [`VmessRealityPacketAddrSession`].
pub type VmessRealityPacketAddrSendHalf =
    aeris_vmess::VmessPacketAddrSendHalf<VmessRealityStream, aeris_vmess::OsRng>;
/// Recv-половина [`VmessRealityPacketAddrSession`].
pub type VmessRealityPacketAddrRecvHalf = aeris_vmess::VmessPacketAddrRecvHalf<VmessRealityStream>;
/// Send-половина [`VmessRealityXudpSession`].
pub type VmessRealityXudpSendHalf =
    aeris_vmess::VmessXudpSendHalf<VmessRealityStream, aeris_vmess::OsRng>;
/// Recv-половина [`VmessRealityXudpSession`].
pub type VmessRealityXudpRecvHalf = aeris_vmess::VmessXudpRecvHalf<VmessRealityStream>;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one VMess proxy node, sufficient to establish a
/// session. Built from validated config by the caller; this layer does not
/// re-validate the config schema (that is `aeris-config`'s job) but re-checks
/// field shapes fail-closed (defence in depth, `NodeSpec` precedent).
#[derive(Clone)]
pub struct VmessNodeSpec {
    /// Resolved 16-byte user id (parsed or UUIDv5-derived). Secret; never
    /// surfaced in diagnostics.
    pub uuid: [u8; 16],
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port (TLS port for the TCP transport).
    pub port: u16,
    /// Нодный `tls` (AUD-T3A-09 — CONFIGURATION: допустим для ВСЕХ
    /// протоколов, дефолт `false`): строгий bool; absent/null →
    /// `false` (паритет mihomo `streamTLSConn` @ `vmess.go:346-379`).
    /// Гейты: security-режимы требуют TLS («%s requires TLS» @
    /// `vmess.go:558-560`); plaintext-диал — [`dial_stream`]
    /// (поверхность Q12: все сети узла — апгрейды на сыром конне,
    /// mkcp без TLS-обёртки).
    pub tls: bool,
    /// TLS SNI / certificate-verification name. `None` defaults to
    /// [`Self::server`].
    pub server_name: Option<String>,
    /// `reality-opts` (A1): REALITY-композиция VMess+REALITY (TCP) —
    /// паритет mihomo `vmess.go` `reality-opts` + Xray
    /// `streamSettings`. Инертен при `None`; при `Some` транспорт
    /// обязан быть `network: tcp` (гейт разбора) и `tls: true`
    /// (явный гейт разбора — mihomo «requires TLS» @
    /// `vmess.go:558-560`).
    pub reality: Option<crate::RealityOpts>,
    /// `client-fingerprint` (A1): профиль формовки `ClientHello`
    /// REALITY-хендшейка ([`aeris_reality::RealityConfig`]).
    /// Инертен вне REALITY-композиции (TLS-конфиг приходит от
    /// вызывающей стороны — прецедент VMess-среза A).
    pub fingerprint: Option<String>,
    /// Legacy alter-id (`alterId`; Mihomo camelCase field). `0` selects the
    /// AEAD handshake; `> 0` the legacy CFB handshake (reference: sing-vmess
    /// branches on `alterId > 0`).
    pub alter_id: u32,
    /// Resolved security byte (1 legacy / 3 AES-128-GCM / 4 ChaCha20-Poly1305
    /// / 5 none) from the `cipher` string.
    pub security: u8,
    /// `global-padding` request option.
    pub global_padding: bool,
    /// `authenticated-length` request option.
    pub authenticated_length: bool,
    /// `udp`: the node accepts UDP associations.
    pub udp: bool,
    /// `xudp`: UDP associations ride the Mux/XUDP session (command 3).
    pub xudp: bool,
    /// `packet-addr`: UDP associations carry per-datagram address framing
    /// (magic header destination). Suppressed when `xudp` is set (reference
    /// precedence: `if option.XUDP { option.PacketAddr = false }`).
    pub packet_addr: bool,
    /// Transport network (`proxies[].network`): `tcp` (default), `ws`,
    /// `http`, `grpc`, `h2`, `mkcp`/`kcp` (xhttp — Xray-only
    /// комбинация, см. модуль-док); прочее отклоняется на разборе.
    pub network: NodeNetwork,
    /// `ws-opts` (используется только при `network == Ws`; при другом
    /// транспорте инертен — семантика mihomo).
    pub ws_opts: Option<WsOpts>,
    /// `http-opts` (используется только при `network == Http`).
    pub http_opts: Option<HttpOpts>,
    /// `grpc-opts` (используется только при `network == Grpc`; при другом
    /// транспорте инертен — семантика mihomo).
    pub grpc_opts: Option<GrpcOpts>,
    /// `h2-opts` (используется только при `network == H2`; при другом
    /// транспорте инертен — семантика mihomo).
    pub h2_opts: Option<H2Opts>,
    /// `mkcp-opts` (используется только при `network == Mkcp`; при другом
    /// транспорте инертен — семантика mihomo). VMess — **единственный**
    /// носитель mKCP (mihomo vless/trojan kcp-веток не имеют).
    pub mkcp_opts: Option<MkcpOpts>,
    /// Нодный `alpn` (ALPN-матрица — [`crate::transport_alpn`]: vmess ws →
    /// хардкод `http/1.1`, нодный `alpn` игнорируется; http → нодный `alpn`;
    /// tcp → профиль вызывающей стороны без изменений).
    pub alpn: Option<Vec<String>>,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`].
    pub dial: crate::basic_dial::DialOptions,
    /// `ech-opts` (срез 12-43d P4): общий [`crate::ech`] парсер
    /// (паритет A4.4/A5/A6/A7-1 — mihomo `vmess.go:71` ECHOpts);
    /// ECH входит в TLS-конструкцию ([`vmess_client_tls`], НА
    /// БИЛД-ТАЙМЕ). Инертен при отсутствии/`enable: false`.
    pub ech: Option<crate::ech::EchSpec>,
    /// `shadow-tls-opts` (срез 12-43d P4):
    /// [`aeris_shadowtls_core::Spec`] (паритет A7-3 — mihomo
    /// `vmess.go:72` ShadowTLSOpts; пароль СЕКРЕТЕН — `Spec`'s Debug
    /// редуцирует). v1 — TLS-конфиг с TLS 1.2-пином
    /// ([`vmess_client_tls`]); v2 — tee-хеш + фрейминг в
    /// [`crate::dial_transport`] (сети — только tcp/ws/grpc, гард в
    /// диал-пути; http/h2/mkcp — fail-closed, документированная
    /// граница). Инертен при отсутствии блока; гейта `enabled` НЕТ
    /// (паритет оркл `ShadowTLSOptions.Parse`).
    pub shadow_tls: Option<aeris_shadowtls_core::Spec>,
    /// TLS-trust поля верхнего уровня (срез 12-43d P3 — расширение
    /// C6-скоупа: `skip-cert-verify`/`fingerprint`/`name-cert-verify`
    /// /`certificate`/`private-key`; паритет mihomo `vmess.go:65-69`).
    /// Применяются в [`vmess_client_tls`] (единый TLSConfig —
    /// паритет: mihomo строит один `GetTLSConfig` для опции узла);
    /// REALITY-композиция ([`connect_vmess_reality`]) `ClientConfig`
    /// НЕ принимает (рекорд-слой torajs-tls в aeris-reality) — поля
    /// на ней НЕ распространяются (прецедент C6). `Debug` редуцирует
    /// mTLS-пару.
    ///
    ///_NE_ путаница с [`Self::fingerprint`]: тот — `client-
    /// fingerprint` (uTLS-профиль REALITY-хендшейка), этот — SHA-256
    /// пин сертификата (mihomo-паритет `fingerprint`).
    pub trust: crate::tls_trust::TrustFields,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

/// M-04 (решение владельца 31.12): ручной `Debug` с редацией — `uuid`
/// секретный материал (AGENTS §2); не-секретные поля видны для диагностики.
impl std::fmt::Debug for VmessNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessNodeSpec")
            .field("uuid", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("server_name", &self.server_name)
            .field("reality", &self.reality)
            .field("fingerprint", &self.fingerprint)
            .field("alter_id", &self.alter_id)
            .field("security", &self.security)
            .field("global_padding", &self.global_padding)
            .field("authenticated_length", &self.authenticated_length)
            .field("udp", &self.udp)
            .field("xudp", &self.xudp)
            .field("packet_addr", &self.packet_addr)
            .field("network", &self.network)
            .field("ws_opts", &self.ws_opts)
            .field("http_opts", &self.http_opts)
            .field("grpc_opts", &self.grpc_opts)
            .field("h2_opts", &self.h2_opts)
            .field("mkcp_opts", &self.mkcp_opts)
            .field("alpn", &self.alpn)
            .field("dial", &self.dial)
            .field("ech", &self.ech)
            .field("shadow_tls", &self.shadow_tls)
            .field("trust", &self.trust)
            .field("target", &self.target)
            .finish()
    }
}

impl VmessNodeSpec {
    /// Build a [`VmessNodeSpec`] from one already-decoded `proxies[]` JSON
    /// value (as exposed by `aeris-config::ConfigDocument::proxies`). The
    /// destination `target` is supplied by the caller — routing is a separate
    /// concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): VMess over
    /// TCP / WebSocket / plain HTTP / GUN / h2 / mKCP is served; a
    /// `network` outside that set (quic/…), a `reality-opts` over a
    /// non-tcp `network`, a security mode (reality/shadow-tls/ech) WITHOUT
    /// `tls: true` (mihomo «requires TLS» @ `vmess.go:558-560`), an
    /// unknown `cipher`/`packet-encoding` value, a missing `uuid`/`cipher`,
    /// or a malformed field is rejected rather than silently downgraded.
    /// `reality-opts` на `network: tcp` — обслуживается A1-композицией
    /// ([`connect_vmess_reality`]). `tls` — AUD-T3A-09 + AUD-Q12
    /// (CONFIGURATION дефолт `false`): absent/null → plaintext
    /// (поверхность Q12: все сети узла — [`dial_stream`]).
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // User id: required non-empty string; resolved to the 16-byte key
        // material input (parse or UUIDv5 derivation — reference semantics).
        let uuid_raw = obj
            .get("uuid")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].uuid"))?;
        if uuid_raw.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].uuid"));
        }
        let uuid = resolve_vmess_uuid(uuid_raw);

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

        // Network: `tcp` (default), `ws`, `http`, `grpc`, `h2` и
        // `mkcp`/`kcp` имеют проверенные connect-пути (P2 срез I добавил
        // grpc, срез J — h2, срез K — mkcp); остальное отклоняется
        // fail-closed (quic/mekya — очередь P2, PARITY §8).
        let network = match obj
            .get("network")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp")
        {
            "tcp" => NodeNetwork::Tcp,
            "ws" => NodeNetwork::Ws,
            "http" => NodeNetwork::Http,
            "grpc" => NodeNetwork::Grpc,
            "h2" => NodeNetwork::H2,
            "mkcp" | "kcp" => NodeNetwork::Mkcp,
            _ => return Err(ConnectError::Unsupported("network")),
        };

        // TLS (AUD-T3A-09 — CONFIGURATION: дефолт `false`, допустим
        // для ВСЕХ протоколов): строгий bool; absent/null → `false`
        // (plaintext TCP — паритет mihomo `streamTLSConn` @
        // `vmess.go:346-379`: `if v.option.TLS {...}` — иначе сырой
        // конн). Не-bool → InvalidField. REALITY-композиция (A1)
        // дополнительно ТРЕБУЕТ `tls: true` — mihomo «requires TLS»
        // семантика (`vmess.go:558-560`): гейт ниже (после разбора
        // reality/ech/shadow-tls).
        let tls = match obj.get("tls") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].tls")),
        };
        // A1: REALITY-композиция VMess+REALITY (паритет mihomo
        // `vmess.go` `reality-opts` + Xray `streamSettings`).
        // Единый парсер ([`crate::parse_reality_opts`]); транспорт —
        // только TCP (прецедент VLESS: ws/http/grpc/h2/mkcp
        // отклоняются вместо молчаливого отката; VMess+XHTTP —
        // P2-очередь транспортов, модуль-док).
        let reality = crate::parse_reality_opts(obj)?;
        if reality.is_some() && network != NodeNetwork::Tcp {
            return Err(ConnectError::Unsupported(
                "reality-opts over non-tcp network (vmess)",
            ));
        }
        // A1: профиль формовки ClientHello REALITY (единый парсер —
        // реестр [`aeris_tls::profile_for_fingerprint`], fail-closed).
        let fingerprint = crate::parse_client_fingerprint(obj)?;

        // Срез 12-43d P4: `ech-opts` — общий парсер ([`crate::ech`],
        // паритет A4.4/A5/A6/A7-1 — mihomo `vmess.go:71`);
        // `shadow-tls-opts` — единый парсер с trojan (паритет A7-3 —
        // mihomo `vmess.go:72`). `restls-opts`/`jls-opts` —
        // UNSUPPORTED на разборе (контент-гейт: нулевые строки =
        // инертен — паритет `RestlsOptions.Parse`/`JLSOptions.Parse`;
        // restls — физический блокер D-36 ~500KB форк crypto/tls,
        // jls — форк-ворк-айтем; прецедент anytls `reject_unsupported`).
        let ech = crate::ech::parse_ech(obj)?;
        let shadow_tls = crate::trojan::parse_shadow_tls_opts(obj)?;
        if crate::content_gated(obj, "restls-opts", "proxies[].restls-opts")? {
            return Err(ConnectError::Unsupported("restls-opts"));
        }
        if crate::content_gated(obj, "jls-opts", "proxies[].jls-opts")? {
            return Err(ConnectError::Unsupported("jls-opts"));
        }
        // `tlsmirror-opts` — ТОЛЬКО vmess (mihomo `vmess.go:76`);
        // паритет `TLSMirrorOptions.Build()` (tlsmirror.go:129-142):
        // nil-гейт — пустой `primary-key` = инертен. Реализации
        // tlsmirror-транспорта в Aeris НЕТ (форк-ворк-айтем, та же
        // очередь, что jls) — активный блок → UNSUPPORTED на разборе
        // (fail-closed, убирает тихий игнор; решение матрицы P4).
        // Инертный блок (без `primary-key`) проходит: вложенное
        // содержимое игнорируется (оно и инертно — паритет `Build()`).
        match obj.get("tlsmirror-opts") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Object(block)) => match block.get("primary-key") {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::String(s)) if s.is_empty() => {}
                Some(serde_json::Value::String(_)) => {
                    return Err(ConnectError::Unsupported("tlsmirror-opts"));
                }
                Some(_) => {
                    return Err(ConnectError::InvalidField(
                        "proxies[].tlsmirror-opts.primary-key",
                    ));
                }
            },
            Some(_) => {
                return Err(ConnectError::InvalidField("proxies[].tlsmirror-opts"));
            }
        }
        // Взаимоисключения securityModes (паритет mihomo
        // vmess.go:539-564: ShadowTLS/Restls/JLS/REALITY/TLSMirror >1
        // → ошибка; restls/jls/tlsmirror уже fail-closed выше).
        // ECH+REALITY: [`aeris_reality::RealityConfig`] ECH-поверхности
        // не имеет — Aeris отклоняет (СТРОЖЕ mihomo — честная фиксация
        // D-36; прецедент trojan A1).
        if reality.is_some() && shadow_tls.is_some() {
            return Err(ConnectError::Unsupported(
                "reality-opts with shadow-tls-opts (vmess)",
            ));
        }
        if reality.is_some() && ech.is_some() {
            return Err(ConnectError::Unsupported(
                "reality-opts with ech-opts (vmess)",
            ));
        }
        // AUD-T3A-09: security-режимы ТРЕБУЮТ TLS (паритет mihomo
        // `vmess.go:558-560`: `securityMode != "" && !option.TLS` →
        // «%s requires TLS»). restls/jls/tlsmirror — всегда
        // Unsupported выше (контент-гейт/nil-гейт), поэтому в гейт
        // не входят. ECH — НЕ securityMode эталона (без TLS инертен),
        // но Aeris ОТКЛОНЯЕТ вместо тихой инертности (дисциплина
        // client-fingerprint/reality+ws: отклонять, а не тихо
        // ухудшать).
        if reality.is_some() && !tls {
            return Err(ConnectError::Unsupported(
                "reality-opts requires tls (vmess)",
            ));
        }
        if shadow_tls.is_some() && !tls {
            return Err(ConnectError::Unsupported(
                "shadow-tls-opts requires tls (vmess)",
            ));
        }
        if ech.is_some() && !tls {
            return Err(ConnectError::Unsupported("ech-opts requires tls (vmess)"));
        }
        // Паритет mihomo vmess.go:565-570: `ShadowTLS` на mkcp/kcp
        // сети → ошибка («only supports TCP transports» — эталон
        // отклоняет ВЕСЬ securityMode на этих сетях; Aeris —
        // fail-closed независимо от версии).
        if shadow_tls.is_some() && network == NodeNetwork::Mkcp {
            return Err(ConnectError::Unsupported("shadow-tls network (vmess mkcp)"));
        }
        // Срез 12-43d P3: TLS-trust поля верхнего уровня (паритет
        // `GetTLSConfig`; шейп/загрузка пары — на разборе, как у
        // референса). `fingerprint` (пин) НЕ конфликтует с
        // `client-fingerprint` ([`Self::fingerprint`] — uTLS-профиль
        // REALITY): разные YAML-ключи.
        let trust = crate::tls_trust::TrustFields::parse(obj)?;

        // Cipher: required (Mihomo passes the raw string to sing-vmess, which
        // rejects unknown values); case-insensitive per the reference
        // (`strings.ToLower` before `NewClient`).
        let cipher = obj
            .get("cipher")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].cipher"))?;
        let security = security_from_cipher(cipher)?;

        // Legacy alter-id: optional, default 0. Go `int` semantics; negative
        // and out-of-range values fail closed (the reference would produce a
        // broken wire: legacy security byte with a non-legacy handshake).
        let alter_id = match obj.get("alterId") {
            None | Some(serde_json::Value::Null) => 0,
            Some(v) => {
                let n = v
                    .as_u64()
                    .ok_or(ConnectError::InvalidField("proxies[].alterId"))?;
                u32::try_from(n).map_err(|_| ConnectError::InvalidField("proxies[].alterId"))?
            }
        };

        // Request-option booleans (absent/null → false, strict bool type).
        let global_padding = bool_field(obj, "global-padding", "proxies[].global-padding")?;
        let authenticated_length = bool_field(
            obj,
            "authenticated-length",
            "proxies[].authenticated-length",
        )?;
        let udp = bool_field(obj, "udp", "proxies[].udp")?;
        let mut xudp = bool_field(obj, "xudp", "proxies[].xudp")?;
        let mut packet_addr = bool_field(obj, "packet-addr", "proxies[].packet-addr")?;

        // `packet-encoding` sugar (reference NewVmess): "packetaddr"/"packet"
        // → packet-addr, "xudp" → XUDP; empty is absent. Unknown values fail
        // closed (the reference ignores them silently — Aeris rejects rather
        // than downgrades, client-fingerprint precedent).
        if let Some(encoding) = obj
            .get("packet-encoding")
            .and_then(serde_json::Value::as_str)
        {
            match encoding {
                "" => {}
                "packetaddr" | "packet" => packet_addr = true,
                "xudp" => xudp = true,
                _ => return Err(ConnectError::Unsupported("packet-encoding")),
            }
        }
        // XUDP precedence (reference: `if option.XUDP { option.PacketAddr = false }`).
        if xudp {
            packet_addr = false;
        }

        let server_name = obj
            .get("servername")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        // Transport option blocks (P2 срез H + I + J + K): разбираются
        // fail-closed независимо от `network`; при несоответствующем
        // транспорте блок инертен (семантика mihomo).
        let ws_opts = crate::parse_ws_opts(obj)?;
        let http_opts = crate::parse_http_opts(obj)?;
        let grpc_opts = crate::parse_grpc_opts(obj)?;
        let h2_opts = crate::parse_h2_opts(obj)?;
        let mkcp_opts = crate::parse_mkcp_opts(obj)?;
        let alpn = crate::optional_str_array(obj, "alpn", "proxies[].alpn")?;
        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`crate::basic_dial`]).
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        Ok(Self {
            uuid,
            server: server.to_owned(),
            port,
            tls,
            server_name,
            reality,
            fingerprint,
            alter_id,
            security,
            global_padding,
            authenticated_length,
            udp,
            xudp,
            packet_addr,
            network,
            ws_opts,
            http_opts,
            grpc_opts,
            h2_opts,
            mkcp_opts,
            alpn,
            dial,
            ech,
            shadow_tls,
            trust,
            target,
        })
    }

    /// Активны ли TLS-переопределения узла (срез 12-43d P3/P4 —
    /// публичный гейт для вызывающей стороны: НЕактивный набор =
    /// общий TLS-конфиг вызывающей стороны — нулевое изменение
    /// поведения; активный — пер-нода конфиг [`vmess_client_tls`]).
    /// REALITY-композиция `ClientConfig` НЕ принимает — на ней поля
    /// НЕ распространяются (прецедент C6; граница — доки полей).
    #[must_use]
    pub fn tls_overrides_active(&self) -> bool {
        self.ech.is_some() || self.shadow_tls.is_some() || self.trust.is_active()
    }
}

// ---------------------------------------------------------------------------
// User-id resolution (gofrs/uuid v5 parity + UUIDv5 fallback)
// ---------------------------------------------------------------------------

/// One hex digit, both cases (gofrs `fromHexChar` parity).
fn from_hex_char(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict gofrs/uuid v5.4.0 text acceptance (the Mihomo-resolved version):
/// 32-hex, canonical 36 (dashes at 8/13/18/23), `{…}`-braced 32/36, and
/// `urn:uuid:`-prefixed 32/36. Any other shape (or an invalid hex digit
/// inside a correct-length form) is `None` — the caller derives UUIDv5.
fn parse_uuid_form(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    let core: &[u8] = match b.len() {
        32 | 36 => b,
        34 | 38 if b[0] == b'{' && b[b.len() - 1] == b'}' => &b[1..b.len() - 1],
        41 | 45 if &b[..9] == b"urn:uuid:" => &b[9..],
        _ => return None,
    };
    let mut out = [0u8; 16];
    if core.len() == 36 {
        if core[8] != b'-' || core[13] != b'-' || core[18] != b'-' || core[23] != b'-' {
            return None;
        }
        // gofrs hex positions for the canonical form.
        const POSITIONS: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
        for (i, &x) in POSITIONS.iter().enumerate() {
            out[i] = from_hex_char(core[x])? << 4 | from_hex_char(core[x + 1])?;
        }
    } else {
        for i in 0..16 {
            out[i] = from_hex_char(core[i * 2])? << 4 | from_hex_char(core[i * 2 + 1])?;
        }
    }
    Some(out)
}

/// `UUIDv5(namespace = Nil, name)`: SHA-1 of the 16 zero bytes ‖ UTF-8 name,
/// first 16 bytes, version-5 and RFC 4122 variant bits set (gofrs
/// `NewV5(uuid.Nil, name)` / Xray `ParseString` short-string path parity).
/// SHA-1 runs on the D-30 backend (aws-lc-rs), already in the lock graph.
fn uuid_v5_nil(name: &str) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + name.len());
    input.extend_from_slice(&[0u8; 16]); // Nil namespace
    input.extend_from_slice(name.as_bytes());
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &input);
    let mut u = [0u8; 16];
    u.copy_from_slice(&digest.as_ref()[..16]);
    u[6] = (u[6] & 0x0f) | 0x50; // version 5
    u[8] = (u[8] & 0x3f) | 0x80; // RFC 4122/9562 variant
    u
}

/// Resolve a VMess user id string to the 16 bytes the key derivation chain
/// consumes (reference: sing-vmess client.go — parse, else UUIDv5(Nil)).
fn resolve_vmess_uuid(s: &str) -> [u8; 16] {
    parse_uuid_form(s).unwrap_or_else(|| uuid_v5_nil(s))
}

// ---------------------------------------------------------------------------
// Cipher mapping (sing-vmess NewClient security strings)
// ---------------------------------------------------------------------------

/// Map the Mihomo `cipher` string to the resolved VMess security byte
/// (sing-vmess `NewClient` acceptance set, case-insensitive per the Mihomo
/// `strings.ToLower`): auto → reference auto (AES-128-GCM on x64/arm64),
/// none/zero → 5, aes-128-cfb → 1 (legacy), aes-128-gcm → 3,
/// chacha20-poly1305 → 4. Anything else fails closed.
fn security_from_cipher(cipher: &str) -> Result<u8, ConnectError> {
    match cipher.to_ascii_lowercase().as_str() {
        "auto" => Ok(aeris_vmess::auto_security()),
        "none" | "zero" => Ok(5),
        "aes-128-cfb" => Ok(1),
        "aes-128-gcm" => Ok(3),
        "chacha20-poly1305" => Ok(4),
        _ => Err(ConnectError::InvalidField("proxies[].cipher")),
    }
}

/// Strict bool field: absent/null → false; present must be a JSON bool
/// (defence in depth over the aeris-config shape check).
fn bool_field(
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

// ---------------------------------------------------------------------------
// Connect paths (transport per node network; mirrors the connect_node pattern)
// ---------------------------------------------------------------------------

/// Represent the target host as a VMess wire address (the `aeris-vless`
/// counterpart typed for the VMess codec; domain validation per the codec).
fn vmess_target_address(host: &str) -> Result<aeris_vmess::Address, ConnectError> {
    if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(aeris_vmess::Address::V4(ipv4.octets()));
    }
    if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
        return Ok(aeris_vmess::Address::V6(ipv6.octets()));
    }
    // Domain: the codec validates the character set/length on encode; reject
    // empty here for a clear connect-time error.
    if host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    aeris_vmess::Address::domain(host).map_err(|_| ConnectError::InvalidTarget)
}

/// AUD-Q12: опции транспортного апгрейда по сети узла VMess —
/// TLS-НЕЗАВИСИмы (вынесены из [`dial_stream`]: plaintext-ветка
/// Q12 консумит их БЕЗ TLS-части; вычисление — то же, что было
/// инлайн).
struct VmessUpgradeOptions {
    /// WS/HTTPUpgrade-опции (`network == Ws`).
    ws: Option<aeris_websocket::UpgradeOptions>,
    /// Параметры первого plain HTTP-запроса (`network == Http`).
    http: Option<crate::ResolvedHttpParams>,
    /// Параметры GUN-подключения (`network == Grpc`).
    gun: Option<aeris_gun::GunConfig>,
    /// Параметры h2-подключения (`network == H2`).
    h2: Option<aeris_h2::H2Config>,
    /// Параметры mKCP-соединения (`network == Mkcp`).
    mkcp: Option<aeris_kcp::MkcpConfig>,
}

fn vmess_upgrade_options(spec: &VmessNodeSpec) -> Result<VmessUpgradeOptions, crate::ConnectError> {
    // WS-опции апгрейда (дефолт Host = хост узла; кастомный Host из
    // ws-opts.headers переопределяет в хендшейке — семантика
    // aeris-websocket).
    let ws = match spec.network {
        NodeNetwork::Ws => Some(crate::upgrade_options(
            spec.server.clone(),
            spec.ws_opts.as_ref(),
        )),
        _ => None,
    };
    // Параметры plain HTTP (случайный выбор один раз на соединение).
    let http = match spec.network {
        NodeNetwork::Http => {
            let opts = spec.http_opts.clone().unwrap_or_default();
            Some(crate::resolve_http_params(&spec.server, &opts)?)
        }
        _ => None,
    };
    // GUN-параметры (оркл: gun Host = servername ?? host:port).
    let gun = match spec.network {
        NodeNetwork::Grpc => Some(crate::gun_config_vless_vmess(
            &spec.server,
            spec.port,
            spec.server_name.as_deref(),
            spec.grpc_opts.as_ref(),
        )),
        _ => None,
    };
    // h2-параметры (оркл: :authority — случайный элемент h2-opts.host,
    // дефолт www.example.com; SNI — servername ?? хост узла — общая
    // семантика `server_name_for`).
    let h2 = match spec.network {
        NodeNetwork::H2 => Some(crate::h2_config_vless_vmess(spec.h2_opts.as_ref())),
        _ => None,
    };
    // mKCP-параметры (оркл `vmess.go dialContext` case "mkcp"/"kcp":
    // UDP-dial + `mkcp.Dial(MKCPOpts.Build())`; валидация инвариантов
    // выполнена на разборе — `parse_mkcp_opts`).
    let mkcp = match spec.network {
        NodeNetwork::Mkcp => Some(
            spec.mkcp_opts
                .as_ref()
                .map(MkcpOpts::to_config)
                .transpose()?
                .unwrap_or_default(),
        ),
        _ => None,
    };
    Ok(VmessUpgradeOptions {
        ws,
        http,
        gun,
        h2,
        mkcp,
    })
}

/// Resolve the node server, connect over the transport (dual-stack, address
/// by address) и выполнить апгрейд по транспортной сети узла (TCP+TLS,
/// WS/HTTPUpgrade или plain HTTP — [`crate::dial_transport`]). Протокольный
/// отказ на доступном адресе авторитетен (без cross-family retry), matching
/// `connect_node`.
///
/// AUD-T3A-09 + AUD-Q12: plaintext (`tls: false` — CONFIGURATION
/// дефолт) — сырой TCP БЕЗ хендшейка (паритет `streamTLSConn` @
/// `vmess.go:346-379`); Q12 паритет-расширение (владелец
/// 02.01.2027): апгрейды (ws/http/grpc/h2) ложатся на СЫРОЙ конн,
/// mkcp — UDP → KCP БЕЗ TLS-обёртки (паритет `StreamConnContext`
/// при `TLS=false`: TLS-звено условно).
async fn dial_stream(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: &Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessStream, ConnectError> {
    // AUD-T3A-09 + AUD-Q12: plaintext-ветка — ДО плана TLS
    // (SNI/ALPN инертны). Q12 паритет-расширение (владелец
    // 02.01.2027): апгрейды (ws/http/grpc/h2) ложатся на СЫРОЙ
    // конн (паритет `dialContext`+`StreamConnContext` при
    // `TLS=false`); mkcp — UDP → KCP БЕЗ TLS-обёртки (условное
    // TLS-звено оркл).
    if !spec.tls {
        let upgrade = vmess_upgrade_options(spec)?;
        if spec.network == NodeNetwork::Mkcp {
            let cfg = upgrade
                .mkcp
                .ok_or(ConnectError::Unsupported("mkcp params (network=mkcp)"))?;
            return crate::dial_mkcp_plain(
                transport,
                &spec.server,
                spec.port,
                spec.dial.ip_version,
                &cfg,
                node_resolver,
            )
            .await;
        }
        let stream = crate::dial_plaintext_tcp(
            transport,
            &spec.server,
            spec.port,
            &spec.dial,
            node_resolver,
        )
        .await?;
        return match spec.network {
            NodeNetwork::Tcp => Ok(VmessStream::Plain(stream)),
            NodeNetwork::Ws => {
                let opts = upgrade
                    .ws
                    .ok_or(ConnectError::Unsupported("ws upgrade options (network=ws)"))?;
                Ok(VmessStream::PlainWs(
                    aeris_websocket::upgrade(stream, &opts)
                        .await
                        .map_err(ConnectError::Websocket)?,
                ))
            }
            NodeNetwork::Http => {
                let params = upgrade
                    .http
                    .ok_or(ConnectError::Unsupported("http params (network=http)"))?;
                Ok(VmessStream::PlainHttp(crate::PlainHttpStream::new(
                    stream, params,
                )))
            }
            NodeNetwork::Grpc => {
                let config = upgrade
                    .gun
                    .ok_or(ConnectError::Unsupported("gun params (network=grpc)"))?;
                // GUN-хендшейк (h2c поверх сырого TCP — ленивая фаза
                // статуса, семантика крейта).
                Ok(VmessStream::PlainGun(Box::new(
                    aeris_gun::gun_connect(stream, &config)
                        .await
                        .map_err(ConnectError::Gun)?,
                )))
            }
            NodeNetwork::H2 => {
                let config = upgrade
                    .h2
                    .ok_or(ConnectError::Unsupported("h2 params (network=h2)"))?;
                // h2 (PUT-стрим поверх сырого TCP — ленивая фаза
                // статуса, семантика крейта).
                Ok(VmessStream::PlainH2(Box::new(
                    aeris_h2::h2_connect(stream, &config)
                        .await
                        .map_err(ConnectError::H2)?,
                )))
            }
            // Защитная: vmess-разбор не допускает xhttp; mkcp
            // обработан выше (ранний возврат).
            NodeNetwork::XHttp => Err(ConnectError::Unsupported("xhttp (dial path)")),
            NodeNetwork::Mkcp => Err(ConnectError::Unsupported("mkcp (dial path)")),
        };
    }
    // TLS SNI по сети (mihomo vmess.go @ af0c8cd6): ws → servername →
    // кастомный Host из ws-opts → хост узла (`ws_tls_sni`); tcp/http →
    // servername → хост узла (существующая семантика `server_name_for`).
    let tls_sni = match spec.network {
        NodeNetwork::Ws => rustls::pki_types::ServerName::try_from(crate::ws_tls_sni(
            &spec.server,
            spec.server_name.as_deref(),
            spec.ws_opts.as_ref(),
        ))
        .map_err(|_| ConnectError::InvalidTarget)?,
        _ => crate::server_name_for(&spec.server, spec.server_name.as_deref())?,
    };
    // ALPN-матрица: vmess ws → хардкод http/1.1 (нодный alpn игнорируется);
    // http → нодный alpn; tcp → профиль вызывающей стороны без изменений.
    // Аддон-флаг (срез 12-43d P4): активный `shadow-tls-opts` — для
    // vmess-носителя исход ws-ветки НЕ меняется (ветка `trojan=false`
    // матрицы хардкодит ["http/1.1"] с/без аддона — паритет
    // `vmess.go`/`vless.go` ws-ветки: обе `NextProtos: ["http/1.1"]`),
    // флаг передаётся для документальной точности вызова.
    let tls_cfg = crate::tls_with_alpn(
        tls,
        crate::transport_alpn(
            spec.network,
            false,
            spec.shadow_tls.is_some(),
            spec.alpn.as_deref(),
        ),
    );
    // AUD-Q12: опции апгрейда — общий хелпер (консумируется и
    // TLS-путём, и plaintext-ветвью диал-пути).
    let VmessUpgradeOptions {
        ws: ws_options,
        http,
        gun,
        h2,
        mkcp,
    } = vmess_upgrade_options(spec)?;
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
            http,
            gun,
            h2,
            mkcp,
        },
        // Срез 12-43d P4: `shadow-tls-opts` vmess-носителя
        // ОБСЛУЖИВАЕТСЯ (паритет mihomo `vmess.go:72` +
        // `StreamTLSConn`-ветка аддонов): v1 — конфиг уже запинен
        // `vmess_client_tls`, здесь инертна; v2 — tee-хеш + фрейминг
        // в диал-пути (сети — только tcp/ws/grpc; гард на разборе
        // отклоняет mkcp, гард в [`crate::dial_transport`] —
        // http/h2).
        spec.shadow_tls.as_ref(),
        // M-16б (паритет-программа): шов нодного резолвера проведён
        // (профиль `connect_node` — M-15б-2б/M-16а дисциплина);
        // `None` — системный путь (DNS выключен).
        node_resolver,
    )
    .await
}

/// Собрать TLS-конфиг дата-плоскости VMess (прод-путь вызывающей
/// стороны; срез 12-43d P3/P4 — паритет mihomo `vmess.go
/// StreamTLSConn` + `ca.GetTLSConfig`): браузерный профиль
/// (порядки шифров/расширений) + ECH/shadow-tls/trust-поля — общая
/// композиция [`crate::addon_client_tls`] (единый билдер
/// trojan/vless/vmess).
///
/// Имя сверки/DAQ-имя ECH (`fallback`): ws → полный SNI-путь
/// [`crate::ws_tls_sni`] (servername → кастомный Host → хост узла —
/// паритет ветки ws `StreamTLSConn`); прочие сети — `servername` ??
/// хост узла (паритет оркл-дефолта `option.SNI = sni ?: server`).
///
/// Граница (прецедент C6): REALITY-композиция ([`connect_vmess_reality`])
/// `ClientConfig` НЕ принимает (рекорд-слой torajs-tls в
/// aeris-reality) — trust/ech/shadow-tls поля на ней НЕ
/// распространяются (задокументировано; на разборе такие комбинации
/// уже отклонены).
///
/// # Errors
/// Ошибки [`crate::addon_client_tls`].
pub async fn vmess_client_tls(
    spec: &VmessNodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    let fallback = match spec.network {
        NodeNetwork::Ws => crate::ws_tls_sni(
            &spec.server,
            spec.server_name.as_deref(),
            spec.ws_opts.as_ref(),
        ),
        _ => spec
            .server_name
            .clone()
            .unwrap_or_else(|| spec.server.clone()),
    };
    crate::addon_client_tls(
        spec.ech.as_ref(),
        spec.shadow_tls.as_ref(),
        &spec.trust,
        &fallback,
        profile,
        shuffle,
    )
    .await
}

/// Build the resolved VMess client (keys + handshake parameters).
fn vmess_client(spec: &VmessNodeSpec) -> Result<aeris_vmess::VmessClient, ConnectError> {
    aeris_vmess::VmessClient::new(
        &spec.uuid,
        spec.alter_id,
        spec.security,
        spec.global_padding,
        spec.authenticated_length,
    )
    .map_err(ConnectError::Vmess)
}

/// Establish a VMess TCP stream session (command 1) to `spec` using
/// `transport` and the caller-supplied TLS configuration `tls`.
///
/// Flow: target address → resolve → transport TCP connect → TLS upgrade
/// (AUD-T3A-09 + AUD-Q12: plaintext `tls: false` — без хендшейка,
/// апгрейды на сыром конне, [`dial_stream`]) → VMess handshake. The
/// session owns the upgraded stream; the caller reads and writes the
/// target's bytes through it.
pub async fn connect_vmess(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessTcpSession, ConnectError> {
    let address = vmess_target_address(&spec.target.host)?;
    let stream = dial_stream(spec, transport, &tls, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_tcp(stream, spec.target.port, &address, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Establish a VMess UDP datagram session (command 2): one body chunk per
/// datagram. Requires the node's `udp` flag (reference: `ResolveUDP` rejects
/// associations on nodes without UDP).
pub async fn connect_vmess_udp(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessUdpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let address = vmess_target_address(&spec.target.host)?;
    let stream = dial_stream(spec, transport, &tls, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_udp(stream, spec.target.port, &address, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Establish a VMess packet-addr session (command 2 + magic header
/// destination): each datagram carries its own address framing inside the
/// body (reference: `packetaddr.NewBindConn`). Requires the node's `udp`
/// flag.
pub async fn connect_vmess_packet_addr(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessPacketAddrSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "packet-addr association requires udp: true",
        ));
    }
    let stream = dial_stream(spec, transport, &tls, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_packet_addr(stream, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Establish a VMess XUDP/Mux session (command 3). `global_id`: 8 bytes from
/// the association's source address (reference: `utils.GlobalID`); all-zero
/// omits the field from the first frame. Requires the node's `udp` and
/// `xudp` flags.
pub async fn connect_vmess_xudp(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    global_id: &[u8; 8],
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessXudpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "XUDP association requires udp: true",
        ));
    }
    if !spec.xudp {
        return Err(ConnectError::Unsupported("XUDP requires xudp: true"));
    }
    let stream = dial_stream(spec, transport, &tls, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_xudp(stream, global_id, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

// ---------------------------------------------------------------------------
// REALITY connect paths (A1: VMess+REALITY композиция, TCP)
// ---------------------------------------------------------------------------

/// Задиспаться REALITY-туннелем узла (A1): resolve → TCP-соединение
/// (dual-stack; 12-43c N2 — гонка/серийно по гейту `tcp-concurrent`) →
/// [`aeris_reality::reality_dial`]
/// (пумп-задача: хендшейк + копирующая петля рекорд-слоя —
/// `aeris-reality` модуль `dial`). Протокольный отказ на доступном
/// адресе авторитетен (без cross-family retry) — паритет
/// [`crate::connect_reality`].
///
/// `deadline` ограничивает ТОЛЬКО хендшейк REALITY (семантика
/// `reality_exchange`); жизнь туннеля — до дропа хендла вызывающей
/// стороной.
async fn dial_reality_stream(
    spec: &VmessNodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessRealityStream, ConnectError> {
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
    // M-16б: шов нодного резолвера (адресная фаза до REALITY-туннеля —
    // профиль `connect_node`; прецедент M-16а ss2022).
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent` —
    // [`crate::dial_policy`]); хендшейк-фаза после ПОБЕДИТЕЛЯ (эталон
    // `parallelDialContext` гонит ТОЛЬКО диал — протокольный отказ на
    // доступном адресе авторитетен, без cross-address retry хендшейка).
    let tcp = crate::basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let dial = spec.dial.clone();
        async move { crate::basic_dial::connect_node_stream(addr, &dial).await }
    })
    .await?;
    // Хендшейк-фаза: отказ авторитетен на первом доступном адресе.
    aeris_reality::reality_dial(tcp, reality_config, deadline)
        .await
        .map_err(ConnectError::Reality)
}

/// Установить VMess TCP-сессию (команда 1) поверх REALITY-туннеля
/// (A1: VMess+REALITY, паритет mihomo `vmess.go` `reality-opts`).
///
/// Flow: адрес назначения → resolve → TCP → `reality_dial`
/// (рекорд-слой REALITY) → VMess-хендшейк поверх туннеля.
/// `deadline` ограничивает хендшейк REALITY; сессия владеет
/// туннелем.
pub async fn connect_vmess_reality(
    spec: &VmessNodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessRealityTcpSession, ConnectError> {
    let address = vmess_target_address(&spec.target.host)?;
    let stream = dial_reality_stream(spec, deadline, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_tcp(stream, spec.target.port, &address, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Установить VMess UDP-сессию (команда 2) поверх REALITY-туннеля
/// (A1). UDP-ассоциации едут ДАТАГРАММАМИ внутри туннеля (одна
/// body-чанка на датаграмму — семантика команды 2); требуется
/// флаг `udp` узла (прецедент [`connect_vmess_udp`]).
pub async fn connect_vmess_reality_udp(
    spec: &VmessNodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessRealityUdpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let address = vmess_target_address(&spec.target.host)?;
    let stream = dial_reality_stream(spec, deadline, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_udp(stream, spec.target.port, &address, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Установить VMess packet-addr сессию (команда 2 + magic-заголовок
/// назначения) поверх REALITY-туннеля (A1). Требуется флаг `udp`
/// узла (прецедент [`connect_vmess_packet_addr`]).
pub async fn connect_vmess_reality_packet_addr(
    spec: &VmessNodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessRealityPacketAddrSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "packet-addr association requires udp: true",
        ));
    }
    let stream = dial_reality_stream(spec, deadline, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_packet_addr(stream, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Установить VMess XUDP/Mux сессию (команда 3) поверх
/// REALITY-туннеля (A1). `global_id`: 8 байт из адреса-источника
/// ассоциации (прецедент [`connect_vmess_xudp`]); требуются флаги
/// `udp` и `xudp` узла.
pub async fn connect_vmess_reality_xudp(
    spec: &VmessNodeSpec,
    deadline: std::time::Instant,
    global_id: &[u8; 8],
    node_resolver: Option<&NodeResolver>,
) -> Result<VmessRealityXudpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "XUDP association requires udp: true",
        ));
    }
    if !spec.xudp {
        return Err(ConnectError::Unsupported("XUDP requires xudp: true"));
    }
    let stream = dial_reality_stream(spec, deadline, node_resolver).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate_with_time(&mut rng, aeris_ntp::now_unix())
            .map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_xudp(stream, global_id, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

// ---------------------------------------------------------------------------
// Tests (oracle-derived vectors; no network required)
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

    fn vmess_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("uuid".into(), json!("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(443));
        map.insert("tls".into(), json!(true));
        map.insert("cipher".into(), json!("auto"));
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

    // -- UUID resolution: gofrs/uuid v5.4.0 ground-truth vectors ------------
    // Generated by the Go oracle (gofrs/uuid v5.4.0 — the exact version the
    // Mihomo baseline resolves) and cross-checked against the Xray
    // `uuid.ParseString` short-string construction (identical SHA-1 derivation
    // for 1..30-char inputs).

    const UUID_VECTORS: &[(&str, &str, &str)] = &[
        // (input, expected 16-byte hex, reference path)
        (
            "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "11223344-5566-7788-9900-aabbccddeeff",
            "11223344556677889900aabbccddeeff",
            "parse",
        ),
        (
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "{39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1}",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "{39a2164f30e54a038dcd2a2d28f4b3a1}",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "urn:uuid:39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "urn:uuid:39a2164f30e54a038dcd2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "39A2164F-30E5-4A03-8DCD-2A2D28F4B3A1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "my-secret-id",
            "a1213b1db4105d14b92ac11b053baefd",
            "v5-fallback",
        ),
        ("a", "35b65f33a6795e76af3c273ea349ede4", "v5-fallback"),
        ("abc123", "b6a45dd621b353139df97328adc949f8", "v5-fallback"),
        (
            "password",
            "750db9b2386a5d2fa2ea64504781c566",
            "v5-fallback",
        ),
        ("x", "f3e951bba80b5e6ca038a56ee0caa25d", "v5-fallback"),
        // 31 chars: gofrs rejects the length → v5 derivation (Xray errors on
        // this length; the vector records the Mihomo reference behaviour).
        (
            "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a",
            "6cf80288aab9504680e2fdd997e562c7",
            "v5-fallback",
        ),
        (
            "this-is-a-very-long-vmess-user-id-string-exceeding-36-chars",
            "14ae921b5d445d9a90e3399e08a2adc4",
            "v5-fallback",
        ),
        // Invalid hex digit inside a correct-length form → v5 derivation.
        (
            "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a!",
            "4d68858f625559949b9af2252ac61bde",
            "v5-fallback",
        ),
        // Dashes outside the canonical positions → v5 derivation.
        (
            "39a2164f3-0e5-4a03-8dcd-2a2d28f4b3a1",
            "a5e11f6c430c56cd9310c0d3ab1df0fa",
            "v5-fallback",
        ),
    ];

    fn hex_bytes(s: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        let b = s.as_bytes();
        for i in 0..16 {
            let hi = (b[i * 2] as char).to_digit(16).expect("hex") as u8;
            let lo = (b[i * 2 + 1] as char).to_digit(16).expect("hex") as u8;
            out[i] = hi << 4 | lo;
        }
        out
    }

    #[test]
    fn uuid_resolution_matches_reference_vectors() {
        for (input, expected_hex, path) in UUID_VECTORS {
            let got = resolve_vmess_uuid(input);
            assert_eq!(
                got,
                hex_bytes(expected_hex),
                "uuid resolution diverged for {input:?} (reference path: {path})"
            );
        }
    }

    #[test]
    fn uuid_v5_sets_version_and_variant_bits() {
        // RFC 4122 bit layout on derived values (gofrs SetVersion/SetVariant).
        for (input, _, _) in UUID_VECTORS.iter().filter(|(_, _, p)| *p == "v5-fallback") {
            let u = resolve_vmess_uuid(input);
            assert_eq!(u[6] & 0xf0, 0x50, "version nibble for {input:?}");
            assert_eq!(u[8] & 0xc0, 0x80, "variant bits for {input:?}");
        }
    }

    #[test]
    fn parse_forms_accept_only_reference_shapes() {
        // Correct shapes parse; near-misses fall through to derivation.
        assert!(parse_uuid_form("39a2164f30e54a038dcd2a2d28f4b3a1").is_some());
        assert!(parse_uuid_form("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1").is_some());
        // 31 chars is gofrs-rejected (length gate).
        assert!(parse_uuid_form("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a").is_none());
        // Brace/urn forms with wrong inner length are rejected.
        assert!(parse_uuid_form("{39a2164f-30e5-4a03-8dcd-2a2d28f4b3a}").is_none());
        assert!(parse_uuid_form("urn:uuid:39a2164f").is_none());
        // Invalid hex digit inside a correct-length form.
        assert!(parse_uuid_form("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a!").is_none());
    }

    // -- Cipher mapping ------------------------------------------------------

    #[test]
    fn cipher_mapping_matches_sing_vmess_acceptance() {
        // auto resolves per the reference platform mapping (x64 → GCM).
        assert_eq!(
            security_from_cipher("auto").unwrap(),
            aeris_vmess::auto_security()
        );
        assert_eq!(security_from_cipher("none").unwrap(), 5);
        assert_eq!(security_from_cipher("zero").unwrap(), 5);
        assert_eq!(security_from_cipher("aes-128-cfb").unwrap(), 1);
        assert_eq!(security_from_cipher("aes-128-gcm").unwrap(), 3);
        assert_eq!(security_from_cipher("chacha20-poly1305").unwrap(), 4);
        // Case-insensitivity (Mihomo lowercases before NewClient).
        assert_eq!(security_from_cipher("AES-128-GCM").unwrap(), 3);
        assert_eq!(
            security_from_cipher("Auto").unwrap(),
            aeris_vmess::auto_security()
        );
        // Unknown values fail closed.
        assert!(matches!(
            security_from_cipher("aes-256-gcm"),
            Err(ConnectError::InvalidField("proxies[].cipher"))
        ));
        assert!(security_from_cipher("").is_err());
    }

    // -- from_proxy_json ------------------------------------------------------

    #[test]
    fn maps_minimal_vmess_tcp_tls() {
        let spec = VmessNodeSpec::from_proxy_json(&vmess_json(json!({})), target()).expect("ok");
        assert_eq!(spec.uuid, hex_bytes("39a2164f30e54a038dcd2a2d28f4b3a1"));
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.security, aeris_vmess::auto_security());
        assert_eq!(spec.alter_id, 0);
        assert!(!spec.udp && !spec.xudp && !spec.packet_addr);
        assert!(!spec.global_padding && !spec.authenticated_length);
        assert_eq!(spec.server_name, None);
    }

    #[test]
    fn maps_full_option_set() {
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "alterId": 2,
                "cipher": "chacha20-poly1305",
                "udp": true,
                "xudp": true,
                "packet-addr": true,
                "global-padding": true,
                "authenticated-length": true,
                "servername": "sni.example"
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.alter_id, 2);
        assert_eq!(spec.security, 4);
        assert!(spec.udp);
        // XUDP precedence over packet-addr (reference NewVmess).
        assert!(spec.xudp);
        assert!(!spec.packet_addr);
        assert!(spec.global_padding && spec.authenticated_length);
        assert_eq!(spec.server_name.as_deref(), Some("sni.example"));
    }

    #[test]
    fn packet_encoding_sugar() {
        let pa = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "packet-encoding": "packetaddr" })),
            target(),
        )
        .expect("ok");
        assert!(pa.packet_addr);
        let p2 = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "packet-encoding": "packet" })),
            target(),
        )
        .expect("ok");
        assert!(p2.packet_addr);
        let xu = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "packet-encoding": "xudp" })),
            target(),
        )
        .expect("ok");
        assert!(xu.xudp);
        // Empty string is absent (reference switch has no empty case).
        let empty =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "packet-encoding": "" })), target())
                .expect("ok");
        assert!(!empty.xudp && !empty.packet_addr);
        // Unknown value fails closed (reference ignores silently; Aeris
        // rejects — documented deviation toward strictness).
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "packet-encoding": "weird" })),
                target(),
            ),
            Err(ConnectError::Unsupported("packet-encoding"))
        ));
    }

    #[test]
    fn non_canonical_uuid_resolves_without_error() {
        // The reference derives UUIDv5 for arbitrary strings; Aeris mirrors
        // that (documented in the module docs) instead of failing closed.
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "uuid": "my-secret-id" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.uuid, hex_bytes("a1213b1db4105d14b92ac11b053baefd"));
    }

    #[test]
    fn ws_and_http_networks_parse_with_opts() {
        // P2 срез H: сети ws/http принимаются; блоки опций разбираются
        // fail-closed и инертны для чужого транспорта (семантика mihomo).
        let ws = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "ws",
                "ws-opts": {
                    "path": "/ray",
                    "headers": { "Host": "cdn.example" },
                    "v2ray-http-upgrade": true
                }
            })),
            target(),
        )
        .expect("ws");
        assert_eq!(ws.network, NodeNetwork::Ws);
        let ws_opts = ws.ws_opts.expect("ws-opts");
        assert_eq!(ws_opts.path, "/ray");
        assert!(ws_opts.v2ray_http_upgrade);

        let http = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "http",
                "http-opts": { "method": "PUT", "path": ["/p1", "/p2"] },
                "ws-opts": { "path": "/ignored" }
            })),
            target(),
        )
        .expect("http");
        assert_eq!(http.network, NodeNetwork::Http);
        assert_eq!(http.http_opts.expect("http-opts").method, "PUT");
        // ws-opts при network=http разобраны, но инертны (mihomo).
        assert!(http.ws_opts.is_some());
    }

    #[test]
    fn h2_network_parses_with_opts() {
        // P2 срез J: сеть h2 принимается; h2-opts разбираются fail-closed
        // и инертны для чужого транспорта (семантика mihomo).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "h2",
                "h2-opts": { "host": ["a.example", "b.example"], "path": "/tunnel" },
                "ws-opts": { "path": "/ignored" }
            })),
            target(),
        )
        .expect("h2");
        assert_eq!(spec.network, NodeNetwork::H2);
        let opts = spec.h2_opts.expect("h2-opts");
        assert_eq!(
            opts.hosts,
            vec!["a.example".to_owned(), "b.example".to_owned()]
        );
        assert_eq!(opts.path, "/tunnel");
        // ws-opts при network=h2 разобраны, но инертны (mihomo).
        assert!(spec.ws_opts.is_some());

        // Пустой/отсутствующий h2-opts → дефолты (кривая mihomo
        // `Default()`: hosts → www.example.com — в h2_config_vless_vmess).
        let spec =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "network": "h2" })), target())
                .expect("h2 bare");
        assert!(spec.h2_opts.is_none());
        let config = crate::h2_config_vless_vmess(spec.h2_opts.as_ref());
        assert_eq!(config.hosts, vec!["www.example.com".to_owned()]);
        assert!(config.path.is_empty());
        // Пустой список host — допустим (тот же дефолт).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": [] } })),
            target(),
        )
        .expect("h2 empty hosts");
        let config = crate::h2_config_vless_vmess(spec.h2_opts.as_ref());
        assert_eq!(config.hosts, vec!["www.example.com".to_owned()]);
    }

    #[test]
    fn h2_opts_fail_closed() {
        // Пустая запись host: невалидный :authority — отклоняем на разборе
        // (оркл упал бы в рантайме — строгее, прецедент http-opts.path).
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": [""] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Путь без ведущего `/` — невалидный request-target.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "path": "tunnel" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Не-массив host.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": "a.example" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Не-строковая запись host.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": [42] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Неизвестный ключ.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "hosts": ["a"] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // REALITY на VMess отклоняется безусловно (след VMess-диспетчера:
        // `reality-opts (vmess)` — до транспортно-сетевого гейта).
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "h2",
                "reality-opts": { "public-key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
    }

    #[test]
    fn alpn_parsed_and_empty_array_is_present() {
        let spec =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alpn": ["h3", "h2"] })), target())
                .expect("ok");
        assert_eq!(spec.alpn, Some(vec!["h3".to_owned(), "h2".to_owned()]));
        // Пустой массив — присутствующее значение (mihomo yaml-декод
        // отличает `alpn: []` от отсутствия поля).
        let spec = VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alpn": [] })), target())
            .expect("ok");
        assert_eq!(spec.alpn, Some(vec![]));
        // Не-массив → InvalidField (защита в глубину).
        let err = VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alpn": "h2" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn fail_closed_on_missing_and_malformed_fields() {
        // Missing required fields.
        let no_uuid = json!({ "server": "n", "port": 1, "tls": true, "cipher": "auto" });
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&no_uuid, target()),
            Err(ConnectError::MissingField("proxies[].uuid"))
        ));
        let no_cipher = vmess_json(json!({}));
        let no_cipher = {
            let mut map = no_cipher.as_object().expect("obj").clone();
            map.remove("cipher");
            serde_json::Value::Object(map)
        };
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&no_cipher, target()),
            Err(ConnectError::MissingField("proxies[].cipher"))
        ));
        // Empty uuid.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "uuid": "" })), target()),
            Err(ConnectError::InvalidField("proxies[].uuid"))
        ));
        // Unsupported networks: P2 срезы H/I/J/K подают tcp/ws/http/grpc/
        // h2/mkcp; остальное (gun/quic/mekya — очередь P2) отклоняется
        // fail-closed.
        for net in ["gun", "quic", "mekya"] {
            assert!(
                matches!(
                    VmessNodeSpec::from_proxy_json(
                        &vmess_json(json!({ "network": net })),
                        target(),
                    ),
                    Err(ConnectError::Unsupported("network"))
                ),
                "network={net}"
            );
        }
        // P2 срез I: grpc принимается.
        let spec =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "network": "grpc" })), target())
                .expect("grpc parse");
        assert_eq!(spec.network, NodeNetwork::Grpc);
        // grpc-opts парсятся независимо от сети (инертны при чужой).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "grpc",
                "grpc-opts": { "grpc-service-name": "Svc", "ping-interval": 30 }
            })),
            target(),
        )
        .expect("grpc opts parse");
        let opts = spec.grpc_opts.expect("opts");
        assert_eq!(opts.service_name, "Svc");
        assert_eq!(opts.ping_interval, 30);
        // AUD-T3A-09: `tls: false` — легальная plaintext-нода
        // (CONFIGURATION дефолт `false`): парсится, `tls == false`.
        let spec = VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "tls": false })), target())
            .expect("plaintext parses");
        assert!(!spec.tls);
        // A1: `reality-opts` БОЛЬШЕ НЕ отклоняется — активный блок
        // парсится в RealityOpts (композция VMess+REALITY, TCP);
        // шейп-ошибки fail-closed там же.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "reality-opts": { "public-key": "x" } })),
                target(),
            ),
            Err(ConnectError::InvalidField(
                "proxies[].reality-opts.public-key"
            ))
        ));
        // Unknown cipher.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "cipher": "rc4" })), target()),
            Err(ConnectError::InvalidField("proxies[].cipher"))
        ));
        // Negative / floating alterId.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alterId": -1 })), target()),
            Err(ConnectError::InvalidField("proxies[].alterId"))
        ));
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alterId": 1.5 })), target()),
            Err(ConnectError::InvalidField("proxies[].alterId"))
        ));
        // Non-bool option field.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "udp": "yes" })), target()),
            Err(ConnectError::InvalidField("proxies[].udp"))
        ));
    }

    /// A1: VMess+REALITY проводка (слой разбора спеки; композция
    /// VMess+REALITY TCP, паритет mihomo `vmess.go` `reality-opts`).
    #[test]
    fn a1_reality_wiring() {
        // Активный блок + `network: tcp` (дефолт фикстуры) →
        // композиция; ключи разобраны.
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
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
        // short-id отсутствует → дефолт 8×0 (единый парсер).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "reality-opts": { "public-key": TEST_REALITY_KEY } })),
            target(),
        )
        .expect("reality no short-id");
        assert_eq!(spec.reality.expect("reality").short_id, [0u8; 8]);

        // `reality-opts` при `network` ≠ tcp → отклонение (дисциплина
        // VLESS-гейта ws/http/grpc/h2: отклонять, а не молчаливо
        // откатывать; VMess+XHTTP — P2-очередь транспортов).
        for net in ["ws", "http", "grpc", "h2", "mkcp"] {
            let err = VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({
                    "network": net,
                    "reality-opts": { "public-key": TEST_REALITY_KEY }
                })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::Unsupported("reality-opts over non-tcp network (vmess)")
                ),
                "network={net} → {err:?}"
            );
        }

        // AUD-T3A-09: `tls: false` + reality → ЯВНЫЙ гейт
        // «reality-opts requires tls» (паритет mihomo «%s requires
        // TLS» @ vmess.go:558-560). До фикса комбинацию отклонял
        // неявный гейт `tls` (plaintext → Unsupported) — поведение
        // класса «комбинация отклонена» сохранено.
        let mut no_tls = vmess_json(json!({ "reality-opts": { "public-key": TEST_REALITY_KEY } }));
        no_tls
            .as_object_mut()
            .expect("obj")
            .insert("tls".into(), json!(false));
        let err = VmessNodeSpec::from_proxy_json(&no_tls, target()).unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Unsupported("reality-opts requires tls (vmess)")
        ));

        // Шейп-ошибки блока — fail-closed (единый парсер).
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "reality-opts": { "short-id": "ab" } })),
                target(),
            ),
            Err(ConnectError::MissingField(
                "proxies[].reality-opts.public-key"
            ))
        ));
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "reality-opts": { "public-key": "x" } })),
                target(),
            ),
            Err(ConnectError::InvalidField(
                "proxies[].reality-opts.public-key"
            ))
        ));
        // Явный null — запрос фичи неверной формы (VLESS-прецедент).
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "reality-opts": null })), target(),),
            Err(ConnectError::InvalidField("proxies[].reality-opts"))
        ));

        // `client-fingerprint`: реестр fail-closed (единый парсер);
        // инертен вне REALITY-композиции.
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "client-fingerprint": "chrome" })),
            target(),
        )
        .expect("fingerprint");
        assert_eq!(spec.fingerprint.as_deref(), Some("chrome"));
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "client-fingerprint": "none" })),
            target(),
        )
        .expect("none");
        assert!(spec.fingerprint.is_none());
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "client-fingerprint": "no-such-browser" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Unsupported("client-fingerprint (unknown name)")
        ));

        // Debug: ключи редуцированы (СЕКРЕТ — §2).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "reality-opts": { "public-key": TEST_REALITY_KEY } })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains(TEST_REALITY_KEY), "{dbg}");
    }

    /// AUD-T3A-09: `tls` — строгий bool с CONFIGURATION-дефолтом
    /// `false` (absent/null → `false`); не-bool → InvalidField;
    /// plaintext + security-режимы → явный «requires TLS»-гейт
    /// (паритет mihomo «%s requires TLS» @ vmess.go:558-560).
    #[test]
    fn tls_strict_bool_defaults_and_security_gates() {
        // Дефолты: absent/null → false.
        let mut absent = vmess_json(json!({}));
        absent.as_object_mut().expect("obj").remove("tls");
        assert!(
            !VmessNodeSpec::from_proxy_json(&absent, target())
                .expect("absent tls")
                .tls
        );
        let mut null = vmess_json(json!({}));
        null.as_object_mut()
            .expect("obj")
            .insert("tls".into(), json!(null));
        assert!(
            !VmessNodeSpec::from_proxy_json(&null, target())
                .expect("null tls")
                .tls
        );
        // Не-bool — fail-closed (дисциплина строгого парсинга).
        for bad in [json!("yes"), json!(1), json!([]), json!({})] {
            let err = VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "tls": bad.clone() })),
                target(),
            )
            .expect_err("non-bool tls");
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].tls")),
                "tls={bad} → InvalidField, got {err:?}"
            );
        }
        // Plaintext + shadow-tls/ech → явный гейт (реали-гейт — в
        // reality-тесте выше).
        let shadowtls = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "tls": false, "shadow-tls-opts": { "password": "pw" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            shadowtls,
            ConnectError::Unsupported("shadow-tls-opts requires tls (vmess)")
        ));
        let ech = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "tls": false,
                "ech-opts": { "enable": true, "query-server-name": "node.example" }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            ech,
            ConnectError::Unsupported("ech-opts requires tls (vmess)")
        ));
    }

    #[test]
    fn mkcp_network_accepted_and_opts_fail_closed() {
        // P2 срез K: `mkcp`/`kcp` принимаются (VMess — единственный
        // носитель mKCP).
        for net in ["mkcp", "kcp"] {
            let spec =
                VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "network": net })), target())
                    .expect("mkcp parse");
            assert_eq!(spec.network, NodeNetwork::Mkcp, "network={net}");
            assert!(spec.mkcp_opts.is_none());
        }
        // Полный блок: значения доходят до спеки без потерь.
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "mkcp",
                "mkcp-opts": {
                    "mtu": 1200,
                    "tti": 30,
                    "uplink-capacity": 10,
                    "downlink-capacity": 40,
                    "congestion": true,
                    "write-buffer": 1048576,
                    "read-buffer": 1048576,
                    "seed": "top-secret-seed",
                    "header": "srtp"
                }
            })),
            target(),
        )
        .expect("mkcp opts parse");
        let opts = spec.mkcp_opts.expect("opts");
        assert_eq!(opts.mtu, 1200);
        assert_eq!(opts.tti, 30);
        assert_eq!(opts.uplink_capacity, 10);
        assert_eq!(opts.downlink_capacity, 40);
        assert!(opts.congestion);
        assert_eq!(opts.write_buffer, 1048576);
        assert_eq!(opts.read_buffer, 1048576);
        assert_eq!(opts.seed, "top-secret-seed");
        assert_eq!(opts.header, "srtp");
        // Блок инертен при чужой сети (парсится, не используется).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "tcp", "mkcp-opts": { "mtu": 1200 } })),
            target(),
        )
        .expect("tcp parse");
        assert!(spec.mkcp_opts.is_some());
        // Неизвестный ключ → отказ (прецедент aeris-config).
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "network": "mkcp", "mkcp-opts": { "mtp": 1 } })),
                target(),
            ),
            Err(ConnectError::InvalidField("proxies[].mkcp-opts"))
        ));
        // Инварианты оркл: tti > 1000 (деление на 0 в оркл), mtu < 21
        // (гейт Xray), буфер < mtu (вечная блокировка Write) — отказ на
        // разборе; путь поля — без значений (секрет-гейт ниже).
        for bad in [
            json!({ "tti": 1001 }),
            json!({ "mtu": 20 }),
            json!({ "mtu": 65536 }),
            json!({ "mtu": 1350, "write-buffer": 1000 }),
            json!({ "mtu": 1350, "read-buffer": 1000 }),
        ] {
            assert!(
                matches!(
                    VmessNodeSpec::from_proxy_json(
                        &vmess_json(json!({ "network": "mkcp", "mkcp-opts": bad })),
                        target(),
                    ),
                    Err(ConnectError::InvalidField(_))
                ),
                "bad opts {bad}"
            );
        }
        // Строгие типы: не-uint32 / не-bool / не-строка → отказ.
        for bad in [
            json!({ "mtu": -1 }),
            json!({ "mtu": 1.5 }),
            json!({ "congestion": "yes" }),
            json!({ "seed": 42 }),
            json!({ "header": true }),
        ] {
            assert!(
                matches!(
                    VmessNodeSpec::from_proxy_json(
                        &vmess_json(json!({ "network": "mkcp", "mkcp-opts": bad })),
                        target(),
                    ),
                    Err(ConnectError::InvalidField("proxies[].mkcp-opts"))
                ),
                "bad opts {bad}"
            );
        }
        // `null`-значения эквивалентны отсутствию (оркл-дефолты).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "mkcp", "mkcp-opts": { "mtu": null, "seed": null } })),
            target(),
        )
        .expect("null opts parse");
        let opts = spec.mkcp_opts.expect("opts");
        assert_eq!(opts.mtu, 0);
        assert!(opts.seed.is_empty());
    }

    #[test]
    fn mkcp_diagnostics_never_carry_the_seed() {
        // Secret hygiene (AGENTS §2): путь поля — без значений; seed не
        // утекает в текст ошибки.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "mkcp",
                "mkcp-opts": { "tti": 5000, "seed": "sup3r-s3cr3t-seed" }
            })),
            target(),
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("sup3r-s3cr3t-seed"), "seed leaked: {text}");
    }

    #[test]
    fn diagnostics_never_carry_the_uuid() {
        // Secret hygiene: error strings carry field paths only.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "cipher": "my-secret-cipher-value" })),
            target(),
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(
            !text.contains("my-secret-cipher-value"),
            "cipher leaked: {text}"
        );
        assert!(!text.contains("39a2164f"), "uuid leaked: {text}");
    }

    // -- Срез 12-43d P3/P4: TLS-переопределения vmess-носителя ------------

    /// P3: trust-поля верхнего уровня парсятся (пять ключей
    /// [`crate::tls_trust::TrustFields`]) и активировают гейт.
    #[test]
    fn tls_trust_fields_parse_and_activate() {
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "skip-cert-verify": true,
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            })),
            target(),
        )
        .expect("trust fields parse");
        assert!(spec.trust.skip_cert_verify);
        assert!(spec.trust.fingerprint.is_some());
        // Пин (mihomo-паритет `fingerprint`) НЕ путается с
        // `client-fingerprint` (uTLS-профиль): разные ключи.
        assert!(spec.fingerprint.is_none());
    }

    /// P4: ECH/shadow-tls парсятся общим парсером; НЕактивный набор —
    /// гейт молчит (нулевое изменение поведения).
    #[test]
    fn ech_and_shadow_tls_parse_and_gate() {
        let inert = VmessNodeSpec::from_proxy_json(&vmess_json(json!({})), target()).expect("ok");
        assert!(!inert.tls_overrides_active());
        assert!(inert.ech.is_none());
        assert!(inert.shadow_tls.is_none());

        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "ech-opts": { "enable": true },
                "shadow-tls-opts": { "password": "pw", "version": 2 }
            })),
            target(),
        )
        .expect("addons parse");
        assert!(spec.tls_overrides_active());
        assert!(
            spec.shadow_tls
                .as_ref()
                .is_some_and(|s| s.version == aeris_shadowtls_core::Version::V2)
        );
    }

    /// P4: `restls-opts`/`jls-opts` — UNSUPPORTED при АКТИВНОМ
    /// содержимом; инертная форма (нулевые строки) проходит
    /// (паритет `RestlsOptions.Parse`/`JLSOptions.Parse`).
    #[test]
    fn restls_and_jls_content_gated() {
        for key in ["restls-opts", "jls-opts"] {
            let active = VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ key: { "password": "x" } })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(active, ConnectError::Unsupported(k) if k == key),
                "{key} активный → {active:?}"
            );
            let inert = VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ key: { "password": "" } })),
                target(),
            )
            .expect("инертная форма проходит");
            assert!(!inert.tls_overrides_active());
        }
    }

    /// P4: `tlsmirror-opts` — ТОЛЬКО vmess; активный `primary-key` →
    /// UNSUPPORTED (реализации транспорта нет); пустой/отсутствующий —
    /// инертен; не-строковый `primary-key` → InvalidField.
    #[test]
    fn tlsmirror_gated_to_vmess() {
        let active = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "tlsmirror-opts": { "primary-key": "k" } })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(active, ConnectError::Unsupported("tlsmirror-opts")),
            "{active:?}"
        );
        let inert = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "tlsmirror-opts": { "primary-key": "" } })),
            target(),
        )
        .expect("инертный блок проходит");
        assert!(!inert.tls_overrides_active());
        let bad = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "tlsmirror-opts": { "primary-key": 5 } })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                bad,
                ConnectError::InvalidField("proxies[].tlsmirror-opts.primary-key")
            ),
            "{bad:?}"
        );
    }

    /// P4: гарды securityModes — `reality-opts` + `shadow-tls-opts` /
    /// `ech-opts` → UNSUPPORTED; `shadow-tls-opts` на mkcp-сети →
    /// UNSUPPORTED (паритет `vmess.go:565-570`).
    #[test]
    fn security_mode_guards() {
        let reality_key = json!({
            "public-key": TEST_REALITY_KEY,
            "short-id": "0123456789abcdef"
        });
        let with_shadow = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "reality-opts": reality_key,
                "shadow-tls-opts": { "password": "pw", "version": 2 }
            })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                with_shadow,
                ConnectError::Unsupported("reality-opts with shadow-tls-opts (vmess)")
            ),
            "{with_shadow:?}"
        );
        let with_ech = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "reality-opts": reality_key,
                "ech-opts": { "enable": true }
            })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                with_ech,
                ConnectError::Unsupported("reality-opts with ech-opts (vmess)")
            ),
            "{with_ech:?}"
        );
        let mkcp = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "mkcp",
                "shadow-tls-opts": { "password": "pw", "version": 2 }
            })),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                mkcp,
                ConnectError::Unsupported("shadow-tls network (vmess mkcp)")
            ),
            "{mkcp:?}"
        );
    }

    #[test]
    fn spec_debug_redacts_uuid() {
        // M-04 (решение владельца 31.12): ручной Debug не должен
        // раскрывать байты uuid (секретный материал, AGENTS §2).
        let spec = VmessNodeSpec::from_proxy_json(&vmess_json(json!({})), target()).expect("spec");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(
            !dbg.contains("39a2164f30e54a038dcd2a2d28f4b3a1"),
            "uuid bytes must not surface in Debug: {dbg}"
        );
    }

    /// AUD-T3A-09 + AUD-Q12: гейт «plaintext network» СНЯТ для
    /// VMess (зеркало `plaintext_upgrade_networks_past_the_old_gate`
    /// в lib.rs) — диал-путь доходит до стадии транспорта/апгрейда.
    /// Матрица на закрывающем-соединение loopback-сервере: хендшейк
    /// против закрытого конна падает честно (не конфигурационный
    /// `Unsupported("plaintext network …")`).
    #[tokio::test]
    async fn plaintext_upgrade_networks_past_the_old_gate() {
        for network in ["ws", "grpc", "h2"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().expect("local addr");
            // Сервер: accept → МГНОВЕННЫЙ close (RST клиенту —
            // хендшейк апгрейда не завершится успехом).
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept");
                drop(stream);
            });
            let spec = VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({
                    "tls": false,
                    "network": network,
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                })),
                target(),
            )
            .expect("spec");
            let transport = Transport::new(aeris_transport::Settings::default())
                .expect("default transport settings");
            // TLS-конфиг инертен (plaintext-ветка — ДО плана TLS);
            // пустой корень: хендшейк невозможен даже при смене порядка.
            let tls = Arc::new(
                ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("safe default protocol versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
            );
            let outcome = dial_stream(&spec, &transport, &tls, None).await;
            // Старый гейт недостижим — какая бы форма ни пришлась.
            if let Err(err) = &outcome {
                let message = err.to_string();
                assert!(
                    !message.contains("plaintext network"),
                    "сеть {network}: старый гейт недостижим, получена {message}"
                );
            }
            server.join().expect("server thread");
        }
    }
}
