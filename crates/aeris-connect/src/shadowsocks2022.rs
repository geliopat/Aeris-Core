//! Shadowsocks 2022 node dispatch slice (PROTO-02, P1 slice C).
//!
//! Wires the proven [`aeris_shadowsocks2022`] codec/session crate into the
//! connect layer: `Shadowsocks2022NodeSpec` (fail-closed field parsing from
//! one decoded `proxies[]` JSON value, the method + PSK list parsed
//! eagerly) → DNS resolve → raw transport (TCP stream / UDP datagram socket)
//! → typed session.
//!
//! # Transport surface (slice C)
//!
//! Proven and served here:
//!
//! * **TCP** — the session rides the raw transport stream. Shadowsocks 2022
//!   carries its own AEAD (SIP022); the RAW path has NO TLS layer (the
//!   protocol's own encryption is the record protection — the raw
//!   дефолт референса, «SS не оборачивается в TLS»).
//! * **TCP + REALITY** (A1, [`connect_shadowsocks2022_reality`]) —
//!   паритет Xray `streamSettings` на ss-аутбаунде (dialer-level
//!   обёртка: `raw/dialer.go:88`, `proxy/shadowsocks/client.go:70`
//!   `parent.Transport.Dial` — REALITY не зависит от протокола);
//!   mihomo `ShadowSocksOption` `reality-opts` НЕ имеет —
//!   задокументированное расширение сверх mihomo-поверхности
//!   (основание — Xray-эталон AGENTS §2). Требует `tls: true`
//!   (mihomo «requires TLS» семантика; connect-time гейт).
//! * **TCP + TLS** (A1, [`connect_shadowsocks2022_tls`]) — паритет
//!   Xray `streamSettings security=tls`; mihomo TLS-поля не имеет
//!   (только legacy-obfs `tls`/shadowtls/restls — их этот срез
//!   отвергает) — задокументированное расширение сверх mihomo.
//! * **UDP** (`udp: true` on the card) — a bound datagram socket per
//!   connection; every outgoing datagram is encoded with the fixed
//!   connection target (Mihomo association semantics precedent, same as the
//!   Trojan slice), incoming datagrams are decoded with the session's
//!   replay/window and session-id checks. UDP-путь композиций НЕ
//!   меняет: датаграммы SIP022 никогда не ездят поверх TLS/REALITY-
//!   стрима (документировано).
//!
//! Fail-closed on everything else:
//!
//! * Legacy Shadowsocks ciphers (aes-256-gcm, …) — the codec rejects
//!   non-2022 method names at parse time ([`ConnectError::Shadowsocks2022`]);
//!   legacy SS parity is a separate queue item (PARITY line 28).
//! * Mihomo-only add-ons — `plugin`/`plugin-opts` (obfs/v2ray-plugin),
//!   `udp-over-tcp` (UOT) — [`ConnectError::Unsupported`]; transport-level
//!   add-ons outside the protocol codec, parity is a P2 queue item.
//! * Multi-PSK with the ChaCha20-Poly1305 method — rejected by the codec
//!   (`PskSet::parse`, reference `ErrNoEIH`), surfaced at parse time.
//! * `network` other than `tcp` — [`ConnectError::Unsupported`] (aeris-config
//!   already rejects `network` on ss cards; defence in depth, same discipline
//!   as the Trojan slice).
//!
//! # Mihomo field mapping (ShadowSocksOption, af0c8cd6)
//!
//! * `cipher` → the method name (Mihomo spells the SS method field `cipher`;
//!   the value set is the 2022 method registry — the codec resolves exact
//!   names, fail-closed otherwise).
//! * `password` → the wire key input: strict base64 per `:`-separated part
//!   (Mihomo/sing-shadowsocks2 multi-PSK syntax); secret — never logged,
//!   never surfaced in diagnostics.
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `udp` → the node accepts UDP connections on a bound datagram socket.
//! * `tls` (A1) → строгий bool; отсутствие/false → raw SIP022 (дефолт
//!   референса), `true` → TLS-композиция ([`connect_shadowsocks2022_tls`]).
//! * `servername` (A1) → TLS/REALITY SNI (`None` → хост узла).
//! * `reality-opts` (A1) → REALITY-композиция
//!   ([`connect_shadowsocks2022_reality`]); mihomo фичи не имеет —
//!   расширение сверх mihomo-поверхности по Xray-эталону.
//! * `client-fingerprint` (A1) → профиль формовки `ClientHello`
//!   REALITY-хендшейка; инертен вне REALITY-композиции.
//!
//! # Secret hygiene
//!
//! The password and the decoded PSKs are secret material: they are parsed
//! eagerly at spec construction and used by the sessions but never logged
//! and never included in error diagnostics (AGENTS §2, SPECIFICATION §7;
//! only field paths appear in errors; the spec `Debug` is redacted).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use aeris_shadowsocks2022::{Addr, AddrPort, UdpRecvHalf, UdpSendHalf, UdpSession};
// M-16а: TCP-половины сплита сессии (реэкспорт для прод-слоя).
pub use aeris_shadowsocks2022::{SsTcpReadHalf, SsTcpWriteHalf};
use aeris_transport::{Transport, UdpConnection};
use rustls::ClientConfig;

use crate::{ConnectError, NodeNetwork, NodeResolver, TargetSpec};

// ---------------------------------------------------------------------------
// Session type aliases over the raw transport stream
// ---------------------------------------------------------------------------

/// TCP stream session (ss2022 request handshake + length-framed AEAD body).
/// The stream is the raw transport handle — ss2022 has no TLS layer.
pub type Shadowsocks2022TcpSession =
    aeris_shadowsocks2022::TcpSession<aeris_transport::TcpStreamHandle>;

/// TCP-сессия поверх REALITY-туннеля (A1: SS2022+REALITY композиция;
/// [`aeris_reality::reality_dial`] — owned-дуплекс хендл поверх
/// рекорд-слоя).
pub type Shadowsocks2022RealityTcpSession =
    aeris_shadowsocks2022::TcpSession<aeris_reality::RealityTunnel>;

/// TCP-сессия поверх rustls TLS (A1: SS2022+TLS композиция;
/// [`crate::dial_transport`] TCP+TLS — инфраструктура срезов H+).
pub type Shadowsocks2022TlsSession = aeris_shadowsocks2022::TcpSession<crate::TransportStream>;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one Shadowsocks 2022 proxy node, sufficient to
/// establish a session. Built from validated config by the caller; this layer
/// does not re-validate the config schema (that is `aeris-config`'s job) but
/// re-checks field shapes fail-closed (defence in depth, `NodeSpec` precedent)
/// AND parses the method + PSK list eagerly, so an invalid card fails at
/// spec construction rather than at first connect.
#[derive(Clone)]
pub struct Shadowsocks2022NodeSpec {
    /// Eagerly parsed method + PSK set (session material source; redacted).
    client: aeris_shadowsocks2022::Shadowsocks2022Client,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// `udp`: the node accepts UDP connections.
    pub udp: bool,
    /// `tls` (A1): строгий bool; отсутствие/null → `false` (raw SIP022 —
    /// дефолт референса «SS не оборачивается в TLS»). `true` →
    /// rustls-TLS композиция ([`connect_shadowsocks2022_tls`],
    /// Xray-паритет `streamSettings security=tls`; mihomo
    /// `ShadowSocksOption` TLS-поля не имеет — задокументированное
    /// расширение сверх mihomo-поверхности).
    pub tls: bool,
    /// TLS SNI / REALITY SNI (`servername`). `None` → хост узла.
    /// Потребляется TLS/REALITY-композициями.
    pub server_name: Option<String>,
    /// `reality-opts` (A1): REALITY-композиция SS2022+REALITY (TCP) —
    /// паритет Xray `streamSettings` на ss-аутбаунде (dialer-level
    /// обёртка: `raw/dialer.go:88`, `proxy/shadowsocks/client.go:70`
    /// `parent.Transport.Dial`); mihomo фичи не имеет —
    /// задокументированное расширение сверх mihomo-поверхности
    /// (основание — Xray-эталон AGENTS §2). Требует `tls: true`
    /// (mihomo «requires TLS» семантика; connect-time гейт).
    pub reality: Option<crate::RealityOpts>,
    /// `client-fingerprint` (A1): профиль формовки `ClientHello`
    /// REALITY-хендшейка ([`aeris_reality::RealityConfig`]).
    /// Инертен вне REALITY-композиции (TLS-конфигурация приходит
    /// от вызывающей стороны).
    pub fingerprint: Option<String>,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`].
    pub dial: crate::basic_dial::DialOptions,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for Shadowsocks2022NodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the PSKs are secret material (AGENTS §2); only the
        // method name (a registry constant) is shown. RealityOpts::Debug
        // redacts both fields (secret — §2).
        f.debug_struct("Shadowsocks2022NodeSpec")
            .field("method", &self.client.method().name())
            .field("server", &self.server)
            .field("port", &self.port)
            .field("udp", &self.udp)
            .field("tls", &self.tls)
            .field("server_name", &self.server_name)
            .field("reality", &self.reality)
            .field("dial", &self.dial)
            .field("target", &self.target)
            .finish()
    }
}

impl Shadowsocks2022NodeSpec {
    /// Build a [`Shadowsocks2022NodeSpec`] from one already-decoded
    /// `proxies[]` JSON value (as exposed by
    /// `aeris-config::ConfigDocument::proxies`). The destination `target` is
    /// supplied by the caller — routing is a separate concern from node
    /// identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): only ss2022
    /// methods are served; a non-`tcp` network, an obfs/plugin add-on, UOT,
    /// a missing/empty `cipher` or `password`, or a method/PSK set outside
    /// the codec registry are rejected rather than silently downgraded.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Method name (Mihomo spells the SS method field `cipher`): required
        // non-empty string. The value set is validated by the codec below.
        let cipher = obj
            .get("cipher")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].cipher"))?;
        if cipher.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].cipher"));
        }

        // Password: required non-empty string (strict base64 per `:`-separated
        // part; an empty password fails closed as a misconfiguration signal,
        // mirroring the Trojan slice discipline).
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

        // Network: only `tcp` has a proven connect path on this slice (aeris-
        // config already rejects `network` on ss cards; defence in depth).
        if let Some(network) = obj.get("network").and_then(serde_json::Value::as_str)
            && network != "tcp"
        {
            return Err(ConnectError::Unsupported("network"));
        }

        // Obfs/plugin add-on (Mihomo `plugin`: obfs/v2ray-plugin; the switch
        // decides, `plugin-opts` is inert without it — reference semantics).
        if let Some(plugin) = obj.get("plugin").and_then(serde_json::Value::as_str)
            && !plugin.is_empty()
        {
            return Err(ConnectError::Unsupported("plugin (obfs)"));
        }

        // UDP-over-TCP: a feature request outside this slice's codec scope.
        match obj.get("udp-over-tcp") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Bool(true)) => {
                return Err(ConnectError::Unsupported("udp-over-tcp"));
            }
            Some(serde_json::Value::Bool(false)) => {}
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp-over-tcp")),
        }

        // `udp` (absent/null → false, strict bool type).
        let udp = match obj.get("udp") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp")),
        };

        // A1: `tls` — строгий bool; отсутствие/null → false (raw
        // SIP022 — дефолт референса «SS не оборачивается в TLS»).
        // Семантика таблицы решений (модуль-док): `reality-opts` →
        // REALITY-композиция; иначе `tls: true` → rustls TLS; иначе
        // raw SIP022. Контрадикция `reality-opts`+`tls: false`
        // отвергается aeris-config-гейтом (форма) И здесь
        // (защита в глубину — connect-time `Unsupported`).
        let tls = match obj.get("tls") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].tls")),
        };
        let reality = crate::parse_reality_opts(obj)?;
        if reality.is_some() && !tls {
            return Err(ConnectError::Unsupported(
                "reality-opts requires tls (ss2022)",
            ));
        }
        // A1: SNI + профиль формовки ClientHello (единые парсеры).
        let server_name = obj
            .get("servername")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let fingerprint = crate::parse_client_fingerprint(obj)?;

        // Eager method + PSK parsing (fail at spec construction, not at first
        // connect): rejects legacy ciphers, non-standard method names,
        // malformed base64 PSK parts, wrong PSK lengths and multi-PSK with
        // the ChaCha20-Poly1305 method.
        let client = aeris_shadowsocks2022::Shadowsocks2022Client::new(cipher, password)
            .map_err(ConnectError::Shadowsocks2022)?;
        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`crate::basic_dial`]).
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        Ok(Self {
            client,
            server: server.to_owned(),
            port,
            udp,
            tls,
            server_name,
            reality,
            fingerprint,
            dial,
            target,
        })
    }

    /// The resolved codec client (method + PSK set, eagerly parsed).
    pub(crate) fn client(&self) -> &aeris_shadowsocks2022::Shadowsocks2022Client {
        &self.client
    }
}

// ---------------------------------------------------------------------------
// Target mapping
// ---------------------------------------------------------------------------

/// Represent the target host as an ss2022 wire addrport (family byte FIRST,
/// port LAST — SIP022). Domain length is re-checked here (1..=255) for a
/// clear connect-time error; the codec validates on encode.
fn ss2022_target_addr_port(target: &TargetSpec) -> Result<AddrPort, ConnectError> {
    let addr = if let Ok(ipv4) = target.host.parse::<std::net::Ipv4Addr>() {
        Addr::Ipv4(ipv4.octets())
    } else if let Ok(ipv6) = target.host.parse::<std::net::Ipv6Addr>() {
        Addr::Ipv6(ipv6.octets())
    } else {
        if target.host.is_empty() || target.host.len() > u8::MAX as usize {
            return Err(ConnectError::InvalidTarget);
        }
        Addr::Domain(target.host.clone())
    };
    Ok(AddrPort::new(addr, target.port))
}

// ---------------------------------------------------------------------------
// Connect paths (raw transport; NO TLS — the protocol carries its own AEAD)
// ---------------------------------------------------------------------------

/// Establish a Shadowsocks 2022 TCP session to `spec` using `transport`.
///
/// Flow: target addrport → resolve → transport TCP connect (dual-stack,
/// address by address) → ss2022 request handshake over the RAW stream (no
/// TLS upgrade: SIP022 carries its own AEAD, mirroring the reference which
/// never wraps ss2022 in TLS). A protocol failure on a reachable address is
/// authoritative (no cross-family retry), matching `connect_node`.
///
/// The session owns the stream; the caller reads and writes the target's
/// bytes through it (length-framed AEAD chunks after the handshake).
pub async fn connect_shadowsocks2022(
    spec: &Shadowsocks2022NodeSpec,
    transport: &Transport,
    node_resolver: Option<&NodeResolver>,
) -> Result<Shadowsocks2022TcpSession, ConnectError> {
    let dest = ss2022_target_addr_port(&spec.target)?;
    // M-16а: шов нодного резолвера (паритет `connect_node`).
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    // C7 12-40c/12-40d: привязка интерфейса + tfo (единый хелпер
    // `connect_transport_stream`; учёт capacity/таймаутов транспорта
    // одинаков).
    let bind_index = crate::basic_dial::resolve_bind_index(&spec.dial)?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent` —
    // [`crate::dial_policy`]); хендшейк SIP022 после ПОБЕДИТЕЛЯ
    // (эталон гонит ТОЛЬКО диал — протокольный отказ на доступном
    // адресе авторитетен).
    let stream =
        crate::basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
            let transport = transport.clone();
            let dial = spec.dial.clone();
            async move {
                crate::basic_dial::connect_transport_stream(&transport, addr, &dial, bind_index)
                    .await
                    .map_err(ConnectError::Transport)
            }
        })
        .await?;
    spec.client()
        .connect_tcp(stream, &dest, &mut aeris_shadowsocks2022::OsRng)
        .await
        .map_err(ConnectError::Shadowsocks2022)
}

/// Установить SS2022 TCP-сессию поверх REALITY-туннеля (A1:
/// SS2022+REALITY, паритет Xray `streamSettings` на ss-аутбаунде —
/// dialer-level обёртка `parent.Transport.Dial`; mihomo фичи не
/// имеет — документированное расширение сверх mihomo-поверхности).
///
/// Flow: адрес назначения → resolve → TCP → [`aeris_reality::reality_dial`]
/// (рекорд-слой REALITY) → ss2022-хендшейк SIP022 поверх туннеля.
/// `deadline` ограничивает ТОЛЬКО хендшейк REALITY; сессия владеет
/// туннелем.
///
/// # Errors
/// [`ConnectError::Unsupported`] — `reality-opts` отсутствует на
/// спеке либо `tls: false` (mihomo «requires TLS» семантика);
/// [`ConnectError::Reality`] — хендшейк REALITY;
/// [`ConnectError::Shadowsocks2022`] — SIP022-хендшейк/сессия;
/// resolve/transport — адресная фаза.
pub async fn connect_shadowsocks2022_reality(
    spec: &Shadowsocks2022NodeSpec,
    deadline: std::time::Instant,
    node_resolver: Option<&NodeResolver>,
) -> Result<Shadowsocks2022RealityTcpSession, ConnectError> {
    let reality = spec
        .reality
        .as_ref()
        .ok_or(ConnectError::Unsupported("reality-opts"))?;
    // Защита в глубину: парсинг уже отверг `reality-opts` без
    // `tls: true` (mihomo «requires TLS»).
    if !spec.tls {
        return Err(ConnectError::Unsupported(
            "reality-opts requires tls (ss2022)",
        ));
    }
    let reality_config = crate::build_reality_config(
        reality,
        &spec.server,
        spec.server_name.as_deref(),
        spec.fingerprint.as_deref(),
    );
    let dest = ss2022_target_addr_port(&spec.target)?;
    // M-16а: шов нодного резолвера (адресная фаза до REALITY-туннеля).
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent`);
    // хендшейк-фаза после ПОБЕДИТЕЛЯ (отказ авторитетен на первом
    // доступном адресе — без cross-family retry, паритет
    // `connect_reality`).
    let tcp = crate::basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let dial = spec.dial.clone();
        async move { crate::basic_dial::connect_node_stream(addr, &dial).await }
    })
    .await?;
    let tunnel = aeris_reality::reality_dial(tcp, reality_config, deadline)
        .await
        .map_err(ConnectError::Reality)?;
    spec.client()
        .connect_tcp(tunnel, &dest, &mut aeris_shadowsocks2022::OsRng)
        .await
        .map_err(ConnectError::Shadowsocks2022)
}

/// Установить SS2022 TCP-сессию поверх rustls TLS (A1: SS2022+TLS,
/// паритет Xray `streamSettings security=tls`; mihomo
/// `ShadowSocksOption` TLS-поля не имеет — документированное
/// расширение сверх mihomo-поверхности).
///
/// Flow: адрес назначения → [`crate::dial_transport`] (TCP+TLS,
/// SNI = `servername` ?? хост узла) → ss2022-хендшейк SIP022
/// поверх TLS-стрима.
///
/// # Errors
/// [`ConnectError::Unsupported`] — `tls: false` на спеке (вызов
/// вне TLS-композиции) либо `reality-opts` присутствуют (для них —
/// [`connect_shadowsocks2022_reality`]); TLS/resolve/transport/
/// SIP022-ошибки — профильные варианты.
pub async fn connect_shadowsocks2022_tls(
    spec: &Shadowsocks2022NodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<Shadowsocks2022TlsSession, ConnectError> {
    // Таблица решений (модуль-док): `reality-opts` → REALITY-
    // композиция; иначе `tls: true` → этот путь; иначе raw.
    if spec.reality.is_some() {
        return Err(ConnectError::Unsupported(
            "reality-opts requires connect_shadowsocks2022_reality (ss2022)",
        ));
    }
    if !spec.tls {
        return Err(ConnectError::Unsupported(
            "tls composition requires tls: true (ss2022)",
        ));
    }
    let dest = ss2022_target_addr_port(&spec.target)?;
    let tls_sni = crate::server_name_for(&spec.server, spec.server_name.as_deref())?;
    let stream = crate::dial_transport(
        transport,
        &spec.server,
        spec.port,
        &spec.dial,
        NodeNetwork::Tcp,
        tls_sni,
        &tls,
        crate::TransportUpgrade {
            ws: None,
            http: None,
            gun: None,
            h2: None,
            mkcp: None,
        },
        None,
        // M-16а: шов нодного резолвера проведён (паритет
        // `connect_node` — профиль тот же).
        node_resolver,
    )
    .await?;
    spec.client()
        .connect_tcp(stream, &dest, &mut aeris_shadowsocks2022::OsRng)
        .await
        .map_err(ConnectError::Shadowsocks2022)
}

/// A bound Shadowsocks 2022 UDP connection: one datagram socket + one codec
/// session, serving the fixed connection target (Mihomo association
/// semantics precedent — every outgoing datagram carries the spec target).
///
/// Reachability is proven by the first decoded reply (the codec's AEAD gate);
/// UDP has no handshake, so a send to an unreachable peer surfaces as a
/// missing reply at the caller, not as a connect error.
pub struct Shadowsocks2022UdpConnection {
    session: UdpSession,
    socket: UdpConnection,
    peer: SocketAddr,
    dest: AddrPort,
}

impl Shadowsocks2022UdpConnection {
    /// The peer (node server) address this connection sends to.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// The local socket address (diagnostics/tests).
    pub fn local_addr(&self) -> std::result::Result<SocketAddr, aeris_transport::Error> {
        self.socket.local_addr()
    }

    /// The codec session id (diagnostics/tests; it rides the wire inside the
    /// encrypted header block — not a secret).
    pub fn session_id(&self) -> u64 {
        self.session.session_id()
    }

    /// Encode and send one datagram to the fixed connection target.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), ConnectError> {
        let wire = self
            .session
            .encode(
                &self.dest,
                payload,
                &mut aeris_shadowsocks2022::OsRng,
                aeris_shadowsocks2022::now_unix(),
            )
            .map_err(ConnectError::Shadowsocks2022)?;
        self.socket
            .send_to(&wire, self.peer)
            .await
            .map_err(ConnectError::Transport)?;
        Ok(())
    }

    /// Receive one datagram from the bound socket, decode it through the
    /// session (replay/window, timestamp and session-id checks) and copy the
    /// payload into `buf`. Returns the echoed destination and the payload
    /// length. `buf` must be at least
    /// [`aeris_shadowsocks2022::MAX_DATAGRAM_LEN`] bytes.
    pub async fn recv(&mut self, buf: &mut [u8]) -> Result<(AddrPort, usize), ConnectError> {
        let (len, _from) = self
            .socket
            .recv_from(buf)
            .await
            .map_err(ConnectError::Transport)?;
        // The source address is not gated: a forged packet cannot pass the
        // codec's AEAD verification without the PSK (the gate IS the decode).
        let (dest, payload) = self
            .session
            .decode(&buf[..len], aeris_shadowsocks2022::now_unix())
            .map_err(ConnectError::Shadowsocks2022)?;
        if payload.len() > buf.len() {
            // Unreachable: decode derives the payload from the received
            // datagram, which fit `buf` by construction of recv_from.
            return Err(ConnectError::Shadowsocks2022(
                aeris_shadowsocks2022::Error::new(
                    aeris_shadowsocks2022::ErrorKind::OversizePacket,
                    "decoded payload exceeds the receive buffer",
                ),
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((dest, payload.len()))
    }
}

/// UDP-половины расщеплённого [`Shadowsocks2022UdpConnection`]
/// (M-16а — паритет-программа: TUN-мост требует конкурентных
/// направлений датаграмм БЕЗ сериализации). Состояния кодека
/// направленно-раздельны (M-16а `UdpSession::split`): send —
/// packet-counter + шифр-материал; recv — сервер-сессии + окна
/// реплея; общая часть — `Arc`-сокет (методы `send_to`/`recv_from`
/// берут `&self`).
pub struct Shadowsocks2022UdpSendHalf {
    conn: Arc<UdpConnection>,
    send: UdpSendHalf,
    dest: AddrPort,
    peer: SocketAddr,
}

/// Receive-половина (см. [`Shadowsocks2022UdpSendHalf`]).
pub struct Shadowsocks2022UdpRecvHalf {
    conn: Arc<UdpConnection>,
    recv: UdpRecvHalf,
}

impl Shadowsocks2022UdpConnection {
    /// Расщепить соединение на НЕЗАВИСИМые send/recv-половины
    /// (M-16а): сессия-владелец передаётся мосту TUN-пайплайна.
    #[must_use]
    pub fn split(self) -> (Shadowsocks2022UdpSendHalf, Shadowsocks2022UdpRecvHalf) {
        let conn = Arc::new(self.socket);
        let (send, recv) = self.session.split();
        (
            Shadowsocks2022UdpSendHalf {
                conn: Arc::clone(&conn),
                send,
                dest: self.dest,
                peer: self.peer,
            },
            Shadowsocks2022UdpRecvHalf { conn, recv },
        )
    }
}

impl Shadowsocks2022UdpSendHalf {
    /// Закодировать и отправить одну датаграмму к фиксированной цели
    /// соединения (семантика [`Shadowsocks2022UdpConnection::send`]).
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), ConnectError> {
        let wire = self
            .send
            .encode(
                &self.dest,
                payload,
                &mut aeris_shadowsocks2022::OsRng,
                aeris_shadowsocks2022::now_unix(),
            )
            .map_err(ConnectError::Shadowsocks2022)?;
        self.conn
            .send_to(&wire, self.peer)
            .await
            .map_err(ConnectError::Transport)?;
        Ok(())
    }
}

impl Shadowsocks2022UdpRecvHalf {
    /// Принять одну датаграмму (семантика [`Shadowsocks2022UdpConnection::recv`]):
    /// декод через сессию (реплей/окна/timestamp/session-id) + эхо-
    /// назначение. `buf` — не меньше
    /// [`aeris_shadowsocks2022::MAX_DATAGRAM_LEN`] байт.
    pub async fn recv(&mut self, buf: &mut [u8]) -> Result<(AddrPort, usize), ConnectError> {
        let (len, _from) = self
            .conn
            .recv_from(buf)
            .await
            .map_err(ConnectError::Transport)?;
        let (dest, payload) = self
            .recv
            .decode(&buf[..len], aeris_shadowsocks2022::now_unix())
            .map_err(ConnectError::Shadowsocks2022)?;
        if payload.len() > buf.len() {
            // Недостижимо: декод извлекает payload из полученной
            // датаграммы, которая влезла в `buf` по конструкции
            // recv_from.
            return Err(ConnectError::Shadowsocks2022(
                aeris_shadowsocks2022::Error::new(
                    aeris_shadowsocks2022::ErrorKind::OversizePacket,
                    "decoded payload exceeds the receive buffer",
                ),
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((dest, payload.len()))
    }
}

/// Establish a Shadowsocks 2022 UDP connection to `spec` using `transport`:
/// requires the node's `udp` flag, binds a datagram socket of the matching
/// address family and precomputes the codec session material.
///
/// Flow: target addrport → resolve → bind (dual-stack, address by address) →
/// codec session. Unlike the TCP path there is no handshake to prove
/// reachability (UDP is connectionless); the connection commits to the first
/// successful bind — see [`Shadowsocks2022UdpConnection`].
pub async fn connect_shadowsocks2022_udp(
    spec: &Shadowsocks2022NodeSpec,
    transport: &Transport,
    node_resolver: Option<&NodeResolver>,
) -> Result<Shadowsocks2022UdpConnection, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP connection requires udp: true",
        ));
    }
    let dest = ss2022_target_addr_port(&spec.target)?;
    // C7 12-40c: фильтр семейств резолва; UDP-привязка интерфейса —
    // документированный разрыв C7. M-16а: шов нодного резолвера.
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        // Bind a local socket of the matching family (wildcard, ephemeral
        // port — the peer address is carried per datagram).
        let local = match addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = match transport.bind_udp(local).await {
            Ok(socket) => socket,
            Err(err) => {
                last_err = Some(ConnectError::Transport(err));
                continue;
            }
        };
        let session = UdpSession::new(spec.client().psks(), &mut aeris_shadowsocks2022::OsRng)
            .map_err(ConnectError::Shadowsocks2022)?;
        return Ok(Shadowsocks2022UdpConnection {
            session,
            socket,
            peer: addr,
            dest,
        });
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

// ---------------------------------------------------------------------------
// Tests (config-shape validation; no network required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A valid 32-byte base64 PSK (2022-blake3-aes-256-gcm key length).
    const PSK_32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    /// A valid 16-byte base64 PSK (2022-blake3-aes-128-gcm key length).
    const PSK_16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
    /// Валидный 32-байтный REALITY-ключ (64 hex-нуля — парсер
    /// [`aeris_reality::RealityConfig::parse_key32`] принимает hex и
    /// base64url без паддинга).
    const TEST_REALITY_KEY: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    fn target() -> TargetSpec {
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    fn ss_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("cipher".into(), json!("2022-blake3-aes-256-gcm"));
        map.insert("password".into(), json!(PSK_32));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(8388));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn minimal_spec_parses() {
        let spec =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 8388);
        assert!(!spec.udp);
        assert_eq!(spec.client().method().name(), "2022-blake3-aes-256-gcm");
        assert_eq!(spec.client().psk_count(), 1);
    }

    /// A1: таблица решений TLS/REALITY на слое разбора спеки
    /// (`reality-opts` → REALITY-композиция; иначе `tls: true` →
    /// rustls TLS; иначе raw SIP022 — дефолт референса).
    #[test]
    fn a1_tls_reality_wiring() {
        // Дефолт: `tls` отсутствует → raw SIP022.
        let spec =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({})), target()).expect("ok");
        assert!(!spec.tls);
        assert!(spec.reality.is_none());
        assert!(spec.server_name.is_none());
        assert!(spec.fingerprint.is_none());

        // `tls: true` + `servername` → TLS-композиция.
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "tls": true, "servername": "cdn.example" })),
            target(),
        )
        .expect("tls");
        assert!(spec.tls);
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));

        // Строгий bool для `tls` (защита в глубину).
        let err =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "tls": "yes" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("proxies[].tls")));

        // Активный REALITY-блок + `tls: true` → композиция.
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({
                "tls": true,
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
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "tls": true, "reality-opts": { "public-key": TEST_REALITY_KEY } })),
            target(),
        )
        .expect("reality no short-id");
        assert_eq!(spec.reality.expect("reality").short_id, [0u8; 8]);

        // `reality-opts` БЕЗ `tls: true` (отсутствие / `false`) →
        // connect-time отказ (mihomo «requires TLS» семантика; для ss
        // `tls` дефолт false = raw-дефолт, поэтому именно отказ, а не
        // тихий откат до raw).
        for extra in [
            json!({ "reality-opts": { "public-key": TEST_REALITY_KEY } }),
            json!({
                "tls": false,
                "reality-opts": { "public-key": TEST_REALITY_KEY }
            }),
        ] {
            let err = Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(extra.clone()), target())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::Unsupported("reality-opts requires tls (ss2022)")
                ),
                "{extra} → {err:?}"
            );
        }

        // Шейп-ошибки блока — fail-closed (единый парсер).
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({
                "tls": true,
                "reality-opts": { "public-key": "x" }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].reality-opts.public-key")
        ));
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({
                "tls": true,
                "reality-opts": { "short-id": "ab" }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::MissingField("proxies[].reality-opts.public-key")
        ));

        // `client-fingerprint`: реестр fail-closed (единый парсер).
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "tls": true, "client-fingerprint": "chrome" })),
            target(),
        )
        .expect("fingerprint");
        assert_eq!(spec.fingerprint.as_deref(), Some("chrome"));
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "tls": true, "client-fingerprint": "no-such-browser" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Unsupported("client-fingerprint (unknown name)")
        ));

        // Debug: ключи редуцированы (СЕКРЕТ — §2).
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({
                "tls": true,
                "reality-opts": { "public-key": TEST_REALITY_KEY }
            })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains(TEST_REALITY_KEY), "{dbg}");
    }

    #[test]
    fn multi_psk_parses_and_chacha_multi_rejected() {
        // Two 32-byte PSKs (`:`-separated, Mihomo multi-PSK syntax).
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "password": format!("{PSK_32}:{PSK_32}") })),
            target(),
        )
        .expect("multi-psk");
        assert_eq!(spec.client().psk_count(), 2);
        // Multi-PSK with the ChaCha20-Poly1305 method: codec rejects (ErrNoEIH).
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &json!({
                "cipher": "2022-blake3-chacha20-poly1305",
                "password": format!("{PSK_32}:{PSK_32}"),
                "server": "n", "port": 8388
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
    }

    #[test]
    fn legacy_cipher_rejected_at_parse() {
        // Legacy AEAD ciphers are outside the 2022 registry (PARITY line 28
        // stays open): the codec rejects the method name fail-closed.
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "cipher": "aes-256-gcm" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
    }

    #[test]
    fn malformed_password_rejected_at_parse() {
        // Non-base64 part.
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "password": "not base64!" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
        // Wrong decoded length for the method key length.
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "password": PSK_16 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
    }

    #[test]
    fn debug_is_redacted() {
        let spec =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({})), target()).expect("ok");
        let text = format!("{spec:?}");
        // The password (and its base64 form) never reaches diagnostics.
        assert!(!text.contains(PSK_32), "psk leaked into debug: {text}");
        assert!(text.contains("node.example"));
    }

    #[test]
    fn udp_flag_strict() {
        let spec =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "udp": true })), target())
                .expect("ok");
        assert!(spec.udp);
        let err =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "udp": "yes" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn cipher_and_password_required_nonempty() {
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &json!({
                "server": "n", "port": 8388
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let err =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "cipher": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn plugin_rejected_when_nonempty() {
        for plugin in ["obfs", "v2ray-plugin"] {
            let err = Shadowsocks2022NodeSpec::from_proxy_json(
                &ss_json(json!({ "plugin": plugin, "plugin-opts": { "mode": "http" } })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::Unsupported(_)),
                "plugin={plugin}"
            );
        }
        // Inert: empty plugin string, no plugin at all (plugin-opts alone is
        // inert — the reference switch decides on `plugin`).
        Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "plugin": "", "plugin-opts": { "mode": "http" } })),
            target(),
        )
        .expect("empty plugin inert");
        Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "plugin-opts": { "mode": "http" } })),
            target(),
        )
        .expect("plugin-opts without plugin inert");
    }

    #[test]
    fn udp_over_tcp_rejected_when_enabled() {
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": true })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Inert when explicitly disabled; wrong type fails closed.
        Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": false })),
            target(),
        )
        .expect("uot disabled inert");
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": "yes" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn non_tcp_network_rejected() {
        for net in ["ws", "h2", "grpc", "quic"] {
            let err = Shadowsocks2022NodeSpec::from_proxy_json(
                &ss_json(json!({ "network": net })),
                target(),
            )
            .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "network={net}");
        }
    }

    #[test]
    fn maps_target_hosts_to_addrs() {
        let v4 = ss2022_target_addr_port(&TargetSpec {
            host: "93.184.216.34".to_owned(),
            port: 443,
        })
        .expect("ipv4");
        assert_eq!(v4.addr(), &Addr::Ipv4([93, 184, 216, 34]));
        let v6 = ss2022_target_addr_port(&TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        })
        .expect("ipv6");
        assert_eq!(
            v6.addr(),
            &Addr::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        let domain = ss2022_target_addr_port(&TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        })
        .expect("domain");
        assert_eq!(domain.addr(), &Addr::Domain("example.com".to_owned()));
        // Empty host and over-long domains fail closed at dispatch.
        assert!(matches!(
            ss2022_target_addr_port(&TargetSpec {
                host: String::new(),
                port: 80
            }),
            Err(ConnectError::InvalidTarget)
        ));
        assert!(matches!(
            ss2022_target_addr_port(&TargetSpec {
                host: "a".repeat(256),
                port: 80
            }),
            Err(ConnectError::InvalidTarget)
        ));
    }
}
