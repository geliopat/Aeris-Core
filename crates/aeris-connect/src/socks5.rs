//! SOCKS5 node dispatch slice (паритет-фоллоу-аут 1а).
//!
//! # Scope
//!
//! Node spec + connect paths for SOCKS5 nodes (mihomo `af0c8cd6`:
//! `adapter/outbound/socks5.go` + `transport/socks5`), served by the
//! [`aeris_socks5`] codec crate (clean-room RFC 1928/1929 grammar). The
//! adapter surface parity:
//!
//! * TCP: dial -> optional TLS -> CONNECT handshake; the stream stays raw
//!   bidirectional after the reply (no response header);
//! * UDP: dial -> optional TLS -> UDP ASSOCIATE (unspecified bind) ->
//!   local relay socket; datagrams framed `{RSV, FRAG, BND.ADDR, payload}`;
//!   the association control channel (TCP) liveness mirrors the reference
//!   goroutine (control EOF ends the association - RFC 1928 §7);
//! * credentials: RFC 1929 username/password (empty username = no auth,
//!   reference `ss.user != ""` gate);
//! * TLS: node-level `tls: true` with the trust fields of the node
//!   (`skip-cert-verify`/`name-cert-verify`/`fingerprint`/`certificate`/
//!   `private-key` - reference `Socks5Option` + `ca.GetTLSConfig`); the
//!   SNI name is the node server (the socks5 adapter has NO `sni` field -
//!   `NewSocks5` passes `ServerName: option.Server`).
//!
//! # Divergences / boundaries (documented)
//!
//! * **Plaintext is legal**: unlike the Trojan slice (TLS mandatory),
//!   `tls: false` (the reference default - `TLS bool` omitempty) is served
//!   as plaintext SOCKS5; parity, not a relaxation.
//! * **No transport upgrades**: the reference socks5 adapter has no
//!   `network`/transport options (TCP only); `network` values other than
//!   `tcp` (absent = `tcp`) are rejected explicitly (Aeris strictness,
//!   trojan `network` precedent).
//! * **Fixed destination per UDP session**: the TUN bridge contract carries
//!   payload only; the in-packet destination is fixed at dial time from
//!   `spec.target` (tuic `FixedDestSend` / trojan association precedent -
//!   one association per destination, reference parity at the adapter
//!   level where each `ListenPacketContext` call is one association).
//! * **UDP socket interface binding**: the reference binds the association
//!   socket through the dialer socket policy (interface-name/routing-mark
//!   from `BasicOption`); the family follows the DESTINATION (AUD-T3A-05:
//!   [`aeris_socks5::relay_bind_address`] — v6-назначение → `[::]:0`,
//!   v4-назначение → `0.0.0.0:0`; паритет `dialer.ListenPacket` @
//!   `dialer.go:79-86` — выбор семейства по адресу relay); the node
//!   interface policy for the UDP socket is a паритет-фоллоу-аут (the TCP
//!   control channel honours the full dial options via `connect_node`).
//! * **Reply validation**: the codec rejects non-zero `REP`/bad `VER`
//!   (documented codec divergence - strict superset over the reference).
//! * **Add-on blocks**: `reality-opts`/`ws-opts`/`grpc-opts`/`h2-opts`
//!   are rejected by the aeris-config shape gate for `socks5`; the
//!   connect layer re-checks them (defence in depth, trojan precedent).

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::{ConnectError, NodeResolver, TargetSpec};

/// SOCKS5 node identity (mihomo `Socks5Option` @ `af0c8cd6` surface:
/// server/port/username/password/tls/udp + TLS trust fields + `BasicOption`
/// dial options). Credentials are secret material - `Debug` redacts them.
#[derive(Clone)]
pub struct Socks5NodeSpec {
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// RFC 1929 username (`None` = no auth; the reference gate is
    /// `ss.user != ""` - an empty username never sends credentials).
    username: Option<String>,
    /// RFC 1929 password (secret; `None` = empty password).
    password: Option<String>,
    /// `tls: true` - wrap the control stream in TLS before the handshake
    /// (reference default `false` - plaintext is legal).
    pub tls: bool,
    /// `udp`: the node accepts UDP associations (public column - the UDP
    /// index consumes it; parity mihomo `UDP bool`).
    pub udp: bool,
    /// TLS-trust поля верхнего уровня (C6 паритет `ca.GetTLSConfig`):
    /// `skip-cert-verify`/`name-cert-verify`/`fingerprint`/`certificate`/
    /// `private-key` ([`crate::tls_trust`]). Инертны при `tls: false`.
    pub trust: crate::tls_trust::TrustFields,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`].
    pub dial: crate::basic_dial::DialOptions,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for Socks5NodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: username/password — учётные данные (AGENTS §2;
        // прецедент TrojanNodeSpec password + RealityOpts).
        f.debug_struct("Socks5NodeSpec")
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("udp", &self.udp)
            // TrustFields сам печатает наличия (СЕКРЕТ — §2: mTLS-ключ).
            .field("trust", &self.trust)
            .field("dial", &self.dial)
            .field("target", &self.target)
            .finish()
    }
}

impl Socks5NodeSpec {
    /// Build a [`Socks5NodeSpec`] from one already-decoded `proxies[]` JSON
    /// value. The destination `target` is supplied by the caller — routing
    /// is a separate concern from node identity.
    ///
    /// Fail-closed: `server`/`port` обязательны; `username`/`password` —
    /// строки (пустой `username` = без учётных данных — паритет гейта
    /// `ss.user != ""`); `tls`/`udp` — булевы (отсутствие = `false` —
    /// паритет `omitempty`); trust-поля и диал-опции — общие парсеры.
    /// Add-on блоки (`reality-opts`/`ws-opts`/`grpc-opts`/`h2-opts`) —
    /// отказ (защита в глубину: shape-гейт aeris-config их уже отсекает).
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Add-on блоки (защита в глубину; см. модуль-док).
        for blocked in ["reality-opts", "ws-opts", "grpc-opts", "h2-opts"] {
            if obj.get(blocked).is_some_and(crate::addon_enabled) {
                return Err(ConnectError::Unsupported(blocked));
            }
        }

        let server = obj
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(ConnectError::InvalidField("proxies[].port"))?;

        // Учётные данные: пустой username = без аутентификации
        // (паритет mihomo `if ss.user != ""`).
        let username = match obj.get("username") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(text)) if text.is_empty() => None,
            Some(serde_json::Value::String(text)) => Some(text.clone()),
            Some(_) => return Err(ConnectError::InvalidField("proxies[].username")),
        };
        let password = match obj.get("password") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(text)) => Some(text.clone()),
            Some(_) => return Err(ConnectError::InvalidField("proxies[].password")),
        };

        // `tls`/`udp`: булевы, отсутствие = false (паритет omitempty —
        // plaintext SOCKS5 легален, в отличие от Trojan-среза).
        let tls = optional_bool(obj, "tls", "proxies[].tls")?;
        let udp = optional_bool(obj, "udp", "proxies[].udp")?;

        // `network`: у socks5-адаптера mihomo транспортных опций НЕТ
        // (TCP-only); явный отказ на не-tcp (документированная
        // строгость — прецедент trojan `network`).
        match obj.get("network").and_then(serde_json::Value::as_str) {
            None | Some("tcp") => {}
            Some(_) => return Err(ConnectError::Unsupported("network")),
        }

        let trust = crate::tls_trust::TrustFields::parse(obj)?;
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        Ok(Self {
            server: server.to_owned(),
            port,
            username,
            password,
            tls,
            udp,
            trust,
            dial,
            target,
        })
    }

    /// Активны ли TLS-переопределения узла (прецедент
    /// [`crate::trojan::TrojanNodeSpec::tls_overrides_active`] — решение
    /// владельца 31.12): НЕактивный набор = общий TLS-конфиг вызывающей
    /// стороны; активный — пер-нода конфиг [`socks5_client_tls`].
    #[must_use]
    pub fn tls_overrides_active(&self) -> bool {
        self.trust.is_active()
    }

    /// RFC 1929 credentials for the handshake (`None` = no auth).
    fn credentials(&self) -> Result<Option<aeris_socks5::Socks5User<'_>>, ConnectError> {
        match self.username.as_deref() {
            Some(username) => {
                let password = self.password.as_deref().unwrap_or("");
                Ok(Some(
                    aeris_socks5::Socks5User::new(username, password)
                        .map_err(ConnectError::Socks5)?,
                ))
            }
            None => Ok(None),
        }
    }
}

/// Опциональный строгий булев ключ (отсутствие/`null` = `false`;
/// не-буль — отказ).
fn optional_bool(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(value)) => Ok(*value),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Собрать TLS-конфиг узла (гибрид M-16в: активный trust-гейт →
/// нодный конфиг; инертный — вызывающая сторона). SNI = хост узла
/// (паритет `NewSocks5`: `ServerName: option.Server` — у socks5-адаптера
/// mihomo НЕТ поля `sni`).
pub async fn socks5_client_tls(
    spec: &Socks5NodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    crate::addon_client_tls(None, None, &spec.trust, &spec.server, profile, shuffle).await
}

/// Represent the target as a SOCKS5 wire address (IP literal -> IP family;
/// domain — валидация CharSet/длина в крейте).
pub fn socks5_target_address(
    target: &TargetSpec,
) -> Result<aeris_socks5::Socks5Address, ConnectError> {
    if let Ok(ipv4) = target.host.parse::<std::net::Ipv4Addr>() {
        return Ok(aeris_socks5::Socks5Address::from_ip(
            std::net::IpAddr::V4(ipv4),
            target.port,
        ));
    }
    if let Ok(ipv6) = target.host.parse::<std::net::Ipv6Addr>() {
        return Ok(aeris_socks5::Socks5Address::from_ip(
            std::net::IpAddr::V6(ipv6),
            target.port,
        ));
    }
    aeris_socks5::Socks5Address::from_host(&target.host, target.port)
        .map_err(|_| ConnectError::InvalidTarget)
}

// ---------------------------------------------------------------------------
// Стрим хендшейка (после CONNECT — сырые байты)
// ---------------------------------------------------------------------------

/// Внутренний стрим нодного диала (pub(crate) тип — наружу не
/// распространяется; обёртка [`Socks5Stream`]). TLS-вариант — в `Box`
/// (прецедент `TrojanDataStream::Plain/Ss`: выравнивает размер
/// вариантов — clippy `large_enum_variant`).
enum Socks5StreamInner {
    Plain(crate::basic_dial::NodeStream),
    Tls(Box<tokio_rustls::client::TlsStream<crate::basic_dial::NodeStream>>),
}

/// Post-handshake SOCKS5 stream: сырые двусторонние байты цели (протокол
/// НЕ имеет ответного заголовка — паритет Trojan-модели).
pub struct Socks5Stream {
    inner: Socks5StreamInner,
}

impl Socks5Stream {
    fn plain(stream: crate::basic_dial::NodeStream) -> Self {
        Self {
            inner: Socks5StreamInner::Plain(stream),
        }
    }

    fn tls(stream: tokio_rustls::client::TlsStream<crate::basic_dial::NodeStream>) -> Self {
        Self {
            inner: Socks5StreamInner::Tls(Box::new(stream)),
        }
    }
}

impl AsyncRead for Socks5Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Socks5StreamInner::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Socks5StreamInner::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Socks5Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            Socks5StreamInner::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Socks5StreamInner::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Socks5StreamInner::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Socks5StreamInner::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Socks5StreamInner::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Socks5StreamInner::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

// Все варианты — Unpin (сокет/ленивая обёртка/TLS-стрим); явный импл
// документирует намерение (прецедент `NodeStream`).
impl Unpin for Socks5Stream {}

/// Нодный TCP-диал (профиль `connect_node`: резолв с швом + гонка/серийный
/// диал адресов — гейт `tcp-concurrent`, 12-43c N2).
async fn dial_node_stream(
    spec: &Socks5NodeSpec,
    node_resolver: Option<&NodeResolver>,
) -> Result<crate::basic_dial::NodeStream, ConnectError> {
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    crate::basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let dial = spec.dial.clone();
        async move { crate::basic_dial::connect_node_stream(addr, &dial).await }
    })
    .await
}

/// TLS-апгрейд control-стрима (паритет `DialContext`/`ListenPacketContext`:
/// опциональный TLS-хендшейк ДО SOCKS5-хендшейка).
async fn upgrade_tls(
    spec: &Socks5NodeSpec,
    stream: crate::basic_dial::NodeStream,
    tls: Option<&Arc<ClientConfig>>,
) -> Result<Socks5Stream, ConnectError> {
    if !spec.tls {
        return Ok(Socks5Stream::plain(stream));
    }
    let config = tls.ok_or(ConnectError::Unsupported(
        "tls (нодный tls: true требует TLS-конфиг — гибрид node_tls диалера)",
    ))?;
    let sni = crate::server_name_for(&spec.server, None)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
    let tls_stream = connector
        .connect(sni, stream)
        .await
        .map_err(ConnectError::Tls)?;
    Ok(Socks5Stream::tls(tls_stream))
}

// ---------------------------------------------------------------------------
// Connect paths
// ---------------------------------------------------------------------------

/// Установить SOCKS5 TCP-сессию (CONNECT) до `spec`: резолв → TCP-диал →
/// [TLS] → хендшейк. Возвращает пост-хендшейк стрим (сырые байты цели).
///
/// AUD-T3A-04: фаза ПОСЛЕ диала (TLS-апгрейд + хендшейк) ограничена
/// бюджетом [`HANDSHAKE_TIMEOUT`](crate::basic_dial::HANDSHAKE_TIMEOUT)
/// — паритет эталонного контекста `DefaultTCPTimeout`
/// (tunnel.go:581-584: диал ЦЕЛИКОМ с хендшейком в 5s); подключившийся,
/// но не завершающий хендшейк прокси отказывает бюджетом, НЕ
/// задерживая синхронный насос TUN.
pub async fn connect_socks5(
    spec: &Socks5NodeSpec,
    tls: Option<Arc<ClientConfig>>,
    node_resolver: Option<&NodeResolver>,
) -> Result<Socks5Stream, ConnectError> {
    connect_socks5_with_budget(
        spec,
        tls,
        node_resolver,
        crate::basic_dial::HANDSHAKE_TIMEOUT,
    )
    .await
}

/// [`connect_socks5`] с ИНЪЕКТИРУЕМЫМ бюджетом фазы после диала
/// (тестируемая серцевина — домашний паттерн инъектируемого
/// дедлайна, прецедент `LazyTfoStream::timeout`).
async fn connect_socks5_with_budget(
    spec: &Socks5NodeSpec,
    tls: Option<Arc<ClientConfig>>,
    node_resolver: Option<&NodeResolver>,
    budget: std::time::Duration,
) -> Result<Socks5Stream, ConnectError> {
    let target = socks5_target_address(&spec.target)?;
    let stream = dial_node_stream(spec, node_resolver).await?;
    let user = spec.credentials()?;
    // AUD-T3A-04: бюджет покрывает ВСЮ фазу после успешного TCP-
    // диала (TLS-апгрейд + обмен SOCKS5).
    let phase = tokio::time::timeout(budget, async {
        let mut upgraded = upgrade_tls(spec, stream, tls.as_ref()).await?;
        aeris_socks5::handshake_connect(&mut upgraded, &target, user.as_ref())
            .await
            .map_err(ConnectError::Socks5)?;
        Ok(upgraded)
    })
    .await;
    match phase {
        Ok(inner) => inner,
        Err(_elapsed) => Err(ConnectError::HandshakeTimeout),
    }
}

/// Установить SOCKS5 UDP-ассоциацию (UDP ASSOCIATE) до `spec`: резолв →
/// TCP-диал → [TLS] → ASSOCIATE (unspecified bind) → локальный relay-сокет.
///
/// Treбует флага `udp` узла (прецедент [`crate::trojan::connect_trojan_udp`]:
/// UDP-ассоциации резолвятся только на нодах с UDP).
///
/// AUD-T3A-04: фаза ПОСЛЕ диала (TLS-апгрейд + ASSOCIATE-обмен)
/// ограничена тем же бюджетом [`HANDSHAKE_TIMEOUT`](crate::basic_dial::HANDSHAKE_TIMEOUT)
/// (эталон: UDP-путь — `DefaultUDPTimeout = DefaultTCPTimeout`,
/// tunnel.go:473-475).
pub async fn connect_socks5_udp(
    spec: &Socks5NodeSpec,
    tls: Option<Arc<ClientConfig>>,
    node_resolver: Option<&NodeResolver>,
) -> Result<Socks5UdpSession, ConnectError> {
    connect_socks5_udp_with_budget(
        spec,
        tls,
        node_resolver,
        crate::basic_dial::HANDSHAKE_TIMEOUT,
    )
    .await
}

/// [`connect_socks5_udp`] с ИНЪЕКТИРУЕМЫМ бюджетом фазы после диала
/// (тестируемая серцевина — прецедент
/// [`connect_socks5_with_budget`]).
async fn connect_socks5_udp_with_budget(
    spec: &Socks5NodeSpec,
    tls: Option<Arc<ClientConfig>>,
    node_resolver: Option<&NodeResolver>,
    budget: std::time::Duration,
) -> Result<Socks5UdpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let target = socks5_target_address(&spec.target)?;
    let stream = dial_node_stream(spec, node_resolver).await?;
    let user = spec.credentials()?;
    // AUD-T3A-04: бюджет покрывает ВСЮ фазу после успешного TCP-
    // диала (TLS-апгрейд + ASSOCIATE-обмен); стрим возвращается
    // ИЗ фазы (владельцем сессии он становится после хендшейка).
    let phase = tokio::time::timeout(budget, async {
        let mut upgraded = upgrade_tls(spec, stream, tls.as_ref()).await?;
        let reply = aeris_socks5::handshake_udp_associate(&mut upgraded, user.as_ref())
            .await
            .map_err(ConnectError::Socks5)?;
        Ok((upgraded, reply))
    })
    .await;
    let (stream, reply) = match phase {
        Ok(inner) => inner?,
        Err(_elapsed) => return Err(ConnectError::HandshakeTimeout),
    };

    // Серверный IP для подмены unspecified-привязки (паритет mihomo
    // `resolveUDPAddr(ctx, "udp", ss.Addr(), C.IPv4Prefer)` — отдельный
    // резолв с IPv4-предпочтением).
    let addrs = crate::resolve_server_with(
        &spec.server,
        spec.port,
        crate::basic_dial::IpVersion::V4Prefer,
        node_resolver,
    )
    .await?;
    let server_ip = addrs
        .first()
        .map(|addr| addr.ip())
        .ok_or(ConnectError::Resolve(io::ErrorKind::NotFound))?;
    let dest = aeris_socks5::relay_destination(&reply, server_ip).map_err(ConnectError::Socks5)?;

    // Локальный сокет ассоциации: привязка "" (любой адрес, эфемерный
    // порт — паритет mihomo `ListenPacket(ctx, "udp", "", ...)`;
    // interface-привязка UDP-сокета — фоллоу-аут, модуль-док).
    // AUD-T3A-05: семейство привязки = семейство НАЗНАЧЕНИЯ (паритет
    // `dialer.ListenPacket` @ dialer.go:79-86 — выбор семейства по
    // адресу relay; жёсткий v4-wildcard ломал IPv6 BND.ADDR:
    // `send_to` из v4-сокета на v6-адрес отказывает).
    let relay = tokio::net::UdpSocket::bind(aeris_socks5::relay_bind_address(dest))
        .await
        .map_err(|err| {
            ConnectError::Transport(aeris_transport::Error::Io(
                aeris_transport::Operation::Bind,
                err.kind(),
            ))
        })?;

    Ok(Socks5UdpSession {
        control: stream,
        relay: Arc::new(relay),
        dest,
        target,
    })
}

// ---------------------------------------------------------------------------
// UDP-ассоциация: сессия + мостовые половины
// ---------------------------------------------------------------------------

/// SOCKS5 UDP-ассоциация: control-канал (TCP, лизайфклл RFC 1928 §7) +
/// relay-сокет + назначение датаграмм.
pub struct Socks5UdpSession {
    control: Socks5Stream,
    relay: Arc<tokio::net::UdpSocket>,
    dest: SocketAddr,
    target: aeris_socks5::Socks5Address,
}

impl Socks5UdpSession {
    /// Split into the bridge halves: send (фиксированное назначение в
    /// заголовке датаграммы) + recv (эхо-назначение отбрасывается —
    /// прецедент tuic/trojan/ss-ассоциаций). Relay-сокет — ОДИН
    /// (`Arc`-шаринг между половинами; tokio `UdpSocket` НЕ Clone).
    #[must_use]
    pub fn split(self) -> (Socks5UdpSendHalf, Socks5UdpRecvHalf) {
        (
            Socks5UdpSendHalf {
                relay: Arc::clone(&self.relay),
                dest: self.dest,
                target: self.target,
            },
            Socks5UdpRecvHalf {
                relay: self.relay,
                control: self.control,
            },
        )
    }
}

/// Send-половина UDP-ассоциации: датаграммы с фиксированным назначением
/// (мост-контракт несёт ТОЛЬКО payload — назначение фиксируется на диале;
/// прецедент tuic `FixedDestSend`).
pub struct Socks5UdpSendHalf {
    relay: Arc<tokio::net::UdpSocket>,
    dest: SocketAddr,
    target: aeris_socks5::Socks5Address,
}

impl Socks5UdpSendHalf {
    /// Отправить одну датаграмму (фрейминг `{RSV, FRAG, BND.ADDR, payload}`
    /// — паритет `EncodeUDPPacket`).
    pub async fn send_datagram(&self, payload: &[u8]) -> io::Result<()> {
        let packet = aeris_socks5::encode_udp_packet(&self.target, payload)
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.relay.send_to(&packet, self.dest).await?;
        Ok(())
    }
}

/// Recv-половина UDP-ассоциации: приём датаграмм + лизайфклл control-
/// канала (паритет mihomo-гоутины: TCP EOF завершает ассоциацию —
/// RFC 1928 §7; здесь — ошибка сессии на recv-поверхности).
pub struct Socks5UdpRecvHalf {
    relay: Arc<tokio::net::UdpSocket>,
    control: Socks5Stream,
}

impl Socks5UdpRecvHalf {
    /// Принять одну датаграмму (эхо-назначение ОТБРАСЫВАЕТСЯ — сокет
    /// привязан к ассоциации). Control-EOF (или ошибка control-канала) —
    /// `ConnectionReset` на recv-поверхности.
    pub async fn recv_datagram(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut scratch = [0u8; 256];
        loop {
            tokio::select! {
                received = self.relay.recv(buf) => {
                    let n = received?;
                    let (_, payload) = aeris_socks5::decode_udp_packet(&buf[..n])
                        .map_err(|err| io::Error::other(err.to_string()))?;
                    // Payload в начало буфера (паритет mihomo
                    // `copy(b, payload)`; copy_within — memmove,
                    // перекрывающиеся диапазоны легальны). Длину
                    // фиксируем ДО мутации (борроу payload завершается).
                    let header_len = n - payload.len();
                    let payload_len = payload.len();
                    buf.copy_within(header_len..n, 0);
                    return Ok(payload_len);
                }
                control_read = self.control.read(&mut scratch) => {
                    match control_read {
                        // Control-канал мёртв: ассоциация завершена
                        // (RFC 1928 §7 — паритет оркл-гоутины).
                        Ok(0) | Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "udp association control channel ended",
                            ));
                        }
                        // Control-данные не ожидаются грамматикой —
                        // дренаж и продолжение ожидания датаграммы.
                        Ok(_) => continue,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn base() -> serde_json::Value {
        serde_json::json!({
            "name": "s5",
            "type": "socks5",
            "server": "node.example",
            "port": 1080,
        })
    }

    fn target() -> TargetSpec {
        TargetSpec {
            host: "198.51.100.7".to_owned(),
            port: 443,
        }
    }

    #[test]
    fn minimal_spec_parses() {
        let spec = Socks5NodeSpec::from_proxy_json(&base(), target()).expect("spec");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 1080);
        assert!(!spec.tls);
        assert!(!spec.udp);
        assert!(spec.username.is_none());
        assert!(!spec.tls_overrides_active());
    }

    #[test]
    fn credentials_and_gates() {
        let mut entry = base();
        entry["username"] = serde_json::json!("alice");
        entry["password"] = serde_json::json!("s3cret");
        entry["tls"] = serde_json::json!(true);
        entry["udp"] = serde_json::json!(true);
        let spec = Socks5NodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert!(spec.tls && spec.udp);
        let user = spec.credentials().expect("creds").expect("some");
        assert_eq!(user.username(), "alice");
        assert_eq!(user.password(), "s3cret");

        // Пустой username = без учётных данных (паритет ss.user != "").
        let mut empty = base();
        empty["username"] = serde_json::json!("");
        empty["password"] = serde_json::json!("p");
        let spec = Socks5NodeSpec::from_proxy_json(&empty, target()).expect("spec");
        assert!(spec.credentials().expect("creds").is_none());

        // Debug редуцирует учётные данные (§2).
        let debug = format!("{spec:?}");
        assert!(!debug.contains("s3cret"));
        assert!(!debug.contains("alice"));
    }

    #[test]
    fn wrong_types_rejected() {
        let mut entry = base();
        entry["tls"] = serde_json::json!("yes");
        assert!(matches!(
            Socks5NodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::InvalidField("proxies[].tls"))
        ));
        let mut entry = base();
        entry["username"] = serde_json::json!(42);
        assert!(matches!(
            Socks5NodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::InvalidField("proxies[].username"))
        ));
    }

    #[test]
    fn addon_blocks_rejected() {
        for block in ["reality-opts", "ws-opts", "grpc-opts", "h2-opts"] {
            let mut entry = base();
            entry[block] = serde_json::json!({"path": "/x"});
            assert!(
                matches!(
                    Socks5NodeSpec::from_proxy_json(&entry, target()),
                    Err(ConnectError::Unsupported(_))
                ),
                "{block}"
            );
        }
    }

    #[test]
    fn non_tcp_network_rejected() {
        let mut entry = base();
        entry["network"] = serde_json::json!("ws");
        assert!(matches!(
            Socks5NodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::Unsupported("network"))
        ));
        // tcp (и отсутствие) — легальны.
        let mut entry = base();
        entry["network"] = serde_json::json!("tcp");
        assert!(Socks5NodeSpec::from_proxy_json(&entry, target()).is_ok());
    }

    #[test]
    fn target_address_families() {
        let v4 = TargetSpec {
            host: "203.0.113.9".to_owned(),
            port: 80,
        };
        assert_eq!(
            socks5_target_address(&v4).expect("v4").to_string(),
            "203.0.113.9:80"
        );
        let v6 = TargetSpec {
            host: "2001:db8::1".to_owned(),
            port: 80,
        };
        assert_eq!(
            socks5_target_address(&v6).expect("v6").to_string(),
            "[2001:db8::1]:80"
        );
        let domain = TargetSpec {
            host: "example.com".to_owned(),
            port: 8080,
        };
        assert_eq!(
            socks5_target_address(&domain).expect("domain").to_string(),
            "example.com:8080"
        );
    }

    #[test]
    fn trust_gate_activation() {
        let mut entry = base();
        entry["skip-cert-verify"] = serde_json::json!(true);
        let spec = Socks5NodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert!(spec.tls_overrides_active());
    }

    /// AUD-T3A-04 регрессия: подключившийся, но НЕ завершающий
    /// SOCKS5-хендшейк прокси отказывается бюджетом (паритет
    /// `DefaultTCPTimeout` — tunnel.go:581-584). ДО фикса: после
    /// успешного TCP-коннекта дедлайна на чтении ответа НЕТ —
    /// синхронный насос TUN (`block_on`) задерживался мёртвым
    /// прокси.
    #[tokio::test]
    async fn a_dead_proxy_refuses_the_socks5_handshake_by_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        // Пир ПРИНИМАЕТ соединение, но ответа не даёт (держит его).
        let holder = tokio::spawn(async move {
            if let Ok((_stream, _peer)) = listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });

        let mut entry = base();
        entry["server"] = serde_json::json!(addr.ip().to_string());
        entry["port"] = serde_json::json!(addr.port());
        let spec = Socks5NodeSpec::from_proxy_json(&entry, target()).expect("spec");

        // Малый бюджет — важна ПОВЕРХНОСТЬ поведения, не величина
        // продакшен-константы (5s — паритет эталона).
        let start = std::time::Instant::now();
        let result =
            connect_socks5_with_budget(&spec, None, None, std::time::Duration::from_millis(150))
                .await;
        assert!(result.is_err(), "бюджет обязан отказать");
        if let Err(err) = result {
            assert!(matches!(err, ConnectError::HandshakeTimeout), "{err}");
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "отказ в пределах бюджета: {:?}",
            start.elapsed()
        );
        holder.abort();
    }

    /// AUD-T3A-04 регрессия (UDP ASSOCIATE): мёртвый прокси
    /// отказывается бюджетом и на ASSOCIATE-обмене (эталон:
    /// `DefaultUDPTimeout = DefaultTCPTimeout`, tunnel.go:473-475).
    #[tokio::test]
    async fn a_dead_proxy_refuses_the_udp_associate_by_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let holder = tokio::spawn(async move {
            if let Ok((_stream, _peer)) = listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });

        let mut entry = base();
        entry["server"] = serde_json::json!(addr.ip().to_string());
        entry["port"] = serde_json::json!(addr.port());
        entry["udp"] = serde_json::json!(true);
        let spec = Socks5NodeSpec::from_proxy_json(&entry, target()).expect("spec");

        let start = std::time::Instant::now();
        let result = connect_socks5_udp_with_budget(
            &spec,
            None,
            None,
            std::time::Duration::from_millis(150),
        )
        .await;
        assert!(result.is_err(), "бюджет обязан отказать");
        if let Err(err) = result {
            assert!(matches!(err, ConnectError::HandshakeTimeout), "{err}");
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "отказ в пределах бюджета: {:?}",
            start.elapsed()
        );
        holder.abort();
    }

    /// AUD-T3A-05 регрессия: ASSOCIATE-ответ с конкретным IPv6
    /// BND.ADDR — привязка relay-сокета СЛЕДУЕТ за семейством
    /// назначения (IPv6), а не жёсткому v4-wildcard. ДО фикса:
    /// `send_to` на IPv6-назначение из v4-сокета отказывал
    /// (несовпадение семейств `InterNetwork → InterNetworkV6`).
    #[tokio::test]
    async fn udp_associate_binds_the_family_of_the_reply() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.expect("accept");
            // Greeting: клиент предлагает `05 01 00` (метод NONE).
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[5, 0]).await.expect("selection");
            // ASSOCIATE-запрос: `05 03 00` + ATYP 01 + 0.0.0.0 + порт 0.
            let mut request = [0u8; 10];
            stream.read_exact(&mut request).await.expect("request");
            // Ответ: конкретный IPv6 BND.ADDR (подмены НЕ подлежит).
            let mut v6 = [0u8; 16];
            v6[0] = 0x20;
            v6[1] = 0x01;
            v6[2] = 0x0d;
            v6[3] = 0xb8;
            v6[15] = 0x01;
            let mut reply = vec![5, 0, 0, 4];
            reply.extend_from_slice(&v6);
            reply.extend_from_slice(&9000u16.to_be_bytes());
            stream.write_all(&reply).await.expect("reply");
            // Control-канал держим открытым до конца теста.
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });

        let mut entry = base();
        entry["server"] = serde_json::json!(addr.ip().to_string());
        entry["port"] = serde_json::json!(addr.port());
        entry["udp"] = serde_json::json!(true);
        let spec = Socks5NodeSpec::from_proxy_json(&entry, target()).expect("spec");

        let session =
            connect_socks5_udp_with_budget(&spec, None, None, std::time::Duration::from_secs(5))
                .await
                .expect("ассоциация с IPv6-ответом");
        // Назначение — IPv6 (конкретный ответ; подмены нет).
        assert!(session.dest.is_ipv6(), "{:?}", session.dest);
        // Привязка СЛЕДУЕТ за семейством назначения (AUD-T3A-05).
        let local = session.relay.local_addr().expect("local addr");
        assert!(local.is_ipv6(), "привязка IPv6: {local}");
        server.abort();
    }

    /// AUD-T3A-05 (склейка с подменой): unspecified BND.ADDR
    /// (`0.0.0.0:0`) подменяется серверным IPv4 (паритет
    /// `resolveUDPAddr` IPv4Prefer) — назначение IPv4 → привязка
    /// IPv4 (семейство СЛЕДУЕТ за итоговым назначением, а не за
    /// сырым ответом).
    #[tokio::test]
    async fn udp_associate_unspecified_reply_binds_v4_for_v4_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[5, 0]).await.expect("selection");
            let mut request = [0u8; 10];
            stream.read_exact(&mut request).await.expect("request");
            // Ответ: unspecified IPv4 BND.ADDR (подменяется сервером).
            let mut reply = vec![5, 0, 0, 1];
            reply.extend_from_slice(&[0, 0, 0, 0]);
            reply.extend_from_slice(&9000u16.to_be_bytes());
            stream.write_all(&reply).await.expect("reply");
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });

        let mut entry = base();
        entry["server"] = serde_json::json!(addr.ip().to_string());
        entry["port"] = serde_json::json!(addr.port());
        entry["udp"] = serde_json::json!(true);
        let spec = Socks5NodeSpec::from_proxy_json(&entry, target()).expect("spec");

        let session =
            connect_socks5_udp_with_budget(&spec, None, None, std::time::Duration::from_secs(5))
                .await
                .expect("ассоциация с unspecified-ответом");
        // Подмена: назначение — серверный IPv4 (литерал 127.0.0.1).
        assert!(session.dest.is_ipv4(), "{:?}", session.dest);
        let local = session.relay.local_addr().expect("local addr");
        assert!(local.is_ipv4(), "привязка IPv4: {local}");
        server.abort();
    }
}
