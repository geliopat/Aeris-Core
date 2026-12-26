//! QUIC + TLS + HTTP/3 authentication — the Hysteria2 connection entry point
//! (reference `core/client/client.go` `connect()`).
//!
//! Flow (validated live by `examples/auth_spike.rs` against the official
//! server, status 233):
//!
//! 1. TLS: caller-provided [`rustls::ClientConfig`] (trust/profile is the
//!    caller's concern — aeris-tls); ALPN is FORCED to `h3` here (protocol
//!    requirement, reference quic-go client).
//! 2. QUIC handshake via quinn (defaults + keep-alive; reference client:
//!    keepalive 10s, idle 30s — quinn's idle default already matches).
//! 3. Auth: `POST https://hysteria/auth` over HTTP/3 with headers
//!    `Hysteria-Auth` (password), `Hysteria-CC-RX` (client rx limit; 0 =
//!    ask the server to run bandwidth detection), `Hysteria-Padding`
//!    (random [256, 2048) charset bytes). Expected status: 233
//!    (`StatusAuthOK`). Response headers parsed: `Hysteria-UDP` (lenient
//!    bool — parse failure means false, reference `ParseBool` error is
//!    ignored), `Hysteria-CC-RX` ("auto" → [`AuthInfo::rx_auto`], else u64;
//!    parse failure means 0).
//! 4. The h3 driver task AND one [`h3::client::SendRequest`] clone are kept
//!    for the connection lifetime (reference: the HTTP/3 session persists;
//!    raw streams/datagrams for TCP/UDP are driven by quinn's own
//!    ConnectionDriver and do not depend on h3). The sender clone is a hard
//!    requirement of h3 0.0.9: `Drop for SendRequest` treats the LAST sender
//!    dropping as a connection-level error (H3_NO_ERROR "Connection closed
//!    by client") and closes the whole QUIC connection — verified live
//!    against the stand (2026-12-24 bisect). quic-go's http3 session does
//!    NOT tear down on request completion, so retaining the sender is the
//!    wire-compatible behaviour.
//!
//! 5. CC selection after auth (reference `core/client/client.go`): `RxAuto`
//!    → сконфигурированный CC ([`crate::cc::CcConfig`]); иначе
//!    `actualTx = min(serverRx, max_tx)` → brutal. Референс меняет CC на
//!    живом соединении (`SetCongestionControl` — фича форка quic-go); quinn
//!    фиксирует фабрику при dial → делегирующая обёртка с общим хэндлом
//!    ([`crate::cc::SharedCc`]). Выбранная скорость —
//!    [`Hysteria2Connection::negotiated_tx`] (референс `HandshakeInfo.Tx`).
//!
//! Obfuscation (phase 2a): при включённом `ConnectOptions::obfs` эндпоинт
//! конструируется поверх обёртки `AsyncUdpSocket` ([`crate::obfs`]) через
//! `Endpoint::new_with_abstract_socket`; весь остальной поток (TLS, handshake,
//! auth, сессии) не меняется.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{AsyncUdpSocket, ClientConfig, Endpoint, TransportConfig, VarInt};

use crate::cc::{CcConfig, CcSelection, SharedCc, SwapCcFactory, select_cc};
use crate::errmap::map_conn_error;
use crate::hop::{HopConfig, HopSocket};
use crate::obfs::{ObfsConfig, ObfsSocket};
use crate::padding::AUTH_PADDING;
use crate::tcp::TcpSession;
use crate::udp::UdpSessionManager;
use crate::wire::{NetSocket, WireSocket};
use crate::{Error, ErrorKind, Result, Rng};

/// Connection close code on success (reference `closeErrCodeOK` = HTTP/3
/// `ErrCodeNoError` = 0x100).
const CLOSE_CODE_OK: VarInt = VarInt::from_u32(0x100);
/// Connection close code on protocol error (reference `closeErrCodeProtocolError`).
const CLOSE_CODE_PROTOCOL_ERROR: VarInt = VarInt::from_u32(0x101);

/// Auth status OK (reference `StatusAuthOK`).
const STATUS_AUTH_OK: u16 = 233;

/// h3 client sender for our stack (h3-quinn adapter over quinn; body buffer
/// type fixed to `Bytes` by `h3::client::new`). One clone is retained for
/// the connection lifetime: dropping the LAST sender in h3 0.0.9 closes the
/// entire QUIC connection (see module docs, step 4).
type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;

/// Dial/timeout options for [`connect`] and [`Hysteria2Connection::dial_tcp`].
pub struct ConnectOptions {
    /// TLS SNI / certificate name (reference `ServerName`).
    pub server_name: String,
    /// Auth password (secret — redacted in `Debug`, never logged).
    pub password: String,
    /// Client RX limit advertised in `Hysteria-CC-RX`. `0` = unknown — asks
    /// the server to run bandwidth detection (reference `AuthRequest.Rx`).
    pub client_rx: u64,
    /// QUIC handshake + auth operation timeout.
    pub handshake_timeout: Duration,
    /// TCP dial (stream open + request/response) timeout.
    pub dial_timeout: Duration,
    /// QUIC keep-alive interval (reference client default: 10s).
    pub keep_alive_interval: Duration,
    /// Wire obfuscation (оффициальный конфиг `obfs.type`): по умолчанию
    /// [`ObfsConfig::None`]. Password обфускации НЕ совпадает с password
    /// аутентификации (оффициальный конфиг — отдельные поля).
    pub obfs: ObfsConfig,
    /// Congestion control (референс `CongestionConfig` + `BandwidthConfig`):
    /// тип (bbr — дефолт / reno), лимит отправки клиента и loss-компенсация
    /// brutal. Выбор — после auth (см. [`crate::cc`]).
    pub cc: CcConfig,
    /// UDP-сессии порог фрагментации (Mihomo `udp-mtu` → референс sing-quic
    /// `UdpMTU`): при заданном значении сообщение, чей сериализованный
    /// размер больше порога, проактивно делится на фрагменты ≤ порога
    /// (референс `packet.go:201-205`; дефолт референса 1197 = 1200−3).
    /// `None` = адаптивный путь: целое сообщение, при `TooLarge` —
    /// фрагментация по текущему лимиту пира (задокументированное отклонение:
    /// наш дефолт приспосабливается к согласованному лимиту датаграмм, а не
    /// фиксирует 1197).
    pub udp_mtu: Option<usize>,
    /// QUIC stream receive window (Mihomo `*-stream-receive-window` →
    /// `TransportConfig::stream_receive_window`). quinn — одно значение
    /// (нет initial/max-авто тюнинга quic-go); диспетчер маппит max первым,
    /// затем initial (задокументированное приближение).
    pub stream_receive_window: Option<u64>,
    /// QUIC connection receive window (Mihomo `*-connection-receive-window`
    /// → `TransportConfig::receive_window`); та же аппроксимация, что и
    /// `stream_receive_window`.
    pub connection_receive_window: Option<u64>,
    /// Port hopping (Mihomo `ports` + `hop-interval`; срез A4.2):
    /// [`HopConfig`] с нормализованными полями (диспетчер — mihomo-клэмп
    /// R3). `None` = без хопа. Порядок обёрток (контракт R2): quinn →
    /// обфускация → хоп → net (см. [`crate::hop`]).
    pub hop: Option<HopConfig>,
}

impl ConnectOptions {
    /// Options with reference-default timings (handshake/dial 10s,
    /// keep-alive 10s), `client_rx = 0` (server-side detection) and
    /// [`ObfsConfig::None`].
    pub fn new(server_name: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            password: password.into(),
            client_rx: 0,
            handshake_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(10),
            keep_alive_interval: Duration::from_secs(10),
            obfs: ObfsConfig::None,
            cc: CcConfig::default(),
            udp_mtu: None,
            stream_receive_window: None,
            connection_receive_window: None,
            hop: None,
        }
    }

    /// Builder: установить обфускацию (оффициальный `obfs.type`).
    #[must_use]
    pub fn with_obfs(mut self, obfs: ObfsConfig) -> Self {
        self.obfs = obfs;
        self
    }

    /// Builder: установить конфигурацию CC (референс `CongestionConfig` +
    /// `BandwidthConfig`).
    #[must_use]
    pub fn with_cc(mut self, cc: CcConfig) -> Self {
        self.cc = cc;
        self
    }
}

/// Manual `Debug`: the password is a SECRET and must never reach logs
/// (AGENTS §2) — redacted unconditionally. [`ObfsConfig`]'s `Debug` redacts
/// its own passwords.
impl std::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("server_name", &self.server_name)
            .field("password", &"<redacted>")
            .field("client_rx", &self.client_rx)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("dial_timeout", &self.dial_timeout)
            .field("keep_alive_interval", &self.keep_alive_interval)
            .field("obfs", &self.obfs)
            .field("cc", &self.cc)
            .field("udp_mtu", &self.udp_mtu)
            .field("stream_receive_window", &self.stream_receive_window)
            .field("connection_receive_window", &self.connection_receive_window)
            .field("hop", &self.hop)
            .finish()
    }
}

/// Parsed auth response (reference `AuthResponse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthInfo {
    /// Server allows UDP sessions (reference `UDPEnabled`).
    pub udp_enabled: bool,
    /// Server asked the client to use bandwidth detection (`Hysteria-CC-RX: auto`).
    pub rx_auto: bool,
    /// Server RX limit in bytes/s; `0` = unlimited (only meaningful when
    /// `rx_auto` is false).
    pub rx: u64,
}

/// An authenticated Hysteria2 connection: QUIC + successful auth. Provides
/// TCP dialing and (when the server enabled it) UDP sessions.
pub struct Hysteria2Connection {
    /// QUIC endpoint — MUST outlive the connection: quinn's endpoint driver
    /// task terminates when all `Endpoint` clones are dropped, and it is the
    /// driver that pumps socket I/O for every connection.
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    info: AuthInfo,
    udp: Option<Arc<UdpSessionManager>>,
    h3_driver: tokio::task::JoinHandle<()>,
    /// h3 sender kept ALIVE for the connection lifetime: the last `SendRequest`
    /// dropping in h3 0.0.9 closes the whole QUIC connection (module docs,
    /// step 4). Dropped together with the connection (after `close`).
    #[allow(dead_code)] // поле-удерживатель: читается только через Drop-семантику
    h3_sender: H3Sender,
    dial_timeout: Duration,
    /// Скорость brutal, выбранная после auth (байты/с); 0 = действует
    /// сконфигурированный CC (референс `HandshakeInfo.Tx`).
    negotiated_tx: u64,
    /// Сокет port hopping (A4.2; `None` — без хопа): хранится для
    /// сигнала закрытия (`HopSocket::close`).
    hop: Option<Arc<HopSocket>>,
    /// Задача цикла хопа (оффициальный `hopLoop`; abort при
    /// close/drop).
    hop_task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for Hysteria2Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Connection")
            .field("remote", &self.conn.remote_address())
            .field("auth", &self.info)
            .field("udp", &self.udp.is_some())
            .field("negotiated_tx", &self.negotiated_tx)
            .field("hop", &self.hop.is_some())
            .finish_non_exhaustive()
    }
}

impl Hysteria2Connection {
    /// Auth info received during the handshake.
    #[must_use]
    pub fn auth_info(&self) -> AuthInfo {
        self.info
    }

    /// Скорость brutal, выбранная после auth (байты/с); `0` = действует
    /// сконфигурированный CC (референс `HandshakeInfo.Tx`).
    #[must_use]
    pub fn negotiated_tx(&self) -> u64 {
        self.negotiated_tx
    }

    /// The underlying QUIC connection (advanced use / diagnostics).
    #[must_use]
    pub fn conn(&self) -> &quinn::Connection {
        &self.conn
    }

    /// The QUIC endpoint (advanced use: idle waits, future rebind). Held
    /// primarily to keep quinn's endpoint I/O driver alive — the driver
    /// task terminates when all `Endpoint` clones are dropped.
    #[must_use]
    pub fn endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// Current maximum outbound datagram payload (None = datagrams
    /// unavailable). Tracks PMTU/peer limits.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    /// Dial a TCP destination ("host:port" string — opaque on the wire, the
    /// server hands it to its dialer). Performs the request/response
    /// handshake; on server refusal returns [`ErrorKind::DialFailed`] with
    /// the server's message in [`Error::context`].
    pub async fn dial_tcp(&self, addr: &str, rng: &mut dyn Rng) -> Result<TcpSession> {
        TcpSession::handshake(&self.conn, addr, rng, self.dial_timeout).await
    }

    /// The UDP session manager (error [`ErrorKind::Unsupported`] when the
    /// server did not enable UDP).
    pub fn udp(&self) -> Result<Arc<UdpSessionManager>> {
        self.udp.clone().ok_or(Error::new(
            ErrorKind::Unsupported,
            "udp not enabled by server",
        ))
    }

    /// Gracefully close the connection (reference `Close()`:
    /// CloseWithError(0x100) + transport/socket close). Idempotent; dropping
    /// the connection also closes it.
    pub fn close(&self) {
        self.conn.close(CLOSE_CODE_OK, b"");
        self.h3_driver.abort();
        // Port hopping (A4.2): цикл хопа останавливается (оффициальный
        // hopLoop выходит при закрытии соединения).
        if let Some(h) = &self.hop {
            h.close();
        }
        if let Some(t) = &self.hop_task {
            t.abort();
        }
    }
}

impl Drop for Hysteria2Connection {
    fn drop(&mut self) {
        self.conn.close(CLOSE_CODE_OK, b"");
        self.h3_driver.abort();
        if let Some(h) = &self.hop {
            h.close();
        }
        if let Some(t) = &self.hop_task {
            t.abort();
        }
    }
}

/// QUIC-конфигурация клиента из [`ConnectOptions`] + TLS-профиля
/// вызывающей стороны (TLS: ALPN принудительно `h3`; всё остальное —
/// решение вызывающей). Возвращает клиентский конфиг quinn + общий
/// хэндл CC (сменяемый контроллер — см. [`crate::cc`]).
fn build_quic_config(
    tls: &rustls::ClientConfig,
    opts: &ConnectOptions,
) -> Result<(ClientConfig, Arc<SharedCc>)> {
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| Error::with_context(ErrorKind::Io, "quic tls config", e.to_string()))?;

    // --- QUIC transport: quinn defaults + keep-alive (reference client) ---
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(opts.keep_alive_interval));
    // Flow-control windows (Mihomo `*-window` поля → ручки quinn; значения
    // выше VarInt::MAX — fail-closed: референс передаёт как есть, наша
    // дисциплина AGENTS §4 запрещает тихую деградацию конфигурации).
    if let Some(v) = opts.stream_receive_window {
        transport.stream_receive_window(VarInt::try_from(v).map_err(|_| {
            Error::new(
                ErrorKind::InvalidConfig,
                "stream receive window exceeds VarInt range",
            )
        })?);
    }
    if let Some(v) = opts.connection_receive_window {
        transport.receive_window(VarInt::try_from(v).map_err(|_| {
            Error::new(
                ErrorKind::InvalidConfig,
                "connection receive window exceeds VarInt range",
            )
        })?);
    }
    // CC: сменяемый контроллер. Референс меняет CC на живом соединении после
    // auth (`SetCongestionControl` — фича форка quic-go); quinn фиксирует
    // фабрику при dial → делегирующая обёртка + общий хэндл (см. `crate::cc`,
    // отклонения задокументированы в доке модуля).
    let cc_shared = SharedCc::new();
    transport.congestion_controller_factory(Arc::new(SwapCcFactory {
        shared: Arc::clone(&cc_shared),
        cc_type: opts.cc.cc_type,
        cwnd_packets: opts.cc.cwnd_packets,
    }));
    let mut client_config = ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::new(transport));
    Ok((client_config, cc_shared))
}

/// QUIC handshake + auth + пост-auth стадии (выбор CC, UDP-менеджер,
/// цикл хопа) — общий хвост [`connect`] и realm-входа
/// [`establish_realm`].
async fn finish_connection(
    endpoint: quinn::Endpoint,
    server_addr: SocketAddr,
    opts: &ConnectOptions,
    rng: &mut dyn Rng,
    cc_shared: Arc<SharedCc>,
    hop_socket: Option<Arc<HopSocket>>,
) -> Result<Hysteria2Connection> {
    // --- QUIC handshake ---
    let connecting = endpoint
        .connect(server_addr, opts.server_name.as_str())
        .map_err(|e| Error::with_context(ErrorKind::Io, "quic connect setup", e.to_string()))?;
    let conn = tokio::time::timeout(opts.handshake_timeout, connecting)
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "quic handshake timed out"))?
        .map_err(map_conn_error)?;

    // --- HTTP/3 auth ---
    let (info, h3_driver, h3_sender) = auth(&conn, opts, rng).await?;

    // --- Выбор CC после auth (референс `client.go`: RxAuto → configured;
    // иначе actualTx = min(serverRx, maxTx) → brutal).
    let negotiated_tx = match select_cc(&info, &opts.cc) {
        CcSelection::KeepConfigured => 0,
        CcSelection::Brutal { bps } => {
            cc_shared.switch_to_brutal(bps, opts.cc.disable_loss_compensation);
            bps
        }
    };

    // --- UDP session manager only when enabled (reference clientImpl) ---
    let udp = if info.udp_enabled {
        Some(UdpSessionManager::spawn(conn.clone(), opts.udp_mtu))
    } else {
        None
    };

    // --- Port hopping loop (A4.2; официальный `hopLoop` — после auth) ---
    let hop_task = hop_socket.as_ref().map(|h| h.clone().start_hop_loop());

    Ok(Hysteria2Connection {
        endpoint,
        conn,
        info,
        udp,
        h3_driver,
        h3_sender,
        dial_timeout: opts.dial_timeout,
        negotiated_tx,
        hop: hop_socket,
        hop_task,
    })
}

/// Establish and authenticate a Hysteria2 connection.
///
/// * `server_addr` — pre-resolved server address (DNS is the caller's
///   concern — aeris-connect/bootstrap layer, owner decision precedent).
/// * `tls` — caller-built TLS config (trust store, cipher/browser profile);
///   ALPN is overridden to `h3` internally.
/// * `opts` — SNI, password, timeouts.
/// * `rng` — randomness for the auth padding.
pub async fn connect(
    server_addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    opts: &ConnectOptions,
    rng: &mut dyn Rng,
) -> Result<Hysteria2Connection> {
    let (client_config, cc_shared) = build_quic_config(&tls, opts)?;

    // --- Endpoint bound per server address family (doh_h3.rs pattern) ---
    let bind: SocketAddr = match server_addr.ip() {
        std::net::IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static bind addr"),
        std::net::IpAddr::V6(_) => "[::]:0".parse().expect("static bind addr"),
    };
    // Port hopping (A4.2): конструкция с fail-closed валидацией (порты
    // непусты, интервалы корректны); цикл хопа стартует ПОСЛЕ auth
    // (оффициальная семантика: `go hopLoop(conn)` после аутентификации).
    let hop_socket = match &opts.hop {
        Some(cfg) => Some(HopSocket::new(server_addr, cfg)?),
        None => None,
    };
    // Стек сокетов (контракт R2): quinn → [ObfsSocket] → [HopSocket] →
    // net. Быстрый путь без обёрток (Endpoint::client) сохранён —
    // проверенный путь срезов D/2a; обфускация делегирует сетевой
    // доступ нижележащей обёртке (A4.2 рефакторинг).
    let mut endpoint = match (&opts.obfs, hop_socket.as_ref()) {
        (ObfsConfig::None, None) => Endpoint::client(bind)
            .map_err(|e| Error::with_context(ErrorKind::Io, "quic endpoint", e.to_string()))?,
        // Обфускация без хопа: NetSocket → ObfsSocket (валидация PSK/
        // gecko-размеров — fail-closed внутри `ObfsSocket::new`).
        (obfs, None) => {
            let net: Arc<dyn WireSocket> = Arc::new(NetSocket::bind(bind).map_err(|e| {
                Error::with_context(ErrorKind::Io, "obfs socket bind", e.to_string())
            })?);
            let obfs_socket: Arc<dyn AsyncUdpSocket> = Arc::new(ObfsSocket::new(net, obfs)?);
            Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                obfs_socket,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| {
                Error::with_context(ErrorKind::Io, "quic endpoint (obfs)", e.to_string())
            })?
        }
        // Хоп без обфускации: HopSocket — сокет эндпоинта напрямую.
        (ObfsConfig::None, Some(hop)) => {
            let socket: Arc<dyn AsyncUdpSocket> = hop.clone();
            Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| Error::with_context(ErrorKind::Io, "quic endpoint (hop)", e.to_string()))?
        }
        // Обфускация + хоп (R2): обфускация преобразует байты пакета
        // пер-пакетно, хоп решает адресацию/сокет (поколения NetSocket);
        // при чтении хоп отдаёт пакеты из current/prev в обф.
        (obfs, Some(hop)) => {
            let inner: Arc<dyn WireSocket> = hop.clone();
            let obfs_socket: Arc<dyn AsyncUdpSocket> = Arc::new(ObfsSocket::new(inner, obfs)?);
            Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                obfs_socket,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| {
                Error::with_context(ErrorKind::Io, "quic endpoint (obfs+hop)", e.to_string())
            })?
        }
    };
    endpoint.set_default_client_config(client_config);

    finish_connection(endpoint, server_addr, opts, rng, cc_shared, hop_socket).await
}

/// Realm-вход QUIC-хвоста (фаза A4.3): победивший punch-сокет становится
/// сокетом QUIC-эндпоинта (контракт R2 без хопа: realm × port hopping
/// взаимоисключаются — гейт в [`crate::realm::connect_realm`]; здесь —
/// защитная проверка).
///
/// * `socket` — UDP-сокет, пробивший NAT (семейство совпадает с
///   `peer_addr` — гарантировано гонкой [`crate::realm::families`]).
/// * `peer_addr` — адрес пира (для QUIC-коннекта; SNI — из `opts`).
///
/// Обфускация (если задана) оборачивает сокет ПОВЕРХ (порядок R2:
/// quinn → обфускация → net); хоп невозможен (гейт выше).
///
/// # Errors
/// [`ErrorKind::InvalidConfig`] — хоп задан (защитная проверка);
/// ошибки QUIC/TLS/auth — как в [`connect`].
pub(crate) async fn establish_realm(
    socket: Arc<NetSocket>,
    peer_addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    opts: &ConnectOptions,
    rng: &mut dyn Rng,
) -> Result<Hysteria2Connection> {
    // Defense-in-depth: гейт взаимоисключения — в realm::connect_realm.
    if opts.hop.is_some() {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "realm and port hopping are mutually exclusive",
        ));
    }
    let (client_config, cc_shared) = build_quic_config(&tls, opts)?;
    // Стек (контракт R2, без хопа): quinn → [ObfsSocket] → победивший сокет.
    let abstract_socket: Arc<dyn AsyncUdpSocket> = match &opts.obfs {
        ObfsConfig::None => socket,
        obfs => {
            let net: Arc<dyn WireSocket> = socket;
            Arc::new(ObfsSocket::new(net, obfs)?)
        }
    };
    let mut endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        abstract_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| Error::with_context(ErrorKind::Io, "quic endpoint (realm)", e.to_string()))?;
    endpoint.set_default_client_config(client_config);
    finish_connection(endpoint, peer_addr, opts, rng, cc_shared, None).await
}

/// Auth exchange over HTTP/3 (reference `connect()` auth section). Returns
/// the parsed [`AuthInfo`], the h3 driver task (kept for connection
/// lifetime; aborted by [`Hysteria2Connection::close`]) and one retained
/// [`H3Sender`] clone (the last sender dropping would close the QUIC
/// connection — module docs, step 4).
async fn auth(
    conn: &quinn::Connection,
    opts: &ConnectOptions,
    rng: &mut dyn Rng,
) -> Result<(AuthInfo, tokio::task::JoinHandle<()>, H3Sender)> {
    let timeout = opts.handshake_timeout;

    let quic_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = tokio::time::timeout(timeout, h3::client::new(quic_conn))
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "h3 client timed out"))?
        .map_err(|e| Error::with_context(ErrorKind::Io, "h3 client", e.to_string()))?;
    // Retain one sender for the connection lifetime (h3 0.0.9 closes the
    // QUIC connection when the LAST SendRequest drops — see module docs).
    let retained_sender = send_request.clone();
    // Drive the h3 layer in the background (doh_h3.rs pattern). The driver
    // stays alive for the connection lifetime; raw streams/datagrams are
    // independent of it (quinn's own ConnectionDriver does the I/O).
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(move |cx| driver.poll_close(cx)).await;
    });

    // Auth padding: [256, 2048) charset bytes (reference authRequestPadding).
    // The charset is ASCII by construction; from_utf8 is a fail-closed guard.
    let padding = AUTH_PADDING.generate(rng)?;
    let padding_str = String::from_utf8(padding)
        .map_err(|_| Error::new(ErrorKind::InvalidFrame, "padding is not valid UTF-8"))?;

    let request = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", opts.password.as_str())
        .header("Hysteria-CC-RX", opts.client_rx.to_string())
        .header("Hysteria-Padding", padding_str.as_str())
        .body(())
        .map_err(|e| Error::with_context(ErrorKind::Io, "auth request build", e.to_string()))?;

    let mut stream = tokio::time::timeout(timeout, send_request.send_request(request))
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "h3 send_request timed out"))?
        .map_err(|e| Error::with_context(ErrorKind::Io, "h3 send_request", e.to_string()))?;
    // No body (reference: nil Body) → END_STREAM via finish().
    stream
        .finish()
        .await
        .map_err(|e| Error::with_context(ErrorKind::Io, "h3 finish", e.to_string()))?;

    let response = tokio::time::timeout(timeout, stream.recv_response())
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "h3 recv_response timed out"))?
        .map_err(|e| Error::with_context(ErrorKind::Io, "h3 recv_response", e.to_string()))?;

    let status = response.status().as_u16();
    if status != STATUS_AUTH_OK {
        // Reference: AuthError{StatusCode} + CloseWithError(protocolError).
        conn.close(CLOSE_CODE_PROTOCOL_ERROR, b"");
        driver_task.abort();
        return Err(Error::with_context(
            ErrorKind::AuthFailed,
            "auth rejected",
            format!("status {status}"),
        ));
    }

    // Parse response headers (reference AuthResponseFromHeader; the response
    // Hysteria-Padding is ignored — the reference client never reads it).
    let mut udp_enabled = false;
    let mut rx_auto = false;
    let mut rx = 0u64;
    for (name, value) in response.headers() {
        // Non-UTF8 header values are skipped (fail-safe: defaults stand).
        let Ok(v) = value.to_str() else { continue };
        match name.as_str() {
            "hysteria-udp" => udp_enabled = parse_bool_lenient(v),
            "hysteria-cc-rx" => {
                if v == "auto" {
                    rx_auto = true;
                } else {
                    // Reference ignores ParseUint errors → 0.
                    rx = v.parse::<u64>().unwrap_or(0);
                }
            }
            _ => {}
        }
    }

    Ok((
        AuthInfo {
            udp_enabled,
            rx_auto,
            rx,
        },
        driver_task,
        // The local `send_request` drops here (end of auth()) — the retained
        // clone keeps sender_count >= 1, so h3 does NOT tear the connection
        // down (verified: without it the connection dies immediately after
        // auth; the live bisect on 2026-12-24 pinned this exact mechanism).
        retained_sender,
    ))
}

/// Lenient bool parse mirroring `strconv.ParseBool` with the error ignored
/// (reference: parse failure → false). Accepts the canonical forms only.
fn parse_bool_lenient(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_lenient_matches_strconv_parsebool() {
        // strconv.ParseBool true-forms.
        for s in ["1", "t", "T", "true", "TRUE", "True"] {
            assert!(parse_bool_lenient(s), "{s:?} should parse true");
        }
        // False-forms and garbage → false (error ignored → default false).
        for s in [
            "0", "f", "F", "false", "FALSE", "False", "", "yes", "2", "tru",
        ] {
            assert!(!parse_bool_lenient(s), "{s:?} should parse false");
        }
    }

    #[test]
    fn options_default_timing() {
        let opts = ConnectOptions::new("sni.example", "secret");
        assert_eq!(opts.server_name, "sni.example");
        assert_eq!(opts.client_rx, 0);
        assert_eq!(opts.handshake_timeout, Duration::from_secs(10));
        assert_eq!(opts.dial_timeout, Duration::from_secs(10));
        assert_eq!(opts.keep_alive_interval, Duration::from_secs(10));
        // Obfs по умолчанию выключен.
        assert_eq!(opts.obfs, ObfsConfig::None);
        // CC по умолчанию: bbr, без лимитов, компенсация включена.
        assert_eq!(opts.cc, CcConfig::default());
        // Secret redaction: Debug never contains the password.
        let dbg = format!("{opts:?}");
        assert!(!dbg.contains("secret"), "password leaked into Debug: {dbg}");
        assert!(dbg.contains("sni.example"));
    }

    #[test]
    fn with_cc_builder() {
        let cc = CcConfig {
            cc_type: crate::cc::CcType::Reno,
            max_tx: 1_000_000,
            disable_loss_compensation: true,
            cwnd_packets: None,
        };
        let opts = ConnectOptions::new("sni.example", "secret").with_cc(cc);
        assert_eq!(opts.cc, cc);
        // Debug содержит не-секретные поля CC.
        let dbg = format!("{opts:?}");
        assert!(dbg.contains("max_tx"), "cc в Debug: {dbg}");
    }

    #[test]
    fn with_obfs_builder_and_debug_redaction() {
        // Builder устанавливает обфускацию.
        let opts = ConnectOptions::new("sni.example", "auth-secret").with_obfs(ObfsConfig::Gecko {
            password: "obfs-secret".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        });
        assert!(matches!(opts.obfs, ObfsConfig::Gecko { .. }));
        // Оба секрета редактируются.
        let dbg = format!("{opts:?}");
        assert!(!dbg.contains("auth-secret"), "auth password leaked: {dbg}");
        assert!(!dbg.contains("obfs-secret"), "obfs password leaked: {dbg}");
    }
}
