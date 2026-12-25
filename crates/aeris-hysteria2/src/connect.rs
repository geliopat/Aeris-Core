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

use quinn::{ClientConfig, Endpoint, TransportConfig, VarInt};

use crate::cc::{CcConfig, CcSelection, SharedCc, SwapCcFactory, select_cc};
use crate::errmap::map_conn_error;
use crate::obfs::{ObfsConfig, ObfsSocket};
use crate::padding::AUTH_PADDING;
use crate::tcp::TcpSession;
use crate::udp::UdpSessionManager;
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
}

impl std::fmt::Debug for Hysteria2Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Connection")
            .field("remote", &self.conn.remote_address())
            .field("auth", &self.info)
            .field("udp", &self.udp.is_some())
            .field("negotiated_tx", &self.negotiated_tx)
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
    }
}

impl Drop for Hysteria2Connection {
    fn drop(&mut self) {
        self.conn.close(CLOSE_CODE_OK, b"");
        self.h3_driver.abort();
    }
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
    // --- TLS: force ALPN h3; everything else is the caller's decision ---
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| Error::with_context(ErrorKind::Io, "quic tls config", e.to_string()))?;

    // --- QUIC transport: quinn defaults + keep-alive (reference client) ---
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(opts.keep_alive_interval));
    // CC: сменяемый контроллер. Референс меняет CC на живом соединении после
    // auth (`SetCongestionControl` — фича форка quic-go); quinn фиксирует
    // фабрику при dial → делегирующая обёртка + общий хэндл (см. `crate::cc`,
    // отклонения задокументированы в доке модуля).
    let cc_shared = SharedCc::new();
    transport.congestion_controller_factory(Arc::new(SwapCcFactory {
        shared: Arc::clone(&cc_shared),
        cc_type: opts.cc.cc_type,
    }));
    let mut client_config = ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::new(transport));

    // --- Endpoint bound per server address family (doh_h3.rs pattern) ---
    let bind: SocketAddr = match server_addr.ip() {
        std::net::IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static bind addr"),
        std::net::IpAddr::V6(_) => "[::]:0".parse().expect("static bind addr"),
    };
    let mut endpoint = match &opts.obfs {
        // J (D-54 б3): ошибка `Endpoint::client` недостижима в тестах — bind
        // эфемерного порта (`:0`) на исправной ОС не отклоняется; отказ был бы
        // только при исчерпании диапазона/правзах (ОС-гонка, не UT-сигнал).
        ObfsConfig::None => Endpoint::client(bind)
            .map_err(|e| Error::with_context(ErrorKind::Io, "quic endpoint", e.to_string()))?,
        // Обфускация: наша обёртка `AsyncUdpSocket` ниже quinn (см. модуль
        // `crate::obfs`). Сокет биндится по семейству адреса, как и путь без
        // обфускации: dual-stack не нужен — семейство определяет server_addr.
        // Валидация конфигурации (PSK/gecko-размеры) — fail-closed внутри
        // `ObfsSocket::new`.
        _ => {
            // J (D-54 б3): ветки ошибок бинда/nonblocking/дубликата/токio-
            // обёртки сокета недостижимы в тестах — на исправной ОС bind
            // эфемерного порта и WSADuplicateSocket не отклоняются.
            // Валидация конфигурации обфускации покрыта отдельно
            // (connect_obfs_invalid_psk_fails_before_dial).
            let socket = std::net::UdpSocket::bind(bind).map_err(|e| {
                Error::with_context(ErrorKind::Io, "obfs socket bind", e.to_string())
            })?;
            // tokio требует nonblocking до `from_std` (иначе ошибка);
            // опция наследуется duplicate-дескриптором.
            socket.set_nonblocking(true).map_err(|e| {
                Error::with_context(ErrorKind::Io, "obfs socket nonblocking", e.to_string())
            })?;
            // Duplicate того же эндпоинта (WSADuplicateSocketW): сырая
            // отправка минует реактор токio (контракт quinn: одно-попыточная
            // `try_send` с WouldBlock от ядра напрямую).
            let raw = socket.try_clone().map_err(|e| {
                Error::with_context(ErrorKind::Io, "obfs socket clone", e.to_string())
            })?;
            let io = tokio::net::UdpSocket::from_std(socket).map_err(|e| {
                Error::with_context(ErrorKind::Io, "obfs socket tokio", e.to_string())
            })?;
            let obfs_socket = Arc::new(ObfsSocket::new(io, raw, &opts.obfs)?);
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
    };
    endpoint.set_default_client_config(client_config);

    // --- QUIC handshake ---
    // J (D-54 б3): ветка ошибки `connect()` недостижима в тестах — дефолтный
    // клиентский конфиг установлен выше, семейство адреса сервера всегда
    // совпадает с биндом (см. match выше), endpoint не закрывается до dial.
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
        Some(UdpSessionManager::spawn(conn.clone()))
    } else {
        None
    };

    Ok(Hysteria2Connection {
        endpoint,
        conn,
        info,
        udp,
        h3_driver,
        h3_sender,
        dial_timeout: opts.dial_timeout,
        negotiated_tx,
    })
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
    // J (D-54 б3): `h3 client timed out` — защитная ветка: инициализация h3-
    // клиента локальна (без сетевых раунд-трипов), в тестах не воспроизводится.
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
    // J (D-54 б3): ветка ошибки `from_utf8` недостижима — charset ASCII по
    // построению (см. padding.rs); страж остаётся для future-изменений.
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

    // J (D-54 б3): ветка ОШИБКИ send_request (закрытие соединения во время
    // отправки запроса) недостижима детерминированно в loopback-харнессе:
    // сервер не может закрыть соединение, не получив запрос, а клиентский
    // send_request — быстрая локальная операция (закрытие дошло бы позже).
    // Ветка ТАЙМАУТ (выше) покрыта тестом.
    let mut stream = tokio::time::timeout(timeout, send_request.send_request(request))
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "h3 send_request timed out"))?
        .map_err(|e| Error::with_context(ErrorKind::Io, "h3 send_request", e.to_string()))?;
    // No body (reference: nil Body) → END_STREAM via finish().
    // J (D-54 б3): ветка ОШИБКИ finish (закрытие во время отправки END_STREAM)
    // — та же гонка, что и у send_request: недостижимо детерминированно.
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
    use crate::test_harness::{self, FailRng, LcgRng};
    use hyper::header::HeaderValue;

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

    // -----------------------------------------------------------------------
    // D-54 б3: auth()/connect() поверх локальной QUIC-пары + h3-сервера.
    // Всё на loopback без внешней сети; таймауты щедрые (медленный CI),
    // отказные ветки — детерминированные (blackhole/лимит стримов/мусор).
    // -----------------------------------------------------------------------

    /// Что тестовый h3-сервер наблюдал в auth-запросе.
    #[derive(Debug, Clone)]
    struct ObservedRequest {
        method: String,
        uri: String,
        auth: Option<String>,
        cc_rx: Option<String>,
        padding: Option<String>,
    }

    fn header_str(req: &hyper::Request<()>, name: &str) -> Option<String> {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    /// auth() → ошибка (Ok-тип содержит H3Sender без `Debug` — `unwrap_err`
    /// не подходит).
    async fn auth_err(conn: &quinn::Connection, opts: &ConnectOptions, rng: &mut dyn Rng) -> Error {
        match auth(conn, opts, rng).await {
            Ok(_) => panic!("ожидалась ошибка auth"),
            Err(e) => e,
        }
    }

    /// h3-сервер поверх quinn-соединения: отвечает на ПЕРВЫЙ запрос c
    /// указанными `status` и `headers`. Возвращает наблюдённый запрос;
    /// `None` — соединение закрылось до запроса.
    fn spawn_auth_server(
        server: quinn::Connection,
        status: u16,
        headers: Vec<(&'static str, HeaderValue)>,
    ) -> tokio::task::JoinHandle<Option<ObservedRequest>> {
        tokio::spawn(async move {
            // Buf-параметр аннотирован явно (адаптер h3-quinn фиксирует Bytes).
            let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(server))
                    .await
                    .expect("h3 server connection");
            let resolver = match tokio::time::timeout(Duration::from_secs(20), h3_conn.accept())
                .await
                .expect("h3 accept timeout")
            {
                Ok(Some(r)) => r,
                Ok(None) | Err(_) => return None,
            };
            let (req, mut stream) =
                match tokio::time::timeout(Duration::from_secs(20), resolver.resolve_request())
                    .await
                    .expect("resolve_request timeout")
                {
                    Ok(pair) => pair,
                    Err(_) => return None,
                };
            let observed = ObservedRequest {
                method: req.method().to_string(),
                uri: req.uri().to_string(),
                auth: header_str(&req, "hysteria-auth"),
                cc_rx: header_str(&req, "hysteria-cc-rx"),
                padding: header_str(&req, "hysteria-padding"),
            };
            let mut builder = hyper::Response::builder().status(status);
            for (name, value) in headers {
                builder = builder.header(name, value);
            }
            stream
                .send_response(builder.body(()).expect("response build"))
                .await
                .expect("send_response");
            // `finish` может состязаться с закрытием клиента (ветка 503) —
            // не ассертим.
            let _ = stream.finish().await;
            // h3_conn держим живым ДО закрытия соединения: его Drop закрывает
            // QUIC-соединение (h3 0.0.9), и если это случится раньше, чем
            // клиент дочитает ответ, ответ теряется (клиент получит
            // ApplicationClose: H3_NO_ERROR вместо статус/заголовков).
            // accept() блокируется до закрытия соединения (None/Err) —
            // событийно, без снов.
            while matches!(
                tokio::time::timeout(Duration::from_secs(20), h3_conn.accept()).await,
                Ok(Ok(Some(_)))
            ) {}
            Some(observed)
        })
    }

    #[tokio::test]
    async fn auth_success_parses_headers_and_retains_sender() {
        let pair = test_harness::quinn_pair().await;
        // Поля харнесса держат endpoint'ы живыми — проверяем, что они
        // действительно биндятся (иначе поля были бы мёртвым кодом).
        assert!(pair.client_ep.local_addr().is_ok());
        assert!(pair.server_ep.local_addr().is_ok());
        let server = spawn_auth_server(
            pair.server,
            233,
            vec![
                ("hysteria-udp", HeaderValue::from_static("true")),
                ("hysteria-cc-rx", HeaderValue::from_static("auto")),
            ],
        );
        let opts = ConnectOptions::new("localhost", "auth-pw");
        let mut rng = LcgRng(101);
        let (info, driver, sender) =
            tokio::time::timeout(Duration::from_secs(20), auth(&pair.client, &opts, &mut rng))
                .await
                .expect("auth timeout")
                .expect("auth ok");
        assert_eq!(
            info,
            AuthInfo {
                udp_enabled: true,
                rx_auto: true,
                rx: 0
            }
        );

        // Retained sender держит соединение живым; дроп ПОСЛЕДНЕГО sender'а
        // закрывает QUIC-соединение (h3 0.0.9, доки модуля шаг 4).
        // Дропим ДО ожидания серверного таска: его keep-alive-цикл
        // завершается вместе с закрытием соединения (иначе взаимное
        // ожидание: сервер ждёт закрытия соединения, тест — завершения
        // серверного таска).
        drop(sender);
        assert!(
            test_harness::wait_until(Duration::from_secs(10), || {
                pair.client.close_reason().is_some()
            })
            .await,
            "соединение не закрылось после дропа последнего sender'а"
        );

        // Запрос дошёл со всеми заголовками (серверный таск завершился
        // вместе с закрытием соединения).
        let observed = tokio::time::timeout(Duration::from_secs(20), server)
            .await
            .expect("server timeout")
            .expect("паника сервера")
            .expect("запрос дошёл");
        assert_eq!(observed.method, "POST");
        assert!(observed.uri.contains("auth"), "{}", observed.uri);
        assert_eq!(observed.auth.as_deref(), Some("auth-pw"));
        assert_eq!(
            observed.cc_rx.as_deref(),
            Some("0"),
            "client_rx=0 → заголовок '0'"
        );
        // Паддинг [256, 2048) байт charset — непустой и валидный UTF-8
        // (заголовок h3).
        let pad = observed.padding.expect("заголовок hysteria-padding");
        assert!(
            (256..2048).contains(&pad.len()),
            "длина паддинга {}: {}",
            pad.len(),
            pad
        );
        driver.abort();
    }

    #[tokio::test]
    async fn auth_status_503_rejected_with_protocol_error_close() {
        let pair = test_harness::quinn_pair().await;
        let server = spawn_auth_server(pair.server, 503, vec![]);
        let opts = ConnectOptions::new("localhost", "pw");
        let mut rng = LcgRng(102);
        let err = auth_err(&pair.client, &opts, &mut rng).await;
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.detail(), "auth rejected");
        assert_eq!(err.context(), Some("status 503"));
        // Референсный протокол: CloseWithError(protocolError = 0x101) —
        // локальное закрытие с кодом протокольной ошибки.
        assert!(matches!(
            pair.client.close_reason(),
            Some(quinn::ConnectionError::LocallyClosed)
        ));
        // Сервер получил запрос до отказа.
        let observed = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("сервер завис")
            .expect("паника сервера")
            .expect("запрос дошёл");
        assert_eq!(observed.auth.as_deref(), Some("pw"));
    }

    #[tokio::test]
    async fn auth_lenient_header_parsing() {
        // udp="да-нет" (не каноничная форма ParseBool) → false;
        // cc-rx="12345" → 12345; не-UTF8 значение заголовка → пропуск
        // (fail-safe: дефолты сохраняются, без паники).
        let pair = test_harness::quinn_pair().await;
        let server = spawn_auth_server(
            pair.server,
            233,
            vec![
                // Не-каноничная форма ParseBool. Байты ≥ 0x80 допустимы для
                // значения заголовка как "opaque" (http::HeaderValue::
                // from_bytes), но NOT для from_static (чистый ASCII) — и
                // доходят по QPACK без изменений (h3 декодирует через
                // from_bytes). На клиенте to_str() УСПЕШЕН (валидный UTF-8)
                // → parse_bool_lenient("да-нет") = false.
                (
                    "hysteria-udp",
                    HeaderValue::from_bytes("да-нет".as_bytes()).expect("opaque-байты валидны"),
                ),
                ("hysteria-cc-rx", HeaderValue::from_static("12345")),
                (
                    "x-opaque",
                    HeaderValue::from_bytes(&[0x80, 0xff, 0x81]).expect("opaque-байты валидны"),
                ),
            ],
        );
        let opts = ConnectOptions::new("localhost", "pw");
        let mut rng = LcgRng(103);
        let (info, driver, sender) = auth(&pair.client, &opts, &mut rng).await.expect("auth ok");
        assert_eq!(
            info,
            AuthInfo {
                udp_enabled: false,
                rx_auto: false,
                rx: 12345,
            }
        );
        drop(sender);
        driver.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn auth_cc_rx_garbage_falls_back_to_zero() {
        // Референс игнорирует ошибку ParseUint → rx=0, rx_auto=false.
        let pair = test_harness::quinn_pair().await;
        let server = spawn_auth_server(
            pair.server,
            233,
            vec![("hysteria-cc-rx", HeaderValue::from_static("not-a-number"))],
        );
        let opts = ConnectOptions::new("localhost", "pw");
        let mut rng = LcgRng(104);
        let (info, driver, sender) = auth(&pair.client, &opts, &mut rng).await.expect("auth ok");
        assert_eq!(
            info,
            AuthInfo {
                udp_enabled: false,
                rx_auto: false,
                rx: 0,
            }
        );
        drop(sender);
        driver.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn auth_fail_rng_before_request() {
        // Сбойный Rng → CsprngFailure на генерации паддинга — ДО отправки
        // запроса (сервер не нужен).
        let pair = test_harness::quinn_pair().await;
        let opts = ConnectOptions::new("localhost", "pw");
        let mut rng = FailRng;
        let err = auth_err(&pair.client, &opts, &mut rng).await;
        assert_eq!(err.kind(), ErrorKind::CsprngFailure);
    }

    #[tokio::test]
    async fn auth_invalid_password_header_build_error() {
        // Пароль с CR/LF — невалидное значение заголовка → ошибка билдера
        // hyper ("auth request build") — fail-closed ДО отправки.
        let pair = test_harness::quinn_pair().await;
        let opts = ConnectOptions::new("localhost", "bad\r\nvalue");
        let mut rng = LcgRng(105);
        let err = auth_err(&pair.client, &opts, &mut rng).await;
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "auth request build");
        // Секрет не просачивается в ошибку/контекст (AGENTS §2).
        assert!(!err.to_string().contains("bad"), "пароль в ошибке: {err}");
    }

    #[tokio::test]
    async fn auth_recv_response_timeout() {
        // Сервер принимает запрос, но НЕ отвечает → таймаут recv_response.
        let pair = test_harness::quinn_pair().await;
        let server = tokio::spawn(async move {
            let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(pair.server))
                    .await
                    .expect("h3 server");
            if let Ok(Some(resolver)) = h3_conn.accept().await
                && let Ok((_req, _stream)) = resolver.resolve_request().await
            {
                // Держим стрим открытым без ответа до конца теста.
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let mut opts = ConnectOptions::new("localhost", "pw");
        opts.handshake_timeout = Duration::from_millis(700);
        let mut rng = LcgRng(106);
        let err = auth_err(&pair.client, &opts, &mut rng).await;
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "h3 recv_response timed out");
        server.abort();
    }

    #[tokio::test]
    async fn auth_send_request_stream_limit_timeout() {
        // Сервер анонсирует лимит bidi-стримов = 0 → клиент не может открыть
        // НИ ОДНОГО стрима: open_bi паркуется (квота пира исчерпана) →
        // send_request виснет → таймаут (детерминированно).
        // ВАЖНО: quinn анонсирует `max_concurrent_*_streams` ПИРУ (транспорт-
        // параметр `initial_max_streams_*`), т.е. значение ограничивает
        // стримы, ОТКРЫВАЕМЫЕ пиром — лимит ставим на СЕРВЕРЕ; лимит на
        // клиентском транспорте заблокировал бы лишь стримы ОТ сервера.
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
        let pair =
            test_harness::quinn_pair_with_both(quinn::TransportConfig::default(), server_transport)
                .await;
        let mut opts = ConnectOptions::new("localhost", "pw");
        opts.handshake_timeout = Duration::from_millis(700);
        let mut rng = LcgRng(107);
        let err = auth_err(&pair.client, &opts, &mut rng).await;
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "h3 send_request timed out");
    }

    // --- connect(): полный успех и отказные ветки --------------------------

    /// Читает TCP dial-запрос (кадр 0x401 + адрес + паддинг) из стрима.
    async fn read_dial_request(recv: &mut quinn::RecvStream) -> crate::Result<String> {
        use crate::{Error, ErrorKind, frame, varint};
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            if buf.len() >= 2 {
                let (_, fw) = varint::parse(&buf)?; // (значение, ширина)
                match frame::decode_tcp_request(&buf[fw..]) {
                    Ok((addr, _)) => return Ok(addr),
                    Err(e) if e.kind() == ErrorKind::Truncated => {} // нужно больше
                    Err(e) => return Err(e),
                }
            }
            match recv.read(&mut chunk).await {
                Ok(Some(0)) | Ok(None) => {
                    return Err(Error::new(ErrorKind::Truncated, "stream ended mid-request"));
                }
                Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(crate::errmap::map_read_error(e)),
            }
        }
    }

    /// Серверный endpoint на loopback + accept-таск: QUIC → h3 auth → ответ
    /// `status`+`headers`; затем (если `serve_tcp`) сырые TCP-стримы —
    /// запрос dial'а → успех → ожидание EOF. h3 и сырые стримы сосуществуют
    /// на одном соединении (поведение референсного сервера); h3_conn жив до
    /// конца таска (его Drop закрыл бы соединение — h3 0.0.9).
    fn spawn_connect_server(
        alpn: &[Vec<u8>],
        status: u16,
        headers: Vec<(&'static str, &'static str)>,
        serve_tcp: bool,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let server_tls = test_harness::rustls_server_config(alpn);
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
                .expect("server crypto config"),
        ));
        let server_ep = quinn::Endpoint::server(
            server_config,
            "127.0.0.1:0".parse::<SocketAddr>().expect("static addr"),
        )
        .expect("server endpoint bind");
        let addr = server_ep.local_addr().expect("server local addr");
        let accept_handle = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(20), server_ep.accept())
                .await
                .expect("accept timeout")
                .expect("accept");
            let server_conn = tokio::time::timeout(Duration::from_secs(20), incoming)
                .await
                .expect("server handshake timeout")
                .expect("server handshake");
            let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(server_conn.clone()))
                    .await
                    .expect("h3 server");
            if let Ok(Some(resolver)) = h3_conn.accept().await
                && let Ok((_req, mut stream)) = resolver.resolve_request().await
            {
                let mut builder = hyper::Response::builder().status(status);
                for (name, value) in headers {
                    builder = builder.header(name, value);
                }
                let _ = stream
                    .send_response(builder.body(()).expect("response build"))
                    .await;
                let _ = stream.finish().await;
            }
            if serve_tcp {
                // Сырые TCP-стримы: запрос dial'а → успех → ждём EOF от
                // клиента (session.close()). Стримы встанут в очередь quinn,
                // пока acceptor занят h3 — потерь нет.
                // accept_bi() → (SendStream, RecvStream).
                while let Ok((mut send, mut recv)) = server_conn.accept_bi().await {
                    if read_dial_request(&mut recv).await.is_ok() {
                        let ok = crate::frame::encode_tcp_response(true, "", b"").unwrap();
                        let _ = send.write_all(&ok).await;
                    }
                    let mut buf = [0u8; 64];
                    let _ = recv.read(&mut buf).await; // EOF или ошибка — всё равно
                    let _ = send.finish();
                }
            } else {
                // Без сырых стримов таск иначе закончится сразу после ответа
                // и дроп h3_conn закроет соединение ДО чтения клиентом
                // (ApplicationClose: H3_NO_ERROR). Держим h3_conn до закрытия
                // соединения (см. spawn_auth_server).
                while matches!(
                    tokio::time::timeout(Duration::from_secs(20), h3_conn.accept()).await,
                    Ok(Ok(Some(_)))
                ) {}
            }
            // h3_conn дропается здесь — вместе с уже закрытым соединением.
        });
        (addr, accept_handle)
    }

    #[tokio::test]
    async fn connect_full_success_tcp_tunnel_and_udp() {
        let (server_addr, acceptor) = spawn_connect_server(
            &[b"h3".to_vec()],
            233,
            vec![("hysteria-udp", "true"), ("hysteria-cc-rx", "auto")],
            true, // обслуживать сырые TCP-стримы
        );
        let tls = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        let mut opts = ConnectOptions::new("localhost", "auth-pw");
        opts.handshake_timeout = Duration::from_secs(20);
        let mut rng = LcgRng(108);
        let conn = tokio::time::timeout(
            Duration::from_secs(25),
            connect(server_addr, tls, &opts, &mut rng),
        )
        .await
        .expect("connect timeout")
        .expect("connect ok");

        // Auth + выбор CC (rx_auto → KeepConfigured → 0).
        assert_eq!(
            conn.auth_info(),
            AuthInfo {
                udp_enabled: true,
                rx_auto: true,
                rx: 0
            }
        );
        assert_eq!(conn.negotiated_tx(), 0);
        // UDP включён сервером → менеджер доступен.
        assert!(conn.udp().is_ok());
        // Датаграммы поддерживаются (loopback).
        assert!(conn.max_datagram_size().is_some());
        assert_eq!(conn.conn().remote_address(), server_addr);
        // Endpoint жив (удерживает драйвер I/O).
        assert!(conn.endpoint().local_addr().is_ok());
        // Debug: пароль не просачивается.
        let dbg = format!("{conn:?}");
        assert!(!dbg.contains("auth-pw"), "секрет в Debug: {dbg}");

        // TCP-туннель через dial_tcp: сырой стрим на том же соединении,
        // что и h3-auth.
        let mut session = conn
            .dial_tcp("127.0.0.1:9", &mut rng)
            .await
            .expect("dial_tcp");
        session.close();

        // close() идемпотентен; Drop закрывает повторно.
        conn.close();
        conn.close();
        drop(conn);
        // Acceptor завершается после закрытия соединения.
        tokio::time::timeout(Duration::from_secs(10), acceptor)
            .await
            .expect("acceptor завис")
            .expect("паника acceptor'а");
    }

    #[tokio::test]
    async fn connect_brutal_cc_and_udp_disabled() {
        // Сервер: cc-rx=500000 (не auto), UDP выключен; клиент max_tx=
        // 1_000_000 → actualTx = min(500000, 1000000) = 500000 → brutal.
        let (server_addr, acceptor) = spawn_connect_server(
            &[b"h3".to_vec()],
            233,
            vec![("hysteria-cc-rx", "500000")],
            false,
        );
        let tls = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        let mut opts = ConnectOptions::new("localhost", "pw").with_cc(CcConfig {
            cc_type: crate::cc::CcType::Bbr,
            max_tx: 1_000_000,
            disable_loss_compensation: false,
        });
        opts.handshake_timeout = Duration::from_secs(20);
        let mut rng = LcgRng(109);
        let conn = connect(server_addr, tls, &opts, &mut rng)
            .await
            .expect("connect ok");
        assert_eq!(
            conn.auth_info(),
            AuthInfo {
                udp_enabled: false,
                rx_auto: false,
                rx: 500_000,
            }
        );
        // Brutal выбран: negotiated_tx = actualTx.
        assert_eq!(conn.negotiated_tx(), 500_000);
        // UDP выключен → Unsupported.
        let err = conn.udp().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert_eq!(err.detail(), "udp not enabled by server");
        conn.close();
        drop(conn);
        tokio::time::timeout(Duration::from_secs(10), acceptor)
            .await
            .expect("acceptor завис")
            .expect("паника acceptor'а");
    }

    #[tokio::test]
    async fn connect_handshake_timeout_blackhole() {
        // Blackhole UDP: пакеты исчезают → таймаут хендшейка (детерминировано).
        let addr = test_harness::blackhole_udp_addr();
        let tls = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        let mut opts = ConnectOptions::new("localhost", "pw");
        opts.handshake_timeout = Duration::from_millis(600);
        let mut rng = LcgRng(110);
        let err = connect(addr, tls, &opts, &mut rng).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "quic handshake timed out");
    }

    #[tokio::test]
    async fn connect_v6_bind_arm_times_out() {
        // V6-адрес сервера → ветка бинда "[::]:0"; blackhole V6 → таймаут.
        // Предположение: IPv6-loopback ([::1]) существует (стандарт Win11).
        let socket =
            std::net::UdpSocket::bind("[::1]:0".parse::<SocketAddr>().expect("static addr"))
                .expect("v6 blackhole bind");
        let addr = socket.local_addr().expect("v6 addr");
        std::mem::forget(socket); // порт остаётся зарезервированным
        let tls = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        let mut opts = ConnectOptions::new("localhost", "pw");
        opts.handshake_timeout = Duration::from_millis(600);
        let mut rng = LcgRng(111);
        let err = connect(addr, tls, &opts, &mut rng).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "quic handshake timed out");
    }

    #[tokio::test]
    async fn connect_obfs_invalid_psk_fails_before_dial() {
        // Обфускация с коротким PSK (< 4 байт) → InvalidConfig ДО dial
        // (детерминировано: без ожидания таймаута). Покрывает бинд сокета +
        // nonblocking + дубликат + валидацию конфигурации обфускации.
        let addr = test_harness::blackhole_udp_addr(); // недостижим — ошибка раньше
        let tls = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        let opts = ConnectOptions::new("localhost", "pw").with_obfs(ObfsConfig::Salamander {
            password: "ab".into(),
        });
        let mut rng = LcgRng(112);
        let err = connect(addr, tls, &opts, &mut rng).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(
            err.detail(),
            "obfs: salamander password must be at least 4 bytes"
        );
    }

    #[tokio::test]
    async fn connect_alpn_mismatch_handshake_fails() {
        // Сервер предлагает другой ALPN → TLS-alert (no_application_protocol)
        // → хендшейк падает → map_conn_error (не таймаут).
        let server_tls = test_harness::rustls_server_config(&[b"h3-nope".to_vec()]);
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("crypto config"),
        ));
        let server_ep = quinn::Endpoint::server(
            server_config,
            "127.0.0.1:0".parse::<SocketAddr>().expect("static addr"),
        )
        .expect("bind");
        let server_addr = server_ep.local_addr().expect("server addr");
        // Accept-таск: хендшейк падает на стороне клиента; accept завершится
        // ошибкой (игнорируем).
        let acceptor = tokio::spawn(async move {
            let _ = server_ep.accept().await;
        });
        let tls = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        let mut opts = ConnectOptions::new("localhost", "pw");
        opts.handshake_timeout = Duration::from_secs(20);
        let mut rng = LcgRng(113);
        let err = connect(server_addr, tls, &opts, &mut rng)
            .await
            .unwrap_err();
        // TLS-alert → quinn закрывает соединение → маппер.
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "connection closed by peer");
        let _ = tokio::time::timeout(Duration::from_secs(5), acceptor).await;
    }

    /// connect.rs (ветка ошибки `QuicClientConfig::try_from`): провайдер без
    /// TLS13_AES_128_GCM_SHA256 (стартовый набор QUIC) →
    /// `NoInitialCipherSuite` → «quic tls config». Детерминированно:
    /// отказ происходит ДО бинда/эндпойнта/dial — сеть не нужна.
    #[tokio::test]
    async fn connect_tls_provider_without_initial_cipher_suite_fails() {
        let base = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        // `crypto_provider()` → &Arc<CryptoProvider>: двойной deref +
        // clone = владеющая копия структуры провайдера (не указателя Arc).
        let mut provider: rustls::crypto::CryptoProvider = (**base.crypto_provider()).clone();
        provider
            .cipher_suites
            .retain(|cs| cs.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        assert!(
            !provider.cipher_suites.is_empty(),
            "aws_lc_rs оставляет прочие наборы"
        );
        let (certs, _) = test_harness::test_cert_key();
        let mut roots = rustls::RootCertStore::empty();
        for c in certs {
            roots.add(c).expect("trust anchor");
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("provider supports safe defaults")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let addr = "127.0.0.1:9".parse::<SocketAddr>().expect("static addr");
        let mut rng = LcgRng(114);
        let err = connect(
            addr,
            Arc::new(tls),
            &ConnectOptions::new("localhost", "pw"),
            &mut rng,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "quic tls config");
    }

    /// connect.rs (ветка обфускации целиком): валидный PSK → бинд сокета →
    /// nonblocking → дубликат → `ObfsSocket::new` → абстрактный эндпойнт →
    /// dial в чёрную дыру → «quic handshake timed out».
    #[tokio::test]
    async fn connect_obfs_blackhole_handshake_times_out() {
        let addr = test_harness::blackhole_udp_addr();
        let tls = test_harness::rustls_client_config(&[b"h3".to_vec()]);
        let mut opts = ConnectOptions::new("localhost", "pw").with_obfs(ObfsConfig::Salamander {
            password: "obfs-blackhole-pw".into(),
        });
        opts.handshake_timeout = Duration::from_millis(700);
        let mut rng = LcgRng(115);
        let err = connect(addr, tls, &opts, &mut rng).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "quic handshake timed out");
    }

    /// connect.rs (ветка ОШИБКИ `recv_response`): сервер после получения
    /// запроса дропает h3-соединение (без ответа) → QUIC-соединение
    /// закрывается → recv_response → Err («h3 recv_response», не таймаут).
    /// Порядок детерминирован: сервер читает стрим до END_STREAM
    /// (`recv_data` → `None`) — к этому моменту `finish()` клиента уже
    /// выполнен, поэтому отказ приходится именно на recv_response.
    #[tokio::test]
    async fn auth_recv_response_maps_connection_close_error() {
        let pair = test_harness::quinn_pair().await;
        let server = tokio::spawn(async move {
            let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(pair.server))
                    .await
                    .expect("h3 server");
            if let Ok(Some(resolver)) = h3_conn.accept().await
                && let Ok((_req, mut stream)) = resolver.resolve_request().await
            {
                // Читаем запрос до конца (None = получен END_STREAM).
                while let Ok(Some(_)) = stream.recv_data().await {}
                // Дроп h3-соединения закрывает QUIC-соединение без ответа.
                drop(h3_conn);
            }
        });
        let mut opts = ConnectOptions::new("localhost", "pw");
        opts.handshake_timeout = Duration::from_secs(10);
        let mut rng = LcgRng(116);
        let err = auth_err(&pair.client, &opts, &mut rng).await;
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "h3 recv_response");
        // Секрет не просачивается в ошибку/контекст (AGENTS §2).
        assert!(!err.to_string().contains("pw"), "пароль в ошибке: {err}");
        server.abort();
    }

    /// connect.rs (ветка `_ => {}` в match заголовков ответа): лишний
    /// валидный UTF-8 заголовок игнорируется (дефолты сохраняются).
    /// Отличается от x-opaque-теста: там не-UTF8 значение отсекается
    /// `to_str` (ветка `continue`) и до match дело не доходит.
    #[tokio::test]
    async fn auth_ignores_unknown_utf8_header() {
        let pair = test_harness::quinn_pair().await;
        let server = spawn_auth_server(
            pair.server,
            233,
            vec![
                ("hysteria-udp", HeaderValue::from_static("1")),
                ("hysteria-cc-rx", HeaderValue::from_static("500")),
                // Лишний неизвестный заголовок (валидный UTF-8) → `_ => {}`.
                ("x-extra-unknown", HeaderValue::from_static("ignored")),
            ],
        );
        let opts = ConnectOptions::new("localhost", "auth-pw");
        let mut rng = LcgRng(117);
        let (info, driver, sender) =
            tokio::time::timeout(Duration::from_secs(20), auth(&pair.client, &opts, &mut rng))
                .await
                .expect("auth timeout")
                .expect("auth ok");
        // Известные заголовки разобраны; неизвестный проигнорирован.
        assert_eq!(
            info,
            AuthInfo {
                udp_enabled: true,
                rx_auto: false,
                rx: 500
            }
        );
        // Завершение по установленному механизму: дроп последнего
        // sender'а закрывает соединение, серверный таск добивается.
        drop(sender);
        assert!(
            test_harness::wait_until(Duration::from_secs(10), || {
                pair.client.close_reason().is_some()
            })
            .await,
            "соединение не закрылось после дропа последнего sender'а"
        );
        let _ = tokio::time::timeout(Duration::from_secs(20), server)
            .await
            .expect("server timeout");
        driver.abort();
    }
}
