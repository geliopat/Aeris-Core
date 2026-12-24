//! TUIC v5 connection entry point: QUIC + TLS + Authenticate (SPEC
//! §Protocol Flow).
//!
//! Поток (кросс-валидирован по SPEC + mihomo `clientImpl.getQuicConn` +
//! wind клиент):
//!
//! 1. TLS: caller-provided [`rustls::ClientConfig`] (доверие/профиль —
//!    забота вызывающей стороны, прецедент aeris-hysteria2 / aeris-dns);
//!    ALPN — из [`ConnectOptions::alpn`] (дефолт `["h3"]`: фолбэк wind-
//!    клиента при пустом списке = h3; сервер wind по умолчанию ТРЕБУЕТ
//!    h3). QUIC фиксирует TLS 1.3 внутри quinn (иначе `try_from`
//!    fail-closed).
//! 2. QUIC handshake через quinn (дефолты; keep-alive QUIC включается
//!    только при отключённом TUIC-heartbeat — протокольный heartbeat
//!    сам держит соединение живым, SPEC §Heartbeat).
//! 3. Authenticate: отдельный uni-стрим, кадр `[0x05 0x00] UUID(16)
//!    TOKEN(32)`, затем FIN (семантика mihomo `sendAuthentication`:
//!    write → Close; SPEC: процедура параллельна другим командам, сервер
//!    «замораживает» задачи до auth). ОТВЕТА НА AUTH В ПРОТОКОЛЕ НЕТ —
//!    успех оптимистичен; при отказе сервер (implementation-defined,
//!    обычно закрывает соединение) — последующие операции сессии
//!    surfacing'ятся ошибками закрытия (стенд-проба подтверждает
//!    поведение).
//! 4. UDP-менеджер ([`UdpSessionManager`]) с выбранным режимом и
//!    heartbeat-таском.
//!
//! Сервер NEVER отвечает на `Connect` (SPEC §TCP relaying) — релей
//! начинается сразу после заголовка; отказ диала — закрытие стрима
//! (см. [`crate::tcp`]).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{ClientConfig, Endpoint, TransportConfig};

use crate::auth;
use crate::config::ConnectOptions;
use crate::errmap::{map_conn_error, map_write_error};
use crate::tcp::TcpSession;
use crate::udp::UdpSessionManager;
use crate::wire::{self, Address};
use crate::{Error, ErrorKind, Result};

/// QUIC keep-alive при отключённом TUIC-heartbeat (прецедент
/// aeris-hysteria2: дефолт клиента 10s).
const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(10);

/// Аутентифицированное TUIC-соединение: QUIC + отправленный auth-кадр.
///
/// Владеет [`quinn::Endpoint`] — эндпоинт ДОЛЖЕН жить дольше соединения:
/// драйвер эндпоинта обслуживает сокетную I/O всех соединений (тот же
/// контракт, что в aeris-hysteria2).
pub struct TuicConnection {
    /// QUIC-эндпоинт — держим первым полем (порядок drop: сначала
    /// `conn`, затем `endpoint` — DeclaredOrder не гарантирует;
    /// `endpoint` жив до конца структуры).
    _endpoint: Endpoint,
    conn: quinn::Connection,
    udp: Arc<UdpSessionManager>,
    dial_timeout: Duration,
}

impl TuicConnection {
    /// QUIC-соединение (диагностика/расширения).
    #[must_use]
    pub fn conn(&self) -> &quinn::Connection {
        &self.conn
    }

    /// UDP-менеджер сессий (режим — из [`ConnectOptions`]).
    #[must_use]
    pub fn udp(&self) -> &Arc<UdpSessionManager> {
        &self.udp
    }

    /// TCP-туннельная сессия: bi-стрим + `Connect`-кадр (адрес).
    ///
    /// SPEC: сервер не отвечает — сессия готова к релею сразу после
    /// записи заголовка. Отказ диала сервера — закрытие стрима до данных
    /// (явного кода ошибки у TUIC нет; см. [`crate::tcp`]).
    pub async fn dial_tcp(&self, addr: &Address) -> Result<TcpSession> {
        TcpSession::open(&self.conn, addr, self.dial_timeout).await
    }
}

impl std::fmt::Debug for TuicConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicConnection")
            .field("udp_sessions", &self.udp.session_count())
            .finish_non_exhaustive()
    }
}

impl Drop for TuicConnection {
    fn drop(&mut self) {
        // Мягкое закрытие QUIC-соединения (код 0); таски диспетчера/
        // heartbeat остановит дроп `udp` (менеджер).
        self.conn.close(0u32.into(), b"");
    }
}

/// Установить и аутентифицировать TUIC-соединение.
///
/// * `server_addr` — предразрешённый адрес сервера (DNS — забота
///   вызывающей стороны, прецедент aeris-hysteria2);
/// * `tls` — TLS-конфиг вызывающей стороны (доверие/профиль); ALPN
///   перекрывается из `opts.alpn` (если список непустой);
/// * `opts` — UUID, пароль, режимы, таймауты.
pub async fn connect(
    server_addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    opts: &ConnectOptions,
) -> Result<TuicConnection> {
    opts.validate()?;

    // --- TLS: ALPN из опций; остальное — решение вызывающей стороны ---
    let mut tls = (*tls).clone();
    if !opts.alpn.is_empty() {
        tls.alpn_protocols = opts.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    }
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| Error::with_context(ErrorKind::Io, "quic tls config", e.to_string()))?;

    // --- QUIC transport: дефолты + QUIC keep-alive только без TUIC-
    // heartbeat (протокольный heartbeat сам держит соединение). ---
    let mut transport = TransportConfig::default();
    if opts.heartbeat_interval.is_zero() {
        transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE));
    }
    let mut client_config = ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::new(transport));

    // --- Endpoint по семейству адреса сервера (прецедент hy2) ---
    let bind: SocketAddr = match server_addr.ip() {
        std::net::IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static bind addr"),
        std::net::IpAddr::V6(_) => "[::]:0".parse().expect("static bind addr"),
    };
    let mut endpoint = Endpoint::client(bind)
        .map_err(|e| Error::with_context(ErrorKind::Io, "quic endpoint", e.to_string()))?;
    endpoint.set_default_client_config(client_config);

    // --- QUIC handshake ---
    let connecting = endpoint
        .connect(server_addr, opts.server_name.as_str())
        .map_err(|e| Error::with_context(ErrorKind::Io, "quic connect setup", e.to_string()))?;
    let conn = tokio::time::timeout(opts.handshake_timeout, connecting)
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "quic handshake timed out"))?
        .map_err(map_conn_error)?;

    // --- Authenticate (uni-стрим; mihomo-семантика: write → FIN) ---
    send_auth(&conn, opts).await?;

    // --- UDP-менеджер (режим + heartbeat из опций) ---
    let udp = UdpSessionManager::spawn(conn.clone(), opts.udp_relay_mode, opts.heartbeat_interval);

    Ok(TuicConnection {
        _endpoint: endpoint,
        conn,
        udp,
        dial_timeout: opts.dial_timeout,
    })
}

/// Отправить `Authenticate`-кадр: uni-стрим + `[0x05 0x00] UUID TOKEN` +
/// FIN. Ошибки записи — fail-closed (соединение пригодно только
/// аутентифицированным; без auth сервер задачи не возобновляет).
async fn send_auth(conn: &quinn::Connection, opts: &ConnectOptions) -> Result<()> {
    let token = auth::export_token(conn, &opts.uuid, opts.password.as_bytes())?;
    let mut frame = Vec::with_capacity(2 + wire::AUTH_BODY_LEN);
    wire::encode_auth(&opts.uuid, &token, &mut frame)?;

    let mut send = conn.open_uni().await.map_err(map_conn_error)?;
    send.write_all(&frame).await.map_err(map_write_error)?;
    // FIN: сервер читает до EOF и валидирует токен (mihomo: stream.Close()).
    let _ = send.finish();
    Ok(())
}
