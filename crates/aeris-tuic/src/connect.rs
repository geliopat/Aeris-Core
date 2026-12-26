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
//! 2. QUIC handshake через quinn (дефолты + тюнинг
//!    [`ConnectOptions::tuning`], срез A5; QUIC keep-alive — ИНТЕРВАЛУ
//!    TUIC-heartbeat: паритет mihomo `KeepAlivePeriod` (tuic.go:213 —
//!    mihomo выставляет его всегда; нулевой heartbeat (кейс только
//!    крейта) → 10s фолбэк `QUIC_KEEP_ALIVE`).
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
use crate::config::{CongestionController, ConnectOptions, TransportTuning};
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

    // --- QUIC transport: дефолты + тюнинг (A5) + keep-alive. ---
    let mut transport = TransportConfig::default();
    // Keep-alive паритет mihomo (tuic.go:213 `KeepAlivePeriod =
    // HeartbeatInterval` — выставляется ВСЕГДА): ненулевой интервал
    // heartbeat → QUIC keep-alive = интервалу; ноль (отключён — кейс
    // только крейта; mihomo такой кейс не имеет: ≤0 → 10000) → 10s
    // фолбэк (историческое поведение крейта).
    transport.keep_alive_interval(Some(if opts.heartbeat_interval.is_zero() {
        QUIC_KEEP_ALIVE
    } else {
        opts.heartbeat_interval
    }));
    apply_tuning(&mut transport, &opts.tuning)?;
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

    // --- UDP-менеджер (режим + heartbeat + потолок датаграммы из опций) ---
    let udp = UdpSessionManager::spawn(
        conn.clone(),
        opts.udp_relay_mode,
        opts.heartbeat_interval,
        opts.tuning.max_datagram_frame_size,
    );

    Ok(TuicConnection {
        _endpoint: endpoint,
        conn,
        udp,
        dial_timeout: opts.dial_timeout,
    })
}

/// Применить тюнинг QUIC-транспорта (срез A5) к [`TransportConfig`].
///
/// `None`/`false` — NO-OP (дефолт quinn, историческое поведение
/// крейта). Окна/стримы — через `VarInt` (границы 2^62−1: выход за
/// границу — [`ErrorKind::InvalidConfig`], fail-closed; диспетчер
/// валидирует значения до вызова — защита в глубину).
fn apply_tuning(transport: &mut TransportConfig, tuning: &TransportTuning) -> Result<()> {
    if let Some(cc) = tuning.congestion_controller {
        let factory: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> = match cc {
            CongestionController::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
            CongestionController::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
            CongestionController::Bbr => {
                let mut bbr = quinn::congestion::BbrConfig::default();
                if let Some(window) = tuning.bbr_initial_window {
                    bbr.initial_window(window);
                }
                Arc::new(bbr)
            }
        };
        transport.congestion_controller_factory(factory);
    }
    if let Some(window) = tuning.stream_receive_window {
        transport.stream_receive_window(varint_or_err(window, "stream receive window")?);
    }
    if let Some(window) = tuning.connection_receive_window {
        transport.receive_window(varint_or_err(window, "connection receive window")?);
    }
    if let Some(streams) = tuning.max_concurrent_streams {
        // u32 → VarInt: конверсия безопасна (потолок 2^62−1).
        let limit = quinn::VarInt::from(streams);
        transport.max_concurrent_bidi_streams(limit);
        transport.max_concurrent_uni_streams(limit);
    }
    if tuning.disable_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    Ok(())
}

/// `u64` → [`quinn::VarInt`] с типизированной ошибкой крейта
/// (граница VarInt = 2^62−1).
fn varint_or_err(value: u64, field: &'static str) -> Result<quinn::VarInt> {
    quinn::VarInt::try_from(value).map_err(|_| Error::new(ErrorKind::InvalidConfig, field))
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

// ---- A5 / D-54: границы тюнинга транспорта ----

#[cfg(test)]
mod tests {
    use super::{apply_tuning, varint_or_err};
    use crate::ErrorKind;
    use crate::config::{CongestionController, TransportTuning};
    use quinn::TransportConfig;

    /// Граница QUIC VarInt = 2^62−1 (максимальное кодируемое значение).
    const VARINT_MAX: u64 = 4_611_686_018_427_387_903;

    /// [`varint_or_err`]: в границе (включая точную границу и 0) — OK;
    /// за границей — fail-closed `InvalidConfig` с именем поля (D-54:
    /// буквально каждая ветка, граница 0/MAX/MAX+1).
    #[test]
    fn varint_or_err_boundaries() {
        assert!(varint_or_err(0, "field").is_ok());
        assert!(varint_or_err(15_728_640, "field").is_ok());
        assert!(varint_or_err(VARINT_MAX, "field").is_ok());
        for bad in [VARINT_MAX + 1, i64::MAX as u64, u64::MAX] {
            let err = varint_or_err(bad, "field").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidConfig, "value={bad}");
            assert_eq!(err.detail(), "field");
        }
    }

    /// [`apply_tuning`]: дефолт — NO-OP; окна на границе VarInt приняты;
    /// за границей — fail-closed `InvalidConfig` с именем поля; все CC-
    /// ветли + u32::MAX стримов + MTU-выкл приняты (конверсия u32→VarInt
    /// безопасна по построению).
    #[test]
    fn apply_tuning_boundaries() {
        // Дефолт — NO-OP (не паникует, не меняет конфиг крэша).
        apply_tuning(&mut TransportConfig::default(), &TransportTuning::default())
            .expect("default noop");
        // Окна ровно на границе VarInt::MAX — приняты.
        let at_max = TransportTuning {
            stream_receive_window: Some(VARINT_MAX),
            connection_receive_window: Some(VARINT_MAX),
            ..TransportTuning::default()
        };
        apply_tuning(&mut TransportConfig::default(), &at_max).expect("VarInt::MAX ok");
        // За границей (+1) — fail-closed, имя поля в detail.
        let bad_stream = TransportTuning {
            stream_receive_window: Some(VARINT_MAX + 1),
            ..TransportTuning::default()
        };
        let err = apply_tuning(&mut TransportConfig::default(), &bad_stream).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "stream receive window");
        let bad_conn = TransportTuning {
            connection_receive_window: Some(u64::MAX),
            ..TransportTuning::default()
        };
        let err = apply_tuning(&mut TransportConfig::default(), &bad_conn).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "connection receive window");
        // Все CC-ветли (+ bbr-окно), u32::MAX стримов, MTU-выкл — приняты.
        for cc in [
            CongestionController::Cubic,
            CongestionController::NewReno,
            CongestionController::Bbr,
        ] {
            let tuning = TransportTuning {
                congestion_controller: Some(cc),
                bbr_initial_window: Some(32 * 1280),
                max_concurrent_streams: Some(u32::MAX),
                disable_mtu_discovery: true,
                ..TransportTuning::default()
            };
            apply_tuning(&mut TransportConfig::default(), &tuning).expect("cc branch ok");
        }
    }
}
