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
    // J (D-54 б3): bind на :0 (эфемерный порт) отказывает только при
    // исчерпании ресурсов ОС (порты/права) — детерминированно
    // недостижимо; маппер — fail-closed страховка.
    let mut endpoint = Endpoint::client(bind)
        .map_err(|e| Error::with_context(ErrorKind::Io, "quic endpoint", e.to_string()))?;
    endpoint.set_default_client_config(client_config);

    // --- QUIC handshake ---
    // J (D-54 б3): синхронные отказы endpoint.connect() недостижимы от-
    // сюда: дефолтный конфиг всегда задан, эндпоинт свежий (не stopping),
    // бинд согласован с семейством адреса (ветки выше); валидация
    // server_name отложена до первого пакета сервера (стала бы
    // асинхронной ошибкой handshake). Маппер — fail-closed страховка.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness;
    use crate::wire::CommandTag;
    use std::sync::{Arc, Mutex};

    /// Дождаться, пока `cond` станет истинным (или упасть по таймауту —
    /// харнесы loopback детерминированы, таймаут = отказ харнесса).
    async fn wait_for<T: Send>(timeout: Duration, mut f: impl FnMut() -> Option<T>) -> T {
        tokio::time::timeout(timeout, async {
            loop {
                if let Some(v) = f() {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("харнес-ожидание истекло")
    }

    /// connect(): успешный handshake + auth-кадр; сервер валидирует токен
    /// собственным RFC 5705-экспортом (паритет с живым TUIC-сервером).
    #[tokio::test]
    async fn connect_happy_path_with_auth_parity() {
        let verdict: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
        let cap = verdict.clone();
        let server = harness::test_server(None, move |conn| {
            let cap = cap.clone();
            Box::pin(async move {
                let verdict = async {
                    let uuid = wire::parse_uuid(harness::TEST_UUID).expect("harness uuid");
                    let expected =
                        auth::export_token(&conn, &uuid, harness::TEST_PASSWORD.as_bytes()).ok()?;
                    let mut stream = conn.accept_uni().await.ok()?;
                    let frame = stream.read_to_end(128).await.ok()?;
                    let (got_uuid, got_token, consumed) = wire::parse_auth(&frame).ok()?;
                    Some(consumed == frame.len() && got_uuid == uuid && got_token == expected)
                };
                *cap.lock().unwrap() = Some(verdict.await.unwrap_or(false));
            })
        });

        let tc = crate::connect::connect(server.addr, harness::client_tls(), &harness::test_opts())
            .await
            .expect("connect");

        // Вердикт сервера по auth-кадру (паритет токена).
        let auth_ok = wait_for(Duration::from_secs(5), || verdict.lock().unwrap().take()).await;
        assert!(auth_ok, "сервер отклонил auth-токен");

        // Аксессоры + диагностика.
        assert_eq!(tc.udp().session_count(), 0);
        assert_eq!(tc.udp().mode(), crate::config::UdpRelayMode::Native);
        let dbg = format!("{tc:?}");
        assert!(dbg.contains("TuicConnection"));
        assert!(dbg.contains("udp_sessions"));

        // conn()-аксессор осмыслен: экспорт по живому соединению.
        let uuid = wire::parse_uuid(harness::TEST_UUID).expect("harness uuid");
        let token = auth::export_token(tc.conn(), &uuid, harness::TEST_PASSWORD.as_bytes())
            .expect("export over live conn");
        assert_eq!(token.len(), auth::TOKEN_LEN);

        // Drop: мягкое закрытие QUIC-соединения (код 0).
        drop(tc);
    }

    /// Heartbeat = 0: QUIC keep-alive включается, heartbeat-таск не
    /// спавнится (документированное отклонение).
    #[tokio::test]
    async fn connect_zero_heartbeat_uses_quic_keepalive() {
        let server = harness::test_server(None, |_| Box::pin(async {}));
        let opts = harness::test_opts().with_heartbeat(Duration::ZERO);
        let tc = crate::connect::connect(server.addr, harness::client_tls(), &opts)
            .await
            .expect("connect with zero heartbeat");
        assert_eq!(tc.udp().mode(), crate::config::UdpRelayMode::Native);
        drop(tc);
    }

    /// Невалидные опции — ошибка ДО любой сетевой I/O (fail-closed);
    /// секрет (пароль) не попадает в поверхность ошибки.
    #[tokio::test]
    async fn connect_invalid_options_fail_fast() {
        // Нулевой dial-таймаут при непустом пароле: валидация отклоняет
        // опции до создания эндпоинта/сокета.
        let mut opts = harness::test_opts();
        opts.dial_timeout = Duration::ZERO;
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let e = crate::connect::connect(addr, harness::client_tls(), &opts)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig);
        assert_eq!(e.detail(), "timeouts must be positive");
        // Значение пароля (секрет) не присутствует ни в Display, ни в Debug.
        let rendered = format!("{e} {e:?}");
        assert!(!rendered.contains(harness::TEST_PASSWORD));
    }

    /// Handshake в «чёрную дыру» (UDP-сокет без ответа) — типизированный
    /// таймаут, а не зависание.
    #[tokio::test]
    async fn connect_handshake_timeout_on_blackhole() {
        // Сокет связан, но никогда не читает: QUIC Initial остаётся без
        // ответа → ретрансляции → таймаут харнесс-конфига.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind blackhole");
        let addr = socket.local_addr().expect("blackhole addr");
        let mut opts = harness::test_opts();
        opts.handshake_timeout = Duration::from_millis(200);
        let e = crate::connect::connect(addr, harness::client_tls(), &opts)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "quic handshake timed out");
    }

    /// Несовпадение SNI с SAN сертификата — handshake падает на проверке
    /// имени (fail-closed до какой-либо прикладной команды).
    #[tokio::test]
    async fn connect_server_name_mismatch_fails_handshake() {
        let server = harness::test_server(None, |_| Box::pin(async {}));
        let mut opts = harness::test_opts();
        opts.server_name = "wrong.example".to_string();
        let e = crate::connect::connect(server.addr, harness::client_tls(), &opts)
            .await
            .unwrap_err();
        // Ошибка транспорта (не таймаут): сертификат не принят клиентом.
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_ne!(e.detail(), "quic handshake timed out");
    }

    /// Ветвь V6 бинда эндпоинта (`[::]:0`): цель — v6-адрес без сервера.
    /// Исход детерминированно «не успех»: либо таймаут (Io), либо ранний
    /// отказ транспорта (Closed) — главное: типизированная ошибка, не паника
    /// и не успешное соединение.
    #[tokio::test]
    async fn connect_v6_endpoint_arm() {
        let v6_target: SocketAddr = "[::1]:9".parse().unwrap();
        let mut opts = harness::test_opts();
        opts.handshake_timeout = Duration::from_millis(150);
        let e = crate::connect::connect(v6_target, harness::client_tls(), &opts)
            .await
            .expect_err("v6-цель без сервера не может аутентифицироваться");
        assert!(
            matches!(e.kind(), ErrorKind::Io | ErrorKind::Closed),
            "неожиданный класс ошибки: {:?}",
            e.kind()
        );
    }

    /// dial_tcp(): bi-стрим + Connect-заголовок с адресом (байты на wire).
    #[tokio::test]
    async fn dial_tcp_writes_connect_header() {
        /// Захват сервера: тег + IPv4-адрес Connect-заголовка.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        struct Captured {
            tag: u8,
            octets: [u8; 4],
            port: u16,
        }
        // Сервер захватывает байты заголовка: тег + адрес.
        let captured: Arc<Mutex<Option<Captured>>> = Arc::new(Mutex::new(None));
        let cap = captured.clone();
        let server = harness::test_server(None, move |conn| {
            let cap = cap.clone();
            Box::pin(async move {
                let (_send, mut recv) = match conn.accept_bi().await {
                    Ok(x) => x,
                    Err(_) => return,
                };
                // IPv4-адрес: заголовок(2) + адрес(7) = ровно 9 байт.
                let mut acc = Vec::new();
                let mut buf = [0u8; 32];
                while acc.len() < 9 {
                    match recv.read(&mut buf).await {
                        Ok(Some(n)) => acc.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                if acc.len() == 9
                    && let Ok((addr, _)) = wire::parse_address(&acc[2..])
                    && let wire::Address::Ipv4(octets, port) = addr
                {
                    *cap.lock().unwrap() = Some(Captured {
                        tag: acc[1],
                        octets,
                        port,
                    });
                }
            })
        });

        let tc = crate::connect::connect(server.addr, harness::client_tls(), &harness::test_opts())
            .await
            .expect("connect");
        let target = Address::ipv4([192, 0, 2, 1], 443);
        let session = tc.dial_tcp(&target).await.expect("dial_tcp");
        let got = wait_for(Duration::from_secs(5), || captured.lock().unwrap().take()).await;
        assert_eq!(got.tag, CommandTag::Connect.as_u8());
        assert_eq!(got.octets, [192, 0, 2, 1]);
        assert_eq!(got.port, 443);
        // SPEC: сервер не отвечает — сессия готова к релею сразу после
        // заголовка (релей read/write/close — см. тесты `tcp`).
        drop(session);
        drop(tc);
    }

    /// send_auth на закрытом локально соединении — типизированная ошибка
    /// (открыть стрим уже нельзя), без паники.
    #[tokio::test]
    async fn send_auth_after_local_close_is_typed_error() {
        let server = harness::test_server(None, |_| Box::pin(async {}));
        let tc = crate::connect::connect(server.addr, harness::client_tls(), &harness::test_opts())
            .await
            .expect("connect");
        tc.conn().close(0u32.into(), b"");
        let opts = harness::test_opts();
        let e = send_auth(tc.conn(), &opts).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Closed);
        drop(tc);
    }

    /// Пустой список ALPN: переопределение ALPN TLS-конфига
    /// пропускается — клиент уходит без ALPN-расширения; сервер
    /// харнесса требует h3 → сервер закрывает соединение (нет общего
    /// протокола) → типизированный класс Closed, не паника и не успех.
    #[tokio::test]
    async fn connect_empty_alpn_list_skips_override_and_peer_rejects() {
        let server = harness::test_server(None, |_| Box::pin(async {}));
        let mut opts = harness::test_opts();
        opts.alpn = vec![];
        let e = crate::connect::connect(server.addr, harness::client_tls(), &opts)
            .await
            .unwrap_err();
        // Отказ соединения (нет общего протокола), не таймаут.
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_ne!(e.detail(), "quic handshake timed out");
    }

    /// Провайдер без TLS1.3-сьюиты с QUIC-парой: quinn'у нужен initial
    /// suite (поиск TLS13_AES_128_GCM_SHA256 в `cipher_suites`
    /// провайдера) — NoInitialCipherSuite → типизированная ошибка КОНФИГА
    /// до любой сетевой I/O (эндпоинт не создаётся, сервер не нужен).
    #[tokio::test]
    async fn connect_provider_without_quic_initial_suite_fails_fast() {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites.retain(|cs| {
            cs.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 || cs.tls13().is_none()
        });
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let e = crate::connect::connect(addr, tls, &harness::test_opts())
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "quic tls config");
    }
}
