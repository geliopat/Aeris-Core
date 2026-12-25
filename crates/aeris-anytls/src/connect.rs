//! Точка входа AnyTLS-клиента: TCP → TLS → auth → сессия → пул.
//!
//! Поток установки сессии (паритет mihomo `client.go`
//! `createOutboundTLSConnection` + `session.Run()` @ `af0c8cd6`):
//!
//! 1. TCP-коннект до предразрешённого адреса сервера (DNS — забота
//!    вызывающей стороны, прецедент [`aeris_tuic`]/aeris-hysteria2);
//! 2. TLS-хендшейк (конфиг — вызывающая сторона; ALPN перекрывается из
//!    [`ConnectOptions::alpn`]);
//! 3. AUTH — первый прикладной блок ПОСЛЕ хендшейка:
//!    `sha256(password)(32) + padding0_len(BE u16) + нули(padding0)`
//!    (mihomo: буфер строится ДО хендшейка, пишется ПОСЛЕ —
//!    `b.WriteTo(tlsConn)`);
//! 4. Сессия: split-половины → writer/recv-таски → `cmdSettings`-кадр
//!    (`v=2`, `client`, `padding-md5`) — буферизуется в packet 1.
//!
//! [`connect`] создаёт клиент с пулом сессий (супервайзер + интервальная
//! очистка; mihomo `session.NewClient` + `StartRoutine`).

use std::net::SocketAddr;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::client::{AnytlsClient, ClientInner, idle_cleanup_task, supervisor_task};
use crate::config::ConnectOptions;
use crate::errmap::{map_io_error, map_tls_error};
use crate::padding::PaddingScheme;
use crate::session::{self, Session, SessionInner, TlsTcpStream};
use crate::wire::{self, CONTROL_SID, Command};
use crate::{Error, ErrorKind, Result};

/// Установить AnyTLS-клиент (пул сессий).
///
/// * `server_addr` — предразрешённый адрес сервера (DNS — забота
///   вызывающей стороны, прецедент aeris-tuic);
/// * `tls` — TLS-конфиг вызывающей стороны (доверие/профиль); ALPN
///   перекрывается из `opts.alpn` (если список непустой);
/// * `opts` — пароль, метаданные, параметры пула (нормализуются:
///   `<= 5s → 30s`).
pub async fn connect(
    server_addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    opts: &ConnectOptions,
) -> Result<AnytlsClient> {
    opts.validate()?;
    let opts = opts.normalize_pool();

    // sha256(password) — вычисляется ОДИН раз (mihomo NewClient).
    let password_sha256: [u8; 32] = Sha256::digest(opts.password.as_bytes()).into();

    // Общая схема padding: дефолт (сервер может обновить через
    // cmdUpdatePaddingScheme — mihomo atomic.Pointer).
    let scheme = Arc::new(tokio::sync::RwLock::new(Arc::new(
        PaddingScheme::default_scheme()?,
    )));

    let (events_tx, events_rx) = mpsc::unbounded_channel();
    let inner = Arc::new(ClientInner {
        server_addr,
        tls: (*tls).clone(),
        opts,
        password_sha256,
        scheme,
        seq_counter: std::sync::atomic::AtomicU64::new(0),
        events_tx,
        state: std::sync::Mutex::new(crate::client::empty_state()),
        die: std::sync::atomic::AtomicBool::new(false),
    });

    // Супервайзер пула (всегда) + очистка idle (только с пулом —
    // mihomo: `if !disableReuse { StartRoutine }`).
    let mut tasks = Vec::new();
    let sup = tokio::spawn(supervisor_task(Arc::clone(&inner), events_rx));
    tasks.push(sup.abort_handle());
    if !inner.opts.disable_reuse {
        let cleanup = tokio::spawn(idle_cleanup_task(Arc::clone(&inner)));
        tasks.push(cleanup.abort_handle());
    }

    Ok(AnytlsClient::new(inner, tasks))
}

/// TCP → TLS → auth-буфер (публичный internal-хелпер пула сессий).
///
/// Таймаут [`ConnectOptions::handshake_timeout`] покрывает все три шага
/// (прецедент aeris-tuic: handshake_timeout = QUIC-handshake + auth).
pub(crate) async fn dial_tls_stream(inner: &ClientInner) -> Result<TlsTcpStream> {
    let timeout = inner.opts.handshake_timeout;

    // 1. TCP.
    let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(inner.server_addr))
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "tcp connect timed out"))?
        .map_err(map_io_error)?;
    // J (D-54 б3 с2): ветка ошибки — защитная: TCP_NODELAY на только что
    // установленном сокете не отказывает на поддерживаемых платформах
    // (Windows/UNIX); детерминированного триггера из автотеста нет.
    tcp.set_nodelay(true)
        .map_err(|e| Error::with_context(ErrorKind::Io, "tcp nodelay", e.to_string()))?;

    // 2. TLS (ALPN — из опций, если непустой; остальное — решение
    //    вызывающей стороны).
    let mut tls_cfg = inner.tls.clone();
    if !inner.opts.alpn.is_empty() {
        tls_cfg.alpn_protocols = inner
            .opts
            .alpn
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect();
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    // SNI: явное server_name; при пустом — IP-адрес сервера (SNI-расширение
    // для IP-literal не отправляется; проверка сертификата — забота
    // вызывающей стороны).
    let domain = if inner.opts.server_name.is_empty() {
        rustls::pki_types::ServerName::from(inner.server_addr.ip())
    } else {
        rustls::pki_types::ServerName::try_from(inner.opts.server_name.clone()).map_err(|e| {
            Error::with_context(ErrorKind::InvalidConfig, "server name (SNI)", e.to_string())
        })?
    };
    let mut tls_stream = tokio::time::timeout(timeout, connector.connect(domain, tcp))
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "tls handshake timed out"))?
        .map_err(map_tls_error)?;

    // 3. AUTH: sha256(password) + u16 padding0 + нули — после хендшейка
    //    (mihomo b.WriteTo(tlsConn)). СЕКРЕТ (хэш пароля) не логируется.
    let scheme_snapshot = inner.scheme.read().await.clone();
    let padding0 = scheme_snapshot.padding0_len(&mut crate::OsRng)?;
    let mut auth = Vec::with_capacity(34);
    auth.extend_from_slice(&inner.password_sha256);
    auth.extend_from_slice(&padding0.to_be_bytes());
    auth.resize(34 + padding0 as usize, 0);
    // J (D-54 б3 с2): ветка таймаута записи AUTH недостижима из
    // автотестов — AUTH ≤ 65569 байт (u16 padding0), сокет-буфер
    // (авто-тюнинг Windows, сотни КБ) принимает весь объём до дедлайна;
    // детерминированный триггер — внешний пир с окном < 64KB (адресный
    // зонд, D-54).
    tokio::time::timeout(timeout, tls_stream.write_all(&auth))
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "auth write timed out"))?
        .map_err(map_io_error)?;

    Ok(tls_stream)
}

/// Запустить сессию: split → таски → Settings-кадр (буфер).
///
/// Settings: `v=2`, `client=<метаданные>`, `padding-md5=<hex md5 схемы>`
/// (порядок ключей детерминирован — сервер парсит как множество,
/// mihomo/anytls-go рандомизят порядок Go-карты; см.
/// [`crate::wire::encode_settings`]).
pub(crate) async fn start_session(
    inner: &ClientInner,
    tls_stream: TlsTcpStream,
    seq: u64,
) -> Result<Arc<Session>> {
    let (read_half, write_half) = tokio::io::split(tls_stream);
    let (write_tx, write_rx) = mpsc::unbounded_channel();
    let sess_inner = Arc::new(SessionInner::new(
        seq,
        write_tx,
        inner.events_tx.clone(),
        Arc::clone(&inner.scheme),
        inner.opts.control_write_timeout,
    ));

    // Writer-таск (OsRng — прод-случайность padding-машин; детерминизм
    // тестов — на уровне writer_task с инжектированным Rng).
    let writer = tokio::spawn(session::writer_task(
        write_half,
        write_rx,
        Arc::clone(&sess_inner),
        crate::OsRng,
    ));
    sess_inner.register_task(writer.abort_handle());

    // Recv-таск.
    let recv = tokio::spawn(session::recv_task(read_half, Arc::clone(&sess_inner)));
    sess_inner.register_task(recv.abort_handle());

    // Settings-кадр (mihomo session.Run()): буферизуется (buffering=true
    // по умолчанию WriteState) — сброс первым реальным writeConn.
    let scheme_snapshot = inner.scheme.read().await.clone();
    let settings = wire::encode_settings(&[
        ("v", "2"),
        ("client", &inner.opts.client_metadata),
        ("padding-md5", scheme_snapshot.md5_hex()),
    ]);
    sess_inner.write_control(Command::Settings, CONTROL_SID, settings)?;

    Ok(Arc::new(Session::new(sess_inner)))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConnectOptions;
    use crate::tls_harness::{
        build_client_inner, client_config, client_connect, dead_addr, server_config,
        spawn_echo_server, spawn_raw_server, spawn_scripted_server, spawn_tls_server, wait_until,
    };
    use std::time::Duration;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    type ObsRx = tokio::sync::mpsc::UnboundedReceiver<(Command, u32, Vec<u8>)>;

    async fn next_frame(rx: &mut ObsRx) -> (Command, u32, Vec<u8>) {
        tokio::time::timeout(TEST_TIMEOUT, rx.recv())
            .await
            .expect("кадр вовремя")
            .expect("канал жив")
    }

    fn default_opts() -> ConnectOptions {
        ConnectOptions::new("localhost", "test-password").unwrap()
    }

    fn test_inner(addr: SocketAddr, opts: ConnectOptions) -> Arc<ClientInner> {
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        build_client_inner(addr, opts, client_config(true), events_tx)
    }

    // -----------------------------------------------------------------------
    // connect(): валидация + создание клиента
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn connect_validate_fail_closed() {
        // Fail-closed: невалидные опции — ошибка ДО любых сокетов.
        // Пароль пустой (дефолт — пустой секрет).
        let opts = ConnectOptions::default();
        let err = connect(dead_addr(), client_config(true), &opts)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "anytls password is empty");
        // Таймауты нулевые.
        let mut opts = default_opts();
        opts.handshake_timeout = Duration::ZERO;
        let err = connect(dead_addr(), client_config(true), &opts)
            .await
            .unwrap_err();
        assert_eq!(err.detail(), "timeouts must be positive");
        // Интервалы пула нулевые.
        let mut opts = default_opts();
        opts.idle_session_timeout = Duration::ZERO;
        let err = connect(dead_addr(), client_config(true), &opts)
            .await
            .unwrap_err();
        assert_eq!(err.detail(), "pool intervals must be positive");
        // min_idle_session < 0.
        let mut opts = default_opts();
        opts.min_idle_session = -1;
        let err = connect(dead_addr(), client_config(true), &opts)
            .await
            .unwrap_err();
        assert_eq!(err.detail(), "min_idle_session must be non-negative");
    }

    #[tokio::test]
    async fn connect_success_lazy_sessions() {
        // connect: валидация + нормализация + таски пула; сессии — ЛЕНИВЫЕ
        // (ленивое создание mihomo createSession): до первого стрима 0.
        let echo = spawn_echo_server(server_config(&[]), "test-password").await;
        let client = connect(echo.server.addr, client_config(true), &default_opts())
            .await
            .unwrap();
        assert_eq!(client.session_count(), 0);
        assert_eq!(client.idle_session_count(), 0);
        // Roundtrip доказывает работоспособность конвейера connect→dial→
        // session→stream.
        let dest = crate::addr::Address::domain("echo.test", 80).unwrap();
        let mut s = client.create_stream(&dest).await.unwrap();
        s.write(b"go").await.unwrap();
        let mut buf = [0u8; 8];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"go");
        assert_eq!(echo.authed.load(std::sync::atomic::Ordering::Relaxed), 1);
        client.close();
    }

    // -----------------------------------------------------------------------
    // dial_tls_stream(): TCP → TLS → AUTH
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn dial_tls_stream_happy_auth_buffer_verified() {
        // AUTH-буфер: sha256(password)(32) + BE u16(30) + 30 нулей = 64
        // байта (дефолтная схема pkt0 "30-30"); сервер харнесса сверяет
        // хэш НЕЗАВИСИМО (свой sha256) — секрет не логируется.
        let echo = spawn_echo_server(server_config(&[]), "test-password").await;
        let inner = test_inner(echo.server.addr, default_opts());
        let tls = dial_tls_stream(&inner).await.unwrap();
        drop(tls);
        assert!(
            wait_until(TEST_TIMEOUT, || {
                echo.authed.load(std::sync::atomic::Ordering::Relaxed) == 1
            })
            .await,
            "сервер подтвердил AUTH"
        );
        assert_eq!(
            echo.auth_failed.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    #[tokio::test]
    async fn dial_tls_stream_tcp_refused() {
        // TCP refused (адрес без слушателя) → Io с OS-диагностикой.
        let inner = test_inner(dead_addr(), default_opts());
        let err = dial_tls_stream(&inner).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "connection refused");
    }

    #[tokio::test]
    async fn dial_tls_stream_tcp_connect_timeout() {
        // TCP-таймаут: handshake_timeout = 1ns — tokio `Timeout` опрашивает
        // inner ПЕРВЫМ (connect → Pending через IOCP; OS-ответ (RST)
        // запаздывает), затем дедлайн срабатывает ДО результата сокета →
        // детерминированный "tcp connect timed out" (в отличие от ветки
        // refused выше, где RST успевает раньше любого дедлайна).
        let mut opts = default_opts();
        opts.handshake_timeout = Duration::from_nanos(1);
        let inner = test_inner(dead_addr(), opts);
        let err = dial_tls_stream(&inner).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert_eq!(err.detail(), "tcp connect timed out");
    }

    #[tokio::test]
    async fn dial_tls_stream_empty_server_name_uses_ip_sni() {
        // Пустой server_name: SNI — IP-адрес сервера (ServerName::from
        // (ip)). Тестовый сертификат харнесса IP-SAN не держит в
        // верифицируемой форме (rustls: Unsupported) — проверка
        // сертификата подменяется на «принять всё» (решение о доверии —
        // забота вызывающей стороны, доку dial_tls_stream); цель теста —
        // ветка IP-SNI + WORKING хендшейк с ней.
        let echo = spawn_echo_server(server_config(&[]), "test-password").await;
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("версии протоколов")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
        let mut opts = default_opts();
        opts.server_name = String::new();
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        let inner = build_client_inner(echo.server.addr, opts, Arc::new(tls_cfg), events_tx);
        let tls = dial_tls_stream(&inner).await.unwrap();
        drop(tls);
        assert!(
            wait_until(TEST_TIMEOUT, || {
                echo.authed.load(std::sync::atomic::Ordering::Relaxed) == 1
            })
            .await,
            "сервер подтвердил AUTH (SNI = IP)"
        );
    }

    /// Верификатор «принять всё» — ТОЛЬКО для теста IP-SNI (сертификат
    /// харнесса не несёт верифицируемого IP SAN). Доверие — забота
    /// вызывающей стороны (так же и в проде: доку dial_tls_stream).
    #[derive(Debug)]
    struct AcceptAny;

    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> ::core::result::Result<rustls::client::danger::ServerCertVerified, ::rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> ::core::result::Result<rustls::client::danger::HandshakeSignatureValid, ::rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> ::core::result::Result<rustls::client::danger::HandshakeSignatureValid, ::rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            // Сертификат харнесса — RSA; ECDSA — на случай смены.
            vec![
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            ]
        }
    }

    // AUTH-write таймаут (ветка "auth write timed out"): AUTH ≤ 65569
    // байт (u16 padding0) — на Windows сокет-буфер (авто-тюнинг, сотни
    // КБ) принимает весь объём, write_all завершается ДО дедлайна;
    // детерминированного триггера из автотестов физически нет
    // (D-54: адресные зонды — внешний пир с окном < 64KB).

    #[tokio::test]
    async fn dial_tls_stream_tls_handshake_timeout() {
        // Сервер принимает TCP, но хендшейк не завершается: таймаут
        // handshake_timeout (общий для TCP+TLS+AUTH).
        let raw = spawn_raw_server(|mut tcp| async move {
            // Удержание соединения без TLS-ответа.
            use tokio::io::AsyncReadExt;
            let mut sink = [0u8; 4096];
            while tcp.read(&mut sink).await.is_ok() {}
        })
        .await;
        let mut opts = default_opts();
        opts.handshake_timeout = Duration::from_millis(300);
        let inner = test_inner(raw.addr, opts);
        let err = dial_tls_stream(&inner).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert_eq!(err.detail(), "tls handshake timed out");
    }

    #[tokio::test]
    async fn dial_tls_stream_tls_junk_maps_to_tls() {
        // Голый мусор вместо TLS-записи → Tls-ошибка с плоской
        // диагностикой; СЕКРЕТ (пароль) в диагностике ОТСУТСТВУЕТ.
        let raw = spawn_raw_server(|mut tcp| async move {
            use tokio::io::AsyncWriteExt;
            let _ = tcp
                .write_all(b"JUNK-NOT-A-TLS-RECORD-AAAAAAAAAAAAAAAAAAAA")
                .await;
        })
        .await;
        let inner = test_inner(raw.addr, default_opts());
        let err = dial_tls_stream(&inner).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Tls);
        assert_eq!(err.detail(), "tls error");
        let ctx = err.context().unwrap_or_default();
        assert!(!ctx.contains("test-password"), "секрет не в диагностике");
    }

    #[tokio::test]
    async fn dial_tls_stream_invalid_sni_rejected() {
        // Невалидный server_name (пробелы — не домен/IP) →
        // InvalidConfig ДО хендшейка.
        let raw = spawn_raw_server(|mut tcp| async move {
            use tokio::io::AsyncReadExt;
            let mut sink = [0u8; 4096];
            while tcp.read(&mut sink).await.is_ok() {}
        })
        .await;
        let mut opts = default_opts();
        opts.server_name = "inv alid name".to_string();
        let inner = test_inner(raw.addr, opts);
        let err = dial_tls_stream(&inner).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "server name (SNI)");
    }

    #[tokio::test]
    async fn dial_tls_stream_alpn_override_sent_and_selected() {
        // ALPN-перекрытие (прямое наблюдение): сервер предлагает
        // ["h2","anytls"], клиент — ТОЛЬКО ["anytls"] из opts. Сервер
        // выбирает "anytls" — доказательство, что клиент ОТПРАВИЛ свой
        // список (без перекрытия клиент не предлагает ничего → сервер
        // не выбирает ничего → None).
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Option<Vec<u8>>>();
        let srv = server_config(&[b"h2".to_vec(), b"anytls".to_vec()]);
        let server = spawn_tls_server(srv, move |mut tls| {
            let tx = tx.clone();
            async move {
                // get_mut() → (&mut TcpStream, &mut ServerConnection).
                let alpn = tls.get_mut().1.alpn_protocol().map(|p| p.to_vec());
                let _ = tx.send(alpn);
                use tokio::io::AsyncReadExt;
                let mut sink = [0u8; 1024];
                let _ = tls.read(&mut sink).await;
            }
        })
        .await;
        let mut opts = default_opts();
        opts.alpn = vec!["anytls".to_string()];
        let inner = test_inner(server.addr, opts);
        let tls = dial_tls_stream(&inner).await.unwrap();
        drop(tls);
        let alpn = tokio::time::timeout(TEST_TIMEOUT, rx.recv())
            .await
            .expect("наблюдение вовремя")
            .expect("канал жив");
        assert_eq!(alpn.as_deref(), Some(b"anytls".as_slice()));
    }

    #[tokio::test]
    async fn dial_tls_stream_no_alpn_extension_without_override() {
        // Пустой opts.alpn → ALPN-расширение НЕ добавляется (ветка
        // иначе): сервер с ["h2"] + клиент без предложения → хендшейк
        // успешен, сервер ничего не выбрал.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Option<Vec<u8>>>();
        let srv = server_config(&[b"h2".to_vec()]);
        let server = spawn_tls_server(srv, move |mut tls| {
            let tx = tx.clone();
            async move {
                let alpn = tls.get_mut().1.alpn_protocol().map(|p| p.to_vec());
                let _ = tx.send(alpn);
                use tokio::io::AsyncReadExt;
                let mut sink = [0u8; 1024];
                let _ = tls.read(&mut sink).await;
            }
        })
        .await;
        let inner = test_inner(server.addr, default_opts()); // alpn пуст.
        let tls = dial_tls_stream(&inner).await.unwrap();
        drop(tls);
        let alpn = tokio::time::timeout(TEST_TIMEOUT, rx.recv())
            .await
            .expect("наблюдение вовремя")
            .expect("канал жив");
        assert_eq!(alpn, None);
    }

    // -----------------------------------------------------------------------
    // start_session(): таски + Settings-кадр
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn start_session_settings_frame_and_seq() {
        // Settings-кадр (mihomo session.Run()): v=2, client=<метаданные>,
        // padding-md5=<hex схемы>; буферизуется packet 1 — на проводе
        // первым после сброса. seq наследуется от клиента.
        // Схема — stop=0 (чистое побайтовое наблюдение; дефолт добавил
        // бы waste-кадры в packet 1).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let opts = default_opts().with_client_metadata("test-client");
        let inner = test_inner(scripted.server.addr, opts);
        let scheme = crate::padding::PaddingScheme::parse(b"stop=0").unwrap();
        *inner.scheme.write().await = Arc::new(scheme.clone());
        let tls = client_connect(scripted.server.addr, client_config(true), "localhost").await;
        let session = start_session(&inner, tls, 7).await.unwrap();
        assert_eq!(session.seq(), 7);
        // Стрим + запись → сброс буфера packet 1.
        let stream = session.open_stream().unwrap();
        stream.write(b"payload").await.unwrap();
        // Кадр 1: Settings (sid=0).
        let (cmd, sid, data) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Settings);
        assert_eq!(sid, 0);
        let text = String::from_utf8(data.clone()).unwrap();
        let lines: Vec<&str> = text.split('\n').collect();
        assert_eq!(lines[0], "v=2");
        assert_eq!(lines[1], "client=test-client");
        assert!(lines[2].starts_with("padding-md5="));
        let md5 = &lines[2]["padding-md5=".len()..];
        // Эталон — сама схема (независимый источник md5).
        assert_eq!(md5, scheme.md5_hex());
        assert_eq!(md5.len(), 32); // hex MD5.
        // Кадр 2: SYN (sid=1); кадр 3: PSH (sid=1, данные).
        let (cmd, sid, _) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Syn);
        assert_eq!(sid, 1);
        let (cmd, sid, data) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Push);
        assert_eq!(sid, 1);
        assert_eq!(data, b"payload");
        session.close();
        // J (D-54 б3 с2): ветка ошибки write_control в start_session
        // (мёртвый write_rx) недостижима — канал создаётся ЗДЕСЬЖЕ и
        // единственный sender (SessionInner) жив по конструции.
    }
}
