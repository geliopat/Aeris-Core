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
//!
//! AUD-T3A-08: клиент получает ВСЕ разрешённые адреса (порядок
//! резолвера); каждая попытка сессии итерирует адреса SERIAL-но
//! (паритет mihomo `component/dialer` `serialDialContext` @
//! `dialer.go:358-370`: первый недоступный — пробуется следующий;
//! ошибки всех попыток — в контексте итогового отказа, семантика
//! `errors.Join`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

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
/// * `server_addrs` — предразрешённые адреса сервера в порядке
///   резолвера (DNS — забота вызывающей стороны, прецедент
///   aeris-tuic); AUD-T3A-08: итерируются SERIAL-но при каждой
///   попытке сессии (паритет `serialDialContext`); пустой список —
///   [`ErrorKind::InvalidConfig`] (fail-closed);
/// * `tls` — TLS-конфиг вызывающей стороны (доверие/профиль); ALPN
///   перекрывается из `opts.alpn` (если список непустой);
/// * `opts` — пароль, метаданные, параметры пула (нормализуются:
///   `<= 5s → 30s`).
pub async fn connect(
    server_addrs: Vec<SocketAddr>,
    tls: Arc<rustls::ClientConfig>,
    opts: &ConnectOptions,
) -> Result<AnytlsClient> {
    opts.validate()?;
    if server_addrs.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "at least one server address is required",
        ));
    }
    let opts = opts.normalize_pool();

    // sha256(password) — вычисляется ОДИН раз (mihomo NewClient).
    let password_sha256: [u8; 32] = Sha256::digest(opts.password.as_bytes()).into();

    // Общая схема padding: дефолт (сервер может обновить через
    // cmdUpdatePaddingScheme — mihomo atomic.Pointer).
    let scheme = Arc::new(tokio::sync::RwLock::new(Arc::new(
        PaddingScheme::default_scheme()?,
    )));

    // Bounded-очередь событий (AGENTS §4; переполнение — дроп
    // уведомления, решение владельца 27.12 по ANYTLS-BUF-1).
    let (events_tx, events_rx) = mpsc::channel(session::EVENT_QUEUE_CAPACITY);
    let inner = Arc::new(ClientInner {
        server_addrs,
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
///
/// AUD-T3A-08: SERIAL-итерация по ВСЕМ адресам клиента (паритет
/// mihomo `serialDialContext` @ `dialer.go:358-370`: первый
/// недоступный — пробуется следующий; ошибки всех попыток — в
/// контексте итогового отказа, семантика `errors.Join`). Бюджет
/// `handshake_timeout` — на КАЖДУЮ попытку (один адрес — паритет
/// прежнего поведения).
pub(crate) async fn dial_tls_stream(inner: &ClientInner) -> Result<TlsTcpStream> {
    let timeout = inner.opts.handshake_timeout;
    let mut errs: Vec<String> = Vec::with_capacity(inner.server_addrs.len());
    for addr in &inner.server_addrs {
        match dial_one_address(inner, *addr, timeout).await {
            Ok(stream) => return Ok(stream),
            Err(err) => errs.push(err.to_string()),
        }
    }
    Err(Error::with_context(
        ErrorKind::Io,
        "all server addresses failed",
        errs.join("; "),
    ))
}

/// Одна попытка диала: TCP → TLS → auth по ОДНОМУ адресу (тело
/// прежнего [`dial_tls_stream`]; AUD-T3A-08 — итерация снаружи).
async fn dial_one_address(
    inner: &ClientInner,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<TlsTcpStream> {
    // 1. TCP.
    let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "tcp connect timed out"))?
        .map_err(map_io_error)?;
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
    // SNI: явное server_name; при пустом — IP-адрес ТЕКУЩЕЙ попытки
    // (SNI-расширение для IP-literal не отправляется; проверка
    // сертификата — забота вызывающей стороны).
    let domain = if inner.opts.server_name.is_empty() {
        rustls::pki_types::ServerName::from(addr.ip())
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
    // Bounded-очередь команд writer'а (AGENTS §4; переполнение —
    // типизированный QueueFull, решение владельца 27.12).
    let (write_tx, write_rx) = mpsc::channel(session::WRITE_QUEUE_CAPACITY);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use tokio::io::AsyncReadExt;

    use crate::client::empty_state;

    /// AUD-T3A-08: test-only верификатор (паттерн зонда
    /// `anytls_stand_probe.rs`) — для теста итерации против
    /// self-signed сертификата rcgen.
    #[derive(Debug)]
    struct AcceptAll;

    impl rustls::client::danger::ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            // Сертификат сервера — RSA-2048 (дефолт rcgen); список
            // широк (верификатор принимает всё — схемы лишь
            // предложения клиенту; паттерн зонда).
            vec![
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA512,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                rustls::SignatureScheme::RSA_PKCS1_SHA384,
                rustls::SignatureScheme::RSA_PKCS1_SHA512,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
            ]
        }
    }

    fn client_tls() -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            // TEST-ONLY: принятие любой цепочки (см. AcceptAll).
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAll))
            .with_no_client_auth(),
        )
    }

    /// ClientInner со списком адресов (фоновые таски пула не нужны —
    /// [`dial_tls_stream`] их не консумирует).
    fn inner_with(addrs: Vec<SocketAddr>) -> Arc<ClientInner> {
        let (events_tx, _events_rx) = mpsc::channel(8);
        Arc::new(ClientInner {
            server_addrs: addrs,
            tls: (*client_tls()).clone(),
            opts: ConnectOptions::new("anytls-test", "test-password").expect("опции"),
            password_sha256: [0u8; 32],
            scheme: Arc::new(tokio::sync::RwLock::new(Arc::new(
                PaddingScheme::default_scheme().expect("схема"),
            ))),
            seq_counter: AtomicU64::new(0),
            events_tx,
            state: Mutex::new(empty_state()),
            die: AtomicBool::new(false),
        })
    }

    /// Заведомо мёртвый адрес: порт занят и НЕМЕДЛЕННО освобождён
    /// (loopback Windows — быстрый отказ соединения).
    fn dead_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        addr
    }

    /// Рабочий TLS-сервер (self-signed rcgen): accept → хендшейк →
    /// чтение auth-буфера (≥34 байта) → удержание соединения до
    /// дропа клиентом (FIN/EOF).
    async fn spawn_tls_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
        let cert_der: rustls::pki_types::CertificateDer<'static> = certified.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::from(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
        );
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            // Auth-буфер: sha256(32) + u16 padding0 + нули (≥34 байта).
            let mut buf = Vec::new();
            let mut chunk = [0u8; 64];
            while buf.len() < 34 {
                let n = tls.read(&mut chunk).await.expect("read auth");
                assert!(n > 0, "EOF внутри auth-буфера");
                buf.extend_from_slice(&chunk[..n]);
            }
            // Держим соединение, пока клиент не дропнет (EOF).
            let mut sink = [0u8; 64];
            while tls.read(&mut sink).await.unwrap_or(0) > 0 {}
        });
        (addr, task)
    }

    /// AUD-T3A-08: пустой список адресов — [`ErrorKind::InvalidConfig`]
    /// (fail-closed; диала нет).
    #[tokio::test]
    async fn connect_rejects_empty_address_list() {
        let err = connect(
            Vec::new(),
            client_tls(),
            &ConnectOptions::new("anytls-test", "test-password").expect("опции"),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    }

    /// AUD-T3A-08 регрессия: [недоступный, рабочий] — ВТОРОЙ адрес
    /// пробуется (SERIAL-итерация, паритет mihomo `serialDialContext` @
    /// `dialer.go:358-370`). ДО фикса клиент был закреплён за ПЕРВЫМ
    /// разрешённым адресом: пул-кэш закреплял мёртвый адрес — диеал
    /// отказывал перманентно при повторных открытиях.
    #[tokio::test]
    async fn dial_tries_the_second_address_serially() {
        let (working, server) = spawn_tls_server().await;
        let inner = inner_with(vec![dead_addr(), working]);
        let stream = dial_tls_stream(&inner)
            .await
            .expect("второй адрес пробуется");
        drop(stream);
        server.await.unwrap();
    }

    /// AUD-T3A-08: все адреса недоступны — типизированный отказ с
    /// контекстом ВСЕХ попыток (семантика `errors.Join`): обе ошибки
    /// диала в контексте итогового отказа.
    #[tokio::test]
    async fn dial_reports_every_failed_attempt() {
        let inner = inner_with(vec![dead_addr(), dead_addr()]);
        let err = dial_tls_stream(&inner).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        let ctx = err.context().expect("контекст с ошибками попыток");
        assert_eq!(
            ctx.matches("connection refused").count(),
            2,
            "обе попытки в контексте: {ctx}"
        );
    }
}
