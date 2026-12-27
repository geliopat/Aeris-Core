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

    // Bounded-очередь событий (AGENTS §4; переполнение — дроп
    // уведомления, решение владельца 27.12 по ANYTLS-BUF-1).
    let (events_tx, events_rx) = mpsc::channel(session::EVENT_QUEUE_CAPACITY);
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
