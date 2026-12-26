//! In-process v2 loopback (A7-3 `shadow-tls-opts`): полный клиентский
//! путь диал-фазы [`aeris_connect::dial_transport`] ветки v2 —
//!
//! ```text
//! TcpStream → RecordRead (запись байтов, тест) → HashTee (HMAC-хеш
//! чтений) → TlsConnector::connect (камуфляжный хендшейк) →
//! into_inner → into_parts ( сырой стрим + префикс Sum()[:8] ) →
//! V2Stream (app-data фрейминг)
//! ```
//!
//! ↔ сервер с серверной семантикой v2: после рукопожатия сырой
//! app-data эхо-пир, ПЕРВАЯ запись — с вычитанием 8-байтного
//! HMAC-префикса (паритет серверной половины оркл
//! `copyUntilHandshakeFinishedV2`/`clientConn` — скоуп тестового
//! пира, не крейта).
//!
//! # Что доказывается
//!
//! 1. **Структура**: префикс первой записи ‖ payload чанкится вместе,
//!    сервер вычитает 8 байт, эхо-поток байт-в-байт равен payload
//!    (крупный — 40 000: чанки 16384/16384/7240 + склейка);
//! 2. **Значение префикса (набор байт)**: `RecordRead` фиксирует ВСЕ
//!    байты, прочитанные из wire за хендшейк; независимый прямой
//!    вызов HMAC-SHA1 (aws-lc-rs) по ним даёт тот же префикс, что
//!    вернул `HashTee::into_parts` — хеш-тело покрыло ровно
//!    хендшейк-байты (без пропусков/дублей/записей).
//!
//! # Топология тестового пира (две симуляции, диагностика 26.12)
//!
//! Пир = rustls-рукопожатие + сырой фрейм-эхо. Два артефакта rustls-
//! сессии симулируются ПОД РЕАЛИЮ оркл-сервера (который фреймы НЕ
//! расшифровывает и тикетов в путь фрейминга НЕ слёт):
//!
//! 1. **Тикеты отключены** (`send_tls13_tickets = 0`): TLS 1.3-сервер
//!    форка шлёт NewSessionTicket (запись типа 23) ПОСЛЕ рукопожатия
//!    даже при `NeverProducesTickets` (stateful-ветка
//!    `session_storage.put`) — такая запись прибыла бы в сырой
//!    V2Stream-путь клиента как фрейм-мусор. Оркл-сервер shadow-tls
//!    пост-хендшейк TLS-записей не производит вовсе.
//! 2. **Синхронизация готовности** (oneshot-канал): клиент ждёт
//!    сигнала «пир принял рукопожатие и перешёл в фрейм-режим» ПЕРВЫМ
//!    записям. Без сигнала сырой фрейм клиента прибыл бы в серверную
//!    rustls-сессию в том же batch, где обрабатывается клиентский
//!    Finished (лоупбэк-гонка): сессия расшифровала бы фрейм как
//!    TLS app-data → `DecryptError`. Оркл-сервер обнаруживает конец
//!    рукопожатия HMAC-совпадением префикса и фреймы не расшифровывает
//!    — окна «расшифрования чужого фрейма» у него нет.
//!
//! Продакшн-эквивалент гонки (тикеты реального fallback-сервера в сыром
//! пути клиента) — СОСТОЯНИЕ ПРОТОКОЛА, паритет с оркл: у оркл-клиента
//! тикеты, прочитанные хендшейк-ридером, поглощаются (tee их хеширует —
//! префикс покрыт; серверная сверка current/previous `hashWriteConn`
//! допускает сдвиг чанков); тикеты, прибытые ПОСЛЕ хендшейка, были бы
//! прочитаны `shadowConn` как фреймы — у оркл-клиента ровно так же.
//!
//! # Границы (D-36 честная фиксация)
//!
//! * Значение HMAC-алгоритма независимо проверено юнит-векторами
//!   Python-stdlib в `aeris-shadowtls-core` (тот же префикс
//!   `Sum()[:8]`); здесь — набор байт реального хендшейка.
//! * Серверная половина оркл (проверка префикса сервером,
//!   `hashWriteConn`) — вне клиентского скоупа крейта; тестовый пир
//!   вычитает префикс БЕЗ проверки (как фрейминг-токен).
//! * Стенд-релей shadow-tls невозможен (xray-стенд без shadow-tls
//!   серверов) — фиксация в журнале «A7 ИТОГИ».

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use aeris_shadowtls_core::{HashTee, V2Stream};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};

const PASSWORD: &str = "loopback-pw-2026";
const TLS_HEADER: usize = 5;
const RECORD_APP_DATA: u8 = 23;

/// Self-signed сертификат `localhost` + ключ (фикстура — образец
/// `aeris-tls` tests/interop.rs).
fn self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    (vec![cert_der], key_der)
}

/// Серверный TLS-конфиг (safe default версии — камуфляжный хендшейк
/// v2 обычная TLS-сессия). TLS 1.3-ТИКЕТЫ ОТКЛЮЧЕНЫ
/// (`send_tls13_tickets = 0`, публичная ручка): без этого сервер форка
/// слал бы NewSessionTicket (запись типа 23) в сырой путь фрейминга
/// клиента — модуль-док «Топология тестового пира», п. 1.
fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::server::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe default versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("self-signed server config");
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// Клиентский TLS-конфиг с трастом тестового сертификата (платформенный
/// сток недоступен тесту — траст-поверхность покрыта в `aeris-tls`).
fn client_config(certs: Vec<CertificateDer<'static>>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe default versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Записывающая обёртка чтений (тест): фиксирует ВСЕ прочитанные
/// байты (порядок сохранён) — набор, хешируемый `HashTee`.
struct RecordRead<S> {
    inner: S,
    recorded: Vec<u8>,
}

impl<S> RecordRead<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            recorded: Vec::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordRead<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let filled = buf.filled();
            if filled.len() > before {
                this.recorded.extend_from_slice(&filled[before..]);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordRead<S> {
    // Passthrough: записи клиента не хешируются и не записываются.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Тестовый пир: после рукопожатия сырой app-data эхо. ПЕРВАЯ запись —
/// с вычитанием 8-байтного префикса (серверная семантика v2 —
/// фрейминг-токен, без проверки значения).
async fn echo_server(mut io: TcpStream) {
    let mut first = true;
    loop {
        let mut hdr = [0u8; TLS_HEADER];
        if io.read_exact(&mut hdr).await.is_err() {
            break; // EOF/обрыв — конец сессии.
        }
        if hdr[0] != RECORD_APP_DATA {
            break; // не app-data — протокол нарушен.
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len];
        if io.read_exact(&mut payload).await.is_err() {
            break;
        }
        let mut out_hdr = hdr;
        if first {
            first = false;
            if len < 8 {
                break; // префикс не помещается — эхо невозможно.
            }
            let stripped = &payload[8..];
            let new_len = stripped.len() as u16;
            out_hdr[3] = (new_len >> 8) as u8;
            out_hdr[4] = (new_len & 0xff) as u8;
            if io.write_all(&out_hdr).await.is_err() || io.write_all(stripped).await.is_err() {
                break;
            }
            continue;
        }
        if io.write_all(&out_hdr).await.is_err() || io.write_all(&payload).await.is_err() {
            break;
        }
    }
}

/// Запустить сервер на 127.0.0.1:0; вернуть адрес + конфигурацию для
/// клиента (траст того же сертификата) + приёмник сигнала готовности.
///
/// Сигнал «готов» — после `into_inner` (рукопожатие принято, сессия
/// брошена, пир в фрейм-режиме): клиент ждёт его ПЕРВЫМ записям —
/// модуль-док «Топология тестового пира», п. 2 (лоупбэк-гонка).
async fn spawn_server() -> (
    std::net::SocketAddr,
    Vec<CertificateDer<'static>>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let (certs, key) = self_signed();
    let config = server_config(certs.clone(), key);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let acceptor = tokio_rustls::server::TlsAcceptor::from(config);
        if let Ok(tls) = acceptor.accept(stream).await {
            // Post-handshake: разбор в сырой стрим; TLS-сессия
            // отбрасывается (данные дальше — app-data записи).
            let (io, _session) = tls.into_inner();
            // Готовность: сессия брошена, дальше — только фреймы.
            let _ = ready_tx.send(());
            echo_server(io).await;
        }
    });
    (addr, certs, ready_rx)
}

/// Struct-доказательство: крупный чанкованный roundtrip (префикс ‖
/// payload вместе, сервер вычитает 8 байт, эхо байт-в-байт).
#[tokio::test]
async fn v2_chunked_roundtrip_large_payload() {
    let (addr, certs, ready) = spawn_server().await;
    let stream = TcpStream::connect(addr).await.expect("connect");
    let recorder = RecordRead::new(stream);
    let tee = HashTee::new(recorder, PASSWORD);
    let connector = tokio_rustls::TlsConnector::from(client_config(certs));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tee)
        .await
        .expect("camouflage handshake");
    let (tee, _session) = tls.into_inner();
    let (recorder, prefix) = tee.into_parts();
    // Готовность пира ПЕРВЫМ записям (модуль-док, п. 2).
    ready.await.expect("пир готов");

    // Набор байт хендшейка записан; независимый прямой HMAC-вызов по
    // нему даёт тот же префикс (без пропусков/дублей/записей).
    assert!(!recorder.recorded.is_empty(), "хендшейк-байты записаны");
    let key = aws_lc_rs::hmac::Key::new(
        aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        PASSWORD.as_bytes(),
    );
    let mut ctx = aws_lc_rs::hmac::Context::with_key(&key);
    ctx.update(&recorder.recorded);
    let tag = ctx.sign();
    assert_eq!(
        &prefix[..],
        &tag.as_ref()[..8],
        "префикс = HMAC-SHA1(password, байты хендшейка чтения)[:8]"
    );

    let mut stream = V2Stream::new(recorder, prefix);

    // 40 000 байт: префикс(8) ‖ payload → записи 16384/16384/7240;
    // сервер вычитает префикс из первой → эхо 16376/16384/7240.
    let payload: Vec<u8> = (0u8..=255).cycle().take(40_000).collect();
    stream.write_all(&payload).await.expect("write");
    let mut got = vec![0u8; 40_000];
    stream.read_exact(&mut got).await.expect("read");
    assert_eq!(got, payload, "roundtrip байт-в-байт (чанкинг + склейка)");
}

/// Малые записи после рукопожатия: первая — с префиксом (вычитается
/// сервером), остальные — чистые; порядок и границы записей.
#[tokio::test]
async fn v2_small_writes_roundtrip() {
    let (addr, certs, ready) = spawn_server().await;
    let stream = TcpStream::connect(addr).await.expect("connect");
    let tee = HashTee::new(stream, PASSWORD);
    let connector = tokio_rustls::TlsConnector::from(client_config(certs));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tee)
        .await
        .expect("camouflage handshake");
    let (tee, _session) = tls.into_inner();
    let (stream, prefix) = tee.into_parts();
    let mut stream = V2Stream::new(stream, prefix);
    // Готовность пира ПЕРВЫМ записям (модуль-док, п. 2).
    ready.await.expect("пир готов");

    stream.write_all(b"ping").await.expect("write 1");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read 1");
    assert_eq!(&buf, b"ping");

    stream.write_all(b"pong-pong").await.expect("write 2");
    let mut buf = [0u8; 9];
    stream.read_exact(&mut buf).await.expect("read 2");
    assert_eq!(&buf, b"pong-pong");
}
