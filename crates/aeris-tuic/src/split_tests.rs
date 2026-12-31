//! M-16е: тесты полов сплита ([`crate::TcpSession::split`] /
//! [`crate::UdpSession::split`]) над РЕАЛЬНОЙ QUIC-петлёй (loopback).
//!
//! HARNESS (тестовый код, НЕ паритет-референс):
//! * сервер — `quinn::Endpoint::server` с само-подписанным сертификатом
//!   (rcgen, dev-зависимость); ГОВОРИТ ПО TUIC v5: auth-стрим
//!   вычитывается (ответов на команды в протоколе НЕТ — SPEC), TCP-
//!   половина разбирает Connect-заголовок и адрес, эхо-циклит байты,
//!   UDP-половина эхо-ретранслирует Packet-кадры (тот же ASSOC_ID —
//!   клиентский диспетчер маршрутизирует);
//! * клиент — [`crate::connect`] (полный путь: QUIC + TLS + auth-кадр)
//!   с тестовым верификатором «принимает любой» (только юнит-тесты
//!   крейта; прецедент `aeris-hysteria2` M-16д).
//!
//! События сервера идут в `mpsc`-канал (адрес Connect-запроса, эхо-байты,
//! FIN от клиента) — проверки детерминированные, без сна.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{Endpoint, RecvStream};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::config::ConnectOptions;
use crate::udp::UdpSessionManager;
use crate::wire::{self, Address};
use crate::{Error, ErrorKind, Result};

/// Таймаут любой операции харнесса (локальная петля — щедрый, но конечный).
const HARNESS_TIMEOUT: Duration = Duration::from_secs(10);

/// Тестовый UUID харнесса (НЕ креденциал).
const TEST_UUID: &str = "00000000-0000-0000-0000-000000000001";

// ---------------------------------------------------------------------------
// События сервера (наблюдаемость для детерминированных проверок)
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum ServerEvent {
    /// Адрес из TCP Connect-заголовка (разобран сервером).
    Request(String),
    /// Байты, полученные сервером после заголовка (эхо-туннель).
    Echo(Vec<u8>),
    /// Клиент закрыл запись (FIN — дроп [`crate::TcpWriteHalf`]).
    ClientFin,
}

type EventSink = tokio::sync::mpsc::UnboundedSender<ServerEvent>;

// ---------------------------------------------------------------------------
// Серверные лупы харнесса
// ---------------------------------------------------------------------------

/// Self-signed сертификат `localhost` + ключ (rcgen — dev-зависимость;
/// прецедент харнесса `aeris-hysteria2`, M-16д).
fn self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let out = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen тестовый сертификат");
    let cert = CertificateDer::from(out.cert.der().to_vec());
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(out.signing_key.serialize_der()));
    (vec![cert], key)
}

/// TCP-сервер харнесса: на соединение — вычитывание auth-стрима, затем
/// на каждый би-стрим — разбор Connect-заголовка + эхо-цикл.
async fn tcp_server(endpoint: Endpoint, events: EventSink) {
    while let Some(incoming) = endpoint.accept().await {
        let events = events.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            // Auth-стрим (uni): SPEC — ответа нет; вычитываем до EOF.
            drain_auth(&conn).await;
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(()) = handle_tcp_stream(&mut send, &mut recv, &events).await else {
                    break;
                };
            }
        });
    }
}

/// Вычитать auth-кадр (uni-стрим) до EOF: сервер харнесса токен не
/// валидирует (клиентский auth — fire-and-forget, SPEC).
async fn drain_auth(conn: &quinn::Connection) {
    if let Ok(mut uni) = conn.accept_uni().await {
        let mut buf = [0u8; 256];
        while let Ok(Some(n)) = uni.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    }
}

async fn handle_tcp_stream(
    send: &mut quinn::SendStream,
    recv: &mut RecvStream,
    events: &EventSink,
) -> Result<()> {
    // Connect-заголовок: [0x05 0x01] + адрес (единое чтение по тегу).
    let addr = read_connect_address(recv).await?;
    let _ = events.send(ServerEvent::Request(addr.to_display()));

    // SPEC: сервер не отвечает — эхо-цикл туннеля немедленно.
    tcp_echo_loop(send, recv, events).await
}

/// Инкрементальный разбор адреса Connect-заголовка (зеркало
/// `wire::parse_address` — длина тела известна по тегу).
async fn read_connect_address(recv: &mut RecvStream) -> Result<Address> {
    let mut head = [0u8; 2];
    read_exact(recv, &mut head).await?;
    if head[0] != wire::VERSION || head[1] != 0x01 {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "ожидался Connect-заголовок",
        ));
    }
    // Кодировка адреса: тег + тело (домен = байт длины + имя + порт;
    // IPv4 = 6; IPv6 = 18; None = 0). Тело накапливается ЦЕЛИКОМ —
    // [`wire::parse_address`] разбирает полную кодировку.
    let mut encoded = vec![0u8; 3 + wire::MAX_ADDRESS_LEN];
    let mut filled = 0;
    encoded[filled] = {
        let mut tag = [0u8; 1];
        read_exact(recv, &mut tag).await?;
        tag[0]
    };
    filled += 1;
    let body_len = match encoded[0] {
        0x00 => {
            let mut len = [0u8; 1];
            read_exact(recv, &mut len).await?;
            encoded[1] = len[0];
            filled += 1;
            len[0] as usize + 2
        }
        0x01 => 6,
        0x02 => 18,
        0xFF => 0,
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "неизвестный тег адреса Connect-заголовка",
            ));
        }
    };
    read_exact(recv, &mut encoded[filled..filled + body_len]).await?;
    let (addr, _) = wire::parse_address(&encoded[..filled + body_len])?;
    Ok(addr)
}

/// Эхо-цикл туннеля (после заголовка).
async fn tcp_echo_loop(
    send: &mut quinn::SendStream,
    recv: &mut RecvStream,
    events: &EventSink,
) -> Result<()> {
    let mut buf = [0u8; 4096];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                let _ = events.send(ServerEvent::Echo(buf[..n].to_vec()));
                send.write_all(&buf[..n])
                    .await
                    .map_err(crate::errmap::map_write_error)?;
            }
            Ok(None) => {
                // FIN клиента (дроп [`crate::TcpWriteHalf`] → quinn
                // `SendStream::drop` → `finish()`).
                let _ = events.send(ServerEvent::ClientFin);
                return Ok(());
            }
            Err(_) => return Ok(()), // сброс — для харнесса не ошибка
        }
    }
}

/// UDP-сервер харнесса: эхо Packet-кадров (тот же ASSOC_ID —
/// клиентский диспетчер маршрутизирует сессию).
async fn udp_server(endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            drain_auth(&conn).await;
            while let Ok(dg) = conn.read_datagram().await {
                let Ok(pkt) = wire::parse_packet(&dg) else {
                    continue;
                };
                // Эхо-кадр: тот же ASSOC_ID/PKT_ID, не-фрагментированный,
                // адрес — как у принятого фрагмента.
                let mut frame = Vec::with_capacity(dg.len());
                if wire::encode_packet(
                    pkt.assoc_id,
                    pkt.pkt_id,
                    1,
                    0,
                    &pkt.address,
                    pkt.data,
                    &mut frame,
                )
                .is_err()
                {
                    break;
                }
                if conn.send_datagram(frame.into()).is_err() {
                    break;
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Инкрементальное чтение потоковых полей
// ---------------------------------------------------------------------------

async fn read_exact(recv: &mut RecvStream, buf: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match recv.read(&mut buf[filled..]).await {
            Ok(Some(0)) | Ok(None) => {
                return Err(Error::new(ErrorKind::Truncated, "stream ended"));
            }
            Ok(Some(n)) => filled += n,
            Err(e) => return Err(crate::errmap::map_read_error(e)),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Клиентская половина харнесса
// ---------------------------------------------------------------------------

/// Тестовый верификатор, принимающий ЛЮБОЙ сертификат (прецедент
/// `aeris-hysteria2` M-16д — только юнит-тесты крейта).
#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS-конфиг клиента харнесса (верификатор «любой»; ALPN — пусто: сервер
/// харнесса ALPN не требует).
fn harness_tls() -> Arc<rustls::ClientConfig> {
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("дефолтные протоколы доступны")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth(),
    )
}

/// Опции клиента харнесса: heartbeat отключён (ноль — QUIC keep-alive
/// 10s остаётся; петля короткая), ALPN пусто.
fn harness_options() -> ConnectOptions {
    ConnectOptions::new("localhost", TEST_UUID, "harness-password")
        .expect("опции харнесса")
        .with_alpn(Vec::new())
        .with_heartbeat(Duration::ZERO)
}

/// Пары (эндпоинт сервера, приёмник событий) для тестов.
fn spawn_server(
    kind: ServerKind,
) -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<ServerEvent>,
    Endpoint,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (certs, key) = self_signed();
    let server_config =
        quinn::ServerConfig::with_single_cert(certs, key).expect("серверный конфиг");
    let endpoint = Endpoint::server(server_config, "127.0.0.1:0".parse().expect("static"))
        .expect("серверный эндпоинт");
    let addr = endpoint.local_addr().expect("адрес сервера");
    match kind {
        ServerKind::Tcp => tokio::spawn(tcp_server(endpoint.clone(), tx)),
        ServerKind::Udp => tokio::spawn(udp_server(endpoint.clone())),
    };
    (addr, rx, endpoint)
}

enum ServerKind {
    Tcp,
    Udp,
}

/// Подключение клиента харнесса к серверу (полный путь крейта: QUIC +
/// TLS + auth-кадр; таймаут — HARNESS_TIMEOUT).
async fn connect_harness(addr: SocketAddr) -> crate::TuicConnection {
    let opts = harness_options();
    tokio::time::timeout(HARNESS_TIMEOUT, crate::connect(addr, harness_tls(), &opts))
        .await
        .expect("коннект не завис")
        .expect("коннект успешен")
}

/// Ожидание события сервера с таймаутом.
async fn next_event(rx: &mut tokio::sync::mpsc::UnboundedReceiver<ServerEvent>) -> ServerEvent {
    tokio::time::timeout(HARNESS_TIMEOUT, rx.recv())
        .await
        .expect("событие сервера не зависло")
        .expect("канал сервера жив")
}

// ---------------------------------------------------------------------------
// TCP: роуд-трип полов сплита
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tcp_split_roundtrip() {
    let (addr, mut events, server) = spawn_server(ServerKind::Tcp);
    let conn = connect_harness(addr).await;

    let session = conn
        .dial_tcp(&Address::domain("example.test", 443).expect("адрес"))
        .await
        .expect("дial TCP-сессии");
    // Сервер разобрал Connect-заголовок: адрес дошёл.
    match next_event(&mut events).await {
        ServerEvent::Request(a) => assert_eq!(a, "example.test:443"),
        other => panic!("ожидался TCP-запрос, получен: {other:?}"),
    }

    let (mut read_half, mut write_half) = session.split();

    // Клиент → сервер → клиент (эхо): запись write-половиной, приём
    // read-половиной.
    write_half
        .write(b"ping-1")
        .await
        .expect("запись половинной");
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(HARNESS_TIMEOUT, read_half.read(&mut buf))
        .await
        .expect("чтение не зависло")
        .expect("чтение успешно");
    assert_eq!(&buf[..n], b"ping-1");

    // Второй раунд — направления независимы.
    write_half.write(b"ping-2").await.expect("запись 2");
    let n = tokio::time::timeout(HARNESS_TIMEOUT, read_half.read(&mut buf))
        .await
        .expect("чтение 2 не зависло")
        .expect("чтение 2 успешно");
    assert_eq!(&buf[..n], b"ping-2");

    // Сервер видел оба сообщения.
    assert!(matches!(
        next_event(&mut events).await,
        ServerEvent::Echo(_)
    ));
    drop(server);
}

#[tokio::test]
async fn tcp_write_half_drop_sends_fin() {
    let (addr, mut events, server) = spawn_server(ServerKind::Tcp);
    let conn = connect_harness(addr).await;

    let session = conn
        .dial_tcp(&Address::domain("example.test", 443).expect("адрес"))
        .await
        .expect("дial TCP-сессии");
    let _request = next_event(&mut events).await;
    let (_read_half, write_half) = session.split();

    // Дроп write-половины → quinn `SendStream::drop` → `finish()` → FIN.
    drop(write_half);
    match next_event(&mut events).await {
        ServerEvent::ClientFin => {}
        other => panic!("ожидался FIN клиента, получен: {other:?}"),
    }
    drop(server);
}

#[tokio::test]
async fn tcp_read_half_drop_keeps_write_independent() {
    let (addr, mut events, server) = spawn_server(ServerKind::Tcp);
    let conn = connect_harness(addr).await;

    let session = conn
        .dial_tcp(&Address::domain("example.test", 443).expect("адрес"))
        .await
        .expect("дial TCP-сессии");
    let _request = next_event(&mut events).await;
    let (read_half, mut write_half) = session.split();

    // Дроп read-половины: приём прекращается, ЗАПИСЬ живёт независимо.
    drop(read_half);
    write_half
        .write(b"still-writing")
        .await
        .expect("запись после дропа приёма");
    match next_event(&mut events).await {
        ServerEvent::Echo(bytes) => assert_eq!(bytes, b"still-writing"),
        other => panic!("ожидалось эхо, получено: {other:?}"),
    }
    drop(server);
}

// ---------------------------------------------------------------------------
// UDP: роуд-трип полов сплита + дерегистрация
// ---------------------------------------------------------------------------

#[tokio::test]
async fn udp_split_roundtrip() {
    let (addr, _events, server) = spawn_server(ServerKind::Udp);
    let conn = connect_harness(addr).await;

    // Менеджер сессий — из соединения (режим Native — дефолт опций;
    // heartbeat отключён — петля короткая).
    let manager: &Arc<UdpSessionManager> = conn.udp();
    let session = manager.new_session().expect("новая UDP-сессия");
    let (send_half, mut recv_half) = session.split();

    let dest = Address::ipv4([127, 0, 0, 1], 5353);
    send_half
        .send(&dest, b"udp-ping")
        .await
        .expect("отправка половинной");
    let recv = tokio::time::timeout(HARNESS_TIMEOUT, recv_half.recv())
        .await
        .expect("приём не завис")
        .expect("приём успешен");
    assert_eq!(recv.data, b"udp-ping");
    assert_eq!(recv.address.to_display(), "127.0.0.1:5353");

    // Вторая датаграмма — состояние полов переиспользуется.
    send_half
        .send(&dest, b"udp-ping-2")
        .await
        .expect("отправка 2");
    let recv = tokio::time::timeout(HARNESS_TIMEOUT, recv_half.recv())
        .await
        .expect("приём 2 не завис")
        .expect("приём 2 успешен");
    assert_eq!(recv.data, b"udp-ping-2");
    drop(server);
}

#[tokio::test]
async fn udp_send_half_drop_deregisters() {
    let (addr, _events, server) = spawn_server(ServerKind::Udp);
    let conn = connect_harness(addr).await;

    let manager: &Arc<UdpSessionManager> = conn.udp();
    assert_eq!(manager.session_count(), 0);
    let session = manager.new_session().expect("новая UDP-сессия");
    assert_eq!(manager.session_count(), 1);

    let (send_half, recv_half) = session.split();
    // Сплит ДЕРЕГИСТРАЦИЮ НЕ выполняет (оригинал разоружён — NO-OP Drop).
    assert_eq!(manager.session_count(), 1);

    // Дроп send-половины — дерегистрация (семантика референса `Close()`).
    drop(send_half);
    assert_eq!(manager.session_count(), 0);
    // recv-половина жива (канал приёма цел — сообщения в очереди остались бы).
    drop(recv_half);
    drop(server);
}
