//! M-16д: тесты полов сплита ([`crate::TcpSession::split`] /
//! [`crate::UdpSession::split`]) над РЕАЛЬНОЙ QUIC-петлёй (loopback).
//!
//! Почему внутри крейта (`#[cfg(test)]`, а не `tests/`):
//! [`TcpSession::handshake`] — `pub(crate)` (серверная часть протокола не
//! экспортируется), поэтому харнесс живёт здесь.
//!
//! HARNESS (тестовый код, НЕ паритет-референс):
//! * сервер — `quinn::Endpoint::server` с само-подписанным сертификатом
//!   (rcgen, dev-зависимость); TCP-половина говорит фреймы
//!   ([`crate::frame::encode_tcp_response`] / инкрементальный разбор
//!   запроса `0x401 + addr + pad`) и эхо-цикл после ответа; UDP-половина
//!   эхо-ретранслирует сырые датаграммы (клиентский диспетчер декодирует
//!   фрейм сам — фрейминг серверу не нужен);
//! * клиент — `quinn::Endpoint::client` + [`crate::testutil::test_tls_config`]
//!   (верификатор «принимает любой» — только юнит-тесты крейта).
//!
//! События сервера идут в `mpsc`-канал (адрес запроса, эхо-байты, FIN от
//! клиента, сырые датаграммы) — проверки детерминированные, без сна.

use std::net::SocketAddr;
use std::time::Duration;

use quinn::{Endpoint, RecvStream};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::frame;
use crate::tcp::TcpSession;
use crate::udp::UdpSessionManager;
use crate::varint;
use crate::{Error, ErrorKind, OsRng, Result};

/// Таймаут любой операции харнесса (локальная петля — щедрый, но конечный).
const HARNESS_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// События сервера (наблюдаемость для детерминированных проверок)
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum ServerEvent {
    /// Адрес из TCP-запроса (`0x401`-фрейм разобран сервером).
    Request(String),
    /// Байты, полученные сервером после успешного ответа (эхо-туннель).
    Echo(Vec<u8>),
    /// Клиент закрыл запись (FIN — дроп [`crate::TcpWriteHalf`]).
    ClientFin,
}

type EventSink = tokio::sync::mpsc::UnboundedSender<ServerEvent>;

// ---------------------------------------------------------------------------
// Серверные лупы харнесса
// ---------------------------------------------------------------------------

/// Self-signed сертификат `localhost` + ключ (rcgen — dev-зависимость).
fn self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let out = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen тестовый сертификат");
    let cert = CertificateDer::from(out.cert.der().to_vec());
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(out.signing_key.serialize_der()));
    (vec![cert], key)
}

/// TCP-сервер харнесса: на каждый би-стрим — разбор запрос-фрейма,
/// успешный ответ, затем эхо-цикл (байты клиента → обратно; FIN → событие).
async fn tcp_server(endpoint: Endpoint, events: EventSink) {
    while let Some(incoming) = endpoint.accept().await {
        let events = events.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(()) = handle_tcp_stream(&mut send, &mut recv, &events).await else {
                    break;
                };
            }
        });
    }
}

async fn handle_tcp_stream(
    send: &mut quinn::SendStream,
    recv: &mut RecvStream,
    events: &EventSink,
) -> Result<()> {
    // Запрос: [varint]0x401 + [varint]addrLen + addr + [varint]padLen + pad.
    let frame_type = read_varint(recv).await?;
    if frame_type != frame::FRAME_TYPE_TCP_REQUEST {
        return Err(Error::new(ErrorKind::InvalidFrame, "unexpected frame type"));
    }
    let addr_len = read_varint(recv).await?;
    if addr_len == 0 || addr_len > frame::MAX_ADDRESS_LENGTH as u64 {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "addr len out of range",
        ));
    }
    let mut addr = vec![0u8; addr_len as usize];
    read_exact(recv, &mut addr).await?;
    let pad_len = read_varint(recv).await?;
    if pad_len > frame::MAX_PADDING_LENGTH as u64 {
        return Err(Error::new(ErrorKind::InvalidFrame, "pad len out of range"));
    }
    let mut pad = vec![0u8; pad_len as usize];
    read_exact(recv, &mut pad).await?;
    // Паддинг читается и отбрасывается (зеркало референса
    // `io.CopyN(io.Discard, ...)` — содержимое не анализируется).
    let _ = pad;

    let _ = events.send(ServerEvent::Request(
        String::from_utf8_lossy(&addr).into_owned(),
    ));

    // Ответ: status=0 (ok), пустое сообщение, пустой паддинг.
    let response = frame::encode_tcp_response(true, "", &[])?;
    send.write_all(&response)
        .await
        .map_err(crate::errmap::map_write_error)?;

    // Эхо-цикл туннеля.
    tcp_echo_loop(send, recv, events).await
}

/// Эхо-цикл туннеля (после успешного ответа).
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

/// UDP-сервер харнесса: эхо-ретрансляция сырых датаграмм.
async fn udp_server(endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            while let Ok(dg) = conn.read_datagram().await {
                // Эхо сырых байт: клиентский диспетчер декодирует фрейм сам.
                if conn.send_datagram(dg).is_err() {
                    break;
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Инкрементальный разбор потоковых полей (зеркало tcp.rs-дисциплины)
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

async fn read_varint(recv: &mut RecvStream) -> Result<u64> {
    let mut first = [0u8; 1];
    read_exact(recv, &mut first).await?;
    let width = 1usize << (first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    if width > 1 {
        read_exact(recv, &mut buf[1..width]).await?;
    }
    let (value, _) = varint::parse(&buf[..width])?;
    Ok(value)
}

// ---------------------------------------------------------------------------
// Клиентская половина харнесса
// ---------------------------------------------------------------------------

/// Клиентский эндпоинт (верификатор «любой» — [`crate::testutil`]).
fn client_endpoint() -> Endpoint {
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().expect("static bind addr"))
        .expect("клиентский эндпоинт");
    let tls = crate::testutil::test_tls_config();
    let quic =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic клиентский конфиг");
    // Транспорт дефолтный (петля); датаграммы в quinn 0.11 включены по
    // умолчанию — явной настройки не требуется.
    let config = quinn::ClientConfig::new(std::sync::Arc::new(quic));
    endpoint.set_default_client_config(config);
    endpoint
}

/// Подключение клиента к харнесс-серверу (таймаут — HARNESS_TIMEOUT).
async fn connect(endpoint: &Endpoint, addr: SocketAddr) -> quinn::Connection {
    let connecting = endpoint
        .connect(addr, "localhost")
        .expect("dial харнесс-сервера");
    tokio::time::timeout(HARNESS_TIMEOUT, connecting)
        .await
        .expect("handshake не завис")
        .expect("handshake успешен")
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
    let client = client_endpoint();
    let conn = connect(&client, addr).await;

    let session = TcpSession::handshake(&conn, "example.test:443", &mut OsRng, HARNESS_TIMEOUT)
        .await
        .expect("handshake сессии");
    // Сервер разобрал запрос-фрейм: адрес дошёл.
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
    let client = client_endpoint();
    let conn = connect(&client, addr).await;

    let session = TcpSession::handshake(&conn, "example.test:443", &mut OsRng, HARNESS_TIMEOUT)
        .await
        .expect("handshake сессии");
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
    let client = client_endpoint();
    let conn = connect(&client, addr).await;

    let session = TcpSession::handshake(&conn, "example.test:443", &mut OsRng, HARNESS_TIMEOUT)
        .await
        .expect("handshake сессии");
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
    let client = client_endpoint();
    let conn = connect(&client, addr).await;

    let manager = UdpSessionManager::spawn_with(conn.clone(), None, Box::new(OsRng));
    let session = manager.new_session().expect("новая UDP-сессия");
    let (mut send_half, mut recv_half) = session.split();

    send_half
        .send(b"udp-ping", "127.0.0.1:5353")
        .expect("отправка половинной");
    let recv = tokio::time::timeout(HARNESS_TIMEOUT, recv_half.recv())
        .await
        .expect("приём не завис")
        .expect("приём успешен");
    assert_eq!(recv.data, b"udp-ping");
    assert_eq!(recv.addr, "127.0.0.1:5353");

    // Вторая датаграмма — состояние полов переиспользуется.
    send_half
        .send(b"udp-ping-2", "127.0.0.1:5353")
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
    let client = client_endpoint();
    let conn = connect(&client, addr).await;

    let manager = UdpSessionManager::spawn_with(conn.clone(), None, Box::new(OsRng));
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
