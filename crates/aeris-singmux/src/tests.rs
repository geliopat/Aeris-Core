//! Интероп-тесты `aeris-singmux` (клиент ↔ сервер-фейк по той же
//! wire-грамматике — паритет-гейт среза 12-41).
//!
//! Серверная сторона строится ИЗ ТЕХ ЖЕ сессий (`::server`):
//! грамматики не дублируются, но и не разделяются с REALITY-
//! пиром — точность wire подтверждена спеками в доках модулей.
//!
//! # Семантика smux v1 (паритет эталона)
//!
//! FIN симметричный: запись ПОСЛЕ чужого FIN — ошибка
//! («passive closing», `stream.go:392-394`); поэтому smux-фейк
//! эхоит ПОТОКОВО (чанк → эхо-чанк), а тест читает ответ ДО
//! закрытия своей стороны записи. yamux поддерживает
//! полузакрытие (FIN закрывает только запись) — его фейк может
//! читать до EOF и писать ответ.
//!
//! h2mux: `Accept` в крейте нет (h2mux — клиент-обёртка), фейк
//! строится РУЧНОЙ h2-фрейминг-логикой (профиль `clientConn`:
//! ПЕРВЫЙ DATA = `StreamRequest`, ответ = байт статуса + payload).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::h2mux::H2MuxSession;
use crate::negotiation::NegotiatedStream;
use crate::padding::PaddedStream;
use crate::pool::{Client, ClientOptions, ConnFactory};
use crate::protocol::{
    Address, ByteCursor, PROTOCOL_H2MUX, Protocol, StreamRequest, decode_stream_response,
};
use crate::session::{BoxStreamFuture, BoxedStream, Session, Stream};
use crate::smux::SmuxSession;
use crate::yamux::YamuxSession;

/// Ёмкость тестовых duplex-потоков.
const DUPLEX: usize = 1 << 16;

/// smux-фейк: потоковое эхо (чанк → эхо-чанк; EOF → FIN).
/// Паритет-ограничение smux v1: после чужого FIN запись
/// невозможна, поэтому эхо идёт ПО МЕРЕ чтения.
fn spawn_smux_echo(server: SmuxSession) {
    tokio::spawn(async move {
        loop {
            let mut stream = match server.accept().await {
                Ok(stream) => stream,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break, // EOF клиента.
                        Ok(read) => {
                            if stream.write_all(&buf[..read]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
}

/// h2mux-фейк: эхо до EOF + ответ (полузакрытие разрешено).
fn spawn_yamux_echo(server: YamuxSession) {
    tokio::spawn(async move {
        loop {
            let mut stream = match server.accept().await {
                Ok(stream) => stream,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut input = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(read) => input.extend_from_slice(&buf[..read]),
                        Err(_) => break,
                    }
                }
                let _ = stream.write_all(&input).await;
                let _ = stream.shutdown().await;
            });
        }
    });
}

// Константы h2-кадров фейка (RFC 7540 — паритет модуля h2mux).
/// DATA.
const FAKE_FRAME_DATA: u8 = 0;
/// HEADERS.
const FAKE_FRAME_HEADERS: u8 = 1;
/// SETTINGS.
const FAKE_FRAME_SETTINGS: u8 = 4;
/// END_STREAM (DATA) / ACK (SETTINGS).
const FAKE_FLAG_END_STREAM: u8 = 0x1;
/// ACK (SETTINGS).
const FAKE_FLAG_ACK: u8 = 0x1;
/// END_HEADERS.
const FAKE_FLAG_END_HEADERS: u8 = 0x4;
/// `:status 200` — индекс статической таблицы HPACK (паритет
/// захвата пробника).
const FAKE_STATUS_200: u8 = 0x88;
/// `:status 404` — индекс 13 (тест отказа хендшейка).
const FAKE_STATUS_404: u8 = 0x8D;

/// h2-кадр для фейка: 9-байтовый заголовок + полезная нагрузка.
fn h2_frame(ftype: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    out.push((payload.len() >> 16) as u8);
    out.push((payload.len() >> 8) as u8);
    out.push(payload.len() as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Один кадр h2 (заголовок + полезная нагрузка); `None` — конец
/// соединения.
async fn h2_read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut header = [0u8; 9];
    reader.read_exact(&mut header).await.ok()?;
    let len =
        (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await.ok()?;
    }
    let sid = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    Some((header[3], header[4], sid, payload))
}

/// h2mux-фейк-серверная сторона (ручной h2-фрейминг — `Accept` в
/// крейте нет, h2mux клиент-обёртка): читает преамбул, отвечает
/// SETTINGS, на HEADERS — `:status` (параметр); ПЕРВЫЙ DATA несёт
/// `StreamRequest` (проверяется при `expected_request`), ответ =
/// байт статуса 0 + эхо payload (паритет `clientConn`: Write/Read
/// `StreamRequest`/`StreamResponse`).
async fn h2mux_fake_server<R, W>(
    mut reader: R,
    mut writer: W,
    expected_request: Option<Vec<u8>>,
    status_byte: u8,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // h2-префикс клиента.
    let mut preface = [0u8; 24];
    if reader.read_exact(&mut preface).await.is_err() {
        return;
    }
    debug_assert_eq!(&preface[..], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let mut settings_sent = false;
    let mut body = Vec::new();
    while let Some((ftype, flags, sid, payload)) = h2_read_frame(&mut reader).await {
        match ftype {
            FAKE_FRAME_SETTINGS => {
                if flags & FAKE_FLAG_ACK == 0 && !settings_sent {
                    settings_sent = true;
                    let settings = h2_frame(FAKE_FRAME_SETTINGS, 0, 0, &[]);
                    if writer.write_all(&settings).await.is_err() {
                        break;
                    }
                }
            }
            FAKE_FRAME_HEADERS => {
                // :status — параметр (0x88 = 200, паритет пробника).
                let response = h2_frame(
                    FAKE_FRAME_HEADERS,
                    FAKE_FLAG_END_HEADERS,
                    sid,
                    &[status_byte],
                );
                if writer.write_all(&response).await.is_err() {
                    break;
                }
            }
            FAKE_FRAME_DATA => {
                body.extend_from_slice(&payload);
                if flags & FAKE_FLAG_END_STREAM != 0 {
                    // ПЕРВЫЙ DATA = StreamRequest (паритет
                    // `clientConn.Write`): проверяем и срезаем.
                    if let Some(expected) = &expected_request {
                        if !body.starts_with(expected) {
                            // Расхождение — эха нет: тест упадёт
                            // на чтении клиента.
                            break;
                        }
                        body.drain(..expected.len());
                    }
                    let mut response = vec![0u8];
                    response.extend_from_slice(&body);
                    let frame = h2_frame(FAKE_FRAME_DATA, FAKE_FLAG_END_STREAM, sid, &response);
                    if writer.write_all(&frame).await.is_err() {
                        break;
                    }
                    break; // один стрим на фейк.
                }
            }
            _ => {}
        }
    }
}

/// half-адаптер для серверного фейка пула: ReadHalf+WriteHalf
/// обратно в один `AsyncRead + AsyncWrite`.
struct Halves<A, B> {
    read: A,
    write: B,
}

impl<A: AsyncRead + Unpin, B: AsyncWrite + Unpin> AsyncRead for Halves<A, B> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<A: AsyncRead + Unpin, B: AsyncWrite + Unpin> AsyncWrite for Halves<A, B> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

use std::pin::Pin;
use std::task::Poll;

#[tokio::test]
async fn smux_echo_round_trip() {
    let (client_half, server_half) = tokio::io::duplex(DUPLEX);
    let client = SmuxSession::client(client_half);
    let server = SmuxSession::server(server_half);
    spawn_smux_echo(server);

    let mut stream = client.open().await.expect("smux open");
    stream.write_all(b"ping").await.expect("smux write");
    // smux v1 без полузакрытия: ответ ЧИТАЕМ до закрытия записи.
    let mut out = [0u8; 4];
    stream.read_exact(&mut out).await.expect("smux read");
    assert_eq!(&out, b"ping");
    stream.shutdown().await.expect("smux fin");
}

#[tokio::test]
async fn smux_concurrent_streams_echo() {
    let (client_half, server_half) = tokio::io::duplex(DUPLEX);
    let client = Arc::new(SmuxSession::client(client_half));
    let server = SmuxSession::server(server_half);
    spawn_smux_echo(server);

    // Три параллельных стрима: разнесённые ID + независимые эхо.
    let mut tasks = Vec::new();
    for index in 0u8..3 {
        let client = Arc::clone(&client);
        tasks.push(tokio::spawn(async move {
            let payload = format!("stream-{index}");
            let mut stream = client.open().await.expect("open");
            stream.write_all(payload.as_bytes()).await.expect("write");
            let mut out = vec![0u8; payload.len()];
            stream.read_exact(&mut out).await.expect("read");
            assert_eq!(out, payload.as_bytes());
            stream.shutdown().await.expect("fin");
        }));
    }
    for task in tasks {
        task.await.expect("таск стрима");
    }
}

#[tokio::test]
async fn yamux_echo_and_half_close() {
    let (client_half, server_half) = tokio::io::duplex(DUPLEX);
    let client = YamuxSession::client(client_half);
    let server = YamuxSession::server(server_half);
    spawn_yamux_echo(server);

    let mut stream = client.open().await.expect("yamux open");
    stream.write_all(b"ping").await.expect("yamux write");
    // FIN — полузакрытие: чтение остаётся открытым (паритет
    // CloseWrite форка; ответ пира должен дойти).
    stream.shutdown().await.expect("yamux fin");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.expect("yamux read");
    assert_eq!(out, b"ping");
}

#[tokio::test]
async fn yamux_large_payload_fragments_by_window() {
    let (client_half, server_half) = tokio::io::duplex(DUPLEX);
    let client = YamuxSession::client(client_half);
    let server = YamuxSession::server(server_half);
    spawn_yamux_echo(server);

    // 512 KB > окна 256 KB: запись фрагментируется, эхо
    // возвращается после окон-апдейтов чтения сервера.
    let payload: Vec<u8> = (0..512 * 1024).map(|index| (index % 251) as u8).collect();
    let mut stream = client.open().await.expect("yamux open");
    stream.write_all(&payload).await.expect("large write");
    stream.shutdown().await.expect("large fin");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.expect("large read");
    assert_eq!(out, payload);
}

#[tokio::test]
async fn padding_frames_round_trip() {
    let (a, b) = tokio::io::duplex(DUPLEX);
    let mut writer = PaddedStream::new(a);
    writer.write_all(b"data").await.expect("padded write");
    drop(writer);
    let mut reader = PaddedStream::new(b);
    let mut out = vec![0u8; 4];
    reader.read_exact(&mut out).await.expect("padded read");
    assert_eq!(&out, b"data");
}

/// AUD-T3B-04 регрессия (офлайн-модель аудита): 16 кадров
/// `00 01 01 00 41` + 256 нулей, буфер вызывающего 3 байта.
/// ЛИМИТ паддинга исчерпывается на ЗАГОЛОВКЕ 16-го кадра —
/// прежняя проверка прозрачного пути срабатывала ДО чтения тела
/// 16-го кадра: данные + PAD-нули уходили в декодер мультиплексора
/// (кадр 16 → `[65,0,0]` вместо `[65]`). Каждый кадр обязан
/// отдать РОВНО свой байт данных; после лимита — честный
/// прозрачный путь.
#[tokio::test]
async fn padding_limit_never_leaks_sixteenth_frame_body() {
    let mut wire: Vec<u8> = Vec::new();
    for _ in 0..16 {
        // data_len=1, pad_len=256, данные 'A' (0x41).
        wire.extend_from_slice(&[0x00, 0x01, 0x01, 0x00, 0x41]);
        wire.extend(std::iter::repeat_n(0u8, 256)); // pad-нули
    }
    // Прозрачный хвост после лимита (проверяет, что путь НЕ
    // блокируется после 16-го кадра).
    wire.extend_from_slice(b"RAW!");
    let (mut writer, reader) = tokio::io::duplex(DUPLEX);
    writer.write_all(&wire).await.expect("wire");
    drop(writer); // EOF после хвоста.

    let mut reader = PaddedStream::new(reader);
    let mut buf = [0u8; 3];
    for frame in 1..=16 {
        let n = reader.read(&mut buf).await.expect("frame read");
        assert_eq!(n, 1, "кадр {frame}: ровно 1 байт данных (PAD не утекает)");
        assert_eq!(buf[0], 0x41, "кадр {frame}: байт данных 'A'");
    }
    // Прозрачный путь после лимита: хвост идёт как есть.
    let mut tail = [0u8; 8];
    let n = reader.read(&mut tail).await.expect("transparent tail");
    assert_eq!(&tail[..n], b"RAW!", "после лимита — прозрачный путь");
}

#[tokio::test]
async fn negotiation_header_prefixes_first_write() {
    let (a, b) = tokio::io::duplex(DUPLEX);
    // Заголовок версии 1 с паддингом: [1][0][1][0][5] + 5 нулей.
    let mut writer = NegotiatedStream::new(a, vec![1, 0, 1, 0, 5, 0, 0, 0, 0, 0]);
    writer
        .write_all(b"payload")
        .await
        .expect("negotiated write");
    drop(writer);
    let mut reader = b;
    let mut buf = [0u8; 17];
    reader.read_exact(&mut buf).await.expect("negotiated read");
    assert_eq!(
        buf,
        [
            1, 0, 1, 0, 5, 0, 0, 0, 0, 0, b'p', b'a', b'y', b'l', b'o', b'a', b'd'
        ]
    );
}

#[tokio::test]
async fn pool_reuses_idle_session() {
    // Фабрика: каждый диал — новый duplex + smux echo-сервер;
    // счётчик диалов = число underlying-соединений. Фейк
    // сначала ПРОПУСКАЕТ переговорный заголовок (паритет
    // `server.go:52`: сервер читает Request из сырого conn до
    // сессии). Чтение заголовка — в ФОНОВОМ таске: заголовок
    // шлётся только после создания клиентской сессии, поэтому
    // фабрика не может ждать его внутри себя (иначе circular
    // wait: фабрика → сессия → фабрика).
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    let closure = move |timeout: Duration| -> BoxStreamFuture<'static> {
        let _ = timeout; // дедлайн применяет фабрика-сайт.
        let counter = Arc::clone(&counter_clone);
        Box::pin(async move {
            let (client_half, server_half) = tokio::io::duplex(DUPLEX);
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut server_read, server_write) = tokio::io::split(server_half);
                // Переговорный заголовок версии 0: 2 байта.
                let mut header = [0u8; 2];
                if server_read.read_exact(&mut header).await.is_err() {
                    return;
                }
                let server = SmuxSession::server(Halves {
                    read: server_read,
                    write: server_write,
                });
                spawn_smux_echo(server);
            });
            Ok(Box::new(client_half) as Box<dyn Stream>)
        })
    };
    let factory: ConnFactory<'static> = Box::leak(Box::new(closure));

    let options = ClientOptions {
        protocol: Protocol::Smux,
        ..ClientOptions::default()
    };
    let client = Client::new(factory, options).expect("client");

    // Первый стрим: сессии нет → offerNew. `Box<dyn Stream>` не
    // несёт AsyncRead/AsyncWrite — обёртка [`BoxedStream`].
    let mut first = BoxedStream::new(client.open_stream().await.expect("first stream"));
    first.write_all(b"one").await.expect("first write");
    let mut out = [0u8; 3];
    first.read_exact(&mut out).await.expect("first read");
    assert_eq!(&out, b"one");
    first.shutdown().await.expect("first fin");
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    drop(first);

    // FIN первого стрима дошёл → NumStreams==0 → вторая сессия
    // НЕ создаётся (паритет offer:176-179).
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = BoxedStream::new(client.open_stream().await.expect("second stream"));
    second.write_all(b"two").await.expect("second write");
    let mut out = [0u8; 3];
    second.read_exact(&mut out).await.expect("second read");
    assert_eq!(&out, b"two");
    assert_eq!(counter.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn h2mux_echo_round_trip_with_status_byte() {
    // Интероп-фейк h2mux: CONNECT → :status 200 → DATA
    // (StreamRequest проверяется фейком) → эхо «байт статуса 0 +
    // payload» (паритет `clientConn` Read/Write).
    let (client_half, server_half) = tokio::io::duplex(DUPLEX);
    let request = StreamRequest {
        udp: false,
        address: Address::Domain("example.com".into()),
        port: Some(80),
        packet_addr: false,
    };
    let expected_request = request.encode().unwrap();
    let (reader, writer) = tokio::io::split(server_half);
    let fake = tokio::spawn(h2mux_fake_server(
        reader,
        writer,
        Some(expected_request.clone()),
        FAKE_STATUS_200,
    ));
    let session = H2MuxSession::client(client_half, Duration::from_secs(2));
    let mut stream = BoxedStream::new(session.open().await.expect("h2mux open"));
    assert_eq!(session.num_streams(), 1);
    let mut payload = expected_request;
    payload.extend_from_slice(b"HELLO-H2MUX");
    stream.write_all(&payload).await.expect("h2mux write");
    // Полузакрытие: FIN отключает только запись, чтение открыто
    // (паритет CloseWrite `client.go:92-97`).
    stream.shutdown().await.expect("h2mux fin");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.expect("h2mux read");
    // Паритет `clientConn.readResponse`: ПЕРВЫЙ байт — статус
    // `StreamResponse`, хвост — payload цели.
    let mut cursor = ByteCursor::new(&out);
    let response = decode_stream_response(&mut cursor).expect("байт статуса ответа");
    assert_eq!(response.status, 0);
    assert_eq!(cursor.remainder(), b"HELLO-H2MUX");
    // Стрим дожат: удалённый FIN + наша END_STREAM → из реестра.
    assert_eq!(session.num_streams(), 0);
    fake.await.expect("таск фейка");
}

#[tokio::test]
async fn h2mux_open_times_out_without_200() {
    // Пир молчит: хендшейк 200 отменён дедлайном сессии (паритет
    // `Open(tcpTimeout)` → `time.After`, `h2mux.go:212-219`).
    let (client_half, server_half) = tokio::io::duplex(DUPLEX);
    tokio::spawn(async move {
        // Читаем байты клиента, но ОТВЕЧАЕМ НИЧЕГО (пир молчит).
        let mut peer = server_half;
        let mut buffer = vec![0u8; 4096];
        let _ = peer.read(&mut buffer).await;
        // Держим соединение живым до конца теста.
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let session = H2MuxSession::client(client_half, Duration::from_millis(300));
    let error = match session.open().await {
        Err(error) => error,
        Ok(_) => panic!("молчащий пир должен привести к тайм-ауту open"),
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    // Провалившийся стрим сжат (RST + реестр), сессия жива.
    assert_eq!(session.num_streams(), 0);
    assert!(!session.is_closed());
}

#[tokio::test]
async fn h2mux_open_rejects_non_200_status() {
    // Пир отвечает :status 404 (индекс 0x8D): честная ошибка
    // хендшейка (паритет `h2mux.go:225-228`); сессия живёт.
    let (client_half, server_half) = tokio::io::duplex(DUPLEX);
    let (reader, writer) = tokio::io::split(server_half);
    tokio::spawn(h2mux_fake_server(reader, writer, None, FAKE_STATUS_404));
    let session = H2MuxSession::client(client_half, Duration::from_secs(2));
    let error = match session.open().await {
        Err(error) => error,
        Ok(_) => panic!("пир с :status 404 должен быть отклонён"),
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error.to_string().contains("404"),
        "ошибка несёт статус пира: {error}"
    );
    assert_eq!(session.num_streams(), 0);
    assert!(!session.is_closed());
}

#[tokio::test]
async fn pool_h2mux_round_trip() {
    // Пул + h2mux: переговорный заголовок `0002` (захват пробника)
    // → h2-преамбул сессии → стрим с проверенным StreamRequest.
    let request = StreamRequest {
        udp: false,
        address: Address::Domain("example.com".into()),
        port: Some(80),
        packet_addr: false,
    };
    let expected_request = request.encode().unwrap();
    let expected_clone = expected_request.clone();
    let closure = move |_timeout: Duration| -> BoxStreamFuture<'static> {
        let expected = expected_clone.clone();
        Box::pin(async move {
            let (client_half, server_half) = tokio::io::duplex(DUPLEX);
            tokio::spawn(async move {
                let (mut server_read, server_write) = tokio::io::split(server_half);
                // Переговорный заголовок версии 0 (h2mux): 2 байта
                // `[0x00, PROTOCOL_H2MUX]` (паритет захвата `0002`).
                let mut header = [0u8; 2];
                if server_read.read_exact(&mut header).await.is_err() {
                    return;
                }
                assert_eq!(header, [0x00, PROTOCOL_H2MUX]);
                h2mux_fake_server(server_read, server_write, Some(expected), FAKE_STATUS_200).await;
            });
            Ok(Box::new(client_half) as Box<dyn Stream>)
        })
    };
    let factory: ConnFactory<'static> = Box::leak(Box::new(closure));
    let options = ClientOptions {
        protocol: Protocol::H2Mux,
        ..ClientOptions::default()
    };
    let client = Client::new(factory, options).expect("client");
    let mut stream = BoxedStream::new(client.open_stream().await.expect("h2mux stream"));
    let mut payload = expected_request;
    payload.extend_from_slice(b"POOL-H2MUX");
    stream.write_all(&payload).await.expect("h2mux write");
    stream.shutdown().await.expect("h2mux fin");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.expect("h2mux read");
    // Паритет `clientConn.readResponse`: байт статуса + payload.
    let mut cursor = ByteCursor::new(&out);
    let response = decode_stream_response(&mut cursor).expect("байт статуса ответа");
    assert_eq!(response.status, 0);
    assert_eq!(cursor.remainder(), b"POOL-H2MUX");
}

#[tokio::test]
async fn pool_refuses_stream_on_closed_session_honestly() {
    // Фабрика, возвращающая ошибку диала: пул честно отказывает
    // после ретрая ×2 (паритет openStream:127-137).
    let closure = |_timeout: Duration| -> BoxStreamFuture<'static> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "тестовый отказ диала",
            ))
        })
    };
    let factory: ConnFactory<'static> = Box::leak(Box::new(closure));
    let options = ClientOptions {
        protocol: Protocol::Yamux,
        ..ClientOptions::default()
    };
    let client = Client::new(factory, options).expect("client");
    let error = match client.open_stream().await {
        Err(error) => error,
        Ok(_) => panic!("пул должен отказывать"),
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
}
