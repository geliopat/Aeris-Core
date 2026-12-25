//! Integration tests for the GUN transport (PROTO-02, P2 срез I).
//!
//! Local h2 server fixture (без TLS — транспорт generic над
//! AsyncRead+AsyncWrite): доказывает паритет запросной головы
//! (метод/путь/заголовки), GUN-фрейминг в обе стороны, склейку чанков
//! через границы DATA-фреймов и fail-closed гейты (статус, битый
//! фрейминг, пустой host).

use std::time::Duration;

use aeris_gun::{Error, GunConfig, gun_connect, service_name_to_path};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Захваченная сервером голова запроса.
#[derive(Debug, Clone)]
struct CapturedHead {
    method: String,
    path: String,
    content_type: String,
    user_agent: String,
}

/// Разбор GUN-чанка из накопленных байт (зеркало приватного декодера
/// крейта — тестовый дубль для серверной стороны фикстуры).
/// Возвращает `(тело, consumed)` либо `None` при нехватке данных.
fn parse_hunk(raw: &[u8]) -> Option<(Vec<u8>, usize)> {
    if raw.len() < 6 {
        return None;
    }
    assert_eq!(raw[0], 0x00, "compressed flag");
    assert_eq!(raw[5], 0x0A, "protobuf tag");
    let declared = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    // uvarint длины.
    let mut body_len = 0usize;
    let mut var_len = 0usize;
    let mut shift = 0u32;
    for (i, &byte) in raw[6..].iter().enumerate() {
        body_len |= ((byte & 0x7F) as usize) << shift;
        var_len = i + 1;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }
    if var_len == 0 {
        return None; // uvarint неполон.
    }
    let total = 6 + var_len + body_len;
    if raw.len() < total {
        return None;
    }
    assert_eq!(declared, 1 + var_len + body_len, "declared length");
    Some((raw[6 + var_len..total].to_vec(), total))
}

/// Кодировка GUN-чанка (зеркало крейтового `encode_hunk`).
fn encode_hunk(data: &[u8]) -> Vec<u8> {
    let mut var_len = 1usize;
    let mut v = data.len();
    while v >= 0x80 {
        v >>= 7;
        var_len += 1;
    }
    let declared = 1 + var_len + data.len();
    let mut frame = vec![0x00];
    frame.extend_from_slice(&(declared as u32).to_be_bytes());
    frame.push(0x0A);
    // uvarint длины тела.
    let mut v = data.len();
    while v >= 0x80 {
        frame.push((v as u8) | 0x80);
        v >>= 7;
    }
    frame.push(v as u8);
    frame.extend_from_slice(data);
    frame
}

/// Режим поведения сервера-фикстуры.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerMode {
    /// 200 + эхо GUN-чанков до полу-закрытия клиента.
    Echo,
    /// 404 (гейт статуса).
    NotFound,
    /// 200 + битый тег в ответном чанке (гейт фрейминга).
    Malformed,
    /// RST_STREAM вместо заголовков ответа — head-стрим умирает (D-54).
    RstBeforeHead,
    /// FIN без заголовков — голова Pending, соединение завершается
    /// драйвом.
    CloseBeforeHead,
    /// 200-голова + немедленный abrupt GOAWAY — стримы клиента
    /// завершаются ошибкой (D-54).
    AbruptAfterHead,
    /// 200-голова + дроп всех ссылок на стрим (неявный RST_STREAM);
    /// соединение живо — ошибка уровня стрима.
    RstAfterHead,
    /// 200 + усечённый чанк (заголовок + часть payload) + EOS.
    TruncatedChunk,
    /// 200-голова + внедрённый в транспорт битый PRIORITY-кадр
    /// (stream ID 0): h2-стек клиента завершает соединение ОШИБКОЙ
    /// (D-54).
    ProtocolViolation,
    /// 200 + эхо до полу-закрытия клиента, затем EOS и чистое закрытие
    /// соединения (FIN).
    CloseAfterEcho,
}

/// Захват головы запроса (общая часть веток фикстуры).
fn capture_head(request: &http::Request<h2::RecvStream>) -> CapturedHead {
    CapturedHead {
        method: request.method().to_string(),
        path: request
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default(),
        content_type: request
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        user_agent: request
            .headers()
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    }
}

/// Запустить h2-сервер-фикстуру; вернуть адрес и хендл с захваченной
/// головой + числом принятых чанков.
async fn spawn_fixture(
    mode: ServerMode,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<(Option<CapturedHead>, usize)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        if mode == ServerMode::ProtocolViolation {
            // Сокет ↔ х2-эндпоинт через duplex: pump-задача гоняет байты
            // в обе стороны и после первого всплеска (рукопожатие/
            // HEADERS) внедряет битый кадр в поток сервер→клиент, минуя
            // парсер h2 (кадр уходит клиенту как «сырой» байты).
            let (da, mut db) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (mut s_read, mut s_write) = tokio::io::split(stream);
                // Битый PRIORITY-кадр со stream ID 0 (RFC 7540 6.5/6.3:
                // обязан рассматриваться как connection error
                // PROTOCOL_ERROR): заголовок 9 байт (len=5, type=1,
                // flags=0, stream=0) + 5-байтный payload (exclusive +
                // dependency stream ID).
                let garbage: [u8; 14] = [
                    0x00, 0x00, 0x05, // длина тела: 5
                    0x01, // тип: PRIORITY
                    0x00, // флаги
                    0x00, 0x00, 0x00, 0x00, // stream ID 0 — запрещён
                    0x00, 0x00, 0x00, 0x00, 0x00, // payload
                ];
                let mut injected = false;
                let mut rb1 = vec![0u8; 8192];
                let mut rb2 = vec![0u8; 8192];
                loop {
                    tokio::select! {
                        r = db.read(&mut rb1) => {
                            match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if s_write.write_all(&rb1[..n]).await.is_err() {
                                        break;
                                    }
                                    if !injected {
                                        // После первого всплеска: внедряем
                                        // битый кадр (детерминированное
                                        // отклонение клиентом — позиция
                                        // не важна: PRIORITY со stream 0
                                        // запрещён в любом месте потока).
                                        injected = true;
                                        let _ = s_write.write_all(&garbage).await;
                                    }
                                }
                            }
                        }
                        r = s_read.read(&mut rb2) => {
                            match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if db.write_all(&rb2[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            });
            let mut connection = h2::server::handshake(da).await.unwrap();
            let Some(Ok((request, mut respond))) = connection.accept().await else {
                return (None, 0);
            };
            let head = capture_head(&request);
            let response = http::Response::builder().status(200u16).body(()).unwrap();
            let _ = respond.send_response(response, false);
            // Один прогон драйва: HEADERS уходят во флеш (pump
            // перешлёт их клиенту до завершения теста).
            let _ = tokio::time::timeout(Duration::from_millis(100), connection.accept()).await;
            // Держим задачу до завершения клиента (его GOAWAY/FIN).
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while connection.accept().await.is_some() {}
            })
            .await;
            return (Some(head), 0);
        }
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let Some(Ok((request, mut respond))) = connection.accept().await else {
            return (None, 0);
        };
        let head = capture_head(&request);
        let status = match mode {
            ServerMode::NotFound => 404,
            _ => 200u16,
        };
        let response = http::Response::builder().status(status).body(()).unwrap();
        let mut chunks = 0usize;
        if mode == ServerMode::NotFound {
            // Статус-гейт: тело не важно, закрываем сразу.
            let _ = respond.send_response(response, true);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while connection.accept().await.is_some() {}
            })
            .await;
            return (Some(head), chunks);
        }
        if mode == ServerMode::RstBeforeHead {
            // RST_STREAM вместо заголовков: head-стрим клиента
            // завершается ошибкой h2-слоя.
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while connection.accept().await.is_some() {}
            })
            .await;
            return (Some(head), chunks);
        }
        if mode == ServerMode::CloseBeforeHead {
            // FIN без заголовков: голова/стрим клиента завершаются
            // драйвом соединения.
            drop(connection);
            return (None, chunks);
        }
        if mode == ServerMode::AbruptAfterHead {
            // 200-голова + немедленный abrupt GOAWAY: стримы клиента
            // завершаются ошибкой (fail-closed пути); соединение
            // закрывается после флеша.
            let _ = respond.send_response(response, false);
            connection.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while connection.accept().await.is_some() {}
            })
            .await;
            return (Some(head), chunks);
        }
        if mode == ServerMode::RstAfterHead {
            // 200-голова + дроп ВСЕХ ссылок на стрим: h2 шлёт неявный
            // RST_STREAM (maybe_cancel, RFC 7540 8.1); соединение
            // остаётся живым — ошибка клиента на уровне стрима.
            // Ссылки: SendStream (из send_response) и RecvStream тела
            // запроса — дропнуть все, иначе ref_count не обнулится.
            let sr = respond.send_response(response, false);
            drop(sr.unwrap());
            drop(request.into_body());
            drop(respond);
            // Один прогон драйва: голова + RST уходят во флеше.
            let _ = tokio::time::timeout(Duration::from_millis(100), connection.accept()).await;
            // Держим соединение живым, пока клиент не завершится.
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while connection.accept().await.is_some() {}
            })
            .await;
            return (Some(head), chunks);
        }
        if mode == ServerMode::TruncatedChunk {
            // 200 + усечённый чанк: заголовок hunk (объявлено 5 байт
            // тела) + лишь 2 байта payload + EOS. Клиент обязан
            // отклонить усечённый чанк на EOF (отклонение от оркл).
            let mut send_stream = match respond.send_response(response, false) {
                Ok(s) => s,
                Err(_) => return (Some(head), chunks),
            };
            let mut partial = encode_hunk(b"abcde");
            partial.truncate(9); // заголовок (7) + 2 из 5 байт payload.
            let _ = send_stream.send_data(Bytes::from(partial), false);
            let _ = send_stream.send_data(Bytes::new(), true); // EOS.
            // Один прогон драйва: кадры уходят во флеш до дропа.
            let _ = tokio::time::timeout(Duration::from_millis(100), connection.accept()).await;
            drop(send_stream);
            return (Some(head), chunks);
        }
        let mut send_stream = match respond.send_response(response, false) {
            Ok(s) => s,
            Err(_) => return (Some(head), chunks),
        };
        let mut recv_stream = request.into_body();
        let mut raw: Vec<u8> = Vec::new();
        // Эхо-цикл: инлайн-драйв соединения. h2::server::Connection —
        // не Future: драйв через `accept()` (ветка select), которая
        // крутит I/O-цикл соединения и детектит его закрытие.
        loop {
            tokio::select! {
                d = recv_stream.data() => {
                    match d {
                        Some(Ok(chunk)) => {
                            // h2-дисциплина: явный возврат ёмкости после
                            // потребления фрейма (иначе окно клиента не
                            // восстанавливается — дедлок > 65535 байт).
                            let len = chunk.len();
                            raw.extend_from_slice(&chunk);
                            let _ = recv_stream.flow_control().release_capacity(len);
                            // Разбор всех полных чанков.
                            while let Some((body, consumed)) = parse_hunk(&raw) {
                                raw.drain(..consumed);
                                chunks += 1;
                                let out = if mode == ServerMode::Malformed {
                                    // Битый тег (не 0x0A).
                                    let mut bad = encode_hunk(&body);
                                    bad[5] = 0x0B;
                                    bad
                                } else {
                                    encode_hunk(&body)
                                };
                                if send_stream.send_data(Bytes::from(out), false).is_err() {
                                    return (Some(head), chunks);
                                }
                            }
                        }
                        Some(Err(_)) => break,
                        None => {
                            // Полу-закрытие клиента: EOS ответа.
                            let _ = send_stream.send_data(Bytes::new(), true);
                            if mode == ServerMode::CloseAfterEcho {
                                // Чистое закрытие соединения: один
                                // прогон драйва, чтобы EOS-кадр ушёл
                                // во флеш до дропа (h2 буферизует
                                // кадры — дроп их теряет).
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(100),
                                    connection.accept(),
                                )
                                .await;
                            }
                            break;
                        }
                    }
                }
                a = connection.accept() => {
                    // Закрытие соединения — выход; новый стрим не
                    // ожидается (фикстура одно-стримная) — отбрасываем.
                    if a.is_none() {
                        break;
                    }
                }
            }
        }
        if mode == ServerMode::CloseAfterEcho {
            // Чистое закрытие соединения (FIN): дроп всего — клиент
            // видит завершение соединения.
            drop(send_stream);
            drop(recv_stream);
            drop(connection);
            return (Some(head), chunks);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while connection.accept().await.is_some() {}
        })
        .await;
        (Some(head), chunks)
    });
    (addr, server)
}

async fn connect_fixture(
    addr: std::net::SocketAddr,
    config: &GunConfig,
) -> aeris_gun::GunStream<TcpStream> {
    let stream = TcpStream::connect(addr).await.unwrap();
    gun_connect(stream, config).await.unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn gun_round_trip_default_service() {
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;

    // Голова запроса: дефолты оркл (путь/заголовки).
    // (Проверяется сервером после раунда.)

    // Запись/чтение чанков.
    stream.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello");

    stream.write_all(b"world").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"world");

    // Полу-закрытие: сервер шлёт EOS; клиентский read → 0 (EOF).
    stream.shutdown().await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "EOF after server EOS");

    // Закрытие соединения: серверный хвост (`accept()`-цикл) завершится
    // только после FIN от клиента — дропаем стрим до ожидания хендла.
    drop(stream);
    let (head, chunks) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    let head = head.expect("head captured");
    assert_eq!(head.method, "POST");
    assert_eq!(head.path, service_name_to_path(""));
    assert_eq!(head.path, "/GunService/Tun");
    assert_eq!(head.content_type, "application/grpc");
    assert_eq!(head.user_agent, "grpc-go/1.36.0");
    assert_eq!(chunks, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn gun_custom_service_and_agent() {
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = GunConfig {
        service_name: "example".to_owned(),
        user_agent: "test-agent/1.0".to_owned(),
        host: "example.invalid:8443".to_owned(),
        ping_interval_secs: 0,
    };
    let mut stream = connect_fixture(addr, &config).await;
    stream.write_all(b"x").await.unwrap();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"x");
    stream.shutdown().await.unwrap();
    drop(stream); // FIN — серверный хвост завершится.
    let (head, _) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    let head = head.expect("head captured");
    assert_eq!(head.path, "/example/Tun");
    assert_eq!(head.user_agent, "test-agent/1.0");
}

#[tokio::test(flavor = "current_thread")]
async fn gun_custom_path_verbatim() {
    // Кастомный путь (начинается с `/`) — как есть (оркл
    // ServiceNameToPath); сервер фикстуры эхо-режим без проверки пути.
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = GunConfig {
        service_name: "/custom/v1|tun2".to_owned(),
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    stream.write_all(b"y").await.unwrap();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"y");
    stream.shutdown().await.unwrap();
    drop(stream); // FIN — серверный хвост завершится.
    let (head, _) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.expect("head").path, "/custom/v1|tun2");
}

#[tokio::test(flavor = "current_thread")]
async fn gun_status_gate_fail_closed() {
    let (addr, _server) = spawn_fixture(ServerMode::NotFound).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    // Отклонение от оркл (gun.Conn статус игнорирует): первый read
    // возвращает UnexpectedStatus(404).
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    let gun_err = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<Error>())
        .expect("gun error payload");
    assert!(
        matches!(gun_err, Error::UnexpectedStatus(404)),
        "got {gun_err:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn gun_malformed_frame_fail_closed() {
    let (addr, _server) = spawn_fixture(ServerMode::Malformed).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    stream.write_all(b"z").await.unwrap();
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    let gun_err = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<Error>())
        .expect("gun error payload");
    assert!(matches!(gun_err, Error::InvalidFrame(_)), "got {gun_err:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn gun_large_payload_crosses_frame_boundaries() {
    // 1 MiB payload: h2 режет DATA на фреймы (макс. размер фрейма по
    // умолчанию 16 KiB) — доказываем склейку чанка через границы
    // фреймов в обе стороны.
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    let payload: Vec<u8> = (0u32..(1 << 20)).map(|i| (i % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(10), stream.write_all(&payload))
        .await
        .unwrap()
        .unwrap();
    let mut received = Vec::with_capacity(payload.len());
    let mut buf = vec![0u8; 64 << 10];
    while received.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "premature EOF");
        received.extend_from_slice(&buf[..n]);
    }
    assert_eq!(received, payload);
    stream.shutdown().await.unwrap();
    drop(stream); // FIN — серверный хвост завершится.
    let (_, chunks) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunks, 1, "один чанк (одинный write_all)");
}

#[tokio::test(flavor = "current_thread")]
async fn gun_empty_host_rejected() {
    // Fail-closed: пустой :authority — InvalidConfig до всякого I/O
    // (проверяется на duplex-стриме: хендшейк не начинается).
    let config = GunConfig::default(); // host пустой.
    let (stream, _peer) = tokio::io::duplex(1024);
    let err = gun_connect(stream, &config).await.unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)), "got {err:?}");
}

// =====================================================================
// D-54 батч 3 срез 1: ветки завершения соединения/ошибок h2-слоя,
// усечённый чанк, валидация URI, Debug-облик, холостой read, flush.
// =====================================================================

#[tokio::test(flavor = "current_thread")]
async fn gun_invalid_authority_rejected() {
    // Невалидный :authority (пробел) — InvalidConfig до хендшейка
    // (отклонение от Opaque-костыля оркл: Aeris требует валидный URI).
    let config = GunConfig {
        host: "host with space".to_owned(),
        ..Default::default()
    };
    let (stream, _peer) = tokio::io::duplex(1024);
    let err = gun_connect(stream, &config).await.unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)), "got {err:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn gun_invalid_service_path_rejected() {
    // Кастомный путь с управляющим символом — невалидный URI-путь →
    // InvalidConfig (пары строк срез: путь как есть, но URI обязан
    // разбираться).
    let config = GunConfig {
        service_name: "/bad\u{0}path".to_owned(),
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let (stream, _peer) = tokio::io::duplex(1024);
    let err = gun_connect(stream, &config).await.unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)), "got {err:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn gun_clean_close_then_closed_errors() {
    // Debug-облик + чистое завершение соединения: после серверного FIN
    // драйв соединения завершается (ветка Ready(Ok)), операции
    // постфактум дают чистую ветку closed_error (ConnectionClosed),
    // холостой read и flush — валидны (D-54 батч 3 срез 1).
    let (addr, server) = spawn_fixture(ServerMode::CloseAfterEcho).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;

    // Debug-облик: печатается только состояние стрима (ручной Debug).
    let debug = format!("{stream:?}");
    assert!(debug.contains("GunStream"), "{debug}");
    assert!(debug.contains("connection_done: false"), "{debug}");
    assert!(debug.contains("payload_off"), "{debug}");
    assert!(debug.contains("raw_len"), "{debug}");

    // Обмен + полу-закрытие: сервер шлёт EOS, затем закрывает
    // соединение (FIN).
    stream.write_all(b"bye").await.unwrap();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"bye");
    stream.shutdown().await.unwrap();
    // Холостой read: 0-байтный буфер → Ok(()) без данных.
    let mut empty = [0u8; 0];
    let n0 = stream.read(&mut empty).await.unwrap();
    assert_eq!(n0, 0);
    // Flush — валиден.
    stream.flush().await.unwrap();
    // EOF после серверного EOS.
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "EOF после серверного EOS");

    // Драйв до завершения соединения (FIN обработан): bounded-цикл
    // (Debug-облик — внешний наблюдатель состояния драйва).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            stream.flush().await.unwrap();
            if format!("{stream:?}").contains("connection_done: true") {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("соединение должно завершиться после серверного FIN");

    // Драйв при уже завершённом соединении — ранний выход (и flush
    // по-прежнему Ok).
    stream.flush().await.unwrap();

    // Запись после завершения соединения: чистая ветка closed_error.
    let err = stream.write(b"x").await.unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::ConnectionClosed)),
        "ожидался ConnectionClosed, получено: {err:?}"
    );
    // Shutdown при завершённом соединении: guard `!connection_done`
    // пропускает тело (END_STREAM уже не отправить) — Ok(()) идемпотентно.
    stream.shutdown().await.unwrap();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn gun_abrupt_close_fails_closed() {
    // Abrupt GOAWAY (INTERNAL_ERROR) + FIN после 200-головы. Терминальный
    // тип зависит от тайминков доставки фреймов (наблюдались обе ветки в
    // реальных прогонах): GOAWAY обработан до EOF → `take_error` даёт
    // remote_go_away → H2; чистый EOF без сохранённой ошибки →
    // ConnectionClosed. Обе ветки fail-closed (прецедент объединяющих
    // ассертов закрытий в aeris-h2); shutdown идемпотентен (D-54 батч 3
    // срез 1).
    let (addr, server) = spawn_fixture(ServerMode::AbruptAfterHead).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_)) | Some(Error::ConnectionClosed)),
        "ожидалась ошибка закрытия (H2 или чистая), получено: {err:?}"
    );
    // Запись после завершения соединения: сохранённая h2-ошибка (если
    // чтение её не извлекло) либо чистая ветка — обе допустимы.
    let err2 = stream.write(b"x").await.unwrap_err();
    let payload2 = err2.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload2, Some(Error::H2(_)) | Some(Error::ConnectionClosed)),
        "ожидалась ошибка закрытия записи, получено: {err2:?}"
    );
    // Shutdown при завершённом соединении: guard пропускает тело — Ok.
    stream.shutdown().await.unwrap();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn gun_protocol_violation_fails_closed() {
    // Битый PRIORITY-кадр (stream ID 0) в транспорте после 200-головы:
    // h2-стек клиента завершает соединение ОШИБКОЙ (PROTOCOL_ERROR) —
    // чтение даёт H2-ошибку; ветка возникновения (голова через
    // closed_error или стрим через poll_data) от порядка фреймов не
    // зависит (D-54 батч 3 срез 1).
    let (addr, server) = spawn_fixture(ServerMode::ProtocolViolation).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_))),
        "ожидалась H2-ошибка (протокол), получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn gun_stream_reset_fails_closed() {
    // Неявный RST_STREAM после 200-головы (дроп ссылок сервера):
    // чтение — ошибка уровня стрима, запись в мёртвый стрим — ошибка
    // send_data; соединение живо (RST — стрим-уровневый).
    let (addr, server) = spawn_fixture(ServerMode::RstAfterHead).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_))),
        "ожидалась H2-ошибка, получено: {err:?}"
    );
    // Запись в ресетнутый стрим: send_data завершается ошибкой.
    let err2 = stream.write(b"x").await.unwrap_err();
    let payload2 = err2.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload2, Some(Error::H2(_))),
        "ожидалась H2-ошибка записи, получено: {err2:?}"
    );
    // Соединение живо: RST не убивает соединение.
    let debug = format!("{stream:?}");
    assert!(
        debug.contains("connection_done: false"),
        "соединение должно остаться живым: {debug}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn gun_rst_before_head_fails_closed() {
    // RST_STREAM вместо заголовков ответа: head-стрим умирает —
    // чтение завершается ошибкой h2-слоя (ветка Ready(Err) головы).
    let (addr, server) = spawn_fixture(ServerMode::RstBeforeHead).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_))),
        "ожидалась H2-ошибка, получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn gun_close_before_head_fails_closed() {
    // FIN без заголовков: голова Pending, драйв соединения завершает
    // стрим — fail-closed ошибка (H2 или чистое закрытие).
    let (addr, server) = spawn_fixture(ServerMode::CloseBeforeHead).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_)) | Some(Error::ConnectionClosed)),
        "ожидалась ошибка закрытия, получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn gun_truncated_chunk_at_eof_fails_closed() {
    // Усечённый чанк на EOF: сервер прислал заголовок hunk + часть
    // payload + EOS — клиент отклоняет (отклонение от оркл, который
    // маскирует усечение под EOF).
    let (addr, server) = spawn_fixture(ServerMode::TruncatedChunk).await;
    let config = GunConfig {
        host: "example.invalid".to_owned(),
        ..Default::default()
    };
    let mut stream = connect_fixture(addr, &config).await;
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::InvalidFrame(_))),
        "ожидался InvalidFrame, получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}
