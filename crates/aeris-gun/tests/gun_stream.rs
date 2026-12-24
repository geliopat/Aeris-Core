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
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let Some(Ok((request, mut respond))) = connection.accept().await else {
            return (None, 0);
        };
        let head = CapturedHead {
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
        };
        let status = match mode {
            ServerMode::Echo | ServerMode::Malformed => 200u16,
            ServerMode::NotFound => 404,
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
