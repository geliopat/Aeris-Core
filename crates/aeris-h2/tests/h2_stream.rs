//! Интеграционные тесты h2-транспорта (P2 срез J): мок-h2-сервер
//! (прецедент `aeris-gun/tests/gun_stream.rs`) + оракул-векторы головы
//! запроса (проводные факты оркл `transport/vmess/h2.go` @ af0c8cd6 +
//! форк `metacubex/http` v0.1.8).
//!
//! Покрывает: PUT-голову (метод/путь/:authority/заголовки/отсутствие
//! content-length), эхо-дуплекс > стартового окна (дисциплина
//! flow-control), гейт статуса (отклонение от оркл — fail-closed),
//! частичные чтения, EOF после END_STREAM сервера, множественный
//! :authority (случайный выбор в границах списка), отказ при пустом
//! списке хостов.
//!
//! `#![forbid(unsafe_code)]` — D-35.

#![forbid(unsafe_code)]

use std::time::Duration;

use aeris_h2::{Error, H2Config, h2_connect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Захваченная сервером голова PUT-запроса (оракул-вектор).
#[derive(Debug, Clone)]
struct CapturedHead {
    method: String,
    /// `:path` (+query) как пришла.
    path: String,
    /// `:authority` как пришла.
    authority: String,
    /// `accept-encoding` (пусто — отсутствует).
    accept_encoding: String,
    /// `user-agent` (пусто — отсутствует).
    user_agent: String,
    /// Присутствие `content-length` (оркл НЕ отправляет — паритет).
    has_content_length: bool,
}

/// Режим поведения сервера-фикстуры.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerMode {
    /// 200 + эхо DATA до полу-закрытия клиента.
    Echo,
    /// 404 (гейт статуса — отклонение от оркл).
    NotFound,
    /// 200 + эхо до полу-закрытия клиента, затем EOS и чистое закрытие
    /// соединения (FIN) — клиент видит завершение соединения.
    CloseAfterEcho,
    /// 200 + ожидание первого клиентского DATA, затем abrupt GOAWAY
    /// (`Connection::abrupt_shutdown`) — соединение закрывается после
    /// флеша кадра, стримы клиента завершаются ошибкой.
    AbruptAfterTrigger,
    /// RST_STREAM вместо заголовков ответа — head-стрим умирает.
    ResetBeforeHeaders,
    /// 200 + дроп стрима тела запроса (неявный RST_STREAM, RFC 7540 8.1);
    /// соединение живо — ошибка клиента на уровне стрима.
    RstBodyAfterHeaders,
    /// FIN без ответа — голова Pending, соединение завершается драйвом.
    CloseBeforeHeaders,
    /// 200 (без EOS) + FIN с задержкой — голова резолвится, затем
    /// соединение завершается драйвом poll_data.
    CloseAfterHeaders,
}

/// Запустить h2-сервер-фикстуру; вернуть адрес и хендл с захваченной
/// головой + числом эхо-чанков.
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
            authority: request
                .uri()
                .authority()
                .map(|a| a.as_str().to_owned())
                .unwrap_or_default(),
            accept_encoding: request
                .headers()
                .get(http::header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
            user_agent: request
                .headers()
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
            has_content_length: request.headers().contains_key(http::header::CONTENT_LENGTH),
        };
        let status = match mode {
            ServerMode::Echo => 200u16,
            ServerMode::NotFound => 404,
            ServerMode::CloseAfterEcho => 200,
            ServerMode::AbruptAfterTrigger => 200,
            ServerMode::ResetBeforeHeaders => 200,
            ServerMode::RstBodyAfterHeaders => 200,
            ServerMode::CloseBeforeHeaders => 200,
            ServerMode::CloseAfterHeaders => 200,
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
        if mode == ServerMode::ResetBeforeHeaders {
            // RST_STREAM вместо заголовков: клиентский head-стрим
            // завершается ошибкой h2-слоя.
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while connection.accept().await.is_some() {}
            })
            .await;
            return (Some(head), chunks);
        }
        if mode == ServerMode::RstBodyAfterHeaders {
            // 200-голова + дроп ВСЕХ ссылок на стрим: h2 шлёт неявный
            // RST_STREAM (maybe_cancel, RFC 7540 8.1); соединение
            // остаётся живым — ошибка клиента на уровне стрима.
            // Ссылки: SendStream (из send_response), RecvStream (тело
            // запроса) и сам SendResponse — дропнуть все, иначе
            // ref_count не обнулится и reset не запланируется.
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
        if mode == ServerMode::CloseBeforeHeaders || mode == ServerMode::CloseAfterHeaders {
            if mode == ServerMode::CloseAfterHeaders {
                let _ = respond.send_response(response, false);
                // Прогон драйва: голова уходит во флеш до FIN.
                let _ = tokio::time::timeout(Duration::from_millis(100), connection.accept()).await;
                // Задержка: клиент успевает зарезолвить голову и
                // заснуть на poll_data до прихода FIN.
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            // FIN без EOS: клиентская голова/стрим завершаются драйвом
            // соединения.
            drop(connection);
            return (None, chunks);
        }
        if mode == ServerMode::CloseAfterEcho || mode == ServerMode::AbruptAfterTrigger {
            let mut send_stream = match respond.send_response(response, false) {
                Ok(s) => s,
                Err(_) => return (Some(head), chunks),
            };
            let mut recv_stream = request.into_body();
            loop {
                tokio::select! {
                    d = recv_stream.data() => match d {
                        Some(Ok(chunk)) => {
                            let len = chunk.len();
                            if len > 0 {
                                if send_stream.send_data(chunk, false).is_err() {
                                    return (Some(head), chunks);
                                }
                                chunks += 1;
                            }
                            let _ = recv_stream.flow_control().release_capacity(len);
                            if mode == ServerMode::AbruptAfterTrigger {
                                // Первый непустой DATA клиента — триггер
                                // жёсткого reset.
                                break;
                            }
                        }
                        Some(Err(_)) => break,
                        None => {
                            // Полу-закрытие клиента: EOS ответа, затем
                            // чистое закрытие соединения.
                            if mode == ServerMode::CloseAfterEcho {
                                let _ = send_stream.send_data(bytes::Bytes::new(), true);
                                // Один прогон драйва, чтобы EOS-кадр
                                // ушёл в флеш до дропа: h2 буферизует
                                // кадры, дроп соединения их теряет.
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(100),
                                    connection.accept(),
                                )
                                .await;
                            }
                            break;
                        }
                    },
                    a = connection.accept() => {
                        if a.is_none() {
                            break;
                        }
                    }
                }
            }
            if mode == ServerMode::AbruptAfterTrigger {
                // Триггер сработал: abrupt GOAWAY — соединение
                // закрывается после флеша кадра; необработанные стримы
                // его не удерживают. Стримы/соединение клиента
                // завершаются ошибкой (fail-closed пути).
                connection.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                // Продолжаем драйвить, пока соединение не закроется
                // (GOAWAY уйдёт в флеше) — accept() драйвит I/O через
                // poll_closed.
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while connection.accept().await.is_some() {}
                })
                .await;
            }
            // Дроп всего. AbruptAfterTrigger: GOAWAY уже закрыл
            // соединение (абрунт — стримы клиента завершены ошибкой);
            // CloseAfterEcho: FIN клиенту.
            drop(send_stream);
            drop(recv_stream);
            drop(connection);
            return (Some(head), chunks);
        }
        let mut send_stream = match respond.send_response(response, false) {
            Ok(s) => s,
            Err(_) => return (Some(head), chunks),
        };
        let mut recv_stream = request.into_body();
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
                            // Пустой фрейм — маркер END_STREAM (клиентский
                            // shutdown): данных нет — не эхо-им и не
                            // считаем (EOS-ответ придёт на следующий
                            // `data()` → None).
                            if len > 0 {
                                if send_stream.send_data(chunk, false).is_err() {
                                    return (Some(head), chunks);
                                }
                                chunks += 1;
                            }
                            let _ = recv_stream.flow_control().release_capacity(len);
                        }
                        Some(Err(_)) => break,
                        None => {
                            // Полу-закрытие клиента: EOS ответа.
                            let _ = send_stream.send_data(bytes::Bytes::new(), true);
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
    config: &H2Config,
) -> aeris_h2::H2Stream<TcpStream> {
    let stream = TcpStream::connect(addr).await.unwrap();
    h2_connect(stream, config).await.unwrap()
}

/// Оракул-вектор головы PUT-запроса (проводные факты оркл):
/// метод PUT, путь, :authority из списка, `accept-encoding: identity`,
/// `user-agent: Go-http-client/2.0`, БЕЗ content-length.
#[tokio::test(flavor = "current_thread")]
async fn h2_oracle_head_and_echo() {
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = H2Config {
        hosts: vec!["tunnel.example".to_owned()],
        path: "/put".to_owned(),
    };
    let mut stream = connect_fixture(addr, &config).await;

    // Дуплекс: запись/чтение.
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
    // Оракул-вектор (h2.go establishConn + httpcommon.EncodeHeaders):
    assert_eq!(head.method, "PUT");
    assert_eq!(head.path, "/put");
    assert_eq!(head.authority, "tunnel.example");
    assert_eq!(head.accept_encoding, "identity");
    assert_eq!(head.user_agent, "Go-http-client/2.0");
    assert!(
        !head.has_content_length,
        "оркл-тело — pipe неизвестной длины: content-length не отправляется"
    );
    assert_eq!(chunks, 2);
}

/// Пустой `:path` → `/` (оркл: Go `URL.RequestURI()`).
#[tokio::test(flavor = "current_thread")]
async fn h2_empty_path_defaults_to_root() {
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = H2Config {
        hosts: vec!["root.example".to_owned()],
        path: String::new(),
    };
    let mut stream = connect_fixture(addr, &config).await;
    stream.write_all(b"x").await.unwrap();
    let mut buf = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    let (head, _) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.expect("head").path, "/");
}

/// Гейт статуса: 404 → `Error::UnexpectedStatus(404)` на первом чтении
/// (отклонение от оркл — fail-closed, прецедент GUN).
#[tokio::test(flavor = "current_thread")]
async fn h2_status_gate_rejects_non_200() {
    let (addr, server) = spawn_fixture(ServerMode::NotFound).await;
    let config = H2Config {
        hosts: vec!["gate.example".to_owned()],
        path: "/".to_owned(),
    };
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut stream = h2_connect(stream, &config).await.unwrap();
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    // Ошибка — обёртка io::Error c payload `aeris_h2::Error`.
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::UnexpectedStatus(404))),
        "ожидался UnexpectedStatus(404), получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

/// Пустой список хостов → `Error::InvalidConfig` (паритет ветки ошибки
/// `establishConn`; дефолт www.example.com — забота connect-слоя).
#[tokio::test(flavor = "current_thread")]
async fn h2_empty_hosts_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = h2::server::handshake(stream).await;
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let config = H2Config {
        hosts: vec![],
        path: "/".to_owned(),
    };
    let err = h2_connect(stream, &config).await.unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig(_)),
        "ожидался InvalidConfig, получено: {err:?}"
    );
    drop(server);
}

/// Множественный :authority: случайный выбор всегда в границах списка
/// (оркл `randv2.IntN`); статистическая проверка разнообразия.
#[tokio::test(flavor = "current_thread")]
async fn h2_multi_host_authority_in_bounds() {
    let hosts: Vec<String> = (0..4).map(|i| format!("h{i}.authority.invalid")).collect();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..12 {
        let (addr, server) = spawn_fixture(ServerMode::NotFound).await;
        let config = H2Config {
            hosts: hosts.clone(),
            path: "/".to_owned(),
        };
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut stream = h2_connect(stream, &config).await.unwrap();
        // Статус-гейт сработает (404) — голова при этом уже захвачена.
        let mut buf = [0u8; 8];
        let _ = stream.read(&mut buf).await;
        drop(stream);
        let (head, _) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        let authority = head.expect("head").authority;
        assert!(
            hosts.contains(&authority),
            ":authority {authority} вне списка хостов"
        );
        seen.insert(authority);
    }
    // 12 раундов из 4 хостов: как минимум два различных кандидатов
    // (вероятность однообразного прогона (1/4)^11 ≈ 1e-6 — не флакает);
    // полное покрытие распределения — быстрый юнит-тест `pick_host`
    // (4096 итераций, CSPRNG без серверов).
    assert!(seen.len() >= 2, "случайный выбор вырожден: {seen:?}");
}

/// Крупная передача (> стартового окна 65535): дисциплина flow-control
/// (release_capacity) не допускает дедлока — паритет с поведением оркл
/// (поток через pipe без ограничений длины).
#[tokio::test(flavor = "current_thread")]
async fn h2_large_payload_flow_control() {
    const PAYLOAD: usize = 300_000; // > 2× стартового окна
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = H2Config {
        hosts: vec!["bulk.example".to_owned()],
        path: "/bulk".to_owned(),
    };
    let mut stream = connect_fixture(addr, &config).await;

    // Запись крупным блоком: h2-стрим буферизует DATA неограниченно
    // (паритет pipe-буферизации оркл), инлайн-драйв флешит мере прихода
    // WINDOW_UPDATE пира — write_all не ждёт сервер.
    let payload: Vec<u8> = (0..PAYLOAD).map(|i| (i % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(10), stream.write_all(&payload))
        .await
        .unwrap()
        .unwrap();

    // Чтение всего эха поблочно до точной длины (сервер эхо-ит каждый
    // DATA-фрейм; WINDOW_UPDATE восстанавливает окно клиента — дедлок
    // исключён дисциплиной release_capacity с обеих сторон). EOF-фаза
    // требует EOS сервера, а тот приходит только после клиентского
    // END_STREAM — поэтому читаем по счёту байт, затем закрываем.
    let mut received = Vec::with_capacity(PAYLOAD);
    let mut buf = vec![0u8; 4096];
    let read_result = tokio::time::timeout(Duration::from_secs(30), async {
        while received.len() < PAYLOAD {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "преждевременный EOF до {PAYLOAD} байт");
            received.extend_from_slice(&buf[..n]);
        }
    })
    .await;
    assert!(read_result.is_ok(), "дедлок flow-control (> окна)");
    assert_eq!(received, payload);

    // EOS: END_STREAM запроса → сервер закрывает ответ → EOF клиента.
    stream.shutdown().await.unwrap();
    let mut byte = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "EOF после серверного END_STREAM");
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

/// Частичные чтения: малый буфер вынуждает крейт буферизовать остаток
/// DATA-фрейма (паритет `h2Conn.Read`/`res.Body.Read`).
#[tokio::test(flavor = "current_thread")]
async fn h2_partial_reads_reassemble() {
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = H2Config {
        hosts: vec!["partial.example".to_owned()],
        path: "/".to_owned(),
    };
    let mut stream = connect_fixture(addr, &config).await;
    // 100 байт одним Write → один DATA-фрейм; читаем по 7 байт.
    let payload: Vec<u8> = (0..100u32).map(|i| (i % 97) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    let mut received = Vec::new();
    let mut buf = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(10), async {
        while received.len() < payload.len() {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "преждевременный EOF");
            received.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap();
    assert_eq!(received, payload);
    stream.shutdown().await.unwrap();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

/// Нулевая ёмкость буфера — холостой read без изменения состояния
/// (прецедент RawStream/GunStream).
#[tokio::test(flavor = "current_thread")]
async fn h2_zero_capacity_read() {
    let (addr, server) = spawn_fixture(ServerMode::Echo).await;
    let config = H2Config {
        hosts: vec!["zero.example".to_owned()],
        path: "/".to_owned(),
    };
    let mut stream = connect_fixture(addr, &config).await;
    stream.write_all(b"q").await.unwrap();
    let mut buf = [0u8; 4];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1);
    // Холостой read: 0-байтный буфер → Ok(()) без данных.
    let mut empty = [0u8; 0];
    let n0 = stream.read(&mut empty).await.unwrap();
    assert_eq!(n0, 0);
    stream.shutdown().await.unwrap();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

/// Ручной Debug-облик `H2Stream` + чистое завершение соединения: после
/// серверного FIN драйв соединения завершается, операции постфактум
/// дают закрытую ошибку (ветка `None` `closed_error`), а Debug-печать
/// отражает состояние (D-54 батч 3 срез 1).
#[tokio::test(flavor = "current_thread")]
async fn h2_clean_close_then_closed_errors() {
    let (addr, server) = spawn_fixture(ServerMode::CloseAfterEcho).await;
    let config = H2Config {
        hosts: vec!["close.example".to_owned()],
        path: "/".to_owned(),
    };
    let mut stream = connect_fixture(addr, &config).await;

    // Debug-облик: печатается только состояние стрима (ручной Debug).
    let debug = format!("{stream:?}");
    assert!(debug.contains("H2Stream"), "{debug}");
    assert!(debug.contains("connection_done: false"), "{debug}");
    assert!(debug.contains("pending_len"), "{debug}");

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

/// Abrupt GOAWAY (`Connection::abrupt_shutdown`) после триггерного DATA:
/// драйв детектит смерть соединения, чтение/запись завершаются
/// fail-closed ошибкой h2-слоя (D-54 батч 3 срез 1).
#[tokio::test(flavor = "current_thread")]
async fn h2_connection_reset_fails_closed() {
    let (addr, server) = spawn_fixture(ServerMode::AbruptAfterTrigger).await;
    let config = H2Config {
        hosts: vec!["rst.example".to_owned()],
        path: "/".to_owned(),
    };
    let mut stream = connect_fixture(addr, &config).await;

    // Триггер: сервер видит этот DATA и рубит соединение (abrupt GOAWAY).
    stream.write_all(b"trigger").await.unwrap();

    // Драйв до приземления GOAWAY (bounded-цикл по Debug-облику).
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
    .expect("GOAWAY должен приземлиться");

    // Драйв при уже завершённом соединении — ранний выход.
    stream.flush().await.unwrap();

    // Чтение после завершения соединения — fail-closed.
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_)) | Some(Error::ConnectionClosed)),
        "ожидалась h2-ошибка закрытия, получено: {err:?}"
    );

    // Запись после завершения соединения — та же закрытая ошибка.
    let err = stream.write(b"x").await.unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_)) | Some(Error::ConnectionClosed)),
        "ожидалась h2-ошибка закрытия, получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

/// RST_STREAM вместо заголовков ответа: ленивая фаза головы завершается
/// ошибкой h2-слоя (fail-closed; D-54 батч 3 срез 1).
#[tokio::test(flavor = "current_thread")]
async fn h2_reset_before_headers_fails_closed() {
    let (addr, server) = spawn_fixture(ServerMode::ResetBeforeHeaders).await;
    let config = H2Config {
        hosts: vec!["nohead.example".to_owned()],
        path: "/".to_owned(),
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
        "ожидалась h2-ошибка, получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

/// Ошибка уровня стрима: неявный RST_STREAM после 200-головы (дроп
/// стрима тела на серверной стороне) — чтение возвращает h2-ошибку,
/// запись в мёртвый стрим тоже отказывает (соединение живо;
/// D-54 батч 3 срез 1).
#[tokio::test(flavor = "current_thread")]
async fn h2_stream_reset_after_headers_fails_closed() {
    let (addr, server) = spawn_fixture(ServerMode::RstBodyAfterHeaders).await;
    let config = H2Config {
        hosts: vec!["rstbody.example".to_owned()],
        path: "/".to_owned(),
    };
    let mut stream = connect_fixture(addr, &config).await;

    // Чтение: голова резолвится (200), затем RST_STREAM убивает стрим.
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_))),
        "ожидалась h2-ошибка стрима, получено: {err:?}"
    );
    // Display-ветка Error::H2 (не раскрывает деталей).
    assert_eq!(payload.unwrap().to_string(), "h2: stream error");

    // Запись в мёртвый стрим (соединение живо): ошибка send_data.
    let err = tokio::time::timeout(Duration::from_secs(5), stream.write(b"x"))
        .await
        .expect("write deadline")
        .unwrap_err();
    let payload = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
    assert!(
        matches!(payload, Some(Error::H2(_))),
        "ожидалась h2-ошибка стрима на записи, получено: {err:?}"
    );
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

/// FIN без ответа: голова Pending, драйв завершает соединение —
/// fail-closed ошибка (D-54 батч 3 срез 1).
#[tokio::test(flavor = "current_thread")]
async fn h2_connection_close_before_headers_fails_closed() {
    let (addr, server) = spawn_fixture(ServerMode::CloseBeforeHeaders).await;
    let config = H2Config {
        hosts: vec!["noresp.example".to_owned()],
        path: "/".to_owned(),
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

/// FIN после 200-головы (без EOS): голова резолвится, затем poll_data
/// драйвит соединение до завершения — fail-closed ошибка (D-54 батч 3
/// срез 1).
#[tokio::test(flavor = "current_thread")]
async fn h2_connection_close_after_headers_fails_closed() {
    let (addr, server) = spawn_fixture(ServerMode::CloseAfterHeaders).await;
    let config = H2Config {
        hosts: vec!["latefin.example".to_owned()],
        path: "/".to_owned(),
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
