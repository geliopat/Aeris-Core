//! P2 срез J транспортный интероп: `network: h2` (PUT-стрим, `aeris-h2`).
//!
//! Xray 26.x транспорт `h2` НЕ имеет (транспорт удалён — как `http` в
//! срезе H), поэтому полностековый интероп проверяется инлайн
//! мок-сервером (прецедент `vless_http_plain_mock_server`):
//! TLS-терминация (rcgen, ALPN `["h2"]`) → h2-хендшейк → оракул-вектор
//! головы PUT-запроса (метод/путь/`:authority`/заголовки/отсутствие
//! content-length — проводные факты оркл `transport/vmess/h2.go` @
//! af0c8cd6 + форк `metacubex/http` v0.1.8) → минимальный VLESS-разбор
//! запроса (версия + UUID) → VLESS-ответ `[0x00, 0x00]` → сырой эхо.
//!
//! VMess+H2: сессионный слой VMess ортогонален транспорту (общий
//! `dial_transport` путь покрыт этим тестом + юнит-парсингом);
//! полностековый VMess-интероп — стендовый уровень (Go-мост с серверной
//! реализацией mihomo, D-47/D-48).
//!
//! `#![forbid(unsafe_code)]` — D-35.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aeris_connect::{NodeSpec, TargetSpec, connect_node, default_transport};
use rustls::pki_types::CertificateDer;
use tokio::net::TcpListener;

/// Synthetic UUID (документированный тестовый аккаунт — тот же, что в
/// `ws_http_interop.rs`).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";

/// Захваченная сервером голова PUT-запроса (оракул-вектор).
#[derive(Debug, Clone)]
struct CapturedHead {
    method: String,
    path: String,
    authority: String,
    accept_encoding: String,
    user_agent: String,
    has_content_length: bool,
}

/// Результат минимального VLESS-разбора запроса на мок-сервере.
#[derive(Debug, Clone)]
struct VlessParse {
    version: u8,
    uuid_ok: bool,
}

fn client_tls(cert_der: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root");
    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs provider supports safe default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Arc::new(tls_config)
}

fn target(port: u16) -> TargetSpec {
    TargetSpec {
        host: "127.0.0.1".to_owned(),
        port,
    }
}

fn uuid_bytes() -> [u8; 16] {
    let hex = ACCOUNT_UUID.replace('-', "");
    let mut bytes = [0u8; 16];
    for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
        bytes[i] = hi << 4 | lo;
    }
    bytes
}

/// Инкрементальный разбор VLESS-заголовка запроса с начала `buf`
/// (wire-формат `aeris-vless::encode_request_header`: версия(1) +
/// UUID(16) + длина/тело addons + команда(1) + [порт(2) + тип адреса(1)
/// + адрес] для TCP/UDP)).
///
/// * `Ok(None)` — байт ещё мало (нужен следующий DATA-фрейм);
/// * `Ok(Some((consumed, version, uuid_ok)))` — заголовок разобран,
///   `consumed` — его полная длина в байтах;
/// * `Err` — невалидный wire-формат (клиент-фикстура так не делает).
fn try_parse_vless_request(
    buf: &[u8],
    expected_uuid: &[u8; 16],
) -> Result<Option<(usize, u8, bool)>, String> {
    // Версия (1) + UUID (16).
    if buf.len() < 17 {
        return Ok(None);
    }
    let version = buf[0];
    let uuid_ok = buf[1..17] == expected_uuid[..];
    let mut pos = 17;
    // Addons: длина (1) + тело (protobuf).
    if buf.len() < pos + 1 {
        return Ok(None);
    }
    let addons_len = usize::from(buf[pos]);
    pos += 1;
    if buf.len() < pos + addons_len {
        return Ok(None);
    }
    pos += addons_len;
    // Команда (1).
    if buf.len() < pos + 1 {
        return Ok(None);
    }
    let command = buf[pos];
    pos += 1;
    // Адрес несут только TCP (0x01) / UDP (0x02).
    if command == 0x01 || command == 0x02 {
        // Порт (2, big-endian).
        if buf.len() < pos + 2 {
            return Ok(None);
        }
        pos += 2;
        // Тип адреса (1): 1=IPv4, 2=домен, 3=IPv6.
        if buf.len() < pos + 1 {
            return Ok(None);
        }
        let addr_type = buf[pos];
        pos += 1;
        let extra = match addr_type {
            1 => 4,
            3 => 16,
            2 => {
                // Домен: длина (1) + байты.
                if buf.len() < pos + 1 {
                    return Ok(None);
                }
                let dlen = usize::from(buf[pos]);
                pos += 1;
                if buf.len() < pos + dlen {
                    return Ok(None);
                }
                dlen
            }
            other => return Err(format!("неизвестный тип адреса {other}")),
        };
        if buf.len() < pos + extra {
            return Ok(None);
        }
        pos += extra;
    }
    Ok(Some((pos, version, uuid_ok)))
}

/// VLESS+H2 против инлайн мок-сервера (TLS + h2 + VLESS-разбор + эхо).
///
/// Покрывает полный путь `connect_node`: разбор спека (h2-opts, гейты) →
/// DNS → TCP → TLS (ALPN `["h2"]` — хардкод `transport_alpn`) → PUT-стрим
/// (`aeris-h2`) → VLESS-хендшейк → дуплекс. Оракульные утверждения головы
/// запроса — на стороне теста (/head-канал мок-сервера).
#[tokio::test]
async fn vless_h2_mock_server() {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    // TLS-сервер: ALPN ["h2"] — согласование с клиентским хардкодом
    // `transport_alpn` (нодный `alpn` оркл при h2 игнорирует — здесь
    // фиксируется сам факт h2-обмена).
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock listener");
    let mock_port = listener.local_addr().expect("mock port").port();
    let key_der = rustls::pki_types::PrivateKeyDer::from(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .expect("server config");
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let (head_tx, head_rx) = tokio::sync::oneshot::channel();
    let (parse_tx, parse_rx) = tokio::sync::oneshot::channel();
    // Option-обёртка: отправка ровно одна (при первом наборе 18 байт),
    // но borrow checker не выводит это в цикле.
    let mut parse_tx = Some(parse_tx);
    let uuid = uuid_bytes();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept mock connection");
        let tls_stream = acceptor.accept(stream).await.expect("tls accept");
        let mut connection = h2::server::handshake(tls_stream)
            .await
            .expect("h2 handshake");
        let Some(Ok((request, mut respond))) = connection.accept().await else {
            panic!("ожидался PUT-запрос");
        };

        // 1.Оракул-вектор головы (проводные факты оркл h2.go):
        // PUT, :path, :authority из h2-opts.host, accept-encoding
        // identity, user-agent Go-http-client/2.0, БЕЗ content-length.
        let _ = head_tx.send(CapturedHead {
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
        });

        // 2.Ответ 200 (гейт статуса — клиентская fail-closed проверка;
        // не end_stream: тело — потоковый эхо-стрим).
        let response = http::Response::builder().status(200u16).body(()).unwrap();
        let mut send_stream = respond
            .send_response(response, false)
            .expect("send_response");
        let mut recv_stream = request.into_body();

        // 3.Приём запроса: копить DATA и инкрементально разбирать
        // VLESS-заголовок (длина переменная: addons + команда + адрес),
        // затем VLESS-ответ + эхо перенесённых излишков, затем прямой
        // эхо-поток. h2-дисциплина: release_capacity после каждого
        // потреблённого фрейма.
        let mut buf: Vec<u8> = Vec::new();
        let mut parsed = false;
        'recv: loop {
            tokio::select! {
                d = recv_stream.data() => {
                    match d {
                        Some(Ok(chunk)) => {
                            let len = chunk.len();
                            if !parsed {
                                buf.extend_from_slice(&chunk);
                                match try_parse_vless_request(&buf, &uuid) {
                                    Ok(None) => {
                                        // Заголовок ещё не набран — ждём
                                        // следующий DATA-фрейм.
                                        let _ = recv_stream
                                            .flow_control()
                                            .release_capacity(len);
                                        continue;
                                    }
                                    Ok(Some((consumed, version, uuid_ok))) => {
                                        if let Some(tx) = parse_tx.take() {
                                            let _ = tx.send(VlessParse {
                                                version,
                                                uuid_ok,
                                            });
                                        }
                                        // VLESS-ответ: версия 0 + длина
                                        // доп. инфо 0.
                                        if send_stream
                                            .send_data(
                                                bytes::Bytes::from_static(&[0x00, 0x00]),
                                                false,
                                            )
                                            .is_err()
                                        {
                                            break 'recv;
                                        }
                                        parsed = true;
                                        // Перенесённые излишки первого
                                        // чтения — уже полезная нагрузка:
                                        // эхо.
                                        if buf.len() > consumed
                                            && send_stream
                                                .send_data(
                                                    bytes::Bytes::copy_from_slice(
                                                        &buf[consumed..],
                                                    ),
                                                    false,
                                                )
                                                .is_err()
                                        {
                                            break 'recv;
                                        }
                                    }
                                    Err(e) => panic!("VLESS-разбор запроса: {e}"),
                                }
                            } else if len > 0 {
                                // Пустой фрейм — маркер END_STREAM
                                // (клиентский shutdown): не эхо-им.
                                if send_stream.send_data(chunk, false).is_err() {
                                    break 'recv;
                                }
                            }
                            let _ = recv_stream.flow_control().release_capacity(len);
                        }
                        Some(Err(_)) => break 'recv,
                        None => {
                            // Полу-закрытие клиента: EOS ответа.
                            let _ = send_stream.send_data(bytes::Bytes::new(), true);
                            break 'recv;
                        }
                    }
                }
                a = connection.accept() => {
                    // Драйв I/O-цикла соединения; новый стрим не
                    // ожидается (фикстура одно-стримная).
                    if a.is_none() {
                        break 'recv;
                    }
                }
            }
        }
    });

    // Клиент: VLESS + h2. `:authority` — из h2-opts.host (два кандидата:
    // случайный выбор в границах списка); SNI — servername (оркл:
    // SNI и :authority независимы).
    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": mock_port,
        "tls": true,
        "network": "h2",
        "servername": "localhost",
        "h2-opts": {
            "host": ["mock-authority-a.example", "mock-authority-b.example"],
            "path": "/ray"
        }
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(80)).expect("spec parse");

    let mut session = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await
    .expect("connect timeout")
    .expect("connect vless+h2 to mock server");

    // Дуплекс: запись/чтение через PUT-стрим.
    let payload = b"hello vless over h2 tunnel";
    session.write(payload).await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 64];
    while echoed.len() < payload.len() {
        let n = tokio::time::timeout(Duration::from_secs(30), session.read(&mut tmp))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(echoed, payload);

    // Оракул-вектор головы PUT-запроса (h2.go establishConn +
    // httpcommon.EncodeHeaders @ форк 3ffb994).
    let head = tokio::time::timeout(Duration::from_secs(5), head_rx)
        .await
        .expect("head rx timeout")
        .expect("head rx");
    assert_eq!(head.method, "PUT", "метод запроса");
    assert_eq!(head.path, "/ray", ":path из h2-opts.path");
    assert!(
        head.authority == "mock-authority-a.example"
            || head.authority == "mock-authority-b.example",
        ":authority {} вне списка h2-opts.host",
        head.authority
    );
    assert_eq!(head.accept_encoding, "identity", "accept-encoding");
    assert_eq!(head.user_agent, "Go-http-client/2.0", "user-agent");
    assert!(
        !head.has_content_length,
        "оркл-тело — потоковый стрим неизвестной длины: content-length \
         не отправляется (httpcommon.shouldSendReqContentLength)"
    );

    // VLESS-разбор запроса на мок-сервере (версия + UUID).
    let parse = tokio::time::timeout(Duration::from_secs(5), parse_rx)
        .await
        .expect("parse rx timeout")
        .expect("parse rx");
    assert_eq!(parse.version, 0x00, "VLESS версия");
    assert!(parse.uuid_ok, "VLESS UUID байты");

    server_task.abort();
}

/// Гейт статуса на стыке connect-слоя: мок-сервер отвечает 404 →
/// `ConnectError::H2(UnexpectedStatus(404))` на первом чтении сессии
/// (fail-closed — отклонение от оркл, который статус не сверяет;
/// прецедент GUN).
#[tokio::test]
async fn vless_h2_status_gate_fail_closed() {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen cert");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock listener");
    let mock_port = listener.local_addr().expect("mock port").port();
    let key_der = rustls::pki_types::PrivateKeyDer::from(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .expect("server config");
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept mock connection");
        let tls_stream = acceptor.accept(stream).await.expect("tls accept");
        let mut connection = h2::server::handshake(tls_stream)
            .await
            .expect("h2 handshake");
        if let Some(Ok((_request, mut respond))) = connection.accept().await {
            let response = http::Response::builder().status(404u16).body(()).unwrap();
            let _ = respond.send_response(response, true);
        }
        // Драйв до закрытия соединения клиентом.
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while connection.accept().await.is_some() {}
        })
        .await;
    });

    let tls = client_tls(&cert_der);
    let transport = default_transport().expect("default transport");
    let proxy = serde_json::json!({
        "uuid": ACCOUNT_UUID,
        "server": "localhost",
        "port": mock_port,
        "tls": true,
        "network": "h2",
        "servername": "localhost",
        "h2-opts": { "host": ["gate.example"], "path": "/" }
    });
    let spec = NodeSpec::from_proxy_json(&proxy, target(80)).expect("spec parse");

    // connect_node: VLESS-хендшейк читает ответ сервера; сервер ответил
    // 404 и закрыл стрим без VLESS-тела — хендшейк обязан обнаруживать
    // это (ошибка/EOF), а не «тихо» возвращать работающую сессию.
    let connect_result = tokio::time::timeout(
        Duration::from_secs(30),
        connect_node(&spec, &transport, tls, None, None),
    )
    .await;
    match connect_result {
        Err(_) => panic!("дедлок: 404-стрим не детектируется за 30s"),
        Ok(Err(err)) => {
            // Fail-closed: VLESS-хендшейк упал на закрытом/чужом
            // ответе. Диагностика не должна нести секреты (D-35).
            let msg = err.to_string();
            assert!(
                !msg.contains(ACCOUNT_UUID),
                "диагностика содержит UUID: {msg}"
            );
        }
        Ok(Ok(mut session)) => {
            // Хендшейк «проглотил» 404 — тогда сессия обязана
            // ломаться на первом чтении, а не имитировать туннель.
            let mut tmp = [0u8; 64];
            match tokio::time::timeout(Duration::from_secs(10), session.read(&mut tmp)).await {
                Err(_) => panic!("дедлок: сессия зависла после 404"),
                Ok(Ok(0)) => {} // EOF: стрим закрыт — приемлемо.
                Ok(Ok(n)) => panic!("тихий успех: {n} байт после 404"),
                Ok(Err(_)) => {} // Ошибка чтения — fail-closed.
            }
        }
    }

    server_task.abort();
}
