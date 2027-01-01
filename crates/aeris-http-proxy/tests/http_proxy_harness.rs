//! Лупбэк-харнесс крейта `aeris-http-proxy` (паритет-фоллоу-аут 1б):
//! настоящий TCP-листнер играет роль HTTP-прокси против клиентского
//! хендшейка (внешней сети НЕТ — дисциплина харнессов `aeris-socks5`).

use aeris_http_proxy::{BasicAuth, ErrorKind, build_connect_request, format_connect_target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Сценарий поведения сервера-прокси.
enum Scenario {
    /// 200 + опциональный хвост (байты цели за ответом) + эхо-петля.
    Ok { trailing: Option<&'static [u8]> },
    /// Фиксированный статус-код (отказные пути классификации).
    Status(u16),
    /// Требует `Proxy-Authorization: Basic <expected>`; верный заголовок
    /// → 200 + эхо, иначе → 407.
    RequireAuth { expected: String },
    /// 200 + эхо; сервер СОХРАНЯЕТ запрос для проверки тестом.
    Capture,
}

/// Запустить сервер-прокси (один коннект); вернуть адрес + приёмник
/// запроса (для `Capture`/проверок).
async fn spawn_proxy(
    scenario: Scenario,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        serve_one(stream, scenario).await
    });
    (addr, handle)
}

/// Обслужить один коннект прокси: прочитать запрос до CRLFCRLF,
/// отработать сценарий. Возвращает текст запроса (для проверок).
async fn serve_one(mut stream: TcpStream, scenario: Scenario) -> String {
    // Читает байт за байтом до терминатора заголовков (побайточно —
    // как парсер крейта: без пере-чтения).
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = stream.read(&mut byte).await.expect("read request");
        if read == 0 {
            break;
        }
        request.extend_from_slice(&byte);
        if request.len() > 65536 || request.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&request).into_owned();
    match scenario {
        Scenario::Ok { trailing } => {
            let mut response: Vec<u8> = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
            if let Some(trailing) = trailing {
                response.extend_from_slice(trailing);
            }
            stream.write_all(&response).await.expect("write response");
            stream.flush().await.expect("flush");
            // Эхо-петля: байты цели консумируются и возвращаются.
            let mut buf = [0u8; 4096];
            loop {
                let read = stream.read(&mut buf).await.expect("read payload");
                if read == 0 {
                    break;
                }
                stream.write_all(&buf[..read]).await.expect("echo");
                stream.flush().await.expect("flush");
            }
        }
        Scenario::Status(code) => {
            let response = format!("HTTP/1.1 {code} Refused\r\n\r\n");
            stream.write_all(response.as_bytes()).await.expect("write");
            stream.flush().await.expect("flush");
        }
        Scenario::RequireAuth { expected } => {
            let header = format!("Proxy-Authorization: Basic {expected}");
            if text.lines().any(|line| line == header) {
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .expect("write");
                stream.flush().await.expect("flush");
                let mut buf = [0u8; 4096];
                loop {
                    let read = stream.read(&mut buf).await.expect("read payload");
                    if read == 0 {
                        break;
                    }
                    stream.write_all(&buf[..read]).await.expect("echo");
                    stream.flush().await.expect("flush");
                }
            } else {
                stream
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    .await
                    .expect("write");
                stream.flush().await.expect("flush");
            }
        }
        Scenario::Capture => {
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .expect("write");
            stream.flush().await.expect("flush");
        }
    }
    text
}

/// Клиентский хендшейк против прокси по адресу (после хендшейка стрим
/// открыт — хвост/эхо читаемы).
async fn connect_handshake(
    addr: std::net::SocketAddr,
    target: &str,
    auth: Option<&BasicAuth>,
    headers: &[(String, String)],
) -> Result<TcpStream, aeris_http_proxy::Error> {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    aeris_http_proxy::handshake_connect(&mut stream, target, auth, headers).await?;
    Ok(stream)
}

#[tokio::test]
async fn tcp_echo_after_handshake() {
    // 200 → хендшейк успешен → стрим сырой двусторонний (эхо цели).
    let (addr, server) = spawn_proxy(Scenario::Ok { trailing: None }).await;
    let mut stream = connect_handshake(addr, "example.com:443", None, &[])
        .await
        .expect("handshake");
    stream.write_all(b"ping").await.expect("write");
    stream.flush().await.expect("flush");
    let mut buf = [0u8; 16];
    let read = stream.read(&mut buf).await.expect("read echo");
    assert_eq!(&buf[..read], b"ping");
    // Закрытие: эхо-петля сервера завершается по EOF.
    stream.shutdown().await.expect("shutdown");
    server.await.expect("server task");
}

#[tokio::test]
async fn trailing_bytes_behind_response_remain() {
    // Ключевой байтовый контракт (паритет `WarpConnWithBioReader`,
    // http.go:56-62): прокси прислал первые байты цели СРАЗУ за ответом
    // (ОДНИМ write) — они остаются читаемыми после хендшейка.
    let (addr, server) = spawn_proxy(Scenario::Ok {
        trailing: Some(b"HELLO-FROM-TARGET"),
    })
    .await;
    let mut stream = connect_handshake(addr, "example.com:443", None, &[])
        .await
        .expect("handshake");
    // Читаем хвост ПЕРВЫМ (без потерь и пере-чтения).
    let mut buf = [0u8; 32];
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("хвост не потерялся")
        .expect("read");
    assert_eq!(&buf[..read], b"HELLO-FROM-TARGET");
    stream.shutdown().await.expect("shutdown");
    server.await.expect("server task");
}

#[tokio::test]
async fn auth_round_trip_and_refusal() {
    // Верные учётные данные → 200 + эхо; без учётных → 407.
    let auth = BasicAuth::new("alice", "s3cret").expect("auth");
    let expected = base64_expected("alice:s3cret");

    let (addr, server) = spawn_proxy(Scenario::RequireAuth {
        expected: expected.clone(),
    })
    .await;
    let mut stream = connect_handshake(addr, "h:1", Some(&auth), &[])
        .await
        .expect("верные учётные — 200");
    stream.write_all(b"ping").await.expect("write");
    stream.flush().await.expect("flush");
    let mut buf = [0u8; 16];
    let read = stream.read(&mut buf).await.expect("read echo");
    assert_eq!(&buf[..read], b"ping");
    stream.shutdown().await.expect("shutdown");
    server.await.expect("server task");

    // Без учётных данных — 407 (паритет «HTTP need auth»).
    let (addr, server) = spawn_proxy(Scenario::RequireAuth { expected }).await;
    let err = connect_handshake(addr, "h:1", None, &[])
        .await
        .expect_err("нет учётных — отказ");
    assert_eq!(err.kind(), ErrorKind::AuthRequired);
    server.await.expect("server task");
}

#[tokio::test]
async fn refusal_paths_classification() {
    // 405 / 502 / 403 — классификация паритета (http.go:132-148).
    for (code, kind) in [
        (405u16, ErrorKind::MethodNotAllowed),
        (502, ErrorKind::ServerStatus(502)),
        (403, ErrorKind::UnexpectedStatus(403)),
    ] {
        let (addr, server) = spawn_proxy(Scenario::Status(code)).await;
        let err = connect_handshake(addr, "h:1", None, &[])
            .await
            .expect_err("отказ");
        assert_eq!(err.kind(), kind, "код {code}");
        server.await.expect("server task");
    }
}

#[tokio::test]
async fn custom_headers_reach_server() {
    // Кастомные заголовки едут в запросе (паритет HttpOption.Headers);
    // дефолтный Host переопределён; регистр значим (`host` — отдельно).
    let headers = vec![
        ("Host".to_owned(), "override.example:443".to_owned()),
        ("X-Aeris-Test".to_owned(), "yes".to_owned()),
    ];
    let (addr, server) = spawn_proxy(Scenario::Capture).await;
    let mut stream = connect_handshake(addr, "198.51.100.7:443", None, &headers)
        .await
        .expect("handshake");
    let request = server.await.expect("server task");
    assert!(request.starts_with("CONNECT 198.51.100.7:443 HTTP/1.1\r\n"));
    assert!(request.contains("Host: override.example:443\r\n"));
    assert!(request.contains("X-Aeris-Test: yes\r\n"));
    // Дефолты присутствуют.
    assert!(request.contains("User-Agent: Go-http-client/1.1\r\n"));
    assert!(request.contains("Proxy-Connection: Keep-Alive\r\n"));
    stream.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn malformed_target_is_refused_before_network() {
    // Инъекционные формы цели — отказ ДО сети (защита запроса).
    assert!(format_connect_target("bad\nhost", 80).is_err());
    let err = build_connect_request("h\r\n:1", None, &[]).expect_err("injection");
    assert_eq!(err.kind(), ErrorKind::InvalidTarget);
}

/// Base64 стандартного алфавита `"alice:s3cret"` (паритет Go
/// `StdEncoding`) — фиксированный вектор ожиданий харнесса (интеграционный
/// тест видит ТОЛЬКО публичный API крейта — dev-зависимость не нужна).
fn base64_expected(_input: &str) -> String {
    "YWxpY2U6czNjcmV0".to_owned()
}
