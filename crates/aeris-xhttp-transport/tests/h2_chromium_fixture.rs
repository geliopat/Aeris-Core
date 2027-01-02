//! Local h2 fixture test for the Chromium exchange path (D-35 slice 2).
//!
//! Proves the request head (path/query/method/headers) survives the direct
//! h2 handshake intact, and the response body is collected correctly. No
//! TLS: the exchange takes a generic AsyncRead+Write stream.
//!
//! The `firefox_profile_*` tests are flow-control regressions (P2 срез I):
//! the exchange body phase MUST call `release_capacity` after consuming
//! each DATA frame (fork `share.rs` FlowControl docs) — without it the
//! peer's send window is never replenished and a response larger than the
//! advertised stream window (Firefox: 16 KiB) stalls, after which the
//! per-frame budget silently truncated the body.

use std::time::Duration;

use aeris_xhttp_transport::h2_chromium::{
    chromium_h2_exchange, h2_exchange_inline_with_profile, h2_exchange_with_profile,
};
use bytes::Bytes;
use tokio::net::TcpListener;

#[tokio::test]
async fn chromium_exchange_round_trips_path_and_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Server side: accept one h2 connection, capture the request, respond
    // 200 with a known body. (h2 0.4: `Connection::accept` drives the state
    // machine; no separate driver task needed server-side.)
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        match connection.accept().await {
            Some(Ok((request, mut respond))) => {
                let path = request
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str().to_owned());
                // NOTE: the uplink body is NOT read here — RecvStream reads
                // require concurrent connection driving; the full data path
                // is proven by the real-Xray interop echo instead.
                let mut resp = hyper::http::Response::new(());
                *resp.status_mut() = hyper::http::StatusCode::OK;
                let mut stream = respond.send_response(resp, false).unwrap();
                stream
                    .send_data(Bytes::from_static(b"RESPONSE-BODY-1234567890"), true)
                    .unwrap();
                // Drive the connection so queued data flushes; stop on client
                // close (bounded by the test deadline).
                let _ = tokio::time::timeout(Duration::from_secs(8), async {
                    while let Some(_r) = connection.accept().await {}
                })
                .await;
                (path, Bytes::new())
            }
            _ => (None, Bytes::new()),
        }
    });

    // Client side: request to /xhttp/SESS123 with a body.
    let request = hyper::http::Request::builder()
        .method("POST")
        .uri("https://example.invalid/xhttp/SESS123?ed=2048")
        .header("User-Agent", "test")
        .body(())
        .unwrap();

    let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange(
        client_stream,
        request,
        Some(Bytes::from_static(b"UPLINK-CHUNK")),
        23, // min_bytes: "RESPONSE-BODY-1234567890".len()
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    assert_eq!(status, 200);
    assert_eq!(String::from_utf8(body).unwrap(), "RESPONSE-BODY-1234567890");

    let (server_path, _server_body) = server.await.unwrap();
    assert_eq!(server_path.as_deref(), Some("/xhttp/SESS123?ed=2048"));
}

/// Детерминированный паттерн тела: байт i = (i % 251).
fn pattern_body(total: usize) -> Vec<u8> {
    (0..total).map(|i| (i % 251) as u8).collect()
}

/// h2-сервер, отправляющий `total` байт тела чанками по 8 KiB (EOS на
/// последнем), затем драйвящий соединение до закрытия клиентом.
async fn spawn_large_body_server(total: usize) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_request, mut respond))) = connection.accept().await {
            let resp = hyper::http::Response::new(());
            let mut send = respond.send_response(resp, false).unwrap();
            // Чанки 8 KiB: стартовое окно Firefox (16 KiB) исчерпается на
            // 2-м чанке — без возврата ёмкости клиент встанет здесь.
            let chunk_size = 8 << 10;
            let body = pattern_body(total);
            let mut sent = 0usize;
            while sent < total {
                let n = chunk_size.min(total - sent);
                let chunk = body[sent..sent + n].to_vec();
                let end_of_stream = sent + n >= total;
                // send_data буферизует (форк): флеш пойдёт, как только
                // клиент вернёт ёмкость (цикл accept ниже драйвит).
                if send.send_data(Bytes::from(chunk), end_of_stream).is_err() {
                    break;
                }
                sent += n;
            }
        }
        // Драйв соединения: флеш + обработка WINDOW_UPDATE клиента;
        // выход — закрытие клиентом (FIN).
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(_r) = connection.accept().await {}
        })
        .await;
    });
    addr
}

fn test_request() -> hyper::http::Request<()> {
    hyper::http::Request::builder()
        .method("GET")
        .uri("https://example.invalid/xhttp/SESS-FC")
        .header("User-Agent", "test")
        .body(())
        .unwrap()
}

/// Регрессия flow-control (спавн-вариант обменa): тело 64 KiB при окне
/// стрима Firefox 16 KiB. До фикса клиент не возвращал ёмкость → сервер
/// вставал после 16 KiB → 5-секундный бюджет молча усечал тело.
#[tokio::test]
async fn firefox_profile_collects_body_larger_than_stream_window() {
    const TOTAL: usize = 64 << 10; // 4× окно стрима Firefox.
    let addr = spawn_large_body_server(TOTAL).await;
    let profile = aeris_tls::fingerprints::resolve_for_connection("firefox").0;

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (status, body) = h2_exchange_with_profile(
        stream,
        test_request(),
        None,
        TOTAL,
        Duration::from_secs(10),
        profile,
        // AUD-T3B-06: окно отпечатка (дефолт) — тест проверяет flow-
        // control при 16 KiB окне Firefox.
        None,
    )
    .await
    .unwrap();

    assert_eq!(status, 200);
    assert_eq!(
        body.len(),
        TOTAL,
        "тело должно быть собрано целиком (усечение = регрессия flow-control)"
    );
    assert_eq!(body, pattern_body(TOTAL));
}

/// Та же регрессия для inline-варианта (продакшн-форма
/// `connect_xhttp_reality`: borrowed-стрим, драйв через select).
#[tokio::test]
async fn firefox_profile_inline_collects_body_larger_than_stream_window() {
    const TOTAL: usize = 64 << 10;
    let addr = spawn_large_body_server(TOTAL).await;
    let profile = aeris_tls::fingerprints::resolve_for_connection("firefox").0;

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (status, body) = h2_exchange_inline_with_profile(
        &mut stream,
        test_request(),
        None,
        TOTAL,
        Duration::from_secs(10),
        profile,
        // AUD-T3B-06: окно отпечатка (дефолт).
        None,
    )
    .await
    .unwrap();

    assert_eq!(status, 200);
    assert_eq!(body.len(), TOTAL, "усечение = регрессия flow-control");
    assert_eq!(body, pattern_body(TOTAL));
}
