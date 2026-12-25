//! Deep branch coverage for `h2_chromium` (D-54 б3).
//!
//! All tests run against local h2 mock servers over loopback TCP
//! (`127.0.0.1:0`) — no real network, no TLS (the exchange/open functions
//! take a generic IO stream, TLS is the caller's concern). Every mock is a
//! bare `h2::server::handshake` on the accepted socket, mirroring the
//! pattern of `h2_chromium_fixture.rs`.
//!
//! Sanctioned wall-clock: two tests intentionally exercise the 5-second
//! per-frame body budget (`exchange_body_stall_breaks_on_frame_budget`,
//! `inline_exchange_body_stall_breaks_on_budget`) — the arms are only
//! reachable by stalling a server past the fixed budget (D-54 б3 decision).

use std::time::Duration;

use aeris_xhttp::Error;
use aeris_xhttp_transport::h2_chromium::{
    chromium_h2_exchange, chromium_h2_exchange_inline, chromium_h2_open,
    chromium_h2_send_uplink_headless, chromium_h2_uplink_fire_and_forget,
    h2_exchange_inline_with_profile, h2_exchange_with_profile, h2_open_with_profile,
};
use bytes::Bytes;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};

fn get(uri: &str) -> hyper::http::Request<()> {
    hyper::http::Request::builder()
        .method("GET")
        .uri(uri)
        .header("User-Agent", "aeris-test")
        .body(())
        .expect("request")
}

fn post(uri: &str) -> hyper::http::Request<()> {
    hyper::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("User-Agent", "aeris-test")
        .body(())
        .expect("request")
}

async fn bind() -> (TcpListener, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// h2 server: one request → `status` + `body` (EOS). Detached: server tasks
/// are cancelled at test end (the client connection outlives the assertions).
fn spawn_status_server(
    listener: TcpListener,
    status: u16,
    body: &'static [u8],
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = connection.accept().await {
            let mut resp = hyper::http::Response::new(());
            *resp.status_mut() = hyper::http::StatusCode::from_u16(status).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let _ = send.send_data(Bytes::from_static(body), true);
            let _ = tokio::time::timeout(Duration::from_secs(8), async {
                while let Some(_r) = connection.accept().await {}
            })
            .await;
        }
    })
}

/// h2 server: 200 head WITHOUT EOS and no body data — stalls the client's
/// body phase (per-frame budget / connection-close arms).
fn spawn_head_no_body_server(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = connection.accept().await {
            let resp = hyper::http::Response::new(());
            let _ = respond.send_response(resp, false);
            let _ = tokio::time::timeout(Duration::from_secs(8), async {
                while let Some(_r) = connection.accept().await {}
            })
            .await;
        }
    })
}

/// h2 server: handshakes, accepts the request head, then closes WITHOUT
/// responding (response future resolves with an error).
fn spawn_close_server(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let _ = connection.accept().await; // client head arrived
        drop(connection); // close without responding
    })
}

/// h2 server: handshakes and holds silently (never responds) — header-phase
/// deadline arms.
fn spawn_silent_server(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let _ = connection.accept().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    })
}

/// Raw non-h2 garbage on the socket — the connection state machine dies when
/// it parses the garbage (response future / connection future error). NOTE:
/// the fork's `handshake` only writes the client preface — it does not read
/// server frames — so garbage cannot fail the handshake itself; that arm is
/// covered by [`FailingIo`] below.
fn spawn_garbage_server(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.write_all(b"aeris-garbage-not-h2\r\n\r\n").await;
        let _ = stream.flush().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    })
}

/// IO that fails every read AND write — deterministic trigger for the
/// handshake preface-write `map_err` arms (the fork's `handshake2` writes the
/// client preface first and only then hands back the connection; a write
/// error there is the sole handshake failure mode). No sockets involved.
struct FailingIo;

impl tokio::io::AsyncRead for FailingIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other("read-boom")))
    }
}

impl tokio::io::AsyncWrite for FailingIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::Error::other("write-boom")))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

// ===== exchange (spawned connection variant) =====

#[tokio::test]
async fn exchange_get_collects_body_until_eof() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"0123456789ABCDEFGHIJ");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None, // GET: end-of-stream head
        100,  // more than the body → read until EOF
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(String::from_utf8(body).unwrap(), "0123456789ABCDEFGHIJ");
}

#[tokio::test]
async fn exchange_post_with_buffered_body_sends_data() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"ACK");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange(
        stream,
        post("https://example.invalid/xhttp/SESS"),
        Some(Bytes::from_static(b"UPLINK-BUFFERED")),
        3, // "ACK".len() → loop exits after the first frame
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"ACK");
}

#[tokio::test]
async fn exchange_profile_variant_routes_to_firefox_builder() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"ACK");
    let stream = TcpStream::connect(addr).await.unwrap();
    let profile = aeris_tls::fingerprints::resolve_for_connection("firefox").0;
    let (status, body) = h2_exchange_with_profile(
        stream,
        post("https://example.invalid/xhttp/SESS"),
        Some(Bytes::from_static(b"x")),
        3,
        Duration::from_secs(5),
        profile,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"ACK");
}

#[tokio::test]
async fn exchange_non_2xx_rejected() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 404, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::UnexpectedStatus(404));
}

#[tokio::test]
async fn exchange_garbage_handshake_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_garbage_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::Transport);
}

#[tokio::test]
async fn exchange_header_timeout_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_silent_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::Transport);
}

#[tokio::test]
async fn exchange_server_close_before_headers_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_close_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::Transport);
}

#[tokio::test]
async fn exchange_stream_reset_mid_body_breaks() {
    let (listener, addr) = bind().await;
    let _server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = connection.accept().await {
            let resp = hyper::http::Response::new(());
            let mut send = respond.send_response(resp, false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"PART"), false);
            // Flush HEADERS+DATA BEFORE the reset: the fork's send_reset
            // cancels pending stream frames, an unflushed reset would race
            // the head off the wire (client would see reset-before-headers
            // → Transport instead of the mid-body break arm).
            // `accept()` drives the server connection state machine (the
            // fork's server Connection is not a Future): 200ms of driving
            // flushes the queued HEADERS+DATA before the reset below.
            let _ = tokio::time::timeout(Duration::from_millis(200), connection.accept()).await;
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(_r) = connection.accept().await {}
            })
            .await;
        }
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        100, // never reached: the reset ends the body phase first
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(String::from_utf8(body).unwrap(), "PART");
}

/// ~5s wall clock (sanctioned): the server sends the head but never body
/// data; the fixed 5s per-frame budget fires and the exchange returns the
/// (empty) body collected so far with the head status.
#[tokio::test]
async fn exchange_body_stall_breaks_on_frame_budget() {
    let (listener, addr) = bind().await;
    let _server = spawn_head_no_body_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        10,
        Duration::from_secs(8), // outer deadline > per-frame budget
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.is_empty());
}

// ===== exchange (inline / borrowed variant) =====

#[tokio::test]
async fn inline_exchange_success_with_body() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"INLINE-OK");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange_inline(
        stream,
        post("https://example.invalid/xhttp/SESS"),
        Some(Bytes::from_static(b"UPLINK")),
        9, // "INLINE-OK".len()
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(String::from_utf8(body).unwrap(), "INLINE-OK");
}

#[tokio::test]
async fn inline_exchange_profile_variant_success() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"ACK");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = h2_exchange_inline_with_profile(
        stream,
        post("https://example.invalid/xhttp/SESS"),
        Some(Bytes::from_static(b"x")),
        3,
        Duration::from_secs(5),
        None, // None keeps the Chromium set
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"ACK");
}

#[tokio::test]
async fn inline_exchange_garbage_handshake_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_garbage_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange_inline(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::Transport);
}

#[tokio::test]
async fn inline_exchange_header_timeout_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_silent_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange_inline(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::Transport);
}

#[tokio::test]
async fn inline_exchange_server_close_before_headers_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_close_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange_inline(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::Transport);
}

#[tokio::test]
async fn inline_exchange_non_2xx_rejected() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 500, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_exchange_inline(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err, Error::UnexpectedStatus(500));
}

#[tokio::test]
async fn inline_exchange_stream_reset_mid_body_breaks() {
    let (listener, addr) = bind().await;
    let _server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = connection.accept().await {
            let resp = hyper::http::Response::new(());
            let mut send = respond.send_response(resp, false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"PART"), false);
            // Flush HEADERS+DATA before the reset (see the spawn variant).
            // `accept()` drives the server connection state machine (the
            // fork's server Connection is not a Future): 200ms of driving
            // flushes the queued HEADERS+DATA before the reset below.
            let _ = tokio::time::timeout(Duration::from_millis(200), connection.accept()).await;
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(_r) = connection.accept().await {}
            })
            .await;
        }
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange_inline(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        100,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(String::from_utf8(body).unwrap(), "PART");
}

#[tokio::test]
async fn inline_exchange_connection_close_mid_body_breaks() {
    let (listener, addr) = bind().await;
    let _server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = connection.accept().await {
            let resp = hyper::http::Response::new(());
            let mut send = respond.send_response(resp, false).unwrap();
            let _ = send.send_data(Bytes::from_static(b"FIRST"), false);
            // Drive briefly so the DATA frame flushes, then drop the
            // connection without EOS → client body phase sees the connection
            // complete mid-stream.
            let _ = tokio::time::timeout(Duration::from_millis(200), async {
                while let Some(_r) = connection.accept().await {}
            })
            .await;
        }
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange_inline(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        100,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(String::from_utf8(body).unwrap(), "FIRST");
}

/// ~5s wall clock (sanctioned): inline body phase with a stalled server —
/// the fixed 5s sleep arm ends the loop and the exchange returns what it has.
#[tokio::test]
async fn inline_exchange_body_stall_breaks_on_budget() {
    let (listener, addr) = bind().await;
    let _server = spawn_head_no_body_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, body) = chromium_h2_exchange_inline(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        10,
        Duration::from_secs(8),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.is_empty());
}

// ===== open (downlink-returning variant) =====

#[tokio::test]
async fn open_get_returns_downlink_and_no_guard() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"OPEN-BODY");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, mut downlink, guard) = h2_open_with_profile(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        Duration::from_secs(5),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(guard.is_none(), "no body channel → no pump task");

    // Downlink readable to EOF through the borrow accessor.
    let mut collected = Vec::new();
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), downlink.recv_mut().data())
        .await
        .expect("frame within budget")
    {
        collected.extend_from_slice(&frame.expect("frame ok"));
    }
    assert_eq!(String::from_utf8(collected).unwrap(), "OPEN-BODY");
}

#[tokio::test]
async fn open_wrapper_delegates_with_chromium_profile() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (status, _downlink, guard) = chromium_h2_open(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(guard.is_none());
}

#[tokio::test]
async fn open_with_body_channel_pumps_uplink() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Ok(Bytes::from_static(b"UPLINK-CHUNK")))
        .await
        .unwrap();
    drop(tx); // channel close → pump ends the stream with EOS
    let (status, _downlink, guard) = chromium_h2_open(
        stream,
        post("https://example.invalid/xhttp/SESS"),
        Some(rx),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(guard.is_some(), "pump task handle must be returned");
    drop(guard); // abort the (already finished) pump
}

#[tokio::test]
async fn open_producer_error_ends_pump() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Err(std::io::Error::other("producer-boom")))
        .await
        .unwrap();
    drop(tx);
    let (status, _downlink, guard) = chromium_h2_open(
        stream,
        post("https://example.invalid/xhttp/SESS"),
        Some(rx),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(guard.is_some());
}

#[tokio::test]
async fn open_garbage_handshake_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_garbage_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    // `.err()` (not `unwrap_err`): the Ok payload contains H2Downlink, which
    // is not Debug.
    let err = chromium_h2_open(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        Duration::from_secs(5),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

#[tokio::test]
async fn open_header_timeout_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_silent_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_open(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        Duration::from_millis(300),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

#[tokio::test]
async fn open_server_close_before_headers_fails() {
    let (listener, addr) = bind().await;
    let _server = spawn_close_server(listener);
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_open(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        Duration::from_secs(5),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

#[tokio::test]
async fn open_non_2xx_rejected() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 503, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let err = chromium_h2_open(
        stream,
        get("https://example.invalid/xhttp/SESS"),
        None,
        Duration::from_secs(5),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::UnexpectedStatus(503)));
}

// ===== fire-and-forget uplink =====

#[tokio::test]
async fn fire_and_forget_pumps_and_waits_for_head() {
    let (listener, addr) = bind().await;
    // The server MUST answer the head (or close): the f-f tail waits for the
    // response future with a 120s bound — a silent server would stall it.
    let _server = spawn_status_server(listener, 200, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Ok(Bytes::from_static(b"UP1"))).await.unwrap();
    tx.send(Ok(Bytes::from_static(b"UP2"))).await.unwrap();
    drop(tx); // EOS on channel close
    chromium_h2_uplink_fire_and_forget(stream, post("https://example.invalid/xhttp/SESS"), rx)
        .await
        .expect("fire-and-forget uplink");
}

#[tokio::test]
async fn fire_and_forget_producer_error_ends_pump() {
    let (listener, addr) = bind().await;
    let _server = spawn_status_server(listener, 200, b"");
    let stream = TcpStream::connect(addr).await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Err(std::io::Error::other("producer-boom")))
        .await
        .unwrap();
    drop(tx);
    chromium_h2_uplink_fire_and_forget(stream, post("https://example.invalid/xhttp/SESS"), rx)
        .await
        .expect("fire-and-forget uplink ends on producer error");
}

#[tokio::test]
async fn fire_and_forget_handshake_write_failure_fails() {
    // Deterministic handshake failure: the fork's handshake writes the client
    // preface first; a write error there is the handshake's only failure mode.
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    drop(tx);
    let err = chromium_h2_uplink_fire_and_forget(
        FailingIo,
        post("https://example.invalid/xhttp/SESS"),
        rx,
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

// ===== headless uplink (borrowed stream) =====

#[tokio::test]
async fn headless_uplink_sends_body_without_response() {
    let (listener, addr) = bind().await;
    let _server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        // Complete the h2 handshake and hold briefly: the client polls the
        // connection for 200ms after the body, then returns regardless.
        let _ = tokio::time::timeout(Duration::from_secs(1), h2::server::handshake(stream)).await;
    });
    let mut stream = TcpStream::connect(addr).await.unwrap();
    chromium_h2_send_uplink_headless(
        &mut stream,
        post("https://example.invalid/xhttp/SESS"),
        Bytes::from_static(b"UPLINK-HEADLESS"),
    )
    .await
    .expect("headless uplink");
}

#[tokio::test]
async fn headless_uplink_handshake_write_failure_fails() {
    // Deterministic handshake failure via the preface write (see the f-f
    // variant). Headless borrows the stream: `&mut FailingIo` implements
    // AsyncRead/AsyncWrite through tokio's blanket impls.
    let mut io = FailingIo;
    let err = chromium_h2_send_uplink_headless(
        &mut io,
        post("https://example.invalid/xhttp/SESS"),
        Bytes::from_static(b"x"),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

// ===== handshake preface-write failures (map_err arms) =====

#[tokio::test]
async fn exchange_handshake_write_failure_fails() {
    let err = chromium_h2_exchange(
        FailingIo,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

#[tokio::test]
async fn inline_exchange_handshake_write_failure_fails() {
    let err = chromium_h2_exchange_inline(
        FailingIo,
        get("https://example.invalid/xhttp/SESS"),
        None,
        0,
        Duration::from_secs(5),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

#[tokio::test]
async fn open_handshake_write_failure_fails() {
    let err = chromium_h2_open(
        FailingIo,
        get("https://example.invalid/xhttp/SESS"),
        None,
        Duration::from_secs(5),
    )
    .await
    .err();
    assert_eq!(err, Some(Error::Transport));
}

// ===== uplink pump send_data Err arms (peer reset, deterministic) =====

/// The server answers 200 (no EOS) and then — after flushing the head —
/// resets the stream. h2 RST_STREAM closes the WHOLE stream (fork state.rs
/// `recv_reset` → `Closed(Cause::Error)`), so the client's send half is
/// terminal: the pump parked on the empty channel, woken by a chunk handed
/// over AFTER the reset was processed, fails `send_data` and breaks out
/// (the Err arm). The channel is kept open — the pump can only exit via
/// that arm, so the guard completing proves it fired.
#[tokio::test]
async fn open_stream_reset_breaks_pump_send_data() {
    let (listener, addr) = bind().await;
    let _server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = connection.accept().await {
            let resp = hyper::http::Response::new(());
            let _ = respond.send_response(resp, false);
            // Flush HEADERS BEFORE the reset: the fork's send_reset cancels
            // pending stream frames (same discipline as
            // exchange_stream_reset_mid_body_breaks).
            let _ = tokio::time::timeout(Duration::from_millis(200), connection.accept()).await;
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(_r) = connection.accept().await {}
            })
            .await;
        }
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let (status, _downlink, guard) = chromium_h2_open(
        stream,
        post("https://example.invalid/xhttp/SESS"),
        Some(rx),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    let guard = guard.expect("pump handle must be returned");
    // The reset went out after the 200ms flush drive; wait well past
    // loopback delivery + the client connection task processing it.
    tokio::time::sleep(Duration::from_millis(400)).await;
    tx.send(Ok(Bytes::from_static(b"LATE")))
        .await
        .expect("send into the open channel");
    // The pump exits ONLY via the send_data Err arm (the channel stays
    // open — a channel-close exit would leave it parked on recv forever).
    tokio::time::timeout(Duration::from_secs(5), guard)
        .await
        .expect("pump must exit via the send_data Err arm")
        .expect("pump task must not panic");
    drop(tx);
}

/// Same construction for the fire-and-forget uplink: the server resets the
/// request stream while the f-f pump is parked on the empty channel; the
/// chunk handed over afterwards fails `send_data` → break (the Err arm).
/// The function then completes: the response future resolves on cancel, so
/// the bounded tail returns immediately. The channel stays open — the loop
/// can only exit via that arm.
#[tokio::test]
async fn fire_and_forget_stream_reset_breaks_pump() {
    let (listener, addr) = bind().await;
    let _server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        if let Some(Ok((_req, mut respond))) = connection.accept().await {
            // Let the client head arrive and the connection settle, then reset.
            let _ = tokio::time::timeout(Duration::from_millis(200), connection.accept()).await;
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(_r) = connection.accept().await {}
            })
            .await;
        }
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let task = tokio::spawn(async move {
        chromium_h2_uplink_fire_and_forget(stream, post("https://example.invalid/xhttp/SESS"), rx)
            .await
    });
    // f-f: handshake → head (no EOS) → pump parked. The reset lands ~200ms
    // in; wait well past its processing before handing over a chunk.
    tokio::time::sleep(Duration::from_millis(500)).await;
    tx.send(Ok(Bytes::from_static(b"LATE")))
        .await
        .expect("send into the open channel");
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("f-f uplink must complete via the send_data Err arm")
        .expect("task must not panic")
        .expect("f-f uplink must succeed (response future resolves on cancel)");
    drop(tx);
}
