//! Tests for the streaming `AsyncRead` + `AsyncWrite` handle produced by
//! `TcpConnection::into_stream` (stage 5 transport integration).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use aeris_transport::{Error, Settings, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn settings(max_sockets: usize, capacity_timeout: Duration) -> Settings {
    Settings {
        max_sockets,
        capacity_timeout,
        connect_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(3),
        ..Settings::default()
    }
}

/// Spawn an echo server that reads a fixed number of bytes and writes them
/// back, then half-closes. Returns the bound address.
async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf).await.expect("read");
        stream.write_all(&buf).await.expect("echo");
        stream.shutdown().await.expect("shutdown");
    });
    address
}

#[tokio::test]
async fn into_stream_echoes_over_async_read_write() {
    let address = spawn_echo().await;
    let transport = Transport::new(settings(2, Duration::from_millis(100))).expect("transport");
    let connection = transport.connect_tcp(address).await.expect("connect");
    let mut stream = connection.into_stream();

    // Streaming I/O via the AsyncRead/AsyncWrite traits (no transport per-op
    // deadline involved).
    stream.write_all(b"12345678").await.expect("write");
    let mut echoed = [0u8; 8];
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"12345678");

    // The server half-closes; the handle observes EOF.
    let mut extra = [0u8; 1];
    assert_eq!(stream.read(&mut extra).await.expect("eof read"), 0);
}

#[tokio::test]
async fn into_stream_retains_capacity_permit() {
    let address = spawn_echo().await;
    // Only one socket allowed. The first connection's permit must remain held
    // by the streaming handle, so a second connect is bounded by the short
    // capacity timeout instead of succeeding.
    let transport = Transport::new(settings(1, Duration::from_millis(100))).expect("transport");
    let connection = transport.connect_tcp(address).await.expect("first connect");
    let _stream = connection.into_stream();

    // The permit is still held by `_stream`; a second connect must not acquire.
    let second =
        tokio::time::timeout(Duration::from_millis(500), transport.connect_tcp(address)).await;
    match second {
        Err(_elapsed) => panic!("second connect should have been bounded, not hung"),
        Ok(result) => assert!(
            matches!(
                result,
                Err(Error::Timeout(aeris_transport::Operation::Capacity))
            ),
            "expected Capacity timeout while the streaming handle holds the permit"
        ),
    }
}

#[tokio::test]
async fn into_stream_addresses_are_available() {
    let address = spawn_echo().await;
    let transport = Transport::new(settings(2, Duration::from_millis(100))).expect("transport");
    let connection = transport.connect_tcp(address).await.expect("connect");
    let stream = connection.into_stream();
    assert_eq!(stream.peer_addr().expect("peer"), address);
    assert!(stream.local_addr().expect("local").is_ipv4());
}

/// `TcpConnection::local_addr` reports the ephemeral endpoint the OS picked
/// for the outbound connection (D-54 batch 3 slice 1).
#[tokio::test]
async fn tcp_connection_local_addr_is_the_bound_endpoint() {
    let address = spawn_echo().await;
    let transport = Transport::new(settings(2, Duration::from_millis(100))).expect("transport");
    let connection = transport.connect_tcp(address).await.expect("connect");
    let local = connection.local_addr().expect("local");
    assert!(local.is_ipv4());
    assert_ne!(local.port(), 0);
    // The peer side still matches the connect target.
    assert_eq!(connection.peer_addr().expect("peer"), address);
}

/// Streaming handles expose `flush` and `shutdown` through `AsyncWrite`
/// without the per-operation transport deadline; the write side must
/// terminate cleanly and the peer must observe the half-close (D-54 batch 3
/// slice 1).
#[tokio::test]
async fn into_stream_flush_and_shutdown_finish_the_write_side() {
    // Server: read until the client half-closes, then echo everything it got.
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut payload = Vec::new();
        let mut chunk = [0u8; 64];
        loop {
            let count = stream.read(&mut chunk).await.expect("server read");
            if count == 0 {
                break;
            }
            payload.extend_from_slice(&chunk[..count]);
        }
        stream.write_all(&payload).await.expect("server echo");
        stream.shutdown().await.expect("server shutdown");
    });

    let transport = Transport::new(settings(2, Duration::from_millis(100))).expect("transport");
    let connection = transport.connect_tcp(address).await.expect("connect");
    let mut stream = connection.into_stream();

    // Flush pushes the buffered write out; shutdown closes the write side so
    // the server's read loop terminates.
    stream.flush().await.expect("flush");
    stream.write_all(b"half-close-me").await.expect("write");
    stream.shutdown().await.expect("shutdown");

    let echoed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buffer = Vec::new();
        stream.read_to_end(&mut buffer).await.expect("read echo");
        buffer
    })
    .await
    .expect("echo deadline");
    assert_eq!(echoed, b"half-close-me");
    server.await.expect("server join");
}
