//! Stage 3 lifecycle audit coverage (CORE-03, STATUS stage-3 items):
//! socket ownership on stop, the I/O-readiness-versus-cancellation race,
//! bounded connect stages, and fail-closed handle issuance. Every test works
//! on loopback only and asserts TERMINATION within a generous deadline; a
//! hang fails the test.

use aeris_transport::{Error, Operation, Settings, Transport, UDP_RECEIVE_BUFFER};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn settings() -> Settings {
    Settings {
        max_sockets: 4,
        capacity_timeout: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(3),
        ..Settings::default()
    }
}

/// Asserts a terminal `Cancelled` outcome for any handle type.
fn assert_cancelled<T>(result: Result<T, Error>, context: &str) {
    match result {
        Err(Error::Cancelled) => {}
        Ok(_) => panic!("{context}: expected Cancelled, got a live handle"),
        Err(other) => panic!("{context}: expected Cancelled, got {other}"),
    }
}

/// Verifies the outcome of an operation racing shutdown: either a legitimate
/// result (the operation completed before stop took effect) or a terminal
/// error. Anything else (a hang, a panic, an unexpected error kind) fails the
/// test. A handed-out handle is dropped here; its socket must close.
fn verify_connect_result(result: Result<aeris_transport::TcpConnection, Error>) {
    match result {
        Ok(connection) => drop(connection),
        Err(Error::Cancelled) => {}
        // The OS may abort a connect whose socket was dropped mid-flight.
        Err(Error::Io(Operation::Connect, _)) => {}
        Err(other) => panic!("unexpected connect error: {other}"),
    }
}

#[tokio::test]
async fn shutdown_during_capacity_wait_cancels_connect_exactly() {
    // Deterministic: the connect is parked in the capacity queue when stop
    // fires, so the only possible outcome is Cancelled.
    let transport = Transport::new(Settings {
        max_sockets: 1,
        capacity_timeout: Duration::from_secs(30),
        ..settings()
    })
    .expect("transport");
    let occupied = transport.bind_udp(loopback()).await.expect("occupy slot");
    let waiting = transport.clone();
    let task = tokio::spawn(async move { waiting.connect_tcp(loopback()).await });
    tokio::task::yield_now().await;
    transport.shutdown();
    let joined = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("termination deadline")
        .expect("task join");
    assert_cancelled(joined, "capacity-wait connect");
    drop(occupied);
}

#[tokio::test]
async fn shutdown_during_connect_is_terminating() {
    // Race storm: connect races shutdown repeatedly. Every outcome must be
    // terminal (Connected / Cancelled / Aborted); a hang fails the test.
    for round in 0..20 {
        let listener = TcpListener::bind(loopback()).await.expect("bind");
        let address = listener.local_addr().expect("address");
        let transport = Transport::new(settings()).expect("transport");
        let connecting = transport.clone();
        let task = tokio::spawn(async move { connecting.connect_tcp(address).await });
        tokio::task::yield_now().await;
        transport.shutdown();
        // verify_connect_result panics on any non-terminal outcome and drops
        // a handed-out handle; a hang fails the deadline below.
        match tokio::time::timeout(Duration::from_secs(5), task).await {
            Ok(joined) => verify_connect_result(joined.expect("task join")),
            Err(_) => panic!("round {round}: connect hung after shutdown"),
        }
        drop(listener);
    }
}

#[tokio::test]
async fn dropped_connection_closes_socket_after_shutdown() {
    // Ownership: after shutdown the owner still closes the OS socket by
    // dropping the handle; the peer observes EOF.
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut payload = Vec::new();
        let mut chunk = [0; 64];
        loop {
            let count = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("server read deadline")
                .expect("server read");
            if count == 0 {
                break;
            }
            payload.extend_from_slice(&chunk[..count]);
        }
        payload
    });
    let transport = Transport::new(settings()).expect("transport");
    let mut connection = transport.connect_tcp(address).await.expect("connect");
    connection.write(b"payload").await.expect("write");
    transport.shutdown();
    drop(connection);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server deadline")
            .expect("server join"),
        b"payload"
    );
}

#[tokio::test]
async fn io_read_race_with_shutdown_is_terminating_and_blocks_afterwards() {
    // The readiness-versus-cancellation race: a read that becomes ready
    // around stop time must terminate. After Cancelled, new I/O is refused
    // immediately (no io_timeout wait).
    for round in 0..10 {
        let listener = TcpListener::bind(loopback()).await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let chunk = vec![7u8; 4096];
            loop {
                if stream.write_all(&chunk).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        let transport = Transport::new(Settings {
            io_timeout: Duration::from_secs(30),
            ..settings()
        })
        .expect("transport");
        let mut connection = transport.connect_tcp(address).await.expect("connect");
        let reader = tokio::spawn(async move {
            let mut buffer = vec![0; 4096];
            loop {
                let read =
                    tokio::time::timeout(Duration::from_secs(5), connection.read(&mut buffer))
                        .await
                        .expect("read deadline");
                match read {
                    Ok(count) => assert!(count > 0),
                    Err(Error::Cancelled) => break,
                    Err(other) => panic!("unexpected read error: {other}"),
                }
            }
            // New I/O after stop is refused immediately (Cancelled, not the
            // 30 s Timeout).
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), connection.read(&mut buffer))
                    .await
                    .expect("post-cancel read deadline"),
                Err(Error::Cancelled)
            );
        });
        tokio::task::yield_now().await;
        transport.shutdown();
        tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .unwrap_or_else(|_| panic!("round {round}: reader hung"))
            .expect("reader join");
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }
}

#[tokio::test]
async fn new_tcp_io_after_shutdown_is_cancelled_without_waiting() {
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let address = listener.local_addr().expect("address");
    let transport = Transport::new(Settings {
        io_timeout: Duration::from_secs(30),
        ..settings()
    })
    .expect("transport");
    let mut connection = transport.connect_tcp(address).await.expect("connect");
    transport.shutdown();
    let started = Instant::now();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), connection.read(&mut [0; 8]))
            .await
            .expect("read deadline"),
        Err(Error::Cancelled)
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), connection.write(b"x"))
            .await
            .expect("write deadline"),
        Err(Error::Cancelled)
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), connection.shutdown_write())
            .await
            .expect("half-close deadline"),
        Err(Error::Cancelled)
    );
    // Cancelled, not Timeout: the stop signal wins over the 30 s deadline.
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn udp_io_after_shutdown_is_cancelled() {
    let transport = Transport::new(Settings {
        io_timeout: Duration::from_secs(30),
        ..settings()
    })
    .expect("transport");
    let socket = transport.bind_udp(loopback()).await.expect("bind");
    transport.shutdown();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), socket.send_to(b"x", loopback()))
            .await
            .expect("send deadline"),
        Err(Error::Cancelled)
    );
    let mut buffer = vec![0; UDP_RECEIVE_BUFFER];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
            .await
            .expect("recv deadline"),
        Err(Error::Cancelled)
    );
}

#[tokio::test]
async fn shutdown_is_idempotent_and_refuses_new_handles() {
    let transport = Transport::new(settings()).expect("transport");
    transport.shutdown();
    transport.shutdown();
    // Fail-closed: no new handles (and no capacity consumed) after stop.
    assert_cancelled(
        transport.connect_tcp(loopback()).await,
        "connect after stop",
    );
    assert_cancelled(transport.bind_udp(loopback()).await, "bind after stop");
}
