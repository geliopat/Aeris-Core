//! Stage 3 load measurements (CORE-03): capacity saturation at the product
//! default, the bounded pending wait queue under load, a cancellation storm
//! with capacity accounting, and a loopback TCP echo throughput run.
//!
//! These tests assert TERMINATION, bounded behavior and data integrity —
//! never absolute performance. Throughput numbers are printed for the
//! documentation record and must not be turned into product limits.

use aeris_transport::{Error, Operation, Settings, Transport};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn settings() -> Settings {
    Settings {
        capacity_timeout: Duration::from_millis(200),
        connect_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(3),
        ..Settings::default()
    }
}

/// Asserts a terminal `Cancelled` outcome without requiring `Debug` on the
/// handle type.
fn assert_cancelled<T>(result: Result<T, Error>, context: &str) {
    match result {
        Err(Error::Cancelled) => {}
        Ok(_) => panic!("{context}: expected Cancelled, got a live handle"),
        Err(other) => panic!("{context}: expected Cancelled, got {other}"),
    }
}

/// Asserts a bounded capacity timeout without requiring `Debug` on the handle
/// type.
fn assert_capacity_timeout<T>(result: Result<T, Error>, context: &str) {
    match result {
        Err(Error::Timeout(Operation::Capacity)) => {}
        Ok(_) => panic!("{context}: expected a capacity timeout, got a live handle"),
        Err(other) => panic!("{context}: expected a capacity timeout, got {other}"),
    }
}

#[tokio::test]
async fn default_capacity_admits_256_sockets_and_bounds_the_257th() {
    // Product default: 256 sockets, 256 queued waiters. Saturate the
    // semaphore, then prove the 257th request is bounded by capacity_timeout.
    let transport = Transport::new(Settings {
        capacity_timeout: Duration::from_millis(300),
        ..Settings::default()
    })
    .expect("transport");
    let capacity = Settings::default().max_sockets;
    assert_eq!(capacity, 256, "the documentation record assumes 256");
    let mut held = Vec::new();
    for _ in 0..capacity {
        held.push(transport.bind_udp(loopback()).await.expect("slot"));
    }
    let started = Instant::now();
    assert_capacity_timeout(transport.bind_udp(loopback()).await, "257th request");
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the 257th request must wait the full capacity_timeout"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(held);
}

#[tokio::test]
async fn connect_udp_capacity_exhaustion_maps_timeout() {
    // D-54: региональная `?`-ветка резерва capacity в connect_udp —
    // тот же путь исчерпания, что и для TCP/UDP-bind, но через отдельный
    // вызываемый сайт (строка резерва у connect_udp).
    let transport = Transport::new(Settings {
        max_sockets: 1,
        capacity_timeout: Duration::from_millis(100),
        ..settings()
    })
    .expect("transport");
    let occupied = transport.bind_udp(loopback()).await.expect("occupy");
    assert_capacity_timeout(
        transport.connect_udp(loopback()).await,
        "connect_udp under saturation",
    );
    drop(occupied);
}

#[tokio::test]
async fn pending_wait_queue_is_bounded_and_shutdown_releases_waiters() {
    // max_sockets=1, max_pending_sockets=2: one slot, two queued waiters,
    // the third waiter is refused immediately.
    let transport = Transport::new(Settings {
        max_sockets: 1,
        max_pending_sockets: 2,
        capacity_timeout: Duration::from_secs(10),
        ..settings()
    })
    .expect("transport");
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let address = listener.local_addr().expect("address");
    let occupied = transport.bind_udp(loopback()).await.expect("occupy");

    let mut waiters = Vec::new();
    for _ in 0..2 {
        let clone = transport.clone();
        waiters.push(tokio::spawn(
            async move { clone.connect_tcp(address).await },
        ));
        // Let the waiter reach its first await (it parks in the queue).
        tokio::task::yield_now().await;
    }
    // Queue is full: an immediate refusal, not a wait.
    match tokio::time::timeout(Duration::from_secs(1), transport.connect_tcp(address)).await {
        Ok(Err(Error::CapacityQueueFull)) => {}
        Ok(Ok(_)) => panic!("expected CapacityQueueFull, got a live handle"),
        Ok(Err(other)) => panic!("expected CapacityQueueFull, got {other}"),
        Err(_) => panic!("queue-full refusal must be immediate"),
    }
    // Shutdown releases every waiter with a terminal Cancelled.
    transport.shutdown();
    for waiter in waiters {
        let joined = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter deadline")
            .expect("waiter join");
        assert_cancelled(joined, "queue waiter after shutdown");
    }
    drop(occupied);
}

#[tokio::test]
async fn cancellation_storm_keeps_capacity_accounting() {
    // 16 connect tasks against a bound listener with max_sockets=4; half the
    // tasks are aborted mid-flight. Invariants: every task terminates, and
    // afterwards the full capacity is available again (a fresh bind succeeds
    // without waiting).
    let transport = Transport::new(Settings {
        max_sockets: 4,
        capacity_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(3),
        ..settings()
    })
    .expect("transport");
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let address = listener.local_addr().expect("address");

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let clone = transport.clone();
        tasks.push(tokio::spawn(async move {
            // A successful connection is dropped immediately: churn.
            if let Err(err) = clone.connect_tcp(address).await {
                assert!(
                    matches!(
                        err,
                        Error::Cancelled
                            | Error::Timeout(_)
                            | Error::Io(_, _)
                            | Error::CapacityQueueFull
                    ),
                    "unexpected churn error: {err}"
                );
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    for task in tasks.iter().skip(8) {
        task.abort();
    }
    for (index, task) in tasks.into_iter().enumerate() {
        let joined = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap_or_else(|_| panic!("task {index}: storm task hung"));
        if let Err(join_err) = joined {
            assert!(
                join_err.is_cancelled(),
                "task {index} failed unexpectedly: {join_err}"
            );
        }
    }
    // Capacity accounting: every permit came back.
    let started = Instant::now();
    match transport.bind_udp(loopback()).await {
        Ok(socket) => drop(socket),
        Err(err) => panic!("capacity must be fully released: {err}"),
    }
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn tcp_echo_throughput_run_preserves_bytes() {
    // 16 MiB echoed over one connection with borrowed split halves (concurrent
    // read and write on the same socket). Integrity is verified byte-for-byte;
    // the bound is generous so CI variance cannot flake. The printed rate is
    // the documentation record, not a limit.
    const TOTAL: usize = 16 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;
    let listener = TcpListener::bind(loopback()).await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buffer = vec![0u8; CHUNK];
        // Echo exactly TOTAL bytes, then finish on its own. Counting bytes (not
        // waiting for EOF) keeps the server termination deterministic and avoids
        // a close that would fight the borrowed halves.
        let mut echoed = 0;
        while echoed < TOTAL {
            let count = stream.read(&mut buffer).await.expect("server read");
            assert!(count > 0, "server saw EOF before the full payload");
            stream
                .write_all(&buffer[..count])
                .await
                .expect("server echo");
            echoed += count;
        }
    });
    let transport = Transport::new(settings()).expect("transport");
    let mut connection = transport.connect_tcp(address).await.expect("connect");
    let (mut reader, mut writer) = connection.split();

    let started = Instant::now();
    // Borrowed halves are not `'static`, so they cannot be spawned. Run the
    // writer and reader concurrently with `join!` in this task: that is the
    // intended use of the borrowed split (full duplex on one socket slot).
    let writer_fut = async {
        let mut payload = vec![0u8; CHUNK];
        let mut seed = 0u8;
        let mut written = 0;
        while written < TOTAL {
            let len = CHUNK.min(TOTAL - written);
            for byte in &mut payload[..len] {
                *byte = seed;
                seed = seed.wrapping_add(37);
            }
            // `write` is one partial write; advance by the returned count.
            let mut offset = 0;
            while offset < len {
                offset += writer
                    .write(&payload[offset..len])
                    .await
                    .expect("echo write");
            }
            written += len;
        }
    };
    let reader_fut = async {
        let mut buffer = vec![0u8; CHUNK];
        let mut received = 0;
        let mut expected = 0u8;
        while received < TOTAL {
            let count = reader.read(&mut buffer).await.expect("echo read");
            assert!(count > 0, "echo stream ended early");
            for byte in &buffer[..count] {
                assert_eq!(*byte, expected, "echo stream corrupted at byte {received}");
                expected = expected.wrapping_add(37);
            }
            received += count;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(writer_fut, reader_fut)
    })
    .await
    .expect("echo deadline");
    let elapsed = started.elapsed();
    let mib_per_second = TOTAL as f64 / 1_048_576_f64 / elapsed.as_secs_f64();
    println!("tcp echo: {TOTAL} bytes in {elapsed:?} = {mib_per_second:.1} MiB/s");
    assert!(
        elapsed < Duration::from_secs(30),
        "echo run took {elapsed:?}"
    );
    // The server finishes on its own after echoing TOTAL bytes; the connection
    // and its borrowed halves drop at the end of the test.
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server deadline")
        .expect("server join");
}
