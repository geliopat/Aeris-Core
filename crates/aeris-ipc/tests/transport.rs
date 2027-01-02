//! Transport-level regression tests for the Windows Named Pipe layer.
//!
//! These pin down OS-level behavior that the contract tests exercise only
//! indirectly: concurrent overlapped reads and writes on one duplex pipe
//! handle must be independent of each other.

use aeris_ipc::contract::ErrorCode;
use aeris_ipc::winpipe::{
    ReadOutcome, accept_connection, connect_client, create_server_pipe, test_api_dacl_sddl,
};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\aeris.transport.test.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    )
}

/// A server `WriteFile` issued while a server `ReadFile` is pending on the same
/// duplex handle must not complete the read. Each overlapped operation carries
/// its own `OVERLAPPED` structure and event object (MSDN "Synchronous and
/// Overlapped Pipe I/O" requires this for simultaneous operations on one
/// handle); with `hEvent = NULL` a concurrent write spuriously finished the
/// pending read with 0 bytes and tore the session down.
#[test]
fn server_write_during_pending_read_is_independent() {
    let name = unique_pipe_name();
    let sddl = test_api_dacl_sddl();
    let pipe = Arc::new(create_server_pipe(&name, &sddl, 1).expect("create pipe"));
    let shutdown = AtomicBool::new(false);

    // Client writes one frame, then a second frame while the server's read is
    // still pending, keeping the connection open throughout.
    let client_name = name.clone();
    let client = std::thread::spawn(move || {
        let client = connect_client(&client_name).expect("client connect");
        client.write_frame(b"frame-1").expect("client write 1");
        std::thread::sleep(Duration::from_millis(600));
        client.write_frame(b"frame-2").expect("client write 2");
        std::thread::sleep(Duration::from_millis(400));
    });

    accept_connection(&pipe, &shutdown).expect("accept");
    let first = pipe.read_frame();
    assert!(
        matches!(first, ReadOutcome::Frame(ref b) if b == b"frame-1"),
        "read#1 unexpected: {first:?}"
    );

    // Read #2 goes pending: the client's next frame is ~600 ms away.
    let (tx, rx) = std::sync::mpsc::channel();
    let pipe_for_read = Arc::clone(&pipe);
    std::thread::spawn(move || {
        let _ = tx.send(pipe_for_read.read_frame());
    });
    std::thread::sleep(Duration::from_millis(100));

    // A server write while read #2 is pending must leave it pending.
    pipe.write_frame(b"response-1").expect("server write");
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "server write must not complete the pending read"
    );

    // The pending read still delivers the client's next frame normally.
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(ReadOutcome::Frame(bytes)) => assert_eq!(bytes, b"frame-2"),
        Ok(other) => panic!("read#2 unexpected: {other:?}"),
        Err(error) => panic!("read#2 timed out: {error}"),
    }

    pipe.cancel_io();
    let _ = client.join();
}

/// AUD-T6-03 примитив: `read_frame_deadline` — кадр при наличии данных
/// (поздняя запись) и честная ошибка класса `Timeout` при истечении
/// границы (message-mode pipe: доступность через `PeekNamedPipe`).
/// Быстрый тест границы (200 мс) — контрактные 5 с хендшейка
/// закрепляет `handshake_deadline.rs`.
#[test]
fn read_frame_deadline_returns_frame_or_timeout_class_error() {
    let name = unique_pipe_name();
    let pipe = Arc::new(create_server_pipe(&name, &test_api_dacl_sddl(), 1).expect("create pipe"));
    let shutdown = AtomicBool::new(false);

    let client_name = name.clone();
    let client = std::thread::spawn(move || {
        let client = connect_client(&client_name).expect("client connect");
        // 1. Ничего не доступно — короткая граница истекает честно.
        let start = Instant::now();
        let outcome = client.read_frame_deadline(Duration::from_millis(200));
        assert!(
            matches!(outcome, ReadOutcome::Error(ref error) if error.code == ErrorCode::Timeout),
            "ожидался класс Timeout: {outcome:?}"
        );
        assert!(
            start.elapsed() >= Duration::from_millis(200),
            "граница выдержана: {:?}",
            start.elapsed()
        );
        // 2. Поздний кадр приходит — граница его возвращает.
        match client.read_frame_deadline(Duration::from_secs(2)) {
            ReadOutcome::Frame(bytes) => assert_eq!(bytes, b"delayed frame"),
            other => panic!("неожиданный исход: {other:?}"),
        }
    });

    accept_connection(&pipe, &shutdown).expect("accept");
    // Запись приходит во втором ожидании клиента (первое уже истекло).
    std::thread::sleep(Duration::from_millis(350));
    pipe.write_frame(b"delayed frame").expect("server write");

    let _ = client.join();
    pipe.cancel_io();
}
