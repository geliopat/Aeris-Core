//! D-54 hardening tests for the named-pipe transport layer: cooperative-
//! close guards, immediate failures after a client disconnect, the pending-
//! write escape hatch (write_busy + cancel_io), the bounded disconnect wait
//! (deadline and drain paths), pipe creation failures, the early-connect
//! race, invalid-name mapping and the admin-verification entry points.
//! Every test uses a unique pipe name; no real service endpoint is touched.

#![cfg(windows)]

use aeris_ipc::contract::ErrorCode;
use aeris_ipc::winpipe::{
    ReadOutcome, ServerPipe, accept_connection, connect_client, create_server_pipe,
    test_api_dacl_sddl, verify_admin_client,
};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\aeris.wire.hard.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    )
}

fn setup() -> (String, Arc<ServerPipe>) {
    let name = unique_pipe_name();
    let pipe =
        Arc::new(create_server_pipe(&name, &test_api_dacl_sddl(), 1).expect("create server pipe"));
    (name, pipe)
}

#[test]
fn closed_pipe_rejects_reads_and_writes() {
    // D-54: the cooperative-close guards on both directions (read returns
    // Closed, write returns a typed Io error) — no connection required.
    let (_name, pipe) = setup();
    pipe.request_close();
    assert!(matches!(pipe.read_frame(), ReadOutcome::Closed));
    let error = pipe
        .write_frame(b"x")
        .expect_err("closed pipe must reject writes");
    assert_eq!(error.code, ErrorCode::Io);
    assert_eq!(error.message, "pipe closed");
}

#[test]
fn client_close_guards_read_and_write() {
    // D-54: the ClientPipe cooperative-close guards — after request_close
    // both directions fail typed, never block or panic.
    let (name, _pipe) = setup();
    let shutdown = AtomicBool::new(false);
    let client_name = name.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let client = connect_client(&client_name).expect("connect");
        client.request_close();
        let read = client.read_frame();
        let write = client.write_frame(b"x").err();
        let _ = tx.send((read, write));
        // Keep the connection alive until the main thread accepts.
        std::thread::sleep(Duration::from_millis(300));
    });
    accept_connection(&_pipe, &shutdown).expect("accept");
    let (read, write) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("client result");
    assert!(matches!(read, ReadOutcome::Closed));
    let write = write.expect("write must fail");
    assert_eq!(write.code, ErrorCode::Io);
    assert_eq!(write.message, "client pipe closed");
}

#[test]
fn immediate_failures_after_client_disconnect() {
    // D-54: a read/write issued AFTER the client dropped fails immediately
    // with typed errors (the immediate-error arms of read_frame/write_frame
    // — existing tests only covered the pending-then-abort paths).
    let (name, pipe) = setup();
    let shutdown = AtomicBool::new(false);
    let client_name = name.clone();
    let client = std::thread::spawn(move || {
        let _client = connect_client(&client_name).expect("connect");
        std::thread::sleep(Duration::from_millis(200));
        // drop closes the handle here: the server's next op fails instantly.
    });
    accept_connection(&pipe, &shutdown).expect("accept");
    let _ = client.join();
    std::thread::sleep(Duration::from_millis(200)); // let the break settle
    match pipe.read_frame() {
        ReadOutcome::Disconnected => {}
        other => panic!("read after disconnect unexpected: {other:?}"),
    }
    let error = pipe.write_frame(b"x").expect_err("write after disconnect");
    assert_eq!(error.code, ErrorCode::Io);
    assert_eq!(error.message, "pipe disconnected");
}

#[test]
fn pipe_creation_failures_are_typed() {
    // D-54: a malformed SDDL is rejected at descriptor build; the OS
    // rejects nMaxInstances=0 — both typed Internal errors, the service-
    // startup path must fail honestly on a bad DACL configuration.
    let name = unique_pipe_name();
    let error = match create_server_pipe(&name, "D:(A;;GA;;;SY", 1) {
        Err(error) => error,
        Ok(_) => panic!("bad SDDL must be rejected"),
    };
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(error.message, "cannot build pipe security descriptor");
    let error = match create_server_pipe(&name, &test_api_dacl_sddl(), 0) {
        Err(error) => error,
        Ok(_) => panic!("zero instances must be rejected"),
    };
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(error.message, "cannot create pipe instance");
}

#[test]
fn early_client_connect_is_tolerated() {
    // D-54: a client that connects BEFORE accept_connection runs is picked
    // up via the ERROR_PIPE_CONNECTED arm (production race: the client is
    // faster than the accept thread) — the connection must not be lost.
    let (name, pipe) = setup();
    let shutdown = AtomicBool::new(false);
    let client_name = name.clone();
    let client = std::thread::spawn(move || {
        let client = connect_client(&client_name).expect("connect");
        client.write_frame(b"early").expect("write");
        std::thread::sleep(Duration::from_millis(300));
    });
    std::thread::sleep(Duration::from_millis(150)); // client connects first
    accept_connection(&pipe, &shutdown).expect("early connect tolerated");
    match pipe.read_frame() {
        ReadOutcome::Frame(bytes) => assert_eq!(bytes, b"early"),
        other => panic!("unexpected: {other:?}"),
    }
    let _ = client.join();
}

#[test]
fn wait_for_disconnect_deadline_and_drain_paths() {
    // D-54: the bounded wait was never exercised — a zero deadline returns
    // immediately; a connected-but-quiet client exhausts the deadline via
    // the cancel/reap path; a frame arriving during the wait is drained and
    // the wait continues until the deadline.
    let (name, pipe) = setup();

    // Zero deadline: immediate return, no I/O.
    let start = Instant::now();
    pipe.wait_for_disconnect(Duration::ZERO);
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "zero deadline returned late: {:?}",
        start.elapsed()
    );

    let shutdown = AtomicBool::new(false);
    let client_name = name.clone();
    let client = std::thread::spawn(move || {
        let client = connect_client(&client_name).expect("connect");
        std::thread::sleep(Duration::from_millis(100));
        client.write_frame(b"late").expect("write");
        std::thread::sleep(Duration::from_millis(900));
        // The client keeps the connection until after the wait ends.
    });
    accept_connection(&pipe, &shutdown).expect("accept");
    // The frame arrives ~100ms into a 600ms wait (drain path), then the
    // slice loop exhausts the deadline (cancel/reap path).
    let start = Instant::now();
    pipe.wait_for_disconnect(Duration::from_millis(600));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(550),
        "wait ended early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "wait overran its deadline: {elapsed:?}"
    );
    let _ = client.join();
}

#[test]
fn pending_write_marks_busy_and_cancel_unblocks() {
    // D-54: the stuck-write escape hatch — a write that cannot fit the 64KB
    // pipe buffer goes pending, sets write_busy, and cancel_io unblocks it
    // with a typed error; the flag clears after resolution. This pins the
    // contract Session::run relies on for a client that stops reading.
    let (name, pipe) = setup();
    let shutdown = AtomicBool::new(false);
    let client_name = name.clone();
    let client = std::thread::spawn(move || {
        // Connect and NEVER read: the server's buffer fills up.
        let _client = connect_client(&client_name).expect("connect");
        std::thread::sleep(Duration::from_secs(2));
    });
    accept_connection(&pipe, &shutdown).expect("accept");
    // First write fits the buffer (60KB < 64KB) and completes.
    pipe.write_frame(&vec![b'a'; 60 * 1024])
        .expect("first write fits");
    // Second write cannot fit: it goes pending in the kernel.
    let pipe_for_write = Arc::clone(&pipe);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(pipe_for_write.write_frame(&vec![b'b'; 60 * 1024]));
    });
    // Poll for the busy flag (bounded, race-free with the kernel wait).
    let mut busy_seen = false;
    for _ in 0..40 {
        if pipe.write_busy() {
            busy_seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(busy_seen, "pending write must set write_busy");
    // Cancel unblocks the stuck writer with a typed error.
    pipe.cancel_io();
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Err(error)) => assert_eq!(error.code, ErrorCode::Io),
        Ok(Ok(())) => panic!("cancelled write must not succeed"),
        Err(error) => panic!("cancelled write did not unblock: {error}"),
    }
    assert!(!pipe.write_busy(), "busy flag must clear after resolution");
    let _ = client.join();
}

#[test]
fn verify_admin_client_fails_closed_on_listening_instance() {
    // D-54: impersonating a client on a NOT-connected instance must fail
    // closed (false), never panic or hang.
    let name = unique_pipe_name();
    let pipe = create_server_pipe(&name, &test_api_dacl_sddl(), 1).expect("create");
    // No accept: the instance is listening, no client connected.
    let verdict = unsafe { verify_admin_client(pipe.handle()) };
    assert!(!verdict, "no client -> no admin verdict");
}

#[test]
fn verify_admin_client_is_deterministic_for_the_same_user() {
    // D-54: the connected-instance verdict reflects the test process token
    // (environment-dependent value), so the invariant pinned is stability:
    // two independent connections of the same process must agree, and the
    // call must not hang.
    let verdicts = (0..2)
        .map(|_| {
            let (name, pipe) = setup();
            let shutdown = AtomicBool::new(false);
            let client_name = name.clone();
            let client = std::thread::spawn(move || {
                let _client = connect_client(&client_name).expect("connect");
                std::thread::sleep(Duration::from_millis(200));
            });
            accept_connection(&pipe, &shutdown).expect("accept");
            let verdict = unsafe { verify_admin_client(pipe.handle()) };
            let _ = client.join();
            verdict
        })
        .collect::<Vec<_>>();
    assert_eq!(verdicts[0], verdicts[1], "verdict must be stable");
}

#[test]
fn connect_client_maps_invalid_names_to_typed_errors() {
    // D-54: names the OS rejects outside the documented
    // NotFound/Busy/PermissionDenied set must land on the typed Io
    // fallback arm, never a panic or an untyped failure.
    let candidates = [
        format!(r"\\.\pipe\{}", "a".repeat(300)), // exceeds the pipe-name limit
        r"\\.\pipe\a:b".to_owned(),               // colon is a reserved separator
    ];
    let mut saw_fallback = false;
    for name in &candidates {
        match connect_client(name) {
            Err(error) if error.code == ErrorCode::Io => saw_fallback = true,
            Err(_) => {}
            Ok(_) => panic!("invalid pipe name connected: {name}"),
        }
    }
    assert!(
        saw_fallback,
        "no candidate hit the typed Io fallback arm (OS mapping changed?)"
    );
}
