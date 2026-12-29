//! Slice 12-3c-ii: endpoint-A DACL re-derivation (contract §2 —
//! «при смене консольной сессии служба перевычисляет DACL и
//! пересоздаёт pipe; открытые сессии клиентов закрываются с событием
//! `session.reset`») integration tests over real Windows named pipes.
//!
//! The service's watcher calls `IpcServer::rederive_dacl` when the
//! console-session SDDL changed and stabilized. These tests pin the
//! three observable guarantees:
//! 1. a CHANGED re-derivation closes every handshaked session with the
//!    `session.reset` event (control lane, own seq — the same
//!    session-level mechanism as `core.unavailable`);
//! 2. after the recreation window, new connections are evaluated
//!    against the NEW DACL (a locked DACL denies the test runner);
//! 3. an UNCHANGED re-derivation is a no-op (sessions stay alive).
//!
//! Loopback with the test DACL (the `session_events.rs` precedent).

use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::{Capability, ClientKind, ErrorCode, ServerMessage, methods, streams};
use aeris_ipc::server::{IpcServer, ServerOptions};
use aeris_ipc::winpipe::test_api_dacl_sddl;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// SYSTEM-only DACL: the locked variant used as the re-derivation
/// target (the test runner is never SYSTEM, so it must be denied).
const LOCKED_SDDL: &str = "D:(A;;GA;;;SY)";

fn test_store() -> Arc<ProfileStore> {
    let document = ConfigDocument::parse("mode: rule\nmixed-port: 7890\n".to_owned())
        .expect("skeleton doc parses");
    Arc::new(ProfileStore::new(document, UserRules::default()).expect("store builds"))
}

static PIPE_SEQ: AtomicU32 = AtomicU32::new(0);

fn unique_pipe(prefix: &str) -> String {
    format!(
        r"\\.\pipe\{prefix}.{}.{}",
        std::process::id(),
        PIPE_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn start_server(sddl: String) -> (IpcServer, String) {
    let pipe_name = unique_pipe("aeris.svc.test.rederive");
    let server = IpcServer::start(
        test_store(),
        ServerOptions {
            pipe_name: pipe_name.clone(),
            sddl: Some(sddl),
            ..Default::default()
        },
    )
    .expect("endpoint A starts");
    (server, pipe_name)
}

fn connect_gui(pipe_name: &str, name: &str) -> IpcClient {
    IpcClient::connect(
        pipe_name,
        &ClientOptions {
            kind: ClientKind::Gui,
            version: "0.1.0-test".to_owned(),
            name: Some(name.to_owned()),
            capabilities: vec![Capability::Read],
            ..ClientOptions::default()
        },
    )
    .expect("client connects (handshake completes)")
}

#[test]
fn changed_rederive_closes_sessions_with_session_reset() {
    let sddl = test_api_dacl_sddl();
    let (server, pipe_name) = start_server(sddl);
    let mut client = connect_gui(&pipe_name, "reset-test");

    server.rederive_dacl(LOCKED_SDDL);

    // The event arrives (control lane, the session's own seq counter),
    // then the pipe closes: the next read fails honestly — the client
    // reconnects against the re-derived DACL (§2).
    match client.next_server_message() {
        Ok(ServerMessage::Event {
            stream,
            seq,
            payload,
        }) => {
            assert_eq!(stream, streams::SESSION_RESET);
            assert_eq!(seq, 1);
            assert_eq!(payload, json!({ "reason": "console session changed" }));
        }
        other => panic!("expected the session-level event, got {other:?}"),
    }
    match client.next_server_message() {
        Ok(message) => panic!("expected the closed pipe, got {message:?}"),
        Err(error) => {
            // The exact wording depends on which side observes the
            // broken pipe first (all Io — the session_events.rs
            // precedent).
            assert_eq!(error.code, ErrorCode::Io, "{}", error.message);
        }
    }
}

#[test]
fn changed_rederive_locks_the_endpoint_for_new_connections() {
    let (server, pipe_name) = start_server(test_api_dacl_sddl());

    server.rederive_dacl(LOCKED_SDDL);

    // The recreation window: the idle instances were asked to close and
    // the accept threads recreate them with the locked SDDL within the
    // accept poll interval (+ the retry delay). Until then a stale
    // instance may still accept — drop such a client and keep trying;
    // the deadline bounds the whole loop.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut denied = false;
    while Instant::now() < deadline && !denied {
        match IpcClient::connect(
            &pipe_name,
            &ClientOptions {
                kind: ClientKind::Gui,
                version: "0.1.0-test".to_owned(),
                name: Some("lock-probe".to_owned()),
                capabilities: vec![Capability::Read],
                ..ClientOptions::default()
            },
        ) {
            Ok(_stale) => {
                // A stale instance still listened: it is closing; keep
                // probing until the locked instance serves.
                std::thread::sleep(Duration::from_millis(50));
            }
            // Transient states inside the recreation window: the pipe
            // name is briefly absent (every idle instance closed, the
            // locked ones not yet created) → NotFound; a busy instance
            // → RateLimited; a stale instance closing mid-handshake →
            // Io. Keep probing — only the locked DACL's verdict is
            // terminal (the OS enforces the ACL, contract §4).
            Err(error) if error.code == ErrorCode::PermissionDenied => {
                denied = true;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    assert!(
        denied,
        "the endpoint must lock within the recreation window"
    );
}

#[test]
fn unchanged_rederive_is_a_noop() {
    let sddl = test_api_dacl_sddl();
    let (server, pipe_name) = start_server(sddl.clone());
    let mut client = connect_gui(&pipe_name, "noop-test");

    // The same SDDL: no session close, no instance recreation.
    server.rederive_dacl(&sddl);

    // The session is alive: a round-trip still works.
    client
        .invoke(methods::STATUS_GET, json!({}))
        .expect("the session survives an unchanged re-derivation");
}
