//! Slice 12-3c-i: session-level `core.unavailable` delivery and close
//! (contract §6) integration tests over real Windows named pipes.
//!
//! The service calls `IpcServer::close_sessions_with_event` when
//! endpoint B shows the core gone: every HANDSHAKED session receives
//! the event (unconditional, control lane, own seq — the
//! `events.dropped` precedent), then the sessions close and the
//! clients reconnect. Pre-handshake sessions never receive a frame
//! (§5.1 discipline): their queues close without one.
//!
//! Loopback with the test DACL (the `service_routing.rs` precedent).

use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::{Capability, ClientKind, ErrorCode, ServerMessage, streams};
use aeris_ipc::server::{IpcServer, ServerOptions};
use aeris_ipc::winpipe::{ReadOutcome, connect_client, test_api_dacl_sddl};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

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

fn start_server() -> (IpcServer, String) {
    let pipe_name = unique_pipe("aeris.svc.test.sess");
    let server = IpcServer::start(
        test_store(),
        ServerOptions {
            pipe_name: pipe_name.clone(),
            sddl: Some(test_api_dacl_sddl()),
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
fn handshaked_session_receives_the_event_then_closes() {
    let (server, pipe_name) = start_server();
    // The handshake completed: the registry entry is live AND its
    // `helloed` flag is set (the flag flips while `HelloOk` is being
    // written — the client holding `HelloOk` always sees a registered,
    // handshaked entry; no poll window).
    let mut client = connect_gui(&pipe_name, "event-test");

    server.close_sessions_with_event(streams::CORE_UNAVAILABLE, &json!({ "reason": "test" }));

    // The event arrives (control lane, the session's own seq counter),
    // then the pipe closes: the next read fails honestly (§6 — the
    // session ends; the client reconnects).
    match client.next_server_message() {
        Ok(ServerMessage::Event {
            stream,
            seq,
            payload,
        }) => {
            assert_eq!(stream, streams::CORE_UNAVAILABLE);
            assert_eq!(seq, 1);
            assert_eq!(payload, json!({ "reason": "test" }));
        }
        other => panic!("expected the session-level event, got {other:?}"),
    }
    match client.next_server_message() {
        Ok(message) => panic!("expected the closed pipe, got {message:?}"),
        Err(error) => {
            // The close surfaces as an honest Io error; the exact
            // wording depends on which side observes the broken pipe
            // first (Disconnected/Closed/failed read — all Io).
            assert_eq!(error.code, ErrorCode::Io, "{}", error.message);
        }
    }
}

#[test]
fn every_handshaked_session_gets_the_event_with_its_own_seq() {
    let (server, pipe_name) = start_server();
    let mut first = connect_gui(&pipe_name, "multi-1");
    let mut second = connect_gui(&pipe_name, "multi-2");

    server.close_sessions_with_event(streams::CORE_UNAVAILABLE, &json!({ "reason": "multi" }));

    // Per-session seq numbering (contract §3 / D-61): both sessions
    // number their FIRST received event as 1.
    for (label, client) in [("first", &mut first), ("second", &mut second)] {
        match client.next_server_message() {
            Ok(ServerMessage::Event {
                stream,
                seq,
                payload,
            }) => {
                assert_eq!(stream, streams::CORE_UNAVAILABLE, "{label}");
                assert_eq!(seq, 1, "{label}");
                assert_eq!(payload, json!({ "reason": "multi" }), "{label}");
            }
            other => panic!("{label}: expected the event, got {other:?}"),
        }
    }
}

#[test]
fn pre_handshake_session_closes_without_a_frame() {
    let (server, pipe_name) = start_server();
    // A raw connection: the pipe is connected, but no `Hello` was sent
    // (§5.1 — the session is pre-handshake and must never receive a
    // frame). The raw connect needs the same bounded retry as
    // `IpcClient::connect` (the accept thread may still be creating the
    // first instance); the registry entry lands when the session thread
    // starts, so give it a bounded moment to publish before the close.
    let mut raw = None;
    for _ in 0..50 {
        match connect_client(&pipe_name) {
            Ok(pipe) => {
                raw = Some(pipe);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let raw = raw.expect("raw connects (with retry)");
    std::thread::sleep(Duration::from_millis(250));

    server.close_sessions_with_event(streams::CORE_UNAVAILABLE, &json!({ "reason": "test" }));

    // The queue closes → the writer exits → the pipe closes: the raw
    // client observes the disconnect and NEVER a frame.
    match raw.read_frame() {
        ReadOutcome::Frame(bytes) => panic!(
            "a pre-handshake session must never receive a frame ({} bytes)",
            bytes.len()
        ),
        ReadOutcome::Disconnected | ReadOutcome::Closed | ReadOutcome::Error(_) => {}
    }
}
