//! D-54 hardening tests for the skeleton client library. The defensive
//! message-routing arms of `await_result`/`ping`/`ack_rpc` are only
//! reachable when the peer violates the contract, so they are driven here
//! by a fake pipe server that scripts arbitrary server frames. The real
//! server covers the happy paths in `contract.rs`.

#![cfg(windows)]

use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::codec;
use aeris_ipc::contract::{
    ClientKind, ClientMessage, ErrorCode, HelloOk, ServerIdentity, ServerMessage, methods, streams,
};
use aeris_ipc::server::ServerOptions;
use aeris_ipc::winpipe::{ServerPipe, accept_connection, create_server_pipe, test_api_dacl_sddl};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Shared synthetic fixture (same file the `aeris-config` suite uses).
const BASIC_YAML: &str = include_str!("../../aeris-config/tests/fixtures/basic.yaml");

fn test_store() -> Arc<ProfileStore> {
    let document = ConfigDocument::parse(BASIC_YAML.to_owned()).expect("fixture parses and checks");
    Arc::new(ProfileStore::new(document, UserRules::default()).expect("store builds"))
}

static PIPE_SEQ: AtomicU32 = AtomicU32::new(0);

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\aeris.client.hard.{}.{}",
        std::process::id(),
        PIPE_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn real_server() -> (aeris_ipc::server::IpcServer, String) {
    let pipe_name = unique_pipe_name();
    let server = aeris_ipc::server::IpcServer::start(
        test_store(),
        ServerOptions {
            pipe_name: pipe_name.clone(),
            sddl: Some(test_api_dacl_sddl()),
            ..Default::default()
        },
    )
    .expect("server starts");
    (server, pipe_name)
}

fn connect(pipe_name: &str) -> IpcClient {
    IpcClient::connect(pipe_name, &ClientOptions::default()).expect("client connects")
}

fn encode<T: serde::Serialize>(message: &T) -> Vec<u8> {
    codec::encode_frame(message).expect("encode")
}

fn hello_ok_frame() -> Vec<u8> {
    encode(&ServerMessage::HelloOk(HelloOk {
        contract_version: 1,
        server: ServerIdentity {
            kind: ClientKind::Core,
            version: "0.0.0-test".to_owned(),
            core_version: "0.0.0-test".to_owned(),
            mode: aeris_ipc::contract::RunMode::Standalone,
            instance_id: "fake".to_owned(),
        },
        granted_capabilities: vec![],
        streams: vec![],
    }))
}

/// A fake pipe server: creates a listening instance, accepts one client and
/// runs `script` against the connected session. The script receives the raw
/// server pipe and must complete the handshake itself if it wants a
/// client-side handshake; frames written by the script go straight to the
/// client library under test.
///
/// The returned guard keeps the session (and the pipe) alive until it is
/// dropped: the server thread blocks on the channel after the script, so
/// buffered frames cannot be torn down before the client reads them.
/// Dropping the guard early ends the session — the client then observes a
/// disconnect on its next read.
fn with_fake_server<F>(script: F) -> (String, std::sync::mpsc::Sender<()>)
where
    F: FnOnce(&ServerPipe) + Send + 'static,
{
    let pipe_name = unique_pipe_name();
    let pipe =
        create_server_pipe(&pipe_name, &test_api_dacl_sddl(), 1).expect("fake server pipe created");
    let shutdown = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        accept_connection(&pipe, &shutdown).expect("fake server accept");
        script(&pipe);
        // Hold the pipe open until the test drops the sender.
        let _ = rx.recv();
    });
    (pipe_name, tx)
}

/// Completes the handshake on the fake server side and reads nothing else.
fn fake_server_hello(pipe: &ServerPipe) {
    match pipe.read_frame() {
        aeris_ipc::winpipe::ReadOutcome::Frame(bytes) => {
            assert!(matches!(
                codec::decode_frame::<ClientMessage>(&bytes).expect("decodes"),
                ClientMessage::Hello { .. }
            ));
        }
        other => panic!("expected Hello, got {other:?}"),
    }
    pipe.write_frame(&hello_ok_frame()).expect("hello ok write");
}

/// Reads and discards exactly one client frame (any valid variant).
fn fake_server_read_one(pipe: &ServerPipe) {
    match pipe.read_frame() {
        aeris_ipc::winpipe::ReadOutcome::Frame(_) => {}
        other => panic!("expected a client frame, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Debug surface and event draining (real server)
// ---------------------------------------------------------------------------

#[test]
fn client_debug_exposes_handshake_state() {
    // D-54: the Debug impl had zero coverage — the formatted output must
    // carry the negotiated version and granted capabilities (the pipe
    // handle stays opaque).
    let (_server, pipe_name) = real_server();
    let client = connect(&pipe_name);
    let formatted = format!("{client:?}");
    assert!(formatted.contains("IpcClient"), "{formatted}");
    assert!(formatted.contains("contract_version"), "{formatted}");
    assert!(formatted.contains("granted_capabilities"), "{formatted}");
}

#[test]
fn drain_events_returns_buffered_events() {
    // D-54: drain_events on an empty buffer returns empty; after a real
    // config mutation with a subscription, the event is buffered and drained.
    let (_server, pipe_name) = real_server();
    let mut client = connect(&pipe_name);
    assert!(client.drain_events().is_empty());
    client.subscribe(&[streams::CONFIG]).expect("subscribe");
    client
        .invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.org,DIRECT",
                "expected_generation": 1
            }),
        )
        .expect("add");
    let events = client.drain_events();
    assert_eq!(events.len(), 1, "exactly one config event: {events:?}");
    assert!(client.drain_events().is_empty());
}

// ---------------------------------------------------------------------------
// await_result routing arms (fake server injection)
// ---------------------------------------------------------------------------

#[test]
fn await_result_skips_stray_results_and_pongs() {
    // D-54: results for other correlation ids and stray pongs must be
    // skipped (the defensive continue arm), never confuse the wait.
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        fake_server_read_one(pipe); // the real Invoke
        // Stray result for an unknown id, then a stray pong.
        pipe.write_frame(&encode(&ServerMessage::result_ok(
            999,
            json!({ "stray": true }),
        )))
        .expect("stray result");
        pipe.write_frame(&encode(&ServerMessage::Pong { correlation_id: 42 }))
            .expect("stray pong");
        // The real answer.
        pipe.write_frame(&encode(&ServerMessage::result_ok(1, json!({ "x": 1 }))))
            .expect("real result");
    });
    let mut client = connect(&pipe_name);
    let correlation = client
        .begin_invoke(methods::CORE_PING, json!({}))
        .expect("begin");
    assert_eq!(correlation, 1);
    let value = client
        .await_result(correlation)
        .expect("result after skips");
    assert_eq!(value, json!({ "x": 1 }));
}

#[test]
fn await_result_rejects_malformed_result_envelope() {
    // D-54: a Result with ok=true but no payload violates the envelope
    // contract — the client must surface a typed Protocol error
    // (the malformed-envelope arm), never panic or hang.
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        fake_server_read_one(pipe); // the real Invoke
        pipe.write_frame(&encode(&ServerMessage::Result {
            correlation_id: 1,
            ok: true,
            result: None,
            error: None,
        }))
        .expect("malformed result");
    });
    let mut client = connect(&pipe_name);
    let correlation = client
        .begin_invoke(methods::CORE_PING, json!({}))
        .expect("begin");
    let error = client
        .await_result(correlation)
        .expect_err("malformed envelope must be refused");
    assert_eq!(error.code, ErrorCode::Protocol);
    assert_eq!(error.message, "malformed result envelope");
}

#[test]
fn await_result_rejects_late_handshake_messages() {
    // D-54: a HelloOk arriving after the handshake completed must be a
    // typed Protocol error (the unexpected-handshake-message arm).
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        // A second, late HelloOk on the same session.
        pipe.write_frame(&hello_ok_frame()).expect("late hello ok");
    });
    let mut client = connect(&pipe_name);
    // No invoke: await_result reads the late frame directly.
    let error = client
        .await_result(1)
        .expect_err("late handshake must be refused");
    assert_eq!(error.code, ErrorCode::Protocol);
    assert_eq!(error.message, "unexpected handshake message after connect");
}

#[test]
fn await_result_reports_server_disconnect() {
    // D-54: the peer dropping the connection mid-wait surfaces as the
    // typed Io error of the Disconnected arm (read_server_message).
    let (pipe_name, guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        fake_server_read_one(pipe); // the real Invoke
        // No answer: once the guard drops, the server pipe closes and the
        // client's pending read must fail with the disconnect arm.
    });
    let mut client = connect(&pipe_name);
    let correlation = client
        .begin_invoke(methods::CORE_PING, json!({}))
        .expect("begin");
    // End the session: the fake server thread closes the pipe.
    drop(guard);
    let error = client
        .await_result(correlation)
        .expect_err("disconnect must be reported");
    assert_eq!(error.code, ErrorCode::Io);
    assert_eq!(error.message, "connection closed by server");
}

// ---------------------------------------------------------------------------
// ping / ack_rpc event buffering (fake server injection)
// ---------------------------------------------------------------------------

#[test]
fn ping_buffers_interleaved_events() {
    // D-54: events arriving while the client waits for its Pong must be
    // buffered (the Event arm of ping's read loop), not dropped.
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        fake_server_read_one(pipe); // the Ping
        pipe.write_frame(&encode(&ServerMessage::Event {
            stream: streams::TRAFFIC.to_owned(),
            seq: 1,
            payload: json!({ "bytes": 7 }),
        }))
        .expect("event");
        pipe.write_frame(&encode(&ServerMessage::Pong { correlation_id: 1 }))
            .expect("pong");
    });
    let mut client = connect(&pipe_name);
    client.ping().expect("ping through an event");
    let events = client.drain_events();
    assert_eq!(events.len(), 1, "the interleaved event must be buffered");
    assert!(matches!(events[0], ServerMessage::Event { seq: 1, .. }));
}

#[test]
fn subscribe_buffers_interleaved_events() {
    // D-54: the ack_rpc Event arm — events interleaved with a subscription
    // acknowledgment are buffered, and the ack itself is honored.
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        fake_server_read_one(pipe); // the Subscribe
        pipe.write_frame(&encode(&ServerMessage::Event {
            stream: streams::STATUS.to_owned(),
            seq: 2,
            payload: json!({ "ok": true }),
        }))
        .expect("event");
        pipe.write_frame(&encode(&ServerMessage::result_ok(1, json!({}))))
            .expect("ack");
    });
    let mut client = connect(&pipe_name);
    client.subscribe(&[streams::STATUS]).expect("subscribe");
    let events = client.drain_events();
    assert_eq!(events.len(), 1, "the interleaved event must be buffered");
    assert!(matches!(events[0], ServerMessage::Event { seq: 2, .. }));
}

// ---------------------------------------------------------------------------
// Handshake rejection and stray-message arms (fake server injection)
// ---------------------------------------------------------------------------

#[test]
fn connect_rejects_unexpected_first_message() {
    // D-54: a first server frame that is neither HelloOk nor HelloReject
    // must surface the typed Protocol error (the unexpected-handshake
    // response arm of connect).
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        pipe.write_frame(&encode(&ServerMessage::Pong { correlation_id: 1 }))
            .expect("pong first");
    });
    let error = IpcClient::connect(&pipe_name, &ClientOptions::default())
        .expect_err("Pong as the first frame must be rejected");
    assert_eq!(error.code, ErrorCode::Protocol);
    assert_eq!(error.message, "unexpected handshake response");
}

#[test]
fn ping_skips_stray_non_pong_messages() {
    // D-54: the defensive continue arm of ping's read loop — a Result for
    // another id arriving while waiting for the Pong must be skipped.
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        fake_server_read_one(pipe); // the Ping
        pipe.write_frame(&encode(&ServerMessage::result_ok(
            777,
            json!({ "stray": true }),
        )))
        .expect("stray result");
        pipe.write_frame(&encode(&ServerMessage::Pong { correlation_id: 1 }))
            .expect("pong");
    });
    let mut client = connect(&pipe_name);
    client.ping().expect("ping through a stray result");
}

#[test]
fn subscribe_skips_stray_messages_and_surfaces_ack_errors() {
    // D-54: the defensive continue arm of ack_rpc plus the error fallback
    // (ok=false with no error payload -> typed Internal error).
    let (pipe_name, _guard) = with_fake_server(|pipe| {
        fake_server_hello(pipe);
        fake_server_read_one(pipe); // the Subscribe
        // A stray pong while waiting for the ack: skipped.
        pipe.write_frame(&encode(&ServerMessage::Pong { correlation_id: 5 }))
            .expect("stray pong");
        // The ack itself: failure with a missing error payload.
        pipe.write_frame(&encode(&ServerMessage::Result {
            correlation_id: 1,
            ok: false,
            result: None,
            error: None,
        }))
        .expect("failed ack");
    });
    let mut client = connect(&pipe_name);
    let error = client
        .subscribe(&[streams::STATUS])
        .expect_err("failed ack must surface");
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(error.message, "request failed");
}
