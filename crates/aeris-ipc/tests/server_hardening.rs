//! D-54 hardening tests for the contract-v1 server session layer: the
//! backpressure escape hatches (result-lane saturation + stuck-write cancel),
//! the handshake protocol errors (duplicate Hello, Custom capability never
//! granted), the garbage-frame protocol error, Service-mode identity, and
//! the server accessors. Every test starts its own server on a unique pipe
//! with the deterministic test DACL.

#![cfg(windows)]

use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::codec;
use aeris_ipc::contract::{
    Capability, ClientIdentity, ClientKind, ClientMessage, ErrorCode, HelloParams, RunMode,
    ServerMessage,
};
use aeris_ipc::server::{IpcServer, ServerOptions};
use aeris_ipc::winpipe::{ClientPipe, ReadOutcome, connect_client, test_api_dacl_sddl};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Shared synthetic fixture (same file the `aeris-config` suite uses).
const BASIC_YAML: &str = include_str!("../../aeris-config/tests/fixtures/basic.yaml");

fn test_store() -> Arc<ProfileStore> {
    let document = ConfigDocument::parse(BASIC_YAML.to_owned()).expect("fixture parses and checks");
    Arc::new(ProfileStore::new(document, UserRules::default()).expect("store builds"))
}

static PIPE_SEQ: AtomicU32 = AtomicU32::new(0);

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\aeris.server.hard.{}.{}",
        std::process::id(),
        PIPE_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn start_test_server(options: ServerOptions) -> (IpcServer, String) {
    let pipe_name = unique_pipe_name();
    let mut options = options;
    options.pipe_name = pipe_name.clone();
    if options.sddl.is_none() {
        options.sddl = Some(test_api_dacl_sddl());
    }
    let server = IpcServer::start(test_store(), options).expect("server starts");
    (server, pipe_name)
}

/// Raw connect with the brief retry window the library client uses.
fn raw_connect(pipe_name: &str) -> ClientPipe {
    for _ in 0..50 {
        match connect_client(pipe_name) {
            Ok(pipe) => return pipe,
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    panic!("raw connect never succeeded");
}

fn encode<T: serde::Serialize>(message: &T) -> Vec<u8> {
    codec::encode_frame(message).expect("encode")
}

fn hello_frame() -> Vec<u8> {
    encode(&ClientMessage::Hello {
        hello: HelloParams {
            contract_versions: vec![1],
            client: ClientIdentity {
                kind: ClientKind::Mock,
                version: "0.0.0-test".to_owned(),
                name: None,
            },
            capabilities_requested: vec![Capability::Read],
        },
    })
}

/// Completes the handshake on a raw pipe, returning the accepted HelloOk.
fn complete_handshake(pipe: &ClientPipe) -> aeris_ipc::contract::HelloOk {
    pipe.write_frame(&hello_frame()).expect("hello write");
    match pipe.read_frame() {
        ReadOutcome::Frame(bytes) => {
            match codec::decode_frame::<ServerMessage>(&bytes).expect("decodes") {
                ServerMessage::HelloOk(ok) => ok,
                other => panic!("expected HelloOk, got {other:?}"),
            }
        }
        other => panic!("handshake must succeed, got {other:?}"),
    }
}

/// Reads frames until the connection ends; returns every decoded message.
/// Bounded by `deadline` so a wedged server fails the test instead of hanging.
fn read_until_end(pipe: &ClientPipe, deadline: Duration) -> Vec<ServerMessage> {
    let start = Instant::now();
    let mut messages = Vec::new();
    while start.elapsed() < deadline {
        match pipe.read_frame() {
            ReadOutcome::Frame(bytes) => {
                messages.push(codec::decode_frame(&bytes).expect("server frame decodes"));
            }
            ReadOutcome::Disconnected | ReadOutcome::Closed => break,
            ReadOutcome::Error(error) => panic!("read error: {error}"),
        }
    }
    messages
}

// ---------------------------------------------------------------------------
// Server accessors
// ---------------------------------------------------------------------------

#[test]
fn server_pipe_name_accessor_and_graceful_shutdown() {
    // D-54: the pipe_name accessor and the explicit shutdown() — the accept
    // threads must stop taking connections once shutdown is signalled.
    let (server, pipe_name) = start_test_server(ServerOptions::default());
    assert_eq!(server.pipe_name(), pipe_name);
    server.shutdown();
    // Graceful: no panic, threads retire on their own (Drop re-signals).
}

// ---------------------------------------------------------------------------
// Handshake protocol errors and capability policy
// ---------------------------------------------------------------------------

#[test]
fn duplicate_handshake_is_a_protocol_error() {
    // D-54: a second Hello on a live session must be refused with the typed
    // Protocol error and end the session (contract §5.1).
    let (_server, pipe_name) = start_test_server(ServerOptions::default());
    let pipe = raw_connect(&pipe_name);
    complete_handshake(&pipe);
    // Second handshake on the same session.
    pipe.write_frame(&hello_frame())
        .expect("duplicate hello write");
    let messages = read_until_end(&pipe, Duration::from_secs(5));
    let mut saw_duplicate_error = false;
    for message in &messages {
        if let ServerMessage::Result { ok, error, .. } = message {
            assert!(!ok);
            if error.as_ref().is_some_and(|error| {
                error.code == ErrorCode::Protocol && error.message == "duplicate handshake"
            }) {
                saw_duplicate_error = true;
            }
        }
    }
    assert!(
        saw_duplicate_error,
        "duplicate handshake must surface the typed Protocol error: {messages:?}"
    );
}

#[test]
fn custom_capabilities_are_never_granted() {
    // D-54: the Custom arm of the capability policy — requested Custom
    // capabilities are silently dropped (v1 policy), Read is granted, and
    // the handshake completes. The Admin verdict is environment-dependent,
    // so only the Custom exclusion is asserted.
    let (_server, pipe_name) = start_test_server(ServerOptions::default());
    let pipe = raw_connect(&pipe_name);
    let frame = encode(&ClientMessage::Hello {
        hello: HelloParams {
            contract_versions: vec![1],
            client: ClientIdentity {
                kind: ClientKind::Mock,
                version: "0.0.0-test".to_owned(),
                name: None,
            },
            capabilities_requested: vec![
                Capability::Read,
                Capability::Custom("telemetry".to_owned()),
            ],
        },
    });
    pipe.write_frame(&frame).expect("hello write");
    match pipe.read_frame() {
        ReadOutcome::Frame(bytes) => {
            match codec::decode_frame::<ServerMessage>(&bytes).expect("decodes") {
                ServerMessage::HelloOk(ok) => {
                    assert!(ok.granted_capabilities.contains(&Capability::Read));
                    assert!(
                        !ok.granted_capabilities
                            .iter()
                            .any(|capability| matches!(capability, Capability::Custom(_))),
                        "Custom must never be granted in v1"
                    );
                }
                other => panic!("expected HelloOk, got {other:?}"),
            }
        }
        other => panic!("handshake must succeed, got {other:?}"),
    }
}

#[test]
fn admin_capability_request_is_identity_checked() {
    // D-54: an Admin request exercises the identity-check call path. The
    // verdict is environment-dependent (elevated console session + admin
    // group), so the invariants pinned are: the handshake completes and
    // Read is always granted; the Admin verdict is stable across two
    // independent sessions of the same process.
    let mut verdicts = Vec::new();
    for _ in 0..2 {
        let (_server, pipe_name) = start_test_server(ServerOptions::default());
        let pipe = raw_connect(&pipe_name);
        let frame = encode(&ClientMessage::Hello {
            hello: HelloParams {
                contract_versions: vec![1],
                client: ClientIdentity {
                    kind: ClientKind::Mock,
                    version: "0.0.0-test".to_owned(),
                    name: None,
                },
                capabilities_requested: vec![Capability::Read, Capability::Admin],
            },
        });
        pipe.write_frame(&frame).expect("hello write");
        match pipe.read_frame() {
            ReadOutcome::Frame(bytes) => {
                match codec::decode_frame::<ServerMessage>(&bytes).expect("decodes") {
                    ServerMessage::HelloOk(ok) => {
                        assert!(ok.granted_capabilities.contains(&Capability::Read));
                        verdicts.push(ok.granted_capabilities.contains(&Capability::Admin));
                    }
                    other => panic!("expected HelloOk, got {other:?}"),
                }
            }
            other => panic!("handshake must succeed, got {other:?}"),
        }
    }
    assert_eq!(
        verdicts[0], verdicts[1],
        "the identity verdict must be stable for the same process"
    );
}

#[test]
fn service_mode_reports_service_identity() {
    // D-54: the RunMode::Service arm of the handshake identity — existing
    // tests only exercise Standalone.
    let (_server, pipe_name) = start_test_server(ServerOptions {
        mode: RunMode::Service,
        ..Default::default()
    });
    let pipe = raw_connect(&pipe_name);
    let ok = complete_handshake(&pipe);
    assert_eq!(ok.server.mode, RunMode::Service);
    assert_eq!(ok.server.kind, ClientKind::Service);
}

// ---------------------------------------------------------------------------
// Frame-level protocol errors
// ---------------------------------------------------------------------------

#[test]
fn garbage_frame_after_handshake_ends_the_session() {
    // D-54: an undecodable frame mid-session surfaces a typed Result error
    // (correlation 0) and then ends the session (read_loop decode-error arm).
    let (_server, pipe_name) = start_test_server(ServerOptions::default());
    let pipe = raw_connect(&pipe_name);
    complete_handshake(&pipe);
    // Garbage: a valid msgpack frame that is not a ClientMessage variant.
    let garbage = encode(&json!({ "type": "not_a_client_message" }));
    pipe.write_frame(&garbage).expect("garbage write");
    let messages = read_until_end(&pipe, Duration::from_secs(5));
    assert!(
        !messages.is_empty(),
        "the session must answer the garbage frame before ending"
    );
    match &messages[0] {
        ServerMessage::Result { ok, error, .. } => {
            assert!(!ok, "garbage frame must be refused");
            assert!(error.is_some(), "a typed error payload is expected");
        }
        other => panic!("expected a Result error, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Cancellation edge
// ---------------------------------------------------------------------------

#[test]
fn cancel_with_unknown_correlation_is_ignored() {
    // D-54: Cancel for an id that is not in flight must be silently ignored
    // (no error frame, no session end) — the None arm of the inflight lookup.
    let (_server, pipe_name) = start_test_server(ServerOptions::default());
    let pipe = raw_connect(&pipe_name);
    complete_handshake(&pipe);
    pipe.write_frame(&encode(&ClientMessage::Cancel {
        correlation_id: 424_242,
    }))
    .expect("cancel write");
    // A ping right after proves the session is still alive and answers.
    pipe.write_frame(&encode(&ClientMessage::Ping { correlation_id: 7 }))
        .expect("ping write");
    let mut saw_pong = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match pipe.read_frame() {
            ReadOutcome::Frame(bytes) => {
                if let ServerMessage::Pong { correlation_id } =
                    codec::decode_frame::<ServerMessage>(&bytes).expect("decodes")
                {
                    assert_eq!(correlation_id, 7);
                    saw_pong = true;
                    break;
                }
            }
            other => panic!("session must stay alive, got {other:?}"),
        }
    }
    assert!(saw_pong, "ping after unknown cancel must be answered");
}

// ---------------------------------------------------------------------------
// Backpressure escape hatches (one scenario, two pinned contracts)
// ---------------------------------------------------------------------------

#[test]
fn saturated_session_closes_via_overflow_and_stuck_write_cancel() {
    // D-54 pins BOTH backpressure contracts in the one scenario that reaches
    // them: a client that floods invokes and never reads.
    //
    // (a) Result-lane saturation: ~3000 invoke results exceed the 64 KB pipe
    //     buffer; the writer blocks pending, producers fill the 256-slot
    //     Result lane, further pushes fail and close the queue; the final
    //     ping's push then fails in read_loop -> overflowed -> session close.
    // (b) Stuck-write cancel: the writer's pending write stays pending across
    //     the STUCK_WRITE threshold (2 s); cancel_io unblocks it and the
    //     session tears down deterministically.
    //
    // Oversized single frames (>4 MB) are deliberately NOT tested here: a
    // message-mode pipe cannot deliver a partial message, so a raw oversized
    // write deadlocks the read side by construction (documented J-gap).
    let (_server, pipe_name) = start_test_server(ServerOptions {
        max_inflight: 4096,
        ..Default::default()
    });
    let pipe = raw_connect(&pipe_name);
    complete_handshake(&pipe);

    // Flood 3000 pings (~20 B frames, ~60 KB): the server answers every one
    // synchronously (Ping needs no inflight slot), the writer fills the pipe
    // buffer and then blocks; the client never reads.
    for index in 0..3000u64 {
        pipe.write_frame(&encode(&ClientMessage::Ping {
            correlation_id: index,
        }))
        .expect("flood write");
    }
    // The writer is blocked on the full pipe buffer; wait past the
    // STUCK_WRITE threshold so cancel_io fires, then give the teardown
    // (writer join + bounded disconnect wait) a window.
    std::thread::sleep(Duration::from_millis(3200));
    // The final ping can no longer be answered: the Result lane saturated
    // and the queue closed while the writer was stuck.
    pipe.write_frame(&encode(&ClientMessage::Ping {
        correlation_id: 999_999,
    }))
    .expect("final ping write");

    // The session must end: buffered pongs are delivered first, then the
    // disconnect, well inside the deadline.
    let start = Instant::now();
    let mut pongs = 0usize;
    let mut ended = false;
    while start.elapsed() < Duration::from_secs(8) {
        match pipe.read_frame() {
            ReadOutcome::Frame(bytes) => {
                if let ServerMessage::Pong { correlation_id } =
                    codec::decode_frame::<ServerMessage>(&bytes).expect("decodes")
                {
                    if correlation_id == 999_999 {
                        panic!("overflowed session must not answer the final ping");
                    }
                    pongs += 1;
                }
            }
            ReadOutcome::Disconnected | ReadOutcome::Closed => {
                ended = true;
                break;
            }
            ReadOutcome::Error(error) => panic!("read error: {error}"),
        }
    }
    assert!(
        ended,
        "the saturated session must end after the stuck-write cancel"
    );
    assert!(pongs > 0, "buffered pongs must be delivered, got {pongs}");
}
