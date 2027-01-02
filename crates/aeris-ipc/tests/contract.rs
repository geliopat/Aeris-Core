//! Contract v1 integration tests over real Windows Named Pipes (skeleton).
//!
//! Every test starts its own server on a unique pipe name with a DACL that
//! deterministically includes the test process user ([`test_api_dacl_sddl`]),
//! so results do not depend on console-session state. These tests exercise
//! the wire contract end to end: handshake, allowlist, capabilities, strict
//! parameters, generation conflicts, event lanes, cancellation, ACL
//! enforcement, instance bounds, and disconnect/reconnect.

use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::codec;
use aeris_ipc::contract::{
    CONTRACT_VERSION, Capability, ClientMessage, ErrorCode, ServerMessage, methods, streams,
};
use aeris_ipc::runtime::{RuntimeModuleState, RuntimeModules};
use aeris_ipc::server::{IpcServer, ServerOptions};
use aeris_ipc::winpipe::{ReadOutcome, connect_client, test_api_dacl_sddl};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// Shared synthetic fixture (same file the `aeris-config` suite uses).
const BASIC_YAML: &str = include_str!("../../aeris-config/tests/fixtures/basic.yaml");

fn test_store() -> Arc<ProfileStore> {
    let document = ConfigDocument::parse(BASIC_YAML.to_owned()).expect("fixture parses and checks");
    Arc::new(ProfileStore::new(document, UserRules::default()).expect("store builds"))
}

static PIPE_SEQ: AtomicU32 = AtomicU32::new(0);

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\aeris.contract.test.{}.{}",
        std::process::id(),
        PIPE_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// Starts a server on a unique pipe with the test DACL unless overridden.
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

fn connect(pipe_name: &str) -> IpcClient {
    IpcClient::connect(pipe_name, &ClientOptions::default()).expect("client connects")
}

fn invoke_error(client: &mut IpcClient, method: &str, params: Value) -> ErrorCode {
    match client.invoke(method, params) {
        Ok(value) => panic!("{method} unexpectedly succeeded: {value}"),
        Err(error) => error.code,
    }
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

#[test]
fn handshake_reports_contract_and_capabilities() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);
    assert_eq!(client.hello().contract_version, CONTRACT_VERSION);
    assert!(client.granted_capabilities().contains(&Capability::Read));
    assert!(
        client
            .granted_capabilities()
            .contains(&Capability::Operator)
    );
    // Non-elevated clients never receive admin in v1 (identity-checked).
    assert!(!client.granted_capabilities().contains(&Capability::Admin));
    for stream in [
        streams::STATUS,
        streams::ERRORS,
        streams::CONFIG,
        streams::TRAFFIC,
        streams::AGGREGATES,
    ] {
        assert!(
            client.hello().streams.iter().any(|s| s == stream),
            "stream '{stream}' missing from handshake"
        );
    }
    client.ping().expect("ping");
}

#[test]
fn version_mismatch_is_rejected() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let rejected = IpcClient::connect(
        &pipe,
        &ClientOptions {
            contract_versions: vec![2],
            ..Default::default()
        },
    );
    let error = rejected.expect_err("unsupported version must be rejected");
    assert_eq!(error.code, ErrorCode::Protocol);
    assert!(error.message.contains("version_mismatch"));

    // Highest common version wins; v1 still negotiates.
    let accepted = IpcClient::connect(
        &pipe,
        &ClientOptions {
            contract_versions: vec![2, 1],
            ..Default::default()
        },
    );
    assert!(accepted.is_ok());
}

#[test]
fn frame_before_handshake_closes_session() {
    // Contract §5.1: any frame before Hello is a protocol error; the server
    // ends the session without answering.
    let (_server, pipe) = start_test_server(ServerOptions::default());
    // A raw connect can race the accept thread that creates the listening
    // instance and see ERROR_FILE_NOT_FOUND; retry briefly until the endpoint
    // is up (mirrors the library client's connect_with_retry).
    let mut client_pipe = None;
    for _ in 0..50 {
        match connect_client(&pipe) {
            Ok(connected) => {
                client_pipe = Some(connected);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let client_pipe = client_pipe.expect("raw connect after retries");
    let frame = codec::encode_frame(&ClientMessage::Ping { correlation_id: 1 }).expect("encode");
    client_pipe.write_frame(&frame).expect("write");
    let outcome = client_pipe.read_frame();
    assert!(
        matches!(
            outcome,
            ReadOutcome::Disconnected | ReadOutcome::Error(_) | ReadOutcome::Closed
        ),
        "session must end, got {outcome:?}"
    );
}

// ---------------------------------------------------------------------------
// Method surface
// ---------------------------------------------------------------------------

#[test]
fn unknown_method_is_rejected() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);
    assert_eq!(
        invoke_error(&mut client, "bogus.method", json!({})),
        ErrorCode::UnknownMethod
    );
}

#[test]
fn read_methods_answer_honestly() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);

    let ping = client
        .invoke(methods::CORE_PING, json!({}))
        .expect("core.ping");
    let time = ping["time_utc"].as_str().expect("time_utc");
    assert!(time.ends_with('Z') && time.len() == 20);

    let status = client
        .invoke(methods::STATUS_GET, json!({}))
        .expect("status.get");
    assert_eq!(status["mode"], json!("standalone"));
    // Networking modules are not implemented yet: honest "unavailable".
    assert_eq!(status["modules"]["vpn"], json!("unavailable"));
    assert_eq!(status["modules"]["dns"], json!("unavailable"));
    assert_eq!(status["config"]["profiles"], json!(1));

    let profiles = client
        .invoke(methods::PROFILE_LIST, json!({}))
        .expect("profile.list");
    assert_eq!(profiles["profiles"][0]["id"], json!("local"));
    assert_eq!(profiles["profiles"][0]["selected"], json!(true));
}

#[test]
fn config_test_validates_strictly() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);

    let ok = client
        .invoke(methods::CONFIG_TEST, json!({ "yaml": BASIC_YAML }))
        .expect("valid yaml");
    assert_eq!(ok["ok"], json!(true));
    assert!(ok["report"]["rules_after_match"].is_number());

    let invalid = client
        .invoke(methods::CONFIG_TEST, json!({ "yaml": "mode: nope\n" }))
        .expect_err("invalid yaml must fail");
    assert_eq!(invalid.code, ErrorCode::InvalidParams);

    // Strict parameters: unknown fields are rejected, never ignored.
    let strict = client
        .invoke(
            methods::CONFIG_TEST,
            json!({ "yaml": BASIC_YAML, "extra": 1 }),
        )
        .expect_err("unknown parameter must fail");
    assert_eq!(strict.code, ErrorCode::InvalidParams);
}

#[test]
fn user_rules_round_trip_and_generation_conflicts() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);

    let list = client
        .invoke(methods::RULES_USER_LIST, json!({}))
        .expect("list");
    assert_eq!(list["rules"].as_array().expect("array").len(), 0);

    let added = client
        .invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.com,DIRECT",
                "expected_generation": 1
            }),
        )
        .expect("add");
    assert_eq!(added["generation"], json!(2));

    let list = client
        .invoke(methods::RULES_USER_LIST, json!({}))
        .expect("list");
    assert_eq!(list["rules"][0]["id"], json!("rule:0"));
    assert_eq!(
        list["rules"][0]["text"],
        json!("DOMAIN-SUFFIX,example.com,DIRECT")
    );
    assert_eq!(list["rules"][0]["enabled"], json!(true));

    let updated = client
        .invoke(
            methods::RULES_USER_UPDATE,
            json!({ "rule_id": "rule:0", "enabled": false, "expected_generation": 2 }),
        )
        .expect("update");
    assert_eq!(updated["generation"], json!(3));

    // A disabled rule stays listed but is not part of the effective order.
    let list = client
        .invoke(methods::RULES_USER_LIST, json!({}))
        .expect("list");
    assert_eq!(list["rules"][0]["enabled"], json!(false));

    let moved = client
        .invoke(
            methods::RULES_USER_MOVE,
            json!({ "rule_id": "rule:0", "expected_generation": 3 }),
        )
        .expect("move");
    assert_eq!(moved["generation"], json!(4));

    let removed = client
        .invoke(
            methods::RULES_USER_REMOVE,
            json!({ "rule_id": "rule:0", "expected_generation": 4 }),
        )
        .expect("remove");
    assert_eq!(removed["generation"], json!(5));

    // Stale expected_generation conflicts instead of overwriting.
    assert_eq!(
        invoke_error(
            &mut client,
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.org,DIRECT",
                "expected_generation": 1
            }),
        ),
        ErrorCode::Conflict
    );

    // Rule text without a comma is rejected by the user-rule model.
    assert_eq!(
        invoke_error(
            &mut client,
            methods::RULES_USER_ADD,
            json!({ "rule": "no-comma", "expected_generation": 5 }),
        ),
        ErrorCode::InvalidParams
    );
}

#[test]
fn profile_refresh_rollback_and_conflicts() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);

    let snapshot = client
        .invoke(methods::CONFIG_SNAPSHOT_GET, json!({}))
        .expect("snapshot");
    assert_eq!(snapshot["generation"], json!(1));

    let refreshed = client
        .invoke(
            methods::PROFILE_REFRESH,
            json!({ "profile_id": "local", "expected_generation": 1 }),
        )
        .expect("refresh");
    assert_eq!(refreshed["generation"], json!(2));

    let rolled = client
        .invoke(
            methods::PROFILE_ROLLBACK,
            json!({ "profile_id": "local", "expected_generation": 2 }),
        )
        .expect("rollback");
    assert_eq!(rolled["generation"], json!(3));

    // Rollback consumed the previous snapshot: nothing left to roll back to.
    assert_eq!(
        invoke_error(
            &mut client,
            methods::PROFILE_ROLLBACK,
            json!({ "profile_id": "local", "expected_generation": 3 }),
        ),
        ErrorCode::NotFound
    );

    // Unknown profile id and stale generation are honest errors.
    assert_eq!(
        invoke_error(
            &mut client,
            methods::PROFILE_REFRESH,
            json!({ "profile_id": "other", "expected_generation": 3 }),
        ),
        ErrorCode::NotFound
    );
    assert_eq!(
        invoke_error(
            &mut client,
            methods::CONFIG_SNAPSHOT_GET,
            json!({ "generation": 1 }),
        ),
        ErrorCode::Conflict
    );
}

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

#[test]
fn admin_methods_denied_without_elevated_identity() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = IpcClient::connect(
        &pipe,
        &ClientOptions {
            capabilities: vec![Capability::Read],
            ..Default::default()
        },
    )
    .expect("connect");
    assert_eq!(client.granted_capabilities(), &[Capability::Read]);

    // core.shutdown needs admin; config.test needs operator. A read-only
    // client is refused both, deterministically in any environment.
    assert_eq!(
        invoke_error(&mut client, methods::CORE_SHUTDOWN, json!({})),
        ErrorCode::CapabilityDenied
    );
    assert_eq!(
        invoke_error(
            &mut client,
            methods::CONFIG_TEST,
            json!({ "yaml": BASIC_YAML }),
        ),
        ErrorCode::CapabilityDenied
    );
    // Read-only methods still work.
    client
        .invoke(methods::CORE_PING, json!({}))
        .expect("core.ping stays available");
}

// ---------------------------------------------------------------------------
// Security: ACL enforcement by the OS
// ---------------------------------------------------------------------------

#[test]
fn acl_denies_users_outside_the_dacl() {
    // SYSTEM-only DACL: the server starts fine (creation needs no client
    // access), but any client without SYSTEM rights is refused by the OS.
    let pipe_name = unique_pipe_name();
    let server = IpcServer::start(
        test_store(),
        ServerOptions {
            pipe_name: pipe_name.clone(),
            sddl: Some("D:(A;;GA;;;SY)".to_owned()),
            ..Default::default()
        },
    )
    .expect("server starts with a locked DACL");
    let error = IpcClient::connect(&pipe_name, &ClientOptions::default())
        .expect_err("client outside the DACL must be refused");
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    drop(server);
}

// ---------------------------------------------------------------------------
// Lifecycle: disconnect, concurrency, instance bounds
// ---------------------------------------------------------------------------

#[test]
fn disconnect_then_reconnect() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    {
        let mut client = connect(&pipe);
        client.ping().expect("ping before disconnect");
    } // Drop closes the handle; the server sees ERROR_BROKEN_PIPE.

    let mut client = connect(&pipe);
    client.ping().expect("ping after reconnect");
    client
        .invoke(methods::CORE_PING, json!({}))
        .expect("invoke after reconnect");
}

#[test]
fn concurrent_clients_are_isolated() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut handles = Vec::new();
    for _ in 0..4 {
        let pipe = pipe.clone();
        handles.push(std::thread::spawn(move || {
            let mut client = connect(&pipe);
            for _ in 0..5 {
                client.ping().expect("ping");
            }
            let status = client
                .invoke(methods::STATUS_GET, json!({}))
                .expect("status");
            assert_eq!(status["config"]["profiles"], json!(1));
        }));
    }
    for handle in handles {
        handle.join().expect("client thread");
    }
}

#[test]
fn instance_bound_rate_limits_extra_clients() {
    // One instance: the first client holds it; the second must see the pipe
    // as busy (ERROR_PIPE_BUSY → RateLimited) instead of queueing forever.
    let (_server, pipe) = start_test_server(ServerOptions {
        instance_count: 1,
        ..Default::default()
    });
    let mut holder = connect(&pipe);
    holder.ping().expect("holder ping");
    let error = IpcClient::connect(&pipe, &ClientOptions::default())
        .expect_err("second client must be rate limited");
    assert_eq!(error.code, ErrorCode::RateLimited);
}

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------

/// ~2.9 MB of valid YAML: unknown matchers are counted as "unchecked" by the
/// structural checker instead of being rejected, so the document stays valid
/// while parsing takes long enough to observe a mid-flight cancellation.
fn big_yaml() -> String {
    let mut yaml = String::from("mode: rule\nrules:\n");
    let filler = "x".repeat(64);
    for index in 0..20_000u32 {
        yaml.push_str(&format!("  - UNK{index},{filler},{filler}\n"));
    }
    yaml
}

#[test]
fn cancellation_reports_cancelled() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);
    let correlation = client
        .begin_invoke(methods::CONFIG_TEST, json!({ "yaml": big_yaml() }))
        .expect("begin_invoke");
    // Cancel while the worker is still parsing the large document.
    std::thread::sleep(Duration::from_millis(25));
    client.cancel(correlation).expect("cancel");
    let error = client
        .await_result(correlation)
        .expect_err("cancelled invoke must report Cancelled");
    assert_eq!(error.code, ErrorCode::Cancelled);
}

/// AUD-T6-04 — инвариант «коммит ⇒ честный исход + событие» на проводе:
/// отмена, гонящаяся с config-мутацией, НЕ оставляет клиента при лжи.
/// Либо мутация зафиксировалась и клиент получает её честный исход ВМЕСТЕ
/// с config-событием (повтор со старым generation тогда Conflicts — коммит
/// виден), либо операция заброшена ДО коммита (Cancelled; generation не
/// тронут, события нет, та же мутация повторяема). Гонка сама по себе
/// тайминг-зависима, но оба честных исхода проверяются условно —
/// матрица дисциплины юнит-тестится в `contract.rs`
/// (`finalize_cancelled_discipline_matrix`).
#[test]
fn committed_mutation_is_never_rewritten_as_cancelled() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);
    client.subscribe(&[streams::CONFIG]).expect("subscribe");

    let correlation = client
        .begin_invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.com,DIRECT",
                "expected_generation": 1
            }),
        )
        .expect("begin_invoke");
    // Гонка с коммитом: cancel может прийти до старта воркера
    // (заброс), во время мутации или после неё (но до считывания
    // пост-проверки) — все ветки обязаны остаться честными.
    client.cancel(correlation).expect("cancel");

    match client.await_result(correlation) {
        Ok(value) => {
            // Коммит состоялся: честный исход + config-событие (§8.3).
            assert_eq!(
                value["generation"],
                json!(2),
                "a committed mutation reports its honest outcome"
            );
            let events = client.drain_events();
            assert_eq!(
                events.len(),
                1,
                "the committed mutation must publish its config event"
            );
            match &events[0] {
                ServerMessage::Event {
                    stream, payload, ..
                } => {
                    assert_eq!(stream, streams::CONFIG);
                    assert_eq!(payload["generation"], json!(2));
                }
                other => panic!("unexpected message {other:?}"),
            }
            // Коммит — факт: повтор со старым generation Conflicts.
            let error = invoke_error(
                &mut client,
                methods::RULES_USER_ADD,
                json!({
                    "rule": "DOMAIN-SUFFIX,other.example.com,DIRECT",
                    "expected_generation": 1
                }),
            );
            assert_eq!(error, ErrorCode::Conflict);
        }
        Err(error) => {
            // Заброс ДО коммита: generation не тронут.
            assert_eq!(error.code, ErrorCode::Cancelled);
            assert!(
                client.drain_events().is_empty(),
                "no config event without a commit"
            );
            let retried = client
                .invoke(
                    methods::RULES_USER_ADD,
                    json!({
                        "rule": "DOMAIN-SUFFIX,example.com,DIRECT",
                        "expected_generation": 1
                    }),
                )
                .expect("abandonment leaves the snapshot untouched — the retry succeeds");
            assert_eq!(retried["generation"], json!(2));
        }
    }
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

#[test]
fn config_events_follow_mutations() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);
    client.subscribe(&[streams::CONFIG]).expect("subscribe");

    let added = client
        .invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.com,DIRECT",
                "expected_generation": 1
            }),
        )
        .expect("add");
    assert_eq!(added["generation"], json!(2));

    // The config event is queued before the mutation's result (FIFO), so it
    // is already buffered by the time the result is read.
    let events = client.drain_events();
    assert_eq!(events.len(), 1, "expected exactly one config event");
    match &events[0] {
        ServerMessage::Event {
            stream, payload, ..
        } => {
            assert_eq!(stream, streams::CONFIG);
            assert_eq!(payload["generation"], json!(2));
        }
        other => panic!("unexpected message {other:?}"),
    }

    // Unknown streams are refused.
    let error = client.subscribe(&["bogus"]).expect_err("unknown stream");
    assert_eq!(error.code, ErrorCode::NotFound);

    client.unsubscribe(&[streams::CONFIG]).expect("unsubscribe");
}

/// Broadcast semantics (contract §8.3, owner decision D-61): a config
/// mutation reaches EVERY session subscribed to the `config` stream —
/// not only the session that performed the mutation. This is the seam
/// the future GUI integration rides on: the GUI session (a separate
/// process/connection) learns about changes made elsewhere immediately.
#[test]
fn config_events_broadcast_to_all_subscribers() {
    let (_server, pipe) = start_test_server(ServerOptions::default());
    // Mutator session: subscribed, performs the change.
    let mut mutator = connect(&pipe);
    mutator.subscribe(&[streams::CONFIG]).expect("subscribe");
    // Observer session: subscribed, never mutates.
    let mut observer = connect(&pipe);
    observer.subscribe(&[streams::CONFIG]).expect("subscribe");
    // Silent session: NOT subscribed — must never receive the event.
    let mut silent = connect(&pipe);

    let added = mutator
        .invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.com,DIRECT",
                "expected_generation": 1
            }),
        )
        .expect("add");
    assert_eq!(added["generation"], json!(2));

    // The mutator sees its own event (queued before its result — FIFO).
    let events = mutator.drain_events();
    assert_eq!(events.len(), 1, "mutator receives its own config event");
    match &events[0] {
        ServerMessage::Event {
            stream, payload, ..
        } => {
            assert_eq!(stream, streams::CONFIG);
            assert_eq!(payload["generation"], json!(2));
        }
        other => panic!("unexpected message {other:?}"),
    }

    // The observer receives the SAME event (broadcast). Deterministic by
    // pipe FIFO: the event frame was queued on the observer session
    // before the mutator's result, and the ping round trip forces the
    // client to read every frame up to the Pong — events on the way are
    // buffered by the client.
    observer.ping().expect("ping");
    let events = observer.drain_events();
    assert_eq!(events.len(), 1, "observer receives the broadcast event");
    match &events[0] {
        ServerMessage::Event {
            stream, payload, ..
        } => {
            assert_eq!(stream, streams::CONFIG);
            assert_eq!(payload["generation"], json!(2));
            assert_eq!(payload["changed"], json!([methods::RULES_USER_ADD]));
        }
        other => panic!("unexpected message {other:?}"),
    }

    // A non-subscribed session never receives events.
    silent.ping().expect("ping");
    assert!(
        silent.drain_events().is_empty(),
        "no event without a subscription"
    );

    // Unsubscribe stops delivery for that session only (the mutator
    // keeps receiving its own events).
    observer
        .unsubscribe(&[streams::CONFIG])
        .expect("unsubscribe");
    let added = mutator
        .invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.net,DIRECT",
                "expected_generation": 2
            }),
        )
        .expect("add 2");
    assert_eq!(added["generation"], json!(3));
    observer.ping().expect("ping");
    assert!(
        observer.drain_events().is_empty(),
        "unsubscribed session stays silent"
    );
    let events = mutator.drain_events();
    assert_eq!(events.len(), 1, "mutator still receives its own events");
}

// ---------------------------------------------------------------------------
// Stage 12 (slice 12-1a): runtime status seam for status.get
// ---------------------------------------------------------------------------

/// A test source of lifecycle states (the seam carries states only —
/// nothing sensitive can leak through it).
struct FakeRuntime {
    modules: RuntimeModules,
    hosted: bool,
}

impl aeris_ipc::runtime::RuntimeStatus for FakeRuntime {
    fn modules(&self) -> RuntimeModules {
        self.modules
    }
    fn service_hosted(&self) -> bool {
        self.hosted
    }
}

#[test]
fn status_get_without_runtime_source_reports_unavailable() {
    // The skeleton discipline stays: no source → honest `unavailable`.
    let (_server, pipe) = start_test_server(ServerOptions::default());
    let mut client = connect(&pipe);
    let status = client
        .invoke(methods::STATUS_GET, json!({}))
        .expect("status");
    assert_eq!(status["modules"]["vpn"], json!("unavailable"));
    assert_eq!(status["modules"]["transport"], json!("unavailable"));
    assert_eq!(status["modules"]["dns"], json!("unavailable"));
    assert_eq!(status["modules"]["dpi"], json!("unavailable"));
    assert_eq!(status["modules"]["tun"], json!("unavailable"));
    assert_eq!(status["service"]["hosted"], json!(false));
}

#[test]
fn status_get_reports_real_module_states_through_the_seam() {
    let runtime = Arc::new(FakeRuntime {
        modules: RuntimeModules {
            vpn: RuntimeModuleState::Running,
            transport: RuntimeModuleState::Unavailable,
            dns: RuntimeModuleState::Stopped,
            dpi: RuntimeModuleState::Failed,
            tun: RuntimeModuleState::Starting,
        },
        hosted: true,
    });
    let (_server, pipe) = start_test_server(ServerOptions {
        runtime: Some(runtime),
        ..Default::default()
    });
    let mut client = connect(&pipe);
    let status = client
        .invoke(methods::STATUS_GET, json!({}))
        .expect("status");
    assert_eq!(status["modules"]["vpn"], json!("running"));
    assert_eq!(status["modules"]["transport"], json!("unavailable"));
    assert_eq!(status["modules"]["dns"], json!("stopped"));
    assert_eq!(status["modules"]["dpi"], json!("failed"));
    assert_eq!(status["modules"]["tun"], json!("starting"));
    assert_eq!(status["service"]["hosted"], json!(true));
}

#[test]
fn runtime_state_wire_names_are_stable() {
    // The wire names are the contract surface (§8): a rename is a contract
    // change, so the mapping is pinned here.
    assert_eq!(RuntimeModuleState::Unavailable.as_str(), "unavailable");
    assert_eq!(RuntimeModuleState::Starting.as_str(), "starting");
    assert_eq!(RuntimeModuleState::Running.as_str(), "running");
    assert_eq!(RuntimeModuleState::Stopping.as_str(), "stopping");
    assert_eq!(RuntimeModuleState::Stopped.as_str(), "stopped");
    assert_eq!(RuntimeModuleState::Failed.as_str(), "failed");
    assert_eq!(
        RuntimeModuleState::default(),
        RuntimeModuleState::Unavailable
    );
}
