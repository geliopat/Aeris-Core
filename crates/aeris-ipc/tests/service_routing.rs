//! Slice 12-3b-ii: service-mode endpoint-A routing (A→B) integration
//! tests over real Windows named pipes.
//!
//! The service hosts endpoint A (`RunMode::Service`) with the lifecycle
//! forwarder bound to endpoint B: the §8.1 lifecycle methods (`core.ping`,
//! `status.get`, `core.shutdown`) route to the core through B, while the
//! config surface stays local (the service hosts the `ProfileStore`).
//! Loopback with the test DACL (the `contract.rs` precedent). The
//! capability gates are part of the assertions: the forwarding path
//! never bypasses them (contract §1 п.4 — same gates, no bypass).
//!
//! Admin-grant nuance (contract §4): `Admin` is granted only to an
//! ELEVATED member of Administrators (`verify_admin_client`), and the
//! loopback server shares the test process identity — so the admin path
//! is environment-dependent. The gate is tested twice: DETERMINISTICALLY
//! with a read-only client (admin never requested → `CapabilityDenied`
//! before any forwarding) and via the identity invariant for an admin
//! client (the command crosses to the worker ONLY if the gate granted).
//! The forwarded shutdown seam itself is covered by the `core_channel`
//! tests and the `aeris-core` service-mode integration test; the live
//! ELEVATED gate lands in 12-3c.

use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::{
    CORE_REGISTER_METHOD, Capability, ClientKind, ClientMessage, ErrorCode, RunMode,
    SUPPORTED_CONTRACT_VERSIONS, ServerMessage, methods,
};
use aeris_ipc::core_channel::{CoreChannelOptions, CoreChannelServer};
use aeris_ipc::dispatch::CoreForward;
use aeris_ipc::server::{IpcServer, ServerOptions};
use aeris_ipc::winpipe::test_api_dacl_sddl;
use serde_json::json;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// The service's local config surface is a valid skeleton store (the
/// scm.rs bootstrap shape); routing tests only need a working store.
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

/// The worker side of endpoint B: connects, registers, answers lifecycle
/// commands with honest shapes and EXITS after `core.shutdown` (the
/// real worker — `aeris-core` service mode — answers first, then exits;
/// same order here). Records every method it served.
fn fake_worker(pipe_name: &str, served: Arc<Mutex<Vec<String>>>) {
    let options = ClientOptions {
        kind: ClientKind::Core,
        version: "0.1.0-test".to_owned(),
        name: Some("fake-worker".to_owned()),
        capabilities: vec![],
        contract_versions: SUPPORTED_CONTRACT_VERSIONS.to_vec(),
    };
    let mut client = match IpcClient::connect(pipe_name, &options) {
        Ok(client) => client,
        Err(_) => return,
    };
    let _ = client.invoke(
        CORE_REGISTER_METHOD,
        json!({
            "contract_version": 1,
            "core_version": "0.1.0-test",
            "worker_id": format!("pid:{}", std::process::id()),
        }),
    );
    // Command loop until the server ends the session.
    loop {
        match client.next_server_message() {
            Ok(ServerMessage::Command {
                correlation_id,
                method,
                ..
            }) => {
                served.lock().expect("served").push(method.clone());
                if method == methods::CORE_SHUTDOWN {
                    // Answer first, then exit (the real worker order).
                    let _ =
                        client.send(&ClientMessage::command_result_ok(correlation_id, json!({})));
                    return;
                }
                let answer = match method.as_str() {
                    methods::CORE_PING => ClientMessage::command_result_ok(
                        correlation_id,
                        json!({ "time_utc": "2026-12-29T00:00:00Z" }),
                    ),
                    methods::STATUS_GET => ClientMessage::command_result_ok(
                        correlation_id,
                        json!({ "mode": "service", "service": { "hosted": true } }),
                    ),
                    _ => {
                        ClientMessage::command_result_ok(correlation_id, json!({ "echo": method }))
                    }
                };
                if client.send(&answer).is_err() {
                    return;
                }
            }
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

/// The endpoint-B fixture: the hosted channel, the served-methods log
/// and the fake worker thread handle (the pipe name is an internal
/// detail of the fixture — callers never need it).
struct WorkerFixture {
    channel: Arc<CoreChannelServer>,
    served: Arc<Mutex<Vec<String>>>,
    worker: std::thread::JoinHandle<()>,
}

/// Starts endpoint B (test DACL) + a registered fake worker.
fn start_b_with_worker() -> WorkerFixture {
    let pipe_name = unique_pipe("aeris.svc.test.b");
    let channel = Arc::new(
        CoreChannelServer::start(
            CoreChannelOptions::new()
                .with_pipe_name(pipe_name.clone())
                .with_sddl(test_api_dacl_sddl()),
        )
        .expect("B starts"),
    );
    let served = Arc::new(Mutex::new(Vec::new()));
    let served_thread = Arc::clone(&served);
    let worker_pipe = pipe_name;
    let worker = std::thread::spawn(move || fake_worker(&worker_pipe, served_thread));
    assert!(
        channel.wait_registration(Duration::from_secs(5)).is_some(),
        "worker must register"
    );
    WorkerFixture {
        channel,
        served,
        worker,
    }
}

/// Starts endpoint A in service mode with the forwarder bound to `channel`.
fn start_a_in_service_mode(channel: &Arc<CoreChannelServer>) -> (IpcServer, String) {
    let pipe_name = unique_pipe("aeris.svc.test.a");
    let server = IpcServer::start(
        test_store(),
        ServerOptions {
            pipe_name: pipe_name.clone(),
            sddl: Some(test_api_dacl_sddl()),
            mode: RunMode::Service,
            core_forward: Some(Arc::clone(channel) as Arc<dyn CoreForward>),
            ..Default::default()
        },
    )
    .expect("A starts");
    (server, pipe_name)
}

fn read_served(served: &Mutex<Vec<String>>) -> Vec<String> {
    served.lock().expect("served").clone()
}

#[test]
fn lifecycle_routes_to_the_core_and_config_stays_local() {
    let WorkerFixture {
        channel,
        served,
        worker,
    } = start_b_with_worker();
    let (server, a_pipe) = start_a_in_service_mode(&channel);

    let mut client = IpcClient::connect(
        &a_pipe,
        &ClientOptions {
            kind: ClientKind::Gui,
            version: "0.1.0-test".to_owned(),
            name: Some("routing-test".to_owned()),
            capabilities: vec![Capability::Read, Capability::Operator],
            contract_versions: SUPPORTED_CONTRACT_VERSIONS.to_vec(),
        },
    )
    .expect("client connects");

    // Lifecycle → forwarded through B (the worker answers honestly).
    let ping = client
        .invoke(methods::CORE_PING, json!({}))
        .expect("core.ping forwards");
    assert_eq!(ping["time_utc"], json!("2026-12-29T00:00:00Z"), "{ping}");
    let status = client
        .invoke(methods::STATUS_GET, json!({}))
        .expect("status.get forwards");
    assert_eq!(status["service"]["hosted"], json!(true), "{status}");

    // Config → served LOCALLY by the service's ProfileStore (the split
    // is the 12-3b design: config/profile/rules never leave the service).
    let tested = client
        .invoke(
            methods::CONFIG_TEST,
            json!({ "yaml": "mode: rule\nmixed-port: 7890\n" }),
        )
        .expect("config.test serves locally");
    assert_eq!(tested["ok"], json!(true), "{tested}");

    // The worker served EXACTLY the two lifecycle calls — config.test
    // never crossed the boundary.
    assert_eq!(
        read_served(&served),
        vec![
            methods::CORE_PING.to_owned(),
            methods::STATUS_GET.to_owned()
        ]
    );

    server.shutdown();
    channel.shutdown();
    let _ = worker.join();
}

#[test]
fn capability_gate_holds_on_the_forwarding_path() {
    // DETERMINISTIC gate test (environment-independent): a client that
    // requests ONLY read is never granted admin (§4: admin requires the
    // elevated-identity check AND the explicit request) → core.shutdown
    // must die at the gate BEFORE any forwarding: the worker sees
    // nothing (contract §1 п.4 — same gates, no bypass).
    let WorkerFixture {
        channel,
        served,
        worker,
    } = start_b_with_worker();
    let (server, a_pipe) = start_a_in_service_mode(&channel);

    let mut client = IpcClient::connect(
        &a_pipe,
        &ClientOptions {
            kind: ClientKind::Gui,
            capabilities: vec![Capability::Read], // admin NOT requested
            ..ClientOptions::default()
        },
    )
    .expect("client connects");

    let error = match client.invoke(methods::CORE_SHUTDOWN, json!({ "reason": "gate-test" })) {
        Ok(value) => panic!("core.shutdown must be denied without admin: {value}"),
        Err(error) => error,
    };
    assert_eq!(error.code, ErrorCode::CapabilityDenied, "{}", error.message);
    assert!(
        read_served(&served).is_empty(),
        "the gate must fire before forwarding"
    );

    server.shutdown();
    channel.shutdown();
    let _ = worker.join();
}

#[test]
fn admin_client_forwarding_follows_the_identity_gate() {
    // The admin path is environment-dependent: §4 grants admin only to
    // an ELEVATED member of Administrators (the loopback server and
    // client share the process identity — verify_admin_client checks
    // exactly that token). The invariant tested here holds in BOTH
    // environments: a command reaches the worker ONLY if the gate
    // granted admin; a denied command never crosses the boundary.
    let WorkerFixture {
        channel,
        served,
        worker,
    } = start_b_with_worker();
    let (server, a_pipe) = start_a_in_service_mode(&channel);

    let mut client = IpcClient::connect(
        &a_pipe,
        &ClientOptions {
            kind: ClientKind::Gui,
            capabilities: vec![Capability::Read, Capability::Admin],
            ..ClientOptions::default()
        },
    )
    .expect("client connects");

    match client.invoke(methods::CORE_SHUTDOWN, json!({ "reason": "admin-test" })) {
        Ok(value) => {
            // Elevated admin environment: the gate granted → the
            // command WAS forwarded and the worker served it (the
            // fake worker answers {} and exits, the real worker order).
            assert_eq!(value, json!({}), "{value}");
            assert_eq!(
                read_served(&served),
                vec![methods::CORE_SHUTDOWN.to_owned()]
            );
        }
        Err(error) => {
            // Non-elevated environment: admin never granted → the gate
            // fired BEFORE any forwarding.
            assert_eq!(error.code, ErrorCode::CapabilityDenied, "{}", error.message);
            assert!(read_served(&served).is_empty());
        }
    }

    server.shutdown();
    channel.shutdown();
    let _ = worker.join();
}

#[test]
fn unregistered_core_reports_an_honest_error() {
    // Endpoint B up, NO worker connected: the forwarded lifecycle call
    // surfaces the channel error (Internal — "no registered core
    // worker"), never a fabricated local answer (honesty discipline,
    // contract §8: no faking behaviour).
    let b_pipe = unique_pipe("aeris.svc.test.b");
    let channel = Arc::new(
        CoreChannelServer::start(
            CoreChannelOptions::new()
                .with_pipe_name(b_pipe.clone())
                .with_sddl(test_api_dacl_sddl()),
        )
        .expect("B starts"),
    );
    let (server, a_pipe) = start_a_in_service_mode(&channel);

    let mut client = IpcClient::connect(
        &a_pipe,
        &ClientOptions {
            kind: ClientKind::Gui,
            capabilities: vec![Capability::Read],
            ..ClientOptions::default()
        },
    )
    .expect("client connects");

    let error = match client.invoke(methods::CORE_PING, json!({})) {
        Ok(value) => panic!("an unregistered core must not fabricate an answer: {value}"),
        Err(error) => error,
    };
    assert_eq!(error.code, ErrorCode::Internal, "{}", error.message);

    server.shutdown();
    channel.shutdown();
}
