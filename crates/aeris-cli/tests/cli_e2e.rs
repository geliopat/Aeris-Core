//! End-to-end tests for the `aeris` CLI library against a REAL server
//! on a test pipe (the harness precedent: `aeris-ipc/tests/contract.rs`).
//!
//! These drive the exact product paths — handshake as `ClientKind::Cli`,
//! strict params through the real dispatch, generation-conflict errors,
//! the event watcher and the doctor endpoint check — and assert the
//! human rendering the binary prints (D-60 decision 3).

use aeris_cli::{
    Command, Events, doctor, execute, execute_events, method_and_params, render, run_watch,
};
use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::{ErrorCode, ServerMessage, methods, streams};
use aeris_ipc::server::{IpcServer, ServerOptions};
use aeris_ipc::winpipe::test_api_dacl_sddl;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// Shared synthetic fixture (same file the `aeris-config` suite uses).
const BASIC_YAML: &str = include_str!("../../aeris-config/tests/fixtures/basic.yaml");

fn test_store() -> Arc<ProfileStore> {
    let document = ConfigDocument::parse(BASIC_YAML.to_owned()).expect("fixture parses and checks");
    Arc::new(ProfileStore::new(document, UserRules::default()).expect("store builds"))
}

static PIPE_SEQ: AtomicU32 = AtomicU32::new(0);

fn unique_pipe_name(prefix: &str) -> String {
    format!(
        r"\\.\pipe\aeris.cli.test.{prefix}.{}.{}",
        std::process::id(),
        PIPE_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// Starts a server on a unique pipe with the test DACL (the contract
/// tests precedent: results do not depend on console-session state).
fn start_test_server() -> (IpcServer, String) {
    let pipe_name = unique_pipe_name("srv");
    let server = IpcServer::start(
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

// ---------------------------------------------------------------------------
// Invoke commands through the real dispatch
// ---------------------------------------------------------------------------

#[test]
fn ping_roundtrips_and_renders() {
    let (_server, pipe) = start_test_server();
    let value = execute(&Command::Ping, Some(&pipe)).expect("ping succeeds");
    let (method, _) = method_and_params(&Command::Ping, None);
    let rendered = render::result(method, &value);
    assert!(rendered.contains("core ping: OK"), "{rendered}");
    assert!(rendered.contains("server time (UTC):"), "{rendered}");
}

#[test]
fn status_reports_the_honest_skeleton() {
    let (_server, pipe) = start_test_server();
    let value = execute(&Command::Status, Some(&pipe)).expect("status succeeds");
    let (method, _) = method_and_params(&Command::Status, None);
    let rendered = render::result(method, &value);
    // No runtime source in the skeleton: every module is `unavailable`
    // (12-1a honest behaviour) — the CLI must render exactly that.
    for module in ["vpn", "transport", "dns", "dpi", "tun"] {
        assert!(
            rendered.contains(&format!("{module}: unavailable")),
            "{rendered}"
        );
    }
    assert!(rendered.contains("service hosted: false"), "{rendered}");
}

#[test]
fn config_and_rules_flow_with_generation_semantics() {
    let (_server, pipe) = start_test_server();

    // Snapshot: the store starts at a generation; render it.
    let value = execute(&Command::ConfigSnapshot { generation: None }, Some(&pipe))
        .expect("snapshot succeeds");
    let (method, _) = method_and_params(&Command::ConfigSnapshot { generation: None }, None);
    let rendered = render::result(method, &value);
    assert!(rendered.contains("generation: "), "{rendered}");
    let generation = value["generation"].as_u64().expect("generation present");

    // The `config show` alias maps to the SAME method (D-60, уровень 1).
    let (alias_method, alias_params) =
        method_and_params(&Command::ConfigSnapshot { generation: None }, None);
    assert_eq!(alias_method, methods::CONFIG_SNAPSHOT_GET);
    assert_eq!(alias_params, json!({}));

    // Add a rule at the current generation.
    let value = execute(
        &Command::RulesAdd {
            rule: "DOMAIN,e2e.example,DIRECT".to_owned(),
            generation,
        },
        Some(&pipe),
    )
    .expect("rules add succeeds");
    let rendered = render::result(methods::RULES_USER_ADD, &value);
    assert_eq!(rendered, format!("OK: generation={}", generation + 1));

    // The rule list shows it, enabled by default.
    let value = execute(&Command::RulesList, Some(&pipe)).expect("rules list succeeds");
    let rendered = render::result(methods::RULES_USER_LIST, &value);
    assert!(
        rendered.contains("rule:0 [enabled] DOMAIN,e2e.example,DIRECT"),
        "{rendered}"
    );

    // The enable/disable sugar (D-60) flips the flag through the
    // contract's rules.user.update — no new method.
    let next = generation + 1;
    let value = execute(
        &Command::RulesUpdate {
            rule_id: "rule:0".to_owned(),
            text: None,
            enabled: Some(false),
            generation: next,
        },
        Some(&pipe),
    )
    .expect("disable succeeds");
    assert_eq!(value["generation"].as_u64(), Some(next + 1));
    let value = execute(&Command::RulesList, Some(&pipe)).expect("rules list succeeds");
    let rendered = render::result(methods::RULES_USER_LIST, &value);
    assert!(rendered.contains("rule:0 [disabled]"), "{rendered}");

    // A stale generation is a HONEST conflict (D-60 decision 2: the
    // conflict semantics stay visible to the user).
    let error = execute(
        &Command::RulesAdd {
            rule: "DOMAIN,stale.example,DIRECT".to_owned(),
            generation, // stale: the store moved on
        },
        Some(&pipe),
    )
    .expect_err("stale generation must conflict");
    assert_eq!(error.code, ErrorCode::Conflict);
    let rendered = render::error(&error);
    assert!(rendered.contains("error[conflict]"), "{rendered}");
    assert!(
        rendered.contains(&format!("current generation is {}", next + 1)),
        "{rendered}"
    );
}

#[test]
fn profile_list_renders_the_skeleton_profile() {
    let (_server, pipe) = start_test_server();
    let value = execute(&Command::ProfileList, Some(&pipe)).expect("profile list succeeds");
    let rendered = render::result(methods::PROFILE_LIST, &value);
    assert!(rendered.contains("profiles (1):"), "{rendered}");
    assert!(
        rendered.contains("local: \"Active configuration\""),
        "{rendered}"
    );
}

#[test]
fn config_test_reads_the_local_file_and_sends_yaml() {
    let (_server, pipe) = start_test_server();
    // The config.test command reads the file locally (execute does it);
    // an unreadable path is an honest InvalidParams naming the path.
    let error = execute(
        &Command::ConfigTest {
            path: r"C:\definitely\missing\aeris-e2e.yaml".to_owned(),
        },
        Some(&pipe),
    )
    .expect_err("missing file must fail");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert!(
        error.message.contains("aeris-e2e.yaml"),
        "{}",
        error.message
    );
}

// ---------------------------------------------------------------------------
// The event watcher
// ---------------------------------------------------------------------------

#[test]
fn events_watch_loop_delivers_session_events_and_stops() {
    let (_server, pipe) = start_test_server();

    // Current contract semantics (server.rs + the contract test
    // `config_events_follow_mutations`): a config event is delivered to
    // the session that performed the mutation while subscribed —
    // cross-session broadcast is NOT part of the skeleton contract
    // (open question in the slice journal, D-60 slice 12-2).
    //
    // Reproduce the watcher pattern honestly: one client subscribes and
    // mutates (the event is buffered FIFO before the mutation result),
    // then the watch loop drains it and stops at the count.
    let mut client = IpcClient::connect(&pipe, &ClientOptions::default()).expect("client connects");
    client.subscribe(&[streams::CONFIG]).expect("subscribe");
    let snapshot = client
        .invoke(methods::CONFIG_SNAPSHOT_GET, json!({}))
        .expect("snapshot");
    let generation = snapshot["generation"].as_u64().expect("generation present");
    let added = client
        .invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN,e2e-events.example,DIRECT",
                "expected_generation": generation,
            }),
        )
        .expect("mutation succeeds");
    assert_eq!(added["generation"].as_u64(), Some(generation + 1));

    let events = Events {
        streams: vec![streams::CONFIG.to_owned()],
        count: Some(1),
    };
    let mut received = Vec::new();
    let mut emit = |message: &ServerMessage| received.push(message.clone());
    let count = run_watch(&mut client, &events, &mut emit)
        .expect("watch loop delivers the buffered event and stops");

    assert_eq!(count, 1);
    assert_eq!(received.len(), 1);
    match &received[0] {
        ServerMessage::Event {
            stream,
            seq,
            payload,
        } => {
            assert_eq!(stream, streams::CONFIG);
            assert!(*seq >= 1, "event sequence starts at 1");
            // The payload shape is the server's (server.rs): generation
            // + changed methods — the CLI renders it verbatim.
            assert_eq!(payload["generation"].as_u64(), Some(generation + 1));
            let rendered = render::event(stream, *seq, payload);
            assert!(
                rendered.contains(&format!("[{stream} #{seq}]")),
                "{rendered}"
            );
        }
        other => panic!("expected an event, got {other:?}"),
    }
}

#[test]
fn events_watch_on_missing_endpoint_is_honest() {
    // The watcher connects like every other command: a missing endpoint
    // is the typed connect error (no silent fallback — D-60).
    let pipe = unique_pipe_name("watch-missing");
    let events = Events {
        streams: vec![streams::CONFIG.to_owned()],
        count: Some(1),
    };
    let mut received = Vec::new();
    let mut emit = |message: &ServerMessage| received.push(message.clone());
    let error =
        execute_events(&events, Some(&pipe), &mut emit).expect_err("missing endpoint must fail");
    assert_eq!(error.code, ErrorCode::NotFound);
    assert!(received.is_empty());
}

// ---------------------------------------------------------------------------
// Doctor and honest diagnostics
// ---------------------------------------------------------------------------

#[test]
fn doctor_reports_a_reachable_test_endpoint() {
    let (_server, pipe) = start_test_server();
    let report = doctor::run(Some(&pipe));
    // The version check is always first; the endpoint check follows and
    // must find the test server reachable (the driver checks depend on
    // the machine and are not asserted here).
    assert!(report.checks[0].title.contains("CLI version"));
    let endpoint = report
        .checks
        .iter()
        .find(|check| check.title.starts_with("endpoint"))
        .expect("endpoint check present");
    assert_eq!(endpoint.level, doctor::Level::Ok, "{endpoint:?}");
    assert!(endpoint.title.contains("reachable"), "{}", endpoint.title);
    let rendered = report.render();
    assert!(rendered.contains("summary:"), "{rendered}");
}

// ---------------------------------------------------------------------------
// Local diagnostics (D-60 decision 4, slice 12-2b)
// ---------------------------------------------------------------------------

#[test]
fn config_check_diagnostic_delegates_to_the_core_implementation() {
    // The LOCAL structural check needs NO server: parse → dispatch
    // shape → the aeris-core implementation (the ONE copy shared with
    // the scaffold — AGENTS §3). The fixture must pass the check.
    let path = std::env::temp_dir().join(format!("aeris-cli-e2e-{}.yaml", std::process::id()));
    std::fs::write(&path, BASIC_YAML).expect("fixture written");
    let invocation = aeris_cli::parse(&[
        "config".to_owned(),
        "check".to_owned(),
        path.to_str().expect("utf-8 path").to_owned(),
    ])
    .expect("parse");
    match invocation {
        aeris_cli::Invocation::Diagnostic(aeris_cli::Diagnostic::ConfigCheck {
            path: parsed,
            user_rules,
        }) => {
            assert_eq!(parsed, path.to_str().expect("utf-8 path"));
            assert_eq!(user_rules, None);
            let code =
                aeris_core::diagnostics::run_config_check(std::path::Path::new(&parsed), None);
            assert_eq!(code, std::process::ExitCode::SUCCESS);
        }
        other => panic!("expected the config-check diagnostic, got {other:?}"),
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn missing_endpoint_is_an_honest_diagnostic() {
    // No server listens on this name: the CLI surfaces the typed connect
    // error (no silent fallback — D-60; the contract client retries the
    // bounded ~3 s window before reporting).
    let pipe = unique_pipe_name("missing");
    let error = execute(&Command::Ping, Some(&pipe)).expect_err("missing endpoint must fail");
    assert_eq!(error.code, ErrorCode::NotFound);
    let rendered = render::error(&error);
    assert!(rendered.starts_with("error["), "{rendered}");

    // The doctor reports the same state as a WARN with a hint, never a
    // silent pass.
    let report = doctor::run(Some(&pipe));
    let endpoint = report
        .checks
        .iter()
        .find(|check| check.title.starts_with("endpoint"))
        .expect("endpoint check present");
    assert_eq!(endpoint.level, doctor::Level::Warn, "{endpoint:?}");
    assert!(
        endpoint.detail.iter().any(|line| line.contains("hint:")),
        "{endpoint:?}"
    );
}
