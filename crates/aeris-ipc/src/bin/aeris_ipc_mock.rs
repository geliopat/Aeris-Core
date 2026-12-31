//! Contract v1 mock client for manual checks (skeleton).
//!
//! Connects to a running `aeris-ipc` server and walks the full v1 surface:
//! handshake, ping, lifecycle, configuration (vertical slice over the
//! in-memory profile store), user-rule edits with a `config` stream event,
//! and unsubscribe. Every step prints its result, so a human can eyeball the
//! contract in action.
//!
//! This is a development aid, not a release artifact; it holds no
//! configuration or credentials.

#![forbid(unsafe_code)] // M-06: крейт unsafe-free
#[cfg(windows)]
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::{Capability, ClientKind, ErrorCode, ServerMessage, methods, streams};
use serde_json::{Value, json};

/// Synthetic Mihomo-style configuration; no real credentials or endpoints.
const DEMO_YAML: &str = r#"mode: rule
mixed-port: 7890
proxies:
  - name: Example
    type: vless
    server: proxy.example
    port: 443
    uuid: "00000000-0000-4000-8000-000000000000"
    network: xhttp
proxy-groups:
  - name: ExampleGroup
    type: select
    proxies: [Example, DIRECT]
rules:
  - DOMAIN,example.org,DIRECT
  - MATCH,ExampleGroup
"#;

const DEFAULT_PIPE: &str = r"\\.\pipe\aeris.api.v1";

#[cfg(windows)]
fn main() {
    if let Err(error) = run() {
        eprintln!("mock failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("aeris-ipc server/mock binaries target Windows named pipes only");
    std::process::exit(1);
}

#[cfg(windows)]
fn run() -> Result<(), aeris_ipc::contract::IpcError> {
    let pipe_name = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_PIPE.to_owned());
    println!("connecting to {pipe_name}");
    let mut client = IpcClient::connect(
        &pipe_name,
        &ClientOptions {
            kind: ClientKind::Mock,
            name: Some("aeris-ipc-mock".to_owned()),
            ..Default::default()
        },
    )?;

    let hello = client.hello();
    println!(
        "handshake ok: contract v{}, server {} {} ({}), capabilities: {}",
        hello.contract_version,
        kind_label(hello.server.kind),
        hello.server.version,
        hello.server.instance_id,
        hello
            .granted_capabilities
            .iter()
            .map(|capability| capability.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );

    step(&mut client, methods::CORE_PING, json!({}))?;
    step(&mut client, methods::STATUS_GET, json!({}))?;
    step(&mut client, methods::PROFILE_LIST, json!({}))?;
    step(&mut client, methods::CONFIG_SNAPSHOT_GET, json!({}))?;
    step(&mut client, methods::RULES_USER_LIST, json!({}))?;
    step(
        &mut client,
        methods::CONFIG_TEST,
        json!({ "yaml": DEMO_YAML }),
    )?;

    // Demonstrate the event lane: subscribe to `config`, mutate, and show the
    // event that arrives before the mutation's own result.
    client.subscribe(&[streams::CONFIG])?;
    println!("subscribed to stream '{}'", streams::CONFIG);
    let snapshot: Value = client.invoke(methods::CONFIG_SNAPSHOT_GET, json!({}))?;
    let generation = snapshot
        .get("generation")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    step(
        &mut client,
        methods::RULES_USER_ADD,
        json!({ "rule": "DOMAIN-SUFFIX,example.com,DIRECT", "expected_generation": generation }),
    )?;
    client.ping()?;
    for event in client.drain_events() {
        if let ServerMessage::Event {
            stream,
            seq,
            payload,
        } = event
        {
            println!("event: stream={stream} seq={seq} payload={payload}");
        }
    }
    client.unsubscribe(&[streams::CONFIG])?;
    println!("unsubscribed");

    // Negative controls: an unknown method and a missing capability must be
    // rejected honestly, not executed.
    let unknown = client.invoke("bogus.method", json!({}));
    match unknown {
        Err(error) if error.code == ErrorCode::UnknownMethod => {
            println!("negative control ok: unknown_method rejected")
        }
        other => println!("negative control FAILED: {other:?}"),
    }
    let denied = IpcClient::connect(
        &pipe_name,
        &ClientOptions {
            kind: ClientKind::Mock,
            name: Some("aeris-ipc-mock-read-only".to_owned()),
            capabilities: vec![Capability::Read],
            ..Default::default()
        },
    )?;
    let mut read_only = denied;
    let shutdown = read_only.invoke(methods::CORE_SHUTDOWN, json!({}));
    match shutdown {
        Err(error) if error.code == ErrorCode::CapabilityDenied => {
            println!("negative control ok: capability_denied for core.shutdown")
        }
        other => println!("negative control FAILED: {other:?}"),
    }

    println!("mock sequence complete");
    Ok(())
}

#[cfg(windows)]
fn step(
    client: &mut IpcClient,
    method: &str,
    params: Value,
) -> Result<(), aeris_ipc::contract::IpcError> {
    match client.invoke(method, params) {
        Ok(value) => println!("invoke {method} -> {value}"),
        Err(error) => println!("invoke {method} -> error {error}"),
    }
    Ok(())
}

#[cfg(windows)]
fn kind_label(kind: ClientKind) -> &'static str {
    match kind {
        ClientKind::Gui => "gui",
        ClientKind::Cli => "cli",
        ClientKind::Service => "service",
        ClientKind::Core => "core",
        ClientKind::Mock => "mock",
    }
}
