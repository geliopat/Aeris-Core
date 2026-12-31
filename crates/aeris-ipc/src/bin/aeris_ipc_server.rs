//! Demo IPC server for manual contract checks (skeleton).
//!
//! Runs a standalone `aeris-ipc` server over a synthetic in-memory profile and
//! blocks until the process is interrupted. Start it in one terminal, then run
//! `aeris-ipc-mock` (or any contract v1 client) in another.
//!
//! This is a development aid, not a release artifact: it is excluded from the
//! distributable and holds no real configuration or credentials.

#![forbid(unsafe_code)] // M-06: крейт unsafe-free
use aeris_config::{ConfigDocument, ProfileStore, UserRules};
use aeris_ipc::contract::RunMode;
use std::sync::Arc;

/// Synthetic Mihomo-style configuration; no real credentials or endpoints.
const DEMO_CONFIG: &str = r#"mode: rule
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

fn main() {
    #[cfg(windows)]
    run();
    #[cfg(not(windows))]
    {
        eprintln!("the aeris-ipc demo server targets Windows named pipes only");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn run() {
    use aeris_ipc::server::{IpcServer, ServerOptions};
    use std::time::Duration;

    let document = ConfigDocument::parse(DEMO_CONFIG.to_owned()).expect("demo config parses");
    let store =
        Arc::new(ProfileStore::new(document, UserRules::default()).expect("demo profile store"));
    let server = IpcServer::start(
        store,
        ServerOptions {
            mode: RunMode::Standalone,
            ..Default::default()
        },
    )
    .expect("demo server starts");

    println!("aeris-ipc demo server listening on {}", server.pipe_name());
    println!("contract v1; press Ctrl+C to stop");

    // The server runs on background threads; keep the process alive. A future
    // revision will react to the shutdown flag and Ctrl+C here.
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
