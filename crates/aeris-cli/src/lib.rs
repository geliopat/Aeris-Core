//! Aeris product CLI `aeris` (stage 12, slice 12-2; scope D-60) — a pure
//! contract v1 IPC client (IPC-CONTRACT §1: the CLI runs at user
//! privileges, talks through endpoint A only, and NEVER starts a second
//! core).
//!
//! # Shape
//!
//! - [`parse`] turns argv into an [`Invocation`] (platform-neutral,
//!   strict: unknown commands/flags and missing values are refused with
//!   usage diagnostics that never echo input values beyond file paths);
//! - [`method_and_params`] maps an invoke command onto the contract
//!   method and its strict params object (the dispatch allowlist is the
//!   contract — the CLI adds no method of its own);
//! - [`execute`] connects, invokes, and returns the raw result;
//!   [`execute_events`] subscribes and streams events through a callback;
//!   [`render`] and [`doctor`] produce the human-readable output (D-60
//!   decision 3: human rendering, not JSON);
//! - honest diagnostics: a missing endpoint (service not installed,
//!   standalone core not hosting) surfaces as the typed connect error —
//!   no silent fallback, no elevation requests beyond the contract.
//!
//! The `aeris-core.exe` development scaffold (D-37 diagnostics) stays
//! untouched until slice 12-2b (D-60 decision 4): this crate is the
//! product CLI surface only.

pub mod doctor;
pub mod render;

#[cfg(windows)]
use aeris_ipc::contract::{
    Capability, ClientKind, ErrorCode, IpcError, SUPPORTED_CONTRACT_VERSIONS,
};
use aeris_ipc::contract::{methods, streams};
use serde_json::{Map, Value, json};

/// Contract endpoint A (IPC-CONTRACT §2: fixed names; a rename is a
/// contract change).
pub const PIPE_ENDPOINT_A: &str = r"\\.\pipe\aeris.api.v1";

/// Development/test aid (the env-override precedent: aeris-wintun library
/// resolution): points the CLI at a non-default endpoint, e.g. a test
/// server pipe. Production runs without the variable use endpoint A.
pub const PIPE_ENV_OVERRIDE: &str = "AERIS_IPC_PIPE";

/// Poll interval of the `events` watcher between connection pings (the
/// skeleton client exposes no push-read API; the ping keeps the session
/// alive and flushes buffered server events between polls).
pub const EVENT_POLL_INTERVAL_MS: u64 = 250;

/// Usage help (the aeris-core scaffold precedent: concise, English).
pub const HELP: &str = "Aeris CLI (contract v1 IPC client)\n\
Usage: aeris help\n\
       aeris version\n\
       aeris doctor\n\
       aeris ping\n\
       aeris status\n\
       aeris shutdown\n\
       aeris config test FILE\n\
       aeris config snapshot [--generation N]\n\
       aeris config show [--generation N]   (alias of snapshot)\n\
       aeris profile list\n\
       aeris profile select ID --generation N\n\
       aeris profile refresh ID --generation N\n\
       aeris profile rollback ID --generation N\n\
       aeris rules list\n\
       aeris rules add TEXT --generation N\n\
       aeris rules update RULE_ID [--text TEXT] [--enabled true|false] --generation N\n\
       aeris rules move RULE_ID [--before RULE_ID] --generation N\n\
       aeris rules remove RULE_ID --generation N\n\
       aeris rules enable RULE_ID --generation N\n\
       aeris rules disable RULE_ID --generation N\n\
       aeris events [STREAM...] [--count N]\n\
(STREAM is one of: status, config, errors, traffic, aggregates; without\n\
streams the CLI subscribes to all of them; without --count it runs until\n\
the connection drops. Exit codes: 0 success, 1 IPC/internal error,\n\
2 usage error. config test reads the YAML file locally and sends it as\n\
the `yaml` param; shutdown requires an elevated client — the server\n\
grants `admin` only after the impersonation check, contract §4)";

/// The CLI version (workspace version pin).
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// One parsed invoke command (the contract-method allowlist only; 14
/// methods of contract v1, D-60 decision 1). `enable`/`disable` are sugar
/// over `rules update` (D-60, уровень 1) and parse into [`Command::RulesUpdate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `aeris ping` — `core.ping`.
    Ping,
    /// `aeris status` — `status.get`.
    Status,
    /// `aeris config test FILE` — `config.test`.
    ConfigTest {
        /// The local YAML file to validate.
        path: String,
    },
    /// `aeris config snapshot [--generation N]` (and its `config show`
    /// alias) — `config.snapshot.get`.
    ConfigSnapshot {
        /// Optional generation guard (the server reports a conflict).
        generation: Option<u64>,
    },
    /// `aeris profile list` — `profile.list`.
    ProfileList,
    /// `aeris profile select ID --generation N` — `profile.select`.
    ProfileSelect {
        /// The profile identifier.
        id: String,
        /// The expected generation (conflict semantics).
        generation: u64,
    },
    /// `aeris profile refresh ID --generation N` — `profile.refresh`.
    ProfileRefresh {
        /// The profile identifier.
        id: String,
        /// The expected generation (conflict semantics).
        generation: u64,
    },
    /// `aeris profile rollback ID --generation N` — `profile.rollback`.
    ProfileRollback {
        /// The profile identifier.
        id: String,
        /// The expected generation (conflict semantics).
        generation: u64,
    },
    /// `aeris rules list` — `rules.user.list`.
    RulesList,
    /// `aeris rules add TEXT --generation N` — `rules.user.add`.
    RulesAdd {
        /// The rule text (the running store applies its own limits).
        rule: String,
        /// The expected generation (conflict semantics).
        generation: u64,
    },
    /// `aeris rules update RULE_ID [--text TEXT] [--enabled BOOL] --generation N`
    /// (also the parse target of the `enable`/`disable` sugar).
    RulesUpdate {
        /// The positional rule id (`rule:<index>`).
        rule_id: String,
        /// Optional new rule text.
        text: Option<String>,
        /// Optional new enabled flag.
        enabled: Option<bool>,
        /// The expected generation (conflict semantics).
        generation: u64,
    },
    /// `aeris rules move RULE_ID [--before RULE_ID] --generation N`.
    RulesMove {
        /// The positional rule id (`rule:<index>`).
        rule_id: String,
        /// Optional anchor id (absent — move to the end).
        before: Option<String>,
        /// The expected generation (conflict semantics).
        generation: u64,
    },
    /// `aeris rules remove RULE_ID --generation N` — `rules.user.remove`.
    RulesRemove {
        /// The positional rule id (`rule:<index>`).
        rule_id: String,
        /// The expected generation (conflict semantics).
        generation: u64,
    },
    /// `aeris shutdown` — `core.shutdown` (admin capability).
    Shutdown,
}

/// The parsed `aeris events [STREAM...] [--count N]` watcher (D-60,
/// уровень 1): a subscription, not an invoke — kept out of [`Command`]
/// so the method allowlist mapping stays total over invoke commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Events {
    /// Streams to subscribe to (validated against the contract allowlist;
    /// parsed empty means ALL of them).
    pub streams: Vec<String>,
    /// Stop after N events (absent — run until the connection drops).
    pub count: Option<u64>,
}

/// A parsed invocation: help/version/doctor are local (no IPC), the rest
/// are contract commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// `aeris help` — print [`HELP`].
    Help,
    /// `aeris version` — print [`version`].
    Version,
    /// `aeris doctor` — local diagnostics ([`doctor::run`]).
    Doctor,
    /// A contract invoke command.
    Invoke(Command),
    /// The `events` watcher.
    Watch(Events),
}

/// Parses argv (strict). The error text is a usage diagnostic: it names
/// the offending flag/argument, never echoes rule text or YAML content.
pub fn parse(args: &[String]) -> Result<Invocation, String> {
    let Some(head) = args.first().map(String::as_str) else {
        return Err("missing command (try 'aeris help')".to_owned());
    };
    let rest = &args[1..];
    match head {
        "help" | "--help" | "-h" => {
            require_no_extras(rest, "help")?;
            Ok(Invocation::Help)
        }
        "version" | "--version" | "-V" => {
            require_no_extras(rest, "version")?;
            Ok(Invocation::Version)
        }
        "doctor" => {
            require_no_extras(rest, "doctor")?;
            Ok(Invocation::Doctor)
        }
        "ping" => {
            require_no_extras(rest, "ping")?;
            Ok(Invocation::Invoke(Command::Ping))
        }
        "status" => {
            require_no_extras(rest, "status")?;
            Ok(Invocation::Invoke(Command::Status))
        }
        "shutdown" => {
            require_no_extras(rest, "shutdown")?;
            Ok(Invocation::Invoke(Command::Shutdown))
        }
        "config" => parse_config(rest),
        "profile" => parse_profile(rest),
        "rules" => parse_rules(rest),
        "events" => parse_events(rest),
        other => Err(format!("unknown command '{other}' (try 'aeris help')")),
    }
}

fn require_no_extras(rest: &[String], command: &str) -> Result<(), String> {
    match rest.first() {
        Some(extra) => Err(format!(
            "'aeris {command}' takes no arguments (got '{extra}'; try 'aeris help')"
        )),
        None => Ok(()),
    }
}

fn parse_config(rest: &[String]) -> Result<Invocation, String> {
    let Some(sub) = rest.first().map(String::as_str) else {
        return Err("config requires a subcommand (test|snapshot|show)".to_owned());
    };
    match sub {
        "test" => {
            let rest = &rest[1..];
            let Some(path) = rest.first() else {
                return Err("config test requires the YAML FILE".to_owned());
            };
            if path.is_empty() {
                return Err("config test requires a non-empty FILE".to_owned());
            }
            require_no_extras(&rest[1..], "config test")?;
            Ok(Invocation::Invoke(Command::ConfigTest {
                path: path.clone(),
            }))
        }
        // `show` is the human-friendly alias of `snapshot` (D-60,
        // уровень 1): same method, same rendering. The generation guard
        // is OPTIONAL here (unlike the mutation commands).
        "snapshot" | "show" => {
            let tail = &rest[1..];
            let (generation, rest) = if tail.first().map(String::as_str) == Some("--generation") {
                let (value, tail) = take_generation(tail)?;
                (Some(value), tail)
            } else {
                (None, tail)
            };
            require_no_extras(rest, &format!("config {sub}"))?;
            Ok(Invocation::Invoke(Command::ConfigSnapshot { generation }))
        }
        other => Err(format!(
            "unknown config subcommand '{other}' (test|snapshot|show)"
        )),
    }
}

fn parse_profile(rest: &[String]) -> Result<Invocation, String> {
    let Some(sub) = rest.first().map(String::as_str) else {
        return Err("profile requires a subcommand (list|select|refresh|rollback)".to_owned());
    };
    match sub {
        "list" => {
            require_no_extras(&rest[1..], "profile list")?;
            Ok(Invocation::Invoke(Command::ProfileList))
        }
        "select" | "refresh" | "rollback" => {
            let rest = &rest[1..];
            let Some(id) = rest.first() else {
                return Err(format!("profile {sub} requires the profile ID"));
            };
            if id.is_empty() {
                return Err(format!("profile {sub} requires a non-empty ID"));
            }
            let (generation, rest) = take_generation(&rest[1..])?;
            require_no_extras(rest, &format!("profile {sub}"))?;
            Ok(Invocation::Invoke(match sub {
                "select" => Command::ProfileSelect {
                    id: id.clone(),
                    generation,
                },
                "refresh" => Command::ProfileRefresh {
                    id: id.clone(),
                    generation,
                },
                _ => Command::ProfileRollback {
                    id: id.clone(),
                    generation,
                },
            }))
        }
        other => Err(format!(
            "unknown profile subcommand '{other}' (list|select|refresh|rollback)"
        )),
    }
}

fn parse_rules(rest: &[String]) -> Result<Invocation, String> {
    let Some(sub) = rest.first().map(String::as_str) else {
        return Err(
            "rules requires a subcommand (list|add|update|move|remove|enable|disable)".to_owned(),
        );
    };
    match sub {
        "list" => {
            require_no_extras(&rest[1..], "rules list")?;
            Ok(Invocation::Invoke(Command::RulesList))
        }
        "add" => {
            let rest = &rest[1..];
            let Some(rule) = rest.first() else {
                return Err("rules add requires the rule TEXT".to_owned());
            };
            if rule.is_empty() {
                return Err("rules add requires a non-empty TEXT".to_owned());
            }
            let (generation, rest) = take_generation(&rest[1..])?;
            require_no_extras(rest, "rules add")?;
            Ok(Invocation::Invoke(Command::RulesAdd {
                rule: rule.clone(),
                generation,
            }))
        }
        "update" => {
            let rest = &rest[1..];
            let Some(rule_id) = rest.first() else {
                return Err("rules update requires the RULE_ID".to_owned());
            };
            if rule_id.is_empty() {
                return Err("rules update requires a non-empty RULE_ID".to_owned());
            }
            let mut text = None;
            let mut enabled = None;
            let mut generation = None;
            let mut rest = &rest[1..];
            while let Some(flag) = rest.first() {
                match flag.as_str() {
                    "--text" => {
                        let value = rest
                            .get(1)
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| "'--text' requires a non-empty value".to_owned())?;
                        text = Some(value.clone());
                        rest = &rest[2..];
                    }
                    "--enabled" => {
                        let value = rest
                            .get(1)
                            .map(String::as_str)
                            .ok_or_else(|| "'--enabled' requires a value".to_owned())?;
                        enabled = Some(match value {
                            "true" => true,
                            "false" => false,
                            other => {
                                return Err(format!(
                                    "'--enabled' must be true|false (got '{other}')"
                                ));
                            }
                        });
                        rest = &rest[2..];
                    }
                    "--generation" => {
                        let (value, tail) = take_generation(rest)?;
                        generation = Some(value);
                        rest = tail;
                    }
                    other => {
                        return Err(format!(
                            "unknown flag '{other}' for 'aeris rules update' (try 'aeris help')"
                        ));
                    }
                }
            }
            let Some(generation) = generation else {
                return Err("rules update requires --generation N".to_owned());
            };
            Ok(Invocation::Invoke(Command::RulesUpdate {
                rule_id: rule_id.clone(),
                text,
                enabled,
                generation,
            }))
        }
        "move" => {
            let rest = &rest[1..];
            let Some(rule_id) = rest.first() else {
                return Err("rules move requires the RULE_ID".to_owned());
            };
            if rule_id.is_empty() {
                return Err("rules move requires a non-empty RULE_ID".to_owned());
            }
            let mut before = None;
            let mut generation = None;
            let mut rest = &rest[1..];
            while let Some(flag) = rest.first() {
                match flag.as_str() {
                    "--before" => {
                        let value = rest
                            .get(1)
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| "'--before' requires a non-empty value".to_owned())?;
                        before = Some(value.clone());
                        rest = &rest[2..];
                    }
                    "--generation" => {
                        let (value, tail) = take_generation(rest)?;
                        generation = Some(value);
                        rest = tail;
                    }
                    other => {
                        return Err(format!(
                            "unknown flag '{other}' for 'aeris rules move' (try 'aeris help')"
                        ));
                    }
                }
            }
            let Some(generation) = generation else {
                return Err("rules move requires --generation N".to_owned());
            };
            Ok(Invocation::Invoke(Command::RulesMove {
                rule_id: rule_id.clone(),
                before,
                generation,
            }))
        }
        "remove" => {
            let rest = &rest[1..];
            let Some(rule_id) = rest.first() else {
                return Err("rules remove requires the RULE_ID".to_owned());
            };
            if rule_id.is_empty() {
                return Err("rules remove requires a non-empty RULE_ID".to_owned());
            }
            let (generation, rest) = take_generation(&rest[1..])?;
            require_no_extras(rest, "rules remove")?;
            Ok(Invocation::Invoke(Command::RulesRemove {
                rule_id: rule_id.clone(),
                generation,
            }))
        }
        // The sugar (D-60, уровень 1): `enable`/`disable` parse into
        // RulesUpdate with the fixed flag — the method mapping stays the
        // contract's `rules.user.update` (no new method).
        "enable" | "disable" => {
            let rest = &rest[1..];
            let Some(rule_id) = rest.first() else {
                return Err(format!("rules {sub} requires the RULE_ID"));
            };
            if rule_id.is_empty() {
                return Err(format!("rules {sub} requires a non-empty RULE_ID"));
            }
            let (generation, rest) = take_generation(&rest[1..])?;
            require_no_extras(rest, &format!("rules {sub}"))?;
            Ok(Invocation::Invoke(Command::RulesUpdate {
                rule_id: rule_id.clone(),
                text: None,
                enabled: Some(sub == "enable"),
                generation,
            }))
        }
        other => Err(format!(
            "unknown rules subcommand '{other}' (list|add|update|move|remove|enable|disable)"
        )),
    }
}

fn parse_events(rest: &[String]) -> Result<Invocation, String> {
    let mut streams: Vec<String> = Vec::new();
    let mut count = None;
    let mut rest = rest;
    while let Some(flag) = rest.first() {
        match flag.as_str() {
            "--count" => {
                let value = rest
                    .get(1)
                    .ok_or_else(|| "'--count' requires a value".to_owned())?;
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| "'--count' requires an unsigned integer".to_owned())?;
                count = Some(parsed);
                rest = &rest[2..];
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown flag '{other}' for 'aeris events' (try 'aeris help')"
                ));
            }
            stream => {
                if !streams::ALL.contains(&stream) {
                    return Err(format!(
                        "unknown stream '{stream}' (status|config|errors|traffic|aggregates)"
                    ));
                }
                if !streams.iter().any(|existing| existing == stream) {
                    streams.push(stream.to_owned());
                }
                rest = &rest[1..];
            }
        }
    }
    if streams.is_empty() {
        streams.extend(streams::ALL.iter().map(|stream| (*stream).to_owned()));
    }
    Ok(Invocation::Watch(Events { streams, count }))
}

/// The `--generation N` tail consumer shared by the commands.
fn take_generation(rest: &[String]) -> Result<(u64, &[String]), String> {
    let Some(flag) = rest.first() else {
        return Err("missing --generation N".to_owned());
    };
    if flag != "--generation" {
        return Err(format!("unknown flag '{flag}' (try 'aeris help')"));
    }
    let value = rest
        .get(1)
        .ok_or_else(|| "'--generation' requires a value".to_owned())?;
    let generation: u64 = value
        .parse()
        .map_err(|_| "'--generation' requires an unsigned integer".to_owned())?;
    Ok((generation, &rest[2..]))
}

/// Maps an invoke command onto the contract method and its strict params
/// object. `config_yaml` carries the locally read YAML for `config.test`
/// (the caller reads the file; the mapping stays pure). The dispatch
/// allowlist refuses unknown params (contract §8), so the shapes mirror
/// dispatch exactly — only known fields are emitted.
#[must_use]
pub fn method_and_params(command: &Command, config_yaml: Option<&str>) -> (&'static str, Value) {
    match command {
        Command::Ping => (methods::CORE_PING, json!({})),
        Command::Status => (methods::STATUS_GET, json!({})),
        Command::ConfigTest { .. } => (
            methods::CONFIG_TEST,
            json!({ "yaml": config_yaml.unwrap_or_default() }),
        ),
        Command::ConfigSnapshot { generation } => (
            methods::CONFIG_SNAPSHOT_GET,
            match generation {
                Some(generation) => json!({ "generation": generation }),
                None => json!({}),
            },
        ),
        Command::ProfileList => (methods::PROFILE_LIST, json!({})),
        Command::ProfileSelect { id, generation } => (
            methods::PROFILE_SELECT,
            json!({ "profile_id": id, "expected_generation": generation }),
        ),
        Command::ProfileRefresh { id, generation } => (
            methods::PROFILE_REFRESH,
            json!({ "profile_id": id, "expected_generation": generation }),
        ),
        Command::ProfileRollback { id, generation } => (
            methods::PROFILE_ROLLBACK,
            json!({ "profile_id": id, "expected_generation": generation }),
        ),
        Command::RulesList => (methods::RULES_USER_LIST, json!({})),
        Command::RulesAdd { rule, generation } => (
            methods::RULES_USER_ADD,
            json!({ "rule": rule, "expected_generation": generation }),
        ),
        Command::RulesUpdate {
            rule_id,
            text,
            enabled,
            generation,
        } => {
            let mut params = Map::new();
            params.insert("rule_id".to_owned(), json!(rule_id));
            if let Some(text) = text {
                params.insert("text".to_owned(), json!(text));
            }
            if let Some(enabled) = enabled {
                params.insert("enabled".to_owned(), json!(enabled));
            }
            params.insert("expected_generation".to_owned(), json!(generation));
            (methods::RULES_USER_UPDATE, Value::Object(params))
        }
        Command::RulesMove {
            rule_id,
            before,
            generation,
        } => {
            let mut params = Map::new();
            params.insert("rule_id".to_owned(), json!(rule_id));
            if let Some(before) = before {
                params.insert("before_id".to_owned(), json!(before));
            }
            params.insert("expected_generation".to_owned(), json!(generation));
            (methods::RULES_USER_MOVE, Value::Object(params))
        }
        Command::RulesRemove {
            rule_id,
            generation,
        } => (
            methods::RULES_USER_REMOVE,
            json!({ "rule_id": rule_id, "expected_generation": generation }),
        ),
        Command::Shutdown => (methods::CORE_SHUTDOWN, json!({})),
    }
}

/// The client options every CLI connection uses: CLI identity, the full
/// capability request (the server grants per its policy — contract §4:
/// `admin` only after the impersonation check of an elevated client).
#[cfg(windows)]
fn client_options() -> aeris_ipc::client::ClientOptions {
    aeris_ipc::client::ClientOptions {
        kind: ClientKind::Cli,
        version: version().to_owned(),
        name: Some("aeris-cli".to_owned()),
        capabilities: vec![Capability::Read, Capability::Operator, Capability::Admin],
        contract_versions: SUPPORTED_CONTRACT_VERSIONS.to_vec(),
    }
}

/// Connects to endpoint A (or the overridden pipe), performs the
/// handshake as a CLI client, and invokes the command's method. The
/// result is the raw contract value (the binary renders it).
///
/// A denied privileged call surfaces as `capability_denied` — honest, no
/// fallback.
#[cfg(windows)]
pub fn execute(command: &Command, pipe: Option<&str>) -> Result<Value, IpcError> {
    use aeris_ipc::client::IpcClient;

    let pipe_name = pipe.unwrap_or(PIPE_ENDPOINT_A);
    let config_yaml = match command {
        Command::ConfigTest { path } => {
            // The file read is a LOCAL step: the diagnostic names the
            // path, never the content (the input-values discipline).
            let yaml = std::fs::read_to_string(path).map_err(|_| {
                IpcError::new(
                    ErrorCode::InvalidParams,
                    format!("config file '{path}' cannot be read"),
                )
            })?;
            Some(yaml)
        }
        _ => None,
    };
    let (method, params) = method_and_params(command, config_yaml.as_deref());
    let mut client = IpcClient::connect(pipe_name, &client_options())?;
    client.invoke(method, params)
}

/// Subscribes to the event streams and feeds every server event to
/// `emit` through the [`run_watch`] poll loop.
///
/// Returns the number of events emitted. With `count` set it stops after
/// that many; without it, it runs until the connection drops (the typed
/// error surfaces honestly — no silent exit).
#[cfg(windows)]
pub fn execute_events(
    events: &Events,
    pipe: Option<&str>,
    emit: &mut dyn FnMut(&aeris_ipc::contract::ServerMessage),
) -> Result<u64, IpcError> {
    use aeris_ipc::client::IpcClient;

    let pipe_name = pipe.unwrap_or(PIPE_ENDPOINT_A);
    let mut options = client_options();
    // The watcher only reads: requesting operator/admin for a passive
    // subscription would over-grant nothing but ask for more than needed.
    options.capabilities = vec![Capability::Read];
    let mut client = IpcClient::connect(pipe_name, &options)?;
    let streams: Vec<&str> = events.streams.iter().map(String::as_str).collect();
    client.subscribe(&streams)?;
    run_watch(&mut client, events, emit)
}

/// The watch loop over an already connected client: polls the connection
/// with contract pings (the skeleton client buffers pushed events while
/// it reads; the ping keeps the session alive and flushes them — see
/// [`EVENT_POLL_INTERVAL_MS`]) and feeds every buffered event to `emit`.
///
/// Stops after `count` events (when set); without `count` it runs until
/// the connection drops (the typed error surfaces honestly).
///
/// Skeleton delivery semantics (server.rs + the contract test
/// `config_events_follow_mutations`): a config event is delivered to the
/// session that performed the mutation while subscribed — cross-session
/// broadcast is NOT part of the skeleton contract (open question in the
/// slice journal). The loop consumes whatever the session receives.
#[cfg(windows)]
pub fn run_watch(
    client: &mut aeris_ipc::client::IpcClient,
    events: &Events,
    emit: &mut dyn FnMut(&aeris_ipc::contract::ServerMessage),
) -> Result<u64, IpcError> {
    use aeris_ipc::contract::ServerMessage;
    use std::time::Duration;

    let mut received = 0u64;
    loop {
        std::thread::sleep(Duration::from_millis(EVENT_POLL_INTERVAL_MS));
        client.ping()?;
        for message in client.drain_events() {
            if matches!(message, ServerMessage::Event { .. }) {
                emit(&message);
                received += 1;
                if let Some(count) = events.count
                    && received >= count
                {
                    return Ok(received);
                }
            }
        }
    }
}

/// The endpoint the binary uses: the env override when set (the
/// development/test aid), endpoint A otherwise.
#[must_use]
pub fn endpoint_from_env() -> Option<String> {
    std::env::var(PIPE_ENV_OVERRIDE)
        .ok()
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn help_and_version_are_local() {
        assert_eq!(parse(&args(&["help"])).unwrap(), Invocation::Help);
        assert_eq!(parse(&args(&["--help"])).unwrap(), Invocation::Help);
        assert_eq!(parse(&args(&["version"])).unwrap(), Invocation::Version);
        assert_eq!(parse(&args(&["--version"])).unwrap(), Invocation::Version);
        assert!(!HELP.is_empty());
        assert!(!version().is_empty());
    }

    #[test]
    fn doctor_is_local() {
        assert_eq!(parse(&args(&["doctor"])).unwrap(), Invocation::Doctor);
        assert!(parse(&args(&["doctor", "extra"])).is_err());
    }

    #[test]
    fn empty_args_asks_for_help() {
        let error = parse(&args(&[])).expect_err("empty");
        assert!(error.contains("help"), "diagnostic: {error}");
    }

    #[test]
    fn simple_commands_parse() {
        assert_eq!(
            parse(&args(&["ping"])).unwrap(),
            Invocation::Invoke(Command::Ping)
        );
        assert_eq!(
            parse(&args(&["status"])).unwrap(),
            Invocation::Invoke(Command::Status)
        );
        assert_eq!(
            parse(&args(&["shutdown"])).unwrap(),
            Invocation::Invoke(Command::Shutdown)
        );
    }

    #[test]
    fn unknown_command_and_extras_are_refused() {
        let error = parse(&args(&["bogus"])).expect_err("unknown");
        assert!(error.contains("unknown command"), "diagnostic: {error}");
        let error = parse(&args(&["ping", "extra"])).expect_err("extras");
        assert!(error.contains("no arguments"), "diagnostic: {error}");
    }

    #[test]
    fn config_commands_parse_strictly() {
        assert_eq!(
            parse(&args(&["config", "test", "profile.yaml"])).unwrap(),
            Invocation::Invoke(Command::ConfigTest {
                path: "profile.yaml".to_owned()
            })
        );
        assert_eq!(
            parse(&args(&["config", "snapshot"])).unwrap(),
            Invocation::Invoke(Command::ConfigSnapshot { generation: None })
        );
        // The human-friendly alias (D-60, уровень 1) parses identically.
        assert_eq!(
            parse(&args(&["config", "show", "--generation", "3"])).unwrap(),
            Invocation::Invoke(Command::ConfigSnapshot {
                generation: Some(3)
            })
        );
        assert!(parse(&args(&["config"])).is_err());
        assert!(parse(&args(&["config", "test"])).is_err());
        assert!(parse(&args(&["config", "test", ""])).is_err());
        assert!(parse(&args(&["config", "test", "f.yaml", "extra"])).is_err());
        assert!(parse(&args(&["config", "snapshot", "--generation"])).is_err());
        assert!(parse(&args(&["config", "snapshot", "--generation", "x"])).is_err());
        assert!(parse(&args(&["config", "snapshot", "--gen", "1"])).is_err());
    }

    #[test]
    fn profile_commands_parse_strictly() {
        assert_eq!(
            parse(&args(&["profile", "list"])).unwrap(),
            Invocation::Invoke(Command::ProfileList)
        );
        assert_eq!(
            parse(&args(&["profile", "select", "local", "--generation", "2"])).unwrap(),
            Invocation::Invoke(Command::ProfileSelect {
                id: "local".to_owned(),
                generation: 2
            })
        );
        assert_eq!(
            parse(&args(&["profile", "refresh", "local", "--generation", "2"])).unwrap(),
            Invocation::Invoke(Command::ProfileRefresh {
                id: "local".to_owned(),
                generation: 2
            })
        );
        assert_eq!(
            parse(&args(&[
                "profile",
                "rollback",
                "local",
                "--generation",
                "2"
            ]))
            .unwrap(),
            Invocation::Invoke(Command::ProfileRollback {
                id: "local".to_owned(),
                generation: 2
            })
        );
        assert!(parse(&args(&["profile"])).is_err());
        assert!(parse(&args(&["profile", "select"])).is_err());
        assert!(parse(&args(&["profile", "select", ""])).is_err());
        assert!(parse(&args(&["profile", "select", "local"])).is_err());
        assert!(
            parse(&args(&[
                "profile",
                "select",
                "local",
                "--generation",
                "2",
                "extra"
            ]))
            .is_err()
        );
        assert!(parse(&args(&["profile", "bogus"])).is_err());
    }

    #[test]
    fn rules_commands_parse_strictly() {
        assert_eq!(
            parse(&args(&["rules", "list"])).unwrap(),
            Invocation::Invoke(Command::RulesList)
        );
        assert_eq!(
            parse(&args(&[
                "rules",
                "add",
                "DOMAIN,example.com,DIRECT",
                "--generation",
                "1"
            ]))
            .unwrap(),
            Invocation::Invoke(Command::RulesAdd {
                rule: "DOMAIN,example.com,DIRECT".to_owned(),
                generation: 1
            })
        );
        assert_eq!(
            parse(&args(&[
                "rules",
                "update",
                "rule:0",
                "--text",
                "DOMAIN,other.com,DIRECT",
                "--enabled",
                "false",
                "--generation",
                "2"
            ]))
            .unwrap(),
            Invocation::Invoke(Command::RulesUpdate {
                rule_id: "rule:0".to_owned(),
                text: Some("DOMAIN,other.com,DIRECT".to_owned()),
                enabled: Some(false),
                generation: 2
            })
        );
        assert_eq!(
            parse(&args(&["rules", "update", "rule:0", "--generation", "2"])).unwrap(),
            Invocation::Invoke(Command::RulesUpdate {
                rule_id: "rule:0".to_owned(),
                text: None,
                enabled: None,
                generation: 2
            })
        );
        assert_eq!(
            parse(&args(&[
                "rules",
                "move",
                "rule:0",
                "--before",
                "rule:2",
                "--generation",
                "3"
            ]))
            .unwrap(),
            Invocation::Invoke(Command::RulesMove {
                rule_id: "rule:0".to_owned(),
                before: Some("rule:2".to_owned()),
                generation: 3
            })
        );
        assert_eq!(
            parse(&args(&["rules", "move", "rule:0", "--generation", "3"])).unwrap(),
            Invocation::Invoke(Command::RulesMove {
                rule_id: "rule:0".to_owned(),
                before: None,
                generation: 3
            })
        );
        assert_eq!(
            parse(&args(&["rules", "remove", "rule:0", "--generation", "4"])).unwrap(),
            Invocation::Invoke(Command::RulesRemove {
                rule_id: "rule:0".to_owned(),
                generation: 4
            })
        );
        // Strict refusals.
        assert!(parse(&args(&["rules"])).is_err());
        assert!(parse(&args(&["rules", "add"])).is_err());
        assert!(parse(&args(&["rules", "add", ""])).is_err());
        assert!(parse(&args(&["rules", "add", "x"])).is_err());
        assert!(parse(&args(&["rules", "update"])).is_err());
        assert!(parse(&args(&["rules", "update", "rule:0"])).is_err());
        assert!(
            parse(&args(&[
                "rules",
                "update",
                "rule:0",
                "--enabled",
                "yes",
                "--generation",
                "1"
            ]))
            .is_err()
        );
        assert!(
            parse(&args(&[
                "rules",
                "update",
                "rule:0",
                "--text",
                "--generation",
                "1"
            ]))
            .is_err()
        );
        assert!(parse(&args(&["rules", "update", "rule:0", "--bogus", "1"])).is_err());
        assert!(parse(&args(&["rules", "move", "rule:0"])).is_err());
        assert!(
            parse(&args(&[
                "rules",
                "move",
                "rule:0",
                "--generation",
                "1",
                "--bogus"
            ]))
            .is_err()
        );
        assert!(parse(&args(&["rules", "remove", "rule:0"])).is_err());
        assert!(
            parse(&args(&[
                "rules",
                "remove",
                "rule:0",
                "--generation",
                "1",
                "extra"
            ]))
            .is_err()
        );
        assert!(parse(&args(&["rules", "bogus"])).is_err());
    }

    #[test]
    fn rules_enable_disable_sugar_maps_to_update() {
        // D-60, уровень 1: the sugar parses into RulesUpdate with the
        // fixed flag — no new method, strict generation.
        assert_eq!(
            parse(&args(&["rules", "enable", "rule:1", "--generation", "5"])).unwrap(),
            Invocation::Invoke(Command::RulesUpdate {
                rule_id: "rule:1".to_owned(),
                text: None,
                enabled: Some(true),
                generation: 5
            })
        );
        assert_eq!(
            parse(&args(&["rules", "disable", "rule:2", "--generation", "6"])).unwrap(),
            Invocation::Invoke(Command::RulesUpdate {
                rule_id: "rule:2".to_owned(),
                text: None,
                enabled: Some(false),
                generation: 6
            })
        );
        assert!(parse(&args(&["rules", "enable"])).is_err());
        assert!(parse(&args(&["rules", "enable", ""])).is_err());
        assert!(parse(&args(&["rules", "enable", "rule:1"])).is_err());
        assert!(parse(&args(&["rules", "disable", "rule:1", "--generation", "x"])).is_err());
        assert!(
            parse(&args(&[
                "rules",
                "enable",
                "rule:1",
                "--generation",
                "1",
                "extra"
            ]))
            .is_err()
        );
    }

    #[test]
    fn events_parse_strictly() {
        // No streams: subscribe to ALL allowlisted streams.
        assert_eq!(
            parse(&args(&["events"])).unwrap(),
            Invocation::Watch(Events {
                streams: streams::ALL
                    .iter()
                    .map(|stream| (*stream).to_owned())
                    .collect(),
                count: None,
            })
        );
        // Explicit streams, duplicates collapse, order preserved.
        assert_eq!(
            parse(&args(&[
                "events", "config", "status", "config", "--count", "2"
            ]))
            .unwrap(),
            Invocation::Watch(Events {
                streams: vec!["config".to_owned(), "status".to_owned()],
                count: Some(2),
            })
        );
        // Strict refusals.
        assert!(parse(&args(&["events", "bogus"])).is_err());
        assert!(parse(&args(&["events", "--count"])).is_err());
        assert!(parse(&args(&["events", "--count", "x"])).is_err());
        assert!(parse(&args(&["events", "--bogus"])).is_err());
        let error = parse(&args(&["events", "STATUS"])).expect_err("case-sensitive allowlist");
        assert!(error.contains("unknown stream"), "diagnostic: {error}");
    }

    #[test]
    fn rule_text_is_never_echoed_by_usage_diagnostics() {
        // The secret rule text must not ride the error surface (the
        // input-values discipline): an unknown flag after it refuses
        // without echoing the text.
        let error = parse(&args(&[
            "rules",
            "add",
            "DOMAIN,secret.example.com,PROXY,token=abc",
            "--bogus",
        ]))
        .expect_err("unknown flag");
        assert!(!error.contains("secret"), "diagnostic leaked: {error}");
        assert!(!error.contains("token"), "diagnostic leaked: {error}");
    }

    #[test]
    fn params_mirror_the_dispatch_shapes() {
        let (method, params) = method_and_params(&Command::Ping, None);
        assert_eq!(method, methods::CORE_PING);
        assert_eq!(params, json!({}));

        let (method, params) = method_and_params(
            &Command::ConfigTest {
                path: "f.yaml".to_owned(),
            },
            Some("mode: rule"),
        );
        assert_eq!(method, methods::CONFIG_TEST);
        assert_eq!(params, json!({ "yaml": "mode: rule" }));

        let (method, params) = method_and_params(
            &Command::RulesUpdate {
                rule_id: "rule:0".to_owned(),
                text: Some("t".to_owned()),
                enabled: Some(false),
                generation: 2,
            },
            None,
        );
        assert_eq!(method, methods::RULES_USER_UPDATE);
        assert_eq!(
            params,
            json!({
                "rule_id": "rule:0",
                "text": "t",
                "enabled": false,
                "expected_generation": 2
            })
        );

        // The sugar maps to the same contract method with the fixed flag.
        let (method, params) = method_and_params(
            &Command::RulesUpdate {
                rule_id: "rule:1".to_owned(),
                text: None,
                enabled: Some(true),
                generation: 5,
            },
            None,
        );
        assert_eq!(method, methods::RULES_USER_UPDATE);
        assert_eq!(
            params,
            json!({ "rule_id": "rule:1", "enabled": true, "expected_generation": 5 })
        );

        let (method, params) = method_and_params(
            &Command::RulesMove {
                rule_id: "rule:1".to_owned(),
                before: None,
                generation: 3,
            },
            None,
        );
        assert_eq!(method, methods::RULES_USER_MOVE);
        assert_eq!(
            params,
            json!({ "rule_id": "rule:1", "expected_generation": 3 })
        );

        let (method, params) = method_and_params(&Command::Shutdown, None);
        assert_eq!(method, methods::CORE_SHUTDOWN);
        assert_eq!(params, json!({}));
    }

    #[test]
    fn every_command_maps_to_an_allowlisted_method() {
        // The CLI adds no method of its own: every mapping is contract
        // allowlist (the dispatch/server refuse anything else).
        let commands = [
            Command::Ping,
            Command::Status,
            Command::ConfigTest {
                path: String::new(),
            },
            Command::ConfigSnapshot { generation: None },
            Command::ProfileList,
            Command::ProfileSelect {
                id: "local".to_owned(),
                generation: 1,
            },
            Command::ProfileRefresh {
                id: "local".to_owned(),
                generation: 1,
            },
            Command::ProfileRollback {
                id: "local".to_owned(),
                generation: 1,
            },
            Command::RulesList,
            Command::RulesAdd {
                rule: "r".to_owned(),
                generation: 1,
            },
            Command::RulesUpdate {
                rule_id: "rule:0".to_owned(),
                text: None,
                enabled: None,
                generation: 1,
            },
            Command::RulesMove {
                rule_id: "rule:0".to_owned(),
                before: None,
                generation: 1,
            },
            Command::RulesRemove {
                rule_id: "rule:0".to_owned(),
                generation: 1,
            },
            Command::Shutdown,
        ];
        for command in &commands {
            let (method, _) = method_and_params(command, Some(""));
            assert!(
                methods::ALL.contains(&method),
                "{method} is outside the contract allowlist"
            );
        }
        assert_eq!(commands.len(), 14, "contract v1 has 14 methods (D-60)");
    }
}
