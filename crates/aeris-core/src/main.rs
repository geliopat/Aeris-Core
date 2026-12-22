use aeris_config::{ConfigDocument, UserRules};
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Aeris Core (development scaffold)\nUsage: aeris help\n       aeris version\n       aeris config <check|test> FILE [--user-rules FILE]\n       aeris connect FILE PROXY --target HOST:PORT\n       (connect: VLESS-over-TCP or VLESS-over-REALITY to a node)";

/// Parse `HOST:PORT` into an [`aeris_connect::TargetSpec`].
fn parse_target(spec: &str) -> Option<aeris_connect::TargetSpec> {
    let (host, port) = spec.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some(aeris_connect::TargetSpec {
        host: host.to_owned(),
        port,
    })
}

/// Establish a VLESS-over-TCP connection to the named proxy in `path`, using
/// the system trust store. Reports success/failure without surfacing secrets
/// (the account id) or full remote URLs. The destination target is supplied
/// explicitly — routing rules are a separate concern (stage 7+).
fn run_connect(
    path: &Path,
    proxy_name: &std::ffi::OsStr,
    target_spec: &std::ffi::OsStr,
) -> ExitCode {
    let target_str = match target_spec.to_str() {
        Some(s) => s,
        None => {
            eprintln!("--target must be valid UTF-8 HOST:PORT");
            return ExitCode::from(2);
        }
    };
    let target = match parse_target(target_str) {
        Some(t) => t,
        None => {
            eprintln!("--target must be HOST:PORT");
            return ExitCode::from(2);
        }
    };
    let proxy_str = match proxy_name.to_str() {
        Some(s) => s,
        None => {
            eprintln!("proxy name must be valid UTF-8");
            return ExitCode::from(2);
        }
    };

    let document = match ConfigDocument::read(path) {
        Ok(document) => document,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    // Structural validation gate before connecting (fail-closed).
    if let Err(error) = document.check() {
        eprintln!("config check failed: {error}");
        return ExitCode::from(1);
    }
    let proxies = match document.proxies() {
        Some(p) if !p.is_empty() => p,
        _ => {
            eprintln!("config has no proxies");
            return ExitCode::from(1);
        }
    };
    // Find the requested proxy by name.
    let proxy_value = proxies.iter().find(|p| {
        p.get("name")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|n| n == proxy_str)
    });
    let proxy_value = match proxy_value {
        Some(p) => p,
        None => {
            eprintln!("proxy not found: {proxy_str}");
            return ExitCode::from(1);
        }
    };
    let spec = match aeris_connect::NodeSpec::from_proxy_json(proxy_value, target) {
        Ok(s) => s,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };

    // Phase B/C: per-browser fingerprint profile drives the rustls ClientHello
    // (cipher + extension order); randomized names pick from the weighted pool
    // with per-connection extension shuffle (capture fact, PARITY §3).
    let (profile, shuffle) =
        aeris_tls::fingerprints::resolve_for_connection(spec.fingerprint.as_deref().unwrap_or(""));
    let tls = match aeris_tls::system_client_config_with_profile_and_shuffle(profile, shuffle) {
        Ok(config) => std::sync::Arc::new(config),
        Err(error) => {
            eprintln!("system TLS config unavailable: {error}");
            return ExitCode::from(1);
        }
    };
    let transport = match aeris_connect::default_transport() {
        Ok(t) => t,
        Err(error) => {
            eprintln!("transport unavailable: {error}");
            return ExitCode::from(1);
        }
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("async runtime unavailable");
            return ExitCode::from(1);
        }
    };
    // Node config drives the connect parameters (never hardcoded defaults):
    // the node's own `xhttp-opts` (mode/path) are passed through as-is.
    let xhttp_options = aeris_connect::xhttp_options_from_proxy(proxy_value);

    // Node dispatch by shape (fail-closed inside each path):
    // - XHTTP + REALITY → the REALITY record layer; the node's explicit
    //   `mode` decides the pipe topology (reference semantics: `auto` +
    //   REALITY resolves to stream-one, explicit `stream-up` uses the
    //   split GET/POST topology over two REALITY connections);
    // - XHTTP without REALITY → packet-up over TLS (Chromium h2 path);
    // - REALITY (TCP) → aeris-reality stack (torajs-tls record hook, D-33);
    // - plain → audited rustls path via aeris-tls.
    let outcome: Result<Result<(), aeris_connect::ConnectError>, _> =
        if spec.network == aeris_connect::NodeNetwork::XHttp && spec.reality.is_some() {
            runtime.block_on(async {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                let mode = aeris_xhttp::mode::effective_mode(&xhttp_options.mode, true, false)
                    .map_err(aeris_connect::ConnectError::XHttp);
                match mode {
                    Ok(aeris_xhttp::mode::Mode::StreamUp) => tokio::time::timeout(
                        std::time::Duration::from_secs(31),
                        aeris_connect::connect_xhttp_reality_stream_up(
                            &spec,
                            &xhttp_options,
                            b"",
                            deadline,
                        ),
                    )
                    .await
                    .map(|res| res.map(|_downlink| ())),
                    Ok(aeris_xhttp::mode::Mode::PacketUp) => tokio::time::timeout(
                        std::time::Duration::from_secs(31),
                        aeris_connect::connect_xhttp_reality_packet_up(
                            &spec,
                            &xhttp_options,
                            b"",
                            deadline,
                        ),
                    )
                    .await
                    .map(|res| res.map(|_downlink| ())),
                    Ok(_) => tokio::time::timeout(
                        std::time::Duration::from_secs(31),
                        aeris_connect::connect_xhttp_reality(&spec, &xhttp_options, b"", deadline),
                    )
                    .await
                    .map(|res| res.map(|_downlink| ())),
                    Err(err) => Ok(Err(err)),
                }
            })
        } else if spec.network == aeris_connect::NodeNetwork::XHttp {
            runtime.block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    aeris_connect::connect_xhttp(&spec, tls, &xhttp_options, b""),
                )
                .await
                .map(|res| res.map(|_downlink| ()))
            })
        } else if spec.reality.is_some() {
            runtime.block_on(async {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                tokio::time::timeout(
                    std::time::Duration::from_secs(31),
                    aeris_connect::connect_reality(&spec, b"", deadline),
                )
                .await
                .map(|res| res.map(|_downlink| ()))
            })
        } else {
            runtime.block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    aeris_connect::connect_node(&spec, &transport, tls),
                )
                .await
                .map(|res| res.map(|_session| ()))
            })
        };
    match outcome {
        Ok(Ok(())) => {
            let transport_label = match (spec.network, spec.reality.is_some()) {
                (aeris_connect::NodeNetwork::XHttp, true) => "VLESS-over-XHTTP+REALITY",
                (aeris_connect::NodeNetwork::XHttp, false) => "VLESS-over-XHTTP",
                (_, true) => "VLESS-over-REALITY",
                (_, false) => "VLESS-over-TCP",
            };
            println!("Connected to proxy '{proxy_str}' ({transport_label}).");
            ExitCode::SUCCESS
        }
        Ok(Err(error)) => {
            eprintln!("connect failed: {error}");
            ExitCode::from(1)
        }
        Err(_) => {
            eprintln!("connect timed out");
            ExitCode::from(1)
        }
    }
}

/// Reads the profile and optional user rules, runs the structural check, and
/// prints the report counters. Diagnostics never carry paths or content.
fn run_config_check(path: &Path, user_rules_path: Option<&Path>) -> ExitCode {
    let document = match ConfigDocument::read(path) {
        Ok(document) => document,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    let user_rules = match user_rules_path {
        Some(user_path) => match UserRules::read(user_path) {
            Ok(rules) => Some(rules),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    match document.check_with_user_rules(user_rules.as_ref()) {
        Ok(report) => {
            println!("Structural check passed; runtime compatibility NOT verified.");
            println!(
                "Unchecked top-level fields: {}",
                report.unchecked_top_level_fields
            );
            println!(
                "Unchecked rule matchers: {}",
                report.unchecked_rule_matchers
            );
            println!("Rules following MATCH: {}", report.rules_after_match);
            println!(
                "User rules following MATCH: {}",
                report.user_rules_after_match
            );
        }
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [arg] if arg == "help" || arg == "--help" || arg == "-h" => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [arg] if arg == "version" || arg == "--version" || arg == "-V" => {
            println!("Aeris Core {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [config, check, path] if config == "config" && (check == "check" || check == "test") => {
            run_config_check(Path::new(path), None)
        }
        [config, check, path, flag, user_path]
            if config == "config"
                && (check == "check" || check == "test")
                && flag == "--user-rules" =>
        {
            run_config_check(Path::new(path), Some(Path::new(user_path)))
        }
        [connect, path, proxy, flag, target] if connect == "connect" && flag == "--target" => {
            run_connect(Path::new(path), proxy.as_os_str(), target.as_os_str())
        }
        _ => {
            eprintln!("Unsupported command. Run aeris help.");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_accepts_host_port() {
        let t = parse_target("127.0.0.1:8443").expect("valid");
        assert_eq!(t.host, "127.0.0.1");
        assert_eq!(t.port, 8443);
        let t = parse_target("example.com:443").expect("domain");
        assert_eq!(t.host, "example.com");
        assert_eq!(t.port, 443);
    }

    #[test]
    fn parse_target_rejects_malformed() {
        assert!(parse_target("no-port").is_none());
        assert!(parse_target(":80").is_none()); // empty host
        assert!(parse_target("host:abc").is_none()); // non-numeric port
        assert!(parse_target("host:99999").is_none()); // out of u16 range
    }
}
