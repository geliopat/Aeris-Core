//! Local diagnostic commands of the core surface (stage 12, slice
//! 12-2b, D-60 decision 4): `config check`, `connect`, `resolve` —
//! moved here from the `aeris-core.exe` scaffold main WITHOUT
//! behaviour change so that BOTH binaries delegate to one copy
//! (AGENTS §3: no duplicated code). The product CLI `aeris` is the
//! single user entry point; the scaffold keeps its command surface
//! until the service slice (12-3) redefines its role.
//!
//! Command-layer precedent: [`crate::tun_command`] / [`crate::tun_wg_command`]
//! own their usage diagnostics (exit 2) and runtime refusals (exit 1);
//! the functions here follow the same discipline (the exit codes are
//! part of the documented CLI contract: 0 success, 1 runtime, 2 usage).
//!
//! Diagnostics never carry secrets, subscription URLs or keys: the
//! config errors of `aeris-config` omit values by construction, and
//! `connect` reports the proxy name and the transport label only.

use aeris_config::{ConfigDocument, UserRules};
use std::path::Path;
use std::process::ExitCode;

/// `aeris resolve` — diagnostic DoH query: bootstrap-resolves the DoH
/// endpoint host through plain DNS (config default-nameserver layer),
/// then queries it and prints answers. No config file involved; pure
/// stage-7 DNS slice proof from the real binary (D-37).
pub fn run_resolve(args: &[std::ffi::OsString]) -> ExitCode {
    let mut doh: Option<String> = None;
    let mut bootstrap: Option<String> = None;
    let mut name: Option<String> = None;
    let mut qtype = aeris_dns::Qtype::A;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].to_str().unwrap_or("");
        let value = args.get(i + 1).and_then(|v| v.to_str());
        match flag {
            "--doh" => match value {
                Some(v) => {
                    doh = Some(v.to_owned());
                    i += 2;
                }
                None => {
                    eprintln!("--doh requires a value");
                    return ExitCode::from(2);
                }
            },
            "--bootstrap" => match value {
                Some(v) => {
                    bootstrap = Some(v.to_owned());
                    i += 2;
                }
                None => {
                    eprintln!("--bootstrap requires a value");
                    return ExitCode::from(2);
                }
            },
            "--name" => match value {
                Some(v) => {
                    name = Some(v.to_owned());
                    i += 2;
                }
                None => {
                    eprintln!("--name requires a value");
                    return ExitCode::from(2);
                }
            },
            "--qtype" => match value {
                Some("AAAA") => {
                    qtype = aeris_dns::Qtype::Aaaa;
                    i += 2;
                }
                Some("A") => {
                    qtype = aeris_dns::Qtype::A;
                    i += 2;
                }
                Some(other) => {
                    eprintln!("--qtype must be A or AAAA, got '{other}'");
                    return ExitCode::from(2);
                }
                None => {
                    eprintln!("--qtype requires a value");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(doh_url), Some(bootstrap_csv), Some(name)) = (doh, bootstrap, name) else {
        eprintln!("resolve requires --doh, --bootstrap and --name");
        return ExitCode::from(2);
    };

    // Bootstrap layer: plain DNS to the given nameservers (диагностический
    // зонд — голые адреса; синтаксис маршрута (#GROUP) — территория
    // конфига, не CLI-пробы).
    let servers: Vec<aeris_dns::BootstrapServer> = bootstrap_csv
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            if s.parse::<std::net::SocketAddr>().is_ok() {
                s.parse().ok()
            } else {
                format!("{s}:53").parse().ok()
            }
        })
        .map(|addr| aeris_dns::BootstrapServer { addr, group: None })
        .collect();
    if servers.is_empty() {
        eprintln!("--bootstrap produced no valid servers");
        return ExitCode::from(1);
    }
    let bootstrap_resolver = aeris_dns::BootstrapResolver::new(servers);

    // DoH endpoint host → address via bootstrap (never system resolver).
    let host = doh_url
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("");
    let resolved = match bootstrap_resolver.resolve(host, 443) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("bootstrap failed: {e}");
            return ExitCode::from(1);
        }
    };
    let tls = match aeris_tls::system_client_config() {
        Ok(c) => std::sync::Arc::new(c),
        Err(e) => {
            eprintln!("system trust store failed: {e}");
            return ExitCode::from(1);
        }
    };
    let transport = aeris_dns::DohTransport {
        addr: resolved.addr,
        path: "/dns-query".to_owned(),
        server_name: host.to_owned(),
        config: tls,
    };
    let wire = match aeris_dns::encode_query(0x4152, &name, qtype) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("query encode failed: {e}");
            return ExitCode::from(2);
        }
    };
    let raw = match aeris_dns::DnsTransport::query(&transport, &wire) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("doh query failed: {e}");
            return ExitCode::from(1);
        }
    };
    let resp = match aeris_dns::parse_response(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("response parse failed: {e}");
            return ExitCode::from(1);
        }
    };
    println!("name={name} qtype={qtype:?} rcode={}", resp.rcode);
    for rec in &resp.answers {
        println!("  {} ttl={} {:?}", rec.name, rec.ttl, rec.data);
    }
    if resp.rcode == 0 && !resp.answers.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Parse `HOST:PORT` into an [`aeris_connect::TargetSpec`].
pub fn parse_target(spec: &str) -> Option<aeris_connect::TargetSpec> {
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
pub fn run_connect(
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
    // 5б (паритет-фоллоу-аут, решения владельца 01.01 узлы 5/6):
    // XMUX-пул ноды для ПЛОсой ветки — зонд консумирует пул того же
    // типа, что рабочий путь (пер-процессный экземпляр реестра того
    // же типа: один процесс = одна генерация; зонд — единственный
    // консюмер, проводка унифицирует путь консумирования).
    // Ветки XHTTP/REALITY пул не консумируют (None — форма прежняя).
    // Гейт `xhttp_reuse` — внутри `xhttp_pool_for_node` (инвариант
    // разбора). Отказ сборки — честный отказ зонда (exit 1; сборка
    // — ДО диспетча: ECH-резолв может диалиться).
    let node_pool = if spec.network == aeris_connect::NodeNetwork::XHttp || spec.reality.is_some() {
        None
    } else {
        let pools = std::sync::Arc::new(crate::node_pools::NodePoolRegistry::new());
        match runtime.block_on(pools.get_or_build(proxy_str, || async {
            aeris_connect::xhttp_pool_for_node(&spec, &tls).await
        })) {
            Ok(pool) => pool,
            Err(error) => {
                eprintln!("xhttp pool build failed: {error}");
                return ExitCode::from(1);
            }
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
                    // M-15б-2б: диагностический зонд — системный путь (шов не ставится).
                    // 5б: XMUX-пул ноды протакивается параметром (гейт
                    // `xhttp_reuse` — внутри `xhttp_pool_for_node`;
                    // решения владельца узлы 5/6 — зонд консумирует
                    // бюджет переиспользования рабочего пула).
                    aeris_connect::connect_node(&spec, &transport, tls, None, node_pool),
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
                // P2 срезы H/I: reality+ws/http/grpc отклоняется на разборе,
                // но матч исчерпывающий.
                (aeris_connect::NodeNetwork::Ws, _) => "VLESS-over-WebSocket",
                (aeris_connect::NodeNetwork::Http, _) => "VLESS-over-HTTP",
                (aeris_connect::NodeNetwork::Grpc, _) => "VLESS-over-GUN",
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
pub fn run_config_check(path: &Path, user_rules_path: Option<&Path>) -> ExitCode {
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
