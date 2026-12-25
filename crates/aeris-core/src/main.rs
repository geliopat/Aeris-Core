use aeris_config::{ConfigDocument, UserRules};
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Aeris Core (development scaffold)\nUsage: aeris help\n       aeris version\n       aeris config <check|test> FILE [--user-rules FILE]\n       aeris connect FILE PROXY --target HOST:PORT\n       aeris resolve --doh URL --bootstrap IP[,IP] --name NAME [--qtype A|AAAA]\n       (connect: VLESS-over-TCP or VLESS-over-REALITY to a node;\n        resolve: diagnostic DoH query through the plain-DNS bootstrap layer)";

/// `aeris resolve` — diagnostic DoH query: bootstrap-resolves the DoH
/// endpoint host through plain DNS (config default-nameserver layer),
/// then queries it and prints answers. No config file involved; pure
/// stage-7 DNS slice proof from the real binary (D-37).
fn run_resolve(args: &[std::ffi::OsString]) -> ExitCode {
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

    // Bootstrap layer: plain DNS to the given nameservers.
    let servers: Vec<std::net::SocketAddr> = bootstrap_csv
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
            // J (D-54 б3): хранилище доверия Windows доступно на
            // поддерживаемых платформах; ветка оборонная.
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
        // L (D-54 б3): успех требует живого DoH-эндпоинта — гейт
        // tests/live_cli.rs (AERIS_LIVE_DOH_URL + AERIS_LIVE_BOOTSTRAP_IP).
        Ok(r) => r,
        Err(e) => {
            eprintln!("doh query failed: {e}");
            return ExitCode::from(1);
        }
    };
    let resp = match aeris_dns::parse_response(&raw) {
        // L (D-54 б3): успех требует живого DoH-эндпоинта (см. выше).
        Ok(r) => r,
        Err(e) => {
            // J (D-54 б3): офлайн недостижимо — требует DoH-сервера с
            // доверенным TLS-сертификатом, отдающего невалидное DNS-тело.
            eprintln!("response parse failed: {e}");
            return ExitCode::from(1);
        }
    };
    // L (D-54 б3): отчёт разбора достижим только против живого DoH —
    // гейт tests/live_cli.rs (обе формы: ответы при rcode=0 и отказ).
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

/// Human-readable transport label for the success report. Exhaustive over
/// the representable node networks; the reality+ws/http/grpc shapes are
/// rejected at parse time (aeris-connect), but the match stays total.
/// Extracted from the success arm so the label matrix is unit-testable
/// offline (D-54 б3); behaviour is unchanged.
fn transport_label(network: aeris_connect::NodeNetwork, has_reality: bool) -> &'static str {
    match (network, has_reality) {
        (aeris_connect::NodeNetwork::XHttp, true) => "VLESS-over-XHTTP+REALITY",
        (aeris_connect::NodeNetwork::XHttp, false) => "VLESS-over-XHTTP",
        (aeris_connect::NodeNetwork::Ws, _) => "VLESS-over-WebSocket",
        (aeris_connect::NodeNetwork::Http, _) => "VLESS-over-HTTP",
        (aeris_connect::NodeNetwork::Grpc, _) => "VLESS-over-GUN",
        (_, true) => "VLESS-over-REALITY",
        (_, false) => "VLESS-over-TCP",
    }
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
            // J (D-54 б3): оборонная — хранилище доверия доступно на
            // поддерживаемых платформах.
            eprintln!("system TLS config unavailable: {error}");
            return ExitCode::from(1);
        }
    };
    let transport = match aeris_connect::default_transport() {
        Ok(t) => t,
        Err(error) => {
            // J (D-54 б3): оборонная — конструирование дефолтного транспорта
            // не отклоняется на поддерживаемых платформах.
            eprintln!("transport unavailable: {error}");
            return ExitCode::from(1);
        }
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(_) => {
            // J (D-54 б3): оборонная — создание рантайма не отклоняется в тестах.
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
                    // J (D-54 б3): структурный гейт aeris-config отклоняет
                    // неизвестный mode до диспетча — ветка оборонная
                    // (тотальность матча effective_mode).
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
            // L (D-54 б3): успех достижим только против реального узла —
            // живые гейты tests/live_cli.rs (окружение AERIS_LIVE_*).
            println!(
                "Connected to proxy '{proxy_str}' ({}).",
                transport_label(spec.network, spec.reality.is_some())
            );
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
        [first, rest @ ..] if first.as_os_str() == "resolve" => run_resolve(rest),
        _ => {
            eprintln!("Unsupported command. Run aeris help.");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    // -- OsString helpers -------------------------------------------------

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    /// An OsStr that is NOT valid UTF-8 (lone surrogate on Windows, 0xFF
    /// byte on Unix) — exercises the `to_str() == None` fail-closed guards.
    #[cfg(windows)]
    fn non_utf8() -> OsString {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xD800])
    }

    #[cfg(not(windows))]
    fn non_utf8() -> OsString {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xFF])
    }

    // -- temp dir for generated configs ------------------------------------

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Unique-per-test temp directory, removed on drop (D-37: no dump files
    /// left behind; configs live only for the test duration).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "aeris-core-cli-{}-{tag}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("temp dir created");
            Self(path)
        }

        fn write(&self, name: &str, content: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, content).expect("config written");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn basic_fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../aeris-config/tests/fixtures/basic.yaml")
    }

    // -- config builders ----------------------------------------------------

    /// Synthetic canonical UUID from the committed aeris-config fixtures
    /// (never stand credentials — D-35: secrets stay out of the repo).
    const FIXTURE_UUID: &str = "00000000-0000-4000-8000-000000000000";

    /// Minimal structural config (mirrors the basic.yaml shape) carrying one
    /// vless node; `extra` lines are inserted verbatim into the proxy entry.
    fn node_config(server: &str, port: u16, extra: &[&str]) -> String {
        let mut yaml = format!(
            "mode: rule\n\
             proxies:\n\
             \x20 - name: node\n\
             \x20   type: vless\n\
             \x20   server: {server}\n\
             \x20   port: {port}\n\
             \x20   uuid: \"{FIXTURE_UUID}\"\n\
             \x20   tls: true\n"
        );
        for line in extra {
            yaml.push_str(line);
            yaml.push('\n');
        }
        yaml.push_str(
            "proxy-groups:\n\
             \x20 - name: Example\n\
             \x20   type: select\n\
             \x20   proxies: [node, DIRECT]\n\
             rules:\n\
             \x20 - MATCH,Example\n",
        );
        yaml
    }

    const NETWORK_XHTTP: &str = "    network: xhttp";

    /// Synthetic 32-byte REALITY public key + short id (same vector family
    /// as the committed aeris-config protocol fixture).
    const REALITY_OPTS: [&str; 3] = [
        "    reality-opts:",
        "      public-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "      short-id: 6ba85179f3a2b4c5",
    ];

    const XHTTP_MODE_STREAM_UP: [&str; 2] = ["    xhttp-opts:", "      mode: stream-up"];
    const XHTTP_MODE_PACKET_UP: [&str; 2] = ["    xhttp-opts:", "      mode: packet-up"];

    // -- network harnesses ---------------------------------------------------

    /// Craft a minimal DNS response (echoed id/question, one A answer with a
    /// compression pointer to the question name) — same pattern as the
    /// aeris-dns bootstrap tests.
    fn craft_answer(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut resp = vec![0u8; 12];
        resp[0..2].copy_from_slice(&query[0..2]); // echo id
        resp[2] = 0x81; // QR | RD
        resp[3] = 0x80; // RA | RCODE=0 (NOERROR)
        resp[4..6].copy_from_slice(&[0x00, 0x01]); // QDCOUNT
        // Question section end: scan labels to the root label.
        let mut pos = 12usize;
        while query[pos] != 0 {
            pos += 1 + query[pos] as usize;
        }
        pos += 1;
        resp.extend_from_slice(&query[12..pos + 4]); // question + QTYPE/QCLASS
        resp[6..8].copy_from_slice(&[0x00, 0x01]); // ANCOUNT
        resp[10..12].copy_from_slice(&[0x00, 0x00]); // ARCOUNT
        resp.extend_from_slice(&[0xC0, 0x0C]); // name ptr -> offset 12
        resp.extend_from_slice(&[0x00, 0x01]); // TYPE A
        resp.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&ip);
        resp
    }

    /// One-shot UDP DNS responder answering with a fixed A record.
    fn spawn_mock_dns(ip: [u8; 4]) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("mock dns bind");
        let addr = sock.local_addr().expect("mock dns addr");
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                let resp = craft_answer(&buf[..n], ip);
                let _ = sock.send_to(&resp, peer);
            }
            // J (D-54 б3): the recv-failure edge never fires for a local
            // test socket (harness defensive).
        });
        addr
    }

    /// A TCP listener that accepts connections and never responds: the TLS
    /// ClientHello waits forever for a ServerHello that never comes, so the
    /// outer connect timeout is the only exit (deterministic, offline).
    fn spawn_silent_listener() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").expect("silent bind");
        let addr = listener.local_addr().expect("silent addr");
        std::thread::spawn(move || {
            // Keep accepted sockets alive; never write to them.
            let mut held: Vec<TcpStream> = Vec::new();
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => held.push(s),
                    // J (D-54 б3): accept failure never fires while the
                    // listener lives (harness defensive).
                    Err(_) => break,
                }
            }
        });
        addr
    }

    // -- parse_target --------------------------------------------------------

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
        assert!(parse_target("host:").is_none()); // empty port
    }

    #[test]
    fn parse_target_splits_on_the_last_colon() {
        // rsplit_once semantics: "a:b:443" keeps "a:b" as the host (documented
        // quirk — IPv6 literals must use the bracketed form to stay sane).
        let t = parse_target("a:b:443").expect("rsplit semantics");
        assert_eq!(t.host, "a:b");
        assert_eq!(t.port, 443);
        // Port 0 parses; semantic validation belongs to the connect layer.
        let t = parse_target("example.com:0").expect("zero port parses");
        assert_eq!(t.port, 0);
    }

    // -- transport_label ------------------------------------------------------

    #[test]
    fn transport_label_matrix_is_total() {
        use aeris_connect::NodeNetwork as N;
        assert_eq!(transport_label(N::XHttp, true), "VLESS-over-XHTTP+REALITY");
        assert_eq!(transport_label(N::XHttp, false), "VLESS-over-XHTTP");
        assert_eq!(transport_label(N::Ws, true), "VLESS-over-WebSocket");
        assert_eq!(transport_label(N::Ws, false), "VLESS-over-WebSocket");
        assert_eq!(transport_label(N::Http, false), "VLESS-over-HTTP");
        assert_eq!(transport_label(N::Grpc, false), "VLESS-over-GUN");
        assert_eq!(transport_label(N::Tcp, true), "VLESS-over-REALITY");
        assert_eq!(transport_label(N::Tcp, false), "VLESS-over-TCP");
        // H2/Mkcp carriers fall through to the catch-all arms (reality over
        // them is rejected at parse time, but the match stays total).
        assert_eq!(transport_label(N::H2, false), "VLESS-over-TCP");
        assert_eq!(transport_label(N::Mkcp, false), "VLESS-over-TCP");
    }

    // -- run_resolve: argument parsing ----------------------------------------

    #[test]
    fn resolve_without_flags_reports_usage() {
        assert_eq!(run_resolve(&[]), ExitCode::from(2));
    }

    #[test]
    fn resolve_flags_require_values() {
        assert_eq!(run_resolve(&[os("--doh")]), ExitCode::from(2));
        assert_eq!(run_resolve(&[os("--bootstrap")]), ExitCode::from(2));
        assert_eq!(run_resolve(&[os("--name")]), ExitCode::from(2));
        assert_eq!(run_resolve(&[os("--qtype")]), ExitCode::from(2));
    }

    #[test]
    fn resolve_rejects_unknown_and_non_utf8_flags() {
        // unknown flag
        assert_eq!(run_resolve(&[os("--bogus")]), ExitCode::from(2));
        // flag that is not valid UTF-8 -> treated as an unknown flag
        let bad = non_utf8();
        assert_eq!(run_resolve(std::slice::from_ref(&bad)), ExitCode::from(2));
        // --doh with a non-UTF-8 value -> "requires a value"
        assert_eq!(run_resolve(&[os("--doh"), bad]), ExitCode::from(2));
    }

    #[test]
    fn resolve_qtype_values_are_validated() {
        // "XYZ" is rejected outright...
        assert_eq!(run_resolve(&[os("--qtype"), os("XYZ")]), ExitCode::from(2));
        // ...while the accepted values pass the flag stage and then fail the
        // required-triple check (no network touched).
        assert_eq!(run_resolve(&[os("--qtype"), os("A")]), ExitCode::from(2));
        assert_eq!(run_resolve(&[os("--qtype"), os("AAAA")]), ExitCode::from(2));
    }

    // -- run_resolve: bootstrap parsing and failure paths ----------------------

    #[test]
    fn resolve_rejects_bootstrap_without_servers() {
        let args = [
            os("--doh"),
            os("https://doh.example/"),
            os("--bootstrap"),
            os(", ,"),
            os("--name"),
            os("example.com"),
        ];
        assert_eq!(run_resolve(&args), ExitCode::from(1));
    }

    #[test]
    fn resolve_bootstrap_accepts_bare_ip_and_reports_no_answer() {
        let args = [
            os("--doh"),
            os("https://doh.example/dns-query"),
            // Mixed forms: host:port, bare IP (port 53 implied), an empty
            // entry and a garbage entry (both filtered out).
            os("--bootstrap"),
            os("127.0.0.1:53,127.0.0.1, ,bogus"),
            os("--name"),
            os("example.com"),
        ];
        // Nothing listens on 127.0.0.1:53 on the dev host, and ".example" is
        // RFC 2606 reserved (always NXDOMAIN for compliant servers): the
        // chain ends in a typed NoAnswer, exit 1.
        assert_eq!(run_resolve(&args), ExitCode::from(1));
    }

    #[test]
    fn resolve_reports_query_encode_failure() {
        // The mock bootstrap resolves doh.example to 127.0.0.1, so the flow
        // reaches the final query encode; an over-long label fails there
        // (fail-closed, exit 2) before any DoH connection is attempted.
        let addr = spawn_mock_dns([127, 0, 0, 1]);
        let long_label = format!("{}.test", "a".repeat(64));
        let args = [
            os("--doh"),
            os("https://doh.example/dns-query"),
            os("--bootstrap"),
            os(&format!("127.0.0.1:{}", addr.port())),
            os("--name"),
            os(&long_label),
        ];
        assert_eq!(run_resolve(&args), ExitCode::from(2));
    }

    #[test]
    fn resolve_reports_doh_query_failure() {
        // Same mock bootstrap, but the name encodes cleanly; the DoH query
        // then targets 127.0.0.1:443, where nothing listens on the dev host
        // (verified invariant) — connection refused, typed failure, exit 1.
        let addr = spawn_mock_dns([127, 0, 0, 1]);
        let args = [
            os("--doh"),
            os("https://doh.example/dns-query"),
            os("--bootstrap"),
            os(&format!("127.0.0.1:{}", addr.port())),
            os("--name"),
            os("example.com"),
        ];
        assert_eq!(run_resolve(&args), ExitCode::from(1));
    }

    // -- run_connect: argument and config gates --------------------------------

    #[test]
    fn connect_rejects_non_utf8_arguments() {
        let fixture = basic_fixture();
        let bad = non_utf8();
        // --target must be valid UTF-8 HOST:PORT
        assert_eq!(
            run_connect(&fixture, os("Example").as_os_str(), bad.as_os_str()),
            ExitCode::from(2)
        );
        // proxy name must be valid UTF-8
        assert_eq!(
            run_connect(&fixture, bad.as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(2)
        );
    }

    #[test]
    fn connect_rejects_malformed_target() {
        let fixture = basic_fixture();
        assert_eq!(
            run_connect(
                &fixture,
                os("Example").as_os_str(),
                os("no-colon-here").as_os_str()
            ),
            ExitCode::from(2)
        );
    }

    #[test]
    fn connect_reports_unreadable_config() {
        let missing = std::env::temp_dir().join("aeris-core-does-not-exist-123.yaml");
        assert_eq!(
            run_connect(
                &missing,
                os("p").as_os_str(),
                os("127.0.0.1:80").as_os_str()
            ),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_rejects_structurally_invalid_config() {
        // xhttp-opts as a scalar is a shape violation: the structural gate
        // (document.check) fails before any connect attempt.
        let dir = TempDir::new("badcheck");
        let yaml = format!(
            "mode: rule\n\
             proxies:\n\
             \x20 - name: node\n\
             \x20   type: vless\n\
             \x20   server: proxy.example\n\
             \x20   port: 443\n\
             \x20   uuid: \"{FIXTURE_UUID}\"\n\
             \x20   tls: true\n\
             \x20   network: xhttp\n\
             \x20   xhttp-opts: tcp\n\
             proxy-groups:\n\
             \x20 - name: Example\n\
             \x20   type: select\n\
             \x20   proxies: [node, DIRECT]\n\
             rules:\n\
             \x20 - MATCH,Example\n"
        );
        let cfg = dir.write("bad.yaml", &yaml);
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_reports_config_without_proxies() {
        // An empty proxies list passes the structural check but leaves the
        // connect command nothing to work with.
        let dir = TempDir::new("noproxy");
        let yaml = "mode: rule\n\
                    proxies: []\n\
                    proxy-groups:\n\
                    \x20 - name: Example\n\
                    \x20   type: select\n\
                    \x20   proxies: [DIRECT]\n\
                    rules:\n\
                    \x20 - MATCH,Example\n";
        let cfg = dir.write("empty.yaml", yaml);
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_reports_unknown_proxy_name() {
        let fixture = basic_fixture();
        assert_eq!(
            run_connect(
                &fixture,
                os("ghost").as_os_str(),
                os("127.0.0.1:80").as_os_str()
            ),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_rejects_proxy_the_connect_slice_cannot_serve() {
        // basic.yaml's Example proxy carries no `tls` field: the structural
        // check passes, but the connect slice fails closed (MissingField).
        let fixture = basic_fixture();
        assert_eq!(
            run_connect(
                &fixture,
                os("Example").as_os_str(),
                os("127.0.0.1:80").as_os_str()
            ),
            ExitCode::from(1)
        );
    }

    // -- run_connect: dispatch arms (offline, refused connections) ---------------
    //
    // All node configs point at 127.0.0.1:1 (nothing listens), so every
    // dispatch arm reaches its connect future, fails fast with a typed
    // error, and reports exit 1 without leaking secrets.

    #[test]
    fn connect_dispatches_plain_tcp_node() {
        let dir = TempDir::new("tcp");
        let cfg = dir.write("node.yaml", &node_config("127.0.0.1", 1, &[]));
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_dispatches_reality_tcp_node() {
        let dir = TempDir::new("reality");
        let cfg = dir.write("reality.yaml", &node_config("127.0.0.1", 1, &REALITY_OPTS));
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_dispatches_plain_xhttp_node() {
        let dir = TempDir::new("xhttp");
        let cfg = dir.write("xhttp.yaml", &node_config("127.0.0.1", 1, &[NETWORK_XHTTP]));
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_dispatches_xhttp_reality_auto_stream_one() {
        // No explicit mode: effective_mode("", true, false) resolves to
        // stream-one (reference semantics for a REALITY node).
        let dir = TempDir::new("xr-auto");
        let extra = [
            NETWORK_XHTTP,
            REALITY_OPTS[0],
            REALITY_OPTS[1],
            REALITY_OPTS[2],
        ];
        let cfg = dir.write("xr.yaml", &node_config("127.0.0.1", 1, &extra));
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_dispatches_xhttp_reality_stream_up() {
        let dir = TempDir::new("xr-up");
        let mut extra = vec![NETWORK_XHTTP];
        extra.extend_from_slice(&REALITY_OPTS);
        extra.extend_from_slice(&XHTTP_MODE_STREAM_UP);
        let cfg = dir.write("xr-up.yaml", &node_config("127.0.0.1", 1, &extra));
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_dispatches_xhttp_reality_packet_up() {
        let dir = TempDir::new("xr-packet");
        let mut extra = vec![NETWORK_XHTTP];
        extra.extend_from_slice(&REALITY_OPTS);
        extra.extend_from_slice(&XHTTP_MODE_PACKET_UP);
        let cfg = dir.write("xr-packet.yaml", &node_config("127.0.0.1", 1, &extra));
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    #[test]
    fn connect_times_out_against_silent_peer() {
        // The peer accepts TCP and never answers the TLS ClientHello, so the
        // outer tokio timeout is the only exit. This test takes ~30s by
        // design (the production timeout value); it is the sole offline
        // route to the timeout report arm.
        let dir = TempDir::new("timeout");
        let addr = spawn_silent_listener();
        let cfg = dir.write(
            "silent.yaml",
            &node_config("127.0.0.1", addr.port(), &["    servername: example.test"]),
        );
        assert_eq!(
            run_connect(&cfg, os("node").as_os_str(), os("127.0.0.1:80").as_os_str()),
            ExitCode::from(1)
        );
    }

    // -- run_config_check --------------------------------------------------------

    #[test]
    fn config_check_reports_structural_failure() {
        // Same shape violation as the connect test: the structural gate
        // rejects the document before any report is printed.
        let dir = TempDir::new("cfgcheck");
        let yaml = format!(
            "mode: rule\n\
             proxies:\n\
             \x20 - name: node\n\
             \x20   type: vless\n\
             \x20   server: proxy.example\n\
             \x20   port: 443\n\
             \x20   uuid: \"{FIXTURE_UUID}\"\n\
             \x20   tls: true\n\
             \x20   network: xhttp\n\
             \x20   xhttp-opts: tcp\n\
             proxy-groups:\n\
             \x20 - name: Example\n\
             \x20   type: select\n\
             \x20   proxies: [node, DIRECT]\n\
             rules:\n\
             \x20 - MATCH,Example\n"
        );
        let cfg = dir.write("bad.yaml", &yaml);
        assert_eq!(run_config_check(&cfg, None), ExitCode::from(1));
    }

    #[test]
    fn config_check_accepts_a_valid_document() {
        // The success report path (counters printed, exit 0) over the
        // committed basic.yaml fixture.
        assert_eq!(run_config_check(&basic_fixture(), None), ExitCode::SUCCESS);
    }
}
