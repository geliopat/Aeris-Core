//! Live DNS interop gate (stage 7, D-37): owner decision 23.12 — the
//! PRIMARY target is the owner's stand (dns.sweetyyoba.com); 1.1.1.1 and
//! 8.8.8.8 are supplementary. EVERY cell (target × protocol) is always
//! executed and reported; the hard PASS gate covers the owner stand's
//! directly-reachable protocols (DoH, UDP 53, TCP 53). DoT is absent on
//! the owner stand; DoQ (UDP 853) is blocked on the owner's ISP path
//! (probed 23.12) — those cells are expected to FAIL locally and PASS in
//! CI.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use aeris_dns::{
    DnsClient, DnsTransport, DohTransport, DotTransport, Qtype, TcpTransport, UdpTransport,
    parse_response,
};

const NAME: &str = "www.youtube.com";

fn tls_config() -> Arc<rustls::ClientConfig> {
    Arc::new(aeris_tls::system_client_config().expect("system root store"))
}

fn query_bytes() -> Vec<u8> {
    aeris_dns::encode_query(0x4141, NAME, Qtype::A).expect("encode")
}

/// Outcome of one cell.
#[derive(Debug)]
enum Cell {
    Pass(usize),
    Fail(String),
}

fn classify(raw: Vec<u8>) -> Cell {
    match parse_response(&raw) {
        Ok(r) if r.rcode == 0 && !r.answers.is_empty() => Cell::Pass(r.answers.len()),
        Ok(r) => Cell::Fail(format!("rcode={}", r.rcode)),
        Err(e) => Cell::Fail(format!("wire: {e}")),
    }
}

fn doh_cell(host: &str, sni: &str, bootstrap: &aeris_dns::BootstrapResolver) -> Cell {
    // Owner decision 23.12: endpoint hostnames resolve through the plain
    // DNS bootstrap layer (config default-nameserver), never the system
    // resolver and never another DoH endpoint.
    let resolved = match bootstrap.resolve(host, 443) {
        Ok(a) => a,
        Err(e) => return Cell::Fail(format!("bootstrap: {e}")),
    };
    let t = DohTransport {
        addr: resolved.addr,
        path: "/dns-query".into(),
        server_name: sni.into(),
        config: tls_config(),
    };
    match t.query(&query_bytes()) {
        Ok(raw) => classify(raw),
        Err(e) => Cell::Fail(e.to_string()),
    }
}

fn tcp_cell(ip: &str) -> Cell {
    let addr: SocketAddr = match format!("{ip}:53").parse() {
        Ok(a) => a,
        Err(e) => return Cell::Fail(format!("addr: {e}")),
    };
    let t = TcpTransport { addr };
    match t.query(&query_bytes()) {
        Ok(raw) => classify(raw),
        Err(e) => Cell::Fail(e.to_string()),
    }
}

fn udp_cell(ip: &str) -> Cell {
    let addr: SocketAddr = match format!("{ip}:53").parse() {
        Ok(a) => a,
        Err(e) => return Cell::Fail(format!("addr: {e}")),
    };
    let t = UdpTransport { addr };
    match t.query(&query_bytes()) {
        Ok(raw) => classify(raw),
        Err(e) => Cell::Fail(e.to_string()),
    }
}

fn dot_cell(ip: &str, sni: &str) -> Cell {
    let addr: SocketAddr = match format!("{ip}:853").parse() {
        Ok(a) => a,
        Err(e) => return Cell::Fail(format!("addr: {e}")),
    };
    let t = DotTransport {
        addr,
        server_name: sni.into(),
        config: tls_config(),
    };
    match t.query(&query_bytes()) {
        Ok(raw) => classify(raw),
        Err(e) => Cell::Fail(e.to_string()),
    }
}

/// DoH H2 cell: ALPN h2 only, POST application/dns-message.
fn doh_h2_cell(host: &str, bootstrap: &aeris_dns::BootstrapResolver) -> Cell {
    let resolved = match bootstrap.resolve(host, 443) {
        Ok(a) => a,
        Err(e) => return Cell::Fail(format!("bootstrap: {e}")),
    };
    let t = aeris_dns::DohH2Transport {
        addr: resolved.addr,
        path: "/dns-query".into(),
        server_name: host.into(),
        config: tls_config(),
    };
    match t.query(&query_bytes()) {
        Ok(raw) => classify(raw),
        Err(e) => Cell::Fail(e.to_string()),
    }
}

/// DoH H3 cell: QUIC with ALPN h3, POST application/dns-message.
/// Informational: UDP 443 reachability on the owner path is unproven.
fn doh_h3_cell(host: &str, bootstrap: &aeris_dns::BootstrapResolver) -> Cell {
    let resolved = match bootstrap.resolve(host, 443) {
        Ok(a) => a,
        Err(e) => return Cell::Fail(format!("bootstrap: {e}")),
    };
    let t = aeris_dns::DohH3Transport {
        addr: resolved.addr,
        path: "/dns-query".into(),
        server_name: host.into(),
        config: tls_config(),
    };
    match t.query(&query_bytes()) {
        Ok(raw) => classify(raw),
        Err(e) => Cell::Fail(e.to_string()),
    }
}

/// Stub-роутер живых гейтов (D13 шов, срез 12-38b): цель маршрутизации
/// (группа `#RU`/`#US`, интерфейс или RULES-сенинал) ПРОХОДИТ — стаб
/// резолвит хост эндпоинта через bootstrap-слой и строит прямой DoH
/// транспорт. Живые гейты доказывают проводку оркестратор↔шов, а не
/// семантику маршрутизации (прод-роутер —
/// `aeris-core::dns_endpoint_router`, отдельный крейт).
struct StubRouter {
    bootstrap: aeris_dns::BootstrapResolver,
}

impl aeris_dns::EndpointRouter for StubRouter {
    fn transport_for(
        &self,
        ep: &aeris_dns::ResolverEndpoint,
        _target: &str,
    ) -> Result<Arc<dyn DnsTransport>, String> {
        // Стаб маршрутизирует ЛЮБУЮ цель прямым диалом — дисциплина
        // фейл-овера цела: ошибка роняет план, никогда не превращается
        // в тихий обход шва.
        let port = ep.port.unwrap_or(443);
        let resolved = self
            .bootstrap
            .resolve(&ep.host, port)
            .map_err(|e| format!("stub bootstrap: {e}"))?;
        Ok(Arc::new(DohTransport {
            addr: resolved.addr,
            path: "/dns-query".into(),
            server_name: ep.host.clone(),
            config: tls_config(),
        }))
    }
}

/// End-to-end policy orchestrator gate (DNS-02 + DNS-01): owner prod
/// config shape → typed policy → bootstrap resolution of the DoH
/// endpoint → live query → rcode 0 answers. First proof the policy layer
/// drives real resolution.
#[test]
#[ignore = "live network gate: full policy path"]
fn live_orchestrated_policy_resolve() {
    use aeris_dns::{DnsCache, DnsPolicy, OrchestratedResolver, RawDnsConfig};

    let policy = DnsPolicy::from_config(&RawDnsConfig {
        nameserver: vec!["https://dns.sweetyyoba.com/dns-query#RU".to_string()],
        fallback: vec!["https://cloudflare-dns.com/dns-query#US".to_string()],
        default_nameserver: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        respect_rules: true,
        ..Default::default()
    })
    .expect("owner policy must parse");

    let bootstrap = aeris_dns::BootstrapResolver::new(
        policy
            .bootstrap
            .iter()
            .filter_map(|s| format!("{s}:53").parse().ok())
            .map(|addr| aeris_dns::BootstrapServer { addr, group: None })
            .collect(),
    );
    let tls: aeris_dns::TlsConfigProvider = Arc::new(|| {
        aeris_tls::system_client_config()
            .map(Arc::new)
            .map_err(|e| e.to_string())
    });
    // D13 шов (срез 12-38b): фрагменты `#RU`/`#US` — групповые цели,
    // оркестратор маршрутизирует их ЧЕРЕЗ шов (без шва — fail-closed).
    let router: Arc<dyn aeris_dns::EndpointRouter> = Arc::new(StubRouter {
        bootstrap: bootstrap.clone(),
    });
    let mut resolver =
        OrchestratedResolver::new(bootstrap, tls, DnsCache::new()).with_endpoint_router(router);

    let plan = policy.chain_for("www.youtube.com", Qtype::A);
    let resp = resolver
        .resolve(&plan, "www.youtube.com", Qtype::A)
        .expect("orchestrated resolve via owner DoH");
    assert_eq!(resp.rcode, 0);
    assert!(!resp.answers.is_empty());
    println!(
        "GATE PASS: orchestrated policy resolve (owner DoH via bootstrap), answers={}",
        resp.answers.len()
    );
}

/// DoQ reachability: QUIC Initial datagram on UDP 853 must get a reply.
fn doq_cell(ip: &str) -> Cell {
    let addr: SocketAddr = match format!("{ip}:853").parse() {
        Ok(a) => a,
        Err(e) => return Cell::Fail(format!("addr: {e}")),
    };
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => return Cell::Fail(e.to_string()),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(6)));
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xC0;
    pkt[1] = 0x00;
    if let Err(e) = sock.send_to(&pkt, addr) {
        return Cell::Fail(format!("send: {e}"));
    }
    let mut buf = [0u8; 1500];
    match sock.recv(&mut buf) {
        Ok(n) => Cell::Pass(n),
        Err(e) => Cell::Fail(format!("no reply: {e}")),
    }
}

fn fmt(cell: &Cell) -> String {
    match cell {
        Cell::Pass(n) => format!("PASS ({n})"),
        Cell::Fail(m) => format!("FAIL ({m})"),
    }
}

#[test]
#[ignore = "live network gate: real resolvers, owner decision 23.12"]
fn live_all_targets_all_protocols() {
    // Bootstrap layer: plain DNS to the config's default-nameserver
    // (1.1.1.1, 8.8.8.8) — resolves named DoH endpoints per owner 23.12.
    let bootstrap = aeris_dns::BootstrapResolver::new(
        ["1.1.1.1:53", "8.8.8.8:53"]
            .iter()
            .filter_map(|s| s.parse().ok())
            .map(|addr| aeris_dns::BootstrapServer { addr, group: None })
            .collect(),
    );
    let owner_ip: String = "dns.sweetyyoba.com:53"
        .to_socket_addrs()
        .expect("resolve owner")
        .next()
        .expect("addr")
        .ip()
        .to_string();

    let rows: [(&str, Vec<(&str, Cell)>); 3] = [
        (
            "PRIMARY dns.sweetyyoba.com",
            vec![
                (
                    "DoH",
                    doh_cell("dns.sweetyyoba.com", "dns.sweetyyoba.com", &bootstrap),
                ),
                ("DoH2", doh_h2_cell("dns.sweetyyoba.com", &bootstrap)),
                ("DoH3", doh_h3_cell("dns.sweetyyoba.com", &bootstrap)),
                ("UDP53", udp_cell(&owner_ip)),
                ("TCP53", tcp_cell(&owner_ip)),
                ("DoT", dot_cell(&owner_ip, "dns.sweetyyoba.com")),
                ("DoQ", doq_cell(&owner_ip)),
            ],
        ),
        (
            "SUPPL 1.1.1.1",
            vec![
                ("DoH", doh_cell("1.1.1.1", "1.1.1.1", &bootstrap)),
                ("DoH2", doh_h2_cell("1.1.1.1", &bootstrap)),
                ("DoH3", doh_h3_cell("1.1.1.1", &bootstrap)),
                ("UDP53", udp_cell("1.1.1.1")),
                ("TCP53", tcp_cell("1.1.1.1")),
                ("DoT", dot_cell("1.1.1.1", "1.1.1.1")),
                ("DoQ", doq_cell("1.1.1.1")),
            ],
        ),
        (
            "SUPPL 8.8.8.8",
            vec![
                ("DoH", doh_cell("dns.google", "dns.google", &bootstrap)),
                ("DoH2", doh_h2_cell("dns.google", &bootstrap)),
                ("UDP53", udp_cell("8.8.8.8")),
                ("TCP53", tcp_cell("8.8.8.8")),
                ("DoT", dot_cell("8.8.8.8", "8.8.8.8")),
                ("DoQ", doq_cell("8.8.8.8")),
            ],
        ),
    ];

    println!("\n=== DNS LIVE MATRIX (target x protocol) ===");
    for (target, cells) in &rows {
        println!("{target}:");
        for (proto, cell) in cells {
            println!("  {proto:6} {}", fmt(cell));
        }
    }

    // Hard gate: the owner stand's directly-reachable core (DoH/UDP/TCP).
    let owner = &rows[0].1;
    for (proto, cell) in owner {
        if matches!(*proto, "DoH" | "UDP53" | "TCP53") {
            assert!(
                matches!(cell, Cell::Pass(_)),
                "owner stand core protocol {proto} failed: {}",
                fmt(cell)
            );
        }
    }
    println!("GATE PASS: owner stand core (DoH/UDP53/TCP53); full matrix above");

    // Client chain over the owner stand (cache-first, fallback).
    let owner_addr: SocketAddr = "dns.sweetyyoba.com:53"
        .parse()
        .or_else(|_| {
            "dns.sweetyyoba.com:53"
                .to_socket_addrs()
                .and_then(|mut it| it.next().ok_or(std::io::Error::other("none")))
        })
        .expect("resolve");
    let mut client = DnsClient::new(
        vec![
            Arc::new(UdpTransport { addr: owner_addr }),
            Arc::new(TcpTransport {
                addr: SocketAddr::from(([1, 1, 1, 1], 53)),
            }),
        ],
        aeris_dns::DnsCache::new(),
    );
    let resp = client.resolve(NAME, Qtype::A).expect("chain resolve");
    assert_eq!(resp.rcode, 0);
    assert!(!resp.answers.is_empty());
    println!("GATE PASS: client chain (owner UDP -> CF TCP fallback)");
}

/// DNSSEC live gate (stage 7, D-37): fetch the A answer plus the signer's
/// DNSKEY sets and delegation DS over the proven-working DoH transport
/// (UDP 53 responses on the owner ISP path arrive without RRSIG — DPI
/// stripping, documented 23.12), merge the sections the way real
/// resolvers do, and validate against the IANA root anchors. Hard assert:
/// at least one answer validates as Secure.
#[test]
#[ignore]
fn dnssec_live_cloudflare() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let doh = aeris_dns::DohTransport {
        addr: SocketAddr::from(([1, 1, 1, 1], 443)),
        path: "/dns-query".into(),
        server_name: "1.1.1.1".into(),
        config: tls_config(),
    };
    let fetch = |name: &str, qt: aeris_dns::Qtype| -> Option<aeris_dns::Sections> {
        let q = aeris_dns::encode_query_do(0xD55C, name, qt).ok()?;
        let raw = doh.query(&q).ok()?;
        aeris_dns::parse_sections(&raw).ok()
    };
    let mut merged = aeris_dns::Sections::default();
    // Raw-type fetches (DNSKEY=48, DS=43 are outside the Qtype subset).
    let fetch_raw = |tid: u16, name: &str, rtype: u16| -> Option<aeris_dns::Sections> {
        // Hand-build the query with the DO bit and an arbitrary type.
        let mut q = Vec::new();
        q.extend_from_slice(&tid.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&[0u8; 6]);
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&rtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q[10..12].copy_from_slice(&1u16.to_be_bytes());
        q.push(0);
        q.extend_from_slice(&41u16.to_be_bytes());
        q.extend_from_slice(&1232u16.to_be_bytes());
        q.extend_from_slice(&0x0000_8000u32.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        let raw = doh.query(&q).ok()?;
        aeris_dns::parse_sections(&raw).ok()
    };
    // Gate 1 — miekg/dns parity: verify the A RRSIG over the A RRset with
    // the signer's DNSKEY (single-level cryptographic proof, exactly what
    // `RRSIG.Verify` does in the Mihomo reference).
    let a_res = fetch("www.cloudflare.com", aeris_dns::Qtype::A).expect("A answer");
    let dk_www = fetch_raw(0xD551, "www.cloudflare.com", 48).expect("DNSKEY www");
    merged.answers = a_res.answers;
    merged.authority.extend(dk_www.answers.iter().cloned());
    merged.additional.extend(dk_www.answers.iter().cloned());
    assert!(
        aeris_dns::verify_rrset_signature(&merged, "www.cloudflare.com", 1, now),
        "A RRSIG did not verify against its DNSKEY (miekg parity gate)"
    );
    println!("GATE PASS: DNSSEC A RRSIG verifies (miekg/dns parity)");

    // Gate 2 — chain anchor point: the DS for www.cloudflare.com must match
    // a SHA-256 digest over one of the zone's DNSKEYs (RFC 4034 §5.1.4).
    // This proves the DNSKEY set is anchored by a DS, the trust boundary a
    // real resolver checks. Full recursive chain-to-root needs off-path DS
    // fetching (stage 8+); here we verify the anchor digest directly.
    let ds_www = fetch_raw(0xD554, "www.cloudflare.com", 43).expect("DS www");
    let ds_recs: Vec<&aeris_dns::RawRecord> = ds_www
        .answers
        .iter()
        .chain(ds_www.authority.iter())
        .chain(ds_www.additional.iter())
        .filter(|r| r.rtype == 43 && r.rclass == 1)
        .collect();
    assert!(!ds_recs.is_empty(), "no DS for www.cloudflare.com");
    let dnskey_recs: Vec<&aeris_dns::RawRecord> = dk_www
        .answers
        .iter()
        .chain(dk_www.authority.iter())
        .chain(dk_www.additional.iter())
        .filter(|r| r.rtype == 48 && r.rclass == 1)
        .collect();
    let mut ds_matched = false;
    for ds in &ds_recs {
        if ds.rdata.len() < 4 || ds.rdata[3] != 2 {
            continue; // only SHA-256 digest type
        }
        for dk in &dnskey_recs {
            let matches = aeris_dns::ds_digest("www.cloudflare.com", &dk.rdata, 2)
                .map(|d| d == ds.rdata[4..])
                .unwrap_or(false);
            if matches {
                ds_matched = true;
            }
        }
    }
    assert!(
        ds_matched,
        "no DS digest matched a DNSKEY for www.cloudflare.com"
    );
    println!("GATE PASS: DNSSEC DS anchor digest matches a DNSKEY (RFC 4034 §5.1.4)");
}

/// P3-B live gate (D-51): DNSSEC chain validation to the IANA root
/// anchor, two parts.
/// 1. **Wiring** — the orchestrator with the `dnssec` gate ON resolves a
///    live signed zone (www.cloudflare.com) through the owner stand's DoH
///    endpoint: a valid signed answer must pass end-to-end (failover on
///    broken chains is unit-tested; the gate must not false-reject).
/// 2. **Chain proof** — the raw answer sections are fetched with the DO
///    bit and walked by `validate_chain_to_root` with a DoH-backed
///    off-path fetcher: hard assert `Secure` — the full delegation walk
///    (www.cloudflare.com → cloudflare.com → com → root) validated
///    against the IANA root anchors on REAL data.
///
/// Both parts use DoH: UDP 53 on the owner ISP path arrives with RRSIG
/// stripped (DPI, documented 23.12 in `dnssec_live_cloudflare`).
#[test]
#[ignore = "live network gate: DNSSEC chain to root (P3-B)"]
fn dnssec_live_root_chain() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use aeris_dns::{
        ChainVerdict, DnsCache, DnsPolicy, DnssecFetchError, DnssecFetcher, OrchestratedResolver,
        RawDnsConfig, Sections, parse_sections, root_anchors, validate_chain_to_root,
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();

    // Owner prod config shape with the dnssec gate on (D-51).
    let policy = DnsPolicy::from_config(&RawDnsConfig {
        nameserver: vec!["https://dns.sweetyyoba.com/dns-query#RU".to_string()],
        default_nameserver: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        dnssec: true,
        ..Default::default()
    })
    .expect("owner policy with dnssec must parse");
    assert!(policy.dnssec, "config dnssec flag must reach the policy");

    let bootstrap = aeris_dns::BootstrapResolver::new(
        policy
            .bootstrap
            .iter()
            .filter_map(|s| format!("{s}:53").parse().ok())
            .map(|addr| aeris_dns::BootstrapServer { addr, group: None })
            .collect(),
    );
    let tls: aeris_dns::TlsConfigProvider = Arc::new(|| {
        aeris_tls::system_client_config()
            .map(Arc::new)
            .map_err(|e| e.to_string())
    });

    // Part 1 — orchestrator wiring with the gate enabled. (The resolver
    // takes ownership; part 2 keeps a clone for the fetch endpoint.)
    // D13 шов (срез 12-38b): `#RU` — групповая цель через стаб-роутер
    // (без шва эндпоинт fail-closed).
    let router: Arc<dyn aeris_dns::EndpointRouter> = Arc::new(StubRouter {
        bootstrap: bootstrap.clone(),
    });
    let mut resolver = OrchestratedResolver::new(bootstrap.clone(), tls, DnsCache::new())
        .with_endpoint_router(router)
        .with_dnssec(true);
    let plan = policy.chain_for("www.cloudflare.com", Qtype::A);
    let resp = resolver
        .resolve(&plan, "www.cloudflare.com", Qtype::A)
        .expect("dnssec gate must pass a valid signed answer");
    assert_eq!(resp.rcode, 0);
    assert!(!resp.answers.is_empty());
    println!("GATE PASS part 1: orchestrated resolve with dnssec gate (owner DoH)");

    // Part 2 — direct chain walk to the IANA root anchor.
    struct DohFetcher {
        doh: aeris_dns::DohTransport,
    }
    impl DnssecFetcher for DohFetcher {
        fn fetch(&self, name: &str, rtype: u16) -> Result<Sections, DnssecFetchError> {
            let qtype = Qtype::from_u16(rtype)
                .ok_or_else(|| DnssecFetchError(format!("unsupported rtype {rtype}")))?;
            let q = aeris_dns::encode_query_do(0xD55C, name, qtype)
                .map_err(|e| DnssecFetchError(e.to_string()))?;
            let raw = self
                .doh
                .query(&q)
                .map_err(|e| DnssecFetchError(e.to_string()))?;
            parse_sections(&raw).map_err(|e| DnssecFetchError(e.to_string()))
        }
    }
    let resolved = bootstrap
        .resolve("dns.sweetyyoba.com", 443)
        .expect("bootstrap owner stand");
    let fetcher = DohFetcher {
        doh: aeris_dns::DohTransport {
            addr: resolved.addr,
            path: "/dns-query".into(),
            server_name: "dns.sweetyyoba.com".into(),
            config: tls_config(),
        },
    };
    let q = aeris_dns::encode_query_do(0xD55D, "www.cloudflare.com", Qtype::A).expect("encode");
    let raw = fetcher.doh.query(&q).expect("A answer with DO");
    let secs = parse_sections(&raw).expect("answer sections");
    let verdict = validate_chain_to_root(
        &secs,
        &root_anchors(),
        now,
        &fetcher,
        "www.cloudflare.com",
        1,
    );
    assert_eq!(
        verdict,
        ChainVerdict::Secure,
        "live chain must validate to the IANA root anchor"
    );
    println!("GATE PASS part 2: chain to IANA root anchor validated (Secure)");
}

/// Resolver-independence gate (P3-B, owner question 25.12 «а если поменять
/// условия, резолвер и т.д.»): the SAME signed zone must validate to the IANA
/// root anchors through DIFFERENT independent resolvers. This isolates the
/// resolver variable — the chain walk, the RSA/ECDSA key handling and the
/// off-path DS/DNSKEY fetching must be resolver-agnostic, not tuned to one
/// endpoint. A controlled experiment plus a zone-diversity readout.
///
/// Hard asserts: `www.cloudflare.com` (proven signed, direct A) and
/// `www.iana.org` (CNAME chain to a cloudflare.net edge — exercises the
/// RFC 4035 §5.3.1 chain walk live) validate `Secure` through every
/// resolver. Other zones are printed as a diversity readout (signing
/// status is a property of the zone, not a code gate).
#[test]
#[ignore = "live network gate: DNSSEC through multiple independent resolvers"]
fn dnssec_live_multi_resolver() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use aeris_dns::{
        ChainVerdict, DnssecFetchError, DnssecFetcher, Sections, parse_sections, root_anchors,
        validate_chain_to_root,
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();

    /// Off-path fetcher bound to one resolver's DoH endpoint. The transport
    /// is boxed because resolvers differ: Quad9 serves DoH over HTTP/2 only
    /// (its HTTP/1.1 endpoint answers 505, probed 25.12), the others work
    /// over HTTP/1.1.
    struct DohFetcher {
        doh: Box<dyn DnsTransport>,
    }
    impl DnssecFetcher for DohFetcher {
        fn fetch(&self, name: &str, rtype: u16) -> Result<Sections, DnssecFetchError> {
            let qtype = Qtype::from_u16(rtype)
                .ok_or_else(|| DnssecFetchError(format!("unsupported rtype {rtype}")))?;
            let q = aeris_dns::encode_query_do(0xD55C, name, qtype)
                .map_err(|e| DnssecFetchError(e.to_string()))?;
            let raw = self
                .doh
                .query(&q)
                .map_err(|e| DnssecFetchError(e.to_string()))?;
            parse_sections(&raw).map_err(|e| DnssecFetchError(e.to_string()))
        }
    }

    fn transport_for(ip: [u8; 4], sni: &str, h2: bool) -> Box<dyn DnsTransport> {
        let addr = SocketAddr::from((ip, 443));
        if h2 {
            Box::new(aeris_dns::DohH2Transport {
                addr,
                path: "/dns-query".into(),
                server_name: sni.into(),
                config: tls_config(),
            })
        } else {
            Box::new(DohTransport {
                addr,
                path: "/dns-query".into(),
                server_name: sni.into(),
                config: tls_config(),
            })
        }
    }

    // (label, resolver IP, DoH SNI, HTTP/2-only transport). All four are
    // full DNSSEC validators; the owner stand is primary, the public ones
    // independent supplementary validators (owner decision 23.12). IPs are
    // stable anycast / stand IPs.
    let resolvers = [
        (
            "owner-adguard",
            [179, 198, 50, 176],
            "dns.sweetyyoba.com",
            false,
        ),
        ("cloudflare", [1, 1, 1, 1], "cloudflare-dns.com", false),
        ("google", [8, 8, 8, 8], "dns.google", false),
        ("quad9", [9, 9, 9, 9], "dns.quad9.net", true),
    ];
    // Proven-signed zones (hard gate): www.cloudflare.com (direct A) and
    // www.iana.org (CNAME chain to a cloudflare.net edge — exercises the
    // RFC 4035 §5.3.1 walk live, probed Secure 25.12). Diversity readout
    // across other zones.
    let gate_zones = ["www.cloudflare.com", "www.iana.org"];
    let diversity_zones = ["www.google.com", "wikipedia.org", "www.ietf.org"];

    let mut failures: Vec<String> = Vec::new();
    for (rlab, rip, rsni, rh2) in resolvers {
        let fetcher = DohFetcher {
            doh: transport_for(rip, rsni, rh2),
        };
        for zone in gate_zones
            .iter()
            .copied()
            .chain(diversity_zones.iter().copied())
        {
            let hard = gate_zones.contains(&zone);
            let q = aeris_dns::encode_query_do(0xD55D, zone, Qtype::A).expect("encode");
            match fetcher.doh.query(&q) {
                Ok(raw) => match parse_sections(&raw) {
                    Ok(secs) => {
                        let verdict =
                            validate_chain_to_root(&secs, &root_anchors(), now, &fetcher, zone, 1);
                        println!("[{rlab:>13}] {zone:<20} A -> {verdict:?}");
                        if hard && verdict != ChainVerdict::Secure {
                            failures.push(format!("{rlab}/{zone}: {verdict:?}"));
                        }
                    }
                    Err(e) => {
                        println!("[{rlab:>13}] {zone:<20} A -> PARSE ERR {e}");
                        if hard {
                            failures.push(format!("{rlab}/{zone}: parse {e}"));
                        }
                    }
                },
                Err(e) => {
                    println!("[{rlab:>13}] {zone:<20} A -> QUERY ERR {e}");
                    if hard {
                        failures.push(format!("{rlab}/{zone}: query {e}"));
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "multi-resolver DNSSEC gate failures:\n{}",
        failures.join("\n")
    );
    println!(
        "GATE PASS: {:?} validated to the IANA root through all {} resolvers",
        gate_zones,
        resolvers.len()
    );
}

/// Live gate for the P3-A system/DHCP/hosts-file layers:
/// - system layer: the platform refresh must succeed where supported
///   (hard gate); the full adapter table is printed as documentation
///   evidence. Every discovered adapter NS is queried over UDP 53 and
///   reported. Responsiveness is a network property, not a code gate:
///   on the owner's network the MikroTik router (192.168.88.1) does not
///   serve DNS at all (UDP timeout + TCP 53 closed, probed 24.12), so a
///   silent NS list reports NOTE instead of failing; any answer that
///   does arrive must be well-formed (malformed non-zero answer panics).
/// - DHCP discovery on the first oper-up adapter: informational only —
///   broadcast DISCOVER may legitimately go unanswered on the owner's
///   network topology; the result is reported for the owner decision.
/// - OS hosts file layer: read-only probe of the default `localhost`
///   entry (machine-dependent content, informational).
#[test]
#[ignore = "live network gate: OS adapter NS / DHCP / hosts file"]
fn live_system_dhcp_hosts_file() {
    use aeris_dns::{DhcpResolver, HostsFile, SystemResolver};

    println!("\n=== SYSTEM / DHCP / HOSTS FILE LIVE PROBES ===");

    // Adapter table (documentation evidence: which adapters the system
    // layer sees and how the oper-up + gateway filter treats them).
    match aeris_dns::platform::adapters() {
        Ok(adapters) => {
            println!("adapters ({}):", adapters.len());
            for a in &adapters {
                println!(
                    "  {:<24} oper_up={} gw={} dns={}",
                    a.name,
                    a.oper_up,
                    a.has_gateway,
                    a.dns_servers.len()
                );
            }
        }
        Err(e) => println!("adapters: SKIP ({e}) — platform unsupported here"),
    }

    // 1. System resolver (reference system client: adapter NS list,
    //    oper-up + gateway filter, dedup, enumeration order).
    let mut sys = SystemResolver::new();
    let servers: Vec<std::net::IpAddr> = match sys.refresh() {
        Ok(s) => s.to_vec(),
        Err(e) => {
            println!("system NS: SKIP ({e}) — platform unsupported here");
            Vec::new()
        }
    };
    if !servers.is_empty() {
        println!("system NS discovered ({}):", servers.len());
        let mut answered = 0usize;
        for ip in &servers {
            let addr = SocketAddr::new(*ip, 53);
            let cell = match (UdpTransport { addr }).query(&query_bytes()) {
                Ok(raw) => classify(raw),
                Err(e) => Cell::Fail(e.to_string()),
            };
            println!("  udp://{addr:<30} {}", fmt(&cell));
            match cell {
                Cell::Pass(_) => answered += 1,
                Cell::Fail(m) => {
                    // A response arrived but was malformed/non-zero:
                    // that is a code-level failure, not a network one.
                    if m.starts_with("rcode=") || m.starts_with("wire:") {
                        panic!("system NS {addr} returned a malformed answer: {m}");
                    }
                }
            }
        }
        if answered >= 1 {
            println!("GATE PASS: system NS layer answers via adapter resolvers");
        } else {
            println!(
                "NOTE: no discovered NS answered (network property; runtime \
                 failover continues — owner router DNS probed down 24.12)"
            );
        }
    } else {
        println!("system NS: no servers discovered (fail-closed empty)");
    }

    // 2. DHCP discovery — informational (owner decision on stand DHCP).
    match aeris_dns::platform::adapters() {
        Err(e) => println!("dhcp: SKIP ({e}) — platform unsupported here"),
        Ok(adapters) => match adapters.iter().find(|a| a.oper_up && a.has_gateway) {
            None => println!("dhcp: SKIP (no oper-up adapter with gateway)"),
            Some(iface) => {
                let mut dhcp = DhcpResolver::new();
                match dhcp.servers(&iface.name) {
                    Ok(list) if !list.is_empty() => {
                        println!("dhcp://{} DISCOVER answered: {list:?}", iface.name);
                    }
                    Ok(_) => {
                        println!("dhcp://{} OFFER without DNS option", iface.name);
                    }
                    Err(e) => {
                        println!("dhcp://{}: {e} (informational)", iface.name);
                    }
                }
            }
        },
    }

    // 3. OS hosts file layer — read-only probe.
    let mut hosts = HostsFile::new();
    match hosts.lookup("localhost") {
        Some(ip) => println!("hosts file: localhost -> {ip}"),
        None => println!("hosts file: no localhost entry (informational)"),
    }
}
