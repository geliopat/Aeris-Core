//! Bootstrap DNS resolver (DNS-01/02): resolves named DoH/DoT endpoint
//! hostnames through PLAIN DNS (UDP/TCP 53 to `default-nameserver` IPs
//! from the config), per the three-layer model — the bootstrap layer must
//! never depend on the encrypted resolvers it resolves (no cycle), and
//! must not use the system resolver (policy: explicit config only).

use std::net::SocketAddr;
use std::sync::Arc;

use crate::transports::{DnsTransport, TcpTransport, UdpTransport};
use crate::wire::{Qtype, parse_response};

/// Bootstrap resolution outcome.
#[derive(Clone, Debug)]
pub struct BootstrapAddress {
    /// Resolved socket address of the endpoint.
    pub addr: SocketAddr,
    /// Which transport produced the answer (diagnostics).
    pub via: String,
}

/// Plain-DNS bootstrap resolver over an ordered chain of UDP/TCP 53
/// servers (config `default-nameserver`). Fail-closed: no answer from
/// any server is an error; the caller never falls back to the system
/// resolver (D-36: explicit config only). Clone lets the DNSSEC
/// off-path fetcher own an independent chain (the underlying transports
/// are `Arc`-shared).
#[derive(Clone)]
pub struct BootstrapResolver {
    servers: Vec<Arc<dyn DnsTransport>>,
}

impl BootstrapResolver {
    /// Build from plain DNS server addresses (UDP/TCP pairs).
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        let mut chain: Vec<Arc<dyn DnsTransport>> = Vec::new();
        for addr in servers {
            chain.push(Arc::new(UdpTransport { addr }));
            chain.push(Arc::new(TcpTransport { addr }));
        }
        Self { servers: chain }
    }

    /// Resolve `host` to a socket address on `port` via plain DNS.
    pub fn resolve(&self, host: &str, port: u16) -> Result<BootstrapAddress, BootstrapError> {
        // IP literal: no resolution needed.
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(BootstrapAddress {
                addr: SocketAddr::new(ip, port),
                via: "literal".into(),
            });
        }
        let query = crate::wire::encode_query(0x3344, host, Qtype::A)
            .map_err(|e| BootstrapError::Wire(e.to_string()))?;
        let mut last = String::new();
        for server in &self.servers {
            match server.query(&query) {
                Ok(raw) => {
                    if let Ok(resp) = parse_response(&raw)
                        && resp.rcode == 0
                        && let Some(ip) = crate::wire::first_a(&resp)
                    {
                        return Ok(BootstrapAddress {
                            addr: SocketAddr::new(ip.into(), port),
                            via: server.describe(),
                        });
                    }
                    // NODATA/refused: try the next server.
                }
                Err(e) => last = e.to_string(),
            }
        }
        // Last resort per config-only policy: none. System resolver is
        // deliberately NOT used (D-36).
        Err(BootstrapError::NoAnswer(last))
    }
}

/// Bootstrap failures (typed, no secrets).
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    /// Wire-level defect in the bootstrap exchange.
    #[error("bootstrap wire: {0}")]
    Wire(String),
    /// No bootstrap server answered with an A record.
    #[error("bootstrap: no answer from any configured nameserver ({0})")]
    NoAnswer(String),
}

/// Convenience: resolve a `host:port` string via the bootstrap chain.
pub fn resolve_endpoint(
    resolver: &BootstrapResolver,
    endpoint: &str,
    default_port: u16,
) -> Result<BootstrapAddress, BootstrapError> {
    let (host, port) = match endpoint.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .map_err(|e| BootstrapError::Wire(e.to_string()))?,
        ),
        None => (endpoint, default_port),
    };
    resolver.resolve(host, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_literal_short_circuits() {
        let r = BootstrapResolver::new(vec![]);
        let got = r.resolve("93.184.216.34", 443).expect("literal");
        assert_eq!(got.addr.port(), 443);
        assert_eq!(got.via, "literal");
    }

    #[test]
    fn empty_chain_fails_closed() {
        let r = BootstrapResolver::new(vec![]);
        let err = r.resolve("example.com", 443).expect_err("must fail closed");
        assert!(matches!(err, BootstrapError::NoAnswer(_)));
    }

    #[test]
    fn endpoint_split() {
        let r = BootstrapResolver::new(vec![]);
        // Literal endpoint with explicit port parses without resolution.
        let got = resolve_endpoint(&r, "1.1.1.1:853", 443).expect("literal endpoint");
        assert_eq!(got.addr.port(), 853);
    }

    // -- D-54: chain construction, fake-server answer arms, error arms --

    /// Craft a minimal DNS response for a captured query: echoed id,
    /// question echo, optional single A answer (compression pointer to
    /// the question name at offset 12).
    fn craft_answer(query: &[u8], rcode: u8, ip: Option<[u8; 4]>) -> Vec<u8> {
        let mut resp = vec![0u8; 12];
        resp[0..2].copy_from_slice(&query[0..2]); // echo id
        resp[2] = 0x81; // QR | RD
        resp[3] = 0x80 | rcode;
        resp[4..6].copy_from_slice(&[0x00, 0x01]); // QDCOUNT
        // Question section end: scan labels to the root label.
        let mut pos = 12usize;
        while query[pos] != 0 {
            pos += 1 + query[pos] as usize;
        }
        pos += 1;
        resp.extend_from_slice(&query[12..pos + 4]); // question + QTYPE/QCLASS
        if let Some(ip) = ip {
            resp[6..8].copy_from_slice(&[0x00, 0x01]); // ANCOUNT
            resp[10..12].copy_from_slice(&[0x00, 0x00]); // ARCOUNT
            resp.extend_from_slice(&[0xC0, 0x0C]); // name ptr → offset 12
            resp.extend_from_slice(&[0x00, 0x01]); // TYPE A
            resp.extend_from_slice(&[0x00, 0x01]); // CLASS IN
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&ip);
        }
        resp
    }

    /// Spawn a one-shot UDP responder answering with the given rcode/A.
    fn spawn_fake_udp(rcode: u8, ip: Option<[u8; 4]>) -> std::net::SocketAddr {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = sock.local_addr().expect("addr");
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                let resp = craft_answer(&buf[..n], rcode, ip);
                let _ = sock.send_to(&resp, peer);
            }
        });
        addr
    }

    #[test]
    fn new_builds_udp_tcp_pairs() {
        // D-54: every configured server contributes a UDP+TCP pair.
        let r = BootstrapResolver::new(vec!["127.0.0.1:53".parse().unwrap()]);
        assert_eq!(r.servers.len(), 2);
    }

    #[test]
    fn fake_server_answer_resolves() {
        // D-54: a NOERROR A answer from the first chain server ends
        // resolution with the answering transport's description.
        let addr = spawn_fake_udp(0, Some([93, 184, 216, 34]));
        let r = BootstrapResolver::new(vec![addr]);
        let got = r.resolve("endpoint.example", 853).expect("resolved");
        assert_eq!(got.addr.port(), 853);
        assert_eq!(got.addr.ip().to_string(), "93.184.216.34");
        assert!(got.via.starts_with("udp://"), "via = {}", got.via);
    }

    #[test]
    fn nxdomain_falls_through_to_no_answer() {
        // D-54: NXDOMAIN from UDP → the next chain member (TCP on the
        // same port, nothing listening) fails → typed NoAnswer with the
        // last error recorded.
        let addr = spawn_fake_udp(3, None);
        let r = BootstrapResolver::new(vec![addr]);
        let err = r.resolve("nx.example", 443).expect_err("must fail closed");
        match err {
            BootstrapError::NoAnswer(detail) => assert!(!detail.is_empty()),
            other => panic!("expected NoAnswer, got {other:?}"),
        }
    }

    #[test]
    fn malformed_answer_falls_through() {
        // D-54: a server answering garbage exercises the parse-failure
        // arm (the response never reaches the rcode check).
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = sock.local_addr().expect("addr");
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                // 3 bytes: shorter than the fixed header → ShortHeader.
                let _ = sock.send_to(&buf[..n.min(3)], peer);
            }
        });
        let r = BootstrapResolver::new(vec![addr]);
        let err = r
            .resolve("garbage.example", 443)
            .expect_err("must fail closed");
        assert!(matches!(err, BootstrapError::NoAnswer(_)));
    }

    #[test]
    fn encode_failure_is_typed_wire() {
        // D-54: an over-long label fails at encode time (fail-closed
        // Wire error, no packet leaves the process).
        let r = BootstrapResolver::new(vec![]);
        let host = format!("{}.test", "a".repeat(64));
        let err = r.resolve(&host, 443).expect_err("encode must fail");
        assert!(matches!(err, BootstrapError::Wire(_)));
    }

    #[test]
    fn endpoint_port_errors_and_defaults() {
        let r = BootstrapResolver::new(vec![]);
        // Unparseable port → typed Wire error before any IO.
        let err = resolve_endpoint(&r, "example.com:notaport", 443).expect_err("bad port");
        assert!(matches!(err, BootstrapError::Wire(_)));
        // No colon → default port applied (literal short-circuit).
        let got = resolve_endpoint(&r, "1.1.1.1", 853).expect("default port");
        assert_eq!(got.addr.port(), 853);
    }
}
