//! Bootstrap DNS resolver (DNS-01/02): resolves named DoH/DoT endpoint
//! hostnames through PLAIN DNS (UDP/TCP 53 to `default-nameserver` IPs
//! from the config), per the three-layer model — the bootstrap layer must
//! never depend on the encrypted resolvers it resolves (no cycle), and
//! must not use the system resolver (policy: explicit config only).
//!
//! AUD-T2-23 (D13 parity): a `#GROUP` suffix on a `default-nameserver`
//! entry is the ROUTING intent — the reference keeps it on the parsed
//! server (`NameServer.ProxyName`) and EVERY client rides it into the
//! dial (util.go:116-139: the adapter is passed to each constructor),
//! never silently dropped to a direct dial. Group-routed entries dial
//! through the injected [`EndpointRouter`] seam; WITHOUT the seam they
//! fail closed like any dead server — the chain continues, the intent
//! is never reinterpreted.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::orchestrator::EndpointRouter;
use crate::policy::{EndpointKind, ResolverEndpoint};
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

/// One `default-nameserver` entry of the bootstrap chain (AUD-T2-23):
/// the plain socket address + the routing intent. `group` — the
/// `#GROUP` suffix as parsed (a group/interface name or the RULES
/// sentinel; reference parity: `NameServer.ProxyName`,
/// util.go:116-139); `None` — direct dial (three-layer model).
#[derive(Clone, Debug)]
pub struct BootstrapServer {
    /// The plain bootstrap server address.
    pub addr: SocketAddr,
    /// The routing target (`None` — direct; the intent rides the seam,
    /// NEVER a silent direct dial — D13 discipline).
    pub group: Option<String>,
}

/// Plain-DNS bootstrap resolver over an ordered chain of servers
/// (config `default-nameserver`). Fail-closed: no answer from
/// any server is an error; the caller never falls back to the system
/// resolver (D-36: explicit config only). Clone lets the DNSSEC
/// off-path fetcher own an independent chain (the underlying transports
/// are `Arc`-shared; AUD-T2-23: the router seam rides the clone).
#[derive(Clone)]
pub struct BootstrapResolver {
    servers: Vec<BootstrapServer>,
    endpoint_router: Option<Arc<dyn EndpointRouter>>,
}

impl BootstrapResolver {
    /// Build from the mapped `default-nameserver` chain (AUD-T2-23:
    /// entries ride their routing intent).
    pub fn new(servers: Vec<BootstrapServer>) -> Self {
        Self {
            servers,
            endpoint_router: None,
        }
    }

    /// The routing seam injection (D13 parity, AUD-T2-23): group-routed
    /// entries dial through it; WITHOUT the seam such entries fail
    /// closed — the routing intent is NEVER silently dropped to a
    /// direct dial (the reference dials through the adapter:
    /// util.go:116-139). The factory injects the SAME seam instance
    /// the orchestrator rides (dns_runtime `build_parts`).
    #[must_use]
    pub fn with_endpoint_router(mut self, router: Arc<dyn EndpointRouter>) -> Self {
        self.endpoint_router = Some(router);
        self
    }

    /// Resolve `host` to a socket address on `port` via the chain.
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
            // Direct entries ride the UDP-first + TCP pair; routed
            // entries ride the seam (ONE transport — the session
            // decides the framing). The chain order is preserved
            // across both kinds.
            let attempts: Vec<Arc<dyn DnsTransport>> = match &server.group {
                None => vec![
                    Arc::new(UdpTransport { addr: server.addr }),
                    Arc::new(TcpTransport { addr: server.addr }),
                ],
                Some(group) => match self.routed_transport(server, group) {
                    Ok(transport) => vec![transport],
                    Err(reason) => {
                        last = reason;
                        continue;
                    }
                },
            };
            for transport in attempts {
                match transport.query(&query) {
                    Ok(raw) => {
                        if let Ok(resp) = parse_response(&raw)
                            && resp.rcode == 0
                            && let Some(ip) = crate::wire::first_a(&resp)
                        {
                            return Ok(BootstrapAddress {
                                addr: SocketAddr::new(ip.into(), port),
                                via: transport.describe(),
                            });
                        }
                        // NODATA/refused: try the next server.
                    }
                    Err(e) => last = e.to_string(),
                }
            }
        }
        // Last resort per config-only policy: none. System resolver is
        // deliberately NOT used (D-36).
        Err(BootstrapError::NoAnswer(last))
    }

    /// The routed transport of a group-routed bootstrap entry (D13:
    /// the seam builds it; WITHOUT the seam fail closed — the routing
    /// intent is NEVER silently dropped to a direct dial).
    fn routed_transport(
        &self,
        server: &BootstrapServer,
        group: &str,
    ) -> Result<Arc<dyn DnsTransport>, String> {
        let router = self.endpoint_router.as_ref().ok_or_else(|| {
            format!(
                "the bootstrap server {} is group-routed but no router seam is injected",
                server.addr
            )
        })?;
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: server.addr.ip().to_string(),
            port: Some(server.addr.port()),
            path: None,
            group: Some(group.to_owned()),
            params: Default::default(),
        };
        router.transport_for(&ep, group)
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

    /// A canned A-record response (the question section stays
    /// parseable; `first_a` scans the answers — the queried name is
    /// irrelevant to the parse).
    fn a_response(ip: [u8; 4]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x3344u16.to_be_bytes()); // id (эхо запроса бутстрапа)
        out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        // Question: одна метка + root, qtype A, qclass IN.
        out.extend_from_slice(&[0x01, b'q', 0x00, 0x00, 0x01, 0x00, 0x01]);
        // Answer: pointer на имя вопроса, тип A, класс IN, ttl 60, rdlen 4.
        out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip);
        out
    }

    /// The seam-side transport (офлайн): отдаёт заготовленный ответ.
    struct FakeRoutedTransport {
        response: Vec<u8>,
    }

    impl DnsTransport for FakeRoutedTransport {
        fn query(&self, _wire: &[u8]) -> Result<Vec<u8>, crate::transports::DnsTransportError> {
            Ok(self.response.clone())
        }
        fn describe(&self) -> String {
            "fake-routed".into()
        }
    }

    /// The routing seam (офлайн): логирует (host, port, group) и
    /// отдаёт заготовленный транспорт.
    struct FakeRouter {
        log: std::sync::Mutex<Vec<(String, u16, Option<String>)>>,
        transport: Arc<dyn DnsTransport>,
    }

    impl EndpointRouter for FakeRouter {
        fn transport_for(
            &self,
            ep: &ResolverEndpoint,
            _target: &str,
        ) -> Result<Arc<dyn DnsTransport>, String> {
            self.log.lock().expect("log").push((
                ep.host.clone(),
                ep.port.unwrap_or(0),
                ep.group.clone(),
            ));
            Ok(Arc::clone(&self.transport))
        }
    }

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

    #[test]
    fn grouped_entry_without_seam_fails_closed() {
        // AUD-T2-23 (D13): `#GROUP` — маршрутная намеренность; БЕЗ
        // шва запись отказывает (тихий прямой диал = потеря намеренности).
        let r = BootstrapResolver::new(vec![BootstrapServer {
            addr: "192.0.2.53:53".parse().expect("addr"),
            group: Some("GROUP".to_owned()),
        }]);
        let err = r.resolve("dns.example", 443).expect_err("fail closed");
        assert!(matches!(err, BootstrapError::NoAnswer(_)));
        assert!(err.to_string().contains("router seam"), "{err}");
    }

    #[test]
    fn grouped_entry_dials_through_the_seam() {
        // AUD-T2-23: сгруппированная запись диалится ЧЕРЕЗ шов —
        // Plain-эндпоинт с адресом записи + целью маршрута.
        let router = Arc::new(FakeRouter {
            log: std::sync::Mutex::new(Vec::new()),
            transport: Arc::new(FakeRoutedTransport {
                response: a_response([93, 184, 216, 34]),
            }),
        });
        let r = BootstrapResolver::new(vec![BootstrapServer {
            addr: "192.0.2.53:53".parse().expect("addr"),
            group: Some("GROUP".to_owned()),
        }])
        .with_endpoint_router(Arc::clone(&router) as Arc<dyn EndpointRouter>);
        let got = r.resolve("dns.example", 443).expect("routed answer");
        assert_eq!(got.addr, "93.184.216.34:443".parse().expect("addr"));
        assert_eq!(got.via, "fake-routed");
        let log = router.log.lock().expect("log");
        assert_eq!(
            log.as_slice(),
            &[("192.0.2.53".to_owned(), 53u16, Some("GROUP".to_owned()))][..]
        );
    }

    #[test]
    fn routed_failure_reason_rides_the_error() {
        // Отказ шва (неизвестная цель) — как смерть любого сервера:
        // причина едет в итоговый вердикт.
        struct RejectRouter;
        impl EndpointRouter for RejectRouter {
            fn transport_for(
                &self,
                _ep: &ResolverEndpoint,
                _target: &str,
            ) -> Result<Arc<dyn DnsTransport>, String> {
                Err("the group is unknown".to_owned())
            }
        }
        let r = BootstrapResolver::new(vec![BootstrapServer {
            addr: "192.0.2.53:53".parse().expect("addr"),
            group: Some("GROUP".to_owned()),
        }])
        .with_endpoint_router(Arc::new(RejectRouter));
        let err = r.resolve("dns.example", 443).expect_err("fail closed");
        assert!(err.to_string().contains("the group is unknown"), "{err}");
    }

    #[test]
    fn chain_continues_past_a_skipped_routed_entry() {
        // Порядок цепи сохраняется ОБЕИХ видов: сгруппированная
        // запись без шва пропускается, прямая (локальный UDP-
        // респионер — офлайн) отвечает.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = sock.local_addr().expect("addr");
        let response = a_response([93, 184, 216, 34]);
        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = sock.recv_from(&mut buf).expect("recv");
            assert!(n > 0, "пустая датаграмма от цепочки");
            sock.send_to(&response, peer).expect("send");
        });
        let r = BootstrapResolver::new(vec![
            BootstrapServer {
                addr: "192.0.2.53:53".parse().expect("addr"),
                group: Some("GROUP".to_owned()),
            },
            BootstrapServer { addr, group: None },
        ]);
        let got = r.resolve("dns.example", 443).expect("chain answer");
        assert_eq!(got.addr, "93.184.216.34:443".parse().expect("addr"));
        assert!(got.via.starts_with("udp://"), "{}", got.via);
        responder.join().expect("responder");
    }
}
