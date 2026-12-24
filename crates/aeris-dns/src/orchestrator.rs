//! Policy-driven resolution orchestrator (DNS-02, stage 7): executes a
//! [`ResolutionPlan`] end-to-end — hosts shortcut (config + OS hosts
//! file), policy endpoint chain (plain/DoH/DoT/DoQ/system/dhcp/rcode),
//! bootstrap resolution of named DoH/DoT endpoints, cache, and
//! fallback-filter-gated fallback chain.
//!
//! Layer order parity with the reference middleware chain
//! (`dns/middleware.go` `newHandler`): hosts → fake-ip → mapping →
//! resolver. The redir-host mapping itself is connection-metadata
//! level (tunnel wiring, stage 11) and intentionally absent here.

use std::sync::Arc;

use crate::bootstrap::{BootstrapError, BootstrapResolver};
use crate::cache::DnsCache;
use crate::dhcp::DhcpResolver;
use crate::hosts_file::HostsFile;
use crate::policy::{EndpointKind, PolicyError, ResolutionPlan, ResolverEndpoint};
use crate::system::SystemResolver;
use crate::transports::{
    DnsTransport, DohPlainTransport, DohTransport, DotTransport, TcpTransport, UdpTransport,
};
use crate::wire::{self, DnsResponse, Qtype};

/// Fixed transaction id for orchestrated queries (single in-flight
/// query per transport call; connect-per-query architecture).
const QUERY_ID: u16 = 0x5566;

/// TLS config provider for encrypted endpoints (system roots in prod).
pub type TlsConfigProvider =
    Arc<dyn Fn() -> Result<Arc<rustls::ClientConfig>, String> + Send + Sync>;

/// Errors of the orchestrated resolve path.
#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    /// Bootstrap resolution of an endpoint host failed.
    #[error("dns orchestrator: {0}")]
    Bootstrap(#[from] BootstrapError),
    /// Policy parsing defect reached at resolve time.
    #[error("dns orchestrator: {0}")]
    Policy(#[from] PolicyError),
    /// TLS config construction failed.
    #[error("dns orchestrator tls: {0}")]
    Tls(String),
    /// Every endpoint in the plan failed.
    #[error("dns orchestrator: all endpoints failed: {0}")]
    AllEndpointsFailed(String),
}

/// Orchestrated resolver: policy plan → transports → cache, with an
/// optional Fake-IP front layer (DNS-03), OS hosts file layer and the
/// system/dhcp/rcode endpoint kinds (stage 7 remainder).
pub struct OrchestratedResolver {
    bootstrap: BootstrapResolver,
    tls: TlsConfigProvider,
    cache: DnsCache,
    fakeip: Option<crate::fakeip::FakeIpEngine>,
    system: SystemResolver,
    dhcp: DhcpResolver,
    hosts_file: Option<HostsFile>,
    /// TTL (seconds) stamped on synthetic fake-ip answers (reference
    /// `FakeIPTTL`, minimum 1).
    fake_ip_ttl: u32,
}

impl OrchestratedResolver {
    /// Build from bootstrap chain, TLS provider and cache.
    pub fn new(bootstrap: BootstrapResolver, tls: TlsConfigProvider, cache: DnsCache) -> Self {
        Self {
            bootstrap,
            tls,
            cache,
            fakeip: None,
            system: SystemResolver::new(),
            dhcp: DhcpResolver::new(),
            hosts_file: None,
            fake_ip_ttl: 1,
        }
    }

    /// Attach a Fake-IP engine (owner prod: enhanced-mode fake-ip,
    /// range from `dns.fake-ip-range`).
    pub fn with_fakeip(mut self, engine: crate::fakeip::FakeIpEngine) -> Self {
        self.fakeip = Some(engine);
        self
    }

    /// Attach the OS hosts file layer (gate decision — config
    /// `use-system-hosts` + env `DISABLE_SYSTEM_HOSTS` — is made by the
    /// caller via [`crate::hosts_file::system_hosts_enabled`]).
    pub fn with_system_hosts(mut self, hosts: HostsFile) -> Self {
        self.hosts_file = Some(hosts);
        self
    }

    /// Override the synthetic fake-ip answer TTL (reference
    /// `dns.fake-ip-ttl`, clamped to the reference minimum of 1).
    pub fn with_fake_ip_ttl(mut self, ttl: u32) -> Self {
        self.fake_ip_ttl = ttl.max(1);
        self
    }

    /// Entry point honoring the reference middleware order
    /// (`dns/middleware.go`): hosts (config plan → OS hosts file) →
    /// fake-ip front → real resolution. Only Qtype::A gets a synthetic
    /// fake-ip answer (Mihomo fake-ip semantics for A; AAAA falls
    /// through to real resolution — documented deviation, stage 7
    /// scope). Filtered names always resolve for real.
    pub fn resolve_entry(
        &mut self,
        plan: &ResolutionPlan,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, OrchestratorError> {
        // 1a. Config hosts layer (plan already resolved by policy).
        if let ResolutionPlan::Hosts(ip) = plan {
            return Ok(self.synthetic_hosts(name, qtype, *ip));
        }
        // 1b. OS hosts file layer (attached by the caller when gated on).
        if let Some(hf) = self.hosts_file.as_mut()
            && let Some(ip) = hf.lookup(name)
        {
            return Ok(self.synthetic_hosts(name, qtype, ip));
        }
        // 2. Fake-IP front.
        if let Some(engine) = self.fakeip.as_mut()
            && qtype == Qtype::A
            && let Some(ip) = engine.allocate(name)
        {
            return Ok(DnsResponse {
                id: 0,
                rcode: 0,
                truncated: false,
                answers: vec![wire::Record {
                    name: name.to_owned(),
                    qtype,
                    ttl: self.fake_ip_ttl,
                    data: wire::RecordData::A(ip),
                }],
            });
        }
        // 3. Real resolution through the plan.
        self.resolve(plan, name, qtype)
    }

    /// Synthetic hosts answer (config or OS hosts file layer).
    fn synthetic_hosts(&self, name: &str, qtype: Qtype, ip: std::net::IpAddr) -> DnsResponse {
        DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: vec![wire::Record {
                name: name.to_owned(),
                qtype,
                ttl: 0,
                data: match ip {
                    std::net::IpAddr::V4(v4) => wire::RecordData::A(v4),
                    std::net::IpAddr::V6(v6) => wire::RecordData::Aaaa(v6),
                },
            }],
        }
    }

    /// Reverse lookup: fake IP → original name (routing layer input).
    pub fn fake_reverse(&self, ip: std::net::IpAddr) -> Option<String> {
        self.fakeip.as_ref()?.reverse(ip)
    }

    /// Resolve one name through a policy plan (hosts shortcut included;
    /// [`OrchestratedResolver::resolve_entry`] is the full entry point
    /// adding the fake-ip front and OS hosts file layers).
    pub fn resolve(
        &mut self,
        plan: &ResolutionPlan,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, OrchestratorError> {
        // Layer 0: hosts shortcut — synthesize an A/AAAA response.
        if let ResolutionPlan::Hosts(ip) = plan {
            return Ok(self.synthetic_hosts(name, qtype, *ip));
        }
        let ResolutionPlan::Chain(endpoints, fallback, fallback_allowed) = plan else {
            return Err(OrchestratorError::AllEndpointsFailed(
                "hosts plan already handled".into(),
            ));
        };
        let mut errors = Vec::new();

        // Primary chain.
        if let Some(resp) = self.try_chain(endpoints, name, qtype, &mut errors) {
            return Ok(resp);
        }
        // Fallback chain (filter-gated).
        if *fallback_allowed
            && !fallback.is_empty()
            && let Some(resp) = self.try_chain(fallback, name, qtype, &mut errors)
        {
            return Ok(resp);
        }
        Err(OrchestratorError::AllEndpointsFailed(errors.join("; ")))
    }

    /// Try endpoints in order. Per-kind handling (stage 7 remainder):
    /// - `rcode://` short-circuits with a synthesized answer (no
    ///   network, no cache — the reference `batchExchange` returns the
    ///   rcode client's answer directly);
    /// - `system`/`dhcp` expand to server lists and fail over
    ///   sequentially (the reference races them in parallel —
    ///   documented deviation);
    /// - plain UDP retries over TCP on TC=1 (reference `dns/client.go`);
    /// - other kinds build their transport as before.
    ///
    /// Well-formed rcode-0 answers with data pass the rebinding guard
    /// and are cached; everything else moves to the next endpoint.
    fn try_chain(
        &mut self,
        endpoints: &[ResolverEndpoint],
        name: &str,
        qtype: Qtype,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        for ep in endpoints {
            match &ep.kind {
                EndpointKind::Rcode(code) => {
                    // Synthesize from the query wire; short-circuit.
                    let wire = match wire::encode_query_plain(QUERY_ID, name, qtype) {
                        Ok(w) => w,
                        Err(e) => {
                            errors.push(format!("rcode: encode: {e}"));
                            continue;
                        }
                    };
                    match wire::encode_rcode_response(&wire, *code)
                        .and_then(|raw| wire::parse_response(&raw))
                    {
                        Ok(resp) => return Some(resp),
                        Err(e) => {
                            errors.push(format!("rcode: {e}"));
                            continue;
                        }
                    }
                }
                EndpointKind::System => {
                    let servers = match self.system.refresh() {
                        Ok(s) if !s.is_empty() => s.to_vec(),
                        Ok(_) => {
                            // Fail closed: no undeclared public fallback
                            // (module docs of `crate::system`).
                            errors.push("system: no OS resolvers (fail-closed)".to_owned());
                            continue;
                        }
                        Err(e) => {
                            errors.push(format!("system: {e}"));
                            continue;
                        }
                    };
                    if let Some(resp) = self.try_servers(&servers, name, qtype, "system", errors) {
                        return Some(resp);
                    }
                }
                EndpointKind::Dhcp(iface) => {
                    let servers = match self.dhcp.servers(iface) {
                        Ok(s) if !s.is_empty() => s,
                        Ok(_) => {
                            errors.push(format!("dhcp://{iface}: no DNS servers"));
                            continue;
                        }
                        Err(e) => {
                            errors.push(format!("dhcp://{iface}: {e}"));
                            continue;
                        }
                    };
                    let label = format!("dhcp://{iface}");
                    if let Some(resp) = self.try_servers(&servers, name, qtype, &label, errors) {
                        return Some(resp);
                    }
                }
                _ => {
                    if let Some(resp) = self.try_transport_endpoint(ep, name, qtype, errors) {
                        return Some(resp);
                    }
                }
            }
        }
        None
    }

    /// Sequential failover over an expanded server list (system/dhcp
    /// endpoints), UDP-first with the TC=1 → TCP retry rule.
    fn try_servers(
        &mut self,
        servers: &[std::net::IpAddr],
        name: &str,
        qtype: Qtype,
        label: &str,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        for addr in servers {
            let socket = std::net::SocketAddr::new(*addr, 53);
            match self.query_plain_udp(socket, name, qtype) {
                Ok(resp) => {
                    if let Some(resp) = self.accept_response(resp, name, qtype, label, errors) {
                        return Some(resp);
                    }
                }
                Err(e) => errors.push(format!("{label} {addr}: {e}")),
            }
        }
        None
    }

    /// Transport-kind endpoint execution (plain/tcp/encrypted).
    fn try_transport_endpoint(
        &mut self,
        ep: &ResolverEndpoint,
        name: &str,
        qtype: Qtype,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        // Plain: UDP-first with TC=1 → TCP retry (reference parity).
        if ep.kind == EndpointKind::Plain {
            let ip: std::net::IpAddr = match ep.host.parse() {
                Ok(ip) => ip,
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    return None;
                }
            };
            let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
            return match self.query_plain_udp(addr, name, qtype) {
                Ok(resp) => self.accept_response(resp, name, qtype, "plain", errors),
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    None
                }
            };
        }
        // Tcp: TCP only, no UDP downgrade (reference tcp schema).
        if ep.kind == EndpointKind::Tcp {
            let ip: std::net::IpAddr = match ep.host.parse() {
                Ok(ip) => ip,
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    return None;
                }
            };
            let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
            let wire = match wire::encode_query_plain(QUERY_ID, name, qtype) {
                Ok(w) => w,
                Err(e) => {
                    errors.push(format!("encode: {e}"));
                    return None;
                }
            };
            let result: Result<DnsResponse, String> = TcpTransport { addr }
                .query(&wire)
                .map_err(|e| e.to_string())
                .and_then(|raw| wire::parse_response(&raw).map_err(|e| e.to_string()));
            return match result {
                Ok(resp) => self.accept_response(resp, name, qtype, "tcp", errors),
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    None
                }
            };
        }
        // Encrypted kinds via build_transport.
        let transport = match self.build_transport(ep) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                return None;
            }
        };
        let wire = match wire::encode_query(QUERY_ID, name, qtype) {
            Ok(w) => w,
            Err(e) => {
                errors.push(format!("encode: {e}"));
                return None;
            }
        };
        let result = match transport.query(&wire) {
            Ok(raw) => wire::parse_response(&raw).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match result {
            Ok(resp) => self.accept_response(resp, name, qtype, &ep.host, errors),
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                None
            }
        }
    }

    /// Plain UDP query with EDNS0 (4096 payload) and the reference
    /// TC=1 → TCP retry rule (`dns/client.go`: truncated UDP answers
    /// are retried over TCP).
    fn query_plain_udp(
        &self,
        addr: std::net::SocketAddr,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, String> {
        let wire = wire::encode_query_plain(QUERY_ID, name, qtype).map_err(|e| e.to_string())?;
        let udp = UdpTransport { addr };
        let raw = udp.query(&wire).map_err(|e| e.to_string())?;
        let mut resp = wire::parse_response(&raw).map_err(|e| e.to_string())?;
        if resp.truncated {
            let tcp = TcpTransport { addr };
            let raw2 = tcp.query(&wire).map_err(|e| e.to_string())?;
            resp = wire::parse_response(&raw2).map_err(|e| e.to_string())?;
        }
        Ok(resp)
    }

    /// Accept-or-reject one real-resolution answer: rebinding guard +
    /// cache on success, typed error accumulation otherwise.
    fn accept_response(
        &mut self,
        resp: DnsResponse,
        name: &str,
        qtype: Qtype,
        label: &str,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        if resp.rcode == 0 && !resp.answers.is_empty() {
            // DNS-06 rebinding guard: private-space answers for a
            // public name reject the response (fail-closed).
            if let crate::rebind::RebindGuard::Rejected(private) =
                crate::rebind::guard_response(&resp, name)
            {
                errors.push(format!("{label}: rebinding guard rejected ({private:?})"));
                return None;
            }
            self.cache.put(name, qtype, resp.clone());
            return Some(resp);
        }
        errors.push(format!("{label}: rcode={}", resp.rcode));
        None
    }

    /// Build one transport for an endpoint, resolving named hosts
    /// through the bootstrap layer (owner decision 23.12). System/dhcp/
    ///rcode kinds never reach here (handled in [`OrchestratedResolver::try_chain`]).
    fn build_transport(
        &self,
        ep: &ResolverEndpoint,
    ) -> Result<Arc<dyn DnsTransport>, OrchestratorError> {
        match &ep.kind {
            EndpointKind::Plain => {
                let ip: std::net::IpAddr = ep
                    .host
                    .parse::<std::net::IpAddr>()
                    .map_err(|e| OrchestratorError::Tls(e.to_string()))?;
                let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
                Ok(Arc::new(UdpTransport { addr }))
            }
            EndpointKind::Tcp => {
                let ip: std::net::IpAddr = ep
                    .host
                    .parse::<std::net::IpAddr>()
                    .map_err(|e| OrchestratorError::Tls(e.to_string()))?;
                let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
                Ok(Arc::new(TcpTransport { addr }))
            }
            EndpointKind::Doh => {
                let resolved = self.bootstrap.resolve(&ep.host, ep.port.unwrap_or(443))?;
                let config = (self.tls)().map_err(OrchestratorError::Tls)?;
                Ok(Arc::new(DohTransport {
                    addr: resolved.addr,
                    path: "/dns-query".to_owned(),
                    server_name: ep.host.clone(),
                    config,
                }))
            }
            EndpointKind::DohPlain => {
                let resolved = self.bootstrap.resolve(&ep.host, ep.port.unwrap_or(80))?;
                Ok(Arc::new(DohPlainTransport {
                    addr: resolved.addr,
                    path: "/dns-query".to_owned(),
                    server_name: ep.host.clone(),
                }))
            }
            EndpointKind::Dot => {
                let resolved = self.bootstrap.resolve(&ep.host, ep.port.unwrap_or(853))?;
                let config = (self.tls)().map_err(OrchestratorError::Tls)?;
                Ok(Arc::new(DotTransport {
                    addr: resolved.addr,
                    server_name: ep.host.clone(),
                    config,
                }))
            }
            EndpointKind::Doq => {
                let resolved = self.bootstrap.resolve(&ep.host, ep.port.unwrap_or(853))?;
                let config = (self.tls)().map_err(OrchestratorError::Tls)?;
                Ok(Arc::new(crate::doq::DoqTransport {
                    addr: resolved.addr,
                    server_name: ep.host.clone(),
                    config,
                }))
            }
            // Unreachable: try_chain handles these kinds before
            // transport construction; fail closed if ever reached.
            EndpointKind::System | EndpointKind::Dhcp(_) | EndpointKind::Rcode(_) => {
                Err(OrchestratorError::AllEndpointsFailed(
                    "system/dhcp/rcode kinds do not build transports".into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DnsPolicy, RawDnsConfig};

    fn dead_tls() -> TlsConfigProvider {
        Arc::new(|| Err("no tls in unit test".into()))
    }

    /// Build a raw DNS response with one A record for `ip`.
    fn raw_a_response(ip: std::net::Ipv4Addr) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xABCDu16.to_be_bytes()); // id
        out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        out.extend_from_slice(&[
            0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00,
        ]);
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // qtype A, qclass IN
        // Answer: pointer to question name (0xC00C), type A, class IN, ttl 60, rdlen 4.
        out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
        out
    }

    /// Wire-level rebinding guard: private-space answer rejected, public
    /// accepted, and the orchestrator still fails closed on empty chains.
    #[test]
    fn rebind_guard_rejects_private_answer() {
        let bad = crate::wire::parse_response(&raw_a_response(std::net::Ipv4Addr::LOCALHOST))
            .expect("parse fixture");
        assert!(matches!(
            crate::rebind::guard_response(&bad, "www.example"),
            crate::rebind::RebindGuard::Rejected(_)
        ));
        let good =
            crate::wire::parse_response(&raw_a_response(std::net::Ipv4Addr::new(142, 250, 10, 1)))
                .expect("parse fixture");
        assert_eq!(
            crate::rebind::guard_response(&good, "www.example"),
            crate::rebind::RebindGuard::Accept
        );
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let err = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], false),
                "www.example",
                Qtype::A,
            )
            .expect_err("must fail closed");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    #[test]
    fn fakeip_front_layer_allocates_and_filters() {
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new())
                .with_fakeip(
                    crate::fakeip::FakeIpEngine::new(
                        crate::fakeip::OWNER_FAKE_IP_RANGE,
                        &["+dns.sweetyyoba.com".to_string()],
                        None,
                    )
                    .expect("range"),
                );
        // Unfiltered name → synthetic fake IP, no network touched.
        let resp = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], false),
                "www.youtube.com",
                Qtype::A,
            )
            .expect("fake answer");
        assert_eq!(resp.rcode, 0);
        let wire::RecordData::A(ip) = &resp.answers[0].data else {
            panic!("expected A");
        };
        assert!(ip.octets() >= [198, 18, 0, 2]);
        // Reverse lookup works for the routing layer.
        assert_eq!(
            res.fake_reverse(std::net::IpAddr::V4(*ip)).as_deref(),
            Some("www.youtube.com")
        );
        // Filtered name → falls through to the empty chain → typed error
        // (proves it did NOT get a fake answer).
        let err = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], false),
                "x.dns.sweetyyoba.com",
                Qtype::A,
            )
            .expect_err("filtered must not fake");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    #[test]
    fn hosts_plan_short_circuits() {
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let plan =
            ResolutionPlan::Hosts(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        let resp = res
            .resolve(&plan, "static.test", Qtype::A)
            .expect("hosts hit");
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers.len(), 1);
    }

    #[test]
    fn empty_chain_errors_typed() {
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let plan = ResolutionPlan::Chain(vec![], vec![], false);
        let err = res
            .resolve(&plan, "x.example", Qtype::A)
            .expect_err("empty chain must fail");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    #[test]
    fn doh_endpoint_bootstrap_failure_propagates() {
        // Named DoH endpoint with empty bootstrap chain: build fails,
        // chain exhausts, typed error surfaces.
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let ep = ResolverEndpoint {
            kind: EndpointKind::Doh,
            host: "dns.example".to_owned(),
            port: None,
            group: None,
        };
        let plan = ResolutionPlan::Chain(vec![ep], vec![], false);
        let err = res
            .resolve(&plan, "x.example", Qtype::A)
            .expect_err("bootstrap must fail");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
        let msg = err.to_string();
        assert!(msg.contains("dns.example"));
    }

    #[test]
    fn policy_from_owner_shape_drives_plan() {
        // End-to-end wiring check: owner config shape produces a chain
        // whose first endpoint is the owner's DoH host.
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["https://dns.sweetyyoba.com/dns-query#RU".to_string()],
            ..Default::default()
        })
        .expect("parse");
        match policy.chain_for("www.youtube.com") {
            ResolutionPlan::Chain(eps, _, _) => {
                assert_eq!(eps[0].host, "dns.sweetyyoba.com");
                assert_eq!(eps[0].kind, EndpointKind::Doh);
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    // ---- stage 7 remainder (P3-A) ------------------------------------

    fn dead_resolver() -> OrchestratedResolver {
        OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new())
    }

    #[test]
    fn rcode_endpoints_short_circuit() {
        // rcode://name_error synthesizes RCODE=3 without touching the
        // network and returns immediately (reference batchExchange
        // short-circuit semantics).
        let mut res = dead_resolver();
        let ep = ResolverEndpoint {
            kind: EndpointKind::Rcode(3),
            host: String::new(),
            port: None,
            group: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], false),
                "www.example",
                Qtype::A,
            )
            .expect("rcode synth");
        assert_eq!(resp.rcode, 3);
        assert!(resp.answers.is_empty());
        // rcode://success also returns immediately (rcode 0, empty
        // answers) instead of falling through as a failed endpoint.
        let mut res2 = dead_resolver();
        let ep_ok = ResolverEndpoint {
            kind: EndpointKind::Rcode(0),
            host: String::new(),
            port: None,
            group: None,
        };
        let resp2 = res2
            .resolve(
                &ResolutionPlan::Chain(vec![ep_ok], vec![], false),
                "www.example",
                Qtype::A,
            )
            .expect("rcode success synth");
        assert_eq!(resp2.rcode, 0);
    }

    #[test]
    fn plain_udp_tc_bit_triggers_tcp_retry() {
        // Local stand-in for the reference TC=1 → TCP rule: a UDP
        // responder answers every query truncated, a TCP responder on
        // the SAME port answers with a full A record. Both sockets bind
        // 127.0.0.1:<port> (different protocols — Windows allows the
        // double bind). The orchestrator must return the TCP answer.
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp bind");
        let port = udp.local_addr().expect("addr").port();
        let tcp = std::net::TcpListener::bind(("127.0.0.1", port)).expect("tcp bind");

        let udp_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            // One query is enough for the assertion window.
            if let Ok((_n, peer)) = udp.recv_from(&mut buf) {
                let mut resp = vec![0u8; 12];
                resp[0..2].copy_from_slice(&buf[0..2]); // echo id
                resp[2] = 0x83; // QR | TC | RD
                resp[3] = 0x80; // RA, rcode 0
                resp[4..6].copy_from_slice(&[0x00, 0x01]); // QDCOUNT
                // Question echo (copy from the query).
                let mut pos = 12usize;
                while buf[pos] != 0 {
                    pos += 1 + buf[pos] as usize;
                }
                pos += 1;
                resp.extend_from_slice(&buf[12..pos + 4]);
                let _ = udp.send_to(&resp, peer);
            }
        });
        let tcp_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _peer)) = tcp.accept() {
                use std::io::{Read, Write};
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).is_ok() {
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut q = vec![0u8; len];
                    if stream.read_exact(&mut q).is_ok() {
                        // Question section end: scan labels to the root.
                        let mut pos = 12usize;
                        while q[pos] != 0 {
                            pos += 1 + q[pos] as usize;
                        }
                        pos += 1 + 4; // root label + QTYPE/QCLASS
                        // Full A-record answer: 93.184.216.34.
                        let mut resp = q[..pos].to_vec();
                        resp[2] = 0x81; // QR | RD, no TC
                        resp[3] = 0x80;
                        resp[6..8].copy_from_slice(&[0x00, 0x01]); // ANCOUNT
                        resp[10..12].copy_from_slice(&[0x00, 0x00]); // ARCOUNT (no OPT echo)
                        resp.extend_from_slice(&[0xC0, 0x0C]); // name ptr → offset 12
                        resp.extend_from_slice(&[0x00, 0x01]); // TYPE A
                        resp.extend_from_slice(&[0x00, 0x01]); // CLASS IN
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&4u16.to_be_bytes());
                        resp.extend_from_slice(&[93, 184, 216, 34]);
                        let mut framed = vec![0u8; 2 + resp.len()];
                        framed[..2].copy_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed[2..].copy_from_slice(&resp);
                        let _ = stream.write_all(&framed);
                    }
                }
            }
        });

        let mut res = dead_resolver();
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "127.0.0.1".to_owned(),
            port: Some(port),
            group: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], false),
                "www.example",
                Qtype::A,
            )
            .expect("TCP retry must succeed");
        udp_handle.join().unwrap();
        tcp_handle.join().unwrap();
        // The answer came from the TCP responder (full record), proving
        // the UDP TC=1 response triggered the retry.
        assert!(!resp.truncated);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            wire::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(93, 184, 216, 34));
            }
            other => panic!("expected A, got {other:?}"),
        }
    }

    #[test]
    fn hosts_layer_beats_fakeip_front() {
        // Reference middleware order: hosts BEFORE fake-ip. A name in
        // both layers must get the hosts answer.
        let mut res = dead_resolver().with_fakeip(
            crate::fakeip::FakeIpEngine::new(crate::fakeip::OWNER_FAKE_IP_RANGE, &[], None)
                .expect("range"),
        );
        let plan =
            ResolutionPlan::Hosts(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        let resp = res
            .resolve_entry(&plan, "dual.test", Qtype::A)
            .expect("hosts wins");
        match &resp.answers[0].data {
            wire::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(10, 0, 0, 1));
            }
            other => panic!("expected hosts answer, got {other:?}"),
        }
    }

    #[test]
    fn system_hosts_file_layer_in_resolve_entry() {
        // OS hosts file layer (attached): hit synthesizes before the
        // chain; miss falls through.
        let dir = std::env::temp_dir();
        let path = dir.join("aeris-orchestrator-hosts-test");
        std::fs::write(&path, "192.0.2.50 file-hosts.test\n").expect("fixture");
        let mut res =
            dead_resolver().with_system_hosts(crate::hosts_file::HostsFile::with_path(&path));
        let hit = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], false),
                "FILE-HOSTS.test",
                Qtype::A,
            )
            .expect("hosts file hit");
        match &hit.answers[0].data {
            wire::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(192, 0, 2, 50));
            }
            other => panic!("expected A, got {other:?}"),
        }
        // Miss → empty chain → typed error (layer did not fabricate).
        let miss = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], false),
                "absent.test",
                Qtype::A,
            )
            .expect_err("miss must fail closed");
        assert!(matches!(miss, OrchestratorError::AllEndpointsFailed(_)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fake_ip_ttl_from_config_stamps_answers() {
        // dns.fake-ip-ttl parity: synthetic answers carry the configured
        // TTL (reference FakeIPTTL, minimum 1).
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            fake_ip_ttl: 7,
            ..Default::default()
        })
        .expect("policy");
        let engine = policy.fake_ip_engine().expect("engine").expect("fake mode");
        let mut res = dead_resolver()
            .with_fakeip(engine)
            .with_fake_ip_ttl(policy.fake_ip_ttl);
        let resp = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], false),
                "ttl.test",
                Qtype::A,
            )
            .expect("fake answer");
        assert_eq!(resp.answers[0].ttl, 7);
        // Normal mode → no engine (front layer absent).
        let policy2 = DnsPolicy::from_config(&RawDnsConfig::default()).expect("default");
        assert!(policy2.fake_ip_engine().expect("normal").is_none());
    }

    #[test]
    fn tcp_kind_uses_tcp_only() {
        // tcp:// endpoint against a closed port fails typed (no UDP
        // downgrade attempted — reference tcp schema semantics).
        let mut res = dead_resolver();
        // Port 1 (discard) is closed in practice on the test machine;
        // connect fails fast regardless of network state.
        let ep = ResolverEndpoint {
            kind: EndpointKind::Tcp,
            host: "127.0.0.1".to_owned(),
            port: Some(1),
            group: None,
        };
        let err = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], false),
                "x.example",
                Qtype::A,
            )
            .expect_err("closed port must fail");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }
}
