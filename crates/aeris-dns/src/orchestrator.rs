//! Policy-driven resolution orchestrator (DNS-02, stage 7): executes a
//! [`ResolutionPlan`] end-to-end — hosts shortcut, policy endpoint chain,
//! bootstrap resolution of named DoH/DoT endpoints, cache, and
//! fallback-filter-gated fallback chain.

use std::sync::Arc;

use crate::bootstrap::{BootstrapError, BootstrapResolver};
use crate::cache::DnsCache;
use crate::policy::{EndpointKind, PolicyError, ResolutionPlan, ResolverEndpoint};
use crate::transports::{DnsTransport, DohTransport, DotTransport, UdpTransport};
use crate::wire::{self, DnsResponse, Qtype};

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
/// optional Fake-IP front layer (DNS-03): unfiltered names in `fake-ip`
/// mode get a synthetic answer; filtered names resolve through the plan.
pub struct OrchestratedResolver {
    bootstrap: BootstrapResolver,
    tls: TlsConfigProvider,
    cache: DnsCache,
    fakeip: Option<crate::fakeip::FakeIpEngine>,
}

impl OrchestratedResolver {
    /// Build from bootstrap chain, TLS provider and cache.
    pub fn new(bootstrap: BootstrapResolver, tls: TlsConfigProvider, cache: DnsCache) -> Self {
        Self {
            bootstrap,
            tls,
            cache,
            fakeip: None,
        }
    }

    /// Attach a Fake-IP engine (owner prod: enhanced-mode fake-ip,
    /// range 198.18.0.1/16).
    pub fn with_fakeip(mut self, engine: crate::fakeip::FakeIpEngine) -> Self {
        self.fakeip = Some(engine);
        self
    }

    /// Entry point honoring Fake-IP mode before the policy plan. Only
    /// Qtype::A gets a synthetic answer (Mihomo fake-ip semantics for
    /// A; AAAA falls through to real resolution — documented deviation,
    /// stage 7 scope). Filtered names always resolve for real.
    pub fn resolve_entry(
        &mut self,
        plan: &ResolutionPlan,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, OrchestratorError> {
        if let Some(engine) = self.fakeip.as_mut()
            && qtype == Qtype::A
            && let Some(ip) = engine.allocate(name)
        {
            return Ok(DnsResponse {
                id: 0,
                rcode: 0,
                answers: vec![wire::Record {
                    name: name.to_owned(),
                    qtype,
                    ttl: 60,
                    data: wire::RecordData::A(ip),
                }],
            });
        }
        self.resolve(plan, name, qtype)
    }

    /// Reverse lookup: fake IP → original name (routing layer input).
    pub fn fake_reverse(&self, ip: std::net::IpAddr) -> Option<String> {
        self.fakeip.as_ref()?.reverse(ip)
    }

    /// Resolve one name through a policy plan.
    pub fn resolve(
        &mut self,
        plan: &ResolutionPlan,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, OrchestratorError> {
        // Layer 0: hosts shortcut — synthesize an A/AAAA response.
        if let ResolutionPlan::Hosts(ip) = plan {
            let resp = DnsResponse {
                id: 0,
                rcode: 0,
                answers: vec![wire::Record {
                    name: name.to_owned(),
                    qtype,
                    ttl: 0,
                    data: match ip {
                        std::net::IpAddr::V4(v4) => wire::RecordData::A(*v4),
                        std::net::IpAddr::V6(v6) => wire::RecordData::Aaaa(*v6),
                    },
                }],
            };
            return Ok(resp);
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

    /// Try endpoints in order; on first well-formed rcode-0 response
    /// cache and return it.
    fn try_chain(
        &mut self,
        endpoints: &[ResolverEndpoint],
        name: &str,
        qtype: Qtype,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        for ep in endpoints {
            let transport = match self.build_transport(ep) {
                Ok(t) => t,
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    continue;
                }
            };
            let wire = match wire::encode_query(0x5566, name, qtype) {
                Ok(w) => w,
                Err(e) => {
                    errors.push(format!("encode: {e}"));
                    continue;
                }
            };
            let result = match transport.query(&wire) {
                Ok(raw) => wire::parse_response(&raw).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match result {
                Ok(resp) if resp.rcode == 0 && !resp.answers.is_empty() => {
                    self.cache.put(name, qtype, resp.clone());
                    return Some(resp);
                }
                Ok(resp) => errors.push(format!("{}: rcode={}", ep.host, resp.rcode)),
                Err(e) => errors.push(format!("{}: {e}", ep.host)),
            }
        }
        None
    }

    /// Build one transport for an endpoint, resolving named hosts
    /// through the bootstrap layer (owner decision 23.12).
    fn build_transport(
        &self,
        ep: &ResolverEndpoint,
    ) -> Result<Arc<dyn DnsTransport>, OrchestratorError> {
        match ep.kind {
            EndpointKind::Plain => {
                let ip: std::net::IpAddr = ep
                    .host
                    .parse::<std::net::IpAddr>()
                    .map_err(|e| OrchestratorError::Tls(e.to_string()))?;
                let addr = std::net::SocketAddr::new(ip, 53);
                Ok(Arc::new(UdpTransport { addr }))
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
            EndpointKind::Dot => {
                let resolved = self.bootstrap.resolve(&ep.host, ep.port.unwrap_or(853))?;
                let config = (self.tls)().map_err(OrchestratorError::Tls)?;
                Ok(Arc::new(DotTransport {
                    addr: resolved.addr,
                    server_name: ep.host.clone(),
                    config,
                }))
            }
            EndpointKind::Doq => Err(OrchestratorError::Tls(
                "DoQ transport pending (stage 7 follow-up)".into(),
            )),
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
}
