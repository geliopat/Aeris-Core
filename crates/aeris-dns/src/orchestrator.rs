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

/// Orchestrated resolver: policy plan → transports → cache.
pub struct OrchestratedResolver {
    bootstrap: BootstrapResolver,
    tls: TlsConfigProvider,
    cache: DnsCache,
}

impl OrchestratedResolver {
    /// Build from bootstrap chain, TLS provider and cache.
    pub fn new(bootstrap: BootstrapResolver, tls: TlsConfigProvider, cache: DnsCache) -> Self {
        Self {
            bootstrap,
            tls,
            cache,
        }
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
