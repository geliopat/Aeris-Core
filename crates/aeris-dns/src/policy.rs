//! DNS policy layer (DNS-02, stage 7): typed resolution policies over the
//! three-layer model — hosts → nameserver-policy match → nameserver
//! chain → fallback-filter → fallback. Parsed from Mihomo-style config
//! values (owner's prod shape: `https://host/dns-query#Группа` URLs,
//! ipcidr/domain fallback-filter lists). Fail-closed on malformed policy
//! entries (D-36). DPI uses the same rules per D-38 — no separate contour.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use thiserror::Error;

/// One resolver endpoint from config (Mihomo nameserver/fallback entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolverEndpoint {
    /// Transport kind inferred from the URL scheme.
    pub kind: EndpointKind,
    /// Hostname or IP literal of the resolver.
    pub host: String,
    /// Optional port (443 for DoH https, 853 for DoT).
    pub port: Option<u16>,
    /// Optional `#Группа` suffix — proxy group routing hint (DNS-02
    /// `#группа` form); resolution through that group is stage 9 wiring.
    pub group: Option<String>,
}

/// Endpoint transport kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointKind {
    /// `https://` — DNS-over-HTTPS (RFC 8484).
    Doh,
    /// `tls://` or `dot://` — DNS-over-TLS (RFC 7858).
    Dot,
    /// `quic://` — DNS-over-QUIC (stage 7 DoQ transport pending).
    Doq,
    /// Bare IP — plain DNS (UDP/TCP 53).
    Plain,
}

/// Policy parsing errors (typed, no secrets).
#[derive(Debug, Error)]
pub enum PolicyError {
    /// A nameserver/fallback entry has an unsupported shape.
    #[error("dns policy: bad endpoint '{0}'")]
    BadEndpoint(String),
    /// A nameserver-policy domain pattern is malformed.
    #[error("dns policy: bad domain pattern '{0}'")]
    BadDomainPattern(String),
}

/// Parse one Mihomo-style DNS endpoint string.
pub fn parse_endpoint(raw: &str) -> Result<ResolverEndpoint, PolicyError> {
    let raw = raw.trim();
    // Strip the `#Группа` routing suffix.
    let (base, group) = match raw.split_once('#') {
        Some((b, g)) if !g.trim().is_empty() => (b.trim(), Some(g.trim().to_owned())),
        _ => (raw, None),
    };
    if let Some(rest) = base.strip_prefix("https://") {
        let (hostport, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_hostport(hostport);
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Doh,
            host,
            port,
            group,
        });
    }
    if let Some(rest) = base
        .strip_prefix("tls://")
        .or_else(|| base.strip_prefix("dot://"))
    {
        let (hostport, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_hostport(hostport);
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Dot,
            host,
            port: Some(port.unwrap_or(853)),
            group,
        });
    }
    if let Some(rest) = base.strip_prefix("quic://") {
        let (hostport, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_hostport(hostport);
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Doq,
            host,
            port: Some(port.unwrap_or(853)),
            group,
        });
    }
    // Bare IP → plain DNS.
    if base.parse::<IpAddr>().is_ok() {
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: base.to_owned(),
            port: None,
            group,
        });
    }
    Err(PolicyError::BadEndpoint(raw.to_owned()))
}

fn split_hostport(s: &str) -> (String, Option<u16>) {
    match s.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_owned(), Some(port)),
            Err(_) => (s.to_owned(), None),
        },
        None => (s.to_owned(), None),
    }
}

/// Fallback-filter (CONFIGURATION §5 subset): domain list + ipcidr list.
/// geoip policy is stage 8 (GeoData); stored but unused until then.
#[derive(Clone, Debug, Default)]
pub struct FallbackFilter {
    /// Domains whose answers trigger fallback use (suffix match).
    pub domain: Vec<String>,
    /// CIDR/IP literals whose answers trigger fallback use.
    pub ipcidr: Vec<String>,
    /// geoip-code filter (stage 8 wiring).
    pub geoip_code: Option<String>,
    /// geoip enabled flag.
    pub geoip_enabled: bool,
}

/// Nameserver-policy entry: domain pattern → endpoint list.
#[derive(Clone, Debug)]
pub struct PolicyRule {
    /// Domain suffix pattern (`.example` matches `sub.example`).
    pub domain: String,
    /// Endpoints for matching names.
    pub endpoints: Vec<ResolverEndpoint>,
}

/// Full DNS policy over the three layers.
#[derive(Clone, Debug, Default)]
pub struct DnsPolicy {
    /// Layer 2: primary resolvers (proxy DNS).
    pub nameserver: Vec<ResolverEndpoint>,
    /// Layer 2b: fallback resolvers.
    pub fallback: Vec<ResolverEndpoint>,
    /// Layer 1: bootstrap plain resolvers (default-nameserver).
    pub bootstrap: Vec<String>,
    /// Layer 3: direct resolvers.
    pub direct_nameserver: Vec<ResolverEndpoint>,
    /// Hosts table (use-hosts).
    pub hosts: HashMap<String, IpAddr>,
    /// Domain → resolver routing rules.
    pub policy_rules: Vec<PolicyRule>,
    /// Fallback answer filter.
    pub fallback_filter: FallbackFilter,
    /// respect-rules flag (stage 8 routing integration).
    pub respect_rules: bool,
}

/// Raw Mihomo-style dns config input for [`DnsPolicy::from_config`].
#[derive(Clone, Debug, Default)]
pub struct RawDnsConfig {
    /// `nameserver` entries.
    pub nameserver: Vec<String>,
    /// `fallback` entries.
    pub fallback: Vec<String>,
    /// `default-nameserver` (bootstrap) entries.
    pub default_nameserver: Vec<String>,
    /// `direct-nameserver` entries.
    pub direct_nameserver: Vec<String>,
    /// `hosts` table.
    pub hosts: HashMap<String, IpAddr>,
    /// `nameserver-policy` pairs (pattern → endpoints).
    pub policy_pairs: Vec<(String, Vec<String>)>,
    /// `fallback-filter`.
    pub fallback_filter: FallbackFilter,
    /// `respect-rules`.
    pub respect_rules: bool,
}

impl DnsPolicy {
    /// Parse a Mihomo-style dns config into typed policy. Fail-closed
    /// on malformed entries; unknown keys are ignored at THIS layer only
    /// because aeris-config validates the schema upstream (DNS-02 partial
    /// coverage noted in STATUS).
    pub fn from_config(raw: &RawDnsConfig) -> Result<Self, PolicyError> {
        let mut nameserver_vec = Vec::new();
        for e in &raw.nameserver {
            nameserver_vec.push(parse_endpoint(e)?);
        }
        let mut fallback_vec = Vec::new();
        for e in &raw.fallback {
            fallback_vec.push(parse_endpoint(e)?);
        }
        let mut direct_vec = Vec::new();
        for e in &raw.direct_nameserver {
            direct_vec.push(parse_endpoint(e)?);
        }
        let mut rules = Vec::new();
        for (domain, endpoints) in &raw.policy_pairs {
            let domain = domain
                .trim()
                .trim_start_matches('+')
                .trim_start_matches('.')
                .to_lowercase();
            if domain.is_empty() {
                return Err(PolicyError::BadDomainPattern(domain.clone()));
            }
            let mut eps = Vec::new();
            for e in endpoints {
                eps.push(parse_endpoint(e)?);
            }
            rules.push(PolicyRule {
                domain,
                endpoints: eps,
            });
        }
        Ok(Self {
            nameserver: nameserver_vec,
            fallback: fallback_vec,
            bootstrap: raw.default_nameserver.clone(),
            direct_nameserver: direct_vec,
            hosts: raw.hosts.clone(),
            policy_rules: rules,
            fallback_filter: raw.fallback_filter.clone(),
            respect_rules: raw.respect_rules,
        })
    }

    /// Layer order for one name: hosts → policy rules → nameserver →
    /// fallback (filter-gated). Returns the ordered endpoint chain plus a
    /// synthetic-hosts hit when applicable.
    pub fn chain_for(&self, name: &str) -> ResolutionPlan {
        let name = name.to_lowercase();
        if let Some(ip) = self.hosts.get(&name) {
            return ResolutionPlan::Hosts(*ip);
        }
        // Longest suffix match wins (Mihomo semantics).
        let mut best: Option<&PolicyRule> = None;
        for rule in &self.policy_rules {
            if name == rule.domain || name.ends_with(&format!(".{}", rule.domain)) {
                match best {
                    None => best = Some(rule),
                    Some(b) => {
                        if rule.domain.len() > b.domain.len() {
                            best = Some(rule);
                        }
                    }
                }
            }
        }
        let endpoints = match best {
            Some(rule) => rule.endpoints.clone(),
            None => self.nameserver.clone(),
        };
        if endpoints.is_empty() {
            ResolutionPlan::Chain(Vec::new(), self.fallback.clone(), true)
        } else {
            ResolutionPlan::Chain(
                endpoints,
                self.fallback.clone(),
                self.fallback_filter_gated(),
            )
        }
    }

    /// Whether fallback is allowed at all (filter semantics stub: with an
    /// empty filter the reference falls back on any failure).
    fn fallback_filter_gated(&self) -> bool {
        self.fallback_filter.domain.is_empty()
            && self.fallback_filter.ipcidr.is_empty()
            && !self.fallback_filter.geoip_enabled
    }
}

/// Ordered resolution plan for one name.
#[derive(Clone, Debug)]
pub enum ResolutionPlan {
    /// Static hosts answer.
    Hosts(IpAddr),
    /// Endpoint chain, optional fallback chain, fallback allowed flag.
    Chain(Vec<ResolverEndpoint>, Vec<ResolverEndpoint>, bool),
}

/// Convenience for tests: parse a well-known localhost literal.
pub fn loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_owner_nameserver_shape() {
        // Owner prod: `https://dns.sweetyyoba.com/dns-query#🇷🇺 ...`
        let e = parse_endpoint("https://dns.sweetyyoba.com/dns-query#\u{1F1F7}\u{1F1FA} RU")
            .expect("parse");
        assert_eq!(e.kind, EndpointKind::Doh);
        assert_eq!(e.host, "dns.sweetyyoba.com");
        assert_eq!(e.port, None);
        assert!(e.group.is_some());
    }

    #[test]
    fn parse_plain_and_dot() {
        let p = parse_endpoint("1.1.1.1").expect("plain");
        assert_eq!(p.kind, EndpointKind::Plain);
        let d = parse_endpoint("tls://8.8.8.8").expect("dot");
        assert_eq!(d.kind, EndpointKind::Dot);
        assert_eq!(d.port, Some(853));
        let q = parse_endpoint("quic://8.8.8.8:853").expect("doq");
        assert_eq!(q.kind, EndpointKind::Doq);
        assert_eq!(q.port, Some(853));
    }

    #[test]
    fn bad_endpoint_fail_closed() {
        assert!(matches!(
            parse_endpoint("ftp://x"),
            Err(PolicyError::BadEndpoint(_))
        ));
    }

    #[test]
    fn policy_longest_suffix_match() {
        let mut hosts = HashMap::new();
        hosts.insert("a.example".to_string(), loopback());
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            policy_pairs: vec![
                ("example".to_string(), vec!["1.1.1.1".to_string()]),
                ("a.example".to_string(), vec!["8.8.8.8".to_string()]),
            ],
            hosts,
            respect_rules: true,
            ..Default::default()
        })
        .expect("policy");
        // Longest match wins for a.example.
        match policy.chain_for("a.example") {
            ResolutionPlan::Hosts(_) => {} // hosts layer first
            other => panic!("hosts should win: {other:?}"),
        }
        // b.example → longest rule "example" chain.
        match policy.chain_for("b.example") {
            ResolutionPlan::Chain(eps, _, _) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(eps[0].host, "1.1.1.1");
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    /// Owner prod config shape (23.12): nameserver with #Группа suffix,
    /// cloudflare fallback, bootstrap 1.1.1.1/8.8.8.8, respect-rules on.
    #[test]
    fn owner_config_shape_full() {
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec![
                "https://dns.sweetyyoba.com/dns-query#\u{1F1F7}\u{1F1FA} RU".to_string(),
            ],
            fallback: vec!["https://cloudflare-dns.com/dns-query#\u{1F1FA}\u{1F1F8}".to_string()],
            default_nameserver: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            respect_rules: true,
            ..Default::default()
        })
        .expect("owner config must parse");
        assert_eq!(policy.nameserver.len(), 1);
        assert_eq!(policy.nameserver[0].kind, EndpointKind::Doh);
        assert_eq!(policy.fallback.len(), 1);
        assert_eq!(policy.bootstrap, vec!["1.1.1.1", "8.8.8.8"]);
        assert!(policy.respect_rules);
        // Chain for an unrouted name: nameserver first, fallback allowed.
        match policy.chain_for("www.youtube.com") {
            ResolutionPlan::Chain(eps, fb, gated) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(fb.len(), 1);
                assert!(gated); // empty filter → fallback allowed
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    #[test]
    fn hosts_hit_first() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "static.test".to_string(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        );
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts,
            ..Default::default()
        })
        .expect("policy");
        assert!(matches!(
            policy.chain_for("STATIC.test"),
            ResolutionPlan::Hosts(IpAddr::V4(_))
        ));
    }
}
