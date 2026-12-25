//! DNS stamps (DNS-06, stage 7): compact URI form of a resolver endpoint
//! used across the proxy ecosystem (`dns+https://host/dns-query#Группа`,
//! `dns+tls://host`, `quic://host:853`, bare `1.1.1.1`). Parses into the
//! same [`ResolverEndpoint`] as the plain Mihomo form so policy routing
//! treats both identically. Owner decision 23.12: stamps are in scope.
//!
//! Accepts `dns+<scheme>://` and plain `<scheme>://` forms, bare IPs,
//! optional `#Группа` suffix and `?name=`/`?ip=` query hints (preserved
//! for diagnostics only, never used for resolution).

use crate::policy::{EndpointKind, PolicyError, ResolverEndpoint};

/// Parse a DNS stamp URI into a typed resolver endpoint. Accepts:
///
/// - `dns+<scheme>://...` (sing-box style),
/// - `<scheme>://...` (Mihomo style),
/// - bare IP (plain DNS),
///
/// with optional `#Группа` suffix and optional `?name=`/`?ip=` query
/// hints (ignored for resolution, preserved for diagnostics).
pub fn parse_stamp(raw: &str) -> Result<ResolverEndpoint, PolicyError> {
    let raw = raw.trim();
    // Strip #Группа suffix first (group name may contain '?').
    let (base, group) = match raw.split_once('#') {
        Some((b, g)) if !g.trim().is_empty() => (b.trim(), Some(g.trim().to_owned())),
        _ => (raw, None),
    };
    // Strip query string.
    let base = base.split(['?', '#']).next().unwrap_or(base).trim();
    // Normalize `dns+https://` → `https://` etc.
    let normalized = base.strip_prefix("dns+").unwrap_or(base);
    // Scheme dispatch.
    let (kind, rest) = if let Some(r) = normalized.strip_prefix("https://") {
        (EndpointKind::Doh, r)
    } else if let Some(r) = normalized.strip_prefix("tls://") {
        (EndpointKind::Dot, r)
    } else if let Some(r) = normalized.strip_prefix("dot://") {
        (EndpointKind::Dot, r)
    } else if let Some(r) = normalized.strip_prefix("quic://") {
        (EndpointKind::Doq, r)
    } else if let Some(r) = normalized.strip_prefix("h3://") {
        // HTTP/3 DoH variant (stage 7 DoH H3 slice).
        (EndpointKind::Doh, r)
    } else {
        // Bare IP → plain.
        if base.parse::<std::net::IpAddr>().is_ok() {
            return Ok(ResolverEndpoint {
                kind: EndpointKind::Plain,
                host: base.to_owned(),
                port: None,
                group,
            });
        }
        return Err(PolicyError::BadEndpoint(raw.to_owned()));
    };
    // host[:port][/path]
    let hostport = rest.split('/').next().unwrap_or(rest);
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse::<u16>().ok()),
        None => (hostport.to_owned(), None),
    };
    if host.is_empty() {
        return Err(PolicyError::BadEndpoint(raw.to_owned()));
    }
    let port = match kind {
        EndpointKind::Dot | EndpointKind::Doq => Some(port.unwrap_or(853)),
        _ => port,
    };
    Ok(ResolverEndpoint {
        kind,
        host,
        port,
        group,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_plus_https_stamp() {
        let e = parse_stamp("dns+https://dns.sweetyyoba.com/dns-query#RU").expect("parse");
        assert_eq!(e.kind, EndpointKind::Doh);
        assert_eq!(e.host, "dns.sweetyyoba.com");
        assert_eq!(e.group.as_deref(), Some("RU"));
    }

    #[test]
    fn plain_scheme_forms() {
        let t = parse_stamp("tls://1.1.1.1").expect("tls");
        assert_eq!(t.kind, EndpointKind::Dot);
        assert_eq!(t.port, Some(853));
        // D-54: the dot:// spelling maps to the same DoT kind.
        let d = parse_stamp("dot://1.0.0.1").expect("dot");
        assert_eq!(d.kind, EndpointKind::Dot);
        assert_eq!(d.host, "1.0.0.1");
        assert_eq!(d.port, Some(853));
        let q = parse_stamp("quic://8.8.8.8:8853").expect("quic");
        assert_eq!(q.port, Some(8853));
        let h3 = parse_stamp("h3://dns.google/dns-query").expect("h3");
        assert_eq!(h3.kind, EndpointKind::Doh);
    }

    #[test]
    fn bare_ip_and_query_hints() {
        let p = parse_stamp("1.1.1.1").expect("plain");
        assert_eq!(p.kind, EndpointKind::Plain);
        let with_query = parse_stamp("https://dns.google/dns-query?name=x").expect("query");
        assert_eq!(with_query.host, "dns.google");
    }

    #[test]
    fn bad_stamp_fail_closed() {
        assert!(parse_stamp("ftp://x").is_err());
        assert!(parse_stamp("https://").is_err());
        assert!(parse_stamp("").is_err());
    }
}
