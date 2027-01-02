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
    // Strip the fragment suffix first (group name may contain '?');
    // the fragment grammar is SHARED with parse_endpoint (D13, срез
    // 12-38 — the module invariant «policy routing treats both
    // identically»: `&`-split, k=v params, last bare token wins).
    let (base, group, params) = match raw.split_once('#') {
        Some((b, g)) => {
            let (group, params) = crate::policy::split_fragment(g.trim());
            (b.trim(), group, params)
        }
        None => (raw, None, std::collections::BTreeMap::new()),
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
                path: None,
                group,
                params,
            });
        }
        return Err(PolicyError::BadEndpoint(raw.to_owned()));
    };
    // host[:port][/path]
    let (hostport, path_rest) = match rest.split_once('/') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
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
    // AUD-T2-07: DoH-семейство штампа несёт PATH (паритет
    // config.go:1244-1247); прочие виды пути несут (адрес эталона =
    // host:port). Query уже срезан выше (`?name=`/`?ip=` — только
    // диагностика).
    let path = if kind == EndpointKind::Doh {
        path_rest.filter(|p| !p.is_empty()).map(|p| format!("/{p}"))
    } else {
        None
    };
    Ok(ResolverEndpoint {
        kind,
        host,
        port,
        path,
        group,
        params,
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
        let q = parse_stamp("quic://8.8.8.8:8853").expect("quic");
        assert_eq!(q.port, Some(8853));
        let h3 = parse_stamp("h3://dns.google/dns-query").expect("h3");
        assert_eq!(h3.kind, EndpointKind::Doh);
    }

    #[test]
    fn doh_stamp_keeps_the_explicit_path() {
        // AUD-T2-07: DoH-штамп несёт путь (паритет
        // config.go:1244-1247); query в путь не входит (срезан
        // выше — `?name=`/`?ip=` только диагностика).
        let e = parse_stamp("dns+https://dns.example/one#RU").expect("parse");
        assert_eq!(e.path.as_deref(), Some("/one"));
        let q = parse_stamp("https://dns.google/dns-query?name=x").expect("parse");
        assert_eq!(q.path.as_deref(), Some("/dns-query"));
        let h3 = parse_stamp("h3://dns.google/alpha").expect("h3");
        assert_eq!(h3.path.as_deref(), Some("/alpha"));
        // Прочие виды пути несут (адрес эталона = host:port).
        let t = parse_stamp("tls://1.1.1.1/dot-path").expect("tls");
        assert_eq!(t.path, None);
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

    #[test]
    fn fragment_grammar_shared_with_policy() {
        // Module invariant: stamps and policy routing treat the
        // `#`-fragment identically (D13, срез 12-38 — shared
        // `split_fragment`: `&`-split, last bare token wins, k=v
        // params with SplitN(s, "=", 2) parity).
        let a = parse_stamp("dns+https://dns.example/dns-query#A&B&ip=1.2.3.4").expect("parse");
        let b = crate::policy::parse_endpoint("https://dns.example/dns-query#A&B&ip=1.2.3.4")
            .expect("parse");
        assert_eq!(a.group, b.group);
        assert_eq!(a.params, b.params);
        // Empty trailing token resets the name (shared edge case).
        let e = parse_stamp("tls://1.1.1.1#RU&").expect("parse");
        assert_eq!(e.group, None);
    }
}
