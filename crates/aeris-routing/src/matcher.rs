//! Match semantics for typed rules (reference parity: Mihomo v1.19.35
//! `rules/common/*` and `rules/logic/logic.go` at `af0c8cd6`).
//!
//! Notes:
//! - Process comparison uses ASCII case-insensitive equality; the reference
//!   uses Go `strings.EqualFold` (Unicode simple folding). Process names and
//!   paths are ASCII in practice on Windows; the divergence is accepted and
//!   documented (a Unicode-table dependency is not justified for it).
//! - The reference sub-rule scan recomputes nested `SUB-RULE` results
//!   (harmless duplication in `matchSubRules`); [`match_rule`] already
//!   recurses, so a single evaluation is equivalent.
//! - The reference `CheckPassRule` helper resolves named adapters through
//!   the proxy graph; Aeris validation rejects `PASS-RULE` targets, so the
//!   literal marker check below is defensive parity only.

use std::collections::BTreeMap;

use crate::engine::HostResolver;
use crate::geodata::GeoData;
use crate::geodata::index::{is_lan, parse_geo_site_payload};
use crate::metadata::Metadata;
use crate::provider::RuleProviderSet;
use crate::rule::{PASS_RULE_MARKER, Rule};

/// Per-pass match state. Parity with the reference tunnel helper: domain
/// resolution is attempted at most once per connection and the resolved
/// address is stored back into the metadata so later rules observe it.
pub(crate) struct MatchContext<'a> {
    pub(crate) resolver: Option<&'a mut dyn HostResolver>,
    pub(crate) resolve_attempted: bool,
    /// Provider-level resolution gating: the reference `RuleSet.Match`
    /// nulls `helper.ResolveIP` for the whole provider match when the
    /// `RULE-SET` rule carries `src` or `no-resolve`.
    pub(crate) resolution_disabled: bool,
}

impl MatchContext<'_> {
    /// Reference parity: `if !resolved && Host != "" && !DstIP.IsValid()`.
    pub(crate) fn ensure_resolved(&mut self, md: &mut Metadata) {
        if self.resolution_disabled || self.resolve_attempted {
            return;
        }
        let Some(domain) = md.domain().filter(|d| !d.is_empty()) else {
            return;
        };
        if md.dst_ip().is_some() {
            return;
        }
        self.resolve_attempted = true;
        if let Some(resolver) = self.resolver.as_mut()
            && let Some(ip) = resolver.resolve(domain)
        {
            md.set_dst_ip(ip);
        }
    }
}

/// Reference suffix parity: `HasSuffix(domain, "."+suffix) || domain == suffix`.
fn domain_suffix(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Evaluates one rule. `Some(target)` means matched; the returned target is
/// borrowed from the rule tree (or, for [`Rule::SubRule`], from the matched
/// sub-rule inside the named set — reference parity).
///
/// `geo` carries the injected geodata resources (slice B): geo rules whose
/// resource class is absent never match (compilation warned); a resource
/// present but a reference missing fails compilation before match time.
pub(crate) fn match_rule<'a>(
    rule: &'a Rule,
    md: &mut Metadata,
    ctx: &mut MatchContext<'_>,
    sets: &'a BTreeMap<String, Vec<Rule>>,
    providers: &'a RuleProviderSet,
    geo: &GeoData,
) -> Option<&'a str> {
    match rule {
        // Reference parity: the domain rules lowercase the query host at
        // match time (`strings.ToLower(metadata.RuleHost())`); payloads are
        // lowercased at compile time. Unicode-lowercase both sides
        // (`eq_ignore_ascii_case` would diverge on non-ASCII hosts).
        Rule::Domain { payload, target } => md
            .domain()
            .filter(|domain| domain.to_lowercase() == *payload)
            .map(|_| target.as_str()),
        Rule::DomainSuffix { payload, target } => md
            .domain()
            .filter(|domain| domain_suffix(&domain.to_lowercase(), payload))
            .map(|_| target.as_str()),
        Rule::DomainKeyword { payload, target } => md
            .domain()
            .filter(|domain| domain.to_lowercase().contains(payload.as_str()))
            .map(|_| target.as_str()),
        Rule::IpCidr {
            prefix,
            is_src,
            no_resolve,
            target,
        } => {
            // Reference parity: resolution is triggered only for
            // destination-based rules without `no-resolve`.
            if !*no_resolve && !*is_src {
                ctx.ensure_resolved(md);
            }
            let ip = if *is_src { md.src_ip() } else { md.dst_ip() };
            ip.filter(|ip| prefix.contains(*ip))
                .map(|_| target.as_str())
        }
        Rule::GeoIp {
            payload,
            is_src,
            no_resolve,
            target,
        } => {
            // Reference parity (rules/common/geoip.go): resolution only
            // for destination-based rules without `no-resolve`.
            if !*no_resolve && !*is_src {
                ctx.ensure_resolved(md);
            }
            let ip = if *is_src { md.src_ip() } else { md.dst_ip() };
            // Reference parity: an invalid (absent) address never matches;
            // NewGEOIP lowercases the payload at construction time.
            let ip = ip?;
            let country = payload.to_lowercase();
            if country == "lan" {
                // Pseudo-rule: no resource involved.
                return is_lan(ip).then_some(target.as_str());
            }
            // Mode determination (D-38): the injected resource decides.
            if let Some(index_set) = geo.geoip() {
                // Geodata mode: the cache check precedes the matcher and
                // a cached country short-circuits as a match.
                let cached = if *is_src {
                    md.src_geoip()
                } else {
                    md.dst_geoip()
                };
                if cached.is_some_and(|codes| codes.contains(&country)) {
                    return Some(target.as_str());
                }
                // LoadGeoIPMatcher parity: one leading `!` negates; the
                // country stays literal in the cache (the reference never
                // strips `!` outside the geodata loader).
                let (key, negate) = match country.strip_prefix('!') {
                    Some(rest) => (rest, true),
                    None => (country.as_str(), false),
                };
                // Compilation validated the reference; defensive miss.
                let index = index_set.get(key)?;
                let matched = if negate {
                    !index.contains(ip)
                } else {
                    index.contains(ip)
                };
                if matched {
                    if *is_src {
                        md.append_src_geoip(country);
                    } else {
                        md.append_dst_geoip(country);
                    }
                }
                return matched.then_some(target.as_str());
            }
            // mmdb mode: a non-nil cache short-circuits even when empty
            // (reference nil-check parity); otherwise the lookup result
            // (possibly empty) is stored for later rules.
            let mmdb = geo.geoip_mmdb()?;
            let cached = if *is_src {
                md.src_geoip()
            } else {
                md.dst_geoip()
            };
            if let Some(cached) = cached {
                return cached.contains(&country).then_some(target.as_str());
            }
            let codes = mmdb.lookup_code(ip);
            if *is_src {
                md.set_src_geoip(codes.clone());
            } else {
                md.set_dst_geoip(codes.clone());
            }
            codes.contains(&country).then_some(target.as_str())
        }
        Rule::GeoSite { payload, target } => {
            // Reference parity (rules/common/geosite.go): the host is
            // lowercased; an empty host never matches (even under `!`).
            let domain = md.domain().map(str::to_lowercase).unwrap_or_default();
            if domain.is_empty() {
                return None;
            }
            // Compilation parsed the same grammar and pre-built the
            // cached matcher; every defensive failure below is a
            // no-match (fail-closed).
            let index_set = geo.geosite()?;
            let Ok(grammar) = parse_geo_site_payload(payload) else {
                return None;
            };
            // The list existence was validated at compile time; the
            // matcher lookup is None only defensively.
            let matcher = index_set.matcher(&grammar)?;
            // Reference parity: the `!` wrapper inverts the whole result
            // (it lives outside the matcher cache).
            let matched = matcher.apply(&domain);
            (grammar.not != matched).then_some(target.as_str())
        }
        Rule::IpAsn {
            payload,
            is_src,
            no_resolve,
            target,
        } => {
            // Reference parity (rules/common/ipasn.go): resolution only
            // for destination-based rules without `no-resolve`.
            if !*no_resolve && !*is_src {
                ctx.ensure_resolved(md);
            }
            let ip = if *is_src { md.src_ip() } else { md.dst_ip() };
            // Reference parity: an invalid (absent) address never matches;
            // no test load — an unknown ASN simply never matches, and the
            // lookup record is written even on a miss.
            let ip = ip?;
            let db = geo.asn_db()?;
            let (asn, aso) = db.lookup_asn(ip);
            let record = format!("{asn} {aso}");
            if *is_src {
                md.set_src_ip_asn(record);
            } else {
                md.set_dst_ip_asn(record);
            }
            // Direct string equality: the payload is never normalised
            // (no "AS" stripping, no case folding).
            (payload.as_str() == asn).then_some(target.as_str())
        }
        Rule::RuleSet {
            payload,
            is_src,
            no_resolve,
            target,
        } => {
            // Reference parity (`rules/provider/rule_set.go`): an unknown
            // provider never matches; `src` swaps src/dst for the provider
            // match and disables resolution; `no-resolve` disables
            // resolution for the whole provider match.
            let provider = providers.get(payload)?;
            if *is_src {
                md.swap_src_dst();
            }
            let previous = ctx.resolution_disabled;
            if *is_src || *no_resolve {
                ctx.resolution_disabled = true;
            }
            let matched = provider.matches(md, ctx, providers, geo);
            ctx.resolution_disabled = previous;
            if *is_src {
                md.swap_src_dst();
            }
            matched.then_some(target.as_str())
        }
        Rule::ProcessName { payload, target } => md
            .process_name()
            .filter(|name| name.eq_ignore_ascii_case(payload))
            .map(|_| target.as_str()),
        Rule::ProcessPath { payload, target } => md
            .process_path()
            .filter(|path| path.eq_ignore_ascii_case(payload))
            .map(|_| target.as_str()),
        Rule::Network { network, target } => {
            // Reference parity (rules/common/network_type.go): the
            // protocol equality; an ABSENT network never matches (the
            // live pipeline always sets it — defensive divergence from
            // the reference zero-value quirk).
            (md.network() == Some(*network)).then_some(target.as_str())
        }
        Rule::DstPort { ranges, target } => {
            // Reference parity (rules/common/port.go): range membership
            // over DstPort; the empty range list is the wildcard ("*"
            // payload) — it matches any PRESENT port (an absent port
            // never matches — defensive divergence).
            let port = md.dst_port()?;
            (ranges.is_empty()
                || ranges
                    .iter()
                    .any(|&(start, end)| port >= start && port <= end))
            .then_some(target.as_str())
        }
        Rule::And { rules, target } => rules
            .iter()
            .all(|inner| match_rule(inner, md, ctx, sets, providers, geo).is_some())
            .then_some(target.as_str()),
        Rule::Or { rules, target } => rules
            .iter()
            .any(|inner| match_rule(inner, md, ctx, sets, providers, geo).is_some())
            .then_some(target.as_str()),
        Rule::Not {
            rule: inner,
            target,
        } => match_rule(inner, md, ctx, sets, providers, geo)
            .is_none()
            .then_some(target.as_str()),
        Rule::SubRule { rule: inner, set } => {
            if match_rule(inner, md, ctx, sets, providers, geo).is_some() {
                scan_sub_rule_set(set, md, ctx, sets, providers, geo)
            } else {
                None
            }
        }
        Rule::Match { target } => Some(target.as_str()),
        Rule::Unsupported { .. } => None,
    }
}

/// Reference `matchSubRules` parity: scan the named list; the first match
/// ends the scan, a `PASS-RULE` target keeps it going; no match yields None.
fn scan_sub_rule_set<'a>(
    set: &str,
    md: &mut Metadata,
    ctx: &mut MatchContext<'_>,
    sets: &'a BTreeMap<String, Vec<Rule>>,
    providers: &'a RuleProviderSet,
    geo: &GeoData,
) -> Option<&'a str> {
    for rule in sets.get(set)? {
        if let Some(target) = match_rule(rule, md, ctx, sets, providers, geo) {
            if target == PASS_RULE_MARKER {
                continue;
            }
            return Some(target);
        }
    }
    None
}
