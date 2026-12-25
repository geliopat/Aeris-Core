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

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::engine::{ChainRule, HostResolver, RuleChain, RuleSource};
    use crate::geodata::test_builders::{build_asn_db, build_country_db};
    use crate::geodata::{
        GeoData, GeoIpCidr, GeoIpEntry, GeoIpIndexSet, GeoSiteDomain, GeoSiteDomainKind,
        GeoSiteEntry, GeoSiteIndexSet, Mmdb,
    };
    use crate::metadata::Metadata;
    use crate::provider::RuleProviderSet;
    use crate::rule::Rule;

    /// Resolves every host to the US geo block.
    struct UsResolver;

    impl HostResolver for UsResolver {
        fn resolve(&mut self, _domain: &str) -> Option<IpAddr> {
            let ip: IpAddr = "8.8.8.8".parse().unwrap();
            Some(ip)
        }
    }

    /// Geodata-mode bundle: only `US` (8.8.8.0/24) is indexed.
    fn geo_us() -> GeoData {
        let index = GeoIpIndexSet::from_entries(vec![GeoIpEntry {
            country_code: "US".to_owned(),
            cidrs: vec![GeoIpCidr {
                addr: "8.8.8.0".parse().unwrap(),
                prefix: 24,
            }],
            reverse_match: false,
        }]);
        GeoData::new().with_geoip(index)
    }

    fn compile(chain: &[&str], geo: &GeoData) -> RuleChain {
        let rules: Vec<ChainRule> = chain
            .iter()
            .map(|text| ChainRule::new(*text, RuleSource::User))
            .collect();
        RuleChain::compile_with_geo(&rules, &BTreeMap::new(), &RuleProviderSet::new(), geo)
            .expect("synthetic chain compiles")
    }

    /// Direct `match_rule` invocation for the defensive paths compilation
    /// never lets through (invalid grammar, missing list). The target is
    /// owned: the local sets/providers cannot anchor a borrowed lifetime.
    fn match_one(rule: &Rule, md: &mut Metadata, geo: &GeoData) -> Option<String> {
        let sets: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
        let providers = RuleProviderSet::new();
        let mut ctx = MatchContext {
            resolver: None,
            resolve_attempted: false,
            resolution_disabled: false,
        };
        match_rule(rule, md, &mut ctx, &sets, &providers, geo).map(str::to_owned)
    }

    #[test]
    fn geoip_geodata_mode_parity() {
        let geo = geo_us();
        let chain = compile(&["GEOIP,US,Proxy"], &geo);

        // Destination match: the country lands in the metadata cache.
        let mut md = Metadata::new().with_dst_ip("8.8.8.8".parse().unwrap());
        let decision = chain.first_match(&mut md, None).expect("US match");
        assert_eq!(decision.target, "Proxy");
        assert_eq!(md.dst_geoip(), Some(&["us".to_owned()][..]));

        // A non-matching address never matches and leaves no cache record.
        let mut md = Metadata::new().with_dst_ip("1.1.1.1".parse().unwrap());
        assert!(chain.first_match(&mut md, None).is_none());
        assert!(md.dst_geoip().is_none());

        // The cached country short-circuits the matcher: `de` is not
        // indexed at all (compilation would reject it), so only the cache
        // branch can produce a match.
        let mut md = Metadata::new().with_dst_ip("1.1.1.1".parse().unwrap());
        md.set_dst_geoip(vec!["de".to_owned()]);
        let rule = Rule::GeoIp {
            payload: "DE".to_owned(),
            is_src: false,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), Some("Proxy"));

        // Negation: `!US` matches everything outside the block and the
        // literal (un-stripped) country stays in the cache.
        let rule = Rule::GeoIp {
            payload: "!US".to_owned(),
            is_src: false,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_dst_ip("1.1.1.1".parse().unwrap());
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), Some("Proxy"));
        assert_eq!(md.dst_geoip(), Some(&["!us".to_owned()][..]));

        // Source axis: `src` reads src_ip and records into the src cache.
        let rule = Rule::GeoIp {
            payload: "US".to_owned(),
            is_src: true,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_src_ip("8.8.8.8".parse().unwrap());
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), Some("Proxy"));
        assert_eq!(md.src_geoip(), Some(&["us".to_owned()][..]));

        // An unknown country is a defensive index miss (compilation would
        // have rejected it; the direct call must stay None).
        let rule = Rule::GeoIp {
            payload: "FR".to_owned(),
            is_src: false,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_dst_ip("8.8.8.8".parse().unwrap());
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), None);

        // The `lan` pseudo-rule needs no resource.
        let rule = Rule::GeoIp {
            payload: "LAN".to_owned(),
            is_src: false,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_dst_ip("192.168.1.1".parse().unwrap());
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), Some("Proxy"));
        let mut md = Metadata::new().with_dst_ip("8.8.8.8".parse().unwrap());
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), None);
    }

    #[test]
    fn geoip_resolution_triggers_without_no_resolve() {
        // Destination-based GEOIP without `no-resolve` resolves the host
        // first (reference parity); the resolved address then matches.
        let geo = geo_us();
        let chain = compile(&["GEOIP,US,Proxy"], &geo);
        let mut md = Metadata::new().with_domain("anywhere.example");
        let mut resolver = UsResolver;
        let decision = chain
            .first_match(&mut md, Some(&mut resolver))
            .expect("resolved to the US block");
        assert_eq!(decision.target, "Proxy");
        let resolved: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(md.dst_ip(), Some(resolved));
    }

    #[test]
    fn geoip_mmdb_mode_and_cache_short_circuit() {
        let db = Mmdb::parse(&build_country_db()).expect("synthetic mmdb");
        let geo = GeoData::new().with_geoip_mmdb(db);
        let chain = compile(&["GEOIP,US,Proxy"], &geo);

        // First lookup stores the codes for later rules.
        let mut md = Metadata::new().with_dst_ip("8.8.8.8".parse().unwrap());
        let decision = chain.first_match(&mut md, None).expect("US match");
        assert_eq!(decision.target, "Proxy");
        assert_eq!(md.dst_geoip(), Some(&["us".to_owned()][..]));

        // A non-nil (even empty) cache short-circuits the mmdb lookup.
        let mut md = Metadata::new().with_dst_ip("8.8.8.8".parse().unwrap());
        md.set_dst_geoip(Vec::new());
        let rule = Rule::GeoIp {
            payload: "US".to_owned(),
            is_src: false,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), None);

        // Source axis stores into the src cache.
        let rule = Rule::GeoIp {
            payload: "US".to_owned(),
            is_src: true,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_src_ip("8.8.8.8".parse().unwrap());
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), Some("Proxy"));
        assert_eq!(md.src_geoip(), Some(&["us".to_owned()][..]));
    }

    #[test]
    fn geosite_arm_with_negation_and_defensive_paths() {
        let index = GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
            list_name: "category-ads".to_owned(),
            domains: vec![
                GeoSiteDomain {
                    kind: GeoSiteDomainKind::Full,
                    value: "ads.example.com".to_owned(),
                    attrs: Vec::new(),
                },
                GeoSiteDomain {
                    kind: GeoSiteDomainKind::Domain,
                    value: "tracker.net".to_owned(),
                    attrs: Vec::new(),
                },
            ],
        }]);
        let geo = GeoData::new().with_geosite(index);
        let chain = compile(
            &["GEOSITE,category-ads,Proxy", "GEOSITE,!category-ads,Direct"],
            &geo,
        );

        // Full (exact) match.
        let mut md = Metadata::new().with_domain("ads.example.com");
        let decision = chain.first_match(&mut md, None).expect("full match");
        assert_eq!(decision.target, "Proxy");

        // Domain (root suffix) match through a subdomain.
        let mut md = Metadata::new().with_domain("x.tracker.net");
        let decision = chain.first_match(&mut md, None).expect("domain match");
        assert_eq!(decision.target, "Proxy");

        // Negation wrapper inverts the whole result outside the cache.
        let mut md = Metadata::new().with_domain("good.org");
        let decision = chain.first_match(&mut md, None).expect("negated match");
        assert_eq!(decision.target, "Direct");

        // Defensive paths compilation never lets through: an invalid
        // payload grammar and a missing list both fail closed.
        let bad_grammar = Rule::GeoSite {
            payload: String::new(),
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_domain("ads.example.com");
        assert_eq!(match_one(&bad_grammar, &mut md, &geo).as_deref(), None);
        let missing_list = Rule::GeoSite {
            payload: "missing-list".to_owned(),
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_domain("ads.example.com");
        assert_eq!(match_one(&missing_list, &mut md, &geo).as_deref(), None);
    }

    #[test]
    fn ip_asn_arm_records_and_compares() {
        let db = Mmdb::parse(&build_asn_db(15169, "Google LLC")).expect("synthetic asn db");
        let geo = GeoData::new().with_asn_db(db);
        let chain = compile(&["IP-ASN,15169,Proxy", "IP-ASN,999,Direct"], &geo);

        // Match: the record is written and the payload compares verbatim.
        let mut md = Metadata::new().with_dst_ip("8.8.8.8".parse().unwrap());
        let decision = chain.first_match(&mut md, None).expect("ASN match");
        assert_eq!(decision.target, "Proxy");
        assert_eq!(md.dst_ip_asn(), "15169 Google LLC");

        // A wrong ASN never matches, but the record is still written.
        let chain_miss = compile(&["IP-ASN,999,Direct"], &geo);
        let mut md = Metadata::new().with_dst_ip("8.8.8.8".parse().unwrap());
        assert!(chain_miss.first_match(&mut md, None).is_none());
        assert_eq!(md.dst_ip_asn(), "15169 Google LLC");

        // Source axis records into the src slot.
        let rule = Rule::IpAsn {
            payload: "15169".to_owned(),
            is_src: true,
            no_resolve: false,
            target: "Proxy".to_owned(),
        };
        let mut md = Metadata::new().with_src_ip("8.8.8.8".parse().unwrap());
        assert_eq!(match_one(&rule, &mut md, &geo).as_deref(), Some("Proxy"));
        assert_eq!(md.src_ip_asn(), "15169 Google LLC");
    }
}
