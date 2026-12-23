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
use crate::metadata::Metadata;
use crate::rule::{PASS_RULE_MARKER, Rule};

/// Per-pass match state. Parity with the reference tunnel helper: domain
/// resolution is attempted at most once per connection and the resolved
/// address is stored back into the metadata so later rules observe it.
pub(crate) struct MatchContext<'a> {
    pub(crate) resolver: Option<&'a mut dyn HostResolver>,
    pub(crate) resolve_attempted: bool,
}

impl MatchContext<'_> {
    /// Reference parity: `if !resolved && Host != "" && !DstIP.IsValid()`.
    fn ensure_resolved(&mut self, md: &mut Metadata) {
        if self.resolve_attempted {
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
pub(crate) fn match_rule<'a>(
    rule: &'a Rule,
    md: &mut Metadata,
    ctx: &mut MatchContext<'_>,
    sets: &'a BTreeMap<String, Vec<Rule>>,
) -> Option<&'a str> {
    match rule {
        Rule::Domain { payload, target } => md
            .domain()
            .filter(|domain| *domain == payload.as_str())
            .map(|_| target.as_str()),
        Rule::DomainSuffix { payload, target } => md
            .domain()
            .filter(|domain| domain_suffix(domain, payload))
            .map(|_| target.as_str()),
        Rule::DomainKeyword { payload, target } => md
            .domain()
            .filter(|domain| domain.contains(payload.as_str()))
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
        // Deferred until geodata/rule-provider resources load
        // (stage 8, sub-item 3); compile emits RequiresResource warnings.
        Rule::GeoIp { .. } | Rule::GeoSite { .. } | Rule::IpAsn { .. } | Rule::RuleSet { .. } => {
            None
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
            .all(|inner| match_rule(inner, md, ctx, sets).is_some())
            .then_some(target.as_str()),
        Rule::Or { rules, target } => rules
            .iter()
            .any(|inner| match_rule(inner, md, ctx, sets).is_some())
            .then_some(target.as_str()),
        Rule::Not {
            rule: inner,
            target,
        } => match_rule(inner, md, ctx, sets)
            .is_none()
            .then_some(target.as_str()),
        Rule::SubRule { rule: inner, set } => {
            if match_rule(inner, md, ctx, sets).is_some() {
                scan_sub_rule_set(set, md, ctx, sets)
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
) -> Option<&'a str> {
    for rule in sets.get(set)? {
        if let Some(target) = match_rule(rule, md, ctx, sets) {
            if target == PASS_RULE_MARKER {
                continue;
            }
            return Some(target);
        }
    }
    None
}
