//! Chain compilation and the first-match loop.
//!
//! Parity anchors (Mihomo v1.19.35, `af0c8cd6`):
//! - first match wins; the caller assembles the chain (enabled user rules
//!   first, then provider rules — docs/CONFIGURATION.md section 1);
//! - the tunnel keeps scanning rules after a `PASS` target match
//!   (`tunnel.go` `GetRules` continue);
//! - sub-rule sets are scanned independently and may not reference each
//!   other cyclically (`config.go` `verifySubRule`).
//!
//! Aeris additions (documented divergations): compile-time warnings for
//! rules positioned after `MATCH` (unreachable), inert reference types and
//! rules awaiting resources; the reference keeps such rules silent.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use crate::geodata::GeoData;
use crate::geodata::index::parse_geo_site_payload;
use crate::matcher::{MatchContext, match_rule};
use crate::metadata::Metadata;
use crate::provider::RuleProviderSet;
use crate::rule::{PASS_BUILTIN, ParseError, Rule, parse_line};

/// Provenance of a chain rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSource {
    /// User-owned rule (editor order, may be disabled upstream).
    User,
    /// Provider rule in its original order.
    Provider,
}

/// One input line of the chain with its provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRule {
    /// Original rule text, kept verbatim for diagnostics.
    pub text: String,
    /// Where the rule came from.
    pub source: RuleSource,
}

impl ChainRule {
    pub fn new(text: impl Into<String>, source: RuleSource) -> Self {
        Self {
            text: text.into(),
            source,
        }
    }
}

/// Why a compiled rule cannot fire or was skipped by the compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningKind {
    /// Positioned after a `MATCH` rule: can never fire.
    Unreachable,
    /// Reference-known type outside the approved Aeris subset: inert.
    UnsupportedMatcher,
    /// Geo/ASN rule awaiting its geodata resources: inert until loaded
    /// (stage 8, sub-item 3, slices B/C).
    RequiresResource,
    /// `RULE-SET` references a provider absent from the compiled set:
    /// the rule cannot match (reference parity: silent no-match; Aeris
    /// warns instead of hiding the gap).
    ProviderMissing,
}

/// Position of a warning: chain entry or sub-rule list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarningLocation {
    /// Index in the compiled chain.
    Chain(usize),
    /// Index inside a named sub-rule list.
    SubRule { set: String, index: usize },
}

/// A compile-time warning. Carries positions and type names only, never
/// profile values (Aeris logging policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub location: WarningLocation,
    pub kind: WarningKind,
    /// Rule type as written, uppercased.
    pub rule_type: String,
}

/// Chain compilation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// A rule line failed to parse.
    Rule {
        index: usize,
        source: RuleSource,
        reason: ParseError,
    },
    /// A `SUB-RULE` references a set name absent from `sub-rules`.
    SubRuleSetMissing {
        index: usize,
        source: RuleSource,
        set: String,
    },
    /// Sub-rule sets reference each other cyclically; members are the cycle
    /// path in reference order.
    SubRuleCycle { sets: Vec<String> },
    /// A `GEOIP` rule references a country absent from the injected
    /// geodata (reference parity: the `NewGEOIP` test load fails). Only
    /// checked in geodata mode; the mmdb mode performs no test load.
    /// `index` is the position within the rule list (chain entry, sub-rule
    /// list or provider classical list).
    GeoCountryMissing { index: usize, source: RuleSource },
    /// A `GEOSITE` payload grammar is invalid (dangling negation, empty
    /// list name — reference `LoadGeoSiteMatcher` rejects it at rule
    /// construction). Position semantics as [`Self::GeoCountryMissing`].
    GeoSitePayload { index: usize, source: RuleSource },
    /// A `GEOSITE` rule references a list absent from the injected
    /// geodata (reference parity: the `NewGEOSITE` test load fails).
    /// Position semantics as [`Self::GeoCountryMissing`].
    GeoSiteListMissing { index: usize, source: RuleSource },
    /// A referenced `GEOSITE` list carries data the succinct matcher could
    /// not compile (invalid domain pattern or regex — reference parity:
    /// the `NewGEOSITE` test load fails). Position semantics as
    /// [`Self::GeoCountryMissing`].
    GeoSiteListInvalid { index: usize, source: RuleSource },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule {
                index,
                source,
                reason,
            } => {
                write!(f, "rule {index:?} ({source:?}) rejected: {reason}")
            }
            Self::SubRuleSetMissing { index, source, set } => {
                write!(
                    f,
                    "rule {index:?} ({source:?}) references unknown sub-rule set {set:?}"
                )
            }
            Self::SubRuleCycle { sets } => {
                write!(f, "circular sub-rule references: {}", sets.join(" -> "))
            }
            Self::GeoCountryMissing { index, source } => {
                write!(
                    f,
                    "rule {index:?} ({source:?}) rejected: GEOIP country missing from geodata"
                )
            }
            Self::GeoSitePayload { index, source } => {
                write!(
                    f,
                    "rule {index:?} ({source:?}) rejected: GEOSITE payload grammar error"
                )
            }
            Self::GeoSiteListMissing { index, source } => {
                write!(
                    f,
                    "rule {index:?} ({source:?}) rejected: GEOSITE list missing from geodata"
                )
            }
            Self::GeoSiteListInvalid { index, source } => {
                write!(
                    f,
                    "rule {index:?} ({source:?}) rejected: GEOSITE list data invalid"
                )
            }
        }
    }
}

impl std::error::Error for CompileError {}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownType => f.write_str("unknown rule type"),
            Self::MissingPayload => f.write_str("missing rule payload"),
            Self::MissingTarget => f.write_str("missing rule target"),
            Self::BadCidr => f.write_str("invalid IP prefix"),
            Self::Logic(reason) => write!(f, "logic payload error: {reason}"),
            Self::LogicDepthExceeded => f.write_str("logic nesting depth exceeded"),
        }
    }
}

impl std::error::Error for ParseError {}

/// A first-match outcome: position, provenance, target and original text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision<'a> {
    /// Index of the matching rule in the chain.
    pub index: usize,
    /// Provenance of the matching rule.
    pub source: RuleSource,
    /// Target as written (built-in, group or proxy name). For `SUB-RULE`
    /// this is the target of the matched sub-rule inside its set.
    pub target: &'a str,
    /// Original rule text.
    pub rule: &'a str,
}

/// Domain resolution for `IP-CIDR` rules without `no-resolve`.
///
/// The integration layer bridges this synchronous hook to the Aeris DNS
/// orchestrator; returning `None` simply lets the rule not match (parity
/// with the reference: a failed resolution leaves the address invalid).
pub trait HostResolver {
    fn resolve(&mut self, domain: &str) -> Option<IpAddr>;
}

#[derive(Debug)]
struct Entry {
    rule: Rule,
    text: String,
    source: RuleSource,
}

/// A compiled immutable rule chain with its sub-rule sets, provider set,
/// geodata resources and warnings.
#[derive(Debug)]
pub struct RuleChain {
    entries: Vec<Entry>,
    sub_rules: BTreeMap<String, Vec<Rule>>,
    providers: RuleProviderSet,
    geo: GeoData,
    warnings: Vec<Warning>,
}

impl RuleChain {
    /// Compiles the chain without geodata resources: `GEOIP`/`GEOSITE`/
    /// `IP-ASN` rules stay inert (`RequiresResource` warnings, except
    /// `GEOIP,lan` which needs no resource). Use [`Self::compile_with_geo`]
    /// to activate geo matching.
    ///
    /// Otherwise identical to [`Self::compile_with_geo`] with an empty
    /// [`GeoData`].
    pub fn compile(
        chain: &[ChainRule],
        sub_rules: &BTreeMap<String, Vec<String>>,
        providers: &RuleProviderSet,
    ) -> Result<Self, CompileError> {
        Self::compile_with_geo(chain, sub_rules, providers, &GeoData::new())
    }

    /// Compiles the chain and the named sub-rule sets against the
    /// injected geodata resources.
    ///
    /// `chain` is the assembled order (enabled user rules first, then
    /// provider rules). `sub_rules` maps set names to their rule lines.
    /// `providers` is the compiled rule-provider set `RULE-SET` rules
    /// resolve through (an absent provider never matches and is reported
    /// as a `ProviderMissing` warning). `geo` carries the geodata
    /// resources (integration layer → engine): with a resource injected,
    /// geo rule references are validated against it with reference
    /// test-load parity (`NewGEOIP`/`NewGEOSITE` fail compilation on a
    /// missing country/list or invalid referenced list data); without it,
    /// geo rules stay inert behind `RequiresResource` warnings. Fails
    /// closed on malformed lines, unknown `SUB-RULE` set references,
    /// cyclic set references and failed geo validation.
    pub fn compile_with_geo(
        chain: &[ChainRule],
        sub_rules: &BTreeMap<String, Vec<String>>,
        providers: &RuleProviderSet,
        geo: &GeoData,
    ) -> Result<Self, CompileError> {
        let set_names: BTreeSet<String> = sub_rules.keys().cloned().collect();
        let mut sets: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
        for (name, lines) in sub_rules {
            let rules = compile_rules(lines, RuleSource::Provider, &set_names, 0)?;
            sets.insert(name.clone(), rules);
        }
        check_sub_rule_cycles(&sets)?;
        let mut entries = Vec::with_capacity(chain.len());
        for (index, chain_rule) in chain.iter().enumerate() {
            let rules = compile_rules(
                std::slice::from_ref(&chain_rule.text),
                chain_rule.source,
                &set_names,
                index,
            )?;
            entries.push(Entry {
                rule: rules.into_iter().next().expect("one line in, one rule out"),
                text: chain_rule.text.clone(),
                source: chain_rule.source,
            });
        }
        validate_geo_references(&entries, &sets, providers, geo)?;
        let warnings = collect_warnings(&entries, &sets, providers, geo);
        Ok(Self {
            entries,
            sub_rules: sets,
            providers: providers.clone(),
            geo: geo.clone(),
            warnings,
        })
    }

    /// Compile-time warnings in deterministic order (chain first, then
    /// sub-rule sets by name).
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// Number of chain entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the chain is empty (nothing can match).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// First-match loop. Returns the first rule that fires; a `PASS` target
    /// keeps the scan going (reference tunnel parity). `None` means no rule
    /// matched — the integration layer decides the fallback.
    ///
    /// `resolver` is consulted at most once per pass for `IP-CIDR` rules
    /// without `no-resolve` (reference helper parity).
    pub fn first_match(
        &self,
        md: &mut Metadata,
        resolver: Option<&mut dyn HostResolver>,
    ) -> Option<Decision<'_>> {
        let mut ctx = MatchContext {
            resolver,
            resolve_attempted: false,
            resolution_disabled: false,
        };
        for (index, entry) in self.entries.iter().enumerate() {
            let Some(target) = match_rule(
                &entry.rule,
                md,
                &mut ctx,
                &self.sub_rules,
                &self.providers,
                &self.geo,
            ) else {
                continue;
            };
            if target == PASS_BUILTIN {
                continue;
            }
            return Some(Decision {
                index,
                source: entry.source,
                target,
                rule: &entry.text,
            });
        }
        None
    }
}

fn compile_rules(
    lines: &[String],
    source: RuleSource,
    set_names: &BTreeSet<String>,
    base_index: usize,
) -> Result<Vec<Rule>, CompileError> {
    let mut rules = Vec::with_capacity(lines.len());
    for (offset, line) in lines.iter().enumerate() {
        let index = base_index + offset;
        let rule = parse_line(line).map_err(|reason| CompileError::Rule {
            index,
            source,
            reason,
        })?;
        let mut refs = Vec::new();
        rule.collect_sub_rule_refs(&mut refs);
        for reference in refs {
            if !set_names.contains(&reference) {
                return Err(CompileError::SubRuleSetMissing {
                    index,
                    source,
                    set: reference,
                });
            }
        }
        rules.push(rule);
    }
    Ok(rules)
}

/// Reference `verifySubRule` parity: cyclic sub-rule references are a
/// compile error. DFS with an explicit path for cycle reporting.
fn check_sub_rule_cycles(sets: &BTreeMap<String, Vec<Rule>>) -> Result<(), CompileError> {
    fn visit(
        name: &str,
        sets: &BTreeMap<String, Vec<Rule>>,
        state: &mut BTreeMap<String, u8>,
        path: &mut Vec<String>,
    ) -> Result<(), CompileError> {
        match state.get(name) {
            Some(1) => {
                let start = path.iter().position(|p| p == name).unwrap_or(0);
                let mut cycle = path[start..].to_vec();
                cycle.push(name.to_owned());
                return Err(CompileError::SubRuleCycle { sets: cycle });
            }
            Some(2) => return Ok(()),
            _ => {}
        }
        state.insert(name.to_owned(), 1);
        path.push(name.to_owned());
        // J (defensive, unreachable): `compile_rules` rejects every
        // sub-rule reference absent from `set_names` (`SubRuleSetMissing`)
        // before this walk starts, and `set_names` is exactly the key set
        // of `sets`, so every recursive call below finds the set; the
        // None path cannot be taken.
        if let Some(rules) = sets.get(name) {
            for rule in rules {
                let mut refs = Vec::new();
                rule.collect_sub_rule_refs(&mut refs);
                for reference in refs {
                    visit(&reference, sets, state, path)?;
                }
            }
        }
        path.pop();
        state.insert(name.to_owned(), 2);
        Ok(())
    }

    let mut state = BTreeMap::new();
    let mut path = Vec::new();
    for name in sets.keys() {
        visit(name, sets, &mut state, &mut path)?;
    }
    Ok(())
}

/// Reference test-load parity for geo rule references (slice B): with a
/// resource class injected, every `GEOIP`/`GEOSITE` reference is validated
/// (country present in the geodata index — `NewGEOIP` test load; list
/// present and its succinct group buildable — `NewGEOSITE` test load);
/// `IP-ASN` has no reference validation (the reference performs no test
/// load). Walks chain entries, sub-rule lists and provider classical
/// rules; nested logic rules recurse. Deterministic order: sub-rule lists
/// (sorted by name), chain entries (index order), providers (sorted by
/// name).
fn validate_geo_references(
    entries: &[Entry],
    sets: &BTreeMap<String, Vec<Rule>>,
    providers: &RuleProviderSet,
    geo: &GeoData,
) -> Result<(), CompileError> {
    for rules in sets.values() {
        for (index, rule) in rules.iter().enumerate() {
            validate_geo_tree(rule, geo, RuleSource::Provider, index)?;
        }
    }
    for (index, entry) in entries.iter().enumerate() {
        validate_geo_tree(&entry.rule, geo, entry.source, index)?;
    }
    for provider in providers.values() {
        if let Some(rules) = provider.classical_rules() {
            for (index, rule) in rules.iter().enumerate() {
                validate_geo_tree(rule, geo, RuleSource::Provider, index)?;
            }
        }
    }
    Ok(())
}

/// Validates the geo nodes of one rule tree (recursing through logic and
/// `SUB-RULE` payloads; set members are validated through `sets`).
fn validate_geo_tree(
    rule: &Rule,
    geo: &GeoData,
    source: RuleSource,
    index: usize,
) -> Result<(), CompileError> {
    match rule {
        Rule::GeoIp { payload, .. } => {
            // Only geodata mode test-loads (reference NewGEOIP parity:
            // the mmdb branch performs no lookup at construction).
            let Some(index_set) = geo.geoip() else {
                return Ok(());
            };
            let country = payload.to_lowercase();
            if country == "lan" {
                // Pseudo-rule: no resource involved.
                return Ok(());
            }
            // LoadGeoIPMatcher parity: one leading `!` is stripped before
            // the lookup ("!lan" therefore fails like any unknown country).
            let key = country.strip_prefix('!').unwrap_or(country.as_str());
            index_set
                .get(key)
                .map(|_| ())
                .ok_or(CompileError::GeoCountryMissing { index, source })
        }
        Rule::GeoSite { payload, .. } => {
            let Some(index_set) = geo.geosite() else {
                return Ok(());
            };
            let grammar = parse_geo_site_payload(payload)
                .map_err(|_| CompileError::GeoSitePayload { index, source })?;
            if index_set.list(&grammar.list_name).is_none() {
                return Err(CompileError::GeoSiteListMissing { index, source });
            }
            // Building the matcher validates every domain of the
            // (attribute-filtered) list, reference test-load parity.
            index_set
                .matcher(&grammar)
                .map(|_| ())
                .ok_or(CompileError::GeoSiteListInvalid { index, source })
        }
        // IP-ASN: no test load in the reference.
        Rule::IpAsn { .. } => Ok(()),
        Rule::And { rules, .. } | Rule::Or { rules, .. } => {
            for inner in rules {
                validate_geo_tree(inner, geo, source, index)?;
            }
            Ok(())
        }
        Rule::Not { rule: inner, .. } => validate_geo_tree(inner, geo, source, index),
        Rule::SubRule { rule: inner, .. } => validate_geo_tree(inner, geo, source, index),
        _ => Ok(()),
    }
}

/// Collects the resource needs of one rule tree as `(kind, type name)`
/// pairs (deduplicated, first-seen order). Nested inert matchers report
/// under their top-level entry. `RULE-SET` needs resolve against
/// `providers`: a present provider is an active rule, an absent one is a
/// `ProviderMissing` need. Geo rules report `RequiresResource` only while
/// their resource class is absent (slice B: an injected class activates
/// the rules; missing references fail compilation instead).
fn resource_needs(
    rule: &Rule,
    providers: &RuleProviderSet,
    geo: &GeoData,
    out: &mut Vec<(WarningKind, String)>,
) {
    let need = if matches!(rule, Rule::Unsupported { .. }) {
        Some((WarningKind::UnsupportedMatcher, rule.type_name().to_owned()))
    } else if let Rule::RuleSet { payload, .. } = rule {
        providers
            .get(payload)
            .is_none()
            .then(|| (WarningKind::ProviderMissing, rule.type_name().to_owned()))
    } else if rule.requires_resource() && !geo.satisfies(rule) {
        Some((WarningKind::RequiresResource, rule.type_name().to_owned()))
    } else {
        None
    };
    if let Some((kind, type_name)) = need
        && !out
            .iter()
            .any(|(seen_kind, seen)| *seen_kind == kind && *seen == type_name)
    {
        out.push((kind, type_name));
    }
    match rule {
        Rule::And { rules, .. } | Rule::Or { rules, .. } => {
            for inner in rules {
                resource_needs(inner, providers, geo, out);
            }
        }
        Rule::Not { rule: inner, .. } => resource_needs(inner, providers, geo, out),
        Rule::SubRule { rule: inner, .. } => resource_needs(inner, providers, geo, out),
        _ => {}
    }
}

fn push_need_warnings(
    warnings: &mut Vec<Warning>,
    location: WarningLocation,
    needs: &[(WarningKind, String)],
) {
    for (kind, type_name) in needs {
        warnings.push(Warning {
            location: location.clone(),
            kind: *kind,
            rule_type: type_name.clone(),
        });
    }
}

fn collect_warnings(
    entries: &[Entry],
    sets: &BTreeMap<String, Vec<Rule>>,
    providers: &RuleProviderSet,
    geo: &GeoData,
) -> Vec<Warning> {
    let mut warnings = Vec::new();
    let mut seen_match = false;
    for (index, entry) in entries.iter().enumerate() {
        if matches!(entry.rule, Rule::Match { .. }) {
            seen_match = true;
            continue;
        }
        if seen_match {
            warnings.push(Warning {
                location: WarningLocation::Chain(index),
                kind: WarningKind::Unreachable,
                rule_type: entry.rule.type_name().to_owned(),
            });
            continue;
        }
        let mut needs = Vec::new();
        resource_needs(&entry.rule, providers, geo, &mut needs);
        push_need_warnings(&mut warnings, WarningLocation::Chain(index), &needs);
    }
    for (name, rules) in sets {
        let mut seen_match = false;
        for (index, rule) in rules.iter().enumerate() {
            if matches!(rule, Rule::Match { .. }) {
                seen_match = true;
                continue;
            }
            if seen_match {
                warnings.push(Warning {
                    location: WarningLocation::SubRule {
                        set: name.clone(),
                        index,
                    },
                    kind: WarningKind::Unreachable,
                    rule_type: rule.type_name().to_owned(),
                });
                continue;
            }
            let mut needs = Vec::new();
            resource_needs(rule, providers, geo, &mut needs);
            push_need_warnings(
                &mut warnings,
                WarningLocation::SubRule {
                    set: name.clone(),
                    index,
                },
                &needs,
            );
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geodata::{
        GeoIpCidr, GeoIpEntry, GeoIpIndexSet, GeoSiteDomain, GeoSiteDomainKind, GeoSiteEntry,
        GeoSiteIndexSet,
    };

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

    fn compile(texts: &[&str], geo: &GeoData) -> Result<RuleChain, CompileError> {
        let rules: Vec<ChainRule> = texts
            .iter()
            .map(|text| ChainRule::new(*text, RuleSource::User))
            .collect();
        RuleChain::compile_with_geo(&rules, &BTreeMap::new(), &RuleProviderSet::new(), geo)
    }

    #[test]
    fn compile_error_display_parity() {
        // Every CompileError arm renders the reference-shaped message.
        assert_eq!(
            CompileError::Rule {
                index: 1,
                source: RuleSource::User,
                reason: ParseError::UnknownType,
            }
            .to_string(),
            "rule 1 (User) rejected: unknown rule type"
        );
        assert_eq!(
            CompileError::SubRuleSetMissing {
                index: 2,
                source: RuleSource::Provider,
                set: "gone".to_owned(),
            }
            .to_string(),
            "rule 2 (Provider) references unknown sub-rule set \"gone\""
        );
        assert_eq!(
            CompileError::SubRuleCycle {
                sets: vec!["a".to_owned(), "b".to_owned(), "a".to_owned()]
            }
            .to_string(),
            "circular sub-rule references: a -> b -> a"
        );
        assert_eq!(
            CompileError::GeoCountryMissing {
                index: 0,
                source: RuleSource::User
            }
            .to_string(),
            "rule 0 (User) rejected: GEOIP country missing from geodata"
        );
        assert_eq!(
            CompileError::GeoSitePayload {
                index: 0,
                source: RuleSource::User
            }
            .to_string(),
            "rule 0 (User) rejected: GEOSITE payload grammar error"
        );
        assert_eq!(
            CompileError::GeoSiteListMissing {
                index: 0,
                source: RuleSource::Provider
            }
            .to_string(),
            "rule 0 (Provider) rejected: GEOSITE list missing from geodata"
        );
        assert_eq!(
            CompileError::GeoSiteListInvalid {
                index: 0,
                source: RuleSource::Provider
            }
            .to_string(),
            "rule 0 (Provider) rejected: GEOSITE list data invalid"
        );

        // ParseError Display arms.
        assert_eq!(ParseError::UnknownType.to_string(), "unknown rule type");
        assert_eq!(
            ParseError::MissingPayload.to_string(),
            "missing rule payload"
        );
        assert_eq!(ParseError::MissingTarget.to_string(), "missing rule target");
        assert_eq!(ParseError::BadCidr.to_string(), "invalid IP prefix");
        assert_eq!(
            ParseError::Logic("boom".to_owned()).to_string(),
            "logic payload error: boom"
        );
        assert_eq!(
            ParseError::LogicDepthExceeded.to_string(),
            "logic nesting depth exceeded"
        );
    }

    #[test]
    fn chain_size_accessors() {
        let chain = compile(&["DOMAIN,a.com,Proxy", "MATCH,DIRECT"], &GeoData::new()).unwrap();
        assert_eq!(chain.len(), 2);
        assert!(!chain.is_empty());
        let empty = compile(&[], &GeoData::new()).unwrap();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
    }

    #[test]
    fn sub_rule_diamond_references_are_not_cycles() {
        // `s1` references `s2` twice: the second visit sees the completed
        // marker and returns without re-walking (reference parity — only
        // true cycles fail).
        let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        sets.insert("s2".to_owned(), vec!["DOMAIN,x.com,DIRECT".to_owned()]);
        sets.insert(
            "s1".to_owned(),
            vec![
                "SUB-RULE,(DOMAIN,a.com),s2".to_owned(),
                "SUB-RULE,(DOMAIN,b.com),s2".to_owned(),
            ],
        );
        let chain = [ChainRule::new(
            "SUB-RULE,(DOMAIN,a.com),s1",
            RuleSource::User,
        )];
        let compiled =
            RuleChain::compile_with_geo(&chain, &sets, &RuleProviderSet::new(), &GeoData::new());
        assert!(compiled.is_ok(), "{compiled:?}");
    }

    #[test]
    fn geoip_reference_validation_parity() {
        let geo = geo_us();
        // The `lan` pseudo-rule passes validation without a lookup.
        assert!(compile(&["GEOIP,LAN,Proxy"], &geo).is_ok());
        // A negated known country passes (`!` stripped before lookup).
        assert!(compile(&["GEOIP,!US,Proxy"], &geo).is_ok());
        // An unknown country fails the test load (reference parity).
        assert_eq!(
            compile(&["GEOIP,FR,Proxy"], &geo).expect_err("FR missing"),
            CompileError::GeoCountryMissing {
                index: 0,
                source: RuleSource::User
            }
        );
        // The mmdb mode performs no test load at construction.
        assert!(compile(&["GEOIP,FR,Proxy"], &GeoData::new()).is_ok());
    }

    #[test]
    fn geosite_reference_validation_parity() {
        let index = GeoSiteIndexSet::from_entries(vec![
            GeoSiteEntry {
                list_name: "category-ads".to_owned(),
                domains: vec![GeoSiteDomain {
                    kind: GeoSiteDomainKind::Full,
                    value: "ads.example.com".to_owned(),
                    attrs: Vec::new(),
                }],
            },
            GeoSiteEntry {
                list_name: "bad-list".to_owned(),
                domains: vec![GeoSiteDomain {
                    // Invalid pattern: the succinct matcher cannot compile.
                    kind: GeoSiteDomainKind::Domain,
                    value: "a..b".to_owned(),
                    attrs: Vec::new(),
                }],
            },
        ]);
        let geo = GeoData::new().with_geosite(index);
        // A known, compilable list passes.
        assert!(compile(&["GEOSITE,category-ads,Proxy"], &geo).is_ok());
        // A dangling negation fails the payload grammar.
        assert_eq!(
            compile(&["GEOSITE,!,Proxy"], &geo).expect_err("bad grammar"),
            CompileError::GeoSitePayload {
                index: 0,
                source: RuleSource::User
            }
        );
        // An absent list fails the test load.
        assert_eq!(
            compile(&["GEOSITE,missing-list,Proxy"], &geo).expect_err("absent list"),
            CompileError::GeoSiteListMissing {
                index: 0,
                source: RuleSource::User
            }
        );
        // A list whose data cannot compile fails validation.
        assert_eq!(
            compile(&["GEOSITE,bad-list,Proxy"], &geo).expect_err("invalid data"),
            CompileError::GeoSiteListInvalid {
                index: 0,
                source: RuleSource::User
            }
        );
        // With no geosite resource injected the rule stays inert (warned,
        // never a validation failure).
        assert!(compile(&["GEOSITE,anything,Proxy"], &GeoData::new()).is_ok());
    }

    #[test]
    fn duplicate_resource_needs_are_deduplicated() {
        // One logic tree carrying two identical geo needs: the warning is
        // reported once (first-seen dedup), exercising the dedup
        // predicate inside `resource_needs`.
        let chain = compile(&["AND,((GEOIP,US),(GEOIP,US)),Proxy"], &GeoData::new()).unwrap();
        let warnings = chain.warnings();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].kind, WarningKind::RequiresResource);
        assert_eq!(warnings[0].rule_type, "GEOIP");
    }
}
