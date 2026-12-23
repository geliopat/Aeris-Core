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

use crate::matcher::{MatchContext, match_rule};
use crate::metadata::Metadata;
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
    /// Geo/ASN/rule-set rule awaiting its resources: inert until loaded.
    RequiresResource,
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

/// A compiled immutable rule chain with its sub-rule sets and warnings.
#[derive(Debug)]
pub struct RuleChain {
    entries: Vec<Entry>,
    sub_rules: BTreeMap<String, Vec<Rule>>,
    warnings: Vec<Warning>,
}

impl RuleChain {
    /// Compiles the chain and the named sub-rule sets.
    ///
    /// `chain` is the assembled order (enabled user rules first, then
    /// provider rules). `sub_rules` maps set names to their rule lines.
    /// Fails closed on malformed lines, unknown `SUB-RULE` set references
    /// and cyclic set references.
    pub fn compile(
        chain: &[ChainRule],
        sub_rules: &BTreeMap<String, Vec<String>>,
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
        let warnings = collect_warnings(&entries, &sets);
        Ok(Self {
            entries,
            sub_rules: sets,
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
        };
        for (index, entry) in self.entries.iter().enumerate() {
            let Some(target) = match_rule(&entry.rule, md, &mut ctx, &self.sub_rules) else {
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

/// Collects inert type names of one rule tree (deduplicated, first-seen
/// order). Nested inert matchers report under their top-level entry.
fn inert_types(rule: &Rule, out: &mut Vec<String>) {
    if matches!(rule, Rule::Unsupported { .. }) || rule.requires_resource() {
        let name = rule.type_name();
        if !out.iter().any(|seen| seen == name) {
            out.push(name.to_owned());
        }
    }
    match rule {
        Rule::And { rules, .. } | Rule::Or { rules, .. } => {
            for inner in rules {
                inert_types(inner, out);
            }
        }
        Rule::Not { rule: inner, .. } => inert_types(inner, out),
        Rule::SubRule { rule: inner, .. } => inert_types(inner, out),
        _ => {}
    }
}

/// Which warning kind an inert rule type maps to.
fn inert_kind(type_name: &str) -> WarningKind {
    if matches!(type_name, "GEOIP" | "GEOSITE" | "IP-ASN" | "RULE-SET") {
        WarningKind::RequiresResource
    } else {
        WarningKind::UnsupportedMatcher
    }
}

fn collect_warnings(entries: &[Entry], sets: &BTreeMap<String, Vec<Rule>>) -> Vec<Warning> {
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
        let mut inert = Vec::new();
        inert_types(&entry.rule, &mut inert);
        for type_name in inert {
            warnings.push(Warning {
                location: WarningLocation::Chain(index),
                kind: inert_kind(&type_name),
                rule_type: type_name,
            });
        }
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
            let mut inert = Vec::new();
            inert_types(rule, &mut inert);
            for type_name in inert {
                warnings.push(Warning {
                    location: WarningLocation::SubRule {
                        set: name.clone(),
                        index,
                    },
                    kind: inert_kind(&type_name),
                    rule_type: type_name,
                });
            }
        }
    }
    warnings
}
