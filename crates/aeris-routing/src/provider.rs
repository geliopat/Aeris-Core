//! Rule providers: model, payload parsing and provider-side matching.
//!
//! Reference parity anchors (Mihomo v1.19.35, `af0c8cd6`):
//! - `rules/provider/provider.go` — the format dispatch and the
//!   line-based YAML/text extraction state machine (head detection with
//!   the `  - ''` probe line, comment rules, silent line skips, persisted
//!   decode state);
//! - `rules/provider/classical_strategy.go`, `domain_strategy.go`,
//!   `ipcidr_strategy.go` — the three behaviors and their match rules;
//! - `constant/provider/interface.go` — behavior/format vocabularies;
//! - `component/trie` domain-set pattern semantics and `component/cidr`
//!   prefix-set semantics on the matching side.
//!
//! Aeris structure: the engine stays pure and synchronous — payload
//! bytes or inline lines are handed in by the integration layer (file
//! and HTTP vehicles, caching and refresh are integration concerns);
//! this module owns the parsing semantics, the compiled strategies and
//! their match. A `RULE-SET` rule resolves its provider through the
//! chain-level [`RuleProviderSet`]; an unknown provider never matches
//! (reference parity) and the compiler reports it as a warning.
//!
//! Documented divergations:
//! - YAML decoding uses the workspace-pinned `serde-saphyr` (same pin
//!   and options as `aeris-config`) instead of go-yaml v3; exotic
//!   documents (anchors/aliases, multi-document streams, the partial
//!   decode state a failed go-yaml unmarshal can leave behind) may
//!   differ. Realistic provider files parse identically (oracle-checked).
//! - Invalid UTF-8 payload fails compilation fail-closed instead of the
//!   reference's per-line garbage skips.
//! - The reference CIDR-set `Merge()` is skipped: containment is
//!   invariant under range merging.
//! - Domain queries are compared literally after Unicode lowercasing;
//!   queries containing an empty label (trailing or doubled dots) never
//!   match — the reference walk on such inputs is implementation-defined
//!   (byte-reversal and wildcard-cursor artifacts), realistic hosts are
//!   unaffected, and rejection is the fail-safe direction.
//! - MRS IP bodies: the reference `IsContain` binary-searches the range
//!   list, which is only sound because the writer merges (sorts) ranges
//!   before encoding. Aeris checks containment directly over the
//!   decomposed prefixes — identical results for writer-produced files,
//!   well-defined results for hand-crafted unsorted ones. Invalid ranges
//!   (mixed families, `from > to`) never match, matching the reference's
//!   `IPRange.IsValid` gate.
//! - MRS domain bodies: reconstructed patterns must already be
//!   lowercased and wildcard-clean (the writer lowercases at insert and
//!   never stores a stray `+`/`*` label); anything else fails closed as
//!   body corruption instead of being silently normalized.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::geodata::{BEHAVIOR_DOMAIN, BEHAVIOR_IPCIDR, MrsBody, MrsError, decode_mrs};
use crate::matcher::{MatchContext, match_rule};
use crate::metadata::Metadata;
use crate::rule::{CidrPrefix, Rule, parse_classical_entry};

/// Provider payload format (reference `constant/provider` `RuleFormat`).
///
/// The empty spelling is the reference default (YAML).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormat {
    Yaml,
    Text,
    Mrs,
}

/// [`RuleFormat::parse`] failure. Carries no profile value (Aeris
/// logging policy); the integration layer knows which field failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormatError {
    Unsupported,
}

impl RuleFormat {
    /// Reference `ParseRuleFormat` parity: `""`/`"yaml"`/`"text"`/`"mrs"`;
    /// anything else fails closed.
    pub fn parse(text: &str) -> Result<Self, RuleFormatError> {
        match text {
            "" | "yaml" => Ok(Self::Yaml),
            "text" => Ok(Self::Text),
            "mrs" => Ok(Self::Mrs),
            _ => Err(RuleFormatError::Unsupported),
        }
    }

    /// The reference spelling of the format.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Text => "text",
            Self::Mrs => "mrs",
        }
    }
}

impl fmt::Display for RuleFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("unsupported rule-provider format"),
        }
    }
}

impl std::error::Error for RuleFormatError {}

/// Provider behavior (reference `constant/provider` `RuleBehavior`).
///
/// The reference vocabulary is case-sensitive and mandatory: an empty or
/// unknown behavior fails config parsing (`ParseBehavior`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleBehavior {
    Domain,
    IpCidr,
    Classical,
}

/// [`RuleBehavior::parse`] failure; carries no profile value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleBehaviorError {
    Unsupported,
}

impl RuleBehavior {
    /// Reference `ParseBehavior` parity: `domain`/`ipcidr`/`classical`;
    /// anything else (including the empty string) fails closed.
    pub fn parse(text: &str) -> Result<Self, RuleBehaviorError> {
        match text {
            "domain" => Ok(Self::Domain),
            "ipcidr" => Ok(Self::IpCidr),
            "classical" => Ok(Self::Classical),
            _ => Err(RuleBehaviorError::Unsupported),
        }
    }

    /// The reference spelling of the behavior.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

impl fmt::Display for RuleBehaviorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("unsupported rule-provider behavior"),
        }
    }
}

impl std::error::Error for RuleBehaviorError {}

/// Provider compilation failure. Carries no profile value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// YAML payload without a `payload:`/`rules:` head where the
    /// reference fails (`ErrNoPayload`: last line lacks a newline and no
    /// head was established).
    NoPayload,
    /// Payload is not valid UTF-8 (Aeris fail-closed divergence).
    InvalidEncoding,
    /// `mrs` binary payload failure; carries the reader taxonomy
    /// ([`MrsError`]), which likewise carries no profile value.
    Mrs(MrsError),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPayload => f.write_str("rule-provider payload has no payload/rules head"),
            Self::InvalidEncoding => f.write_str("rule-provider payload is not valid UTF-8"),
            Self::Mrs(error) => write!(f, "mrs rule-provider payload: {error}"),
        }
    }
}

impl std::error::Error for ProviderError {}

/// Compile-time counters of one provider payload. Mirrors the reference
/// strategy `Count()` (`inserted`) plus the skip side the reference only
/// logs (`skipped`): invalid domains/CIDRs and unparsable classical
/// entries are skipped silently there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProviderStats {
    /// Entries accepted into the strategy (reference `Count()`).
    pub inserted: usize,
    /// Entries skipped during insertion (invalid pattern/CIDR/entry).
    pub skipped: usize,
}

// ---------------------------------------------------------------------------
// Domain patterns (reference `component/trie` domain-set semantics)
// ---------------------------------------------------------------------------

/// Why a domain pattern was rejected. Carries no profile value; positions
/// are fixed variants, not the offending string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DomainPatternError {
    Empty,
    TrailingDot,
    Whitespace,
    EmptyLabel,
    WildcardPlacement,
}

/// One normalized pattern label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PatternLabel {
    Literal(String),
    /// `*` — matches exactly one label of the query.
    Star,
}

/// A normalized domain pattern.
///
/// `suffix` patterns come from the `+.X` / `.X` shorthand: they match
/// queries strictly deeper than the pattern tail (`+` consumes the whole
/// remaining label run, dots included). The `+.X` shorthand additionally
/// stores an exact `X` pattern (reference `DomainSetBuilder.Insert`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DomainPattern {
    suffix: bool,
    labels: Vec<PatternLabel>,
}

impl DomainPattern {
    fn matches(&self, query_labels: &[&str]) -> bool {
        if self.suffix {
            if query_labels.len() <= self.labels.len() {
                return false;
            }
            let tail = &query_labels[query_labels.len() - self.labels.len()..];
            self.match_labels(tail)
        } else {
            query_labels.len() == self.labels.len() && self.match_labels(query_labels)
        }
    }

    fn match_labels(&self, query_labels: &[&str]) -> bool {
        self.labels
            .iter()
            .zip(query_labels)
            .all(|(label, query)| match label {
                PatternLabel::Star => true,
                PatternLabel::Literal(expected) => expected == query,
            })
    }
}

/// A compiled domain pattern set (reference `trie.DomainSet` semantics).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DomainSet {
    patterns: Vec<DomainPattern>,
}

impl DomainSet {
    /// Reference `DomainSetBuilder.Insert` parity for one entry.
    pub(crate) fn insert(&mut self, entry: &str) -> Result<(), DomainPatternError> {
        let parts = valid_and_split_domain(entry)?;
        if parts[0] == "+" {
            // "+.X": exact X and suffix +.X (two patterns).
            self.push_pattern(false, &parts[1..]);
            self.push_pattern(true, &parts[1..]);
        } else if parts[0].is_empty() {
            // ".X": dot-wildcard shorthand for "+.X" (suffix only).
            self.push_pattern(true, &parts[1..]);
        } else {
            self.push_pattern(false, &parts);
        }
        Ok(())
    }

    fn push_pattern(&mut self, suffix: bool, parts: &[String]) {
        let labels = parts
            .iter()
            .map(|part| {
                if part == "*" {
                    PatternLabel::Star
                } else {
                    PatternLabel::Literal(part.clone())
                }
            })
            .collect();
        self.patterns.push(DomainPattern { suffix, labels });
    }

    /// Reference `DomainSet.Has` parity for an already-lowercased query.
    pub(crate) fn has(&self, query: &str) -> bool {
        let query_labels: Vec<&str> = query.split('.').collect();
        // Documented divergence: empty labels (trailing/doubled dots)
        // never match; the reference walk on such inputs is
        // implementation-defined.
        if query_labels.iter().any(|label| label.is_empty()) {
            return false;
        }
        self.patterns
            .iter()
            .any(|pattern| pattern.matches(&query_labels))
    }
}

/// Reference `ValidAndSplitDomain` parity: lowercase, split on dots,
/// reject trailing dots, leading/trailing whitespace (Unicode), empty
/// labels after the first, misplaced `+`/`*` wildcards.
fn valid_and_split_domain(domain: &str) -> Result<Vec<String>, DomainPatternError> {
    if domain.is_empty() {
        return Err(DomainPatternError::Empty);
    }
    if domain.ends_with('.') {
        return Err(DomainPatternError::TrailingDot);
    }
    if domain.chars().next().is_some_and(|c| c.is_whitespace())
        || domain.chars().last().is_some_and(|c| c.is_whitespace())
    {
        return Err(DomainPatternError::Whitespace);
    }
    let lowered = domain.to_lowercase();
    let parts: Vec<&str> = lowered.split('.').collect();
    if parts.len() == 1 {
        if parts[0].is_empty() {
            // Defensive only: a single empty part requires an empty
            // domain, which the early check above already rejects.
            return Err(DomainPatternError::Empty);
        }
    } else if parts[1..].iter().any(|part| part.is_empty()) {
        return Err(DomainPatternError::EmptyLabel);
    }
    for (index, part) in parts.iter().enumerate() {
        if part.contains('+') && (*part != "+" || index != 0 || parts.len() == 1) {
            return Err(DomainPatternError::WildcardPlacement);
        }
        if part.contains('*') && *part != "*" {
            return Err(DomainPatternError::WildcardPlacement);
        }
    }
    Ok(parts.iter().map(|part| (*part).to_owned()).collect())
}

// ---------------------------------------------------------------------------
// Compiled strategies
// ---------------------------------------------------------------------------

/// A compiled provider strategy (reference `ruleStrategy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuleSetStrategy {
    Classical(Vec<Rule>),
    Domain(DomainSet),
    IpCidr(Vec<CidrPrefix>),
}

impl RuleSetStrategy {
    /// Reference strategy `Match` parity. Resolution gating: the
    /// reference `RuleSet.Match` nulls `helper.ResolveIP` for the whole
    /// provider match when the rule carries `src`/`no-resolve`; the
    /// caller (matcher) sets [`MatchContext::resolution_disabled`]
    /// around this call.
    pub(crate) fn matches(
        &self,
        md: &mut Metadata,
        ctx: &mut MatchContext<'_>,
        providers: &RuleProviderSet,
        geo: &crate::geodata::GeoData,
    ) -> bool {
        match self {
            // Classical entries never contain SUB-RULE (rejected at
            // parse), so the sub-rule set map stays empty; nested
            // RULE-SET inside logic groups resolves through the
            // chain-level provider set (reference parity).
            Self::Classical(rules) => {
                let empty: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
                rules
                    .iter()
                    .any(|rule| match_rule(rule, md, ctx, &empty, providers, geo).is_some())
            }
            // Reference parity: `strings.ToLower(metadata.RuleHost())`
            // before `DomainSet.Has`.
            Self::Domain(set) => md
                .domain()
                .is_some_and(|domain| set.has(&domain.to_lowercase())),
            Self::IpCidr(prefixes) => {
                ctx.ensure_resolved(md);
                md.dst_ip()
                    .is_some_and(|ip| prefixes.iter().any(|prefix| prefix.contains(ip)))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Payload parsing (reference `rulesParse` state machine)
// ---------------------------------------------------------------------------

/// Splits payload text into lines the way the reference byte scan does:
/// lines keep their trailing `\n`; the final line may lack one; an empty
/// buffer yields no lines.
fn payload_lines(text: &str) -> Vec<(&str, bool)> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match rest.find('\n') {
            Some(index) => {
                lines.push((&rest[..=index], true));
                rest = &rest[index + 1..];
            }
            None => {
                lines.push((rest, false));
                break;
            }
        }
    }
    lines
}

/// Per-block decode budget. Provider blocks are head + one line; the
/// caps mirror `aeris-config`'s defensive posture (bounded parsing of
/// hostile input).
const MAX_BLOCK_DEPTH: usize = 48;
const MAX_BLOCK_SCALAR_BYTES: usize = 1024 * 1024;

fn decode_block(block: &str) -> Option<Value> {
    let mut budget = serde_saphyr::Budget::default();
    budget.max_inclusion_depth = 0;
    budget.max_documents = 1;
    budget.max_depth = MAX_BLOCK_DEPTH;
    budget.flow_nesting_limit = MAX_BLOCK_DEPTH;
    budget.max_total_scalar_bytes = MAX_BLOCK_SCALAR_BYTES;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);
    options.reject_unsupported_tags = true;
    options.reject_tagged_field_names = true;
    options.non_finite_float_policy = serde_saphyr::NonFiniteFloatPolicy::Reject;
    // Scalar-resolution parity settings identical to aeris-config.
    options.strict_booleans = true;
    options.legacy_octal_numbers = true;
    options.with_snippet = false;
    serde_saphyr::from_str_with_options(block, options).ok()
}

/// Extracts the `rules`/`payload` keys of a decoded block.
///
/// `Ok((None, _))`/`Ok((_, None))`: key absent (reference: the field
/// keeps its previous value — go-yaml does not zero absent keys).
/// `Err(_)`: key present but not a sequence of strings (reference:
/// unmarshal type error — the line is skipped, state persists).
type PayloadKeys = (Option<Vec<String>>, Option<Vec<String>>);

fn extract_payload_keys(value: &Value) -> Result<PayloadKeys, ()> {
    let map = value.as_object().ok_or(())?;
    let rules = match map.get("rules") {
        None => None,
        Some(value) => Some(string_sequence(value)?),
    };
    let payload = match map.get("payload") {
        None => None,
        Some(value) => Some(string_sequence(value)?),
    };
    Ok((rules, payload))
}

fn string_sequence(value: &Value) -> Result<Vec<String>, ()> {
    // Reference parity (go-yaml v3 probe): a present key with a null value
    // (implicit `payload:` or explicit `payload: null`) clears the field to
    // an empty sequence — no error. Only an absent key leaves the previous
    // (stale) state untouched; a non-sequence value is a decode error.
    if value.is_null() {
        return Ok(Vec::new());
    }
    value
        .as_array()
        .ok_or(())?
        .iter()
        .map(|item| item.as_str().map(str::to_owned).ok_or(()))
        .collect()
}

/// Reference `rulesParse` YamlRule branch parity, line by line.
fn parse_yaml_payload(text: &str, builder: &mut StrategyBuilder) -> Result<(), ProviderError> {
    let mut head: Option<String> = None;
    // Decode state persists across lines (reference: the go-yaml schema
    // is allocated once and not re-zeroed).
    let mut schema_rules: Vec<String> = Vec::new();
    let mut schema_payload: Vec<String> = Vec::new();

    for (line, has_newline) in payload_lines(text) {
        // ErrNoPayload quirk: the reference checks when the final line
        // lacks a newline and no head was established yet — before
        // processing that line.
        if !has_newline && head.is_none() {
            return Err(ProviderError::NoPayload);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match head.as_ref() {
            None => {
                // Head detection: candidate line plus the reference's
                // `  - ''` probe item.
                let probe = format!("{line}  - ''");
                let Some(value) = decode_block(&probe) else {
                    continue;
                };
                let Ok((rules, payload)) = extract_payload_keys(&value) else {
                    continue;
                };
                if let Some(rules) = rules {
                    schema_rules = rules;
                }
                if let Some(payload) = payload {
                    schema_payload = payload;
                }
                if !schema_rules.is_empty() || !schema_payload.is_empty() {
                    head = Some(line.to_owned());
                }
                // Not found: the reference resets the buffer; decode
                // state persists (parity).
            }
            Some(head_line) => {
                let block = format!("{head_line}{line}");
                let Some(value) = decode_block(&block) else {
                    continue;
                };
                let Ok((rules, payload)) = extract_payload_keys(&value) else {
                    continue;
                };
                if let Some(rules) = rules {
                    schema_rules = rules;
                }
                if let Some(payload) = payload {
                    schema_payload = payload;
                }
                // Reference extraction order: rules first, payload
                // overrides when non-empty.
                let mut candidate = "";
                if !schema_rules.is_empty() {
                    candidate = &schema_rules[0];
                }
                if !schema_payload.is_empty() {
                    candidate = &schema_payload[0];
                }
                if candidate.is_empty() {
                    continue;
                }
                builder.insert(candidate);
            }
        }
    }
    Ok(())
}

/// Reference `rulesParse` TextRule branch parity: trim each line, skip
/// empty lines and `#` / `//` comments, insert the rest verbatim.
fn parse_text_payload(text: &str, builder: &mut StrategyBuilder) {
    for (line, _) in payload_lines(text) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        builder.insert(trimmed);
    }
}

// ---------------------------------------------------------------------------
// MRS integration (stage 8, sub-item 3, slice C)
// ---------------------------------------------------------------------------

/// Reference `Foreach` conversion of one internal domain key plus the
/// Aeris fail-closed validation layer:
///
/// 1. strip one trailing `+` marker and reverse back to domain order
///    (reference `utils.Reverse(strings.TrimSuffix(key, '+'))`);
/// 2. require valid UTF-8;
/// 3. reject any remaining `+` — the reference `Has` treats a stray `+`
///    label as match-anything, which the pattern model cannot represent;
///    writer-produced keys never carry one;
/// 4. require the stored form to be already lowercased (the writer
///    lowercases at insert);
/// 5. run the shared pattern validator.
fn mrs_pattern_from_key(key: &[u8]) -> Result<String, ()> {
    let trimmed = key.strip_suffix(b"+").unwrap_or(key);
    let mut reversed = trimmed.to_vec();
    reversed.reverse();
    let pattern = std::str::from_utf8(&reversed).map_err(|_| ())?;
    if pattern.contains('+') || pattern != pattern.to_lowercase() {
        return Err(());
    }
    valid_and_split_domain(pattern).map_err(|_| ())?;
    Ok(pattern.to_owned())
}

/// Decomposes one inclusive IP range into the minimal aligned prefix list
/// covering it exactly (reference parity: containment over the range is
/// containment over the decomposition). Returns `None` for ranges the
/// reference deems invalid (mixed families, `from > to`) — such ranges
/// never match (`IPRange.IsValid` gate).
fn range_to_prefixes(from: IpAddr, to: IpAddr) -> Option<Vec<CidrPrefix>> {
    match (from, to) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut prefixes = Vec::new();
            // u64 arithmetic: `cur` stays within 2^32; `trailing_zeros(0)`
            // = 64 is capped by `max_k` (<= 32) below.
            let mut cur = u32::from(a) as u64;
            let end = u32::from(b) as u64;
            if cur > end {
                return None;
            }
            while cur <= end {
                let align = cur.trailing_zeros();
                // Largest block with 2^k - 1 <= end - cur.
                let room = (end - cur) + 1; // <= 2^32, fits u64
                let max_k = 63 - room.leading_zeros();
                let block_bits = align.min(max_k);
                let addr = IpAddr::V4(Ipv4Addr::from(cur as u32));
                prefixes.push(CidrPrefix::from_aligned(addr, (32 - block_bits) as u8)?);
                if block_bits == 32 {
                    break; // Whole space covered.
                }
                cur += 1u64 << block_bits;
            }
            Some(prefixes)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut prefixes = Vec::new();
            let mut cur = u128::from(a);
            let end = u128::from(b);
            if cur > end {
                return None;
            }
            while cur <= end {
                let align = cur.trailing_zeros();
                let slack = end - cur;
                // Largest block with 2^k - 1 <= slack; slack + 1 can
                // reach 2^128 only when slack is maximal.
                let max_k = if slack == u128::MAX {
                    128
                } else {
                    127 - (slack + 1).leading_zeros()
                };
                let block_bits = align.min(max_k);
                let addr = IpAddr::V6(Ipv6Addr::from(cur));
                prefixes.push(CidrPrefix::from_aligned(addr, (128 - block_bits) as u8)?);
                if block_bits == 128 {
                    break; // Whole space covered.
                }
                cur += 1u128 << block_bits;
            }
            Some(prefixes)
        }
        // Mixed families: reference `IPRange.IsValid` rejects (BitLen
        // mismatch); such ranges never match.
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

/// Accumulates entries of one behavior during payload parsing.
struct StrategyBuilder {
    behavior: RuleBehavior,
    classical: Vec<Rule>,
    domains: DomainSet,
    cidrs: Vec<CidrPrefix>,
    inserted: usize,
    skipped: usize,
}

impl StrategyBuilder {
    fn new(behavior: RuleBehavior) -> Self {
        Self {
            behavior,
            classical: Vec::new(),
            domains: DomainSet::default(),
            cidrs: Vec::new(),
            inserted: 0,
            skipped: 0,
        }
    }

    /// Reference strategy `Insert` parity: invalid entries are skipped
    /// (the reference logs a warning; Aeris counts — warnings never carry
    /// profile values).
    fn insert(&mut self, text: &str) {
        match self.behavior {
            RuleBehavior::Classical => match parse_classical_entry(text) {
                Ok(rule) => {
                    self.classical.push(rule);
                    self.inserted += 1;
                }
                Err(_) => self.skipped += 1,
            },
            RuleBehavior::Domain => {
                // Reference parity: a slash disqualifies the entry
                // before pattern validation.
                if text.contains('/') {
                    self.skipped += 1;
                    return;
                }
                match self.domains.insert(text) {
                    Ok(()) => self.inserted += 1,
                    Err(_) => self.skipped += 1,
                }
            }
            RuleBehavior::IpCidr => match CidrPrefix::parse(text) {
                Ok(prefix) => {
                    self.cidrs.push(prefix);
                    self.inserted += 1;
                }
                Err(_) => self.skipped += 1,
            },
        }
    }

    fn finish(self) -> (RuleSetStrategy, ProviderStats) {
        let strategy = match self.behavior {
            RuleBehavior::Classical => RuleSetStrategy::Classical(self.classical),
            RuleBehavior::Domain => RuleSetStrategy::Domain(self.domains),
            RuleBehavior::IpCidr => RuleSetStrategy::IpCidr(self.cidrs),
        };
        (
            strategy,
            ProviderStats {
                inserted: self.inserted,
                skipped: self.skipped,
            },
        )
    }
}

/// A compiled rule provider: behavior, format, strategy and counters.
#[derive(Debug, Clone)]
pub struct CompiledProvider {
    behavior: RuleBehavior,
    format: RuleFormat,
    strategy: RuleSetStrategy,
    stats: ProviderStats,
}

impl CompiledProvider {
    pub fn behavior(&self) -> RuleBehavior {
        self.behavior
    }

    pub fn format(&self) -> RuleFormat {
        self.format
    }

    /// Insertion counters (reference `Count()` is `stats.inserted`).
    pub fn stats(&self) -> ProviderStats {
        self.stats
    }

    pub(crate) fn matches(
        &self,
        md: &mut Metadata,
        ctx: &mut MatchContext<'_>,
        providers: &RuleProviderSet,
        geo: &crate::geodata::GeoData,
    ) -> bool {
        self.strategy.matches(md, ctx, providers, geo)
    }

    /// Classical rules of the provider (chain-compile geo validation
    /// walks them; other behaviors carry no rule trees).
    pub(crate) fn classical_rules(&self) -> Option<&[Rule]> {
        match &self.strategy {
            RuleSetStrategy::Classical(rules) => Some(rules),
            _ => None,
        }
    }
}

/// Compiles one provider payload (file/HTTP vehicle bytes handed over by
/// the integration layer).
///
/// Reference `rulesParse` parity: format dispatch, the YAML/text
/// extraction state machines, per-entry skip counting. The `mrs` branch
/// reads binary payloads (no UTF-8 gate) through the MRS reader; the
/// compiled strategy takes the envelope count verbatim (reference
/// `FromMrs`). Fails closed on a missing YAML head, invalid UTF-8 in
/// text formats, and every MRS corruption class.
pub fn compile_provider(
    behavior: RuleBehavior,
    format: RuleFormat,
    payload: &[u8],
) -> Result<CompiledProvider, ProviderError> {
    let mut builder = StrategyBuilder::new(behavior);
    match format {
        RuleFormat::Mrs => {
            // Reference parity: the classical strategy is not an MRS
            // strategy — the type assertion fails before any byte is
            // read (`ErrInvalidFormat`).
            if behavior == RuleBehavior::Classical {
                return Err(ProviderError::Mrs(MrsError::ClassicalBehavior));
            }
            let expected_behavior = match behavior {
                RuleBehavior::Domain => BEHAVIOR_DOMAIN,
                RuleBehavior::IpCidr => BEHAVIOR_IPCIDR,
                RuleBehavior::Classical => unreachable!("gated above"),
            };
            let decoded = decode_mrs(payload, expected_behavior).map_err(ProviderError::Mrs)?;
            // Reference parity: `FromMrs` takes the envelope count
            // verbatim (negative counts were rejected in the reader).
            let count = usize::try_from(decoded.count)
                .map_err(|_| ProviderError::Mrs(MrsError::NegativeCount))?;
            match decoded.body {
                MrsBody::DomainPatterns(keys) => {
                    for key in keys {
                        let pattern = mrs_pattern_from_key(&key)
                            .map_err(|_| ProviderError::Mrs(MrsError::InvalidBody))?;
                        // The pattern passed the shared validator above,
                        // so the insert itself cannot fail (defensive).
                        builder
                            .domains
                            .insert(&pattern)
                            .map_err(|_| ProviderError::Mrs(MrsError::InvalidBody))?;
                    }
                }
                MrsBody::IpRanges(ranges) => {
                    for (from, to) in ranges {
                        // Invalid ranges (mixed families, from > to)
                        // contribute nothing — the reference never
                        // matches them either.
                        if let Some(prefixes) = range_to_prefixes(from, to) {
                            builder.cidrs.extend(prefixes);
                        }
                    }
                }
            }
            builder.inserted = count;
        }
        _ => {
            let text = std::str::from_utf8(payload).map_err(|_| ProviderError::InvalidEncoding)?;
            match format {
                RuleFormat::Yaml => parse_yaml_payload(text, &mut builder)?,
                RuleFormat::Text => parse_text_payload(text, &mut builder),
                RuleFormat::Mrs => unreachable!("handled above"),
            }
        }
    }
    let (strategy, stats) = builder.finish();
    Ok(CompiledProvider {
        behavior,
        format,
        strategy,
        stats,
    })
}

/// Compiles an inline provider (reference `rulesParseInline` +
/// `NewInlineProvider`): payload lines are inserted verbatim — no
/// trimming, no comment handling, empty lines skipped.
pub fn compile_inline_provider(
    behavior: RuleBehavior,
    lines: &[String],
) -> Result<CompiledProvider, ProviderError> {
    let mut builder = StrategyBuilder::new(behavior);
    for line in lines {
        if line.is_empty() {
            continue;
        }
        builder.insert(line);
    }
    let (strategy, stats) = builder.finish();
    Ok(CompiledProvider {
        behavior,
        format: RuleFormat::Yaml,
        strategy,
        stats,
    })
}

/// The compiled provider set a rule chain resolves `RULE-SET` names
/// through. Reference parity: `tunnel.RuleProviders()` lookup; an
/// unknown name never matches. Duplicate names overwrite (config-level
/// maps are unique by construction).
#[derive(Debug, Clone, Default)]
pub struct RuleProviderSet {
    providers: BTreeMap<String, CompiledProvider>,
}

impl RuleProviderSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, provider: CompiledProvider) {
        self.providers.insert(name.into(), provider);
    }

    pub fn get(&self, name: &str) -> Option<&CompiledProvider> {
        self.providers.get(name)
    }

    pub fn len(&self) -> usize {
        self.providers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    /// Provider names in deterministic (sorted) order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.providers.keys().map(String::as_str)
    }

    /// Providers in deterministic (sorted-by-name) order — the chain
    /// compile geo-validation walk.
    pub(crate) fn values(&self) -> impl Iterator<Item = &CompiledProvider> {
        self.providers.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use crate::engine::HostResolver;
    use crate::metadata::Network;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("fixture ip")
    }

    struct StaticResolver(IpAddr);

    impl HostResolver for StaticResolver {
        fn resolve(&mut self, _domain: &str) -> Option<IpAddr> {
            Some(self.0)
        }
    }

    fn context<'a>(resolver: Option<&'a mut dyn HostResolver>) -> MatchContext<'a> {
        MatchContext {
            resolver,
            resolve_attempted: false,
            resolution_disabled: false,
        }
    }

    // -- vocabulary ---------------------------------------------------------

    #[test]
    fn format_and_behavior_vocabulary_parity() {
        assert_eq!(RuleFormat::parse(""), Ok(RuleFormat::Yaml));
        assert_eq!(RuleFormat::parse("yaml"), Ok(RuleFormat::Yaml));
        assert_eq!(RuleFormat::parse("text"), Ok(RuleFormat::Text));
        assert_eq!(RuleFormat::parse("mrs"), Ok(RuleFormat::Mrs));
        assert_eq!(RuleFormat::parse("json"), Err(RuleFormatError::Unsupported));

        assert_eq!(RuleBehavior::parse("domain"), Ok(RuleBehavior::Domain));
        assert_eq!(RuleBehavior::parse("ipcidr"), Ok(RuleBehavior::IpCidr));
        assert_eq!(
            RuleBehavior::parse("classical"),
            Ok(RuleBehavior::Classical)
        );
        // Reference: empty behavior fails (no default injection here).
        assert_eq!(RuleBehavior::parse(""), Err(RuleBehaviorError::Unsupported));
        assert_eq!(
            RuleBehavior::parse("Domain"),
            Err(RuleBehaviorError::Unsupported)
        );
    }

    // -- YAML extraction state machine ---------------------------------------

    fn compile_yaml(
        behavior: RuleBehavior,
        text: &str,
    ) -> Result<(RuleSetStrategy, ProviderStats), ProviderError> {
        let mut builder = StrategyBuilder::new(behavior);
        parse_yaml_payload(text, &mut builder)?;
        Ok(builder.finish())
    }

    #[test]
    fn yaml_payload_head_extraction() {
        let text = "payload:\n  - 'DOMAIN-SUFFIX,example.com,PROXY'\n  - DOMAIN,foo.com,DIRECT\n";
        let (strategy, stats) = compile_yaml(RuleBehavior::Classical, text).unwrap();
        assert_eq!(stats.inserted, 2);
        assert_eq!(stats.skipped, 0);
        let RuleSetStrategy::Classical(rules) = strategy else {
            panic!("classical strategy expected");
        };
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn yaml_rules_head_extraction() {
        let text = "rules:\n  - DOMAIN-SUFFIX,example.com,PROXY\n";
        let (strategy, stats) = compile_yaml(RuleBehavior::Classical, text).unwrap();
        assert_eq!(stats.inserted, 1);
        let RuleSetStrategy::Classical(rules) = strategy else {
            panic!("classical strategy expected");
        };
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn yaml_head_detection_rejects_non_payload_heads() {
        // A mapping head without payload/rules keys is not a head; the
        // body lines then never extract (reference: buffer reset).
        let text = "proxies:\n  - 'x'\n  - 'y'\n";
        let (_, stats) = compile_yaml(RuleBehavior::Classical, text).unwrap();
        assert_eq!(stats.inserted, 0);
    }

    #[test]
    fn yaml_no_head_last_line_without_newline_fails() {
        // Reference ErrNoPayload: final line lacks '\n', no head yet.
        assert_eq!(
            compile_yaml(RuleBehavior::Classical, "DOMAIN,foo.com,DIRECT"),
            Err(ProviderError::NoPayload)
        );
        // With a trailing newline the same content yields no error and
        // no entries (reference parity quirk).
        let (_, stats) = compile_yaml(RuleBehavior::Classical, "DOMAIN,foo.com,DIRECT\n").unwrap();
        assert_eq!(stats.inserted, 0);
    }

    #[test]
    fn yaml_empty_file_is_not_an_error() {
        let (_, stats) = compile_yaml(RuleBehavior::Classical, "").unwrap();
        assert_eq!(stats.inserted, 0);
        // Comments only: same.
        let (_, stats) = compile_yaml(RuleBehavior::Classical, "# just a comment\n").unwrap();
        assert_eq!(stats.inserted, 0);
    }

    #[test]
    fn yaml_comments_and_blank_lines_skipped() {
        let text = "# head comment\n\npayload:\n  # inner comment\n  - 'DOMAIN,a.com,PROXY'\n";
        let (_, stats) = compile_yaml(RuleBehavior::Classical, text).unwrap();
        assert_eq!(stats.inserted, 1);
    }

    #[test]
    fn yaml_broken_body_lines_are_skipped_silently() {
        // Non-string sequence item: reference unmarshal type error ->
        // line skipped, state persists.
        let text = "payload:\n  - 'DOMAIN,a.com,PROXY'\n  - 123\n  - 'DOMAIN,b.com,DIRECT'\n";
        let (_, stats) = compile_yaml(RuleBehavior::Classical, text).unwrap();
        assert_eq!(stats.inserted, 2);
    }

    // -- text format ----------------------------------------------------------

    #[test]
    fn text_format_comments_and_trim() {
        let text =
            "# comment\n// premium comment\n\nDOMAIN,a.com,PROXY  \n  \tDOMAIN,b.com,DIRECT\n";
        let (strategy, stats) = {
            let mut builder = StrategyBuilder::new(RuleBehavior::Classical);
            parse_text_payload(text, &mut builder);
            builder.finish()
        };
        assert_eq!(stats.inserted, 2);
        let RuleSetStrategy::Classical(rules) = strategy else {
            panic!("classical strategy expected");
        };
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn text_format_has_no_slash_comment_rule() {
        // Parity detail: only the text format skips "//" lines; YAML
        // treats them as content (head detection fails on them).
        let mut builder = StrategyBuilder::new(RuleBehavior::Classical);
        parse_text_payload("//DOMAIN,a.com,PROXY\n", &mut builder);
        let (_, stats) = builder.finish();
        assert_eq!(stats.inserted, 0);
    }

    // -- inline provider ------------------------------------------------------

    #[test]
    fn inline_provider_inserts_verbatim() {
        let lines = vec![
            "DOMAIN-SUFFIX,example.com,PROXY".to_owned(),
            String::new(),
            "DOMAIN,foo.com,DIRECT".to_owned(),
        ];
        let provider = compile_inline_provider(RuleBehavior::Classical, &lines).unwrap();
        assert_eq!(provider.stats().inserted, 2);
        assert_eq!(provider.format(), RuleFormat::Yaml);
    }

    // -- classical entries ----------------------------------------------------

    #[test]
    fn classical_entries_reject_match_ruleset_subrule() {
        let lines = [
            "MATCH,PROXY".to_owned(),
            "RULE-SET,x,PROXY".to_owned(),
            "SUB-RULE,DOMAIN,a.com,set".to_owned(),
            "DOMAIN,b.com,DIRECT".to_owned(),
        ];
        let provider = compile_inline_provider(RuleBehavior::Classical, &lines).unwrap();
        assert_eq!(provider.stats().inserted, 1);
        assert_eq!(provider.stats().skipped, 3);
    }

    #[test]
    fn classical_entries_without_target_are_accepted() {
        // Provider entries carry no target: `tp,payload(,params...)`.
        let lines = [
            "DOMAIN-SUFFIX,example.com".to_owned(),
            "IP-CIDR,10.0.0.0/8,no-resolve".to_owned(),
            "AND,((DOMAIN,a.com),(IP-CIDR,1.2.3.0/24))".to_owned(),
        ];
        let provider = compile_inline_provider(RuleBehavior::Classical, &lines).unwrap();
        assert_eq!(provider.stats().inserted, 3);
        assert_eq!(provider.stats().skipped, 0);
    }

    #[test]
    fn classical_bad_entries_are_skipped_not_fatal() {
        let lines = [
            "DOMAIN-SUFFIX".to_owned(),            // missing payload
            "NOT-TYPE,a.com".to_owned(),           // unknown type
            "IP-CIDR,not-a-cidr,PROXY".to_owned(), // bad prefix shape
            "DOMAIN,ok.com".to_owned(),
        ];
        let provider = compile_inline_provider(RuleBehavior::Classical, &lines).unwrap();
        assert_eq!(provider.stats().inserted, 1);
        assert_eq!(provider.stats().skipped, 3);
    }

    // -- domain patterns ------------------------------------------------------

    #[test]
    fn domain_reference_test_vectors() {
        // Vectors from the reference `domain_strategy_test.go`.
        #[derive(Debug)]
        struct Case {
            patterns: &'static [&'static str],
            queries: &'static [(&'static str, bool)],
        }
        let cases = [
            Case {
                patterns: &[".example.com"],
                queries: &[("example.com", false), ("www.example.com", true)],
            },
            Case {
                patterns: &["example.com"],
                queries: &[("example.com", true), ("www.example.com", false)],
            },
            Case {
                patterns: &["example.com", ".example.com"],
                queries: &[("example.com", true), ("www.example.com", true)],
            },
            Case {
                patterns: &[
                    "+.example.com",
                    "+.example.com",
                    "example.com",
                    ".example.com",
                ],
                queries: &[("example.com", true), ("www.example.com", true)],
            },
            Case {
                patterns: &[".example.com", "example.net", "example.org", ".example.org"],
                queries: &[
                    ("example.com", false),
                    ("www.example.com", true),
                    ("example.net", true),
                    ("www.example.net", false),
                    ("example.org", true),
                    ("www.example.org", true),
                ],
            },
            Case {
                patterns: &[
                    "*.example.com",
                    "+.example.org",
                    "test.*.google.com",
                    ".test.*.google.com",
                    ".example.net",
                ],
                queries: &[
                    ("example.com", false),
                    ("www.example.com", true),
                    ("example.org", true),
                    ("www.example.org", true),
                    ("test.www.google.com", true),
                    ("www.test.www.google.com", true),
                    ("example.net", false),
                    ("www.example.net", true),
                ],
            },
        ];
        for case in cases {
            let mut set = DomainSet::default();
            for pattern in case.patterns {
                set.insert(pattern).expect("fixture pattern must be valid");
            }
            for (query, expected) in case.queries {
                assert_eq!(
                    set.has(&query.to_lowercase()),
                    *expected,
                    "pattern {case:?} vs query {query:?}"
                );
            }
        }
    }

    #[test]
    fn domain_pattern_validation_parity() {
        let invalid = [
            "",              // empty
            "a.com.",        // trailing dot
            " a.com",        // leading whitespace
            "a.com ",        // trailing whitespace
            "a..com",        // empty middle label
            "+",             // bare complex wildcard
            "a.+b.com",      // + misplaced
            "a.com.+b",      // + not first label
            "+.a.b.c extra", // whitespace inside (label "c extra" is fine, but...)
            "*a.com",        // partial star
            "a.*b.com",      // partial star
        ];
        for entry in invalid {
            // "a.+b.com" and "a.com.+b" hit WildcardPlacement; the rest
            // hit their validation branches. "c extra" alone is valid,
            // so drop that fixture if it slipped through.
            if entry == "+.a.b.c extra" {
                continue;
            }
            let mut set = DomainSet::default();
            assert!(
                set.insert(entry).is_err(),
                "expected rejection for {entry:?}"
            );
        }
        // bare "+" is invalid per reference; re-check it explicitly.
        let mut set = DomainSet::default();
        assert!(set.insert("+").is_err());
        for entry in ["a.com", "+.a.com", ".a.com", "*.a.com", "a.*.b.com"] {
            set.insert(entry).expect("fixture pattern must be valid");
        }
    }

    #[test]
    fn domain_query_edge_cases() {
        let mut set = DomainSet::default();
        set.insert("+.example.com").unwrap();
        // Documented divergence: empty labels never match.
        assert!(!set.has(""));
        assert!(!set.has("example.com."));
        assert!(!set.has("a..example.com"));
        // Deep suffix matches (the "+" consumes the whole rest).
        assert!(set.has("a.b.example.com"));
        // Exact variant covers the domain itself.
        assert!(set.has("example.com"));
    }

    #[test]
    fn domain_uppercase_query_is_lowercased_by_strategy() {
        let mut builder = StrategyBuilder::new(RuleBehavior::Domain);
        builder.insert("+.Example.COM");
        let (strategy, stats) = builder.finish();
        assert_eq!(stats.inserted, 1);
        let mut md = Metadata::new().with_domain("WWW.Example.Com");
        let mut ctx = context(None);
        let providers = RuleProviderSet::new();
        assert!(strategy.matches(
            &mut md,
            &mut ctx,
            &providers,
            &crate::geodata::GeoData::new()
        ));
    }

    #[test]
    fn domain_slash_entries_skipped() {
        let mut builder = StrategyBuilder::new(RuleBehavior::Domain);
        builder.insert("http://a.com");
        builder.insert("a.com");
        let (_, stats) = builder.finish();
        assert_eq!(stats.inserted, 1);
        assert_eq!(stats.skipped, 1);
    }

    // -- ipcidr strategy ------------------------------------------------------

    #[test]
    fn ipcidr_insert_and_match() {
        let mut builder = StrategyBuilder::new(RuleBehavior::IpCidr);
        builder.insert("10.0.0.0/8");
        builder.insert("192.168.0.0/16");
        builder.insert("2001:db8::/32");
        builder.insert("not-a-cidr"); // skipped (reference: netip.ParsePrefix error)
        builder.insert("1.2.3.4"); // skipped: no prefix length
        let (strategy, stats) = builder.finish();
        assert_eq!(stats.inserted, 3);
        assert_eq!(stats.skipped, 2);

        let mut md = Metadata::new().with_dst_ip(ip("10.1.2.3"));
        let mut ctx = context(None);
        let providers = RuleProviderSet::new();
        assert!(strategy.matches(
            &mut md,
            &mut ctx,
            &providers,
            &crate::geodata::GeoData::new()
        ));
        let mut md = Metadata::new().with_dst_ip(ip("11.1.2.3"));
        let mut ctx = context(None);
        assert!(!strategy.matches(
            &mut md,
            &mut ctx,
            &providers,
            &crate::geodata::GeoData::new()
        ));
    }

    #[test]
    fn ipcidr_resolves_when_allowed() {
        let mut builder = StrategyBuilder::new(RuleBehavior::IpCidr);
        builder.insert("93.184.216.0/24");
        let (strategy, stats) = builder.finish();
        assert_eq!(stats.inserted, 1);

        let mut md = Metadata::new().with_domain("example.com");
        let mut resolver = StaticResolver(ip("93.184.216.34"));
        let mut ctx = context(Some(&mut resolver));
        let providers = RuleProviderSet::new();
        assert!(strategy.matches(
            &mut md,
            &mut ctx,
            &providers,
            &crate::geodata::GeoData::new()
        ));
        // Resolution stored back into the metadata (reference parity).
        assert_eq!(md.dst_ip(), Some(ip("93.184.216.34")));
    }

    #[test]
    fn ipcidr_no_resolution_when_disabled() {
        let mut builder = StrategyBuilder::new(RuleBehavior::IpCidr);
        builder.insert("93.184.216.0/24");
        let (strategy, _) = builder.finish();

        let mut md = Metadata::new().with_domain("example.com");
        let mut resolver = StaticResolver(ip("93.184.216.34"));
        let mut ctx = context(Some(&mut resolver));
        ctx.resolution_disabled = true; // RULE-SET src/no-resolve gating
        let providers = RuleProviderSet::new();
        assert!(!strategy.matches(
            &mut md,
            &mut ctx,
            &providers,
            &crate::geodata::GeoData::new()
        ));
        assert_eq!(md.dst_ip(), None);
    }

    // -- MRS integration (slice C) -------------------------------------------

    use crate::geodata::{FRAME_MAGIC, MRS_MAGIC};

    /// One raw-block zstd frame (1 KiB window; test bodies stay small).
    fn zstd_raw_frame(data: &[u8]) -> Vec<u8> {
        let bh = 1u32 | ((data.len() as u32) << 3); // last block
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x00); // FHD: no flags
        frame.push(0x00); // window descriptor: 1 KiB
        frame.push(bh as u8);
        frame.push((bh >> 8) as u8);
        frame.push((bh >> 16) as u8);
        frame.extend_from_slice(data);
        frame
    }

    /// Envelope + body wrapped in a raw zstd frame.
    fn mrs_payload(behavior: u8, count: i64, body: &[u8]) -> Vec<u8> {
        let mut content = Vec::new();
        content.extend_from_slice(&MRS_MAGIC);
        content.push(behavior);
        content.extend_from_slice(&count.to_be_bytes());
        content.extend_from_slice(&0i64.to_be_bytes()); // extra length
        content.extend_from_slice(body);
        zstd_raw_frame(&content)
    }

    /// Test-only succinct builder mirroring the reference construction.
    fn build_domain_body(keys: &[Vec<u8>]) -> Vec<u8> {
        let mut sorted: Vec<&Vec<u8>> = keys.iter().collect();
        sorted.sort();
        sorted.dedup();

        let mut leaves = vec![0u64];
        let mut bitmap = vec![0u64];
        let mut labels: Vec<u8> = Vec::new();
        let set_bit = |bm: &mut Vec<u64>, i: usize, v: u64| {
            while i / 64 >= bm.len() {
                bm.push(0);
            }
            bm[i / 64] |= v << (i % 64);
        };

        let mut node_id = 0usize;
        let mut queue: Vec<(usize, usize)> = vec![(0, sorted.len())];
        let mut l_idx = 0usize;
        let mut col = 0usize;
        while !queue.is_empty() {
            let mut next: Vec<(usize, usize)> = Vec::new();
            for &(s, e) in &queue {
                let mut s = s;
                if col == sorted[s].len() {
                    set_bit(&mut leaves, node_id, 1);
                    s += 1;
                }
                let mut j = s;
                while j < e {
                    let frm = j;
                    while j < e && sorted[j][col] == sorted[frm][col] {
                        j += 1;
                    }
                    next.push((frm, j));
                    labels.push(sorted[frm][col]);
                    set_bit(&mut bitmap, l_idx, 0);
                    l_idx += 1;
                }
                set_bit(&mut bitmap, l_idx, 1);
                l_idx += 1;
                node_id += 1;
            }
            queue = next;
            col += 1;
        }

        let mut body = vec![1u8];
        body.extend_from_slice(&(leaves.len() as i64).to_be_bytes());
        for w in &leaves {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(bitmap.len() as i64).to_be_bytes());
        for w in &bitmap {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        body.extend_from_slice(&labels);
        body
    }

    fn rev(domain: &str) -> Vec<u8> {
        domain.bytes().rev().collect()
    }

    fn ip_body(ranges: &[(IpAddr, IpAddr)]) -> Vec<u8> {
        let as16 = |ip: IpAddr| -> [u8; 16] {
            match ip {
                IpAddr::V4(v4) => {
                    let mut b = [0u8; 16];
                    b[10] = 0xff;
                    b[11] = 0xff;
                    b[12..].copy_from_slice(&v4.octets());
                    b
                }
                IpAddr::V6(v6) => v6.octets(),
            }
        };
        let mut body = vec![1u8];
        body.extend_from_slice(&(ranges.len() as i64).to_be_bytes());
        for (from, to) in ranges {
            body.extend_from_slice(&as16(*from));
            body.extend_from_slice(&as16(*to));
        }
        body
    }

    #[test]
    fn mrs_classical_behavior_fails_closed() {
        // Reference: the classical strategy is not an MRS strategy
        // (`ErrInvalidFormat`) — no byte is read.
        assert_eq!(
            compile_provider(RuleBehavior::Classical, RuleFormat::Mrs, b"whatever").err(),
            Some(ProviderError::Mrs(MrsError::ClassicalBehavior))
        );
    }

    #[test]
    fn mrs_domain_end_to_end() {
        // Writer-produced keys for the patterns "example.com" and
        // ".example.com" (the suffix stored via the "+" shorthand).
        let keys = vec![rev("example.com"), rev("+.example.com")];
        let body = build_domain_body(&keys);
        // Envelope count deliberately differs from the pattern count:
        // reference `FromMrs` takes it verbatim.
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 5, &body);
        let provider = compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).unwrap();
        assert_eq!(provider.stats().inserted, 5);
        assert_eq!(provider.stats().skipped, 0);
        assert_eq!(provider.behavior(), RuleBehavior::Domain);
        assert_eq!(provider.format(), RuleFormat::Mrs);

        let RuleSetStrategy::Domain(set) = &provider.strategy else {
            panic!("domain strategy expected");
        };
        assert!(set.has("example.com"));
        assert!(set.has("sub.example.com"));
        assert!(set.has("deep.sub.example.com"));
        assert!(!set.has("example.org"));
        assert!(!set.has("notexample.com"));
    }

    #[test]
    fn mrs_domain_wildcard_pattern() {
        // "*.example.com" stored key survives conversion + validation.
        let keys = vec![rev("*.example.com")];
        let body = build_domain_body(&keys);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        let provider = compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).unwrap();
        let RuleSetStrategy::Domain(set) = &provider.strategy else {
            panic!("domain strategy expected");
        };
        assert!(set.has("www.example.com"));
        assert!(!set.has("example.com")); // '*' consumes exactly one label
        assert!(!set.has("a.b.example.com"));
    }

    #[test]
    fn mrs_domain_rejects_corrupt_patterns() {
        // Stray '+' (reference Has would match-anything; the pattern
        // model cannot represent it).
        let body = build_domain_body(&[b"moc.b+a".to_vec()]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).err(),
            Some(ProviderError::Mrs(MrsError::InvalidBody))
        );

        // Not lowercased (the writer lowercases at insert).
        let body = build_domain_body(&[rev("EXAMPLE.com")]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).err(),
            Some(ProviderError::Mrs(MrsError::InvalidBody))
        );

        // Non-UTF-8 label bytes.
        let body = build_domain_body(&[vec![0xff, b'a']]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).err(),
            Some(ProviderError::Mrs(MrsError::InvalidBody))
        );

        // Trailing dot.
        let body = build_domain_body(&[rev("a.com.")]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).err(),
            Some(ProviderError::Mrs(MrsError::InvalidBody))
        );
    }

    #[test]
    fn mrs_ipcidr_end_to_end() {
        let ranges = vec![
            // Prefix-aligned range.
            (
                IpAddr::V4("1.2.3.0".parse().unwrap()),
                IpAddr::V4("1.2.3.255".parse().unwrap()),
            ),
            // Non-prefix range: decomposed into /32 + /31.
            (
                IpAddr::V4("10.0.0.5".parse().unwrap()),
                IpAddr::V4("10.0.0.7".parse().unwrap()),
            ),
            // Invalid ranges never match (reference IsValid gate).
            (
                IpAddr::V4("255.0.0.1".parse().unwrap()),
                IpAddr::V4("255.0.0.0".parse().unwrap()),
            ),
            (
                IpAddr::V4("9.9.9.9".parse().unwrap()),
                IpAddr::V6("2001:db8::1".parse().unwrap()),
            ),
        ];
        let body = ip_body(&ranges);
        let payload = mrs_payload(BEHAVIOR_IPCIDR, 4, &body);
        let provider = compile_provider(RuleBehavior::IpCidr, RuleFormat::Mrs, &payload).unwrap();
        // Envelope count verbatim (invalid ranges still counted by the
        // reference writer's source strategy).
        assert_eq!(provider.stats().inserted, 4);

        let cases = [
            ("1.2.3.100", true),
            ("10.0.0.5", true),
            ("10.0.0.6", true),
            ("10.0.0.7", true),
            ("10.0.0.8", false),
            ("1.2.4.0", false),
            ("9.9.9.9", false),
        ];
        for (text, expected) in cases {
            let RuleSetStrategy::IpCidr(prefixes) = &provider.strategy else {
                panic!("ipcidr strategy expected");
            };
            let ip = text.parse().unwrap();
            assert_eq!(
                prefixes.iter().any(|p| p.contains(ip)),
                expected,
                "containment mismatch for {text}"
            );
        }
    }

    #[test]
    fn mrs_ipcidr_v6_range() {
        let ranges = vec![(
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6("2001:db8::3".parse().unwrap()),
        )];
        let body = ip_body(&ranges);
        let payload = mrs_payload(BEHAVIOR_IPCIDR, 1, &body);
        let provider = compile_provider(RuleBehavior::IpCidr, RuleFormat::Mrs, &payload).unwrap();
        let RuleSetStrategy::IpCidr(prefixes) = &provider.strategy else {
            panic!("ipcidr strategy expected");
        };
        assert!(
            prefixes
                .iter()
                .any(|p| p.contains("2001:db8::2".parse().unwrap()))
        );
        assert!(
            !prefixes
                .iter()
                .any(|p| p.contains("2001:db8::4".parse().unwrap()))
        );
    }

    #[test]
    fn mrs_behavior_mismatch_and_negative_count() {
        let body = build_domain_body(&[rev("a.com")]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            compile_provider(RuleBehavior::IpCidr, RuleFormat::Mrs, &payload).err(),
            Some(ProviderError::Mrs(MrsError::BehaviorMismatch))
        );

        let payload = mrs_payload(BEHAVIOR_DOMAIN, -1, &body);
        assert_eq!(
            compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).err(),
            Some(ProviderError::Mrs(MrsError::NegativeCount))
        );
    }

    #[test]
    fn mrs_zero_count_is_accepted() {
        // The reference allows count=0 (matching still works); Aeris
        // parity: inserted=0, strategy intact.
        let body = build_domain_body(&[rev("a.com")]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 0, &body);
        let provider = compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &payload).unwrap();
        assert_eq!(provider.stats().inserted, 0);
        let RuleSetStrategy::Domain(set) = &provider.strategy else {
            panic!("domain strategy expected");
        };
        assert!(set.has("a.com"));
    }

    #[test]
    fn mrs_binary_payload_skips_utf8_gate() {
        // MRS payloads are binary: invalid UTF-8 must NOT trigger the
        // text-format encoding error (zstd corruption class instead).
        let err = compile_provider(RuleBehavior::Domain, RuleFormat::Mrs, &[0xff, 0xfe, 0xfd])
            .unwrap_err();
        assert!(matches!(err, ProviderError::Mrs(_)));
    }

    #[test]
    fn invalid_utf8_fails_closed() {
        assert_eq!(
            compile_provider(
                RuleBehavior::Classical,
                RuleFormat::Text,
                &[0x44, 0x4f, 0x4d, 0x41, 0x49, 0x4e, 0xff],
            )
            .err(),
            Some(ProviderError::InvalidEncoding)
        );
    }

    // -- provider set ----------------------------------------------------------

    #[test]
    fn provider_set_lookup_and_names() {
        let mut providers = RuleProviderSet::new();
        assert!(providers.is_empty());
        let provider =
            compile_inline_provider(RuleBehavior::Classical, &["DOMAIN,a.com,PROXY".to_owned()])
                .unwrap();
        providers.insert("beta", provider.clone());
        providers.insert("alpha", provider);
        assert_eq!(providers.len(), 2);
        assert_eq!(providers.names().collect::<Vec<_>>(), ["alpha", "beta"]);
        assert!(providers.get("alpha").is_some());
        assert!(providers.get("missing").is_none());
    }

    #[test]
    fn network_field_unaffected_by_provider_matching() {
        // Sanity: matching does not touch unrelated metadata fields.
        let mut builder = StrategyBuilder::new(RuleBehavior::Domain);
        builder.insert("a.com");
        let (strategy, _) = builder.finish();
        let mut md = Metadata::new()
            .with_network(Network::Udp)
            .with_domain("a.com")
            .with_dst_port(443);
        let mut ctx = context(None);
        let providers = RuleProviderSet::new();
        assert!(strategy.matches(
            &mut md,
            &mut ctx,
            &providers,
            &crate::geodata::GeoData::new()
        ));
        assert_eq!(md.network(), Some(Network::Udp));
        assert_eq!(md.dst_port(), Some(443));
    }

    #[test]
    fn vocabulary_accessors_and_error_display_parity() {
        // The reference spellings round-trip through `as_str`.
        assert_eq!(RuleFormat::Yaml.as_str(), "yaml");
        assert_eq!(RuleFormat::Text.as_str(), "text");
        assert_eq!(RuleFormat::Mrs.as_str(), "mrs");
        assert_eq!(RuleBehavior::Domain.as_str(), "domain");
        assert_eq!(RuleBehavior::IpCidr.as_str(), "ipcidr");
        assert_eq!(RuleBehavior::Classical.as_str(), "classical");

        // Display texts of the error taxonomy (diagnostics stability).
        assert_eq!(
            RuleFormatError::Unsupported.to_string(),
            "unsupported rule-provider format"
        );
        assert_eq!(
            RuleBehaviorError::Unsupported.to_string(),
            "unsupported rule-provider behavior"
        );
        assert_eq!(
            ProviderError::NoPayload.to_string(),
            "rule-provider payload has no payload/rules head"
        );
        assert_eq!(
            ProviderError::InvalidEncoding.to_string(),
            "rule-provider payload is not valid UTF-8"
        );
        let mrs_err = ProviderError::Mrs(MrsError::ClassicalBehavior);
        assert!(
            mrs_err
                .to_string()
                .starts_with("mrs rule-provider payload: ")
        );
    }

    #[test]
    fn range_decomposition_full_and_reversed_spaces() {
        // Whole-space v4 range decomposes to a single /0 (the alignment
        // cap fires immediately).
        let prefixes = range_to_prefixes(
            "0.0.0.0".parse().unwrap(),
            "255.255.255.255".parse().unwrap(),
        )
        .expect("valid range");
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].bits(), 0);

        // Reversed v6 range: the reference `IPRange.IsValid` gate rejects.
        assert!(
            range_to_prefixes(
                "2001:db8::3".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            )
            .is_none()
        );

        // Whole-space v6 range: the maximal-slack guard yields one /0.
        let prefixes = range_to_prefixes(
            "::".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        )
        .expect("valid range");
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].bits(), 0);
    }

    #[test]
    fn yaml_post_head_decode_failure_is_skipped() {
        // The head block establishes the state; a following body line that
        // breaks the YAML syntax fails `decode_block` — the reference
        // skips the line and keeps the persisted state (parity).
        let text = "rules:\n  - DOMAIN,a.com,PROXY\n  - 'unterminated\n";
        let (strategy, stats) = compile_yaml(RuleBehavior::Classical, text).unwrap();
        assert_eq!(stats.inserted, 1);
        let RuleSetStrategy::Classical(rules) = strategy else {
            panic!("classical strategy expected");
        };
        assert_eq!(rules.len(), 1);
    }
}
