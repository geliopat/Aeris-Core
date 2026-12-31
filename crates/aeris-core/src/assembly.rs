//! 11-1a — `assembly`: the config→routing adapter (этап 11; D-45
//! рантайм-применение, CFG-01).
//!
//! # Shape
//!
//! [`assemble`] maps one [`ConfigDocument`] (+ the optional user rule
//! set) onto the compiled routing surfaces the stage-11 runtime
//! consumes:
//!
//! 1. **the chain** — [`RuleChain::compile_with_geo`] over the ordered
//!    lines: enabled user rules FIRST (editor order), then the
//!    document `rules:` lines (the `preview_rules` contract — the
//!    extraction is reused, not duplicated), each line carrying its
//!    provenance ([`RuleSource`]::User / [`RuleSource`]::Provider);
//! 2. **the provider set** — [`RuleProviderSet`] from the
//!    `rule-providers` section: vocabulary dispatch rides the engine
//!    parsers ([`RuleBehavior::parse`] / [`RuleFormat::parse`]);
//!    `inline` entries compile immediately; `file`/`http` entries get
//!    the reference initial strategy (the `payload:` fallback lines, or
//!    empty — the aeris-reload construction parity) and an
//!    [`AssemblyWarning::ProviderVehicleDeferred`] report: the vehicle
//!    binding (fetch + strategy swap) is the runtime slice (D-45);
//! 3. **the sub-rule sets** — the `sub-rules:` section (name → rule
//!    lines; the section shape is outside the structural gate, so the
//!    mapping owns it here, fail-closed);
//! 4. **the group set** — [`GroupSet::compile`] over the
//!    `proxy-groups:` specs: common options map for every kind;
//!    per-kind options decode the way the reference decoder does
//!    (tolerance for `url-test`, strategy/hash-key for `load-balance`,
//!    default-selected for `select` — other kinds ignore them, the
//!    reference drops unknown per-type options); the kind vocabulary
//!    fails closed (D-39: `smart`/`adaptive` excluded, `relay` removed
//!    — [`GroupKind::parse`]); membership parity (срез 12-20): the
//!    `include-all`/`include-all-proxies`/`include-all-providers`
//!    family, the backtick-separated `filter`/`exclude-filter`
//!    patterns (RE2-subset + leading `(?i)`; the reference regexp2 —
//!    documented divergence), `exclude-type` (срез 12-43d P9: `|`-список;
//!    сравнение КАНОНИЧЕСКОГО типа `strings.EqualFold` — паритет
//!    groupbase.go:58-62/211-224) и `empty-fallback`
//!    validation/computation (default «COMPATIBLE», a node — never a
//!    group); `dialer-proxy`/`age-secret-key` are
//!    parsed and stored on the result ([`DeferredGroupField`], the D-45
//!    parse+store discipline) with a deferral warning — the runtime
//!    application lands with slice 11-4.
//!
//! [`assemble_with_geo`] is the geodata injection point (a future slice
//! wires the decoded resources); [`assemble`] compiles without
//! resources — geo rules stay inert behind `RequiresResource` warnings
//! (the engine's documented no-geo behavior).
//!
//! # Boundaries
//!
//! - Pure logic, no I/O: no vehicle fetch, no geodata download — the
//!   engine purity discipline (aeris-routing lib docs) extends to the
//!   adapter.
//! - The structural gate (`ConfigDocument::check_with_user_rules`)
//!   stays the caller's: the mapping is fail-closed ON ITS OWN (the
//!   `tun_command` precedent) and never assumes the gate ran. The
//!   strict reference checks (rule target existence, `RULE-SET`
//!   provider references, the proxy/group dependency graph, duplicate
//!   proxy names) are the gate's domain; the engine-level honesty
//!   (warnings for absent providers/resources, `GroupSet` semantics) is
//!   the compilation's.
//! - Proxies themselves are NOT assembled here (the connect layer owns
//!   them); `use:` provider expansion and the provider vehicle binding
//!   are the runtime slice (D-45). Membership parity (срез 12-20) IS
//!   mapped here: the `include-all` family, the backtick-separated
//!   `filter`/`exclude-filter` patterns and the `empty-fallback`
//!   validation/computation (parser.go:89-121 + groupbase.go parity —
//!   static membership; provider-backed expansion stays behind the
//!   deferred vehicle binding). A group whose members cannot be
//!   resolved at compile time (e.g. `use`-only) fails closed through
//!   `GroupSet::compile`.
//!
//! # Failure discipline
//!
//! - Malformed shapes and unknown vocabulary fail closed with typed
//!   errors carrying field paths / positions only — never profile
//!   values (URLs, names, payload text; the DIAGNOSTICS discipline, the
//!   `aeris_config::Error` format is the pattern). Upstream errors ride
//!   as structured sources (their crates own their diagnostics policy).
//! - An absent rule provider is a `ProviderMissing` WARNING, not a
//!   failure (the engine parity: the rule stays visible and reports its
//!   gap honestly).
//! - Every compilation warning (chain positions, sub-rule sets, rule
//!   types) plus the adapter's own deferral reports ride
//!   [`AssembledRouting::warnings`] in deterministic order: vehicle
//!   deferrals (sorted provider names), chain compilation warnings,
//!   group field deferrals (document order).
//! - Determinism (D-54): no randomness, no clock; the decoded maps sort
//!   by key (serde_json default), lists keep document order.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::group_filter;
use aeris_config::{ConfigDocument, UserRules};
use aeris_routing::{
    ChainRule, CompileError, GeoData, GroupCompileError, GroupKind, GroupSet, GroupSpec,
    HashKeyMode, LoadBalanceStrategy, ProviderError, ProviderHealth, RuleBehavior, RuleChain,
    RuleFormat, RuleProviderSet, RuleSource, Warning, compile_inline_provider, parse_status_spec,
};
use serde_json::{Map, Value};

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Assembly failure — typed and value-free: the variants carry field
/// paths, positions and structured upstream sources only, never profile
/// values (the DIAGNOSTICS discipline; the `aeris_config::Error` format
/// is the pattern — «инициалы не логируются»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssemblyError {
    /// A rule line failed chain compilation (positions, provenance and
    /// sub-rule set references only).
    Chain(CompileError),
    /// A `rule-providers` entry failed the spec mapping or the payload
    /// compilation.
    RuleProvider(RuleProviderFailure),
    /// A `sub-rules` entry failed the shape mapping (field path only).
    SubRuleShape(&'static str),
    /// A `proxy-groups` entry failed the spec mapping.
    Group(GroupFailure),
    /// A health-check field failed its shape or the `expected-status`
    /// ranges (M-11, срез 13 — паритет `ParseProxyProvider`:59-71:
    /// ошибка ломает конструкцию провайдера; путь поля, значения НЕ
    /// едут — DIAGNOSTICS).
    ProviderHealth(&'static str),
    /// The compiled group set rejected a spec (duplicate/empty names,
    /// empty members, invalid `expected-status`, hash-key with
    /// round-robin).
    GroupCompile(GroupCompileError),
}

impl fmt::Display for AssemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(error) => write!(f, "{error}"),
            Self::RuleProvider(error) => write!(f, "{error}"),
            Self::SubRuleShape(path) => write!(f, "invalid structure at {path}"),
            Self::Group(error) => write!(f, "{error}"),
            Self::ProviderHealth(path) => write!(f, "invalid health-check value at {path}"),
            Self::GroupCompile(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AssemblyError {}

impl From<RuleProviderFailure> for AssemblyError {
    fn from(error: RuleProviderFailure) -> Self {
        Self::RuleProvider(error)
    }
}

impl From<GroupFailure> for AssemblyError {
    fn from(error: GroupFailure) -> Self {
        Self::Group(error)
    }
}

/// A rule-provider spec failure; no profile value rides any variant
/// (the provider name never leaves the decoded map).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleProviderFailure {
    /// The entry body is not a mapping.
    Body,
    /// `type` absent, not a string, or outside {file, http, inline}.
    Type,
    /// `behavior` absent, not a string, or outside the vocabulary
    /// (ParseBehavior parity: the empty spelling fails).
    Behavior,
    /// `format` not a string or outside the vocabulary.
    Format,
    /// `payload` not a list of strings.
    Payload,
    /// The payload failed provider compilation.
    Compile(ProviderError),
}

impl fmt::Display for RuleProviderFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Body => f.write_str("rule-provider entry is not a mapping"),
            Self::Type => f.write_str("rule-provider type missing or unsupported"),
            Self::Behavior => f.write_str("rule-provider behavior missing or unsupported"),
            Self::Format => f.write_str("rule-provider format unsupported"),
            Self::Payload => f.write_str("rule-provider payload is not a list of strings"),
            Self::Compile(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RuleProviderFailure {}

/// A proxy-group spec failure; the variants carry field paths only,
/// never the supplied values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupFailure {
    /// The entry is not a mapping.
    Body,
    /// A field failed its shape at the given YAML path (`name`/`type`
    /// required strings, `proxies` members, `url`, the numeric health
    /// options, `lazy`, the option strings).
    Field(&'static str),
    /// `type` outside the approved vocabulary (D-39: `smart`/`adaptive`
    /// excluded; `relay` removed — [`GroupKind::parse`] fails closed).
    Kind,
    /// `tolerance` (url-test) not a non-negative integer within u16.
    Tolerance,
    /// `strategy` (load-balance) outside the vocabulary.
    Strategy,
    /// `hash-key` (load-balance) outside the vocabulary.
    HashKey,
    /// A membership filter (`filter`/`exclude-filter`) failed pattern
    /// compilation at the given path (срез 12-20; the pattern value
    /// itself never rides the error — DIAGNOSTICS).
    FilterRegex(&'static str),
    /// `empty-fallback` is not a legal node (срез 12-20; parser.go:
    /// 76-85 parity: a builtin target or an explicit proxy, never a
    /// group).
    EmptyFallback,
    /// `use` ссылается на провайдера вне инвентаря `proxy-providers`
    /// (срез 12-46 P13 — паритет `getProviders` @ parser.go:235-241:
    /// `'%s' not found`; значение в диагностику НЕ попадает —
    /// DIAGNOSTICS).
    UnknownUseProvider,
    /// `use` ссылается на proxy-группу (срез 12-46 P13 — паритет
    /// `getProviders` @ parser.go:243-245: «proxy group %s can't
    /// contains in `use`» — Compatible-носитель запрещён; значение в
    /// диагностику НЕ попадает — DIAGNOSTICS).
    GroupInUse,
}

impl fmt::Display for GroupFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Body => f.write_str("proxy-group entry is not a mapping"),
            Self::Field(path) => write!(f, "invalid value at {path}"),
            Self::Kind => f.write_str("proxy-group type unsupported"),
            Self::Tolerance => f.write_str("proxy-group tolerance out of range"),
            Self::Strategy => f.write_str("proxy-group strategy unsupported"),
            Self::HashKey => f.write_str("proxy-group hash-key unsupported"),
            Self::FilterRegex(path) => write!(f, "invalid group filter pattern at {path}"),
            Self::EmptyFallback => {
                f.write_str("proxy-group empty fallback is not a known node (or is a group)")
            }
            Self::UnknownUseProvider => {
                f.write_str("proxy-group `use` references an unknown provider")
            }
            Self::GroupInUse => f.write_str("proxy-group `use` cannot contain a proxy group"),
        }
    }
}

impl std::error::Error for GroupFailure {}

// ---------------------------------------------------------------------------
// warnings and deferred fields
// ---------------------------------------------------------------------------

/// An assembly warning: compile-time warnings propagated from the rule
/// chain compilation, plus the adapter's own deferral reports. Carries
/// positions, rule types and field identities only — never profile
/// values (DIAGNOSTICS discipline).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssemblyWarning {
    /// A compile-time warning from the chain compilation (chain
    /// position or sub-rule set + rule type: `ProviderMissing` for an
    /// absent provider, `RequiresResource` for inert geo rules,
    /// `Unreachable` after MATCH, `UnsupportedMatcher` for inert
    /// reference-known types).
    Rule(Warning),
    /// A `file`/`http` rule provider: the compiled set carries the
    /// initial strategy only (the `payload:` fallback lines, or empty —
    /// the aeris-reload construction parity); the vehicle binding
    /// (fetch + strategy swap) is the runtime slice (D-45). One report
    /// per vehicle-backed provider, in sorted provider-name order.
    ProviderVehicleDeferred,
    /// A group field whose runtime application is deferred (slice
    /// 11-4): the value rides [`AssembledRouting::deferred_group_fields`];
    /// the compiled group ignores it.
    GroupFieldDeferred(DeferredField),
}

/// The deferred proxy-group field identities (parsed and stored by the
/// adapter; the runtime application lands with slice 11-4 — D-45).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredField {
    /// `dialer-proxy` — the chain dialer. The pinned reference only
    /// LOGS the group-level key (outboundgroup/parser.go:68-70 — the
    /// value is ignored, no error returned); 12-39 C23a (owner
    /// decision, stricter than the reference): the aeris-config gate
    /// REFUSES the key, so a gated document never carries it. The
    /// deferral remains for documents assembled without the gate
    /// check (the 11-1a adapter contract — stored value + warning
    /// ride D-45 п.3).
    DialerProxy,
    /// `age-secret-key` — the passthrough key (D-45 parse+store).
    AgeSecretKey,
}

/// One parsed-and-stored deferred group field (the D-45 parse+store
/// discipline; the runtime slice 11-4 applies it). The group name and
/// the value are DATA — they never ride diagnostics (warnings/errors
/// carry field identities only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredGroupField {
    /// The group the field was written on.
    pub group: String,
    /// Which field.
    pub field: DeferredField,
    /// The value as written (never logged).
    pub value: String,
}

// ---------------------------------------------------------------------------
// the assembled result
// ---------------------------------------------------------------------------

/// The assembled routing surfaces: the compiled chain + group set, the
/// propagated compile warnings and the stored deferred group fields.
#[derive(Debug)]
pub struct AssembledRouting {
    chain: RuleChain,
    groups: GroupSet,
    /// The group SPECS the compiled set was built from (срез 12-45
    /// P8 — UDP-способности: `disable-udp`/тип/члены/пин живут в
    /// спецификациях, а скомпилированный [`GroupSet`] их не несёт;
    /// вызывающая сторона строит индекс UDP-способности из них —
    /// aeris-core `udp_support`).
    group_specs: Vec<GroupSpec>,
    /// M-11 (срез 13): планы хелсчека провайдеров — собственные
    /// настройки блока `health-check` + реестры протакиванных задач
    /// групп (`use` + явный URL); [`build_provider_health`].
    provider_health: BTreeMap<String, ProviderHealth>,
    warnings: Vec<AssemblyWarning>,
    deferred_group_fields: Vec<DeferredGroupField>,
}

impl AssembledRouting {
    /// The compiled rule chain (its sub-rule sets and provider set are
    /// baked in at compile time).
    pub fn chain(&self) -> &RuleChain {
        &self.chain
    }

    /// The compiled group set.
    pub fn groups(&self) -> &GroupSet {
        &self.groups
    }

    /// The group specs behind the compiled set (срез 12-45 P8 —
    /// материал индекса UDP-способности; документальный порядок).
    pub fn group_specs(&self) -> &[GroupSpec] {
        &self.group_specs
    }

    /// The provider health-check plans (M-11, срез 13): own settings +
    /// pass-through task registries, keyed by sorted provider name
    /// ([`build_provider_health`]).
    pub fn provider_health(&self) -> &BTreeMap<String, ProviderHealth> {
        &self.provider_health
    }

    /// The warnings in deterministic order: vehicle deferrals (sorted
    /// provider names), chain compilation warnings, group field
    /// deferrals (document order).
    pub fn warnings(&self) -> &[AssemblyWarning] {
        &self.warnings
    }

    /// The deferred group fields in document order (dialer-proxy before
    /// age-secret-key within one group).
    pub fn deferred_group_fields(&self) -> &[DeferredGroupField] {
        &self.deferred_group_fields
    }

    /// Consume the assembled surfaces into their owned parts (11-1c
    /// composition surface): the runtime composition builds the
    /// pipeline over the owned chain + group set ([`Pipeline::new`]
    /// owns both — `tun_pipeline`); the warnings/deferred reports ride
    /// the session assembly report. Additive — the borrowing accessors
    /// above stay the default surface.
    #[must_use]
    pub fn into_parts(self) -> AssembledRoutingParts {
        AssembledRoutingParts {
            chain: self.chain,
            groups: self.groups,
            group_specs: self.group_specs,
            provider_health: self.provider_health,
            warnings: self.warnings,
            deferred_group_fields: self.deferred_group_fields,
        }
    }
}

/// The consumed assembled surfaces (11-1c): the owned chain + group
/// set for the pipeline construction plus the reports the session
/// assembly carries ([`AssembledRouting::into_parts`]).
#[derive(Debug)]
pub struct AssembledRoutingParts {
    /// The compiled rule chain.
    pub chain: RuleChain,
    /// The compiled group set.
    pub groups: GroupSet,
    /// The group specs behind the compiled set (срез 12-45 P8 —
    /// материал индекса UDP-способности; [`AssembledRouting::
    /// group_specs`]).
    pub group_specs: Vec<GroupSpec>,
    /// The provider health-check plans (M-11, срез 13; [`AssembledRouting::
    /// provider_health`]).
    pub provider_health: BTreeMap<String, ProviderHealth>,
    /// The compile warnings in deterministic order (the same list the
    /// borrowing accessor reports).
    pub warnings: Vec<AssemblyWarning>,
    /// The deferred group fields in document order.
    pub deferred_group_fields: Vec<DeferredGroupField>,
}

// ---------------------------------------------------------------------------
// the adapter entry points
// ---------------------------------------------------------------------------

/// Assembles the routing surfaces from the document. No geodata
/// resources: geo rules stay inert behind `RequiresResource` warnings
/// (the engine's documented no-geo behavior). See the module docs for
/// the ordering discipline and the failure policy.
pub fn assemble(
    doc: &ConfigDocument,
    user_rules: Option<&UserRules>,
) -> Result<AssembledRouting, AssemblyError> {
    assemble_with_geo(doc, user_rules, &GeoData::new())
}

/// [`assemble`] with the geodata injection point (a future slice wires
/// the decoded resources; the empty bundle behaves exactly like
/// [`assemble`]).
pub fn assemble_with_geo(
    doc: &ConfigDocument,
    user_rules: Option<&UserRules>,
    geo: &GeoData,
) -> Result<AssembledRouting, AssemblyError> {
    let chain_rules = build_chain(doc, user_rules)?;
    let (providers, mut warnings) = build_providers(doc)?;
    let sub_rules = build_sub_rules(doc)?;
    let chain = RuleChain::compile_with_geo(&chain_rules, &sub_rules, &providers, geo)
        .map_err(AssemblyError::Chain)?;
    warnings.extend(chain.warnings().iter().cloned().map(AssemblyWarning::Rule));
    let (specs, deferred) = build_groups(doc, &mut warnings)?;
    let groups = GroupSet::compile(&specs).map_err(AssemblyError::GroupCompile)?;
    // M-11 (срез 13): планы хелсчека провайдеров — ПОСЛЕ компиляции
    // (expected-status групп провалидирован компилятором; защитный
    // отказ — на случай расхождения порядка вызовов).
    let provider_health = build_provider_health(doc, &specs)?;
    Ok(AssembledRouting {
        chain,
        groups,
        // 12-45 P8: спецификации ЕДУТ в отчёт (материал индекса
        // UDP-способности — вызывающая сторона строит его из них;
        // `GroupSet::compile` консумирует спецификации ССЫЛКОЙ).
        group_specs: specs,
        provider_health,
        warnings,
        deferred_group_fields: deferred,
    })
}

// ---------------------------------------------------------------------------
// the chain assembly
// ---------------------------------------------------------------------------

/// The ordered chain lines: enabled user rules first (editor order),
/// then the document `rules:` lines. The extraction reuses the
/// `preview_rules` contract (enabled user rules chained ahead of the
/// document lines — the same order `check` validates) instead of
/// duplicating it; the provenance split is the enabled-user count.
pub(crate) fn build_chain(
    doc: &ConfigDocument,
    user_rules: Option<&UserRules>,
) -> Result<Vec<ChainRule>, AssemblyError> {
    let empty_user;
    let user = match user_rules {
        Some(user) => user,
        None => {
            // The preview surface needs a rule set; the empty one yields
            // the document lines only (it cannot fail).
            empty_user =
                UserRules::from_entries(Vec::new()).expect("an empty user-rule set cannot fail");
            &empty_user
        }
    };
    let mut chain = Vec::new();
    let mut user_count = 0;
    for rule in user.entries() {
        if rule.enabled() {
            chain.push(ChainRule::new(rule.text(), RuleSource::User));
            user_count += 1;
        }
    }
    // preview_rules yields the enabled user lines first (exactly
    // `user_count` of them — already collected above), then the
    // document lines in order.
    for text in doc.preview_rules(user).skip(user_count) {
        chain.push(ChainRule::new(text, RuleSource::Provider));
    }
    Ok(chain)
}

// ---------------------------------------------------------------------------
// the rule-provider assembly
// ---------------------------------------------------------------------------

/// The compiled provider set + the vehicle deferral warnings.
/// Vocabulary dispatch rides the engine parsers; the initial strategy
/// compiles identically for every vehicle (aeris-reload parity): the
/// `payload:` lines verbatim through [`compile_inline_provider`],
/// empty when absent. The `format` spelling is vocabulary-checked here;
/// the vehicle compile consumes it at runtime (D-45).
fn build_providers(
    doc: &ConfigDocument,
) -> Result<(RuleProviderSet, Vec<AssemblyWarning>), AssemblyError> {
    let mut providers = RuleProviderSet::new();
    let mut warnings = Vec::new();
    let Some(section) = doc.rule_providers() else {
        return Ok((providers, warnings));
    };
    for (name, body) in section {
        let map = body.as_object().ok_or(RuleProviderFailure::Body)?;
        // type (required; the vehicle vocabulary).
        let vehicle = match map.get("type") {
            Some(Value::String(text)) => text.as_str(),
            _ => return Err(RuleProviderFailure::Type.into()),
        };
        // behavior (required; ParseBehavior parity — empty fails).
        let behavior_text = match map.get("behavior") {
            Some(Value::String(text)) => text.as_str(),
            _ => return Err(RuleProviderFailure::Behavior.into()),
        };
        let behavior =
            RuleBehavior::parse(behavior_text).map_err(|_| RuleProviderFailure::Behavior)?;
        // format (optional; the empty spelling is the YAML default).
        let format_text = match map.get("format") {
            None | Some(Value::Null) => "",
            Some(Value::String(text)) => text,
            Some(_) => return Err(RuleProviderFailure::Format.into()),
        };
        RuleFormat::parse(format_text).map_err(|_| RuleProviderFailure::Format)?;
        // payload (optional list of strings; null reads as absent).
        let payload = match map.get("payload") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_owned)
                        .ok_or(RuleProviderFailure::Payload)
                })
                .collect::<Result<Vec<String>, _>>()?,
            Some(_) => return Err(RuleProviderFailure::Payload.into()),
        };
        let provider =
            compile_inline_provider(behavior, &payload).map_err(RuleProviderFailure::Compile)?;
        match vehicle {
            "inline" => {}
            "file" | "http" => warnings.push(AssemblyWarning::ProviderVehicleDeferred),
            _ => return Err(RuleProviderFailure::Type.into()),
        }
        providers.insert(name.clone(), provider);
    }
    Ok((providers, warnings))
}

// ---------------------------------------------------------------------------
// the sub-rule assembly
// ---------------------------------------------------------------------------

/// The sub-rule sets (name → rule lines). The section shape is outside
/// the structural gate (CFG-01 unchecked), so the mapping owns it here,
/// fail-closed: non-empty keys; values are lists of non-empty strings
/// (an explicit null reads as an empty set — the FlClashX emission
/// parity). Cyclic references fail through the chain compilation
/// (`CompileError::SubRuleCycle`, the verifySubRule parity).
pub(crate) fn build_sub_rules(
    doc: &ConfigDocument,
) -> Result<BTreeMap<String, Vec<String>>, AssemblyError> {
    let mut sets = BTreeMap::new();
    let Some(section) = doc.sub_rules() else {
        return Ok(sets);
    };
    for (name, value) in section {
        if name.trim().is_empty() {
            return Err(AssemblyError::SubRuleShape("sub-rules.key"));
        }
        let lines = match value {
            Value::Null => Vec::new(),
            Value::Array(items) => items
                .iter()
                .map(|item| match item {
                    Value::String(text) if !text.trim().is_empty() => Ok(text.clone()),
                    _ => Err(AssemblyError::SubRuleShape("sub-rules[][]")),
                })
                .collect::<Result<Vec<String>, _>>()?,
            _ => return Err(AssemblyError::SubRuleShape("sub-rules[][]")),
        };
        sets.insert(name.clone(), lines);
    }
    Ok(sets)
}

// ---------------------------------------------------------------------------
// the group assembly
// ---------------------------------------------------------------------------

/// The reference empty-fallback default (parser.go:76-78: an absent
/// or empty spelling reads as «COMPATIBLE»).
const DEFAULT_EMPTY_FALLBACK: &str = "COMPATIBLE";

/// The reference builtin targets (config.go:900-905) — the legal
/// `empty-fallback` node set besides the explicit proxies: they are
/// nodes, never groups (the `ProxyGroup` check, parser.go:83-85).
const BUILTIN_TARGETS: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
];

/// The group specs + the deferred field stores/warnings. The mapping is
/// fail-closed on its own (the `tun_command` precedent): required
/// name/type strings, typed health options, string members. Common
/// options map for every kind; per-kind options decode the way the
/// reference decoder does (other kinds keep their defaults — the
/// reference drops unknown per-type options). Membership parity
/// (срез 12-20, parser.go:89-121 + groupbase.go:66-80/200-232):
/// `include-all`/`include-all-proxies`/`include-all-providers`, the
/// backtick-separated `filter`/`exclude-filter` patterns and the
/// `empty-fallback` validation/computation. The deferred fields
/// (`dialer-proxy`/`age-secret-key`, D-45) are stored + reported; the
/// compiled group ignores them until slice 11-4.
pub(crate) fn build_groups(
    doc: &ConfigDocument,
    warnings: &mut Vec<AssemblyWarning>,
) -> Result<(Vec<GroupSpec>, Vec<DeferredGroupField>), AssemblyError> {
    let mut specs = Vec::new();
    let mut deferred = Vec::new();
    let Some(groups) = doc.proxy_groups() else {
        return Ok((specs, deferred));
    };
    // The membership universe (срез 12-20): the sorted explicit proxy
    // names (the reference `AllProxies`, config.go:920+956 — slices.Sort;
    // UTF-8 byte order is Rust's `Ord`) + the provider count.
    let all_names = all_proxy_names(doc);
    // Имя → КАНОНИЧЕСКИЙ тип адаптера (срез 12-43d P9 — паритет
    // `exclude-type`: эталон сравнивает `p.Type().String()` @
    // constant/adapters.go:179-258; строки YAML-токенов НЕ
    // признаются — только канон, `strings.EqualFold` гейт
    // groupbase.go:217).
    let member_types = member_type_index(doc);
    // Срез 12-46 P13 (`use`-валидация, паритет `getProviders` @
    // parser.go:235-249): инвентарь провайдеров (сортированные ключи)
    // + предскан имён proxy-групп (защитный — malformed-записи домен
    // структурного гейта, прецедент [`all_proxy_names`]).
    let provider_names = all_provider_names(doc);
    let group_names: Vec<&str> = groups
        .iter()
        .filter_map(|entry| {
            entry
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
        })
        .collect();
    for group in groups {
        let map = group.as_object().ok_or(GroupFailure::Body)?;
        let name = required_field(map, "name", "proxy-groups[].name")?;
        let kind_text = required_field(map, "type", "proxy-groups[].type")?;
        let kind = GroupKind::parse(kind_text).map_err(|_| GroupFailure::Kind)?;
        let mut members = Vec::new();
        match map.get("proxies") {
            None => {}
            Some(Value::Array(items)) => {
                for item in items {
                    match item {
                        Value::String(text) if !text.trim().is_empty() => {
                            members.push(text.clone());
                        }
                        _ => {
                            return Err(GroupFailure::Field("proxy-groups[].proxies").into());
                        }
                    }
                }
            }
            Some(_) => return Err(GroupFailure::Field("proxy-groups[].proxies").into()),
        }
        // -- membership parity (срез 12-20) --------------------------------
        let include_all = optional_bool(map, "include-all", "proxy-groups[].include-all")?;
        let include_all_proxies = include_all
            || optional_bool(
                map,
                "include-all-proxies",
                "proxy-groups[].include-all-proxies",
            )?;
        let include_all_providers = include_all
            || optional_bool(
                map,
                "include-all-providers",
                "proxy-groups[].include-all-providers",
            )?;
        // `use` — источник членства (срез 12-46 P13, паритет
        // parser.go:132-153 + `getProviders`:235-249): имена
        // разбираются в спецификацию; `include-all-providers` ЗАМЕНЯЕТ
        // список всем инвентарём (parser.go:92-94 — присваивание, НЕ
        // добавление); каждое имя валидируется против инвентаря
        // провайдеров и имён групп (неизвестное имя / группа — отказ
        // типизированно, значения в диагностику не попадают).
        // Разворачивание членства — на rebuild
        // ([`expand_use_members`]; здесь маппингов ещё нет).
        let mut use_names: Vec<String> = match map.get("use") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut names = Vec::new();
                for item in items {
                    match item {
                        Value::String(text) => names.push(text.clone()),
                        _ => return Err(GroupFailure::Field("proxy-groups[].use").into()),
                    }
                }
                names
            }
            Some(_) => return Err(GroupFailure::Field("proxy-groups[].use").into()),
        };
        if include_all_providers {
            use_names = all_provider_names(doc);
        }
        for name in &use_names {
            // Паритет `getProviders` (parser.go:235-249): поиск — в
            // ОБЪЕДИНЁННОМ инвентаре (эталонный `providersMap`
            // содержит И провайдеров, И группы-Compatible @
            // parser.go:184): найдено + группа → «can't contains in
            // `use`»; не найдено → «not found».
            let is_provider = provider_names.iter().any(|provider| provider == name);
            let is_group = group_names.iter().any(|group| *group == name);
            if !is_provider && !is_group {
                return Err(GroupFailure::UnknownUseProvider.into());
            }
            if is_group {
                return Err(GroupFailure::GroupInUse.into());
            }
        }
        // The `use` count keeps the empty-result check honest (parser.go:
        // 112/117-119: `errMissProxy` fires only when BOTH lists are
        // empty).
        let effective_use = use_names.len();
        // `empty-fallback` (parser.go:76-85): validated for EVERY group
        // — a builtin target or an explicit proxy; a group name (or any
        // unknown name) fails.
        let fallback = optional_str(map, "empty-fallback", "proxy-groups[].empty-fallback")?
            .filter(|text| !text.is_empty())
            .unwrap_or(DEFAULT_EMPTY_FALLBACK);
        if !BUILTIN_TARGETS.contains(&fallback)
            && !all_names.iter().any(|candidate| candidate == fallback)
        {
            return Err(GroupFailure::EmptyFallback.into());
        }
        // The filter/exclude-filter patterns compile for EVERY group
        // (the reference `NewGroupBase` compiles both regardless of
        // `include-all`; an invalid reference pattern panics — Aeris
        // fails closed with a typed error instead, the same outcome).
        // `filter` only WALKS the membership below `include-all-proxies`
        // (parser.go:97); `exclude-filter` always applies (the runtime
        // GetProxies parity).
        let filter = group_filter::parse(
            optional_str(map, "filter", "proxy-groups[].filter")?.unwrap_or(""),
            "proxy-groups[].filter",
        )
        .map_err(GroupFailure::FilterRegex)?;
        if include_all_proxies {
            // parser.go:97-117: filter-matched nodes — or ALL nodes when
            // no filter. The parity walk is node × expression (a name
            // matching several expressions is appended per expression —
            // the reference quirk, parser.go:104-110). An empty result
            // with an empty `use` becomes the fallback member.
            match filter {
                Some(filter) => {
                    for candidate in &all_names {
                        for regex in filter.regexes() {
                            if regex.is_match(candidate) {
                                members.push(candidate.clone());
                            }
                        }
                    }
                }
                None => members.extend(all_names.iter().cloned()),
            }
            if members.is_empty() && effective_use == 0 {
                members.push(fallback.to_owned());
            }
        }
        // `exclude-filter`: the reference applies it at RUNTIME
        // (groupbase.go:200-232 — the whole member list, explicit
        // members included; an empty result becomes the fallback
        // member). Aeris membership is static — the same outcome is
        // computed at assembly time (dynamic provider membership would
        // need the deferred vehicle binding, D-45). A group that had
        // no members stays empty (the `use`-only boundary above).
        if let Some(exclude) = group_filter::parse(
            optional_str(map, "exclude-filter", "proxy-groups[].exclude-filter")?.unwrap_or(""),
            "proxy-groups[].exclude-filter",
        )
        .map_err(GroupFailure::FilterRegex)?
        {
            let had_members = !members.is_empty();
            members.retain(|member| !exclude.matches(member));
            if had_members && members.is_empty() && effective_use == 0 {
                members.push(fallback.to_owned());
            }
        }
        // `exclude-type` (срез 12-43d P9): эталон применяет ПОСЛЕ
        // exclude-filter (groupbase.go:211-224 — канонический тип
        // `p.Type().String()` + `strings.EqualFold`; сплит `|` —
        // groupbase.go:58-62). Членство Aeris статично — тот же итог
        // вычисляется на сборке (прецедент exclude-filter выше).
        // Член с НЕразрешимым типом (ни proxies[], ни proxy-groups[]) —
        // RETAIN: исключение только при ИЗВЕСТНОМ типе и совпадении
        // (консервативное направление — тихое исключение недопустимо).
        if let Some(text) = optional_str(map, "exclude-type", "proxy-groups[].exclude-type")?
            && !text.is_empty()
        {
            let excluded: Vec<&str> = text.split('|').filter(|part| !part.is_empty()).collect();
            let had_members = !members.is_empty();
            members.retain(|member| match member_types.get(member.as_str()) {
                None => true,
                Some(canonical) => !excluded
                    .iter()
                    .any(|excluded| excluded.eq_ignore_ascii_case(canonical)),
            });
            if had_members && members.is_empty() && effective_use == 0 {
                members.push(fallback.to_owned());
            }
        }
        let mut spec = GroupSpec::new(name, kind, members);
        // Common options (GroupCommonOption parity). `url` keeps the
        // strict null policy of the health check (present null fails —
        // the check parity); absent keeps the reference defaults that
        // GroupSet::compile resolves.
        spec.url = match map.get("url") {
            None => String::new(),
            Some(Value::String(text)) => text.clone(),
            Some(_) => return Err(GroupFailure::Field("proxy-groups[].url").into()),
        };
        // URL-фолбэк (срез 12-46 P13 — паритет parser.go:138-148): пустой
        // URL группы + непустой `use` → первый непустой health-check URL
        // провайдеров (порядок `use`; `enable` НЕ значим — provider.go:
        // 95-97 `HealthCheckURL` возвращает настроенный URL); ни одного →
        // остаётся пусто (дефолт эталона резолвит [`GroupSet::compile`]).
        if let Some(providers) = doc.proxy_providers()
            && spec.url.is_empty()
            && !use_names.is_empty()
        {
            for name in &use_names {
                if let Some(url) = providers
                    .get(name)
                    .and_then(|entry| entry.get("health-check"))
                    .and_then(|health| health.get("url"))
                    .and_then(Value::as_str)
                    .filter(|url| !url.is_empty())
                {
                    spec.url = url.to_owned();
                    break;
                }
            }
        }
        // Срез 12-46 P13: источник `use` едет в спецификации (развёртывание
        // на rebuild — [`expand_use_members`]).
        spec.use_providers = use_names;
        spec.timeout_ms = optional_uint(map, "timeout", "proxy-groups[].timeout")?.unwrap_or(0);
        spec.interval_secs =
            optional_uint(map, "interval", "proxy-groups[].interval")?.unwrap_or(0);
        spec.max_failed_times =
            match optional_uint(map, "max-failed-times", "proxy-groups[].max-failed-times")? {
                Some(times) => usize::try_from(times)
                    .map_err(|_| GroupFailure::Field("proxy-groups[].max-failed-times"))?,
                None => 0,
            };
        spec.lazy = match map.get("lazy") {
            None => true,
            Some(Value::Bool(value)) => *value,
            Some(_) => return Err(GroupFailure::Field("proxy-groups[].lazy").into()),
        };
        // `disable-udp` (срез 12-45 P8 — паритет GroupOption.DisableUDP
        // @ outboundgroup/parser.go:36): общий ключ ВСЕХ типов групп;
        // строгий bool (прецедент include-all: absent/null → false,
        // не-bool → отказ — расхождение с слабой типизацией эталона
        // задокументировано, PARITY §5 12-20). Потребление — индекс
        // UDP-способности (aeris-core `udp_support`), НЕ GroupSet.
        spec.disable_udp = optional_bool(map, "disable-udp", "proxy-groups[].disable-udp")?;
        // expected-status: the reference decoder is weakly typed — a
        // scalar spelling coerces into the string field
        // (WeaklyTypedInput; the profile emits `204` unquoted). Aeris
        // mirrors the INTEGER form (12-19 порт-список precedent: целые
        // строкифицируются); дробные/bool/списки — отказ с тем же
        // итогом (эталон строкифицирует и отказывает на разборе
        // диапазона — сессия не собирается в обоих случаях).
        let expected_status = match map.get("expected-status") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(Value::Number(number)) => Some(
                number
                    .as_i64()
                    .map(|value| value.to_string())
                    .ok_or(GroupFailure::Field("proxy-groups[].expected-status"))?,
            ),
            Some(_) => {
                return Err(GroupFailure::Field("proxy-groups[].expected-status").into());
            }
        };
        if let Some(text) = expected_status {
            spec = spec.with_expected_status(text);
        }
        // Per-kind options (the reference decodes them per type).
        match kind {
            GroupKind::UrlTest => {
                if let Some(value) = map.get("tolerance") {
                    spec.tolerance = value
                        .as_u64()
                        .and_then(|bits| u16::try_from(bits).ok())
                        .ok_or(GroupFailure::Tolerance)?;
                }
            }
            GroupKind::LoadBalance => {
                if let Some(text) = optional_str(map, "strategy", "proxy-groups[].strategy")? {
                    spec = spec.with_strategy(
                        LoadBalanceStrategy::parse(text).map_err(|_| GroupFailure::Strategy)?,
                    );
                }
                if let Some(text) = optional_str(map, "hash-key", "proxy-groups[].hash-key")? {
                    spec = spec.with_hash_key(
                        HashKeyMode::parse(text).map_err(|_| GroupFailure::HashKey)?,
                    );
                }
            }
            GroupKind::Select => {
                if let Some(text) =
                    optional_str(map, "default-selected", "proxy-groups[].default-selected")?
                    && !text.is_empty()
                {
                    spec = spec.with_fixed(text);
                }
            }
            GroupKind::Fallback => {}
        }
        // Deferred fields (D-45 parse+store; runtime application 11-4):
        // a present non-empty value is stored + reported; the compiled
        // group ignores it.
        for (field, key, path) in [
            (
                DeferredField::DialerProxy,
                "dialer-proxy",
                "proxy-groups[].dialer-proxy",
            ),
            (
                DeferredField::AgeSecretKey,
                "age-secret-key",
                "proxy-groups[].age-secret-key",
            ),
        ] {
            if let Some(text) = optional_str(map, key, path)?
                && !text.is_empty()
            {
                deferred.push(DeferredGroupField {
                    group: name.to_owned(),
                    field,
                    value: text.to_owned(),
                });
                warnings.push(AssemblyWarning::GroupFieldDeferred(field));
            }
        }
        specs.push(spec);
    }
    Ok((specs, deferred))
}

// ---------------------------------------------------------------------------
// provider health-check plans (M-11, срез 13)
// ---------------------------------------------------------------------------

/// Планы хелсчека провайдеров (M-11, срез 13 — «протакивание URL
/// провайдерам»).
///
/// Паритет двух поверхностей эталона:
///
/// - собственные настройки: `ParseProxyProvider`:59-71 + `NewHealthCheck`
///   @ adapter/provider/healthcheck.go:195-217 (вывод —
///   [`ProviderHealth::new`]);
/// - протакивание: `addTestUrlToProviders` @ adapter/outboundgroup/
///   parser.go:149-151/251-259 + `RegisterHealthCheckTask` @
///   adapter/provider/healthcheck.go:68-113 — группа с непустым `use`
///   и ЯВНЫМ URL регистрирует URL (ranges + фильтр + интервал) на
///   каждом используемом провайдере; пустой URL группы — ветка
///   фолбэка (parser.go:139-148), регистрации НЕТ.
///
/// Вызов — ПОСЛЕ `GroupSet::compile` (expected-status групп
/// провалидирован компилятором; защитный отказ — на случай
/// расхождения порядка вызовов).
///
/// Детерминизм (D-54): группы — документный порядок, `use` — порядок
/// документа, планы — ключи-имена провайдеров (сортировка).
pub(crate) fn build_provider_health(
    doc: &ConfigDocument,
    specs: &[GroupSpec],
) -> Result<BTreeMap<String, ProviderHealth>, AssemblyError> {
    let mut plans: BTreeMap<String, ProviderHealth> = BTreeMap::new();
    // -- Собственные настройки: КАЖДЫЙ провайдер (паритет: hc
    // конструируется в ParseProxyProvider всегда). Malformed-записи
    // пропускаются защитно — структурный гейт/п.4 владеют отказом
    // (прецедент [`all_proxy_names`]).
    if let Some(providers) = doc.proxy_providers() {
        for (name, entry) in providers {
            let Some(map) = entry.as_object() else {
                continue;
            };
            plans.insert(name.clone(), build_provider_own_health(map)?);
        }
    }
    // -- Протакивание (паритет parser.go:132-153): группа с `use` и
    // ЯВНЫМ URL регистрирует задачи на используемых провайдерах.
    for spec in specs {
        if spec.use_providers.is_empty() {
            continue;
        }
        // Поля группы — из документа (защитно: спецификация
        // построена из этого документа — группа всегда находится;
        // прецедент [`expand_use_members`]).
        let Some(map) = doc.proxy_groups().into_iter().flatten().find_map(|entry| {
            let map = entry.as_object()?;
            (map.get("name").and_then(Value::as_str) == Some(spec.name.as_str())).then_some(map)
        }) else {
            continue;
        };
        // Явный URL документа: пустой/отсутствующий → ветка фолбэка
        // (parser.go:139-148 — регистрации НЕТ). Нестрокая форма —
        // защитный пропуск (build_groups валидировал поле).
        let Some(url) = map.get("url").and_then(Value::as_str) else {
            continue;
        };
        if url.is_empty() {
            continue;
        }
        // Ranges группы: компилятор уже провалидировал
        // expected-status (защитный отказ — на случай расхождения).
        let ranges = parse_status_spec(&spec.expected_status)
            .map_err(|_| AssemblyError::ProviderHealth("proxy-groups[].expected-status"))?;
        // Фильтр группы — документный источник (детерминированный
        // перечитываемый парсинг — прецедент [`expand_use_members`]).
        let filter = map.get("filter").and_then(Value::as_str).unwrap_or("");
        // Интервал — сырое значение спецификации (паритет
        // `uint(groupOption.Interval)` @ parser.go:150 — до резолва
        // дефолтов).
        for name in &spec.use_providers {
            // Имя валидировано на ассембли (прецедент `getProviders`):
            // план существует; защитный пропуск — на случай
            // расхождения.
            if let Some(plan) = plans.get_mut(name) {
                plan.register_task(url, ranges.clone(), filter, spec.interval_secs);
            }
        }
    }
    Ok(plans)
}

/// Собственные настройки хелсчека одного провайдера (паритет
/// `ParseProxyProvider`:59-71 + `NewHealthCheck`:195-217 — вывод в
/// [`ProviderHealth::new`]). Строгая форма полей (прецедент
/// [`optional_bool`]/[`optional_uint`]: дивергенция слабой типизации
/// эталона задокументирована, PARITY §5 12-20); ranges парсятся
/// ВСЕГДА (паритет :59 — ошибка ломает конструкцию провайдера), даже
/// при пустом URL (обнуление — внутри [`ProviderHealth::new`]).
fn build_provider_own_health(entry: &Map<String, Value>) -> Result<ProviderHealth, AssemblyError> {
    // Дефолты конструкции блока (parser.go:50-54 — пред-инициализация
    // lazy=true; отсутствующий блок — нули).
    let mut enable = false;
    let mut url = String::new();
    let mut interval_secs: u64 = 0;
    let mut test_timeout_secs: u64 = 0;
    let mut lazy = true;
    let mut expected_status = String::new();
    if let Some(block) = entry.get("health-check") {
        let map = block.as_object().ok_or(AssemblyError::ProviderHealth(
            "proxy-providers[].health-check",
        ))?;
        // enable: отсутствует/null → false; не-bool → отказ.
        enable = match map.get("enable") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => {
                return Err(AssemblyError::ProviderHealth(
                    "proxy-providers[].health-check.enable",
                ));
            }
        };
        url = provider_str(map, "url", "proxy-providers[].health-check.url")?;
        interval_secs = provider_uint(map, "interval", "proxy-providers[].health-check.interval")?;
        test_timeout_secs =
            provider_uint(map, "timeout", "proxy-providers[].health-check.timeout")?;
        // lazy: отсутствует/null → TRUE (пред-инициализация
        // parser.go:50-54); не-bool → отказ.
        lazy = match map.get("lazy") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => {
                return Err(AssemblyError::ProviderHealth(
                    "proxy-providers[].health-check.lazy",
                ));
            }
        };
        expected_status = provider_str(
            map,
            "expected-status",
            "proxy-providers[].health-check.expected-status",
        )?;
    }
    // Паритет :59 — ошибка ranges ломает конструкцию провайдера
    // (значения в диагностику НЕ едут — DIAGNOSTICS).
    let ranges = parse_status_spec(&expected_status).map_err(|_| {
        AssemblyError::ProviderHealth("proxy-providers[].health-check.expected-status")
    })?;
    Ok(ProviderHealth::new(
        &url,
        ranges,
        enable,
        interval_secs,
        test_timeout_secs,
        lazy,
    ))
}

/// Строка вложенного блока хелсчека: отсутствует/null → пустая;
/// не-строка → отказ (прецедент [`optional_str`]).
fn provider_str(
    map: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<String, AssemblyError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(AssemblyError::ProviderHealth(path)),
    }
}

/// Целое вложенного блока хелсчека: отсутствует → 0; null/не-целое/
/// отрицательное → отказ (прецедент [`optional_uint`]).
fn provider_uint(
    map: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<u64, AssemblyError> {
    match map.get(key) {
        None => Ok(0),
        Some(value) => value.as_u64().ok_or(AssemblyError::ProviderHealth(path)),
    }
}

// ---------------------------------------------------------------------------
// `use` expansion (срез 12-46 P13)
// ---------------------------------------------------------------------------

/// Payload → члены (имя + канонический тип). Записи без имени
/// пропускаются защитно (прецедент [`all_proxy_names`]: структурный
/// гейт — их домен).
fn payload_members(payload: Option<&Vec<Value>>) -> Vec<(String, Option<&'static str>)> {
    payload
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())?;
            let canonical = entry
                .get("type")
                .and_then(Value::as_str)
                .and_then(canonical_adapter_type);
            Some((name.to_owned(), canonical))
        })
        .collect()
}

/// Разворачивает членство `use_providers` по загруженным маппингам
/// провайдеров (срез 12-46 P13; паритет `GroupBase.GetProxies` @
/// groupbase.go:122-235 — эталон ходит ДИНАМИЧЕСКИ: версии провайдеров
/// перестраивают список членов; членство Aeris статично на снимок,
/// поэтому обход происходит на rebuild по загруженным маппингам —
/// `provider_runtime::rebuild`).
///
/// Структура обхода (паритет эталона):
///
/// - явные `members` = Compatible-провайдер (parser.go:178-184) —
///   фильтры членства его минуют (groupbase.go:147-150), действуют
///   только exclude-filter/exclude-type;
/// - каждое имя `use_providers` = один не-Compatible провайдер: без
///   `filter` — все его прокси (groupbase.go:141-144); с `filter` —
///   обход фильтром на уровне провайдера с дедупликацией на провайдер
///   (groupbase.go:145-167 — квирк паритета: одно выражение добавляет
///   имя один раз на провайдер);
/// - квирк переупорядочивания MULTI-фильтра (groupbase.go:169-194):
///   когда провайдеров > 1 И выражений фильтра > 1 — весь список
///   переупорядочен (совпавшие первыми в порядке выражений,
///   не совпавшие в конце, дедупликация по имени);
/// - exclude-filter/exclude-type — весь список (groupbase.go:196-224);
///   явные члены отфильтрованы на ассембли — retain идемпотентен,
///   применяется ко всему списку (структурная точность);
/// - пустой результат → член empty-fallback (groupbase.go:226-228 —
///   эталон ВСЕГДА возвращает фолбэк; ассембли пушит его лишь при
///   пустом `use`, поэтому разворачивание пушит его, когда развёрнутый
///   список пуст).
///
/// Типы членов для exclude-type: токен `type` payload → канон
/// ([`canonical_adapter_type`]); неизвестный токен → член
/// RETAIN (консервативное направление — паритет статического пути).
/// Фильтры/фолбэк переводятся из документа заново (детерминированно —
/// тот же парсинг, что в `build_groups`; частота rebuild делает
/// перепарсинг незначимым; ошибка парсинга невозможна — build_groups
/// уже отказал бы fail-closed на том же поле).
pub(crate) fn expand_use_members(
    specs: &mut [GroupSpec],
    doc: &ConfigDocument,
    mappings: &BTreeMap<String, Vec<Value>>,
) {
    let member_types = member_type_index(doc);
    for spec in specs.iter_mut() {
        if spec.use_providers.is_empty() {
            continue;
        }
        // Поля группы переводятся из документа (защитно: спецификация
        // построена из этого документа — группа всегда находится).
        let Some(map) = doc.proxy_groups().into_iter().flatten().find_map(|entry| {
            let map = entry.as_object()?;
            (map.get("name").and_then(Value::as_str) == Some(spec.name.as_str())).then_some(map)
        }) else {
            continue;
        };
        let filter = group_filter::parse(
            optional_str(map, "filter", "proxy-groups[].filter")
                .ok()
                .flatten()
                .unwrap_or(""),
            "proxy-groups[].filter",
        )
        .ok()
        .flatten();
        let exclude_filter = group_filter::parse(
            optional_str(map, "exclude-filter", "proxy-groups[].exclude-filter")
                .ok()
                .flatten()
                .unwrap_or(""),
            "proxy-groups[].exclude-filter",
        )
        .ok()
        .flatten();
        let exclude_types: Vec<String> =
            optional_str(map, "exclude-type", "proxy-groups[].exclude-type")
                .ok()
                .flatten()
                .filter(|text| !text.is_empty())
                .map(|text| {
                    text.split('|')
                        .filter(|part| !part.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
        let fallback = optional_str(map, "empty-fallback", "proxy-groups[].empty-fallback")
            .ok()
            .flatten()
            .filter(|text| !text.is_empty())
            .unwrap_or(DEFAULT_EMPTY_FALLBACK)
            .to_owned();
        // Комбинированный список: (имя, канонический тип). Явные члены =
        // Compatible-провайдер — ПЕРВЫЕ (эталонный порядок:
        // `providers = append([]P.ProxyProvider{pd}, providers...)` @
        // parser.go:183).
        let mut full: Vec<(String, Option<&'static str>)> =
            Vec::with_capacity(spec.members.len() + spec.use_providers.len());
        for member in &spec.members {
            let canonical = member_types.get(member.as_str()).copied();
            full.push((member.clone(), canonical));
        }
        // Члены провайдеров в порядке `use` (эталон: append в
        // groupbase.go:141-167).
        let mut expanded: Vec<(String, Option<&'static str>)> = Vec::new();
        match &filter {
            None => {
                for name in &spec.use_providers {
                    expanded.extend(payload_members(mappings.get(name)));
                }
            }
            Some(filter) => {
                for name in &spec.use_providers {
                    let payload = payload_members(mappings.get(name));
                    // Дедупликация на уровне провайдера (паритет proxiesSet
                    // @ groupbase.go:153-163).
                    let mut seen: BTreeSet<&str> = BTreeSet::new();
                    for regex in filter.regexes() {
                        for (member_name, canonical) in &payload {
                            if regex.is_match(member_name) && seen.insert(member_name.as_str()) {
                                expanded.push((member_name.clone(), *canonical));
                            }
                        }
                    }
                }
            }
        }
        full.extend(expanded);
        // Квирк переупорядочивания (groupbase.go:169-194): провайдеров > 1
        // (явный Compatible + `use`) И выражений фильтра > 1.
        let provider_total = usize::from(!spec.members.is_empty()) + spec.use_providers.len();
        if provider_total > 1
            && filter
                .as_ref()
                .is_some_and(|filter| filter.regexes().len() > 1)
        {
            let filter = filter.as_ref().expect("проверено выше");
            let mut ordered: Vec<(String, Option<&'static str>)> = Vec::with_capacity(full.len());
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            for regex in filter.regexes() {
                for item in &full {
                    if regex.is_match(&item.0) && seen.insert(item.0.as_str()) {
                        ordered.push(item.clone());
                    }
                }
            }
            for item in &full {
                if seen.insert(item.0.as_str()) {
                    ordered.push(item.clone());
                }
            }
            full = ordered;
        }
        // exclude-filter/exclude-type — весь список (идемпотентно для
        // явных членов: ассембли уже отфильтровал).
        if let Some(exclude) = &exclude_filter {
            full.retain(|(name, _)| !exclude.matches(name));
        }
        if !exclude_types.is_empty() {
            full.retain(|(_, canonical)| match canonical {
                None => true,
                Some(canonical) => !exclude_types
                    .iter()
                    .any(|excluded| excluded.eq_ignore_ascii_case(canonical)),
            });
        }
        // Пустой результат → член empty-fallback (паритет
        // groupbase.go:226-228).
        if full.is_empty() {
            spec.members = vec![fallback];
        } else {
            spec.members = full.into_iter().map(|(name, _)| name).collect();
        }
    }
}

// ---------------------------------------------------------------------------
// field mapping helpers (fail-closed on their own — the tun_command
// precedent; the values never ride the errors)
// ---------------------------------------------------------------------------

/// A required non-empty string field (the `required` check parity:
/// absent, null, non-string or blank fails; the value rides verbatim).
fn required_field<'a>(
    map: &'a Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<&'a str, GroupFailure> {
    match map.get(key) {
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(text),
        _ => Err(GroupFailure::Field(path)),
    }
}

/// An optional string field: absent or null reads as unset; a present
/// non-string fails (the `optional_string_field` parity).
fn optional_str<'a>(
    map: &'a Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<Option<&'a str>, GroupFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(GroupFailure::Field(path)),
    }
}

/// An optional non-negative integer field: absent reads as unset; a
/// present null, non-integer, negative or out-of-range value fails (the
/// `interval`/`timeout` check parity).
fn optional_uint(
    map: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<Option<u64>, GroupFailure> {
    match map.get(key) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or(GroupFailure::Field(path)),
    }
}

/// An optional boolean field: absent or null reads as false; a present
/// non-boolean fails (срез 12-20). The reference decoder is weakly
/// typed (string spellings coerce); Aeris keeps its strict-shape
/// precedent — the divergence is documented (PARITY §5, 12-20).
fn optional_bool(
    map: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<bool, GroupFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(GroupFailure::Field(path)),
    }
}

/// The membership universe (срез 12-20): the explicit proxy names,
/// sorted (the reference `AllProxies` — config.go:920 collects them in
/// document order, config.go:956 `slices.Sort`; UTF-8 byte order is
/// Rust's `Ord`). Malformed entries are skipped defensively — the
/// structural gate owns their rejection, and a nameless entry can
/// never be a member.
fn all_proxy_names(doc: &ConfigDocument) -> Vec<String> {
    let mut names: Vec<String> = doc
        .proxies()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            entry
                .get("name")
                .and_then(|value| value.as_str())
                .filter(|name| !name.trim().is_empty())
                .map(str::to_owned)
        })
        .collect();
    names.sort();
    names
}

/// Все имена `proxy-providers` (срез 12-46 P13 — эталонный `AllProviders`:
/// config.go собирает в порядке документа + `slices.Sort`;
/// serde_json::Map БЕЗ `preserve_order` = BTreeMap — ключи уже
/// отсортированы, UTF-8 байтовый порядок).
fn all_provider_names(doc: &ConfigDocument) -> Vec<String> {
    doc.proxy_providers()
        .map(|providers| providers.keys().cloned().collect())
        .unwrap_or_default()
}

/// YAML-токен типа носителя/группы → КАНОНИЧЕСкое имя адаптера
/// (срез 12-43d P9 — паритет `AdapterType.String()` @
/// mihomo constant/adapters.go:179-258). `None` — токен вне
/// эталонного реестра: тип не канонизуется, член никогда не
/// совпадёт с `exclude-type`-токеном (эталон: `p.Type()` всегда
/// из реестра — аналогично здесь неизвестный тип не исключается).
fn canonical_adapter_type(token: &str) -> Option<&'static str> {
    let canonical = match token.to_ascii_lowercase().as_str() {
        // Носители (YAML-токены `proxies[].type` эталонного parser.go).
        "ss" => "Shadowsocks",
        "ssr" => "ShadowsocksR",
        "snell" => "Snell",
        "socks5" => "Socks5",
        "http" => "Http",
        "vmess" => "Vmess",
        "vless" => "Vless",
        "trojan" => "Trojan",
        "hysteria" => "Hysteria",
        "hysteria2" => "Hysteria2",
        "wireguard" => "WireGuard",
        "tuic" => "Tuic",
        "ssh" => "Ssh",
        "mieru" => "Mieru",
        "anytls" => "AnyTLS",
        "sudoku" => "Sudoku",
        "masque" => "Masque",
        "trust-tunnel" => "TrustTunnel",
        "shadow-quic" => "ShadowQuic",
        "openvpn" => "OpenVPN",
        "tailscale" => "Tailscale",
        "zerotier" => "ZeroTier",
        "easytier" => "EasyTier",
        "gost-relay" => "GostRelay",
        // Встроенные цели (носителей не дилятся, но членство
        // имя несут — эталон их тоже исключает по типу).
        "direct" => "Direct",
        "reject" => "Reject",
        "reject-drop" => "RejectDrop",
        "compatible" => "Compatible",
        "pass" => "Pass",
        "pass-rule" => "PassRule",
        "rematch" => "Rematch",
        "dns" => "Dns",
        // Группы (YAML-токены `proxy-groups[].type` — [`GroupKind`]).
        "select" => "Selector",
        "url-test" => "URLTest",
        "fallback" => "Fallback",
        "load-balance" => "LoadBalance",
        _ => return None,
    };
    Some(canonical)
}

/// Имя члена → канонический тип (срез 12-43d P9): `proxies[]`
/// (носитель) + `proxy-groups[]` (группа — членство групп в группах
/// допустимо эталоном). malformed-записи пропускаются защитно
/// (прецедент [`all_proxy_names`]: структурный гейт — их домен).
fn member_type_index(doc: &ConfigDocument) -> BTreeMap<String, &'static str> {
    let mut index: BTreeMap<String, &'static str> = BTreeMap::new();
    for source in [doc.proxies(), doc.proxy_groups()] {
        for entry in source.into_iter().flatten() {
            let Some(name) = entry
                .get("name")
                .and_then(|value| value.as_str())
                .filter(|name| !name.trim().is_empty())
            else {
                continue;
            };
            let Some(canonical) = entry
                .get("type")
                .and_then(|value| value.as_str())
                .and_then(canonical_adapter_type)
            else {
                continue;
            };
            index.insert(name.to_owned(), canonical);
        }
    }
    index
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_config::UserRule;
    use aeris_routing::{Metadata, RuleSource, WarningKind};

    fn document(yaml: &str) -> ConfigDocument {
        ConfigDocument::parse(yaml.to_owned()).expect("fixture document parses")
    }

    fn users(rules: &[(&str, bool)]) -> UserRules {
        UserRules::from_entries(
            rules
                .iter()
                .map(|(text, enabled)| {
                    UserRule::new((*text).to_owned(), *enabled).expect("fixture user rule")
                })
                .collect(),
        )
        .expect("fixture user rules")
    }

    fn has_rule_warning(routing: &AssembledRouting, kind: WarningKind) -> bool {
        routing
            .warnings()
            .iter()
            .any(|warning| matches!(warning, AssemblyWarning::Rule(rule) if rule.kind == kind))
    }

    /// The fail-closed error of one document fixture (the result type
    /// itself is not comparable — `RuleChain`/`GroupSet` carry runtime
    /// state — so the tests unwrap the error and compare it).
    fn assembly_error(yaml: &str) -> AssemblyError {
        assemble(&document(yaml), None).expect_err("must fail closed")
    }

    // -- ordering discipline ------------------------------------------------

    #[test]
    fn enabled_user_rules_come_first_in_editor_order() {
        let doc = document(
            "proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
             proxy-groups:\n  - {name: Final, type: select, proxies: [node-a]}\n\
             rules:\n  - DOMAIN,doc.example,Final\n  - DOMAIN,shared.example,Final\n",
        );
        let user = users(&[
            ("DOMAIN,shared.example,DIRECT", true),
            ("DOMAIN,other.example,DIRECT", true),
        ]);
        let routing = assemble(&doc, Some(&user)).expect("assembles");
        // 2 user + 2 document lines; the user rule fires ahead of the
        // identical document rule (first match wins, user order first).
        assert_eq!(routing.chain().len(), 4);
        let mut md = Metadata::new().with_domain("shared.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.index, 0);
        assert_eq!(decision.source, RuleSource::User);
        assert_eq!(decision.target, "DIRECT");
        // The second enabled user rule keeps its editor position.
        let mut md = Metadata::new().with_domain("other.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.index, 1);
        assert_eq!(decision.source, RuleSource::User);
        // The document lines follow, in document order.
        let mut md = Metadata::new().with_domain("doc.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.index, 2);
        assert_eq!(decision.source, RuleSource::Provider);
    }

    #[test]
    fn disabled_user_rules_never_enter_the_chain() {
        let doc = document("rules:\n  - DOMAIN,doc.example,DIRECT\n");
        let user = users(&[("DOMAIN,off.example,DIRECT", false)]);
        let routing = assemble(&doc, Some(&user)).expect("assembles");
        // The disabled entry stays out: only the document line compiles.
        assert_eq!(routing.chain().len(), 1);
        let mut md = Metadata::new().with_domain("off.example");
        assert!(routing.chain().first_match(&mut md, None).is_none());
        let mut md = Metadata::new().with_domain("doc.example");
        assert_eq!(routing.chain().first_match(&mut md, None).unwrap().index, 0);
    }

    #[test]
    fn document_rules_alone_without_a_user_set() {
        let doc = document("rules:\n  - DOMAIN,a.example,DIRECT\n  - DOMAIN,b.example,DIRECT\n");
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(routing.chain().len(), 2);
        let mut md = Metadata::new().with_domain("b.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.index, 1);
        assert_eq!(decision.source, RuleSource::Provider);
    }

    // -- rule providers ------------------------------------------------------

    #[test]
    fn missing_provider_warns_instead_of_failing() {
        let doc = document("rules:\n  - RULE-SET,absent-set,Final\n  - DOMAIN,ok.example,DIRECT\n");
        let routing = assemble(&doc, None).expect("compiles with a warning");
        // The absent provider is an honest gap report, not a failure
        // (the engine parity: the rule stays visible, never matches).
        assert!(has_rule_warning(&routing, WarningKind::ProviderMissing));
        let mut md = Metadata::new().with_domain("ok.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.index, 1);
        assert_eq!(decision.target, "DIRECT");
    }

    #[test]
    fn inline_provider_compiles_into_the_set() {
        let doc = document(
            "rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example\n      - DOMAIN,other.example\n\
             rules:\n  - RULE-SET,myset,Final\n  - DOMAIN,plain.example,DIRECT\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        // The provider resolves: no gap report.
        assert!(!has_rule_warning(&routing, WarningKind::ProviderMissing));
        let mut md = Metadata::new().with_domain("a.set.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.index, 0);
        assert_eq!(decision.target, "Final");
    }

    #[test]
    fn vehicle_providers_defer_with_a_warning() {
        let doc = document(
            "rule-providers:\n  remote:\n    type: http\n    behavior: domain\n    url: https://example.com/rules.yaml\n  local:\n    type: file\n    behavior: ipcidr\n    path: rules.yaml\n\
             rules:\n  - RULE-SET,remote,Final\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        // One deferral report per vehicle-backed provider (sorted names:
        // local, remote); the names still resolve (no ProviderMissing).
        let deferrals = routing
            .warnings()
            .iter()
            .filter(|warning| matches!(warning, AssemblyWarning::ProviderVehicleDeferred))
            .count();
        assert_eq!(deferrals, 2);
        assert!(!has_rule_warning(&routing, WarningKind::ProviderMissing));
        // Empty initial strategy: nothing matches until the runtime binds
        // the vehicles (D-45).
        let mut md = Metadata::new().with_domain("x.example");
        assert!(routing.chain().first_match(&mut md, None).is_none());
    }

    #[test]
    fn provider_spec_vocabulary_failures() {
        // Missing behavior (ParseBehavior parity: required).
        assert_eq!(
            assembly_error("rule-providers:\n  p:\n    type: inline\n    payload: []\n"),
            AssemblyError::RuleProvider(RuleProviderFailure::Behavior)
        );
        // Empty behavior fails too (the vocabulary rejects it).
        assert_eq!(
            assembly_error("rule-providers:\n  p:\n    type: inline\n    behavior: ''\n"),
            AssemblyError::RuleProvider(RuleProviderFailure::Behavior)
        );
        // Unknown format.
        assert_eq!(
            assembly_error(
                "rule-providers:\n  p:\n    type: inline\n    behavior: domain\n    format: json\n"
            ),
            AssemblyError::RuleProvider(RuleProviderFailure::Format)
        );
        // Unknown vehicle type.
        assert_eq!(
            assembly_error(
                "rule-providers:\n  p:\n    type: carrier-pigeon\n    behavior: domain\n"
            ),
            AssemblyError::RuleProvider(RuleProviderFailure::Type)
        );
        // Payload not a list of strings.
        assert_eq!(
            assembly_error(
                "rule-providers:\n  p:\n    type: inline\n    behavior: domain\n    payload: 7\n"
            ),
            AssemblyError::RuleProvider(RuleProviderFailure::Payload)
        );
    }

    // -- sub-rules -----------------------------------------------------------

    #[test]
    fn sub_rule_sets_compile_and_fire() {
        let doc = document(
            "sub-rules:\n  streaming:\n    - DOMAIN-SUFFIX,video.example,VidDirect\n    - MATCH,VidFinal\n\
             rules:\n  - SUB-RULE,(DOMAIN-SUFFIX,example),streaming\n  - MATCH,Final\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        // Payload matches -> the set scan fires (first set rule wins).
        let mut md = Metadata::new().with_domain("a.video.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.target, "VidDirect");
        // No set rule before the set MATCH -> VidFinal.
        let mut md = Metadata::new().with_domain("b.example");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.target, "VidFinal");
        // Payload does not match -> the chain continues.
        let mut md = Metadata::new().with_domain("other.org");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.target, "Final");
    }

    #[test]
    fn cyclic_sub_rules_fail_closed() {
        let doc = document(
            "sub-rules:\n  a:\n    - SUB-RULE,(DOMAIN,a.org),b\n  b:\n    - SUB-RULE,(DOMAIN,b.org),a\n",
        );
        let err = assemble(&doc, None).expect_err("cycle fails");
        assert!(matches!(
            err,
            AssemblyError::Chain(CompileError::SubRuleCycle { .. })
        ));
    }

    #[test]
    fn unknown_sub_rule_reference_fails_closed() {
        let doc = document("rules:\n  - SUB-RULE,(DOMAIN,a.org),missing\n");
        let err = assemble(&doc, None).expect_err("missing set fails");
        assert!(matches!(
            err,
            AssemblyError::Chain(CompileError::SubRuleSetMissing { .. })
        ));
    }

    #[test]
    fn sub_rule_shape_failures() {
        // Value not a list of strings.
        assert_eq!(
            assembly_error("sub-rules:\n  s: 7\n"),
            AssemblyError::SubRuleShape("sub-rules[][]")
        );
        // Blank key.
        assert_eq!(
            assembly_error("sub-rules:\n  '  ':\n    - DOMAIN,a.org,X\n"),
            AssemblyError::SubRuleShape("sub-rules.key")
        );
        // Empty line item.
        assert_eq!(
            assembly_error("sub-rules:\n  s:\n    - ''\n"),
            AssemblyError::SubRuleShape("sub-rules[][]")
        );
        // An explicit null reads as an empty set (no failure); a set
        // reference to it compiles and scans nothing.
        let doc = document(
            "sub-rules:\n  s: null\nrules:\n  - SUB-RULE,(DOMAIN,a.org),s\n  - MATCH,Final\n",
        );
        let routing = assemble(&doc, None).expect("null set compiles empty");
        let mut md = Metadata::new().with_domain("a.org");
        let decision = routing.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.target, "Final");
    }

    // -- groups ----------------------------------------------------------------

    #[test]
    fn approved_group_kinds_compile() {
        let doc = document(
            "proxy-groups:\n  - {name: Sel, type: select, proxies: [a]}\n  - {name: Auto, type: url-test, proxies: [a]}\n  - {name: Fall, type: fallback, proxies: [a]}\n  - {name: Bal, type: load-balance, proxies: [a]}\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(routing.groups().len(), 4);
        assert_eq!(
            routing.groups().get("Sel").expect("select group").kind(),
            GroupKind::Select
        );
        assert_eq!(
            routing.groups().get("Auto").expect("url-test group").kind(),
            GroupKind::UrlTest
        );
        assert_eq!(
            routing.groups().get("Fall").expect("fallback group").kind(),
            GroupKind::Fallback
        );
        assert_eq!(
            routing
                .groups()
                .get("Bal")
                .expect("load-balance group")
                .kind(),
            GroupKind::LoadBalance
        );
    }

    #[test]
    fn excluded_and_unknown_group_kinds_fail_closed() {
        // D-39: smart/adaptive excluded; relay removed; anything unknown
        // fails — GroupKind::parse behaviour, not an invention.
        for bad in ["smart", "adaptive", "relay", "carrier-pigeon"] {
            let doc = document(&format!(
                "proxy-groups:\n  - {{name: X, type: {bad}, proxies: [a]}}\n"
            ));
            let err = assemble(&doc, None).expect_err("kind fails closed");
            assert_eq!(err, AssemblyError::Group(GroupFailure::Kind), "{bad}");
        }
    }

    #[test]
    fn group_options_map_per_kind() {
        let doc = document(
            "proxy-groups:\n\
             - {name: Sel, type: select, proxies: [a, b], default-selected: b, url: 'https://example.com/x', timeout: 1000, interval: 60, lazy: false, max-failed-times: 2}\n\
             - {name: Auto, type: url-test, proxies: [a], tolerance: 30}\n\
             - {name: Bal, type: load-balance, proxies: [a], strategy: round-robin, hash-key: ''}\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        let sel = routing.groups().get("Sel").expect("select group");
        assert_eq!(sel.members(), ["a", "b"]);
        assert_eq!(sel.selected(), Some("b"));
        assert_eq!(sel.url(), "https://example.com/x");
        assert_eq!(sel.timeout_ms(), 1000);
        assert_eq!(sel.interval_secs(), 60);
        assert!(!sel.policy().lazy);
        assert_eq!(sel.policy().max_failed_times, 2);
        let auto = routing.groups().get("Auto").expect("url-test group");
        assert_eq!(auto.tolerance(), 30);
        // The reference defaults resolve through GroupSet::compile.
        assert_eq!(auto.url(), aeris_routing::DEFAULT_TEST_URL);
        let bal = routing.groups().get("Bal").expect("load-balance group");
        // round-robin with an empty hash-key stays the strategy default.
        assert_eq!(bal.members(), ["a"]);
    }

    #[test]
    fn round_robin_with_hash_key_fails_through_the_group_set() {
        let doc = document(
            "proxy-groups:\n  - {name: Bal, type: load-balance, proxies: [a], strategy: round-robin, hash-key: in-user}\n",
        );
        let err = assemble(&doc, None).expect_err("reference rejects the pair");
        assert!(matches!(
            err,
            AssemblyError::GroupCompile(GroupCompileError::HashKeyWithRoundRobin(_))
        ));
    }

    #[test]
    fn group_vocabulary_failures() {
        // tolerance outside u16 (url-test).
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: Auto, type: url-test, proxies: [a], tolerance: 70000}\n"
            ),
            AssemblyError::Group(GroupFailure::Tolerance)
        );
        // Unknown strategy / hash-key (load-balance).
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: Bal, type: load-balance, proxies: [a], strategy: chaos}\n"
            ),
            AssemblyError::Group(GroupFailure::Strategy)
        );
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: Bal, type: load-balance, proxies: [a], hash-key: carrier}\n"
            ),
            AssemblyError::Group(GroupFailure::HashKey)
        );
        // tolerance on a non-url-test kind is ignored (the reference
        // drops unknown per-type options).
        let doc = document(
            "proxy-groups:\n  - {name: Sel, type: select, proxies: [a], tolerance: 70000}\n",
        );
        assert!(assemble(&doc, None).is_ok());
    }

    #[test]
    fn group_shape_failures() {
        // Missing name.
        assert_eq!(
            assembly_error("proxy-groups:\n  - {type: select, proxies: [a]}\n"),
            AssemblyError::Group(GroupFailure::Field("proxy-groups[].name"))
        );
        // Negative interval (the check parity: present wrong shape fails).
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: A, type: select, proxies: [a], interval: -1}\n"
            ),
            AssemblyError::Group(GroupFailure::Field("proxy-groups[].interval"))
        );
        // Member not a string.
        assert_eq!(
            assembly_error("proxy-groups:\n  - {name: A, type: select, proxies: [7]}\n"),
            AssemblyError::Group(GroupFailure::Field("proxy-groups[].proxies"))
        );
    }

    #[test]
    fn disable_udp_parses_strictly_for_every_kind() {
        // 12-45 P8 (паритет GroupOption.DisableUDP @ parser.go:36):
        // общий ключ ВСЕХ типов; строгий bool (прецедент
        // include-all); absent/null → false (эталонный нулевой bool).
        for kind in ["select", "url-test", "fallback", "load-balance"] {
            let doc = document(&format!(
                "proxy-groups:\n  - {{name: G, type: {kind}, proxies: [a], disable-udp: true}}\n"
            ));
            let routing = assemble(&doc, None).expect("assembles");
            assert!(routing.group_specs()[0].disable_udp, "{kind}: явный true");
            let doc = document(&format!(
                "proxy-groups:\n  - {{name: G, type: {kind}, proxies: [a]}}\n"
            ));
            let routing = assemble(&doc, None).expect("assembles");
            assert!(!routing.group_specs()[0].disable_udp, "{kind}: absent");
            let doc = document(&format!(
                "proxy-groups:\n  - {{name: G, type: {kind}, proxies: [a], disable-udp: null}}\n"
            ));
            let routing = assemble(&doc, None).expect("assembles");
            assert!(!routing.group_specs()[0].disable_udp, "{kind}: null");
        }
        // Не-bool — отказ (строгий shape — прецедент 12-20).
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: G, type: select, proxies: [a], disable-udp: sometimes}\n"
            ),
            AssemblyError::Group(GroupFailure::Field("proxy-groups[].disable-udp"))
        );
    }

    #[test]
    fn empty_member_group_fails_through_the_group_set() {
        // Срез 12-46 P13: `use`-разворачивание — на rebuild (окно
        // старта компилируется пустым); отказ `EmptyMembers` — когда
        // ОБА источника членства пусты (паритет parser.go:117-119
        // `errMissProxy`).
        let doc = document("proxy-groups:\n  - {name: A, type: select, proxies: []}\n");
        let err = assemble(&doc, None).expect_err("empty members fail");
        assert!(matches!(
            err,
            AssemblyError::GroupCompile(GroupCompileError::EmptyMembers(_))
        ));
    }

    #[test]
    fn duplicate_group_names_fail_through_the_group_set() {
        // The adapter does not duplicate the gate's duplicate detection
        // (delegation): GroupSet::compile catches the group-level
        // duplicate; the proxy-level duplicate stays the gate's domain
        // (aeris-config check).
        let doc = document(
            "proxy-groups:\n  - {name: Dup, type: select, proxies: [a]}\n  - {name: Dup, type: select, proxies: [b]}\n",
        );
        let err = assemble(&doc, None).expect_err("duplicate fails");
        assert!(matches!(
            err,
            AssemblyError::GroupCompile(GroupCompileError::DuplicateName(_))
        ));
    }

    // -- membership parity (срез 12-20; parser.go:89-121) -------------------

    /// The owner-profile node forms (the FlClashX emission): the
    /// sorted `AllProxies` walk is observable through the member order.
    const MEMBERSHIP_NODES: &str = "proxies:\n  - {name: '🇷🇺 Москва', type: socks5, server: 192.0.2.11, port: 1080}\n  - {name: '🇷🇺 Москва 2', type: socks5, server: 192.0.2.12, port: 1080}\n  - {name: '🇵🇱 Гданьск', type: socks5, server: 192.0.2.13, port: 1080}\n";

    fn member_names(routing: &AssembledRouting, group: &str) -> Vec<String> {
        routing
            .groups()
            .get(group)
            .expect("group compiled")
            .members()
            .to_vec()
    }

    #[test]
    fn include_all_appends_every_node_after_the_explicit_list() {
        // Parity: the explicit list stays FIRST (document order), then
        // ALL nodes (sorted `AllProxies`) append — a node already
        // explicit appears twice (the reference keeps duplicates;
        // parser.go:112).
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: Sel, type: select, proxies: ['🇵🇱 Гданьск'], include-all: true}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        // Parity order: the explicit list first, then the FULL sorted
        // `AllProxies` walk (the duplicate Гданьск lands where the walk
        // reaches it — the reference appends without dedup).
        assert_eq!(
            member_names(&routing, "Sel"),
            ["🇵🇱 Гданьск", "🇵🇱 Гданьск", "🇷🇺 Москва", "🇷🇺 Москва 2"]
        );
    }

    #[test]
    fn filter_membership_uses_the_owner_profile_form() {
        // «🇷🇺 Автовыбор»: explicit list EMPTY, membership ONLY by
        // `filter: (?i)(Мос)` — the blocking profile shape. Matched
        // nodes arrive in the sorted `AllProxies` order.
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: '🇷🇺 Автовыбор', type: load-balance, proxies: [], include-all: true, filter: '(?i)(мос)'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(
            member_names(&routing, "🇷🇺 Автовыбор"),
            ["🇷🇺 Москва", "🇷🇺 Москва 2"]
        );
    }

    #[test]
    fn exclude_filter_membership_uses_the_owner_profile_form() {
        // «🌍 Автовыбор»: explicit list EMPTY, `exclude-filter`
        // removes the «Мос» nodes from the whole member list (the
        // reference applies it at runtime — groupbase.go:200-213;
        // static membership computes the same outcome here).
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: '🌍 Автовыбор', type: load-balance, proxies: [], include-all: true, exclude-filter: '(?i)(мос)'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "🌍 Автовыбор"), ["🇵🇱 Гданьск"]);
    }

    #[test]
    fn empty_filter_result_becomes_the_default_fallback() {
        // parser.go:114-116: an empty membership with an empty `use`
        // becomes the `empty-fallback` member (default «COMPATIBLE» —
        // a builtin target, never a group).
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: Auto, type: load-balance, proxies: [], include-all: true, filter: '(?i)(нет-такого)'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "Auto"), ["COMPATIBLE"]);
    }

    #[test]
    fn explicit_members_suppress_the_fallback() {
        // parser.go:114: the fallback substitution fires only when the
        // WHOLE list (explicit + filtered) is empty.
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: Auto, type: load-balance, proxies: ['🇵🇱 Гданьск'], include-all: true, filter: '(?i)(нет-такого)'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "Auto"), ["🇵🇱 Гданьск"]);
    }

    #[test]
    fn exclude_filter_emptying_the_members_falls_back_at_runtime_parity() {
        // groupbase.go:230-232: the runtime member list empties after
        // the exclusion → the EmptyFallback member answers.
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: Auto, type: load-balance, proxies: ['🇵🇱 Гданьск'], exclude-filter: '(?i)(дан)'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "Auto"), ["COMPATIBLE"]);
    }

    // -- exclude-type (срез 12-43d P9; groupbase.go:58-62/211-224) ----------

    const EXCLUDE_TYPE_NODES: &str = "proxies:\n  - {name: s1, type: socks5, server: 192.0.2.11, port: 1080}\n  - {name: h1, type: http, server: 192.0.2.12, port: 8080}\n  - {name: w1, type: wireguard, server: 192.0.2.13, port: 51820}\n";

    #[test]
    fn exclude_type_removes_only_matching_canonical_types() {
        // Паритет: сравнение КАНОНИЧЕСКОГО имени (`p.Type().String()`)
        // с токеном через `strings.EqualFold` — YAML-токены «http»/
        // «SOCKS5» совпадают с «Http»/«Socks5» БЕЗ регистра; «SS»
        // (токен Shadowsocks) НЕ задевает «Socks5» (разные типы).
        let doc = document(&format!(
            "{EXCLUDE_TYPE_NODES}proxy-groups:\n  - {{name: Auto, type: select, proxies: [s1, h1, w1], exclude-type: 'http|SS'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "Auto"), ["s1", "w1"]);
    }

    #[test]
    fn exclude_type_emptying_the_members_falls_back() {
        // groupbase.go:226-228: пустой список после исключения →
        // EmptyFallback (тот же итог, что у exclude-filter).
        let doc = document(&format!(
            "{EXCLUDE_TYPE_NODES}proxy-groups:\n  - {{name: Auto, type: select, proxies: [h1, w1], exclude-type: 'http'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        // h1 исключён, w1 остаётся — фолбэк НЕ срабатывает.
        assert_eq!(member_names(&routing, "Auto"), ["w1"]);
        let doc = document(&format!(
            "{EXCLUDE_TYPE_NODES}proxy-groups:\n  - {{name: Auto, type: select, proxies: [h1], exclude-type: 'http'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "Auto"), ["COMPATIBLE"]);
    }

    #[test]
    fn exclude_type_absent_or_empty_never_changes_membership() {
        // groupbase.go:59-62: пустой `exclude-type` — сплит НЕ
        // выполняется (нулевая форма инертна).
        for suffix in ["", ", exclude-type: ''"] {
            let doc = document(&format!(
                "{EXCLUDE_TYPE_NODES}proxy-groups:\n  - {{name: Auto, type: select, proxies: [s1, h1]{suffix}}}\n"
            ));
            let routing = assemble(&doc, None).expect("assembles");
            assert_eq!(member_names(&routing, "Auto"), ["s1", "h1"]);
        }
    }

    #[test]
    fn empty_membership_without_include_all_fails_like_errmissproxy() {
        // parser.go:119-121: `use` AND `proxies` both empty — the
        // errMissProxy shape (GroupSet::compile carries the message).
        let doc = document("proxy-groups:\n  - {name: Auto, type: load-balance, proxies: []}\n");
        let err = assemble(&doc, None).expect_err("empty members fail");
        assert!(matches!(
            err,
            AssemblyError::GroupCompile(GroupCompileError::EmptyMembers(_))
        ));
    }

    #[test]
    fn filter_multiplicity_quirk_is_mirrored() {
        // parser.go:104-110: the node appends per MATCHING expression —
        // two identical filters duplicate every match.
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: Auto, type: load-balance, proxies: [], include-all: true, filter: '(?i)(мос)`(?i)(мос)'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(
            member_names(&routing, "Auto"),
            ["🇷🇺 Москва", "🇷🇺 Москва", "🇷🇺 Москва 2", "🇷🇺 Москва 2"]
        );
    }

    #[test]
    fn filter_without_include_all_never_changes_membership() {
        // The reference walks the filter ONLY under
        // `include-all-proxies` (parser.go:97); GroupBase's filterRegs
        // never touch the compatible (explicit) members.
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: Sel, type: select, proxies: ['🇵🇱 Гданьск'], filter: '(?i)(мос)'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "Sel"), ["🇵🇱 Гданьск"]);
    }

    #[test]
    fn empty_fallback_validation_rejects_groups_and_unknowns() {
        // parser.go:76-85: the fallback must be a NODE — a builtin
        // target or an explicit proxy; a group (or anything unknown)
        // fails closed. Validation runs for EVERY group.
        // A group name as the fallback — отказ.
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: G, type: select, proxies: [DIRECT]}\n  - {name: A, type: select, proxies: [G], empty-fallback: G}\n"
            ),
            AssemblyError::Group(GroupFailure::EmptyFallback)
        );
        // An unknown name — отказ.
        assert_eq!(
            assembly_error(&format!(
                "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: A, type: select, proxies: [], include-all: true, empty-fallback: 'нет-такого'}}\n"
            )),
            AssemblyError::Group(GroupFailure::EmptyFallback)
        );
        // A builtin target (не дефолт) — проходит; явная нода — проходит.
        let doc = document(&format!(
            "{MEMBERSHIP_NODES}proxy-groups:\n  - {{name: A, type: select, proxies: [], include-all: true, empty-fallback: DIRECT}}\n  - {{name: B, type: select, proxies: [], include-all: true, empty-fallback: '🇵🇱 Гданьск'}}\n"
        ));
        assemble(&doc, None).expect("builtin + explicit fallbacks pass");
    }

    #[test]
    fn membership_field_shapes_fail_closed() {
        // The include-all family — булевы; фильтры — строки
        // (структурный прецедент строгих форм; WeaklyTypedInput-
        // принуждение эталона — задокументированная дивергенция).
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: A, type: select, proxies: [x], include-all: 'yes'}\n"
            ),
            AssemblyError::Group(GroupFailure::Field("proxy-groups[].include-all"))
        );
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: A, type: select, proxies: [x], filter: 42}\n"
            ),
            AssemblyError::Group(GroupFailure::Field("proxy-groups[].filter"))
        );
        // Regex вне RE2-подмножества (инлайн-флаги кроме (?i)) —
        // отказ только путём поля (значения в диагностику не едут).
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: A, type: select, proxies: [], include-all: true, filter: '(?im)x'}\n"
            ),
            AssemblyError::Group(GroupFailure::FilterRegex("proxy-groups[].filter"))
        );
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: A, type: select, proxies: [], exclude-filter: '(unclosed'}\n"
            ),
            AssemblyError::Group(GroupFailure::FilterRegex("proxy-groups[].exclude-filter"))
        );
    }

    #[test]
    fn expected_status_integer_form_matches_the_weak_decoder() {
        // Находка верификации 12-20 на реальном профиле: `expected-status: 204`
        // (скаляр без кавычек) — эталонный декодер слаботипен (строка из
        // скаляра); Aeris строкифицирует целое (прецедент 12-19).
        let doc = document(
            "proxy-groups:\n  - {name: Auto, type: url-test, proxies: [DIRECT], expected-status: 204}\n",
        );
        let routing = assemble(&doc, None).expect("integer expected-status passes");
        assert_eq!(routing.groups().len(), 1);
        // Дробная форма — отказ (итог тот же: сессия не собирается).
        assert_eq!(
            assembly_error(
                "proxy-groups:\n  - {name: Auto, type: url-test, proxies: [DIRECT], expected-status: 2.5}\n"
            ),
            AssemblyError::Group(GroupFailure::Field("proxy-groups[].expected-status"))
        );
    }

    #[test]
    fn include_all_providers_compiles_the_startup_window_empty() {
        // Срез 12-46 P13 (паритет parser.go:92-96 `Use = AllProviders`):
        // разворачивание членства — на rebuild (`expand_use_members`);
        // ПЕРВИЧНЫЙ ассембли `use`-only группа компилируется ПУСТОЙ —
        // задокументированное окно старта (журнал 12-46), НЕ отказ и
        // НЕ COMPATIBLE-фолбэк (граница 12-20 «fails closed through
        // GroupSet::compile» СНЯТА толерантностью compile).
        let doc = document(
            "proxy-providers:\n  pv:\n    type: http\n    url: https://example.com/p.yaml\n\
             proxy-groups:\n  - {name: A, type: select, proxies: [], include-all: true, include-all-providers: true}\n",
        );
        let routing = assemble(&doc, None).expect("startup window compiles");
        assert_eq!(member_names(&routing, "A"), Vec::<String>::new());
        // Инвентарь `use` — весь (сортированный) список провайдеров.
        assert_eq!(routing.group_specs()[0].use_providers, ["pv".to_owned()]);
    }

    // -- срез 12-46 P13: `use`-членство ---------------------------------------

    /// Фикстура провайдеров: `alpha` с health-check URL, `beta` без —
    /// порядок имён сортированный (BTreeMap-ключи).
    const USE_PROVIDERS: &str = "proxy-providers:\n    alpha:\n        type: http\n        url: https://example.com/a.yaml\n        health-check:\n            url: https://alpha.example/hc\n    beta:\n        type: file\n        path: fixture-b.yaml\n";

    #[test]
    fn use_lists_ride_the_spec() {
        // Имена `use` едут в спецификацию (разворачивание — на rebuild);
        // первичный ассембли — окно старта (члены пусты).
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [alpha]}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(member_names(&routing, "A"), Vec::<String>::new());
        assert_eq!(routing.group_specs()[0].use_providers, ["alpha".to_owned()]);
    }

    #[test]
    fn unknown_use_provider_fails_closed() {
        // Паритет `getProviders` (parser.go:235-241: `'%s' not found`):
        // имя вне инвентаря — типизированный отказ (значения не едут).
        assert_eq!(
            assembly_error(&format!(
                "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [gamma]}}\n"
            )),
            AssemblyError::Group(GroupFailure::UnknownUseProvider)
        );
    }

    #[test]
    fn group_in_use_fails_closed() {
        // Паритет `getProviders` (parser.go:243-245: «proxy group %s
        // can't contains in `use`»): ссылка на proxy-группу — отказ
        // (Compatible-носитель запрещён).
        assert_eq!(
            assembly_error(&format!(
                "{USE_PROVIDERS}proxy-groups:\n\
                   - {{name: B, type: select, proxies: [DIRECT]}}\n\
                   - {{name: A, type: select, proxies: [], use: [B]}}\n"
            )),
            AssemblyError::Group(GroupFailure::GroupInUse)
        );
    }

    #[test]
    fn include_all_providers_replaces_the_use_list() {
        // parser.go:92-94: `Use = AllProviders` — ПРИСВАИВАНИЕ (не
        // добавление): явный `use` заменяется полным инвентарём
        // (сортированным — AllProxies-дисциплина slices.Sort).
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [beta], include-all-providers: true}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(
            routing.group_specs()[0].use_providers,
            ["alpha".to_owned(), "beta".to_owned()]
        );
    }

    #[test]
    fn use_url_fallback_takes_the_first_provider_health_check() {
        // parser.go:138-148: пустой URL группы + `use` → первый
        // непустой health-check URL провайдеров (порядок `use`;
        // `enable` не значим — provider.go:95-97).
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [alpha]}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(routing.group_specs()[0].url, "https://alpha.example/hc");
        // Первый в порядке `use` — beta (без health-check) → URL
        // остаётся пустым (дефолт резолвит compile).
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [beta, alpha]}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        // Обход ВСЕГО списка `use` (порядок): beta пуст → alpha
        // берётся (эталон: `break` на первом непустом).
        assert_eq!(routing.group_specs()[0].url, "https://alpha.example/hc");
    }

    #[test]
    fn use_url_fallback_stays_empty_without_provider_urls() {
        // Ни одного непустого health-check URL → спецификация остаётся
        // пустой (compile резолвит DEFAULT_TEST_URL — паритет
        // parser.go:146-148 `C.DefaultTestURL`).
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [beta]}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert!(routing.group_specs()[0].url.is_empty());
        // Явный URL группы НЕ перетирается фолбэком.
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [beta], url: https://group.example/hc}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        assert_eq!(routing.group_specs()[0].url, "https://group.example/hc");
    }

    // -- M-11 (срез 13): протакивание URL провайдерам --------------------------

    #[test]
    fn explicit_url_registers_pass_through_tasks() {
        // Паритет parser.go:149-151: группа с `use` и ЯВНЫМ URL
        // регистрирует задачу (URL + ranges + фильтр + интервал) на
        // КАЖДОМ используемом провайдере.
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [alpha], url: https://group.example/hc, expected-status: 204, filter: 'a`b', interval: 45}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        let plans = routing.provider_health();
        let alpha = plans.get("alpha").expect("alpha plan");
        let task = alpha
            .tasks()
            .get("https://group.example/hc")
            .expect("task registered");
        assert!(task.ranges.as_ref().is_some_and(|ranges| ranges.check(204)));
        assert!(!task.ranges.as_ref().is_some_and(|ranges| ranges.check(404)));
        // Фильтр — сегменты backtick-сплита (паритет
        // splitAndAddFiltersToExtra).
        assert_eq!(task.filters, vec!["a".to_owned(), "b".to_owned()]);
        // Свой интервал alpha 0 (enable отсутствует) → взят
        // интервал группы (паритет healthcheck.go:78-81) → авто.
        assert!(alpha.auto());
        assert_eq!(alpha.interval_secs(), 45);
        // Неиспользуемый провайдер задач НЕ получает.
        assert!(plans.get("beta").expect("beta plan").tasks().is_empty());
    }

    #[test]
    fn empty_url_takes_the_fallback_branch_without_registration() {
        // parser.go:139-148 — пустой URL группы → ветка ФОЛБЭКА
        // (первый health-check URL провайдера); регистрации НЕТ
        // (протакивание — только ветка else :149-151).
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], use: [alpha]}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        // Фолбэк сработал (URL группы = health-check URL alpha)...
        assert_eq!(routing.group_specs()[0].url, "https://alpha.example/hc");
        // ...но задач протакивания НЕТ.
        assert!(
            routing
                .provider_health()
                .get("alpha")
                .expect("plan")
                .tasks()
                .is_empty()
        );
    }

    #[test]
    fn group_without_use_registers_no_tasks() {
        // Паритет parser.go:132 — весь блок (фолбэк + протакивание)
        // внутри `len(Use) != 0`: группа без `use` задач не даёт.
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [DIRECT], url: https://group.example/hc}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        for plan in routing.provider_health().values() {
            assert!(plan.tasks().is_empty());
        }
    }

    #[test]
    fn include_all_providers_registers_on_every_provider() {
        // parser.go:92-94 — `Use = AllProviders`: протакивание
        // получает ВСЯКИЙ инвентарь.
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n  - {{name: A, type: select, proxies: [], include-all-providers: true, url: https://group.example/hc}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        let plans = routing.provider_health();
        assert_eq!(plans.get("alpha").expect("alpha").tasks().len(), 1);
        assert_eq!(plans.get("beta").expect("beta").tasks().len(), 1);
    }

    #[test]
    fn duplicate_url_merges_filters_across_groups() {
        // Паритет healthcheck.go:87-96 — повторная регистрация того
        // же URL: ranges ПЕРВЫЕ (группа A), фильтры сливаются
        // (дедуп — «a» из A + «b» из B).
        let doc = document(&format!(
            "{USE_PROVIDERS}proxy-groups:\n\
               - {{name: A, type: select, proxies: [], use: [alpha], url: https://group.example/hc, expected-status: 200, filter: 'a'}}\n\
               - {{name: B, type: select, proxies: [], use: [alpha], url: https://group.example/hc, expected-status: 204, filter: 'b`a'}}\n"
        ));
        let routing = assemble(&doc, None).expect("assembles");
        let alpha = routing.provider_health().get("alpha").expect("plan");
        let task = alpha.tasks().get("https://group.example/hc").expect("task");
        // Ranges ПЕРВОЙ группы (A: 200) — вторая не перетирает.
        assert!(task.ranges.as_ref().is_some_and(|ranges| ranges.check(200)));
        assert!(!task.ranges.as_ref().is_some_and(|ranges| ranges.check(204)));
        assert_eq!(task.filters, vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn group_url_equal_to_provider_own_url_is_not_registered() {
        // healthcheck.go:69-73 — URL задачи == собственный URL
        // провайдера → игнор (базовая ось уже покрывает).
        let doc = document(
            "proxy-providers:\n    pv:\n        type: http\n        url: https://example.com/p.yaml\n        health-check:\n            enable: true\n            url: https://same.example/hc\nproxy-groups:\n  - {name: A, type: select, proxies: [], use: [pv], url: https://same.example/hc}\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        let plan = routing.provider_health().get("pv").expect("plan");
        assert!(plan.tasks().is_empty());
        // Базовая ось ЦЕЛА (свой URL + enable → авто).
        assert!(plan.auto());
    }

    #[test]
    fn provider_own_health_settings_ride_the_plan() {
        // Паритет ParseProxyProvider:59-71 + NewHealthCheck:195-217 —
        // собственные настройки блока `health-check`.
        let doc = document(
            "proxy-providers:\n    pv:\n        type: http\n        url: https://example.com/p.yaml\n        health-check:\n            enable: true\n            url: https://pv.example/hc\n            interval: 60\n            timeout: 3\n            lazy: false\n            expected-status: '200/204'\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        let plan = routing.provider_health().get("pv").expect("plan");
        assert_eq!(plan.url(), "https://pv.example/hc");
        assert!(plan.ranges().is_some_and(|ranges| ranges.check(204)));
        assert_eq!(plan.interval_secs(), 60);
        assert_eq!(plan.timeout_ms(), 3_000);
        assert!(!plan.lazy());
        assert!(plan.auto());
        // Дефолты конструкции: интервал 0 при enable → 300; timeout
        // 0 → 5000 мс; lazy по умолчанию TRUE (пред-инициализация
        // parser.go:50-54).
        let defaulted = document(
            "proxy-providers:\n    pv:\n        type: http\n        url: https://example.com/p.yaml\n        health-check:\n            enable: true\n            url: https://pv.example/hc\n",
        );
        let plan = assemble(&defaulted, None)
            .expect("assembles")
            .provider_health()
            .get("pv")
            .expect("plan")
            .clone();
        assert_eq!(plan.interval_secs(), 300);
        assert_eq!(plan.timeout_ms(), 5_000);
        assert!(plan.lazy());
        // Блок без enable: интервал 0 (авто выключено); URL
        // непустой → ranges OWN-ось СОХРАНЯЕТ (обнуление ranges/
        // интервала — только пустой URL, healthcheck.go:196-199).
        let disabled = document(
            "proxy-providers:\n    pv:\n        type: http\n        url: https://example.com/p.yaml\n        health-check:\n            url: https://pv.example/hc\n            expected-status: '204'\n",
        );
        let plan = assemble(&disabled, None)
            .expect("assembles")
            .provider_health()
            .get("pv")
            .expect("plan")
            .clone();
        assert_eq!(plan.interval_secs(), 0);
        assert!(!plan.auto());
        assert!(plan.ranges().is_some_and(|ranges| ranges.check(204)));
    }

    #[test]
    fn malformed_provider_health_field_fails_closed() {
        // Паритет ParseProxyProvider:59-71 — ошибка конструкции
        // провайдера ломает загрузку; путь поля, значения НЕ едут
        // (DIAGNOSTICS).
        // enable — не-bool.
        assert_eq!(
            assembly_error(
                "proxy-providers:\n    pv:\n        type: http\n        url: https://example.com/p.yaml\n        health-check:\n            enable: 'yes'\n",
            ),
            AssemblyError::ProviderHealth("proxy-providers[].health-check.enable")
        );
        // expected-status — невалидный диапазон.
        assert_eq!(
            assembly_error(
                "proxy-providers:\n    pv:\n        type: http\n        url: https://example.com/p.yaml\n        health-check:\n            expected-status: 'abc'\n",
            ),
            AssemblyError::ProviderHealth("proxy-providers[].health-check.expected-status")
        );
        // interval — не-целое.
        assert_eq!(
            assembly_error(
                "proxy-providers:\n    pv:\n        type: http\n        url: https://example.com/p.yaml\n        health-check:\n            interval: 'x'\n",
            ),
            AssemblyError::ProviderHealth("proxy-providers[].health-check.interval")
        );
    }

    // -- срез 12-46 P13: разворачивание на rebuild -----------------------------

    /// Простые маппинги-фикстуры (нода-форма payload).
    fn node_payload(name: &str, kind: &str) -> Value {
        serde_json::json!({ "name": name, "type": kind })
    }

    fn expand_fixture(group_yaml: &str) -> ConfigDocument {
        document(&format!(
            "mode: rule\n{USE_PROVIDERS}proxy-groups:\n{group_yaml}"
        ))
    }

    #[test]
    fn expansion_appends_provider_members_in_use_order() {
        // Паритет обхода (groupbase.go:141-144): члены провайдеров —
        // в порядке `use`, явные члены ПЕРВЫЕ (parser.go:183).
        let doc = expand_fixture(
            "  - {name: A, type: select, proxies: [explicit], use: [alpha, beta]}\n",
        );
        let mut specs = vec![GroupSpec::new(
            "A",
            GroupKind::Select,
            vec!["explicit".to_owned()],
        )];
        specs[0].use_providers = ["alpha".to_owned(), "beta".to_owned()].to_vec();
        let mut mappings = BTreeMap::new();
        mappings.insert(
            "alpha".to_owned(),
            vec![node_payload("a1", "vless"), node_payload("a2", "ss")],
        );
        mappings.insert("beta".to_owned(), vec![node_payload("b1", "trojan")]);
        expand_use_members(&mut specs, &doc, &mappings);
        assert_eq!(
            specs[0].members,
            ["explicit", "a1", "a2", "b1"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<String>>()
        );
    }

    #[test]
    fn expansion_filter_walks_per_provider_with_dedup() {
        // Паритет квирка (groupbase.go:145-167): фильтр обходится
        // PER-провайдер; одно имя добавляется один раз на провайдера
        // (дедупликация proxiesSet) — даже при двух совпавших
        // выражениях. Квирк переупорядочивания НЕ активен (провайдер
        // один) — итог чистый.
        let doc = expand_fixture(
            "  - {name: A, type: select, proxies: [], use: [alpha], filter: '(?i)(a)`(?i)(a)'}\n",
        );
        let mut specs = vec![GroupSpec::new("A", GroupKind::Select, vec![])];
        specs[0].use_providers = ["alpha".to_owned()].to_vec();
        let mut mappings = BTreeMap::new();
        mappings.insert(
            "alpha".to_owned(),
            vec![node_payload("a1", "vless"), node_payload("z9", "ss")],
        );
        expand_use_members(&mut specs, &doc, &mappings);
        // a1 совпадает с ДВУМЯ выражениями — добавлен ОДИН раз;
        // z9 не совпал — исключён (обход фильтром на провайдера).
        assert_eq!(specs[0].members, ["a1".to_owned()]);
    }

    #[test]
    fn expansion_reorders_when_multi_provider_multi_filter() {
        // Квирк переупорядочивания (groupbase.go:169-194): провайдеров
        // > 1 И выражений > 1 — весь список переупорядочен: совпавшие
        // первыми в порядке выражений (дедуп), не совпавшие в конце
        // (дедуп).
        let doc = expand_fixture(
            "  - {name: A, type: select, proxies: [], use: [alpha, beta], filter: '(?i)(y)`(?i)(x)'}\n",
        );
        let mut specs = vec![GroupSpec::new("A", GroupKind::Select, vec![])];
        specs[0].use_providers = ["alpha".to_owned(), "beta".to_owned()].to_vec();
        let mut mappings = BTreeMap::new();
        // Обход PER-провайдер: alpha → [x-node] (выражение 2),
        // beta → [y-node] (выражение 1) → combined [x-node, y-node].
        mappings.insert("alpha".to_owned(), vec![node_payload("x-node", "vless")]);
        mappings.insert("beta".to_owned(), vec![node_payload("y-node", "ss")]);
        expand_use_members(&mut specs, &doc, &mappings);
        // Переупорядочивание: выражение 1 ((y)) → y-node ПЕРВЫМ.
        assert_eq!(specs[0].members, ["y-node".to_owned(), "x-node".to_owned()]);
    }

    #[test]
    fn expansion_excludes_by_filter_and_type() {
        // Паритет (groupbase.go:196-224): exclude-filter/exclude-type
        // действуют на весь список; тип payload канонизуется
        // (неизвестный токен → RETAIN).
        let doc = expand_fixture(
            "  - {name: A, type: select, proxies: [], use: [alpha], exclude-filter: '(?i)(secret)', exclude-type: 'vless|ss'}\n",
        );
        let mut specs = vec![GroupSpec::new("A", GroupKind::Select, vec![])];
        specs[0].use_providers = ["alpha".to_owned()].to_vec();
        let mut mappings = BTreeMap::new();
        mappings.insert(
            "alpha".to_owned(),
            vec![
                node_payload("keep-me", "trojan"),
                node_payload("secret-node", "vless"),
                node_payload("vless-type", "vless"),
                node_payload("unknown-type", "mystery"),
            ],
        );
        expand_use_members(&mut specs, &doc, &mappings);
        // secret-node — exclude-filter; vless-type — exclude-type
        // (канон Vless); unknown-type — RETAIN (токен вне реестра).
        assert_eq!(
            specs[0].members,
            ["keep-me", "unknown-type"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<String>>()
        );
    }

    #[test]
    fn expansion_empty_result_takes_the_fallback_member() {
        // Паритет (groupbase.go:226-228): пустой результат →
        // empty-fallback (дефолт COMPATIBLE; явный fallback — узел).
        let doc = expand_fixture(
            "  - {name: A, type: select, proxies: [], use: [alpha], empty-fallback: DIRECT}\n",
        );
        let mut specs = vec![GroupSpec::new("A", GroupKind::Select, vec![])];
        specs[0].use_providers = ["alpha".to_owned()].to_vec();
        // Пустой маппинг провайдера (загрузка не удалась / payload пуст).
        let mappings = BTreeMap::new();
        expand_use_members(&mut specs, &doc, &mappings);
        assert_eq!(specs[0].members, ["DIRECT".to_owned()]);
    }

    #[test]
    fn expansion_skips_groups_without_use() {
        // Статические группы не трогаются (членство уже финально).
        let doc = expand_fixture("  - {name: A, type: select, proxies: [x]}\n");
        let mut specs = vec![GroupSpec::new("A", GroupKind::Select, vec!["x".to_owned()])];
        let mappings = BTreeMap::new();
        expand_use_members(&mut specs, &doc, &mappings);
        assert_eq!(specs[0].members, ["x".to_owned()]);
    }

    // -- deferred fields -------------------------------------------------------

    #[test]
    fn deferred_group_fields_are_stored_and_reported() {
        let doc = document(
            "proxy-groups:\n  - {name: Sel, type: select, proxies: [a], dialer-proxy: chain-a, age-secret-key: AGE-fixture}\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        // Parsed and stored (D-45 parse+store), document order:
        // dialer-proxy before age-secret-key within the group.
        assert_eq!(
            routing.deferred_group_fields(),
            [
                DeferredGroupField {
                    group: "Sel".to_owned(),
                    field: DeferredField::DialerProxy,
                    value: "chain-a".to_owned(),
                },
                DeferredGroupField {
                    group: "Sel".to_owned(),
                    field: DeferredField::AgeSecretKey,
                    value: "AGE-fixture".to_owned(),
                },
            ]
        );
        // One report per field, identities only (no values).
        let reports = routing
            .warnings()
            .iter()
            .filter(|warning| matches!(warning, AssemblyWarning::GroupFieldDeferred(_)))
            .count();
        assert_eq!(reports, 2);
    }

    #[test]
    fn empty_deferred_fields_stay_out() {
        // An empty value reads as not set (no store, no report).
        let doc = document(
            "proxy-groups:\n  - {name: Sel, type: select, proxies: [a], dialer-proxy: ''}\n",
        );
        let routing = assemble(&doc, None).expect("assembles");
        assert!(routing.deferred_group_fields().is_empty());
        assert!(
            routing
                .warnings()
                .iter()
                .all(|warning| !matches!(warning, AssemblyWarning::GroupFieldDeferred(_)))
        );
    }

    // -- empty documents and warnings ------------------------------------------

    #[test]
    fn empty_document_assembles_empty_surfaces() {
        let doc = document("mode: rule\n");
        let routing = assemble(&doc, None).expect("assembles");
        assert!(routing.chain().is_empty());
        assert!(routing.groups().is_empty());
        assert!(routing.warnings().is_empty());
        assert!(routing.deferred_group_fields().is_empty());
    }

    #[test]
    fn geo_rules_stay_inert_without_resources() {
        let doc = document("rules:\n  - GEOIP,RU,Geo\n  - DOMAIN,ok.example,DIRECT\n");
        let routing = assemble(&doc, None).expect("assembles");
        // The no-geo compile reports the resource need (штатное
        // поведение); the injection point behaves identically with an
        // empty bundle.
        assert!(has_rule_warning(&routing, WarningKind::RequiresResource));
        let with_geo = assemble_with_geo(&doc, None, &GeoData::new()).expect("assembles");
        assert_eq!(with_geo.chain().len(), routing.chain().len());
        assert_eq!(with_geo.warnings().len(), routing.warnings().len());
    }

    #[test]
    fn unreachable_rules_warn_after_match() {
        let doc = document("rules:\n  - MATCH,Final\n  - DOMAIN,late.example,DIRECT\n");
        let routing = assemble(&doc, None).expect("assembles");
        assert!(has_rule_warning(&routing, WarningKind::Unreachable));
    }

    #[test]
    fn malformed_rule_lines_fail_closed() {
        // Unknown rule type (fail-closed; the gate would also catch it).
        let doc = document("rules:\n  - CARRIER-PIGEON,a.example\n");
        let err = assemble(&doc, None).expect_err("unknown type fails");
        assert!(matches!(
            err,
            AssemblyError::Chain(CompileError::Rule { .. })
        ));
        // Empty line.
        let doc = document("rules:\n  - ''\n");
        assert!(matches!(
            assemble(&doc, None),
            Err(AssemblyError::Chain(CompileError::Rule { .. }))
        ));
    }
}
