#![forbid(unsafe_code)]

//! Rule compilation and first-match routing for Aeris-Core.
//!
//! # Provenance
//!
//! Clean-room Rust implementation of the Mihomo rule semantics, functional
//! reference Mihomo v1.19.35 (`af0c8cd6`, pinned in `upstream/sources.json`;
//! assembly reference: FlClashX build). The rule-line grammar, matcher
//! semantics, logic-payload parsing and first-match loop mirror the reference
//! behaviour (no code copied; see docs/DECISIONS.md D-26).
//!
//! # Scope (approved subset, docs/CONFIGURATION.md section 6)
//!
//! `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`,
//! `GEOIP`, `GEOSITE`, `IP-ASN`, `PROCESS-NAME`, `PROCESS-PATH`, `RULE-SET`,
//! `AND`/`OR`/`NOT`, `SUB-RULE`, `MATCH`.
//!
//! - `RULE-SET` rules match through the compiled [`RuleProviderSet`]
//!   (stage 8, sub-item 3, slice A); a rule referencing an absent
//!   provider never matches and compiles with a `ProviderMissing`
//!   warning. `GEOIP`/`GEOSITE`/`IP-ASN` matching activates through the
//!   injected [`geodata::GeoData`] bundle
//!   ([`RuleChain::compile_with_geo`], stage 8 sub-item 3 slice B);
//!   without resources those rules never match and compilation emits a
//!   `RequiresResource` warning for them.
//! - Rule types the reference knows but Aeris has not approved (for example
//!   `DOMAIN-REGEX`, `DSCP`, `SRC-PORT`) compile to an inert
//!   `Unsupported` rule with a warning instead of failing activation, so a
//!   profile stays visible and honestly reported. A type unknown to the
//!   reference fails compilation (fail-closed). `NETWORK`/`DST-PORT`
//!   APPROVED (срез 12-25, паритет-фикс D2 30.12): typed variants with
//!   the reference grammars.
//!
//! # Design notes
//!
//! - Pure logic: no I/O, no async. Domain resolution for `IP-CIDR` without
//!   `no-resolve` goes through the injected [`HostResolver`] trait; the
//!   integration layer bridges it to the Aeris DNS orchestrator.
//! - First match wins (docs/CONFIGURATION.md section 1). The chain is
//!   assembled by the caller: enabled user rules first, then provider rules.
//! - Rules positioned after a `MATCH` rule can never fire; compilation
//!   reports them as `Unreachable` warnings (the reference silently keeps
//!   them; Aeris warns instead of hiding them).
//! - A rule matching the reserved `PASS` target continues the scan (parity
//!   with the reference tunnel behaviour: a `Pass` adapter keeps rule
//!   processing). `PASS-RULE` inside a sub-rule list continues that list's
//!   scan.
//! - Logic payloads follow the reference grammar: top-level `(...)` groups,
//!   nesting supported by re-parsing group contents; `NOT` and `SUB-RULE`
//!   require exactly one group; `AND` with zero groups matches vacuously
//!   (reference parity, covered by tests).
//! - Parse recursion is depth-capped (defensive divergence from the
//!   reference, which has no cap; prevents stack exhaustion on hostile
//!   input).
//!
//! # Groups (stage 8, sub-item 2)
//!
//! [`GroupSet`]/[`Group`] compile and select proxy groups with the
//! reference semantics: `select` (pinned member), `url-test` (lowest-delay
//! alive member, tolerance stickiness, 10s selection cache), `fallback`
//! (first alive member, dead-pin clearing) and `load-balance`
//! (`consistent-hashing` default, `round-robin`, `sticky-sessions` with a
//! jump-consistent-hash LRU). [`HealthState`]/[`MemberHealthTable`] model
//! the health side: per-test-URL alive/delay axes, `expected-status`
//! ranges, the dial-failure escalation window, interval/lazy scheduling
//! and check deduplication. Probe execution is injected via [`UrlProber`]
//! (the integration layer bridges it to the outbound stack); the engine
//! itself stays pure and synchronous. Documented divergences from the
//! reference live in the [`group`] module docs (hash seeding, sticky
//! salt source).
//!
//! # Rule providers (stage 8, sub-item 3, slice A)
//!
//! [`compile_provider`]/[`compile_inline_provider`] parse provider
//! payloads (YAML/text state machines, classical/domain/ipcidr
//! behaviors) with reference parity; [`RuleProviderSet`] is the compiled
//! set the chain resolves `RULE-SET` names through. File/HTTP vehicles,
//! caching and refresh are integration concerns — the engine stays pure.
//! `mrs` binary payloads are vocabulary-accepted but fail closed until
//! the MRS reader lands (slice C). YAML decoding reuses the workspace-
//! pinned serde-saphyr (same pin/options as `aeris-config`).
//!
//! # Geodata (stage 8, sub-item 3, slices B/C)
//!
//! [`geodata`] carries the clean-room decoders (`.dat` protobuf lists,
//! MaxMind DB reader, RE2-subset regexes) and the lookup indexes
//! ([`GeoIpIndexSet`], [`GeoSiteIndexSet`]) bundled by [`GeoData`]. The
//! integration layer decodes the owner's geodata vehicles (file/HTTP) and
//! injects the bundle through [`RuleChain::compile_with_geo`]; the engine
//! stays pure and synchronous. With a resource injected, geo rule
//! references are validated at compile time with reference test-load
//! parity (missing country/list or invalid referenced list data fail
//! compilation); without it the geo rules stay inert behind
//! `RequiresResource` warnings. `GEOIP,lan` is a resource-free
//! pseudo-rule in every mode.
//!
//! # Public suffix list (stage 8, sub-item 3, slice D)
//!
//! [`psl`] carries the clean-room eTLD+1 extractor behind the
//! load-balance hash keys: the pinned publicsuffix.org list (the
//! revision the baseline x/net embeds) ships as canonical ASCII rules
//! and parses into a label trie on first use. Byte-exact reference
//! semantics (case-sensitive, no IDN conversion of the input);
//! provenance and license: `crates/aeris-routing/data/README.md`.

mod engine;
pub mod geodata;
mod group;
mod health;
mod matcher;
mod metadata;
mod provider;
mod provider_health;
pub mod psl;
mod rule;

pub use engine::{
    ChainRule, CompileError, Decision, HostResolver, RuleChain, RuleSource, Warning, WarningKind,
    WarningLocation,
};
pub use geodata::{GeoData, GeoIpIndexSet, GeoSiteIndexSet};
pub use group::{
    DEFAULT_INTERVAL_SECS, DEFAULT_MAX_FAILED_TIMES, DEFAULT_TEST_URL, DEFAULT_TIMEOUT_MS, Group,
    GroupCompileError, GroupKind, GroupKindError, GroupSet, GroupSpec, HashKeyMode,
    HashKeyModeError, LoadBalanceStrategy, LoadBalanceStrategyError, PICK_CACHE_TTL_MS,
    STICKY_MAX_AGE_SECS, STICKY_MAX_SIZE, Selected, SelectionContext, SetError,
};
pub use health::{
    DialFailureKind, HEALTH_DEDUP_TTL_MS, HISTORY_CAP, HealthPolicy, HealthState, MemberHealth,
    MemberHealthTable, NO_DELAY, NON_COUNTED_TARGETS, ProbeOutcome, StatusRange, StatusRangeError,
    StatusRanges, UrlProber, parse_status_spec, run_health_round,
};
pub use metadata::{Metadata, Network};
pub use provider::{
    CompiledProvider, ProviderError, ProviderStats, RuleBehavior, RuleBehaviorError, RuleFormat,
    RuleFormatError, RuleProviderSet, compile_inline_provider, compile_provider,
};
pub use provider_health::{ProviderHealth, ProviderHealthTask};
pub use rule::{CidrPrefix, ParseError, Rule};
