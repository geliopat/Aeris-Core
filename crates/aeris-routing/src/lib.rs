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
//! - `GEOIP`/`GEOSITE`/`IP-ASN`/`RULE-SET` parse and compile, but never match
//!   until their geodata/rule-provider resources are loaded (stage 8,
//!   sub-item 3). Compilation emits a `RequiresResource` warning for them.
//! - Rule types the reference knows but Aeris has not approved (for example
//!   `DOMAIN-REGEX`, `DST-PORT`, `NETWORK`) compile to an inert
//!   `Unsupported` rule with a warning instead of failing activation, so a
//!   profile stays visible and honestly reported. A type unknown to the
//!   reference fails compilation (fail-closed).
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

mod engine;
mod matcher;
mod metadata;
mod rule;

pub use engine::{
    ChainRule, CompileError, Decision, HostResolver, RuleChain, RuleSource, Warning, WarningKind,
    WarningLocation,
};
pub use metadata::{Metadata, Network};
pub use rule::{CidrPrefix, ParseError, Rule};
