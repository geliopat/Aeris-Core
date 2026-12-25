//! Public Suffix List (PSL) — the eTLD+1 extractor behind the
//! load-balance hash keys (stage 8, sub-item 3, slice D).
//!
//! The reference (`Mihomo getKey`, `adapter/outboundgroup/loadbalance.go`)
//! pins consistent-hashing and sticky-sessions keys on the connection
//! host's eTLD+1 via `golang.org/x/net/publicsuffix`:
//!
//! - host is an IP literal -> host verbatim (the caller, [`crate::group`],
//!   pins those before reaching this module);
//! - otherwise `EffectiveTLDPlusOne(host)`; every reference error path
//!   (empty label, bare public suffix) falls through to the destination
//!   address.
//!
//! # Data
//!
//! The pinned list revision is `63cbc63d470d7b52c35266aa96c4c98c96ec499c`
//! (2023-08-03) — the revision the baseline x/net v0.35.0 embeds, so the
//! extractor is bit-parity with the baseline by data as well as by
//! algorithm (D-26/D-40 clean-room; DEPENDENCY-POLICY per-artifact
//! pinning). `data/rules.psl` carries the derived canonical ASCII rule
//! set (the upstream generator's IDNA conversion applied once with
//! upstream tooling, verified line-for-line against the reference table);
//! `data/public_suffix_list.dat` keeps the verbatim upstream file for
//! provenance. Provenance, license (MPL-2.0) and derivation procedure:
//! `data/README.md` and docs/UPSTREAM-LICENSES.md. The runtime parser
//! consumes the derived asset only and implements no IDNA/Unicode
//! handling.
//!
//! # Semantics (clean-room)
//!
//! The matcher reproduces the reference walk of
//! `publicsuffix.PublicSuffix` / `EffectiveTLDPlusOne` (x/net v0.35.0
//! `list.go`) line for line on the same rule data:
//!
//! - rules are walked right-to-left label by label; a normal rule sets
//!   the suffix at its leftmost label; a `*.X` wildcard node extends the
//!   suffix one label further on the next walk step; an exception node
//!   (`!X`) resets the suffix to what remains right of `X` and stops the
//!   walk;
//! - no matched rule -> the prevailing `*` rule: the rightmost label is
//!   the public suffix;
//! - matching is byte-exact and case-sensitive (rules are canonical
//!   lowercase; an uppercase or IDN host matches nothing — the reference
//!   applies no conversion to its input either);
//! - `EffectiveTLDPlusOne` validation mirrors the reference: a leading /
//!   trailing dot or `..` is an error, as is a domain that is exactly
//!   its public suffix.
//!
//! The ICANN/private section flag of the reference `PublicSuffix` is
//! intentionally not reproduced: the reference consumer uses only the
//! suffix string, and both list sections feed matching identically.
//!
//! # Failure behavior
//!
//! The embedded asset is verified canonical by unit tests; should the
//! table ever fail to parse (impossible for the pinned data), lookups
//! degrade to the prevailing `*` rule — deterministic, never panics.
//! Index arithmetic stays on ASCII dot boundaries, so UTF-8 inputs slice
//! safely.
//!
//! # Performance
//!
//! The table builds once (`OnceLock`, milliseconds over 9105 rules);
//! each lookup walks at most the host's label count through per-node
//! hash maps. Parity is verified by the env-gated corpus oracle
//! (`tests/psl_oracle.rs`) against the reference library.

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

/// Derived canonical ASCII rules, one per line (`data/README.md`).
const RULES: &str = include_str!("../data/rules.psl");

/// What a rule marks at its leftmost label node. Mirrors the reference
/// generator node types: a normal rule (`ck`), an exception rule
/// (`!www.ck`), or no rule at the node (pass-through / wildcard parent).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum NodeKind {
    #[default]
    Plain,
    Rule,
    Exception,
}

#[derive(Default)]
struct Node {
    kind: NodeKind,
    /// A `*.X` wildcard rule covers this node's label path.
    wildcard: bool,
    children: HashMap<String, Node>,
}

/// Parsed rule table; labels are owned (the table builds once).
#[derive(Default)]
struct PslTable {
    root: Node,
}

/// A rule line of the asset failed canonical-form validation. Defensive
/// only: the pinned asset is verified canonical in unit tests; the error
/// degrades lookups to the prevailing `*` rule instead of panicking.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PslRuleError {
    line: usize,
    rule: String,
}

impl fmt::Display for PslRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PSL rule line {}: not canonical ASCII: {:?}",
            self.line, self.rule
        )
    }
}

impl std::error::Error for PslRuleError {}

/// Canonical rule form: `^[a-z0-9_!*\-\.]+$` — the upstream generator's
/// `validSuffixRE`, applied after its IDNA conversion.
fn canonical(rule: &str) -> bool {
    !rule.is_empty()
        && rule
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'!' | b'*' | b'-' | b'.'))
}

/// Start index of the rightmost label — the prevailing `*` rule for a
/// domain no list rule matched.
fn rightmost_label_start(domain: &str) -> usize {
    domain.bytes().rposition(|b| b == b'.').map_or(0, |d| d + 1)
}

impl PslTable {
    /// Parses the derived asset: one canonical rule per line, upstream
    /// order preserved. The derived asset carries rules only (comments
    /// and section markers never appear in it); any other non-canonical
    /// line is a hard error (fail-closed at lookup).
    fn parse(text: &str) -> Result<Self, PslRuleError> {
        let mut table = Self::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if !canonical(line) {
                return Err(PslRuleError {
                    line: index + 1,
                    rule: line.to_owned(),
                });
            }
            table.insert_rule(line);
        }
        Ok(table)
    }

    /// Reference generator encoding (gen.go): `*.X` marks node X with
    /// the wildcard bit (no kind change); `!X` sets the exception kind at
    /// the leftmost label (only while it is still pass-through); any
    /// other rule sets the normal kind at the leftmost label. Kind and
    /// wildcard land on the leftmost label node; the walk creates
    /// nodes right-to-left.
    fn insert_rule(&mut self, rule: &str) {
        let (path, kind, wildcard) = if let Some(rest) = rule.strip_prefix("*.") {
            (rest, NodeKind::Plain, true)
        } else if let Some(rest) = rule.strip_prefix('!') {
            (rest, NodeKind::Exception, false)
        } else {
            (rule, NodeKind::Rule, false)
        };
        let labels: Vec<&str> = path.split('.').collect();
        let last = labels.len() - 1;
        let mut node = &mut self.root;
        for i in 0..=last {
            // Reference walk order: rightmost label first (root -> TLD).
            node = node
                .children
                .entry(labels[last - i].to_owned())
                .or_default();
            if i == last {
                // Reference `i == 0` block: kind/wildcard on the leftmost
                // label; the kind lands only while the node is
                // pass-through (order-dependent in the reference too).
                if kind != NodeKind::Plain && node.kind == NodeKind::Plain {
                    node.kind = kind;
                }
                node.wildcard |= wildcard;
            }
        }
    }
}

/// The pinned table, parsed once on first use.
static TABLE: OnceLock<Result<PslTable, PslRuleError>> = OnceLock::new();

fn table() -> &'static Result<PslTable, PslRuleError> {
    TABLE.get_or_init(|| PslTable::parse(RULES))
}

/// The pinned table, or `None` when the asset failed to parse (defensive
/// degradation; impossible for the committed data).
fn pinned_table() -> Option<&'static PslTable> {
    table().as_ref().ok()
}

/// Suffix walk with an optional table; `None` (unparseable pinned asset —
/// impossible for the committed data, unit-tested) degrades every domain
/// to the prevailing `*` rule. Deterministic, never panics.
fn suffix_start_inner(table: Option<&PslTable>, domain: &str) -> usize {
    let Some(t) = table else {
        return rightmost_label_start(domain);
    };
    let mut suffix = domain.len();
    let mut wildcard = false;
    let mut node = &t.root;
    // The reference `s` is always a prefix of the domain (`s = s[:dot]`).
    let mut s_end = domain.len();
    loop {
        // Reference: `dot := strings.LastIndex(s, ".")`.
        let dot = domain[..s_end].bytes().rposition(|b| b == b'.');
        // A wildcard node extends the suffix over the next label left.
        if wildcard {
            suffix = dot.map_or(0, |d| d + 1);
        }
        // Reference: `if lo == hi { break }` — the node has no children.
        if node.children.is_empty() {
            break;
        }
        let label_start = dot.map_or(0, |d| d + 1);
        let child = match node.children.get(&domain[label_start..s_end]) {
            Some(child) => child,
            None => break,
        };
        node = child;
        match node.kind {
            NodeKind::Rule => suffix = dot.map_or(0, |d| d + 1),
            NodeKind::Exception => {
                // Reference: `suffix = 1 + len(s)`. The clamp is
                // defensive only — the pinned asset has no top-level
                // exception rule (asserted in tests), so the reference
                // value never exceeds the domain length.
                suffix = (s_end + 1).min(domain.len());
                break;
            }
            NodeKind::Plain => {}
        }
        wildcard = node.wildcard;
        let Some(dot) = dot else {
            break;
        };
        s_end = dot;
    }
    if suffix == domain.len() {
        // No rule matched: the prevailing rule is "*".
        rightmost_label_start(domain)
    } else {
        suffix
    }
}

/// Reference `EffectiveTLDPlusOne`: validation and boundary arithmetic
/// mirror list.go exactly; the result is always a suffix of `domain`.
fn effective_tld_plus_one_inner<'d>(table: Option<&PslTable>, domain: &'d str) -> Option<&'d str> {
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return None;
    }
    let start = suffix_start_inner(table, domain);
    let suffix_len = domain.len() - start;
    if domain.len() <= suffix_len {
        return None;
    }
    let i = domain.len() - suffix_len - 1;
    // J (defensive, unreachable): `suffix_start_inner` only ever returns
    // a label start (the byte before it is '.') or 0 / the domain length
    // (caught by the length check above), mirroring list.go's guard.
    if domain.as_bytes()[i] != b'.' {
        return None;
    }
    let head = &domain[..i];
    Some(&domain[head.bytes().rposition(|b| b == b'.').map_or(0, |d| d + 1)..])
}

/// Public suffix of `domain` (reference `publicsuffix.PublicSuffix` minus
/// the ICANN/private flag: the reference consumer Mihomo `getKey` uses
/// only the suffix via `EffectiveTLDPlusOne`, and both list sections feed
/// matching identically).
///
/// Byte-exact parity semantics: matching is case-sensitive (rules are
/// canonical lowercase; an uppercase or IDN host matches nothing — the
/// reference applies no conversion to its input either). The result
/// borrows from `domain`.
pub fn public_suffix(domain: &str) -> &str {
    &domain[suffix_start_inner(pinned_table(), domain)..]
}

/// Reference `publicsuffix.EffectiveTLDPlusOne`: the public suffix plus
/// one label to its left (`"foo.bar.golang.org"` -> `"golang.org"`).
///
/// `None` mirrors every reference error path: a leading / trailing dot or
/// `..` (empty label), a domain that is exactly its public suffix, or a
/// malformed suffix boundary. The result borrows from `domain` and is
/// always a suffix of it. IP-literal hosts never reach this function in
/// the reference key derivation (the caller pins them verbatim first).
pub fn effective_tld_plus_one(domain: &str) -> Option<&str> {
    effective_tld_plus_one_inner(pinned_table(), domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim upstream list, kept for the provenance cross-check.
    const UPSTREAM_DAT: &str = include_str!("../data/public_suffix_list.dat");

    /// Pinned rule count of the derived asset (data/README.md).
    const PINNED_RULE_COUNT: usize = 9105;

    fn table_of(text: &str) -> PslTable {
        PslTable::parse(text).expect("synthetic rules are canonical")
    }

    fn ps<'d>(table: &PslTable, domain: &'d str) -> &'d str {
        &domain[suffix_start_inner(Some(table), domain)..]
    }

    fn etld<'d>(table: &PslTable, domain: &'d str) -> Option<&'d str> {
        effective_tld_plus_one_inner(Some(table), domain)
    }

    #[test]
    fn exact_rule_semantics() {
        let t = table_of("com");
        assert_eq!(ps(&t, "example.com"), "com");
        assert_eq!(etld(&t, "example.com"), Some("example.com"));
        assert_eq!(etld(&t, "www.example.com"), Some("example.com"));
        assert_eq!(etld(&t, "a.b.c.com"), Some("c.com"));
        // A domain that is exactly its public suffix: reference error.
        assert_eq!(etld(&t, "com"), None);
    }

    #[test]
    fn multi_label_suffix() {
        let t = table_of("co.uk\ncom");
        assert_eq!(ps(&t, "a.b.co.uk"), "co.uk");
        assert_eq!(etld(&t, "a.b.co.uk"), Some("b.co.uk"));
        assert_eq!(etld(&t, "x.co.uk"), Some("x.co.uk"));
        assert_eq!(etld(&t, "co.uk"), None);
        // The sibling `com` rule still applies.
        assert_eq!(etld(&t, "a.b.com"), Some("b.com"));
    }

    #[test]
    fn wildcard_rule_expands_one_label() {
        let t = table_of("*.ck");
        assert_eq!(ps(&t, "foo.ck"), "foo.ck");
        assert_eq!(ps(&t, "bar.foo.ck"), "foo.ck");
        // The wildcard made `foo.ck` a public suffix: no label above it.
        assert_eq!(etld(&t, "foo.ck"), None);
        assert_eq!(etld(&t, "bar.foo.ck"), Some("bar.foo.ck"));
        // The bare TLD stays a suffix under the prevailing `*` rule.
        assert_eq!(ps(&t, "ck"), "ck");
        assert_eq!(etld(&t, "ck"), None);
    }

    #[test]
    fn exception_rule_excludes_from_suffix() {
        let t = table_of("*.ck\n!www.ck");
        // The exception cancels the wildcard for www.ck: the suffix falls
        // back to `ck`, making www.ck registrable.
        assert_eq!(ps(&t, "www.ck"), "ck");
        assert_eq!(etld(&t, "www.ck"), Some("www.ck"));
        assert_eq!(ps(&t, "foo.www.ck"), "ck");
        assert_eq!(etld(&t, "foo.www.ck"), Some("www.ck"));
        // Sibling domains still match the wildcard.
        assert_eq!(ps(&t, "foo.ck"), "foo.ck");
        assert_eq!(etld(&t, "bar.foo.ck"), Some("bar.foo.ck"));
    }

    #[test]
    fn rule_kind_order_dependence() {
        // gen.go guard: the kind lands only while the node is
        // pass-through, so rule order decides (absent from real data).
        let t = table_of("www.ck\n!www.ck");
        assert_eq!(ps(&t, "a.www.ck"), "www.ck");
        let t = table_of("!www.ck\nwww.ck");
        assert_eq!(ps(&t, "a.www.ck"), "ck");
    }

    #[test]
    fn exception_without_wildcard() {
        // Pinned-list shape (!city.kobe.jp under the plain `jp` rule): the
        // exception node sits deep in the trie; the walk reaches it only
        // after matching the intermediate labels, and the suffix falls back
        // to what remains right of the exception path minus its last label.
        let t = table_of("jp\n!city.kobe.jp");
        assert_eq!(ps(&t, "a.city.kobe.jp"), "kobe.jp");
        assert_eq!(etld(&t, "a.city.kobe.jp"), Some("city.kobe.jp"));
        // The exception makes city.kobe.jp itself registrable.
        assert_eq!(etld(&t, "city.kobe.jp"), Some("city.kobe.jp"));
        // Sibling cities unaffected: no exception node under their path.
        assert_eq!(ps(&t, "a.city.osaka.jp"), "jp");
        assert_eq!(etld(&t, "a.city.osaka.jp"), Some("osaka.jp"));
    }

    #[test]
    fn wildcard_and_normal_accumulate() {
        // `ck` and `*.ck` both touch node ck: kind Rule + wildcard bit.
        let t = table_of("ck\n*.ck");
        assert_eq!(ps(&t, "x.ck"), "x.ck");
        assert_eq!(ps(&t, "y.x.ck"), "x.ck");
        assert_eq!(etld(&t, "y.x.ck"), Some("y.x.ck"));
        assert_eq!(ps(&t, "ck"), "ck");
    }

    #[test]
    fn case_sensitive_matching() {
        let t = table_of("com");
        // Uppercase rules never match; the prevailing `*` rule applies.
        assert_eq!(ps(&t, "EXAMPLE.COM"), "COM");
        assert_eq!(etld(&t, "EXAMPLE.COM"), Some("EXAMPLE.COM"));
        // Mixed case: only the lowercase rightmost label matches.
        assert_eq!(ps(&t, "Example.com"), "com");
        assert_eq!(etld(&t, "Example.com"), Some("Example.com"));
    }

    #[test]
    fn empty_label_validation() {
        let t = table_of("com");
        assert_eq!(etld(&t, ""), None);
        assert_eq!(etld(&t, "."), None);
        assert_eq!(etld(&t, ".."), None);
        assert_eq!(etld(&t, "a..b"), None);
        assert_eq!(etld(&t, ".com"), None);
        assert_eq!(etld(&t, "com."), None);
        // PublicSuffix itself carries no validation (reference parity).
        assert_eq!(ps(&t, ""), "");
    }

    #[test]
    fn unknown_tld_prevailing_star() {
        let t = table_of("com");
        assert_eq!(ps(&t, "foo.unknown"), "unknown");
        assert_eq!(etld(&t, "foo.unknown"), Some("foo.unknown"));
        assert_eq!(etld(&t, "unknown"), None);
        assert_eq!(etld(&t, "a.b.unknown"), Some("b.unknown"));
    }

    #[test]
    fn non_canonical_rule_rejected() {
        assert!(PslTable::parse("COM").is_err());
        assert!(PslTable::parse("a b").is_err());
        assert!(PslTable::parse("a/b").is_err());
        // The derived asset carries rules only: comments are not skipped.
        assert!(PslTable::parse("// comment").is_err());
        assert!(PslTable::parse("").is_ok());
        assert!(PslTable::parse("\n\n").is_ok());
    }

    #[test]
    fn embedded_asset_pins_rule_count() {
        // The parse must accept every asset line (canonical validation
        // is total), and the asset carries exactly the pinned count.
        PslTable::parse(RULES).expect("pinned asset must parse");
        let asset_rules = RULES.lines().filter(|l| !l.trim().is_empty()).count();
        assert_eq!(asset_rules, PINNED_RULE_COUNT);
    }

    #[test]
    fn upstream_rule_line_count_crosscheck() {
        // The derived asset must carry exactly the upstream rule lines
        // (derivation skip logic documented in data/README.md).
        let mut upstream = 0usize;
        for raw in UPSTREAM_DAT.lines() {
            let line = raw.trim();
            if line.contains("BEGIN ICANN DOMAINS") || line.contains("END ICANN DOMAINS") {
                continue;
            }
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            upstream += 1;
        }
        assert_eq!(upstream, PINNED_RULE_COUNT);
    }

    #[test]
    fn exception_rules_are_multilabel() {
        // The defensive clamp in the suffix walk assumes the pinned
        // asset has no top-level (single-label) exception rule.
        for raw in RULES.lines() {
            let line = raw.trim();
            if let Some(rest) = line.strip_prefix('!') {
                assert!(rest.contains('.'), "top-level exception rule: {line}");
            }
        }
    }

    #[test]
    fn public_api_spot_checks() {
        assert_eq!(public_suffix("a.b.co.uk"), "co.uk");
        assert_eq!(effective_tld_plus_one("a.b.co.uk"), Some("b.co.uk"));
        assert_eq!(
            effective_tld_plus_one("www.example.com"),
            Some("example.com")
        );
        // PRIVATE-section rules feed matching identically (plain rules).
        assert_eq!(public_suffix("x.blogspot.co.uk"), "blogspot.co.uk");
        assert_eq!(public_suffix("x.blogspot.com.ar"), "blogspot.com.ar");
        // Pinned exception rules (!city.*.jp): the suffix falls back to
        // `kobe.jp`, making city.kobe.jp registrable.
        assert_eq!(public_suffix("a.city.kobe.jp"), "kobe.jp");
        assert_eq!(
            effective_tld_plus_one("a.city.kobe.jp"),
            Some("city.kobe.jp")
        );
        assert_eq!(effective_tld_plus_one("city.kobe.jp"), Some("city.kobe.jp"));
        // IDN rules arrive as punycode in the derived asset.
        assert_eq!(public_suffix("a.xn--p1ai"), "xn--p1ai");
        assert_eq!(effective_tld_plus_one("foo.xn--p1ai"), Some("foo.xn--p1ai"));
        // Wildcard + exception (ck rules of the pinned list).
        assert_eq!(effective_tld_plus_one("www.ck"), Some("www.ck"));
        assert_eq!(effective_tld_plus_one("foo.www.ck"), Some("www.ck"));
        assert_eq!(effective_tld_plus_one("foo.ck"), None);
        assert_eq!(effective_tld_plus_one("bar.foo.ck"), Some("bar.foo.ck"));
        // Bare suffixes are reference errors.
        assert_eq!(effective_tld_plus_one("com"), None);
        assert_eq!(effective_tld_plus_one("co.uk"), None);
        assert_eq!(effective_tld_plus_one("ru"), None);
        // Case sensitivity: no input conversion, byte-exact.
        assert_eq!(effective_tld_plus_one("EXAMPLE.COM"), Some("EXAMPLE.COM"));
        assert_eq!(public_suffix("WWW.EXAMPLE.COM"), "COM");
        // Unicode hosts never match the ASCII rules.
        assert_eq!(effective_tld_plus_one("сайт.рф"), Some("сайт.рф"));
        // An IP literal passed directly degrades to the prevailing star
        // (the reference key derivation pins IP literals before here).
        assert_eq!(effective_tld_plus_one("1.2.3.4"), Some("3.4"));
    }

    #[test]
    fn rule_error_display_and_no_table_degradation() {
        // Defensive error type: the committed asset never trips it, but the
        // message must stay stable for diagnostics.
        let err = PslRuleError {
            line: 3,
            rule: "NOT-CANONICAL".to_owned(),
        };
        assert_eq!(
            err.to_string(),
            "PSL rule line 3: not canonical ASCII: \"NOT-CANONICAL\""
        );
        let _: &dyn std::error::Error = &err;

        // A non-parseable pinned asset degrades every lookup to the
        // prevailing `*` rule instead of panicking (the `None` table path).
        assert_eq!(
            suffix_start_inner(None, "a.b.co.uk"),
            rightmost_label_start("a.b.co.uk")
        );
        assert_eq!(
            suffix_start_inner(None, "nodots"),
            rightmost_label_start("nodots")
        );
        assert_eq!(
            effective_tld_plus_one_inner(None, "a.b.co.uk"),
            // Prevailing `*`: the suffix is only the rightmost label, so
            // eTLD+1 is `co.uk`, not `b.co.uk`.
            Some("co.uk")
        );

        // Exception rule covering the whole domain: the suffix ends up at
        // the domain end, so the boundary check (no dot before the suffix)
        // rejects it — reference `EffectiveTLDPlusOne` error parity.
        let t = table_of("!ck");
        assert_eq!(etld(&t, "ck"), None);
        assert_eq!(ps(&t, "ck"), "ck");
    }
}
