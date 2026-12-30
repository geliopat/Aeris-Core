//! Rule-line grammar and typed rule tree.
//!
//! Clean-room port of the reference rule parsing (Mihomo v1.19.35,
//! `rules/parser.go`, `rules/common/*`, `rules/logic/logic.go` at pinned
//! baseline `af0c8cd6`). Divergations are deliberate and documented:
//!
//! - Aeris-deferred types (`GEOIP`, `GEOSITE`, `IP-ASN`) parse into inert
//!   variants until their geodata resources load (stage 8, sub-item 3,
//!   slices B/C); the engine warns instead of matching. `RULE-SET` rules
//!   match through the compiled [`crate::RuleProviderSet`] (slice A).
//! - Reference-known but Aeris-unapproved types compile to `Unsupported`
//!   (inert + warning). Types unknown to the reference fail parsing.
//!   `NETWORK`/`DST-PORT` APPROVED (срез 12-25, паритет-фикс D2 30.12):
//!   typed variants with the reference grammars (`NewNetworkType` /
//!   `NewUnsignedRanges[uint16]` parity + defensive strictness).
//! - Logic nesting is depth-capped ([`MAX_LOGIC_DEPTH`]); the reference has
//!   no cap (defensive divergence).
//! - Stricter-than-reference shape checks mirror `aeris-config` validation
//!   so both layers agree on what a rule looks like.

use std::net::IpAddr;

use crate::metadata::Network;

/// Logic-payload nesting cap (defensive divergence from the uncapped
/// reference recursion; hostile profiles must not exhaust the stack).
pub(crate) const MAX_LOGIC_DEPTH: usize = 64;

/// Rule-line parse failure. Variants carry no rule content: diagnostics
/// surface positions and types, never profile values (Aeris logging policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Type empty or unknown to the reference grammar.
    UnknownType,
    /// Payload missing or empty for a type that requires one.
    MissingPayload,
    /// Target missing or empty.
    MissingTarget,
    /// `IP-CIDR`/`IP-CIDR6` payload is not a valid prefix.
    BadCidr,
    /// `NETWORK` payload is not TCP/UDP (reference `NewNetworkType`
    /// rejects anything else at rule construction).
    BadNetwork,
    /// `DST-PORT` payload is not a valid port-range grammar (reference
    /// `NewUnsignedRanges[uint16]` parity + defensive strictness: the
    /// u16 domain is enforced, the reference truncates through u64).
    BadPort,
    /// Logic payload problem; the string is a fixed reference-style reason.
    Logic(String),
    /// Logic nesting exceeded [`MAX_LOGIC_DEPTH`].
    LogicDepthExceeded,
}

/// Reserved built-in targets recognised by the engine scan loop.
pub(crate) const PASS_BUILTIN: &str = "PASS";
/// Sub-rule continue marker (reference: `proxies["PASS-RULE"]` and the
/// literal check inside the sub-rule scan).
pub(crate) const PASS_RULE_MARKER: &str = "PASS-RULE";

/// A parsed IP prefix with reference `Contains` semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrPrefix {
    addr: IpAddr,
    bits: u8,
}

impl CidrPrefix {
    /// Parses `addr/bits`. Shape checks mirror `aeris-config` validation and
    /// the reference strictness: no sign, no leading zeros in the bit count,
    /// bit count within the address family.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let (address, length) = text.rsplit_once('/').ok_or(ParseError::BadCidr)?;
        let addr = address.parse::<IpAddr>().map_err(|_| ParseError::BadCidr)?;
        let max_length = if addr.is_ipv4() { 32 } else { 128 };
        if length.is_empty()
            || length.starts_with('+')
            || (length.len() > 1 && length.starts_with('0'))
            || !length.parse::<u8>().is_ok_and(|bits| bits <= max_length)
        {
            return Err(ParseError::BadCidr);
        }
        Ok(Self {
            addr,
            bits: length.parse().expect("validated above"),
        })
    }

    /// The network address as written.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Prefix length in bits.
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// Constructs a prefix from an already-aligned network address (MRS
    /// range decomposition produces aligned blocks the text parser cannot
    /// express). Rejects out-of-range bit counts and non-aligned
    /// addresses.
    pub(crate) fn from_aligned(addr: IpAddr, bits: u8) -> Option<Self> {
        let max_length = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max_length {
            return None;
        }
        let aligned = match addr {
            IpAddr::V4(a) => {
                let value = u32::from(a);
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                value & mask == value
            }
            IpAddr::V6(a) => {
                let value = u128::from(a);
                let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
                value & mask == value
            }
        };
        if !aligned {
            return None;
        }
        Some(Self { addr, bits })
    }

    /// Reference semantics: same family only, masked comparison
    /// (`netip.Prefix.Contains`).
    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.addr.is_ipv4() != ip.is_ipv4() {
            return false;
        }
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u32 << (32 - self.bits)
                };
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u128 << (128 - self.bits)
                };
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}

/// A typed rule.
///
/// `IpCidr` serves both `IP-CIDR` and `IP-CIDR6`: at the pinned reference
/// baseline both types go through the same constructor and the family comes
/// from the payload (parity). Deferred geo/ASN variants never match until
/// their geodata resources load (stage 8, sub-item 3, slices B/C);
/// `RuleSet` matches through the compiled provider set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Domain {
        payload: String,
        target: String,
    },
    DomainSuffix {
        payload: String,
        target: String,
    },
    DomainKeyword {
        payload: String,
        target: String,
    },
    IpCidr {
        prefix: CidrPrefix,
        is_src: bool,
        no_resolve: bool,
        target: String,
    },
    GeoIp {
        payload: String,
        is_src: bool,
        no_resolve: bool,
        target: String,
    },
    GeoSite {
        payload: String,
        target: String,
    },
    IpAsn {
        payload: String,
        is_src: bool,
        no_resolve: bool,
        target: String,
    },
    /// `NETWORK,tcp|udp,target` (срез 12-25, D2): the transport protocol
    /// equality (reference `NetworkType` parity — the payload is
    /// case-insensitive at parse time).
    Network {
        network: Network,
        target: String,
    },
    /// `DST-PORT,<ranges>,target` (срез 12-25, D2): inclusive port-range
    /// membership over the destination port. EMPTY `ranges` — the
    /// wildcard ("*" payload): matches any PRESENT port (an absent port
    /// never matches — defensive divergence from the reference
    /// zero-value quirk).
    DstPort {
        ranges: Vec<(u16, u16)>,
        target: String,
    },
    ProcessName {
        payload: String,
        target: String,
    },
    ProcessPath {
        payload: String,
        target: String,
    },
    RuleSet {
        payload: String,
        is_src: bool,
        no_resolve: bool,
        target: String,
    },
    And {
        rules: Vec<Rule>,
        target: String,
    },
    Or {
        rules: Vec<Rule>,
        target: String,
    },
    Not {
        rule: Box<Rule>,
        target: String,
    },
    /// `SUB-RULE,payload,set-name`: `payload` must match, then the named
    /// sub-rule list is scanned; the decision target comes from the matched
    /// sub-rule, not from `set`.
    SubRule {
        rule: Box<Rule>,
        set: String,
    },
    Match {
        target: String,
    },
    /// Reference-known type outside the approved Aeris subset: inert, never
    /// matches, reported at compile time.
    Unsupported {
        type_name: String,
        target: String,
    },
}

impl Rule {
    /// The rule target as written. For [`Rule::SubRule`] this is the sub-rule
    /// set name used for diagnostics only; the decision target of a matched
    /// sub-rule comes from the nested scan.
    pub fn target(&self) -> &str {
        match self {
            Self::Domain { target, .. }
            | Self::DomainSuffix { target, .. }
            | Self::DomainKeyword { target, .. }
            | Self::IpCidr { target, .. }
            | Self::GeoIp { target, .. }
            | Self::GeoSite { target, .. }
            | Self::IpAsn { target, .. }
            | Self::Network { target, .. }
            | Self::DstPort { target, .. }
            | Self::ProcessName { target, .. }
            | Self::ProcessPath { target, .. }
            | Self::RuleSet { target, .. }
            | Self::And { target, .. }
            | Self::Or { target, .. }
            | Self::Not { target, .. }
            | Self::Match { target, .. }
            | Self::Unsupported { target, .. } => target,
            Self::SubRule { set, .. } => set,
        }
    }

    /// The rule type as written in the source line (uppercased), for
    /// diagnostics and warnings.
    pub fn type_name(&self) -> &str {
        match self {
            Self::Domain { .. } => "DOMAIN",
            Self::DomainSuffix { .. } => "DOMAIN-SUFFIX",
            Self::DomainKeyword { .. } => "DOMAIN-KEYWORD",
            Self::IpCidr { .. } => "IP-CIDR",
            Self::GeoIp { .. } => "GEOIP",
            Self::GeoSite { .. } => "GEOSITE",
            Self::IpAsn { .. } => "IP-ASN",
            Self::Network { .. } => "NETWORK",
            Self::DstPort { .. } => "DST-PORT",
            Self::ProcessName { .. } => "PROCESS-NAME",
            Self::ProcessPath { .. } => "PROCESS-PATH",
            Self::RuleSet { .. } => "RULE-SET",
            Self::And { .. } => "AND",
            Self::Or { .. } => "OR",
            Self::Not { .. } => "NOT",
            Self::SubRule { .. } => "SUB-RULE",
            Self::Match { .. } => "MATCH",
            Self::Unsupported { type_name, .. } => type_name,
        }
    }

    /// Whether the rule depends on geodata resources that are not loaded
    /// in this engine revision (stage 8, sub-item 3, slices B/C).
    ///
    /// `RULE-SET` is intentionally absent: its provider dependency is
    /// resolved against the compiled [`crate::RuleProviderSet`] at
    /// chain-compile time (an absent provider yields the `ProviderMissing`
    /// warning instead).
    pub fn requires_resource(&self) -> bool {
        matches!(
            self,
            Self::GeoIp { .. } | Self::GeoSite { .. } | Self::IpAsn { .. }
        )
    }

    /// Collects sub-rule set names referenced by this rule tree.
    pub(crate) fn collect_sub_rule_refs(&self, out: &mut Vec<String>) {
        match self {
            Self::SubRule { rule, set } => {
                out.push(set.clone());
                rule.collect_sub_rule_refs(out);
            }
            Self::And { rules, .. } | Self::Or { rules, .. } => {
                for rule in rules {
                    rule.collect_sub_rule_refs(out);
                }
            }
            Self::Not { rule, .. } => rule.collect_sub_rule_refs(out),
            _ => {}
        }
    }
}

/// Reference-known rule types outside the approved Aeris subset
/// (docs/CONFIGURATION.md section 6). They compile to inert
/// [`Rule::Unsupported`] rules instead of failing activation.
const DEFERRED_REFERENCE_TYPES: &[&str] = &[
    "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
    "SRC-GEOIP",
    "SRC-IP-ASN",
    "SRC-IP-CIDR",
    "IP-SUFFIX",
    "SRC-IP-SUFFIX",
    "SRC-PORT",
    "IN-PORT",
    "DSCP",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX",
    "PROCESS-NAME-WILDCARD",
    "PROCESS-PATH-WILDCARD",
    "UID",
    "IN-TYPE",
    "IN-USER",
    "IN-NAME",
    "REMATCH-NAME",
];

/// Reference splitter parity: split on `,`, trim spaces only (the reference
/// trims `" "` via `trimArr`, not tabs or other whitespace).
fn split_parts(raw: &str) -> Vec<&str> {
    raw.split(',').map(|part| part.trim_matches(' ')).collect()
}

/// Reference `ParseParams` parity: `src` implies no-resolve; unknown
/// parameters are ignored (validation layers reject them separately).
fn parse_params(params: &[&str]) -> (bool, bool) {
    let is_src = params.contains(&"src");
    if is_src {
        (true, true)
    } else {
        (false, params.contains(&"no-resolve"))
    }
}

/// The NETWORK payload grammar (reference `NewNetworkType` parity): the
/// protocol is case-insensitive; anything other than TCP/UDP fails the
/// rule construction (Aeris surfaces the parse error — the reference
/// fails the activation).
fn parse_network(payload: &str) -> Result<Network, ParseError> {
    match payload.to_ascii_uppercase().as_str() {
        "TCP" => Ok(Network::Tcp),
        "UDP" => Ok(Network::Udp),
        _ => Err(ParseError::BadNetwork),
    }
}

/// The maximum range count (reference `newIntRanges` limit: 28).
const MAX_PORT_RANGES: usize = 28;

/// The DST-PORT payload grammar (reference `utils.NewUnsignedRanges[uint16]`
/// parity + defensive strictness): `*` (and the all-empty-element forms)
/// — the wildcard (empty range list); `,` and `/` are interchangeable
/// separators; each element is `port` or `start-end` (ASCII-space
/// trimming; `start > end` swaps — reference `NewRange` parity); empty
/// elements skip. Defensive divergences: values beyond u16 REJECT (the
/// reference truncates through a u64 parse — a reference quirk, never
/// intentional); the reference's `"[ ]"` cut-set trimming reduces to
/// ASCII spaces (bracket characters fail the port parse).
fn parse_port_ranges(payload: &str) -> Result<Vec<(u16, u16)>, ParseError> {
    let trimmed = payload.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(Vec::new());
    }
    let normalized = trimmed.replace(',', "/");
    let elements: Vec<&str> = normalized.split('/').collect();
    if elements.len() > MAX_PORT_RANGES {
        return Err(ParseError::BadPort);
    }
    let mut ranges = Vec::new();
    for element in elements {
        if element.is_empty() {
            // The reference skips empty elements.
            continue;
        }
        let bounds: Vec<&str> = element.split('-').collect();
        if bounds.len() > 2 {
            return Err(ParseError::BadPort);
        }
        let start = parse_port(bounds[0])?;
        let end = match bounds.get(1) {
            Some(end) => parse_port(end)?,
            None => start,
        };
        ranges.push(if start <= end {
            (start, end)
        } else {
            (end, start)
        });
    }
    Ok(ranges)
}

/// One port term: ASCII spaces trimmed; the u16 domain enforced.
fn parse_port(text: &str) -> Result<u16, ParseError> {
    text.trim_matches(' ')
        .parse::<u16>()
        .map_err(|_| ParseError::BadPort)
}

/// Parses one rule line.
///
/// `sub_rule_sets` is only consulted for diagnostics-free existence checks
/// by the engine; parsing itself accepts any target string (target
/// validation is a compile-level concern, see [`crate::RuleChain::compile`]).
pub(crate) fn parse_line(raw: &str) -> Result<Rule, ParseError> {
    let parts = split_parts(raw);
    let type_name = parts
        .first()
        .copied()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if type_name.is_empty() {
        return Err(ParseError::UnknownType);
    }
    if type_name == "MATCH" {
        // MATCH carries no payload; the reference ignores extra parts.
        let target = parts.get(1).copied().unwrap_or_default();
        if target.is_empty() {
            return Err(ParseError::MissingTarget);
        }
        return Ok(Rule::Match {
            target: target.to_owned(),
        });
    }
    if matches!(type_name.as_str(), "NOT" | "OR" | "AND" | "SUB-RULE") {
        // Logic types: payload may contain commas; the target is the last
        // part (reference: `ParseRulePayload` with `needTarget`).
        if parts.len() < 2 {
            return Err(ParseError::MissingTarget);
        }
        let target = parts[parts.len() - 1].to_owned();
        let payload = parts[1..parts.len() - 1].join(",");
        return parse_logic(&type_name, &payload, &target, 0);
    }
    if DEFERRED_REFERENCE_TYPES.contains(&type_name.as_str()) {
        // Shape is irrelevant for inert rules; require a target like the
        // reference format check does.
        let target = parts.last().copied().unwrap_or_default().to_owned();
        if parts.len() < 2 || target.is_empty() {
            return Err(ParseError::MissingTarget);
        }
        return Ok(Rule::Unsupported { type_name, target });
    }
    // Default simple types: `tp,payload,target(,params...)`.
    if parts.len() < 2 {
        return Err(ParseError::MissingPayload);
    }
    let payload = parts[1];
    if payload.is_empty() {
        // Reference: `tp != "MATCH" && payload == ""` -> missing parameters.
        return Err(ParseError::MissingPayload);
    }
    if parts.len() < 3 || parts[2].is_empty() {
        return Err(ParseError::MissingTarget);
    }
    let target = parts[2].to_owned();
    let params = &parts[3..];
    let (is_src, no_resolve) = parse_params(params);
    Ok(match type_name.as_str() {
        "DOMAIN" => Rule::Domain {
            payload: payload.to_lowercase(),
            target,
        },
        "DOMAIN-SUFFIX" => Rule::DomainSuffix {
            payload: payload.to_lowercase(),
            target,
        },
        "DOMAIN-KEYWORD" => Rule::DomainKeyword {
            payload: payload.to_lowercase(),
            target,
        },
        "IP-CIDR" | "IP-CIDR6" => Rule::IpCidr {
            prefix: CidrPrefix::parse(payload)?,
            is_src,
            no_resolve,
            target,
        },
        "GEOIP" => Rule::GeoIp {
            payload: payload.to_owned(),
            is_src,
            no_resolve,
            target,
        },
        // GEOSITE takes no options at the reference baseline (params ignored).
        "GEOSITE" => Rule::GeoSite {
            payload: payload.to_owned(),
            target,
        },
        "IP-ASN" => Rule::IpAsn {
            payload: payload.to_owned(),
            is_src,
            no_resolve,
            target,
        },
        "NETWORK" => Rule::Network {
            network: parse_network(payload)?,
            target,
        },
        "DST-PORT" => Rule::DstPort {
            ranges: parse_port_ranges(payload)?,
            target,
        },
        "PROCESS-NAME" => Rule::ProcessName {
            payload: payload.to_owned(),
            target,
        },
        "PROCESS-PATH" => Rule::ProcessPath {
            payload: payload.to_owned(),
            target,
        },
        "RULE-SET" => Rule::RuleSet {
            payload: payload.to_owned(),
            is_src,
            no_resolve,
            target,
        },
        _ => return Err(ParseError::UnknownType),
    })
}

/// Logic payload parsing with reference parity
/// (`rules/logic/logic.go` `parsePayload`/`format`/`findSubRuleRange`).
fn parse_logic(
    type_name: &str,
    payload: &str,
    target: &str,
    depth: usize,
) -> Result<Rule, ParseError> {
    if depth > MAX_LOGIC_DEPTH {
        return Err(ParseError::LogicDepthExceeded);
    }
    // The reference wraps the SUB-RULE payload in parentheses before
    // parsing (NewSubRule); other logic types parse the payload as is.
    if type_name == "SUB-RULE" {
        let wrapped = format!("({payload})");
        let groups = parse_groups(&wrapped, depth)?;
        if groups.len() != 1 {
            return Err(ParseError::Logic(
                "Sub-Rule rule must contain one rule".to_owned(),
            ));
        }
        return Ok(Rule::SubRule {
            rule: Box::new(groups.into_iter().next().expect("len checked")),
            set: target.to_owned(),
        });
    }
    let groups = parse_groups(payload, depth)?;
    match type_name {
        "NOT" => {
            if groups.len() != 1 {
                // Reference divergences (fail-closed): the single-paren
                // form `NOT,(DOMAIN,x)` yields zero sub-rules in the
                // reference (findSubRuleRange skips the whole-payload
                // range) and panics at match time; a multi-group form
                // `NOT,((A),(B))` silently uses only the first rule
                // there. Aeris rejects both at compile time instead.
                return Err(ParseError::Logic(
                    "not rule must contain one rule".to_owned(),
                ));
            }
            Ok(Rule::Not {
                rule: Box::new(groups.into_iter().next().expect("len checked")),
                target: target.to_owned(),
            })
        }
        // AND/OR accept any group count; zero groups is reachable through
        // the whole-payload skip and keeps reference behaviour (AND matches
        // vacuously, OR never matches). Covered by tests.
        "AND" => Ok(Rule::And {
            rules: groups,
            target: target.to_owned(),
        }),
        _ => Ok(Rule::Or {
            rules: groups,
            target: target.to_owned(),
        }),
    }
}

fn parse_groups(payload: &str, depth: usize) -> Result<Vec<Rule>, ParseError> {
    if !payload.starts_with('(') || !payload.ends_with(')') {
        return Err(ParseError::Logic("payload format error".to_owned()));
    }
    let ranges = paren_ranges(payload)?;
    let selected = top_level_groups(payload.len(), ranges);
    selected
        .iter()
        .map(|&(start, end)| inner_rule(&payload[start + 1..end], depth + 1))
        .collect()
}

/// Paren range collection with reference parity (byte indices; parentheses
/// are ASCII so byte scanning matches the reference rune-index scanning).
fn paren_ranges(payload: &str) -> Result<Vec<(usize, usize)>, ParseError> {
    let mut stack: Vec<usize> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (index, &byte) in payload.as_bytes().iter().enumerate() {
        match byte {
            b'(' => stack.push(index),
            b')' => {
                let start = stack
                    .pop()
                    .ok_or_else(|| ParseError::Logic("missing (".to_owned()))?;
                ranges.push((start, index));
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(ParseError::Logic("format error is missing )".to_owned()));
    }
    ranges.sort_by_key(|&(start, _)| start);
    Ok(ranges)
}

/// Reference `findSubRuleRange` parity: skip the range spanning the whole
/// payload; skip ranges strictly contained in an already selected range.
fn top_level_groups(payload_len: usize, ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    let mut selected: Vec<(usize, usize)> = Vec::new();
    for &(start, end) in &ranges {
        if start == 0 && end == payload_len - 1 {
            continue;
        }
        let contained = selected
            .iter()
            .any(|&(sel_start, sel_end)| sel_start < start && sel_end > end);
        if !contained {
            selected.push((start, end));
        }
    }
    selected
}

/// Parses the contents of one logic group as a rule without target
/// (reference `payloadToRule`; MATCH/SUB-RULE are rejected there).
fn inner_rule(sub_payload: &str, depth: usize) -> Result<Rule, ParseError> {
    let parts = split_parts(sub_payload);
    let type_name = parts
        .first()
        .copied()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if type_name.is_empty() {
        // Reference: empty type inside a logic rule -> format error.
        return Err(ParseError::Logic("format is error".to_owned()));
    }
    if type_name == "MATCH" || type_name == "SUB-RULE" {
        return Err(ParseError::Logic(format!(
            "unsupported rule type [{type_name}] on logic rule"
        )));
    }
    if matches!(type_name.as_str(), "NOT" | "OR" | "AND") {
        // Inner logic rules carry no target of their own (the surrounding
        // logic rule supplies the decision target). A missing payload falls
        // through to the parenthesis check, matching the reference error.
        let payload = parts[1..].join(",");
        return parse_logic(&type_name, &payload, "", depth + 1);
    }
    if DEFERRED_REFERENCE_TYPES.contains(&type_name.as_str()) {
        return Ok(Rule::Unsupported {
            type_name,
            target: String::new(),
        });
    }
    if parts.len() < 2 || parts[1].is_empty() {
        return Err(ParseError::MissingPayload);
    }
    let payload = parts[1];
    let params = &parts[2..];
    let (is_src, no_resolve) = parse_params(params);
    Ok(match type_name.as_str() {
        "DOMAIN" => Rule::Domain {
            payload: payload.to_lowercase(),
            target: String::new(),
        },
        "DOMAIN-SUFFIX" => Rule::DomainSuffix {
            payload: payload.to_lowercase(),
            target: String::new(),
        },
        "DOMAIN-KEYWORD" => Rule::DomainKeyword {
            payload: payload.to_lowercase(),
            target: String::new(),
        },
        "IP-CIDR" | "IP-CIDR6" => Rule::IpCidr {
            prefix: CidrPrefix::parse(payload)?,
            is_src,
            no_resolve,
            target: String::new(),
        },
        "GEOIP" => Rule::GeoIp {
            payload: payload.to_owned(),
            is_src,
            no_resolve,
            target: String::new(),
        },
        "GEOSITE" => Rule::GeoSite {
            payload: payload.to_owned(),
            target: String::new(),
        },
        "IP-ASN" => Rule::IpAsn {
            payload: payload.to_owned(),
            is_src,
            no_resolve,
            target: String::new(),
        },
        "NETWORK" => Rule::Network {
            network: parse_network(payload)?,
            target: String::new(),
        },
        "DST-PORT" => Rule::DstPort {
            ranges: parse_port_ranges(payload)?,
            target: String::new(),
        },
        "PROCESS-NAME" => Rule::ProcessName {
            payload: payload.to_owned(),
            target: String::new(),
        },
        "PROCESS-PATH" => Rule::ProcessPath {
            payload: payload.to_owned(),
            target: String::new(),
        },
        "RULE-SET" => Rule::RuleSet {
            payload: payload.to_owned(),
            is_src,
            no_resolve,
            target: String::new(),
        },
        _ => {
            return Err(ParseError::Logic(format!(
                "unsupported rule type [{type_name}] on logic rule"
            )));
        }
    })
}

/// Parses one classical rule-provider entry (reference
/// `classicalStrategy.payloadToRule`: `ParseRulePayload` with
/// `needTarget=false`, then `ParseRule`).
///
/// Entries carry no target — the `RULE-SET` rule supplies the decision
/// target. `MATCH`, `RULE-SET` and `SUB-RULE` are rejected there; the
/// reference logs and skips such entries, Aeris surfaces the parse error
/// so the provider builder counts skips (warnings never carry profile
/// values).
pub(crate) fn parse_classical_entry(raw: &str) -> Result<Rule, ParseError> {
    let parts = split_parts(raw);
    let type_name = parts
        .first()
        .copied()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if matches!(type_name.as_str(), "MATCH" | "RULE-SET" | "SUB-RULE") {
        return Err(ParseError::Logic(
            "unsupported rule type on classical rule-set".to_owned(),
        ));
    }
    inner_rule(raw, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_types_parse() {
        let rule = parse_line("DOMAIN,Example.ORG,Proxy").unwrap();
        assert_eq!(
            rule,
            Rule::Domain {
                payload: "example.org".into(),
                target: "Proxy".into()
            }
        );
        let rule = parse_line("DOMAIN-SUFFIX, example.org ,Proxy").unwrap();
        assert_eq!(
            rule,
            Rule::DomainSuffix {
                payload: "example.org".into(),
                target: "Proxy".into()
            }
        );
        let rule = parse_line("DOMAIN-KEYWORD,tube,Proxy").unwrap();
        assert_eq!(
            rule,
            Rule::DomainKeyword {
                payload: "tube".into(),
                target: "Proxy".into()
            }
        );
        let rule = parse_line("PROCESS-NAME,app.exe,Direct").unwrap();
        assert_eq!(
            rule,
            Rule::ProcessName {
                payload: "app.exe".into(),
                target: "Direct".into()
            }
        );
        let rule = parse_line(r"PROCESS-PATH,C:\Apps\app.exe,Direct").unwrap();
        assert_eq!(
            rule,
            Rule::ProcessPath {
                payload: r"C:\Apps\app.exe".into(),
                target: "Direct".into()
            }
        );
    }

    #[test]
    fn match_takes_target_and_ignores_extras() {
        // Reference parity: MATCH has no payload; extra parts ignored.
        let rule = parse_line("MATCH,Example").unwrap();
        assert_eq!(
            rule,
            Rule::Match {
                target: "Example".into()
            }
        );
        assert_eq!(parse_line("MATCH,Example,extra").unwrap(), rule);
        assert_eq!(parse_line("MATCH").unwrap_err(), ParseError::MissingTarget);
        assert_eq!(parse_line("MATCH,").unwrap_err(), ParseError::MissingTarget);
    }

    #[test]
    fn missing_parts_rejected() {
        assert_eq!(
            parse_line("DOMAIN").unwrap_err(),
            ParseError::MissingPayload
        );
        assert_eq!(
            parse_line("DOMAIN,").unwrap_err(),
            ParseError::MissingPayload
        );
        assert_eq!(
            parse_line("DOMAIN,,Proxy").unwrap_err(),
            ParseError::MissingPayload
        );
        assert_eq!(
            parse_line("DOMAIN,example.org").unwrap_err(),
            ParseError::MissingTarget
        );
        assert_eq!(
            parse_line("DOMAIN,example.org,").unwrap_err(),
            ParseError::MissingTarget
        );
        assert_eq!(parse_line("").unwrap_err(), ParseError::UnknownType);
        assert_eq!(parse_line(",Proxy").unwrap_err(), ParseError::UnknownType);
    }

    #[test]
    fn unknown_type_fails_known_unapproved_type_is_inert() {
        assert_eq!(
            parse_line("FOO,BAR,BAZ").unwrap_err(),
            ParseError::UnknownType
        );
        let rule = parse_line("DOMAIN-REGEX,^abc$,Proxy").unwrap();
        assert_eq!(
            rule,
            Rule::Unsupported {
                type_name: "DOMAIN-REGEX".into(),
                target: "Proxy".into()
            }
        );
        assert!(!rule.requires_resource());
    }

    #[test]
    fn ip_options_parity() {
        let rule = parse_line("IP-CIDR,192.168.0.0/16,Proxy,src").unwrap();
        match rule {
            Rule::IpCidr {
                is_src, no_resolve, ..
            } => {
                // Reference: src implies no-resolve.
                assert!(is_src && no_resolve);
            }
            other => panic!("{other:?}"),
        }
        let rule = parse_line("IP-CIDR6,2001:db8::/32,Proxy,no-resolve").unwrap();
        match rule {
            Rule::IpCidr {
                prefix,
                is_src,
                no_resolve,
                ..
            } => {
                assert!(!is_src && no_resolve);
                assert!(prefix.addr().is_ipv6() && prefix.bits() == 32);
            }
            other => panic!("{other:?}"),
        }
        // Unknown params are ignored by the reference parser.
        let rule = parse_line("IP-CIDR,10.0.0.0/8,Proxy,weird").unwrap();
        match rule {
            Rule::IpCidr {
                is_src, no_resolve, ..
            } => assert!(!is_src && !no_resolve),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cidr_parsing_strictness() {
        assert!(CidrPrefix::parse("192.168.0.0/16").is_ok());
        assert!(CidrPrefix::parse("0.0.0.0/0").is_ok());
        assert!(CidrPrefix::parse("::/0").is_ok());
        assert_eq!(
            CidrPrefix::parse("192.168.0.0").unwrap_err(),
            ParseError::BadCidr
        );
        assert_eq!(
            CidrPrefix::parse("192.168.0.0/33").unwrap_err(),
            ParseError::BadCidr
        );
        assert_eq!(
            CidrPrefix::parse("::1/129").unwrap_err(),
            ParseError::BadCidr
        );
        assert_eq!(
            CidrPrefix::parse("192.168.0.0/+16").unwrap_err(),
            ParseError::BadCidr
        );
        assert_eq!(
            CidrPrefix::parse("192.168.0.0/016").unwrap_err(),
            ParseError::BadCidr
        );
        assert_eq!(
            CidrPrefix::parse("192.168.0.0/").unwrap_err(),
            ParseError::BadCidr
        );
        assert_eq!(
            CidrPrefix::parse("not-an-ip/16").unwrap_err(),
            ParseError::BadCidr
        );
    }

    #[test]
    fn cidr_contains_semantics() {
        let prefix = CidrPrefix::parse("192.168.1.0/24").unwrap();
        assert!(prefix.contains("192.168.1.42".parse().unwrap()));
        assert!(prefix.contains("192.168.1.0".parse().unwrap()));
        assert!(!prefix.contains("192.168.2.42".parse().unwrap()));
        // Family mismatch never matches.
        assert!(!prefix.contains("2001:db8::1".parse().unwrap()));
        let any_v4 = CidrPrefix::parse("0.0.0.0/0").unwrap();
        assert!(any_v4.contains("8.8.8.8".parse().unwrap()));
        assert!(!any_v4.contains("2001:db8::1".parse().unwrap()));
        let host = CidrPrefix::parse("10.0.0.1/32").unwrap();
        assert!(host.contains("10.0.0.1".parse().unwrap()));
        assert!(!host.contains("10.0.0.2".parse().unwrap()));
        let any_v6 = CidrPrefix::parse("::/0").unwrap();
        assert!(any_v6.contains("2001:db8::1".parse().unwrap()));
        assert!(!any_v6.contains("8.8.8.8".parse().unwrap()));
        let host6 = CidrPrefix::parse("2001:db8::1/128").unwrap();
        assert!(host6.contains("2001:db8::1".parse().unwrap()));
        assert!(!host6.contains("2001:db8::2".parse().unwrap()));
    }

    #[test]
    fn logic_flat_groups() {
        // Reference test oracle (logic_test.go TestOR): flat groups.
        let rule = parse_line("OR,((DOMAIN,baidu.com),(NETWORK,TCP)),Proxy").unwrap();
        match rule {
            Rule::Or { rules, target } => {
                assert_eq!(rules.len(), 2);
                assert_eq!(target, "Proxy");
                // NETWORK approved (срез 12-25, D2) -> typed inside logic.
                assert!(matches!(rules[0], Rule::Domain { .. }));
                assert!(matches!(
                    rules[1],
                    Rule::Network {
                        network: Network::Tcp,
                        ..
                    }
                ));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn logic_nested_parity_with_reference_tests() {
        // Oracle: NewAND("((AND,(DOMAIN,baidu.com),(NETWORK,TCP)),(NETWORK,TCP))")
        // parses (nested group re-parsed recursively).
        let rule =
            parse_line("AND,((AND,(DOMAIN,a.com),(NETWORK,TCP)),(NETWORK,TCP)),Proxy").unwrap();
        match rule {
            Rule::And { rules, .. } => {
                assert_eq!(rules.len(), 2);
                assert!(matches!(rules[0], Rule::And { .. }));
                // NETWORK approved (срез 12-25, D2) -> typed inside logic.
                assert!(matches!(
                    rules[1],
                    Rule::Network {
                        network: Network::Tcp,
                        ..
                    }
                ));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn logic_oracle_error_cases() {
        // Oracle: TestNOT — NOT requires exactly one top-level group; the
        // single-paren form spans the whole payload and is skipped, giving
        // zero groups (reference error).
        assert!(parse_line("NOT,((DST-PORT,6000-6500)),Proxy").is_ok());
        assert!(parse_line("NOT,(DST-PORT,5600-6666),Proxy").is_err());
        assert!(parse_line("NOT,DST-PORT,5600-6666,Proxy").is_err());
        assert!(parse_line("NOT,((DST-PORT,1),(DOMAIN,b.com)),Proxy").is_err());
        assert!(parse_line("NOT,(()),Proxy").is_err());
        // Oracle: TestAND — unbalanced payload errors.
        assert!(parse_line("AND,(DOMAIN,a.com),(NETWORK,TCP)),Proxy").is_err());
    }

    #[test]
    fn logic_zero_group_parity() {
        // Whole payload is one group -> skipped -> zero groups.
        // AND matches vacuously, OR never matches (reference behaviour).
        let and = parse_line("AND,(DOMAIN,a.com),Proxy").unwrap();
        assert!(matches!(and, Rule::And { rules, .. } if rules.is_empty()));
        let or = parse_line("OR,(DOMAIN,a.com),Proxy").unwrap();
        assert!(matches!(or, Rule::Or { rules, .. } if rules.is_empty()));
    }

    #[test]
    fn logic_rejects_match_and_subrule_inside() {
        assert!(parse_line("OR,((MATCH,Proxy)),Proxy").is_err());
        assert!(parse_line("AND,((SUB-RULE,x,s)),Proxy").is_err());
    }

    #[test]
    fn sub_rule_wrapping_parity() {
        // Reference docs example shape: SUB-RULE wraps its payload in extra
        // parentheses before parsing, so a single group is required.
        let rule = parse_line("SUB-RULE,(OR,((NETWORK,TCP),(NETWORK,UDP))),set1").unwrap();
        match rule {
            Rule::SubRule { rule, set } => {
                assert_eq!(set, "set1");
                assert!(matches!(*rule, Rule::Or { .. }));
            }
            other => panic!("{other:?}"),
        }
        // Two groups -> error.
        assert!(parse_line("SUB-RULE,((DOMAIN,a.com),(DOMAIN,b.com)),set1").is_err());
    }

    #[test]
    fn logic_depth_cap() {
        // Deeply nested AND groups must fail instead of exhausting the
        // stack (defensive divergence from the uncapped reference).
        let mut payload = "(DOMAIN,a.com)".to_owned();
        for _ in 0..(MAX_LOGIC_DEPTH + 8) {
            payload = format!("((AND,{payload}))");
        }
        let line = format!("AND,{payload},Proxy");
        assert_eq!(
            parse_line(&line).unwrap_err(),
            ParseError::LogicDepthExceeded
        );
        // Moderate nesting still parses.
        let line = "AND,((AND,(DOMAIN,a.com)),(DOMAIN,b.com)),Proxy".to_owned();
        assert!(parse_line(&line).is_ok());
    }

    #[test]
    fn type_name_uppercase_parity() {
        let rule = parse_line("domain,example.org,Proxy").unwrap();
        assert!(matches!(rule, Rule::Domain { .. }));
    }

    #[test]
    fn deferred_types_parse_with_options() {
        let rule = parse_line("GEOIP,RU,Proxy,no-resolve").unwrap();
        assert!(rule.requires_resource());
        match rule {
            Rule::GeoIp {
                ref payload,
                no_resolve,
                ..
            } => {
                assert_eq!(payload, "RU");
                assert!(no_resolve);
            }
            other => panic!("{other:?}"),
        }
        let rule = parse_line("IP-ASN,151692,Proxy").unwrap();
        assert!(rule.requires_resource());
        // Slice A: RULE-SET is active — it resolves through the compiled
        // provider set, not through a pending geodata resource. An absent
        // provider yields the ProviderMissing warning instead.
        let rule = parse_line("RULE-SET,myset,Proxy").unwrap();
        assert!(!rule.requires_resource());
        let rule = parse_line("GEOSITE,category-canonical,Proxy").unwrap();
        assert!(rule.requires_resource());
    }

    // -- (срез 12-25, D2) NETWORK / DST-PORT: approved typed rules -------

    #[test]
    fn network_and_dst_port_parse_typed() {
        // NETWORK: case-insensitive protocol (reference NewNetworkType).
        assert_eq!(
            parse_line("NETWORK,tcp,Proxy").unwrap(),
            Rule::Network {
                network: Network::Tcp,
                target: "Proxy".into()
            }
        );
        assert_eq!(
            parse_line("NETWORK,UDP,Proxy").unwrap(),
            Rule::Network {
                network: Network::Udp,
                target: "Proxy".into()
            }
        );
        // Anything else fails the rule construction (reference parity).
        assert_eq!(
            parse_line("NETWORK,icmp,Proxy").unwrap_err(),
            ParseError::BadNetwork
        );
        // DST-PORT: single port / range / swapped range / wildcard.
        assert_eq!(
            parse_line("DST-PORT,443,Proxy").unwrap(),
            Rule::DstPort {
                ranges: vec![(443, 443)],
                target: "Proxy".into()
            }
        );
        assert_eq!(
            parse_line("DST-PORT,19200-19500,Proxy").unwrap(),
            Rule::DstPort {
                ranges: vec![(19200, 19500)],
                target: "Proxy".into()
            }
        );
        // start > end swaps (reference NewRange parity).
        assert_eq!(
            parse_line("DST-PORT,9000-8000,Proxy").unwrap(),
            Rule::DstPort {
                ranges: vec![(8000, 9000)],
                target: "Proxy".into()
            }
        );
        // Wildcard: "*" — matches any PRESENT port.
        assert_eq!(
            parse_line("DST-PORT,*,Proxy").unwrap(),
            Rule::DstPort {
                ranges: vec![],
                target: "Proxy".into()
            }
        );
        // Mixed list: interchangeable separators + ASCII-space trimming.
        assert_eq!(
            parse_line("DST-PORT,80/90 - 100,Proxy").unwrap(),
            Rule::DstPort {
                ranges: vec![(80, 80), (90, 100)],
                target: "Proxy".into()
            }
        );
        // type_name parity for diagnostics.
        assert_eq!(
            parse_line("NETWORK,tcp,Proxy").unwrap().type_name(),
            "NETWORK"
        );
        assert_eq!(
            parse_line("DST-PORT,443,Proxy").unwrap().type_name(),
            "DST-PORT"
        );
    }

    #[test]
    fn dst_port_grammar_rejections() {
        // Defensive strictness: values beyond u16 REJECT (the reference
        // truncates through a u64 parse — a reference quirk).
        assert_eq!(
            parse_line("DST-PORT,70000,Proxy").unwrap_err(),
            ParseError::BadPort
        );
        assert_eq!(
            parse_line("DST-PORT,80-90-100,Proxy").unwrap_err(),
            ParseError::BadPort
        );
        assert_eq!(
            parse_line("DST-PORT,80-abc,Proxy").unwrap_err(),
            ParseError::BadPort
        );
        // The reference 28-range limit (elements counted before the
        // empty-element skip — parity).
        let too_many = (1..=29)
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join("/");
        assert_eq!(
            parse_line(&format!("DST-PORT,{too_many},Proxy")).unwrap_err(),
            ParseError::BadPort
        );
        let limit = (1..=28)
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join("/");
        assert!(parse_line(&format!("DST-PORT,{limit},Proxy")).is_ok());
    }

    #[test]
    fn network_and_dst_port_inside_logic() {
        // The owner-profile shapes (срез 12-25, D2): AND((NETWORK,udp),
        // (DST-PORT,19200-19500)) — typed members inside logic.
        let rule = parse_line("AND,((NETWORK,udp),(DST-PORT,19200-19500)),Proxy").unwrap();
        match rule {
            Rule::And { rules, target } => {
                assert_eq!(target, "Proxy");
                assert_eq!(rules.len(), 2);
                assert!(matches!(
                    rules[0],
                    Rule::Network {
                        network: Network::Udp,
                        ..
                    }
                ));
                match &rules[1] {
                    Rule::DstPort { ranges, .. } => {
                        assert_eq!(ranges, &vec![(19200u16, 19500u16)]);
                    }
                    other => panic!("{other:?}"),
                }
            }
            other => panic!("{other:?}"),
        }
        // A bad member fails the whole logic rule (reference parity).
        assert_eq!(
            parse_line("AND,((NETWORK,icmp)),Proxy").unwrap_err(),
            ParseError::BadNetwork
        );
    }
}
