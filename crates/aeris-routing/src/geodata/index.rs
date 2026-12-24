//! Geodata lookup indexes and the injected resource bundle
//! (stage 8, sub-item 3, slice B).
//!
//! Clean-room indexes over the decoded `.dat` lists (reference Mihomo
//! v1.19.35 `af0c8cd6`: `component/geodata` loaders + `router` matchers +
//! `rules/common` geo rules; no code copied, D-26/D-40). Verified against
//! the owner corpus and a Go oracle over the reference stack.
//!
//! # Resource bundle
//!
//! [`GeoData`] is what the integration layer injects into
//! [`crate::RuleChain::compile_with_geo`]:
//!
//! - `asn_db` — the ASN MaxMind database (`IP-ASN` rules);
//! - `geoip_mmdb` — the geoip MaxMind database (`GEOIP` mmdb mode);
//! - `geoip` — the compiled `GeoIP.dat` country index (`GEOIP` geodata
//!   mode);
//! - `geosite` — the compiled `GeoSite.dat` list index (`GEOSITE`).
//!
//! Mode determination (D-38, documented divergence from the reference's
//! global `geodata-mode` flag): a `GEOIP` rule runs in **geodata mode**
//! when the `.dat` index is injected, otherwise in **mmdb mode** when the
//! geoip mmdb is injected, otherwise it stays inert. The integration layer
//! decides which vehicle a profile uses and injects exactly that resource.
//!
//! # GEOIP geodata index
//!
//! Reference parity (`LoadGeoIPMatcher` + `NewGeoIPMatcher` +
//! `IpCidrSet`): each country's CIDRs become masked prefix ranges
//! (`netipx.RangeOfPrefix` semantics), merged per address family into
//! sorted disjoint ranges queried by binary search. Families stay
//! separate: a 16-byte CIDR address (including IPv4-mapped) belongs to the
//! v6 family (reference `netip.AddrFromSlice` → `BitLen` ordering keeps
//! the families from ever interleaving). `lan` is a pseudo-country handled
//! by the rule matcher and needs no resource.
//!
//! Divergence (documented): Aeris builds every country's ranges eagerly
//! at resource-load time; the reference builds lazily per referenced
//! country. A malformed unreferenced entry therefore fails the Aeris load
//! (fail-closed) where the reference would tolerate it.
//!
//! # GEOSITE index
//!
//! Reference parity (`LoadGeoSiteMatcher` + `NewSuccinctMatcherGroup`):
//! list names are matched case-insensitively (the reference uses
//! `strings.EqualFold`; Aeris keys both sides by Unicode-lowercased name —
//! identical for the ASCII names the data carries). The payload grammar
//! (`!`-negation, `@attr` filter) is parsed by the shared
//! [`parse_geo_site_payload`], used both for compile-time validation and
//! for match-time lookup. Per list the succinct group holds:
//!
//! - `Domain` values inserted as `+.value` and `Full` values as-is into a
//!   [`DomainSet`] (reference `trie.DomainSet` semantics, slice A);
//! - `Plain` (substring) and `Regex` entries kept as linear matchers in
//!   data order (reference `otherMatchers`);
//! - `ApplyDomain`: set first, then the linear scan (short-circuit).
//!
//! The `@attr` filter keeps domains whose attribute keys match *all*
//! filters (reference `BooleanMatcher`: key presence, case-insensitive);
//! an empty filter result is a warning-level condition in the reference,
//! never an error — parity: Aeris builds an empty group instead of
//! failing.
//!
//! Matchers are built lazily per distinct matcher key (reference
//! `singleflight` cache parity) and cached inside the index set; list
//! data validation (domain patterns, regexes) happens at matcher build
//! time, so an invalid *unreferenced* list stays tolerated (reference
//! parity) while a rule referencing it fails compilation.
//!
//! # Divergations summary
//!
//! - case-insensitive list/country matching uses Unicode lowercase on both
//!   sides instead of Go `EqualFold` simple folding (identical for the
//!   ASCII identifiers the data carries);
//! - `TrimSpace` uses Rust `str::trim` (Unicode `White_Space`) instead of
//!   Go `unicode.IsSpace` (the sets differ only for U+0085/U+2007-class
//!   corners absent from rule payloads);
//! - matcher-cache mutex poisoning is recovered instead of propagating
//!   (the build cannot panic; defensive parity).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use crate::geodata::proto::{
    GeoIpCidr, GeoIpEntry, GeoSiteDomain, GeoSiteDomainKind, GeoSiteEntry, decode_geoip_list,
    decode_geosite_list,
};
use crate::geodata::regex::Regex;
use crate::provider::DomainSet;
use crate::rule::Rule;

/// Why a GEOSITE payload grammar was rejected. Carries no profile value;
/// positions are fixed variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GeoSitePayloadError {
    /// The payload was empty (unreachable through parsing; defensive).
    Empty,
    /// A leading `!` with nothing after it.
    DanglingNegation,
    /// The list name (before `@`, trimmed) was empty.
    EmptyListName,
}

/// A parsed GEOSITE payload (reference `LoadGeoSiteMatcher` grammar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeoSiteGrammar {
    /// Leading `!` inverts the match (reference `notDomainMatcher`).
    pub(crate) not: bool,
    /// Lowercased, trimmed list name (the cache/map key side).
    pub(crate) list_name: String,
    /// Lowercased, trimmed, non-empty attribute filters (AND semantics).
    pub(crate) attrs: Vec<String>,
    /// Reference `matcherName`: the list name plus the joined attribute
    /// filter — the matcher cache key (negation is not part of it: `!a`
    /// and `a` share the cached group).
    pub(crate) matcher_key: String,
}

/// Reference `LoadGeoSiteMatcher` payload grammar parity.
///
/// Step order mirrors the reference: empty check, `!` strip (dangling →
/// error), Unicode-lowercase the whole payload, split on `@`, trim the
/// list name, per-attribute trim (empty attributes are skipped), empty
/// list name → error. The input is expected pre-lowercased by the caller
/// only insofar as the reference lowercases after stripping `!` — this
/// function reproduces that order itself.
pub(crate) fn parse_geo_site_payload(payload: &str) -> Result<GeoSiteGrammar, GeoSitePayloadError> {
    if payload.is_empty() {
        return Err(GeoSitePayloadError::Empty);
    }
    let mut not = false;
    let mut rest = payload;
    if let Some(stripped) = rest.strip_prefix('!') {
        not = true;
        rest = stripped;
        if rest.is_empty() {
            return Err(GeoSitePayloadError::DanglingNegation);
        }
    }
    // The reference lowercases the whole payload after stripping `!`.
    let lowered = rest.to_lowercase();
    let mut parts = lowered.split('@');
    // `split` always yields at least one item.
    let list_name = parts.next().unwrap_or_default().trim();
    let attrs: Vec<String> = parts
        .map(str::trim)
        .filter(|attr| !attr.is_empty())
        .map(str::to_owned)
        .collect();
    if list_name.is_empty() {
        return Err(GeoSitePayloadError::EmptyListName);
    }
    let matcher_key = if attrs.is_empty() {
        list_name.to_owned()
    } else {
        format!("{list_name}@{}", attrs.join(","))
    };
    Ok(GeoSiteGrammar {
        not,
        list_name: list_name.to_owned(),
        attrs,
        matcher_key,
    })
}

/// Reference `GEOIP.isLan` parity over the five `netip` predicates.
///
/// Every predicate except `IsUnspecified` unmaps IPv4-mapped IPv6 first;
/// `IsUnspecified` compares family-tagged values, so `::ffff:0:0` is *not*
/// unspecified (the reference quirk reproduced exactly). Invalid addresses
/// never reach here (the rule matcher rejects them first).
pub(crate) fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            private_v4(&octets)
                || v4.is_unspecified()
                || v4.is_loopback()
                || multicast_v4(&octets)
                || link_local_v4(&octets)
        }
        IpAddr::V6(v6) => {
            // IsUnspecified parity: no unmap — only the exact `::` matches.
            if v6.is_unspecified() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                let octets = mapped.octets();
                return private_v4(&octets)
                    || mapped.is_loopback()
                    || multicast_v4(&octets)
                    || link_local_v4(&octets);
            }
            let octets = v6.octets();
            // fc00::/7 unique local (netip IsPrivate).
            octets[0] & 0xfe == 0xfc
                // ::1 loopback (netip IsLoopback).
                || v6.is_loopback()
                // ff00::/8 multicast (netip IsMulticast).
                || octets[0] == 0xff
                // fe80::/10 link-local unicast (netip IsLinkLocalUnicast).
                || (u16::from(octets[0]) << 8 | u16::from(octets[1])) & 0xffc0 == 0xfe80
        }
    }
}

/// netip `IsPrivate` IPv4 branch: 10/8, 172.16/12, 192.168/16.
fn private_v4(octets: &[u8]) -> bool {
    octets[0] == 10
        || (octets[0] == 172 && octets[1] & 0xf0 == 16)
        || (octets[0] == 192 && octets[1] == 168)
}

/// netip `IsMulticast` IPv4 branch: first octet 224-239.
fn multicast_v4(octets: &[u8]) -> bool {
    octets[0] & 0xf0 == 0xe0
}

/// netip `IsLinkLocalUnicast` IPv4 branch: 169.254/16.
fn link_local_v4(octets: &[u8]) -> bool {
    octets[0] == 169 && octets[1] == 254
}

// ---------------------------------------------------------------------------
// GEOIP geodata index
// ---------------------------------------------------------------------------

/// Sorts by start and merges overlapping/adjacent inclusive ranges in
/// place (the reference merge keeps the union; adjacency merging only
/// shrinks the vector).
///
/// `Vec::dedup_by` passes each adjacent pair in *reversed vector order*:
/// the first argument `x` is the later element, the second argument `p`
/// the earlier one, and returning `true` removes `x` (std docs — verified
/// identical contract on the MSRV 1.89 and the current toolchain). The
/// merge therefore updates `p` and drops `x`, the pattern the std docs
/// demonstrate. Saturation matters: a range ending at the family maximum
/// absorbs everything after it, keeping the union contiguous.
macro_rules! merge_sorted_ranges {
    ($ranges:expr) => {
        $ranges.sort_by_key(|&(start, _)| start);
        $ranges.dedup_by(|x, p| {
            if x.0 <= p.1.saturating_add(1) {
                p.1 = p.1.max(x.1);
                true
            } else {
                false
            }
        });
    };
}

/// One country's merged CIDR ranges, split per address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeoIpIndex {
    /// Sorted, disjoint, inclusive `(start, end)` v4 ranges.
    v4: Vec<(u32, u32)>,
    /// Sorted, disjoint, inclusive `(start, end)` v6 ranges.
    v6: Vec<(u128, u128)>,
    /// Raw CIDR record count (reference `IPMatcher.Count()` diagnostics).
    records: usize,
}

impl GeoIpIndex {
    /// Builds the merged range sets from one entry's CIDRs (reference
    /// `NewGeoIPMatcher` + `IpCidrSet.Merge` parity: masked prefix ranges,
    /// sorted, overlapping/adjacent ranges merged — the union is what the
    /// binary-search query observes).
    fn from_cidrs(cidrs: &[GeoIpCidr]) -> Self {
        let mut v4: Vec<(u32, u32)> = Vec::with_capacity(cidrs.len());
        let mut v6: Vec<(u128, u128)> = Vec::with_capacity(cidrs.len());
        for cidr in cidrs {
            match cidr.addr {
                IpAddr::V4(addr) => {
                    let host = u32::from(addr);
                    let mask = mask_u32(cidr.prefix);
                    v4.push((host & mask, host & mask | !mask));
                }
                IpAddr::V6(addr) => {
                    let host = u128::from(addr);
                    let mask = mask_u128(cidr.prefix);
                    v6.push((host & mask, host & mask | !mask));
                }
            }
        }
        merge_sorted_ranges!(v4);
        merge_sorted_ranges!(v6);
        Self {
            v4,
            v6,
            records: cidrs.len(),
        }
    }

    /// Reference `geoIPMatcher.Match` parity for one address (family
    /// dispatch: v4 queries only the v4 set, v6 — including IPv4-mapped —
    /// only the v6 set).
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => ranges_contain_u32(&self.v4, u32::from(addr)),
            IpAddr::V6(addr) => ranges_contain_u128(&self.v6, u128::from(addr)),
        }
    }
}

/// Leading-one mask for a prefix length (bits == 0 yields the empty mask;
/// the shift count never reaches the width).
fn mask_u32(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    }
}

fn mask_u128(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    }
}

fn ranges_contain_u32(ranges: &[(u32, u32)], ip: u32) -> bool {
    let index = ranges.partition_point(|&(start, _)| start <= ip);
    index > 0 && ranges[index - 1].1 >= ip
}

fn ranges_contain_u128(ranges: &[(u128, u128)], ip: u128) -> bool {
    let index = ranges.partition_point(|&(start, _)| start <= ip);
    index > 0 && ranges[index - 1].1 >= ip
}

/// The compiled `GeoIP.dat`: country code (lowercased) → merged ranges.
///
/// Duplicate country codes keep the *first* entry in data order (reference
/// `Decode`/cache fallback: the first `EqualFold` match wins).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoIpIndexSet {
    by_country: BTreeMap<String, GeoIpIndex>,
}

impl GeoIpIndexSet {
    /// Decodes and indexes the whole `GeoIP.dat` payload.
    pub fn from_list_bytes(bytes: &[u8]) -> Result<Self, crate::geodata::GeodataError> {
        Ok(Self::from_entries(decode_geoip_list(bytes)?))
    }

    /// Indexes already-decoded entries.
    pub fn from_entries(entries: Vec<GeoIpEntry>) -> Self {
        let mut by_country = BTreeMap::new();
        for entry in entries {
            let key = entry.country_code.to_lowercase();
            if by_country.contains_key(&key) {
                // First entry wins (EqualFold parity).
                continue;
            }
            by_country.insert(key, GeoIpIndex::from_cidrs(&entry.cidrs));
        }
        Self { by_country }
    }

    /// The index for a lowercased country key (`!` already stripped).
    pub(crate) fn get(&self, country: &str) -> Option<&GeoIpIndex> {
        self.by_country.get(country)
    }

    /// Number of indexed countries (diagnostics/verification).
    pub fn country_count(&self) -> usize {
        self.by_country.len()
    }
}

// ---------------------------------------------------------------------------
// GEOSITE index
// ---------------------------------------------------------------------------

/// Why a succinct matcher group could not be built from list data.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum GeoSiteBuildError {
    /// A `Domain`/`Full` value failed `DomainSet` pattern validation.
    DomainPattern(crate::provider::DomainPatternError),
    /// A `Regex` value failed compilation (reference
    /// `matcherTypeMap[Domain_Regex].New` parity).
    Regex(crate::geodata::regex::RegexError),
}

/// One linear (non-set) matcher of a succinct group (reference
/// `otherMatchers` entries: `Plain` substring, `Regex` pattern).
#[derive(Debug, Clone)]
enum GeoSiteOther {
    Substring(String),
    Regex(Regex),
}

impl GeoSiteOther {
    /// Reference `strmatcher` parity for an already-lowercased query:
    /// substring match with the value as written (case matters — the data
    /// carries lowercase values); regex leftmost unanchored,
    /// case-sensitive.
    fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Substring(needle) => domain.contains(needle.as_str()),
            Self::Regex(regex) => regex.is_match(domain),
        }
    }
}

/// A compiled succinct group (reference `succinctDomainMatcher`). The
/// `!`-negation wrapper lives *outside* the cache (reference parity: `!a`
/// and `a` share the cached group — the cache key excludes negation — and
/// the caller applies the inversion per match).
#[derive(Debug, Clone)]
pub(crate) struct GeoSiteMatcher {
    set: DomainSet,
    others: Vec<GeoSiteOther>,
}

impl GeoSiteMatcher {
    /// Reference `ApplyDomain` parity for an already-lowercased query:
    /// set first, then the linear scan (short-circuit).
    pub(crate) fn apply(&self, domain: &str) -> bool {
        self.set.has(domain) || self.others.iter().any(|other| other.matches(domain))
    }
}

/// Builds one succinct group from the (already attribute-filtered) domain
/// list. Data order is preserved for the linear matchers (reference
/// parity: `otherMatchers` are scanned in data order).
fn build_geo_site_matcher(
    domains: &[GeoSiteDomain],
    grammar: &GeoSiteGrammar,
) -> Result<GeoSiteMatcher, GeoSiteBuildError> {
    let filtered: Vec<&GeoSiteDomain> = if grammar.attrs.is_empty() {
        domains.iter().collect()
    } else {
        domains
            .iter()
            .filter(|domain| {
                grammar
                    .attrs
                    .iter()
                    .all(|attr| domain_attrs_match(&domain.attrs, attr))
            })
            .collect()
    };
    let mut set = DomainSet::default();
    let mut others = Vec::new();
    for domain in filtered {
        match domain.kind {
            GeoSiteDomainKind::Plain => {
                others.push(GeoSiteOther::Substring(domain.value.clone()));
            }
            GeoSiteDomainKind::Regex => {
                others.push(GeoSiteOther::Regex(
                    Regex::new(&domain.value).map_err(GeoSiteBuildError::Regex)?,
                ));
            }
            GeoSiteDomainKind::Domain => {
                // Reference: `builder.Insert("+." + d.Value)`.
                set.insert(&format!("+.{}", domain.value))
                    .map_err(GeoSiteBuildError::DomainPattern)?;
            }
            GeoSiteDomainKind::Full => {
                set.insert(&domain.value)
                    .map_err(GeoSiteBuildError::DomainPattern)?;
            }
        }
    }
    Ok(GeoSiteMatcher { set, others })
}

/// Reference `BooleanMatcher` parity: any attribute key equals the filter
/// (case-insensitive). The typed attribute value is never consulted.
fn domain_attrs_match(keys: &[String], attr: &str) -> bool {
    keys.iter().any(|key| key.to_lowercase() == attr)
}

/// The compiled `GeoSite.dat`: list name (lowercased) → domain records,
/// plus the lazy per-key matcher cache (reference `singleflight` parity).
/// Shared behind an [`Arc`] inside [`GeoData`] (the cache mutex is not
/// cloneable; clones would fork the cache).
#[derive(Debug, Default)]
pub struct GeoSiteIndexSet {
    /// Key: lowercased list name; duplicate names keep the first entry
    /// (EqualFold parity).
    by_list: BTreeMap<String, Vec<GeoSiteDomain>>,
    /// Cache keyed by the reference `matcherName` (negation excluded).
    matchers: Mutex<BTreeMap<String, Arc<GeoSiteMatcher>>>,
}

impl GeoSiteIndexSet {
    /// Decodes and indexes the whole `GeoSite.dat` payload. Domain data
    /// is *not* validated here (reference parity: validation happens when
    /// a list is first referenced, via matcher build).
    pub fn from_list_bytes(bytes: &[u8]) -> Result<Self, crate::geodata::GeodataError> {
        Ok(Self::from_entries(decode_geosite_list(bytes)?))
    }

    /// Indexes already-decoded entries.
    pub fn from_entries(entries: Vec<GeoSiteEntry>) -> Self {
        let mut by_list = BTreeMap::new();
        for entry in entries {
            let key = entry.list_name.to_lowercase();
            if by_list.contains_key(&key) {
                // First entry wins (EqualFold parity).
                continue;
            }
            by_list.insert(key, entry.domains);
        }
        Self {
            by_list,
            matchers: Mutex::new(BTreeMap::new()),
        }
    }

    /// The domain records of a lowercased list name.
    pub(crate) fn list(&self, list_name: &str) -> Option<&[GeoSiteDomain]> {
        self.by_list.get(list_name).map(Vec::as_slice)
    }

    /// Number of indexed lists (diagnostics/verification).
    pub fn list_count(&self) -> usize {
        self.by_list.len()
    }

    /// Get-or-build the matcher for one grammar (reference singleflight
    /// cache parity). Build failure (invalid list data) yields `None`;
    /// compilation rejects the referencing rule before match time ever
    /// reaches this path, so `None` is a defensive fail-closed only.
    pub(crate) fn matcher(&self, grammar: &GeoSiteGrammar) -> Option<Arc<GeoSiteMatcher>> {
        {
            let cache = self.matchers.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(matcher) = cache.get(&grammar.matcher_key) {
                return Some(matcher.clone());
            }
        }
        let domains = self.by_list.get(&grammar.list_name)?;
        let built = Arc::new(build_geo_site_matcher(domains, grammar).ok()?);
        let mut cache = self.matchers.lock().unwrap_or_else(PoisonError::into_inner);
        cache
            .entry(grammar.matcher_key.clone())
            .or_insert_with(|| Arc::clone(&built));
        Some(built)
    }
}

// ---------------------------------------------------------------------------
// Resource bundle
// ---------------------------------------------------------------------------

/// The geodata resource bundle injected into chain compilation
/// (integration layer → engine; see the module docs).
#[derive(Debug, Clone, Default)]
pub struct GeoData {
    asn_db: Option<Arc<crate::geodata::mmdb::Mmdb>>,
    geoip_mmdb: Option<Arc<crate::geodata::mmdb::Mmdb>>,
    geoip: Option<Arc<GeoIpIndexSet>>,
    geosite: Option<Arc<GeoSiteIndexSet>>,
}

impl GeoData {
    /// Empty bundle: geo rules stay inert (compile warns `RequiresResource`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects the ASN MaxMind database (`IP-ASN` rules).
    pub fn with_asn_db(mut self, db: crate::geodata::mmdb::Mmdb) -> Self {
        self.asn_db = Some(Arc::new(db));
        self
    }

    /// Injects the geoip MaxMind database (`GEOIP` mmdb mode).
    pub fn with_geoip_mmdb(mut self, db: crate::geodata::mmdb::Mmdb) -> Self {
        self.geoip_mmdb = Some(Arc::new(db));
        self
    }

    /// Injects the compiled `GeoIP.dat` index (`GEOIP` geodata mode).
    pub fn with_geoip(mut self, index: GeoIpIndexSet) -> Self {
        self.geoip = Some(Arc::new(index));
        self
    }

    /// Injects the compiled `GeoSite.dat` index (`GEOSITE` rules).
    pub fn with_geosite(mut self, index: GeoSiteIndexSet) -> Self {
        self.geosite = Some(Arc::new(index));
        self
    }

    /// Whether one rule's resource class is present (warning gating: a
    /// rule whose class is absent stays inert and warns; a present class
    /// with a missing reference fails compilation instead).
    pub(crate) fn satisfies(&self, rule: &Rule) -> bool {
        match rule {
            Rule::GeoIp { payload, .. } => {
                self.geoip.is_some() || self.geoip_mmdb.is_some() || payload.to_lowercase() == "lan"
            }
            Rule::GeoSite { .. } => self.geosite.is_some(),
            Rule::IpAsn { .. } => self.asn_db.is_some(),
            // J (defensive, unreachable): callers gate on
            // `requires_resource()`, which is true only for GeoIp /
            // GeoSite / IpAsn - all handled by the arms above.
            _ => true,
        }
    }

    pub(crate) fn asn_db(&self) -> Option<&crate::geodata::mmdb::Mmdb> {
        self.asn_db.as_deref()
    }

    pub(crate) fn geoip_mmdb(&self) -> Option<&crate::geodata::mmdb::Mmdb> {
        self.geoip_mmdb.as_deref()
    }

    pub(crate) fn geoip(&self) -> Option<&GeoIpIndexSet> {
        self.geoip.as_deref()
    }

    pub(crate) fn geosite(&self) -> Option<&GeoSiteIndexSet> {
        self.geosite.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- is_lan -------------------------------------------------------------

    #[test]
    fn lan_v4_predicates() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "0.0.0.0",
            "127.0.0.1",
            "127.255.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "169.254.1.1",
        ] {
            assert!(is_lan(ip.parse().unwrap()), "{ip} must be lan");
        }
        for ip in [
            "11.0.0.1",
            "172.15.255.255",
            "172.32.0.0",
            "192.169.0.1",
            "8.8.8.8",
            "169.255.0.1",
            "223.255.255.255",
        ] {
            assert!(!is_lan(ip.parse().unwrap()), "{ip} must not be lan");
        }
    }

    #[test]
    fn lan_v6_predicates() {
        for ip in [
            "fc00::1",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(is_lan(ip.parse().unwrap()), "{ip} must be lan");
        }
        for ip in [
            "2001:db8::1",
            "fec0::1", // site-local is NOT in the five predicates
            "fe00::1", // below fe80::/10
        ] {
            assert!(!is_lan(ip.parse().unwrap()), "{ip} must not be lan");
        }
    }

    #[test]
    fn lan_4in6_unmap_asymmetry() {
        // Every predicate except IsUnspecified unmaps 4-in-6 first.
        assert!(is_lan("::ffff:10.0.0.1".parse().unwrap()));
        assert!(is_lan("::ffff:127.0.0.1".parse().unwrap()));
        // IsUnspecified does NOT unmap: ::ffff:0:0 is not unspecified.
        assert!(!is_lan("::ffff:0:0".parse().unwrap()));
        assert!(is_lan("::".parse().unwrap()));
    }

    // -- GEOIP ranges ---------------------------------------------------------

    #[test]
    fn geoip_range_merge_and_contains() {
        let cidrs = vec![
            GeoIpCidr {
                addr: "10.0.0.0".parse().unwrap(),
                prefix: 8,
            },
            GeoIpCidr {
                addr: "10.1.0.0".parse().unwrap(),
                prefix: 16,
            }, // contained in /8
            GeoIpCidr {
                addr: "192.168.0.0".parse().unwrap(),
                prefix: 16,
            }, // adjacent-ish to nothing
            GeoIpCidr {
                addr: "192.168.1.5".parse().unwrap(),
                prefix: 24,
            }, // host bits masked away
        ];
        let index = GeoIpIndex::from_cidrs(&cidrs);
        assert_eq!(index.v4.len(), 2, "contained range must merge");
        assert!(index.contains("10.255.255.255".parse().unwrap()));
        assert!(index.contains("192.168.0.1".parse().unwrap()));
        assert!(index.contains("192.168.1.200".parse().unwrap()));
        assert!(!index.contains("192.169.0.0".parse().unwrap()));
        assert!(!index.contains("11.0.0.0".parse().unwrap()));
        // v6 queries never touch the v4 set.
        assert!(!index.contains("::1".parse().unwrap()));
    }

    #[test]
    fn geoip_equal_start_ranges_merge() {
        // Equal masked starts with different prefixes: every valid range
        // satisfies start <= end, so the pair merges regardless of data
        // order, and the wider prefix wins the merged end (10/8 absorbs
        // 10.0.0.0/16).
        let wide = GeoIpCidr {
            addr: "10.0.0.0".parse().unwrap(),
            prefix: 8,
        };
        let narrow = GeoIpCidr {
            addr: "10.0.0.0".parse().unwrap(),
            prefix: 16,
        };
        for cidrs in [[wide, narrow], [narrow, wide]] {
            let index = GeoIpIndex::from_cidrs(&cidrs);
            // 10.0.0.0 = 167772160, 10.255.255.255 = 184549375.
            assert_eq!(
                index.v4,
                vec![(167772160, 184549375)],
                "equal starts must merge into one range"
            );
        }
    }

    #[test]
    fn geoip_family_separation() {
        // A 16-byte IPv4-mapped CIDR belongs to the v6 family.
        let cidrs = vec![GeoIpCidr {
            addr: "::ffff:10.0.0.0".parse().unwrap(),
            prefix: 104,
        }];
        let index = GeoIpIndex::from_cidrs(&cidrs);
        assert!(index.v4.is_empty());
        assert!(index.contains("::ffff:10.1.2.3".parse().unwrap()));
        // The plain v4 address is a different family — no match.
        assert!(!index.contains("10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn geoip_full_family_ranges() {
        let cidrs = vec![
            GeoIpCidr {
                addr: "0.0.0.0".parse().unwrap(),
                prefix: 0,
            },
            GeoIpCidr {
                addr: "::".parse().unwrap(),
                prefix: 0,
            },
        ];
        let index = GeoIpIndex::from_cidrs(&cidrs);
        assert!(index.contains("8.8.8.8".parse().unwrap()));
        assert!(index.contains("2001:db8::1".parse().unwrap()));
        assert_eq!(index.v4, vec![(0, u32::MAX)]);
        assert_eq!(index.v6, vec![(0, u128::MAX)]);
    }

    #[test]
    fn geoip_duplicate_countries_first_wins() {
        let entries = vec![
            GeoIpEntry {
                country_code: "RU".to_owned(),
                cidrs: vec![GeoIpCidr {
                    addr: "10.0.0.0".parse().unwrap(),
                    prefix: 8,
                }],
                reverse_match: false,
            },
            GeoIpEntry {
                country_code: "ru".to_owned(),
                cidrs: vec![GeoIpCidr {
                    addr: "192.168.0.0".parse().unwrap(),
                    prefix: 16,
                }],
                reverse_match: false,
            },
        ];
        let set = GeoIpIndexSet::from_entries(entries);
        let index = set.get("ru").expect("ru");
        assert_eq!(index.records, 1, "first entry wins");
        assert!(index.contains("10.1.1.1".parse().unwrap()));
        assert!(!index.contains("192.168.1.1".parse().unwrap()));
    }

    // -- GEOSITE grammar ------------------------------------------------------

    #[test]
    fn geosite_grammar_parity() {
        let grammar = parse_geo_site_payload("!Google@Ads@Video").expect("ok");
        assert!(grammar.not);
        assert_eq!(grammar.list_name, "google");
        assert_eq!(grammar.attrs, vec!["ads".to_owned(), "video".to_owned()]);
        assert_eq!(grammar.matcher_key, "google@ads,video");

        // Empty attributes are skipped; the key drops the "@" only when
        // no attributes remain.
        let grammar = parse_geo_site_payload("list@ @ads").expect("ok");
        assert_eq!(grammar.attrs, vec!["ads".to_owned()]);
        assert_eq!(grammar.matcher_key, "list@ads");

        // Trim spaces around the list name (reference TrimSpace).
        let grammar = parse_geo_site_payload("  list  ").expect("ok");
        assert_eq!(grammar.list_name, "list");

        // A trailing `@` with only empty attribute parts is valid (the
        // reference skips empty attributes; the key drops to the list
        // name).
        let grammar = parse_geo_site_payload("list@").expect("ok");
        assert!(grammar.attrs.is_empty());
        assert_eq!(grammar.matcher_key, "list");

        // Errors: empty, dangling negation, empty list name.
        assert_eq!(parse_geo_site_payload(""), Err(GeoSitePayloadError::Empty));
        assert_eq!(
            parse_geo_site_payload("!"),
            Err(GeoSitePayloadError::DanglingNegation)
        );
        assert_eq!(
            parse_geo_site_payload("@ads"),
            Err(GeoSitePayloadError::EmptyListName)
        );
        assert_eq!(
            parse_geo_site_payload("!@ads"),
            Err(GeoSitePayloadError::EmptyListName)
        );
    }

    // -- GEOSITE matcher ------------------------------------------------------

    fn domain(kind: GeoSiteDomainKind, value: &str, attrs: &[&str]) -> GeoSiteDomain {
        GeoSiteDomain {
            kind,
            value: value.to_owned(),
            attrs: attrs.iter().map(|&a| a.to_owned()).collect(),
        }
    }

    #[test]
    fn geosite_succinct_group_semantics() {
        let domains = vec![
            domain(GeoSiteDomainKind::Domain, "example.com", &[]),
            domain(GeoSiteDomainKind::Full, "exact.org", &[]),
            domain(GeoSiteDomainKind::Plain, "substring", &[]),
        ];
        let set = GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
            list_name: "LIST".to_owned(),
            domains,
        }]);
        // List names are keyed case-insensitively (EqualFold parity).
        let list = set.list("list").expect("list");
        assert_eq!(list.len(), 3);

        let grammar = parse_geo_site_payload("LIST").expect("ok");
        let matcher = set.matcher(&grammar).expect("matcher");
        // Domain kind: "+.example.com" matches the root and subdomains.
        assert!(matcher.apply("example.com"));
        assert!(matcher.apply("www.example.com"));
        assert!(!matcher.apply("notexample.com"));
        // Full kind: exact match only.
        assert!(matcher.apply("exact.org"));
        assert!(!matcher.apply("www.exact.org"));
        // Plain kind: substring, data value as written.
        assert!(matcher.apply("a-substring-b"));
        assert!(!matcher.apply("nope"));
    }

    #[test]
    fn geosite_attrs_filter_and_not() {
        let domains = vec![
            domain(GeoSiteDomainKind::Full, "ads.example", &["ads"]),
            domain(GeoSiteDomainKind::Full, "video.example", &["video"]),
            domain(GeoSiteDomainKind::Full, "plain.example", &[]),
        ];
        let set = GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
            list_name: "list".to_owned(),
            domains,
        }]);
        let grammar = parse_geo_site_payload("list@ADS").expect("ok");
        let matcher = set.matcher(&grammar).expect("matcher");
        assert!(matcher.apply("ads.example"));
        assert!(!matcher.apply("video.example"));
        assert!(!matcher.apply("plain.example"));

        // Negation shares the cached group (the reference cache key
        // excludes "!"; the caller applies the inversion).
        let plain = set
            .matcher(&parse_geo_site_payload("list@ADS").expect("ok"))
            .expect("matcher");
        let negated = set
            .matcher(&parse_geo_site_payload("!list@ADS").expect("ok"))
            .expect("matcher");
        assert!(
            Arc::ptr_eq(&plain, &negated),
            "negation must share the cached group"
        );
        assert!(negated.apply("ads.example"));
        assert!(!negated.apply("video.example"));
    }

    #[test]
    fn geosite_invalid_data_fails_matcher_build() {
        // Trailing dot in a Domain value: DomainSet validation rejects it.
        let domains = vec![domain(GeoSiteDomainKind::Domain, "bad.", &[])];
        let set = GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
            list_name: "list".to_owned(),
            domains,
        }]);
        let grammar = parse_geo_site_payload("list").expect("ok");
        assert!(set.matcher(&grammar).is_none(), "invalid data → no matcher");

        // Invalid regex likewise.
        let domains = vec![domain(GeoSiteDomainKind::Regex, "(unclosed", &[])];
        let set = GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
            list_name: "list".to_owned(),
            domains,
        }]);
        assert!(set.matcher(&grammar).is_none());
    }

    #[test]
    fn geosite_attrs_empty_result_is_not_an_error() {
        // Reference: attribute match with no domains logs a warning and
        // builds an empty group — parity: the matcher exists and never
        // matches.
        let domains = vec![domain(GeoSiteDomainKind::Full, "x.example", &["ads"])];
        let set = GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
            list_name: "list".to_owned(),
            domains,
        }]);
        let grammar = parse_geo_site_payload("list@nomatch").expect("ok");
        let matcher = set.matcher(&grammar).expect("empty group is fine");
        assert!(!matcher.apply("x.example"));
    }

    #[test]
    fn diagnostics_counts_and_geosite_duplicate_lists() {
        // Diagnostics counters.
        let geoip = GeoIpIndexSet::from_entries(vec![
            GeoIpEntry {
                country_code: "US".to_owned(),
                cidrs: vec![],
                reverse_match: false,
            },
            GeoIpEntry {
                country_code: "DE".to_owned(),
                cidrs: vec![],
                reverse_match: false,
            },
        ]);
        assert_eq!(geoip.country_count(), 2);

        // Duplicate list names (case-insensitive): the first entry wins.
        let set = GeoSiteIndexSet::from_entries(vec![
            GeoSiteEntry {
                list_name: "category-a".to_owned(),
                domains: vec![domain(GeoSiteDomainKind::Full, "a.com", &[])],
            },
            GeoSiteEntry {
                list_name: "CATEGORY-A".to_owned(),
                domains: vec![domain(GeoSiteDomainKind::Full, "b.com", &[])],
            },
        ]);
        assert_eq!(set.list_count(), 1);
        let grammar = parse_geo_site_payload("category-a").expect("ok");
        let matcher = set.matcher(&grammar).expect("first entry");
        assert!(matcher.apply("a.com"));
        assert!(!matcher.apply("b.com"));
    }

    #[test]
    fn geosite_regex_other_matcher_arm() {
        // Regex-kind domains compile into the linear matcher group and
        // match case-sensitively, leftmost unanchored (reference parity).
        let set = GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
            list_name: "regex-list".to_owned(),
            domains: vec![domain(
                GeoSiteDomainKind::Regex,
                r"^ads\d+\.example\.com$",
                &[],
            )],
        }]);
        let grammar = parse_geo_site_payload("regex-list").expect("ok");
        let matcher = set.matcher(&grammar).expect("regex group");
        assert!(matcher.apply("ads123.example.com"));
        // Case-sensitive: uppercase never matches.
        assert!(!matcher.apply("ADS1.example.com"));
        assert!(!matcher.apply("ads.example.org"));
    }

    // -- from_list_bytes (the cross-crate decode entry points used by
    // aeris-reload; covered here so the crate-local gate sees them too)

    #[test]
    fn geoip_from_list_bytes_decodes_minimal_payload() {
        // GeoIPList { entries: [GeoIP { country: "US", cidrs: [1.2.3.0/24] }] }
        // in protobuf wire format.
        let cidr = [0x0a, 0x04, 1, 2, 3, 0, 0x10, 24];
        let mut entry = vec![0x0a, 0x02, b'U', b'S'];
        entry.push(0x12);
        entry.push(cidr.len() as u8);
        entry.extend_from_slice(&cidr);
        let mut payload = vec![0x0a];
        payload.push(entry.len() as u8);
        payload.extend_from_slice(&entry);

        let set = GeoIpIndexSet::from_list_bytes(&payload).expect("valid list");
        assert_eq!(set.country_count(), 1);
        assert!(set.get("us").is_some());
        assert!(set.get("fr").is_none());
    }

    #[test]
    fn geosite_from_list_bytes_decodes_minimal_payload() {
        // GeoSiteList { entries: [GeoSite { list: "example",
        //   domains: [Domain "www"] }] } in protobuf wire format.
        let domain = [0x08, 0x02, 0x12, 0x03, b'w', b'w', b'w'];
        let mut site = vec![0x0a, 0x07];
        site.extend_from_slice(b"example");
        site.push(0x12);
        site.push(domain.len() as u8);
        site.extend_from_slice(&domain);
        let mut payload = vec![0x0a];
        payload.push(site.len() as u8);
        payload.extend_from_slice(&site);

        let set = GeoSiteIndexSet::from_list_bytes(&payload).expect("valid list");
        assert_eq!(set.list_count(), 1);
        let domains = set.list("example").expect("list present");
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].kind, GeoSiteDomainKind::Domain);
        assert_eq!(domains[0].value, "www");
    }
}
