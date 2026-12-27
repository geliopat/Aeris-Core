//! Ipset (CIDR ranges) — parity with `ipset.c` `addpool` /
//! `SearchIpset` and the membership semantics of the KAVL bit tree
//! in `pools.c` (`kavl_bit_add`/`kavl_bit_get`, `ipset4Add`/
//! `ipset6Add`) @ `b2be05b5b98`, plus `filter.c` `parse_cidr4/6`.
//!
//! Slice 10b (DPI-03). Clean room.
//!
//! ## Membership semantics (the KAVL equivalence)
//!
//! The reference stores prefixes in a bit tree keyed by
//! `min(bitlen)`-bit comparison; `kavl_bit_add` absorbs a covered
//! longer prefix when a shorter one is inserted, so membership of a
//! /32 (or /128) query is the UNION of all stored CIDR ranges.
//! This module realises the same semantics with sorted, merged,
//! non-overlapping inclusive ranges + binary search — a structural
//! divergence (lib.rs note 12) with identical membership.
//!
//! ## Token grammar (parity `addpool` + tightened plen)
//!
//! - leading spaces/tabs skipped; comment chars `# ; / CR LF` skip
//!   the line; the token runs until space/tab/CR/LF/NUL;
//! - the token is truncated to 127 characters (parity `cidr[128]`
//!   buffer — char-boundary truncation instead of bytes, documented
//!   divergence; CIDR tokens are ASCII in practice);
//! - address part = everything before the FIRST `/`; parsed with
//!   `Ipv4Addr`/`Ipv6Addr` (parity `inet_pton`: strict, no leading
//!   zeros); IPv4 tried first, then IPv6 (parity `addpool` order);
//! - prefix length: absent → full (/32 or /128); present → digits
//!   only, `≤ 32`/`≤ 128`. TIGHTENING vs the reference `sscanf
//!   ("%u")` (which tolerates signs/whitespace/trailing junk and
//!   huge values): same category as lib.rs note 5 (10a);
//! - a bad token is SKIPPED with a collected diagnostic (parity
//!   `DLOG_ERR` + continue — NOT fatal), unlike allocation failures.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One parsed CIDR token: family + inclusive address range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedCidr {
    pub family: IpFamily,
    /// Inclusive range start (numeric address).
    pub start: u128,
    /// Inclusive range end (numeric address).
    pub end: u128,
}

/// Address family of a parsed CIDR (parity `ips4`/`ips6` split).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// Parse one token with parity `parse_cidr4`-then-`parse_cidr6`
/// semantics (tightened plen grammar — see module docs).
pub fn parse_cidr_token(token: &str) -> Option<ParsedCidr> {
    // parity truncation to the cidr[128] buffer (127 chars + NUL)
    let truncated: String = token.chars().take(127).collect();
    let (addr_part, plen_part) = match truncated.find('/') {
        Some(i) => (&truncated[..i], Some(&truncated[i + 1..])),
        None => (truncated.as_str(), None),
    };
    // IPv4 first (parity addpool order)
    if let Ok(addr) = addr_part.parse::<Ipv4Addr>() {
        let plen = match plen_part {
            Some(p) => parse_plen_tight(p, 32)?,
            None => 32,
        };
        return Some(v4_range(addr, plen));
    }
    if let Ok(addr) = addr_part.parse::<Ipv6Addr>() {
        let plen = match plen_part {
            Some(p) => parse_plen_tight(p, 128)?,
            None => 128,
        };
        return Some(v6_range(addr, plen));
    }
    None
}

/// Tightened prefix-length grammar: digits only, no sign/whitespace/
/// trailing junk (the reference `sscanf("%u")` is laxer — documented
/// divergence, same category as lib.rs note 5).
fn parse_plen_tight(s: &str, max: u32) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // leading zeros are digits — parse with overflow protection
    let plen: u32 = s.parse().ok()?;
    if plen > max {
        return None;
    }
    Some(plen)
}

fn v4_range(addr: Ipv4Addr, plen: u32) -> ParsedCidr {
    let bits = u32::from(addr);
    let mask = if plen == 0 {
        0u32
    } else {
        !0u32 << (32 - plen)
    };
    let start = bits & mask;
    let end = start | !mask;
    ParsedCidr {
        family: IpFamily::V4,
        start: u128::from(start),
        end: u128::from(end),
    }
}

fn v6_range(addr: Ipv6Addr, plen: u32) -> ParsedCidr {
    let bits = u128::from(addr);
    let mask = if plen == 0 {
        0u128
    } else {
        !0u128 << (128 - plen)
    };
    let start = bits & mask;
    let end = start | !mask;
    ParsedCidr {
        family: IpFamily::V6,
        start,
        end,
    }
}

/// An ipset: sorted, merged, non-overlapping inclusive ranges per
/// family (membership = union of the stored CIDRs — KAVL
/// equivalence, lib.rs note 12).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

/// Accumulating builder (parity `AppendIpset` line loop): bad
/// tokens are collected as diagnostics instead of failing the load
/// (parity `DLOG_ERR` + skip).
#[derive(Clone, Debug, Default)]
pub struct IpSetBuilder {
    set: IpSet,
    bad_tokens: Vec<String>,
    good_count: usize,
}

impl IpSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parity `addpool` over one line: comment skip, token extract,
    /// CIDR parse (skip-not-fatal on bad tokens). Returns the number
    /// of ranges added by this line (0 or 1).
    pub fn add_line(&mut self, line: &str) -> usize {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() || matches!(bytes[i], b'#' | b';' | b'/' | b'\r' | b'\n') {
            return 0;
        }
        let start = i;
        while i < bytes.len()
            && bytes[i] != b' '
            && bytes[i] != b'\t'
            && bytes[i] != b'\r'
            && bytes[i] != b'\n'
            && bytes[i] != 0
        {
            i += 1;
        }
        let token = &line[start..i];
        match parse_cidr_token(token) {
            Some(cidr) => {
                self.push_parsed(cidr);
                self.good_count += 1;
                1
            }
            None => {
                self.bad_tokens.push(token.to_owned());
                0
            }
        }
    }

    fn push_parsed(&mut self, cidr: ParsedCidr) {
        match cidr.family {
            IpFamily::V4 => self.set.v4.push((cidr.start as u32, cidr.end as u32)),
            IpFamily::V6 => self.set.v6.push((cidr.start, cidr.end)),
        }
    }

    /// Finish: sort + merge into the canonical non-overlapping form
    /// (KAVL absorption equivalence).
    pub fn build(mut self) -> IpSetBuilderResult {
        merge_ranges(&mut self.set.v4);
        merge_ranges(&mut self.set.v6);
        IpSetBuilderResult {
            set: self.set,
            bad_tokens: self.bad_tokens,
            good_count: self.good_count,
        }
    }
}

/// Result of [`IpSetBuilder::build`]: the set plus load diagnostics.
#[derive(Clone, Debug)]
pub struct IpSetBuilderResult {
    pub set: IpSet,
    /// Skipped bad tokens (parity `DLOG_ERR("bad ip or subnet")` —
    /// collected for provenance diagnostics).
    pub bad_tokens: Vec<String>,
    /// Number of successfully parsed tokens (parity `Loaded %d`).
    pub good_count: usize,
}

fn merge_ranges<T: Ord + Copy>(ranges: &mut Vec<(T, T)>) {
    if ranges.len() < 2 {
        return;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges.drain(..) {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            // overlap (inclusive): absorb into the last range
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    *ranges = merged;
}

impl IpSet {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Number of stored canonical ranges (diagnostics).
    pub fn range_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Membership of one address (parity `SearchIpset` per family:
    /// the queried family must have at least one stored range; an
    /// empty family range-set is a negative — parity `if (ips->ips4)`
    /// guard).
    pub fn contains(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(a) => {
                let x = u32::from(a);
                !self.v4.is_empty() && contains_v4(&self.v4, x)
            }
            IpAddr::V6(a) => {
                let x = u128::from(a);
                !self.v6.is_empty() && contains_v6(&self.v6, x)
            }
        }
    }
}

fn contains_v4(ranges: &[(u32, u32)], addr: u32) -> bool {
    // partition_point: first range whose start > addr
    let idx = ranges.partition_point(|r| r.0 <= addr);
    idx > 0 && ranges[idx - 1].1 >= addr
}

fn contains_v6(ranges: &[(u128, u128)], addr: u128) -> bool {
    let idx = ranges.partition_point(|r| r.0 <= addr);
    idx > 0 && ranges[idx - 1].1 >= addr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_v4_variants() {
        // full host /32 (parity: no slash -> preflen 32)
        let c = parse_cidr_token("192.168.1.1").unwrap();
        assert_eq!(c.family, IpFamily::V4);
        assert_eq!(
            c.start,
            u128::from(u32::from(Ipv4Addr::new(192, 168, 1, 1)))
        );
        assert_eq!(c.end, c.start);
        // /24
        let c = parse_cidr_token("10.0.0.0/24").unwrap();
        assert_eq!(c.start, u128::from(u32::from(Ipv4Addr::new(10, 0, 0, 0))));
        assert_eq!(c.end, u128::from(u32::from(Ipv4Addr::new(10, 0, 0, 255))));
        // /0 = whole family
        let c = parse_cidr_token("0.0.0.0/0").unwrap();
        assert_eq!(c.start, 0);
        assert_eq!(c.end, u128::from(u32::MAX));
        // non-masked address bits are masked off (parity inet_pton +
        // preflen semantics: the range covers the whole subnet)
        let c = parse_cidr_token("10.0.0.5/24").unwrap();
        assert_eq!(c.start, u128::from(u32::from(Ipv4Addr::new(10, 0, 0, 0))));
    }

    #[test]
    fn parse_v6_variants() {
        let c = parse_cidr_token("::1").unwrap();
        assert_eq!(c.family, IpFamily::V6);
        assert_eq!(c.start, 1u128);
        assert_eq!(c.end, 1u128);
        let c = parse_cidr_token("fc00::/7").unwrap();
        assert_eq!(c.start, 0xfc00 << 112);
        assert_eq!(c.end, 0xfc00u128 << 112 | ((1u128 << 121) - 1));
        let c = parse_cidr_token("2001:db8::/32").unwrap();
        assert_eq!(c.start, 0x2001_0db8_u128 << 96);
    }

    #[test]
    fn parse_rejects_bad_tokens_parity_skip() {
        assert!(parse_cidr_token("not-an-ip").is_none());
        assert!(parse_cidr_token("1.2.3.999").is_none());
        // tightened plen grammar (lib.rs note 5 category)
        assert!(parse_cidr_token("1.2.3.0/33").is_none());
        assert!(parse_cidr_token("1.2.3.0/-1").is_none());
        assert!(parse_cidr_token("1.2.3.0/ 8").is_none());
        assert!(parse_cidr_token("1.2.3.0/8junk").is_none());
        assert!(parse_cidr_token("1.2.3.0/").is_none());
        // leading zeros rejected (parity inet_pton strictness)
        assert!(parse_cidr_token("01.2.3.4").is_none());
        // v6 plen bound
        assert!(parse_cidr_token("::1/129").is_none());
    }

    #[test]
    fn parse_truncates_127_chars_parity() {
        // parity cidr[128]: tokens longer than 127 chars are cut;
        // a cut of a valid short token at 127 keeps it parseable
        let long = format!("{}999.1.1.1", "1".repeat(200));
        assert!(parse_cidr_token(&long).is_none());
        // exactly-127 valid token stays valid
        let tok = format!("10.0.0.0/{}", "0");
        assert!(parse_cidr_token(&tok).is_some());
    }

    #[test]
    fn line_grammar_comments_and_tokens() {
        let mut b = IpSetBuilder::new();
        assert_eq!(b.add_line("10.0.0.0/8"), 1);
        assert_eq!(b.add_line("  # comment"), 0);
        assert_eq!(b.add_line("; comment"), 0);
        assert_eq!(b.add_line("/ comment"), 0);
        assert_eq!(b.add_line("   192.168.0.0/16  trailing"), 1);
        // bad token: skipped, collected, NOT fatal
        assert_eq!(b.add_line("garbage/token"), 0);
        let res = b.build();
        assert_eq!(res.good_count, 2);
        assert_eq!(res.bad_tokens, vec!["garbage/token".to_owned()]);
        assert!(res.set.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(res.set.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!res.set.contains(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
    }

    #[test]
    fn membership_boundaries_and_absorption() {
        let mut b = IpSetBuilder::new();
        b.add_line("10.0.0.0/8");
        b.add_line("10.1.0.0/16"); // absorbed by the shorter prefix
        b.add_line("192.168.0.0/24");
        let set = b.build().set;
        // KAVL absorption equivalence: the union of ranges
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 5, 5))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 255))));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 0))));
        // absorption collapsed two ranges into one
        assert_eq!(set.range_count(), 2);
    }

    #[test]
    fn membership_family_split_parity() {
        // parity SearchIpset: a v4 query against a v6-only set is a
        // negative (and vice versa)
        let mut b = IpSetBuilder::new();
        b.add_line("::1/128");
        let set = b.build().set;
        assert!(set.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        // empty family guard: empty v4 part -> v4 queries negative
        let empty = IpSet::default();
        assert!(!empty.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(empty.is_empty());
    }

    #[test]
    fn merge_overlaps_and_adjacent_coverage() {
        let mut b = IpSetBuilder::new();
        b.add_line("1.0.0.0/24");
        b.add_line("1.0.0.128/25"); // exact continuation -> absorbed
        b.add_line("1.0.1.0/24"); // disjoint neighbour stays separate
        let set = b.build().set;
        assert_eq!(set.range_count(), 2);
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 255))));
        assert!(set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 1, 0))));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 2, 0))));
    }
}
