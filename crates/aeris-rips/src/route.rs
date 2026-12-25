//! Prefix routing: CIDR prefixes and a longest-prefix-match (LPM)
//! route table.
//!
//! Clean-room against the reference route model (gvisor
//! `pkg/tcpip/stack` route table: destination subnet -> NIC;
//! sing-tun wiring installs default routes `0.0.0.0/0` and `::/0`) and
//! RFC 4632 (CIDR) / RFC 4291 (IPv6 text representation).
//!
//! # Semantics
//!
//! - [`Prefix`] stores the MASKED network address (host bits cleared
//!   at construction): `10.0.0.5/24` and `10.0.0.0/24` are the same
//!   prefix. Family (v4/v6) is explicit - `0.0.0.0/0` and `::/0` are
//!   distinct prefixes.
//! - [`RouteTable`] keeps entries sorted by prefix length DESCENDING
//!   (ties broken by masked address ascending), so the first match
//!   during lookup is the longest prefix (LPM); at most one prefix of
//!   a given length can contain an address, so the scan early-exits.
//! - Exact-prefix replacement: same prefix inserted twice keeps the
//!   LOWER metric (Linux `ip route` parity); equal metrics replace
//!   (newest wins).

use crate::error::RipsError;

/// Address family of a prefix (explicit - the `/0` length alone is
/// ambiguous between `0.0.0.0/0` and `::/0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

/// An IPv4 or IPv6 CIDR prefix.
///
/// The stored address is masked to the prefix length (host bits
/// cleared). IPv4 prefixes keep their 4 bytes in `addr[..4]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    family: Family,
    addr: [u8; 16],
    len: u8,
}

impl Prefix {
    /// Builds a masked IPv4 prefix; `len` must be <= 32.
    pub fn v4(addr: [u8; 4], len: u8) -> Result<Self, RipsError> {
        if len > 32 {
            return Err(RipsError::InvalidCidr {
                reason: "ipv4 prefix length out of range",
            });
        }
        let mut full = [0u8; 16];
        full[..4].copy_from_slice(&addr);
        mask_in_place(&mut full[..4], len);
        Ok(Self {
            family: Family::V4,
            addr: full,
            len,
        })
    }

    /// Builds a masked IPv6 prefix; `len` must be <= 128.
    pub fn v6(addr: [u8; 16], len: u8) -> Result<Self, RipsError> {
        if len > 128 {
            return Err(RipsError::InvalidCidr {
                reason: "ipv6 prefix length out of range",
            });
        }
        let mut full = addr;
        mask_in_place(&mut full, len);
        Ok(Self {
            family: Family::V6,
            addr: full,
            len,
        })
    }

    /// Address family.
    #[must_use]
    pub fn family(&self) -> Family {
        self.family
    }

    /// `true` for IPv4 prefixes.
    #[must_use]
    pub fn is_v4(&self) -> bool {
        self.family == Family::V4
    }

    /// Prefix length in bits.
    ///
    /// Semantic accessor (the CIDR length), NOT a collection length:
    /// `is_empty()` would be meaningless - every prefix, including
    /// `/0` (the entire address space), is "non-empty".
    #[allow(clippy::len_without_is_empty)]
    #[must_use]
    pub fn len(&self) -> u8 {
        self.len
    }

    /// IPv4 network address (masked), `None` for IPv6 prefixes.
    #[must_use]
    pub fn addr_v4(&self) -> Option<[u8; 4]> {
        match self.family {
            Family::V4 => Some([self.addr[0], self.addr[1], self.addr[2], self.addr[3]]),
            Family::V6 => None,
        }
    }

    /// Network address bytes (masked): first 4 for IPv4, all 16 for
    /// IPv6.
    #[must_use]
    pub fn addr_bytes(&self) -> &[u8] {
        match self.family {
            Family::V4 => &self.addr[..4],
            Family::V6 => &self.addr,
        }
    }

    /// `true` when `addr` (4 bytes) falls into the prefix. Families
    /// never mix: IPv4 addresses never match IPv6 prefixes.
    #[must_use]
    pub fn contains_v4(&self, addr: [u8; 4]) -> bool {
        self.family == Family::V4 && bit_prefix_eq(&self.addr[..4], &addr, self.len)
    }

    /// `true` when `addr` (16 bytes) falls into the prefix.
    #[must_use]
    pub fn contains_v6(&self, addr: [u8; 16]) -> bool {
        self.family == Family::V6 && bit_prefix_eq(&self.addr, &addr, self.len)
    }

    /// The default route prefix `0.0.0.0/0`.
    #[must_use]
    pub fn default_v4() -> Self {
        Self {
            family: Family::V4,
            addr: [0u8; 16],
            len: 0,
        }
    }

    /// The default route prefix `::/0`.
    #[must_use]
    pub fn default_v6() -> Self {
        Self {
            family: Family::V6,
            addr: [0u8; 16],
            len: 0,
        }
    }

    /// Parses an IPv4 CIDR string `a.b.c.d/len` (RFC 4632 text form;
    /// host bits allowed - they are masked away; leading zeros in
    /// octets are rejected - Go netip parity, avoids octal confusion).
    pub fn parse_v4(s: &str) -> Result<Self, RipsError> {
        let (addr_part, len_part) = s.split_once('/').ok_or(RipsError::InvalidCidr {
            reason: "missing /len suffix",
        })?;
        let len: u8 = parse_len(len_part, 32)?;
        let mut octets = [0u8; 4];
        let mut count = 0;
        if addr_part.is_empty() {
            return Err(RipsError::InvalidCidr {
                reason: "empty address",
            });
        }
        for part in addr_part.split('.') {
            if count == 4 {
                return Err(RipsError::InvalidCidr {
                    reason: "too many octets",
                });
            }
            octets[count] = parse_octet(part)?;
            count += 1;
        }
        if count != 4 {
            return Err(RipsError::InvalidCidr {
                reason: "expected 4 octets",
            });
        }
        Self::v4(octets, len)
    }

    /// Parses an IPv6 CIDR string `x:x::y/len` (RFC 4291 section 2
    /// text representation with optional `::` compression and
    /// embedded IPv4 in the trailing 32 bits; no zone identifiers).
    pub fn parse_v6(s: &str) -> Result<Self, RipsError> {
        let (addr_part, len_part) = s.split_once('/').ok_or(RipsError::InvalidCidr {
            reason: "missing /len suffix",
        })?;
        let len: u8 = parse_len(len_part, 128)?;
        let addr = parse_v6_addr(addr_part)?;
        Self::v6(addr, len)
    }
}

/// Clears host bits beyond `width*8 - len` (mask in place).
fn mask_in_place(addr: &mut [u8], len: u8) {
    let len = usize::from(len);
    let width = addr.len();
    let full = len / 8;
    let rem = len % 8;
    if rem != 0 && full < width {
        // Partial byte: keep the leading `rem` bits, clear the rest.
        addr[full] &= 0xff << (8 - rem);
        // Only FULLY trailing bytes are zeroed - the partial byte
        // keeps its masked content.
        for byte in &mut addr[full + 1..width] {
            *byte = 0;
        }
    } else {
        for byte in &mut addr[full.min(width)..width] {
            *byte = 0;
        }
    }
}

/// Compares the leading `len` bits of two equal-width byte slices.
fn bit_prefix_eq(a: &[u8], b: &[u8], len: u8) -> bool {
    let len = usize::from(len);
    let full = len / 8;
    if a[..full] != b[..full] {
        return false;
    }
    let rem = len % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    a[full] & mask == b[full] & mask
}

/// Parses a CIDR length: decimal digits only (max 3), value <= max.
fn parse_len(s: &str, max: u8) -> Result<u8, RipsError> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RipsError::InvalidCidr {
            reason: "invalid prefix length",
        });
    }
    // J (P3-C C.3): parse cannot fail - the guard above restricts to
    // at most 3 decimal digits (max 999 < u16::MAX); defensive closure.
    let value: u16 = s.parse().map_err(|_| RipsError::InvalidCidr {
        reason: "invalid prefix length",
    })?;
    if value > u16::from(max) {
        return Err(RipsError::InvalidCidr {
            reason: "prefix length out of range",
        });
    }
    Ok(value as u8)
}

/// Parses one dotted-decimal octet: 1..=3 digits, value <= 255, no
/// leading zeros (Go netip parity), no sign/whitespace.
fn parse_octet(s: &str) -> Result<u8, RipsError> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RipsError::InvalidCidr {
            reason: "invalid octet",
        });
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(RipsError::InvalidCidr {
            reason: "octet has leading zeros",
        });
    }
    // J (P3-C C.3): parse cannot fail - at most 3 decimal digits
    // (max 999 < u16::MAX); defensive closure.
    let value: u16 = s.parse().map_err(|_| RipsError::InvalidCidr {
        reason: "invalid octet",
    })?;
    if value > 255 {
        return Err(RipsError::InvalidCidr {
            reason: "octet out of range",
        });
    }
    Ok(value as u8)
}

/// Parses one colon-hex hextet group: 1..=4 hex digits.
fn parse_group(s: &str) -> Result<u16, RipsError> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RipsError::InvalidCidr {
            reason: "invalid hextet",
        });
    }
    // J (P3-C C.3): from_str_radix cannot fail - at most 4 validated
    // hex digits (max 0xffff fits u16); defensive closure.
    u16::from_str_radix(s, 16).map_err(|_| RipsError::InvalidCidr {
        reason: "invalid hextet",
    })
}

/// Splits a colon-side into non-empty tokens.
fn tokenize_side(s: &str) -> Result<Vec<&str>, RipsError> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = s.split(':').collect();
    for p in &parts {
        if p.is_empty() {
            return Err(RipsError::InvalidCidr {
                reason: "empty hextet (colon adjacency)",
            });
        }
    }
    Ok(parts)
}

/// Token slot accounting: a dotted-quad token occupies 2 hextet
/// slots; any other token occupies 1. Returns an error when a
/// dotted-quad token is malformed or not last.
fn token_slots(tokens: &[&str], last_allowed: bool) -> Result<Vec<TokenSlot>, RipsError> {
    let mut out = Vec::with_capacity(tokens.len());
    for (i, t) in tokens.iter().enumerate() {
        let last = last_allowed && i + 1 == tokens.len();
        if t.contains('.') {
            if !last {
                return Err(RipsError::InvalidCidr {
                    reason: "embedded ipv4 must be last",
                });
            }
            let octets: Vec<&str> = t.split('.').collect();
            if octets.len() != 4 {
                return Err(RipsError::InvalidCidr {
                    reason: "embedded ipv4 needs 4 parts",
                });
            }
            let mut values = [0u8; 4];
            for (j, o) in octets.iter().enumerate() {
                values[j] = parse_octet(o)?;
            }
            out.push(TokenSlot::V4(values));
        } else {
            out.push(TokenSlot::Hextet(parse_group(t)?));
        }
    }
    Ok(out)
}

enum TokenSlot {
    Hextet(u16),
    V4([u8; 4]),
}

impl TokenSlot {
    fn slots(&self) -> usize {
        match self {
            Self::Hextet(_) => 1,
            Self::V4(_) => 2,
        }
    }

    fn write(&self, addr: &mut [u8; 16], slot: usize) {
        match self {
            Self::Hextet(v) => {
                addr[slot * 2..slot * 2 + 2].copy_from_slice(&v.to_be_bytes());
            }
            Self::V4(v) => {
                // V4 slot sits at slots 6-7 -> bytes 12..16.
                addr[slot * 2..slot * 2 + 4].copy_from_slice(v);
            }
        }
    }
}

/// Parses an IPv6 address text form (RFC 4291 section 2): 8 hextet
/// slots, at most one `::` compression, optional embedded IPv4 as the
/// final token (2 slots).
fn parse_v6_addr(s: &str) -> Result<[u8; 16], RipsError> {
    if s.is_empty() {
        return Err(RipsError::InvalidCidr {
            reason: "empty ipv6 address",
        });
    }
    let mut addr = [0u8; 16];
    match s.find("::") {
        None => {
            let tokens = tokenize_side(s)?;
            let slots = token_slots(&tokens, true)?;
            let total: usize = slots.iter().map(TokenSlot::slots).sum();
            if total != 8 {
                return Err(RipsError::InvalidCidr {
                    reason: "expected 8 hextets",
                });
            }
            let mut cursor = 0;
            for slot in &slots {
                slot.write(&mut addr, cursor);
                cursor += slot.slots();
            }
        }
        Some(pos) => {
            // Exactly one "::" in the whole string.
            if s[..pos].contains("::") || s[pos + 2..].contains("::") {
                return Err(RipsError::InvalidCidr {
                    reason: "multiple :: compressions",
                });
            }
            let left_tokens = tokenize_side(&s[..pos])?;
            let right_tokens = tokenize_side(&s[pos + 2..])?;
            // Embedded IPv4 only valid as the very last token overall,
            // i.e. in the RIGHT side (the :: expansion sits between
            // left and right, so a left-side v4 is never trailing).
            let left_slots = token_slots(&left_tokens, false)?;
            let right_slots = token_slots(&right_tokens, true)?;
            let total: usize = left_slots
                .iter()
                .chain(right_slots.iter())
                .map(TokenSlot::slots)
                .sum();
            if total >= 8 {
                return Err(RipsError::InvalidCidr {
                    reason: ":: compression requires fewer than 8 hextets",
                });
            }
            let zeros = 8 - total;
            let mut cursor = 0;
            for slot in &left_slots {
                slot.write(&mut addr, cursor);
                cursor += slot.slots();
            }
            cursor += zeros;
            for slot in &right_slots {
                slot.write(&mut addr, cursor);
                cursor += slot.slots();
            }
        }
    }
    Ok(addr)
}

// ===================== Route table =====================

/// One route entry (prefix + metric + opaque payload).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry<T> {
    prefix: Prefix,
    metric: u32,
    route: T,
}

/// Longest-prefix-match route table over an opaque route payload `T`.
///
/// Each family is kept in a separate list sorted by prefix length
/// descending (ties: masked address ascending); lookup returns the
/// FIRST matching entry (the longest prefix containing the address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTable<T> {
    v4: Vec<Entry<T>>,
    v6: Vec<Entry<T>>,
}

impl<T> Default for RouteTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RouteTable<T> {
    /// Empty table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }

    /// Number of entries (both families).
    #[must_use]
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// `true` when the table holds no routes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all routes.
    pub fn clear(&mut self) {
        self.v4.clear();
        self.v6.clear();
    }

    /// Inserts a route; the family comes from the prefix.
    ///
    /// Replacing an existing exact prefix keeps the LOWER metric;
    /// equal metrics replace (newest wins). Returns `(prefix, metric)`
    /// of the entry that won the replacement decision when an exact
    /// prefix was already present.
    pub fn insert(&mut self, prefix: Prefix, metric: u32, route: T) -> Option<(Prefix, u32)> {
        let table = if prefix.is_v4() {
            &mut self.v4
        } else {
            &mut self.v6
        };
        if let Some(pos) = table.iter().position(|e| e.prefix == prefix) {
            let existing = table.remove(pos);
            if existing.metric < metric {
                // Keep the lower-metric route: re-insert and report it.
                let kept = (existing.prefix, existing.metric);
                let pos2 = insertion_point(table, &existing);
                table.insert(pos2, existing);
                return Some(kept);
            }
            let replaced = (existing.prefix, existing.metric);
            let entry = Entry {
                prefix,
                metric,
                route,
            };
            let pos2 = insertion_point(table, &entry);
            table.insert(pos2, entry);
            return Some(replaced);
        }
        let entry = Entry {
            prefix,
            metric,
            route,
        };
        let pos = insertion_point(table, &entry);
        table.insert(pos, entry);
        None
    }

    /// Longest-prefix match for an IPv4 address.
    #[must_use]
    pub fn lookup_v4(&self, addr: [u8; 4]) -> Option<&T> {
        self.v4
            .iter()
            .find(|e| e.prefix.contains_v4(addr))
            .map(|e| &e.route)
    }

    /// Longest-prefix match for an IPv6 address.
    #[must_use]
    pub fn lookup_v6(&self, addr: [u8; 16]) -> Option<&T> {
        self.v6
            .iter()
            .find(|e| e.prefix.contains_v6(addr))
            .map(|e| &e.route)
    }

    /// Iterates IPv4 entries in table order (diagnostics).
    pub fn iter_v4(&self) -> impl Iterator<Item = (&Prefix, u32, &T)> {
        self.v4.iter().map(|e| (&e.prefix, e.metric, &e.route))
    }

    /// Iterates IPv6 entries in table order (diagnostics).
    pub fn iter_v6(&self) -> impl Iterator<Item = (&Prefix, u32, &T)> {
        self.v6.iter().map(|e| (&e.prefix, e.metric, &e.route))
    }
}

/// Insertion position keeping the sort invariant: prefix length
/// DESCENDING, then family-local masked address ASCENDING.
fn insertion_point<T>(table: &[Entry<T>], entry: &Entry<T>) -> usize {
    table.partition_point(|e| {
        if e.prefix.len() != entry.prefix.len() {
            // Longer prefixes sort first.
            e.prefix.len() > entry.prefix.len()
        } else {
            e.prefix.addr_bytes() < entry.prefix.addr_bytes()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Prefix construction / masking ----

    #[test]
    fn prefix_v4_masks_host_bits() {
        let p = Prefix::v4([10, 0, 0, 5], 24).unwrap();
        assert_eq!(p.addr_v4(), Some([10, 0, 0, 0]));
        assert_eq!(p.len(), 24);
        assert!(p.is_v4());
        assert_eq!(p.family(), Family::V4);
        let p2 = Prefix::v4([192, 168, 1, 130], 28).unwrap();
        assert_eq!(p2.addr_v4(), Some([192, 168, 1, 128]));
    }

    #[test]
    fn prefix_v4_rejects_long_len() {
        assert_eq!(
            Prefix::v4([10, 0, 0, 0], 33).unwrap_err(),
            RipsError::InvalidCidr {
                reason: "ipv4 prefix length out of range"
            }
        );
    }

    #[test]
    fn prefix_v6_masks_host_bits() {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[15] = 0xcd;
        let p = Prefix::v6(addr, 64).unwrap();
        assert!(!p.is_v4());
        assert_eq!(p.family(), Family::V6);
        assert_eq!(p.len(), 64);
        assert_eq!(p.addr_bytes()[0], 0x20);
        assert_eq!(p.addr_bytes()[7], 0x00);
        assert_eq!(p.addr_bytes()[15], 0x00);
        assert_eq!(p.addr_v4(), None);
    }

    #[test]
    fn prefix_v6_rejects_long_len() {
        assert_eq!(
            Prefix::v6([0u8; 16], 129).unwrap_err(),
            RipsError::InvalidCidr {
                reason: "ipv6 prefix length out of range"
            }
        );
    }

    #[test]
    fn default_prefixes_distinct_families() {
        let v4 = Prefix::default_v4();
        let v6 = Prefix::default_v6();
        assert!(v4.is_v4());
        assert!(!v6.is_v4());
        assert_ne!(v4, v6);
        assert_eq!(v4.len(), 0);
        assert_eq!(v6.len(), 0);
    }

    // ---- containment ----

    #[test]
    fn contains_v4_basic() {
        let p = Prefix::v4([10, 0, 0, 0], 8).unwrap();
        assert!(p.contains_v4([10, 1, 2, 3]));
        assert!(!p.contains_v4([11, 0, 0, 0]));
        let p24 = Prefix::v4([192, 168, 1, 0], 24).unwrap();
        assert!(p24.contains_v4([192, 168, 1, 255]));
        assert!(!p24.contains_v4([192, 168, 2, 0]));
    }

    #[test]
    fn contains_v4_bit_boundaries() {
        // /12: boundary inside a byte.
        let p = Prefix::v4([172, 16, 0, 0], 12).unwrap();
        assert!(p.contains_v4([172, 31, 255, 255]));
        assert!(!p.contains_v4([172, 32, 0, 0]));
        assert!(!p.contains_v4([172, 15, 255, 255]));
        // /31 and /32.
        let p31 = Prefix::v4([10, 0, 0, 0], 31).unwrap();
        assert!(p31.contains_v4([10, 0, 0, 0]));
        assert!(p31.contains_v4([10, 0, 0, 1]));
        assert!(!p31.contains_v4([10, 0, 0, 2]));
        let p32 = Prefix::v4([10, 0, 0, 7], 32).unwrap();
        assert!(p32.contains_v4([10, 0, 0, 7]));
        assert!(!p32.contains_v4([10, 0, 0, 6]));
        // /0 contains everything.
        let p0 = Prefix::default_v4();
        assert!(p0.contains_v4([1, 2, 3, 4]));
        assert!(p0.contains_v4([255, 255, 255, 255]));
    }

    #[test]
    fn contains_v6_basic() {
        let mut net = [0u8; 16];
        net[0] = 0x20;
        net[1] = 0x01;
        let p = Prefix::v6(net, 32).unwrap();
        let mut inside = [0u8; 16];
        inside[0] = 0x20;
        inside[1] = 0x01;
        inside[15] = 0xff;
        assert!(p.contains_v6(inside));
        let mut outside = [0u8; 16];
        outside[0] = 0x20;
        outside[1] = 0x02;
        assert!(!p.contains_v6(outside));
        // Families never mix.
        assert!(!p.contains_v4([10, 0, 0, 0]));
        let p4 = Prefix::default_v4();
        let mut v6addr = [0u8; 16];
        v6addr[0] = 1;
        assert!(!p4.contains_v6(v6addr));
    }

    #[test]
    fn contains_v6_link_local() {
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        let p = Prefix::v6(ll, 64).unwrap();
        let mut host = [0u8; 16];
        host[0] = 0xfe;
        host[1] = 0x80;
        host[15] = 1;
        assert!(p.contains_v6(host));
        host[1] = 0x81; // still FE80::/10 but outside /64
        assert!(!p.contains_v6(host));
    }

    // ---- IPv4 CIDR parsing ----

    #[test]
    fn parse_v4_valid() {
        let p = Prefix::parse_v4("10.0.0.0/8").unwrap();
        assert_eq!(p.addr_v4(), Some([10, 0, 0, 0]));
        assert_eq!(p.len(), 8);
        let p2 = Prefix::parse_v4("198.18.0.1/30").unwrap();
        assert_eq!(p2.addr_v4(), Some([198, 18, 0, 0]));
        assert!(Prefix::parse_v4("0.0.0.0/0").is_ok());
        assert!(Prefix::parse_v4("255.255.255.255/32").is_ok());
    }

    #[test]
    fn parse_v4_invalid() {
        assert_eq!(
            Prefix::parse_v4("10.0.0.0").unwrap_err(),
            RipsError::InvalidCidr {
                reason: "missing /len suffix"
            }
        );
        assert!(Prefix::parse_v4("10.0.0/8").is_err());
        assert!(Prefix::parse_v4("10.0.0.0.5/8").is_err());
        assert!(Prefix::parse_v4("256.0.0.0/8").is_err());
        assert!(Prefix::parse_v4("10.0.0.-1/8").is_err());
        assert!(Prefix::parse_v4("10.0.0. /8").is_err());
        assert!(Prefix::parse_v4("10.0.0.0/33").is_err());
        assert!(Prefix::parse_v4("10.0.0.0/").is_err());
        assert!(Prefix::parse_v4("10.0.0.0/x8").is_err());
        assert!(Prefix::parse_v4("/8").is_err());
        assert!(Prefix::parse_v4("").is_err());
        assert!(Prefix::parse_v4("10.0.0.0/0033").is_err()); // 4-digit len
        assert!(Prefix::parse_v4("010.0.0.0/8").is_err()); // leading zero octet
        assert!(Prefix::parse_v4("10.0.00.1/8").is_err());
    }

    // ---- IPv6 CIDR parsing ----

    #[test]
    fn parse_v6_full_form() {
        let p = Prefix::parse_v6("2001:0db8:0000:0000:0000:0000:0000:0001/128").unwrap();
        let addr = p.addr_bytes();
        assert_eq!(addr[0], 0x20);
        assert_eq!(addr[1], 0x01);
        assert_eq!(addr[2], 0x0d);
        assert_eq!(addr[3], 0xb8);
        assert_eq!(addr[15], 0x01);
        assert_eq!(p.len(), 128);
    }

    #[test]
    fn parse_v6_compression_forms() {
        // Leading ::
        let p = Prefix::parse_v6("::1/128").unwrap();
        let mut want = [0u8; 16];
        want[15] = 1;
        assert_eq!(p.addr_bytes(), &want[..]);
        // Middle ::
        let p = Prefix::parse_v6("2001:db8::1/128").unwrap();
        let addr = p.addr_bytes();
        assert_eq!(addr[0], 0x20);
        assert_eq!(addr[1], 0x01);
        assert_eq!(addr[2], 0x0d);
        assert_eq!(addr[3], 0xb8);
        assert_eq!(addr[14], 0);
        assert_eq!(addr[15], 1);
        // Trailing ::
        let p = Prefix::parse_v6("fe80::/10").unwrap();
        assert_eq!(p.addr_bytes()[0], 0xfe);
        assert_eq!(p.addr_bytes()[1], 0x80);
        assert_eq!(p.len(), 10);
        // All zeros.
        let p = Prefix::parse_v6("::/0").unwrap();
        assert_eq!(p.addr_bytes(), &[0u8; 16][..]);
        // Link-local /64: the interface ID is host bits (masked away).
        let p = Prefix::parse_v6("fe80::1/64").unwrap();
        assert_eq!(p.addr_bytes()[0], 0xfe);
        assert_eq!(p.addr_bytes()[1], 0x80);
        assert_eq!(p.addr_bytes()[15], 0);
    }

    #[test]
    fn parse_v6_embedded_ipv4() {
        // ::ffff:192.0.2.1 (v4-mapped).
        let p = Prefix::parse_v6("::ffff:192.0.2.1/128").unwrap();
        let addr = p.addr_bytes();
        assert_eq!(addr[10], 0xff);
        assert_eq!(addr[11], 0xff);
        assert_eq!(addr[12], 192);
        assert_eq!(addr[13], 0);
        assert_eq!(addr[14], 2);
        assert_eq!(addr[15], 1);
        // Mixed form: embedded IPv4 occupies the trailing 32 bits;
        // a /128 prefix keeps them (network bits).
        let p = Prefix::parse_v6("64:ff9b::192.0.2.33/128").unwrap();
        let addr = p.addr_bytes();
        assert_eq!(addr[0], 0x00);
        assert_eq!(addr[1], 0x64);
        assert_eq!(addr[12], 192);
        assert_eq!(addr[15], 33);
        // A /96 prefix masks the embedded tail away (host bits).
        let p = Prefix::parse_v6("64:ff9b::192.0.2.33/96").unwrap();
        assert_eq!(p.addr_bytes()[12], 0);
        // Full form with embedded v4 (no compression): counts as 2 slots.
        let p = Prefix::parse_v6("0:0:0:0:0:ffff:192.0.2.1/128").unwrap();
        assert_eq!(p.addr_bytes()[15], 1);
    }

    #[test]
    fn parse_v6_invalid() {
        // Too many hextets.
        assert!(Prefix::parse_v6("1:2:3:4:5:6:7:8:9/64").is_err());
        // Multiple compressions.
        assert!(Prefix::parse_v6("1::2::3/64").is_err());
        // Empty groups (triple colon).
        assert!(Prefix::parse_v6("1:::2/64").is_err());
        // Leading/trailing single colon.
        assert!(Prefix::parse_v6(":1:2:3:4:5:6:7/64").is_err());
        assert!(Prefix::parse_v6("1:2:3:4:5:6:7:/64").is_err());
        // Invalid hex.
        assert!(Prefix::parse_v6("gggg::1/64").is_err());
        // 5-hextet group.
        assert!(Prefix::parse_v6("12345::1/64").is_err());
        // :: with 8 explicit hextets (nothing to compress).
        assert!(Prefix::parse_v6("1:2:3:4:5:6:7:8::/64").is_err());
        // Bad embedded v4.
        assert!(Prefix::parse_v6("::1.2.3/64").is_err());
        assert!(Prefix::parse_v6("::256.0.0.1/64").is_err());
        assert!(Prefix::parse_v6("::1.2.3.4.5/64").is_err());
        // Embedded v4 not at the end.
        assert!(Prefix::parse_v6("1.2.3.4::/64").is_err());
        assert!(Prefix::parse_v6("::1.2.3.4:5/64").is_err());
        // Missing len.
        assert!(Prefix::parse_v6("2001:db8::1").is_err());
        // len out of range.
        assert!(Prefix::parse_v6("::1/129").is_err());
        // Empty.
        assert!(Prefix::parse_v6("/64").is_err());
        assert!(Prefix::parse_v6("").is_err());
        // Single hextet without compression is not 8 slots.
        assert!(Prefix::parse_v6("1/128").is_err());
    }

    #[test]
    fn parse_v6_hextet_validation() {
        // Uppercase hex accepted.
        let p = Prefix::parse_v6("2001:DB8::1/128").unwrap();
        assert_eq!(p.addr_bytes()[2], 0x0d);
        assert_eq!(p.addr_bytes()[3], 0xb8);
        // All-zero groups with compression at every position.
        assert!(Prefix::parse_v6("::2/128").is_ok());
        assert!(Prefix::parse_v6("2::/128").is_ok());
        assert!(Prefix::parse_v6("2001::/16").is_ok());
    }

    // ---- RouteTable ----

    #[test]
    fn table_lpm_v4() {
        let mut t: RouteTable<&str> = RouteTable::new();
        t.insert(Prefix::parse_v4("0.0.0.0/0").unwrap(), 100, "default");
        t.insert(Prefix::parse_v4("10.0.0.0/8").unwrap(), 100, "ten");
        t.insert(Prefix::parse_v4("10.1.0.0/16").unwrap(), 100, "ten-one");
        t.insert(Prefix::parse_v4("10.1.2.0/24").unwrap(), 100, "ten-one-two");
        assert_eq!(t.lookup_v4([10, 1, 2, 3]), Some(&"ten-one-two"));
        assert_eq!(t.lookup_v4([10, 1, 3, 3]), Some(&"ten-one"));
        assert_eq!(t.lookup_v4([10, 2, 0, 0]), Some(&"ten"));
        assert_eq!(t.lookup_v4([192, 168, 1, 1]), Some(&"default"));
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn table_lpm_v6() {
        let mut t: RouteTable<&str> = RouteTable::new();
        t.insert(Prefix::parse_v6("::/0").unwrap(), 100, "default");
        t.insert(Prefix::parse_v6("2001:db8::/32").unwrap(), 100, "doc");
        t.insert(Prefix::parse_v6("fe80::/10").unwrap(), 100, "link-local");
        assert_eq!(
            t.lookup_v6({
                let mut a = [0u8; 16];
                a[0] = 0x20;
                a[1] = 0x01;
                a[2] = 0x0d;
                a[3] = 0xb8;
                a[15] = 1;
                a
            }),
            Some(&"doc")
        );
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        assert_eq!(t.lookup_v6(ll), Some(&"link-local"));
        let mut other = [0u8; 16];
        other[0] = 0x20;
        other[1] = 0x02;
        assert_eq!(t.lookup_v6(other), Some(&"default"));
    }

    #[test]
    fn table_families_isolated() {
        let mut t: RouteTable<&str> = RouteTable::new();
        t.insert(Prefix::parse_v4("10.0.0.0/8").unwrap(), 100, "v4-only");
        // The ::/0 default is NOT installed: v6 lookup misses.
        let mut a = [0u8; 16];
        a[0] = 10;
        assert_eq!(t.lookup_v6(a), None);
        assert_eq!(t.lookup_v4([10, 0, 0, 1]), Some(&"v4-only"));
        // v4 default does not swallow v6.
        let mut t2: RouteTable<&str> = RouteTable::new();
        t2.insert(Prefix::default_v4(), 0, "v4-default");
        assert_eq!(t2.lookup_v6([0u8; 16]), None);
        assert_eq!(t2.lookup_v4([0, 0, 0, 0]), Some(&"v4-default"));
    }

    #[test]
    fn table_insert_order_independent() {
        // Insert in reverse specificity: LPM must still pick /24.
        let mut t: RouteTable<u32> = RouteTable::new();
        t.insert(Prefix::parse_v4("10.1.2.0/24").unwrap(), 0, 24);
        t.insert(Prefix::parse_v4("0.0.0.0/0").unwrap(), 0, 0);
        t.insert(Prefix::parse_v4("10.1.0.0/16").unwrap(), 0, 16);
        assert_eq!(t.lookup_v4([10, 1, 2, 9]), Some(&24));
        assert_eq!(t.lookup_v4([10, 1, 3, 9]), Some(&16));
        assert_eq!(t.lookup_v4([10, 9, 0, 0]), Some(&0));
    }

    #[test]
    fn table_metric_policy() {
        let mut t: RouteTable<&str> = RouteTable::new();
        let p = Prefix::parse_v4("10.0.0.0/8").unwrap();
        t.insert(p, 100, "high-metric");
        // Lower metric replaces.
        let replaced = t.insert(p, 50, "low-metric");
        assert_eq!(replaced, Some((p, 100)));
        assert_eq!(t.lookup_v4([10, 0, 0, 1]), Some(&"low-metric"));
        // Higher metric does NOT replace (keeps lower).
        let kept = t.insert(p, 200, "highest");
        assert_eq!(kept, Some((p, 50)));
        assert_eq!(t.lookup_v4([10, 0, 0, 1]), Some(&"low-metric"));
        // Equal metric replaces (newest wins).
        let replaced2 = t.insert(p, 50, "equal-newest");
        assert_eq!(replaced2, Some((p, 50)));
        assert_eq!(t.lookup_v4([10, 0, 0, 1]), Some(&"equal-newest"));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn table_masked_prefix_identity() {
        // 10.0.0.5/24 and 10.0.0.0/24 are the SAME prefix (masked).
        let mut t: RouteTable<&str> = RouteTable::new();
        t.insert(Prefix::parse_v4("10.0.0.0/24").unwrap(), 0, "first");
        let replaced = t.insert(Prefix::parse_v4("10.0.0.5/24").unwrap(), 0, "second");
        assert!(replaced.is_some());
        assert_eq!(t.len(), 1);
        assert_eq!(t.lookup_v4([10, 0, 0, 7]), Some(&"second"));
    }

    #[test]
    fn table_default_routes_only() {
        let mut t: RouteTable<&str> = RouteTable::new();
        t.insert(Prefix::default_v4(), 100, "v4-default");
        t.insert(Prefix::default_v6(), 100, "v6-default");
        assert_eq!(t.lookup_v4([8, 8, 8, 8]), Some(&"v4-default"));
        let mut a = [0u8; 16];
        a[0] = 0x20;
        assert_eq!(t.lookup_v6(a), Some(&"v6-default"));
    }

    #[test]
    fn table_clear_and_len() {
        let mut t: RouteTable<u8> = RouteTable::new();
        assert!(t.is_empty());
        t.insert(Prefix::parse_v4("10.0.0.0/8").unwrap(), 0, 1);
        t.insert(Prefix::parse_v6("2001:db8::/32").unwrap(), 0, 2);
        assert_eq!(t.len(), 2);
        t.clear();
        assert!(t.is_empty());
        assert_eq!(t.lookup_v4([10, 0, 0, 1]), None);
    }

    #[test]
    fn table_iter_diagnostics() {
        let mut t: RouteTable<&str> = RouteTable::new();
        t.insert(Prefix::parse_v4("10.0.0.0/8").unwrap(), 5, "a");
        t.insert(Prefix::parse_v4("0.0.0.0/0").unwrap(), 7, "b");
        let items: Vec<_> = t.iter_v4().collect();
        assert_eq!(items.len(), 2);
        // Sorted by length descending: /8 first.
        assert_eq!(items[0].0.len(), 8);
        assert_eq!(items[0].2, &"a");
        assert_eq!(items[0].1, 5);
        assert_eq!(items[1].0.len(), 0);
        assert!(t.iter_v6().next().is_none());
    }

    #[test]
    fn table_empty_lookup() {
        let t: RouteTable<&str> = RouteTable::new();
        assert_eq!(t.lookup_v4([10, 0, 0, 1]), None);
        assert_eq!(t.lookup_v6([0u8; 16]), None);
    }

    #[test]
    fn table_default_is_empty() {
        let t: RouteTable<u8> = RouteTable::default();
        assert!(t.is_empty());
        assert_eq!(t.len(), 0);
        assert_eq!(t.lookup_v4([10, 0, 0, 1]), None);
        assert_eq!(t.lookup_v6([0u8; 16]), None);
    }

    #[test]
    fn table_same_length_tie_order() {
        // Two /24s: only one can contain an address; table order by
        // address ascending is deterministic.
        let mut t: RouteTable<&str> = RouteTable::new();
        t.insert(Prefix::parse_v4("10.0.2.0/24").unwrap(), 0, "two");
        t.insert(Prefix::parse_v4("10.0.1.0/24").unwrap(), 0, "one");
        let items: Vec<_> = t.iter_v4().collect();
        assert_eq!(items[0].2, &"one");
        assert_eq!(items[1].2, &"two");
        assert_eq!(t.lookup_v4([10, 0, 1, 5]), Some(&"one"));
        assert_eq!(t.lookup_v4([10, 0, 2, 5]), Some(&"two"));
    }

    // ---- helpers ----

    #[test]
    fn parse_len_bounds() {
        assert_eq!(parse_len("0", 32).unwrap(), 0);
        assert_eq!(parse_len("32", 32).unwrap(), 32);
        assert!(parse_len("33", 32).is_err());
        assert!(parse_len("", 32).is_err());
        assert!(parse_len("a", 32).is_err());
        assert!(parse_len("128", 32).is_err());
        assert_eq!(parse_len("128", 128).unwrap(), 128);
        assert_eq!(parse_len("007", 32).unwrap(), 7); // leading zeros ok
        assert!(parse_len("0007", 32).is_err()); // 4 digits rejected
    }

    #[test]
    fn parse_octet_bounds() {
        assert_eq!(parse_octet("0").unwrap(), 0);
        assert_eq!(parse_octet("255").unwrap(), 255);
        assert!(parse_octet("256").is_err());
        assert!(parse_octet("").is_err());
        assert!(parse_octet("1a").is_err());
        assert!(parse_octet(" 1").is_err());
        assert!(parse_octet("+1").is_err());
        // Leading zeros rejected (Go netip parity) - including "000".
        assert!(parse_octet("000").is_err());
        assert!(parse_octet("01").is_err());
        assert_eq!(parse_octet("0").unwrap(), 0);
    }

    #[test]
    fn bit_prefix_eq_edge() {
        assert!(bit_prefix_eq(&[0xab, 0xcd], &[0xab, 0xef], 0));
        assert!(bit_prefix_eq(&[0xab, 0xcd], &[0xab, 0xef], 8));
        assert!(!bit_prefix_eq(&[0xab, 0xcd], &[0xab, 0xef], 12));
        // /12: high nibble of byte 1 must match.
        assert!(bit_prefix_eq(&[0x00, 0x1a], &[0x00, 0x1f], 12));
        // 0x20 (nibble 2) vs 0x1f (nibble 1): differ.
        assert!(!bit_prefix_eq(&[0x00, 0x20], &[0x00, 0x1f], 12));
        // /16: both bytes must match exactly.
        assert!(bit_prefix_eq(&[0x20, 0x01], &[0x20, 0x01], 16));
        assert!(!bit_prefix_eq(&[0x20, 0x01], &[0x20, 0x02], 16));
    }
}
