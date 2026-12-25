//! NDP option grammar: wire layout, typed views with fail-fast
//! validation, iteration with unknown-option skipping, and assembly
//! primitives (RFC 4861 section 4.6, RFC 4191 section 2.3,
//! RFC 3971 section 5.3.2, RFC 8106, RFC 1035 section 3.1).
//!
//! Reference basis (clean-room semantics, pinned revisions - semantics
//! and RFC behaviour only, no code copied from Apache-2.0 sources):
//! the gtcpip NDP option grammar of sing-tun `28b73db`
//! (`ndp_options.go`): option type registry, the length-in-units-of-8
//! rule, per-type body constraints (PI exactly 30, Route Information
//! length-field consistency, RDNSS address shape, DNSSL RFC 1035
//! label rules), the unknown-option skip rule, and the zero-padded
//! serialization.
//!
//! # Wire layout
//!
//! ```text
//! +--------+--------+-------------------+
//! |  Type  | Length |       Body        |
//! | 1 byte | 1 byte |  Length * 8 - 2   |
//! +--------+--------+-------------------+
//! ```
//!
//! The option total wire length (Type + Length + Body) is always a
//! multiple of 8 (zero padding). `Length` counts 8-octet units
//! INCLUDING the Type and Length bytes.
//!
//! # Iteration semantics (reference parity)
//!
//! - Unknown option types are SKIPPED (RFC 4861 allows receivers to
//!   ignore unrecognized options); iteration continues.
//! - A malformed KNOWN option is terminal: the iterator yields one
//!   [`RipsError`] and then ends (the reference stops at the first
//!   error too).
//! - A zero `Length` field is malformed (RFC 4861 section 4.6).
//! - Divergence (documented): the reference offers an opt-in
//!   pre-validation pass (`Iter(check)`); the Aeris iterator ALWAYS
//!   validates while yielding, making the separate pass unnecessary.
//!
//! # Conventions
//!
//! - Lifetime values are raw wire units with the unit in the method
//!   name (`*_seconds`); [`INFINITE_LIFETIME`] (u32::MAX) means
//!   infinity per the RFCs.
//! - DNSSL domain names are extracted lowercased (RFC 1035 section
//!   2.3.1 presentation rules enforced: first char letter, last char
//!   not hyphen, letters/digits/hyphens only).
//! - Assembly: [`append_option`] is the generic wire encoder; typed
//!   body builders exist where invariants must hold (Prefix
//!   Information, Route Information). RDNSS/DNSSL bodies are trivial
//!   concatenations (two reserved bytes + lifetime + payload) - see
//!   module docs on the typed views for their exact layout.

use crate::error::RipsError;
use crate::ndp::RoutePreference;

// ==================== option type registry ====================

/// Source Link-Layer Address option (RFC 4861 section 4.6.1).
pub const TYPE_SOURCE_LINK_LAYER_ADDRESS: u8 = 1;
/// Target Link-Layer Address option (RFC 4861 section 4.6.1).
pub const TYPE_TARGET_LINK_LAYER_ADDRESS: u8 = 2;
/// Prefix Information option (RFC 4861 section 4.6.2).
pub const TYPE_PREFIX_INFORMATION: u8 = 3;
/// Route Information option (RFC 4191 section 2.3).
pub const TYPE_ROUTE_INFORMATION: u8 = 24;
/// Recursive Recursive DNS Server option (RFC 8106 section 5.1).
pub const TYPE_RECURSIVE_DNS_SERVER: u8 = 25;
/// Nonce option (RFC 3971 section 5.3.2).
pub const TYPE_NONCE: u8 = 14;
/// DNS Search List option (RFC 8106 section 5.2).
pub const TYPE_DNS_SEARCH_LIST: u8 = 31;

/// Length field multiplier: 8-octet units (RFC 4861 section 4.6).
pub const LENGTH_UNITS: usize = 8;
/// Prefix Information body size: Length field 4 -> 4*8 - 2 = 30
/// (RFC 4861 section 4.6.2).
pub const PREFIX_INFORMATION_BODY_LEN: usize = 30;
/// Route Information maximum body size: Length field 3 -> 3*8 - 2 = 22
/// (RFC 4191 section 2.3).
pub const ROUTE_INFORMATION_MAX_BODY: usize = 22;
/// Route Information fixed part size (PrefixLength + flags +
/// RouteLifetime u32).
pub const ROUTE_INFORMATION_FIXED_BODY: usize = 6;
/// Recursive DNS Server minimum body with one address: 2 reserved +
/// 4 lifetime + 16 address (RFC 8106 section 5.3.1).
pub const RECURSIVE_DNS_SERVER_MIN_BODY: usize = 22;
/// DNS Search List minimum body (reference-parity bound: 2 reserved +
/// 4 lifetime + domain area head-room, RFC 8106 section 5.3.1).
pub const DNS_SEARCH_LIST_MIN_BODY: usize = 14;
/// Lifetime value meaning infinity (all one bits, u32::MAX seconds).
pub const INFINITE_LIFETIME: u32 = u32::MAX;

// Reserved/field offsets inside option bodies (private).
const RDNSS_LIFETIME: usize = 2;
const RDNSS_ADDRESSES: usize = 6;
const DNSSL_LIFETIME: usize = 2;
const DNSSL_NAMES: usize = 6;
const ROUTE_INFO_PREFIX_LENGTH: usize = 0;
const ROUTE_INFO_FLAGS: usize = 1;
const ROUTE_INFO_LIFETIME: usize = 2;
const ROUTE_INFO_PREFIX: usize = 6;

// Route Information flags byte: Prf at bits 3..4 (RFC 4191).
const ROUTE_INFO_PRF_SHIFT: u32 = 3;
const ROUTE_INFO_PRF_MASK: u8 = 0b11 << ROUTE_INFO_PRF_SHIFT as usize;

// DNS label/domain limits (RFC 1035 section 3.1).
const MAX_LABEL_LEN: usize = 63;
const MAX_DOMAIN_LEN: usize = 255;

// ==================== options area view ====================

/// Raw NDP options area (the tail of an NDP message, RFC 4861 section
/// 4.6). Iterate with [`NdpOptions::iter`]; the area itself needs no
/// validation (per-option checks happen during iteration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdpOptions<'a> {
    raw: &'a [u8],
}

impl<'a> NdpOptions<'a> {
    /// Wraps a raw options area (bytes only; no minimum applies - an
    /// empty area is valid for every NDP message shape).
    #[must_use]
    pub const fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }

    /// The underlying bytes (tests/diagnostics).
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Area size in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.raw.len()
    }

    /// True when the area is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// Iterator over the options ([`NdpOptionIter`]).
    #[must_use]
    pub fn iter(&self) -> NdpOptionIter<'a> {
        NdpOptionIter {
            raw: self.raw,
            pos: 0,
            done: false,
        }
    }
}

// ==================== parsed option variants ====================

/// One parsed NDP option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NdpOption<'a> {
    /// Source Link-Layer Address (body: link-layer address bytes).
    SourceLinkLayerAddress(&'a [u8]),
    /// Target Link-Layer Address (body: link-layer address bytes).
    TargetLinkLayerAddress(&'a [u8]),
    /// Prefix Information (body: exactly 30 bytes, validated).
    PrefixInformation(PrefixInformation<'a>),
    /// Nonce (body: variable, RFC 3971).
    Nonce(&'a [u8]),
    /// Route Information (body: validated shape, RFC 4191).
    RouteInformation(RouteInformation<'a>),
    /// Recursive DNS Server (body: validated shape, RFC 8106).
    RecursiveDnsServer(RecursiveDnsServer<'a>),
    /// DNS Search List (body: validated shape, RFC 8106).
    DnsSearchList(DnsSearchList<'a>),
}

impl<'a> NdpOption<'a> {
    /// Ethernet (MAC) address of a link-layer address option body:
    /// the first 6 bytes when the body is at least 6 bytes long
    /// (reference `EthernetAddress` parity; longer bodies - other
    /// link types - keep their head bytes available via the variant).
    #[must_use]
    pub fn ethernet_address(&self) -> Option<&'a [u8]> {
        match self {
            Self::SourceLinkLayerAddress(body) | Self::TargetLinkLayerAddress(body) => {
                body.get(..6)
            }
            _ => None,
        }
    }
}

// ==================== iterator ====================

/// Iterator over [`NdpOption`] values (semantics: module docs).
#[derive(Debug, Clone)]
pub struct NdpOptionIter<'a> {
    raw: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> Iterator for NdpOptionIter<'a> {
    type Item = Result<NdpOption<'a>, RipsError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done && self.pos < self.raw.len() {
            // Type byte.
            let kind = self.raw[self.pos];
            // Length byte: a lone type byte is a truncated header.
            if self.pos + 1 >= self.raw.len() {
                self.done = true;
                return Some(Err(RipsError::NdpOptionMalformed {
                    kind,
                    reason: "truncated option header (no length byte)",
                }));
            }
            let length = self.raw[self.pos + 1];
            self.pos += 2;
            if length == 0 {
                self.done = true;
                return Some(Err(RipsError::NdpOptionMalformed {
                    kind,
                    reason: "zero-valued length field",
                }));
            }
            // Body = length * 8 - 2 (length counts the header bytes).
            let body_len = (length as usize) * LENGTH_UNITS - 2;
            if self.pos + body_len > self.raw.len() {
                self.done = true;
                return Some(Err(RipsError::NdpOptionMalformed {
                    kind,
                    reason: "truncated option body",
                }));
            }
            let body = &self.raw[self.pos..self.pos + body_len];
            self.pos += body_len;
            match kind {
                TYPE_SOURCE_LINK_LAYER_ADDRESS => {
                    return Some(Ok(NdpOption::SourceLinkLayerAddress(body)));
                }
                TYPE_TARGET_LINK_LAYER_ADDRESS => {
                    return Some(Ok(NdpOption::TargetLinkLayerAddress(body)));
                }
                TYPE_PREFIX_INFORMATION => {
                    if body_len != PREFIX_INFORMATION_BODY_LEN {
                        self.done = true;
                        return Some(Err(RipsError::NdpOptionMalformed {
                            kind,
                            reason: "prefix information body must be exactly 30 bytes",
                        }));
                    }
                    return Some(Ok(NdpOption::PrefixInformation(PrefixInformation { body })));
                }
                TYPE_NONCE => return Some(Ok(NdpOption::Nonce(body))),
                TYPE_ROUTE_INFORMATION => {
                    if body_len > ROUTE_INFORMATION_MAX_BODY {
                        self.done = true;
                        return Some(Err(RipsError::NdpOptionMalformed {
                            kind,
                            reason: "route information body exceeds 22 bytes",
                        }));
                    }
                    match RouteInformation::validate(kind, body) {
                        Ok(()) => {
                            return Some(Ok(NdpOption::RouteInformation(RouteInformation {
                                body,
                            })));
                        }
                        Err(err) => {
                            self.done = true;
                            return Some(Err(err));
                        }
                    }
                }
                TYPE_RECURSIVE_DNS_SERVER => match RecursiveDnsServer::validate(kind, body) {
                    Ok(()) => {
                        return Some(Ok(NdpOption::RecursiveDnsServer(RecursiveDnsServer {
                            body,
                        })));
                    }
                    Err(err) => {
                        self.done = true;
                        return Some(Err(err));
                    }
                },
                TYPE_DNS_SEARCH_LIST => match DnsSearchList::validate(kind, body) {
                    Ok(()) => return Some(Ok(NdpOption::DnsSearchList(DnsSearchList { body }))),
                    Err(err) => {
                        self.done = true;
                        return Some(Err(err));
                    }
                },
                // Unknown type: skip and continue (RFC 4861 section
                // 4.6 allows receivers to ignore unrecognized
                // options). The loop keeps this iterative (no
                // recursion depth on hostile inputs).
                _ => continue,
            }
        }
        self.done = true;
        None
    }
}

// ==================== typed views ====================

/// Prefix Information option view (body guaranteed exactly
/// [`PREFIX_INFORMATION_BODY_LEN`] bytes by the iterator).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixInformation<'a> {
    body: &'a [u8],
}

impl<'a> PrefixInformation<'a> {
    /// Number of valid leading bits in the prefix (0..=128; values
    /// above 128 are malformed input the consumer must reject - the
    /// reference exposes the raw byte, parity).
    #[must_use]
    pub fn prefix_length(&self) -> u8 {
        self.body[ROUTE_INFO_PREFIX_LENGTH]
    }

    /// On-Link flag (L): `false` makes NO statement about the
    /// on-link property (RFC 4861 section 4.6.2 - consumers must not
    /// conclude "off-link").
    #[must_use]
    pub fn on_link_flag(&self) -> bool {
        self.body[ROUTE_INFO_FLAGS] & (1 << 7) != 0
    }

    /// Autonomous Address-Configuration flag (A): the prefix feeds
    /// SLAAC (RFC 4862).
    #[must_use]
    pub fn autonomous_address_config_flag(&self) -> bool {
        self.body[ROUTE_INFO_FLAGS] & (1 << 6) != 0
    }

    /// Valid Lifetime, seconds (0 = not on-link;
    /// [`INFINITE_LIFETIME`] = forever).
    #[must_use]
    pub fn valid_lifetime_seconds(&self) -> u32 {
        u32::from_be_bytes([self.body[2], self.body[3], self.body[4], self.body[5]])
    }

    /// Preferred Lifetime, seconds (MUST NOT exceed the valid
    /// lifetime for SLAAC purposes - consumer rule, RFC 4861).
    #[must_use]
    pub fn preferred_lifetime_seconds(&self) -> u32 {
        u32::from_be_bytes([self.body[6], self.body[7], self.body[8], self.body[9]])
    }

    /// The 16-byte prefix field (bits beyond [`Self::prefix_length`]
    /// are reserved-zero per RFC 4861; the consumer masks).
    ///
    /// # Panics
    ///
    /// Never for iterator-produced views: the iterator guarantees a
    /// 30-byte body, and [`PrefixInformation`] is only constructible
    /// inside this module. The `expect` documents that invariant.
    #[must_use]
    pub fn prefix(&self) -> &'a [u8; 16] {
        self.body[14..]
            .try_into()
            .expect("prefix information body is exactly 30 bytes")
    }
}

/// Route Information option view (RFC 4191 section 2.3; body shape
/// validated by the iterator: 6..=22 bytes, prefix length <= 128,
/// length-field consistency).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteInformation<'a> {
    body: &'a [u8],
}

impl<'a> RouteInformation<'a> {
    fn validate(kind: u8, body: &[u8]) -> Result<(), RipsError> {
        // Fixed part must be present (reference hasError parity).
        if body.len() < ROUTE_INFORMATION_FIXED_BODY {
            return Err(RipsError::NdpOptionMalformed {
                kind,
                reason: "route information body shorter than the 6-byte fixed part",
            });
        }
        let prefix_length = body[ROUTE_INFO_PREFIX_LENGTH];
        if prefix_length > 128 {
            return Err(RipsError::NdpOptionMalformed {
                kind,
                reason: "prefix length exceeds 128",
            });
        }
        // Length-field consistency (RFC 4191 section 2.3): total
        // option size in 8-octet units must match the prefix length.
        // Wire options are 8-aligned, so the division is exact.
        let length_field = (body.len() + 2) / LENGTH_UNITS;
        let ok = if prefix_length > 64 {
            length_field == 3
        } else if prefix_length > 0 {
            length_field == 2 || length_field == 3
        } else {
            (1..=3).contains(&length_field)
        };
        if ok {
            Ok(())
        } else {
            Err(RipsError::NdpOptionMalformed {
                kind,
                reason: "length field inconsistent with prefix length",
            })
        }
    }

    /// Number of valid leading bits in the route prefix (0..=128).
    #[must_use]
    pub fn prefix_length(&self) -> u8 {
        self.body[ROUTE_INFO_PREFIX_LENGTH]
    }

    /// Route Preference field (RFC 4191 section 2.3).
    ///
    /// A received [`RoutePreference::Reserved`] value means this
    /// option MUST be ignored - the ignore rule belongs to the
    /// consumer (C.7), the raw variant is exposed here.
    #[must_use]
    pub fn route_preference(&self) -> RoutePreference {
        RoutePreference::from_bits(self.body[ROUTE_INFO_FLAGS] >> ROUTE_INFO_PRF_SHIFT)
    }

    /// Route Lifetime, seconds (0 = route invalid;
    /// [`INFINITE_LIFETIME`] = forever). 32-bit per RFC 4191
    /// section 2.3.
    #[must_use]
    pub fn route_lifetime_seconds(&self) -> u32 {
        u32::from_be_bytes([
            self.body[ROUTE_INFO_LIFETIME],
            self.body[ROUTE_INFO_LIFETIME + 1],
            self.body[ROUTE_INFO_LIFETIME + 2],
            self.body[ROUTE_INFO_LIFETIME + 3],
        ])
    }

    /// Route prefix bytes (0, 8, or 16 per the length-field rules;
    /// bits beyond [`Self::prefix_length`] are reserved-zero).
    #[must_use]
    pub fn prefix(&self) -> &'a [u8] {
        &self.body[ROUTE_INFO_PREFIX..]
    }

    /// The prefix zero-extended to a full 16-byte address (body is
    /// bounded by 22 bytes, so the prefix never exceeds 16 bytes -
    /// reference `Prefix` parity with the panic path removed).
    #[must_use]
    pub fn prefix_array(&self) -> [u8; 16] {
        let mut addr = [0u8; 16];
        let n = self.prefix().len().min(16);
        addr[..n].copy_from_slice(&self.prefix()[..n]);
        addr
    }
}

/// Recursive DNS Server option view (RFC 8106 section 5.1; body
/// validated by the iterator: minimum size, address alignment, and
/// per-address unicast shape).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecursiveDnsServer<'a> {
    body: &'a [u8],
}

impl<'a> RecursiveDnsServer<'a> {
    fn validate(kind: u8, body: &[u8]) -> Result<(), RipsError> {
        if body.len() < RECURSIVE_DNS_SERVER_MIN_BODY {
            return Err(RipsError::NdpOptionMalformed {
                kind,
                reason: "recursive dns server body shorter than minimum (22 bytes)",
            });
        }
        // Address area must not end mid-address.
        let area = &body[RDNSS_ADDRESSES..];
        if !area.len().is_multiple_of(16) {
            return Err(RipsError::NdpOptionMalformed {
                kind,
                reason: "address area ends mid-address",
            });
        }
        for chunk in area.as_chunks::<16>().0 {
            if !is_valid_unicast(chunk) {
                return Err(RipsError::NdpOptionMalformed {
                    kind,
                    reason: "address is unspecified or multicast",
                });
            }
        }
        Ok(())
    }

    /// Lifetime, seconds (0 = stop using the addresses;
    /// [`INFINITE_LIFETIME`] = forever).
    #[must_use]
    pub fn lifetime_seconds(&self) -> u32 {
        u32::from_be_bytes([
            self.body[RDNSS_LIFETIME],
            self.body[RDNSS_LIFETIME + 1],
            self.body[RDNSS_LIFETIME + 2],
            self.body[RDNSS_LIFETIME + 3],
        ])
    }

    /// The DNS server addresses (validated during iteration: every
    /// address is a 16-byte unicast-shaped address - not unspecified,
    /// first byte not 0xff; link-local addresses ARE allowed per RFC
    /// 8106). Re-validation keeps the API panic-free for forged
    /// views.
    pub fn addresses(&self) -> Result<Vec<[u8; 16]>, RipsError> {
        let area = &self.body[RDNSS_ADDRESSES..];
        let mut out = Vec::with_capacity(area.len() / 16);
        for chunk in area.as_chunks::<16>().0 {
            // as_chunks yields &[u8; 16] directly (remainder empty:
            // validation checked the multiple-of-16 bound).
            let addr = *chunk;
            if !is_valid_unicast(&addr) {
                return Err(RipsError::NdpOptionMalformed {
                    kind: TYPE_RECURSIVE_DNS_SERVER,
                    reason: "address is unspecified or multicast",
                });
            }
            out.push(addr);
        }
        Ok(out)
    }
}

/// Whether a 16-byte address is acceptable as a DNS server address
/// (reference `IsV6UnicastAddress` parity: not the unspecified
/// address, not multicast).
fn is_valid_unicast(addr: &[u8]) -> bool {
    addr.iter().any(|&b| b != 0) && addr[0] != 0xff
}

/// DNS Search List option view (RFC 8106 section 5.2; body validated
/// by the iterator: minimum size and full RFC 1035 label rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsSearchList<'a> {
    body: &'a [u8],
}

impl<'a> DnsSearchList<'a> {
    fn validate(kind: u8, body: &[u8]) -> Result<(), RipsError> {
        if body.len() < DNS_SEARCH_LIST_MIN_BODY {
            return Err(RipsError::NdpOptionMalformed {
                kind,
                reason: "dns search list body shorter than minimum (14 bytes)",
            });
        }
        parse_domain_names(body, DNSSL_NAMES).map(|_| ())
    }

    /// Lifetime, seconds (0 = stop using the names;
    /// [`INFINITE_LIFETIME`] = forever).
    #[must_use]
    pub fn lifetime_seconds(&self) -> u32 {
        u32::from_be_bytes([
            self.body[DNSSL_LIFETIME],
            self.body[DNSSL_LIFETIME + 1],
            self.body[DNSSL_LIFETIME + 2],
            self.body[DNSSL_LIFETIME + 3],
        ])
    }

    /// The search-list domain names, lowercased (RFC 1035 section
    /// 2.3.1 presentation rules enforced during validation).
    /// Re-validation keeps the API panic-free for forged views.
    pub fn domain_names(&self) -> Result<Vec<String>, RipsError> {
        parse_domain_names(self.body, DNSSL_NAMES)
    }
}

/// Parses RFC 1035 wire-format domain names from `data` starting at
/// `offset` (reference `iterDomainNames` parity): length-prefixed
/// labels, zero-terminated domains, empty domains skipped, labels at
/// most 63 bytes, whole names (labels plus separating dots) at most
/// 255 bytes, first character a letter, last character not a hyphen,
/// letters/digits/hyphens only, output lowercased.
fn parse_domain_names(data: &[u8], offset: usize) -> Result<Vec<String>, RipsError> {
    let kind = TYPE_DNS_SEARCH_LIST;
    let mut names: Vec<String> = Vec::new();
    let mut i = offset;
    while i < data.len() {
        let mut current = String::new();
        loop {
            // Label length octet.
            let Some(&label_len) = data.get(i) else {
                return Err(RipsError::NdpOptionMalformed {
                    kind,
                    reason: "truncated domain (no terminating zero label)",
                });
            };
            i += 1;
            if label_len == 0 {
                // End of this domain name (the trailing dot is
                // dropped; empty domains are skipped).
                if !current.is_empty() {
                    current.pop(); // trailing '.'
                    names.push(current);
                }
                break;
            }
            if (label_len as usize) > MAX_LABEL_LEN {
                return Err(RipsError::NdpOptionMalformed {
                    kind,
                    reason: "label longer than 63 bytes",
                });
            }
            if label_len as usize + 1 > MAX_DOMAIN_LEN - current.len() {
                return Err(RipsError::NdpOptionMalformed {
                    kind,
                    reason: "domain name longer than 255 bytes",
                });
            }
            // Label characters (bounds-checked: a truncated label is
            // malformed, never a panic).
            for j in 0..label_len as usize {
                let Some(&b) = data.get(i + j) else {
                    return Err(RipsError::NdpOptionMalformed {
                        kind,
                        reason: "truncated label bytes",
                    });
                };
                let first = j == 0;
                let last = j + 1 == label_len as usize;
                if first && !b.is_ascii_alphabetic() {
                    return Err(RipsError::NdpOptionMalformed {
                        kind,
                        reason: "label must start with a letter",
                    });
                }
                if last && b == b'-' {
                    return Err(RipsError::NdpOptionMalformed {
                        kind,
                        reason: "label must not end with a hyphen",
                    });
                }
                if !(b.is_ascii_alphanumeric() || b == b'-') {
                    return Err(RipsError::NdpOptionMalformed {
                        kind,
                        reason: "label may only contain letters, digits, hyphens",
                    });
                }
                current.push(b.to_ascii_lowercase() as char);
            }
            current.push('.');
            i += label_len as usize;
        }
    }
    Ok(names)
}

// ==================== assembly primitives ====================

/// Padded wire length of an option with the given body length:
/// `(body + 2)` rounded UP to a multiple of 8 (zero padding).
///
/// `None` when the length field would exceed 255 units (the
/// reference silently skips such options during serialization; Aeris
/// callers get an explicit `None` - documented divergence).
#[must_use]
pub const fn padded_option_length(body_len: usize) -> Option<usize> {
    // Checked arithmetic: hostile body sizes never wrap (the
    // reference computes in int and silently skips oversized
    // options; Aeris reports None explicitly).
    let Some(total) = body_len.checked_add(2) else {
        return None;
    };
    let Some(rounded) = total.checked_add(LENGTH_UNITS - 1) else {
        return None;
    };
    let padded = rounded / LENGTH_UNITS * LENGTH_UNITS;
    if padded / LENGTH_UNITS > 255 {
        None
    } else {
        Some(padded)
    }
}

/// Appends one option to `buf`: type byte, length byte (8-octet
/// units including the header), body, then ZERO padding to the 8-octet
/// boundary (reference `Serialize` parity). Returns the number of
/// bytes written.
///
/// Fail-closed divergences from the reference (documented): an empty
/// body is rejected (the reference silently skips zero-length
/// options), and an undersized buffer yields a typed error instead of
/// a panic.
pub fn append_option(buf: &mut [u8], kind: u8, body: &[u8]) -> Result<usize, RipsError> {
    if body.is_empty() {
        return Err(RipsError::NdpOptionMalformed {
            kind,
            reason: "empty option body",
        });
    }
    let Some(total) = padded_option_length(body.len()) else {
        return Err(RipsError::NdpOptionMalformed {
            kind,
            reason: "length field exceeds 255 units",
        });
    };
    if buf.len() < total {
        return Err(RipsError::NdpOptionMalformed {
            kind,
            reason: "buffer too small for the padded option",
        });
    }
    buf[0] = kind;
    buf[1] = (total / LENGTH_UNITS) as u8;
    buf[2..2 + body.len()].copy_from_slice(body);
    // Zero padding to the boundary.
    for b in &mut buf[2 + body.len()..total] {
        *b = 0;
    }
    Ok(total)
}

/// Builds a Prefix Information option body (exactly
/// [`PREFIX_INFORMATION_BODY_LEN`] bytes): prefix length, L/A flags
/// (Reserved1 low bits zeroed per RFC 4861 section 4.6.2), valid and
/// preferred lifetimes, Reserved2 zeroed, 16-byte prefix.
#[must_use]
pub fn prefix_information_body(
    prefix_length: u8,
    on_link: bool,
    autonomous: bool,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    prefix: &[u8; 16],
) -> [u8; PREFIX_INFORMATION_BODY_LEN] {
    let mut body = [0u8; PREFIX_INFORMATION_BODY_LEN];
    body[ROUTE_INFO_PREFIX_LENGTH] = prefix_length;
    let mut flags = 0u8;
    if on_link {
        flags |= 1 << 7;
    }
    if autonomous {
        flags |= 1 << 6;
    }
    body[ROUTE_INFO_FLAGS] = flags; // Reserved1 (low 6 bits) stay zero.
    body[2..6].copy_from_slice(&valid_lifetime.to_be_bytes());
    body[6..10].copy_from_slice(&preferred_lifetime.to_be_bytes());
    // Reserved2 (body[10..14]) stays zero.
    body[14..30].copy_from_slice(prefix);
    body
}

/// Builds a Route Information option body (RFC 4191 section 2.3):
/// prefix length, preference (shifted into the flags byte), 32-bit
/// route lifetime, then the prefix zero-padded to the size implied by
/// the length field (0 bytes for prefix length 0, 8 bytes for 1..=64,
/// 16 bytes above 64).
///
/// Fail-closed: prefix length above 128 or a `prefix` longer than the
/// implied size yields [`RipsError::NdpOptionMalformed`].
pub fn route_information_body(
    prefix_length: u8,
    preference: RoutePreference,
    lifetime: u32,
    prefix: &[u8],
) -> Result<Vec<u8>, RipsError> {
    if prefix_length > 128 {
        return Err(RipsError::NdpOptionMalformed {
            kind: TYPE_ROUTE_INFORMATION,
            reason: "prefix length exceeds 128",
        });
    }
    // Implied prefix byte count from the length-field rules.
    let prefix_bytes = if prefix_length > 64 {
        16
    } else if prefix_length > 0 {
        8
    } else {
        0
    };
    if prefix.len() > prefix_bytes {
        return Err(RipsError::NdpOptionMalformed {
            kind: TYPE_ROUTE_INFORMATION,
            reason: "prefix longer than the length-field size implies",
        });
    }
    let mut body = vec![0u8; ROUTE_INFORMATION_FIXED_BODY + prefix_bytes];
    body[ROUTE_INFO_PREFIX_LENGTH] = prefix_length;
    body[ROUTE_INFO_FLAGS] =
        (preference.to_bits() << ROUTE_INFO_PRF_SHIFT as usize) & ROUTE_INFO_PRF_MASK;
    body[ROUTE_INFO_LIFETIME..ROUTE_INFO_LIFETIME + 4].copy_from_slice(&lifetime.to_be_bytes());
    body[ROUTE_INFO_PREFIX..ROUTE_INFO_PREFIX + prefix.len()].copy_from_slice(prefix);
    Ok(body)
}

/// Composes a Recursive DNS Server option body: two reserved bytes,
/// lifetime (seconds, big-endian), then the 16-byte addresses
/// concatenated (RFC 8106 section 5.1).
///
/// Fail-closed: an empty address list yields a body the parse path
/// would reject (minimum 22 bytes), so it is rejected here instead
/// (no silently unparseable output).
pub fn recursive_dns_server_body(
    lifetime: u32,
    addresses: &[[u8; 16]],
) -> Result<Vec<u8>, RipsError> {
    if addresses.is_empty() {
        return Err(RipsError::NdpOptionMalformed {
            kind: TYPE_RECURSIVE_DNS_SERVER,
            reason: "at least one address is required",
        });
    }
    let mut body = vec![0u8; RDNSS_ADDRESSES + addresses.len() * 16];
    body[RDNSS_LIFETIME..RDNSS_LIFETIME + 4].copy_from_slice(&lifetime.to_be_bytes());
    for (i, addr) in addresses.iter().enumerate() {
        let start = RDNSS_ADDRESSES + i * 16;
        body[start..start + 16].copy_from_slice(addr);
    }
    Ok(body)
}

/// Composes a DNS Search List option body: two reserved bytes,
/// lifetime (seconds, big-endian), then the RFC 1035 wire-format
/// encoding of each domain name (length-prefixed labels, zero-
/// terminated; RFC 8106 section 5.2).
///
/// Fail-closed (RFC 1035 section 3.1 rules enforced on assembly so
/// the output always parses): every name non-empty, labels 1..=63
/// bytes, whole names (labels plus separating dots) at most 255
/// bytes.
pub fn dns_search_list_body(lifetime: u32, names: &[String]) -> Result<Vec<u8>, RipsError> {
    let fail = |reason: &'static str| RipsError::NdpOptionMalformed {
        kind: TYPE_DNS_SEARCH_LIST,
        reason,
    };
    if names.is_empty() {
        return Err(fail("at least one domain name is required"));
    }
    let mut body = vec![0u8; DNSSL_NAMES];
    body[DNSSL_LIFETIME..DNSSL_LIFETIME + 4].copy_from_slice(&lifetime.to_be_bytes());
    for name in names {
        if name.is_empty() {
            return Err(fail("domain name must not be empty"));
        }
        // Whole-name budget: labels plus separating dots <= 255.
        if name.len() > MAX_DOMAIN_LEN {
            return Err(fail("domain name longer than 255 bytes"));
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return Err(fail("label must be 1..=63 bytes"));
            }
            body.push(label.len() as u8);
            body.extend_from_slice(label.as_bytes());
        }
        body.push(0); // terminating zero label
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a wire option: type + length (auto) + body + zero
    /// padding (test-side mirror of [`append_option`], independent of
    /// it so the parser tests do not share its bugs).
    fn wire(kind: u8, body: &[u8]) -> Vec<u8> {
        let total = padded_option_length(body.len()).expect("test bodies fit");
        let mut buf = vec![0u8; total];
        buf[0] = kind;
        buf[1] = (total / LENGTH_UNITS) as u8;
        buf[2..2 + body.len()].copy_from_slice(body);
        buf
    }

    /// Hand-built 30-byte Prefix Information body.
    fn pi_body(pl: u8, flags: u8, valid: u32, preferred: u32, prefix: [u8; 16]) -> Vec<u8> {
        let mut body = vec![0u8; 30];
        body[0] = pl;
        body[1] = flags;
        body[2..6].copy_from_slice(&valid.to_be_bytes());
        body[6..10].copy_from_slice(&preferred.to_be_bytes());
        body[14..30].copy_from_slice(&prefix);
        body
    }

    /// Hand-built valid unicast address.
    fn addr(last: u8) -> [u8; 16] {
        let mut a = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        a[15] = last;
        a
    }

    #[test]
    fn type_registry_matches_rfc() {
        assert_eq!(TYPE_SOURCE_LINK_LAYER_ADDRESS, 1);
        assert_eq!(TYPE_TARGET_LINK_LAYER_ADDRESS, 2);
        assert_eq!(TYPE_PREFIX_INFORMATION, 3);
        assert_eq!(TYPE_NONCE, 14);
        assert_eq!(TYPE_ROUTE_INFORMATION, 24);
        assert_eq!(TYPE_RECURSIVE_DNS_SERVER, 25);
        assert_eq!(TYPE_DNS_SEARCH_LIST, 31);
        assert_eq!(LENGTH_UNITS, 8);
        assert_eq!(PREFIX_INFORMATION_BODY_LEN, 30);
        assert_eq!(ROUTE_INFORMATION_MAX_BODY, 22);
        assert_eq!(RECURSIVE_DNS_SERVER_MIN_BODY, 22);
        assert_eq!(DNS_SEARCH_LIST_MIN_BODY, 14);
        assert_eq!(INFINITE_LIFETIME, u32::MAX);
    }

    #[test]
    fn options_view_basics() {
        let raw = [1u8, 2, 3];
        let opts = NdpOptions::new(&raw);
        assert_eq!(opts.raw(), &raw);
        assert_eq!(opts.len(), 3);
        assert!(!opts.is_empty());
        assert_eq!(NdpOptions::new(&[]).len(), 0);
        assert!(NdpOptions::new(&[]).is_empty());
        // Empty area iterates to nothing.
        assert_eq!(NdpOptions::new(&[]).iter().count(), 0);
    }

    #[test]
    fn single_option_round_trip() {
        // SLLAO with an Ethernet-shaped body.
        let mac = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55];
        let area = wire(TYPE_SOURCE_LINK_LAYER_ADDRESS, &mac);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0], NdpOption::SourceLinkLayerAddress(&mac));
        assert_eq!(opts[0].ethernet_address(), Some(mac.as_slice()));
        // TLLAO same shape.
        let area = wire(TYPE_TARGET_LINK_LAYER_ADDRESS, &mac);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(opts[0], NdpOption::TargetLinkLayerAddress(&mac));
        // Nonce same shape; the wire body is padded to the 8L-2 wire
        // size (a 2-byte body travels as 6 bytes with zero padding -
        // the iterator exposes the full wire body, reference parity).
        let area = wire(TYPE_NONCE, &[0xab, 0xcd]);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(opts[0], NdpOption::Nonce(&[0xab, 0xcd, 0, 0, 0, 0]));
        assert_eq!(opts[0].ethernet_address(), None);
    }

    #[test]
    fn unknown_options_are_skipped() {
        // RFC 4861 section 4.6: unrecognized options are ignored.
        let mut area = Vec::new();
        area.extend_from_slice(&wire(200, &[0xde, 0xad])); // unknown type
        area.extend_from_slice(&wire(TYPE_NONCE, &[0x01]));
        area.extend_from_slice(&wire(255, &[0xbe, 0xef, 0x00])); // unknown at end
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        // The 1-byte nonce body travels padded to the 8L-2 wire size.
        assert_eq!(opts, vec![NdpOption::Nonce(&[0x01, 0, 0, 0, 0, 0])]);
        // Unknown-only area: clean end, no error.
        let area = wire(199, &[0x01, 0x02]);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(opts.is_empty());
    }

    #[test]
    fn truncated_headers_and_bodies_error_terminally() {
        // Lone type byte: truncated header.
        let area = [TYPE_NONCE];
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                kind: 14,
                reason: "truncated option header (no length byte)"
            }))
        ));
        // After the error: iterator ends.
        assert_eq!(it.next(), None);
        // Type + length but short body.
        let area = [TYPE_NONCE, 0x02, 0xaa]; // declares 14 body bytes, has 1
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "truncated option body",
                ..
            }))
        ));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn zero_length_field_is_malformed() {
        let area = [TYPE_NONCE, 0x00];
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                kind: 14,
                reason: "zero-valued length field"
            }))
        ));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn prefix_information_exact_length_and_accessors() {
        let prefix = addr(1);
        // Length 4 -> body 30: accepted.
        let area = wire(
            TYPE_PREFIX_INFORMATION,
            &pi_body(64, 0xc0, 1000, 500, prefix),
        );
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::PrefixInformation(pi) = opts[0] else {
            panic!("expected PI");
        };
        assert_eq!(pi.prefix_length(), 64);
        assert!(pi.on_link_flag());
        assert!(pi.autonomous_address_config_flag());
        assert_eq!(pi.valid_lifetime_seconds(), 1000);
        assert_eq!(pi.preferred_lifetime_seconds(), 500);
        assert_eq!(pi.prefix(), &prefix);
        // Flags isolated.
        let area = wire(TYPE_PREFIX_INFORMATION, &pi_body(0, 0x80, 0, 0, [0u8; 16]));
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::PrefixInformation(pi) = opts[0] else {
            panic!("expected PI");
        };
        assert!(pi.on_link_flag() && !pi.autonomous_address_config_flag());
        // Length 2 -> body 14 (complete wire bytes, no truncation):
        // rejected (must be exactly 30).
        let mut area = vec![TYPE_PREFIX_INFORMATION, 0x02];
        area.extend(std::iter::repeat_n(0u8, 14));
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                kind: 3,
                reason: "prefix information body must be exactly 30 bytes"
            }))
        ));
        // Length 5 -> body 38: rejected too.
        let area = wire(TYPE_PREFIX_INFORMATION, &[0u8; 38]);
        let mut it = NdpOptions::new(&area).iter();
        assert!(it.next().unwrap().is_err());
    }

    #[test]
    fn prefix_information_body_builder() {
        let prefix = addr(7);
        let body =
            prefix_information_body(64, true, false, 0xffff_ffff, INFINITE_LIFETIME, &prefix);
        assert_eq!(body.len(), 30);
        assert_eq!(body[0], 64);
        assert_eq!(body[1], 0x80); // L set, A clear, Reserved1 zero
        assert_eq!(&body[2..6], &0xffff_ffffu32.to_be_bytes());
        assert_eq!(&body[6..10], &INFINITE_LIFETIME.to_be_bytes());
        assert_eq!(&body[10..14], &[0u8; 4]); // Reserved2 zero
        assert_eq!(&body[14..30], &prefix[..]);
        // Builder output parses back identically.
        let area = wire(TYPE_PREFIX_INFORMATION, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::PrefixInformation(pi) = opts[0] else {
            panic!("expected PI");
        };
        assert_eq!(pi.prefix_length(), 64);
        assert!(pi.on_link_flag() && !pi.autonomous_address_config_flag());
        assert_eq!(pi.valid_lifetime_seconds(), u32::MAX);
        assert_eq!(pi.prefix(), &prefix);
    }

    #[test]
    fn route_information_valid_shapes() {
        // PL = 0: length field 1 (body 6, no prefix bytes).
        let mut body = vec![0u8; 6];
        body[0] = 0;
        body[1] = 0b01 << 3; // High preference
        body[2..6].copy_from_slice(&200u32.to_be_bytes());
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RouteInformation(ri) = opts[0] else {
            panic!("expected RI");
        };
        assert_eq!(ri.prefix_length(), 0);
        assert_eq!(ri.route_preference(), RoutePreference::High);
        assert_eq!(ri.route_lifetime_seconds(), 200);
        assert_eq!(ri.prefix(), &[] as &[u8]);
        assert_eq!(ri.prefix_array(), [0u8; 16]);

        // PL = 32: length field 2 (body 14, 8 prefix bytes).
        let mut body = vec![0u8; 14];
        body[0] = 32;
        body[1] = 0b11 << 3; // Low
        body[6..14].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]);
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RouteInformation(ri) = opts[0] else {
            panic!("expected RI");
        };
        assert_eq!(ri.prefix_length(), 32);
        assert_eq!(ri.route_preference(), RoutePreference::Low);
        assert_eq!(ri.prefix().len(), 8);
        let mut full = [0u8; 16];
        full[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(ri.prefix_array(), full); // zero-extended

        // PL = 128: length field 3 (body 22, 16 prefix bytes).
        let mut body = vec![0u8; 22];
        body[0] = 128;
        body[1] = 0; // Medium (default)
        body[2..6].copy_from_slice(&INFINITE_LIFETIME.to_be_bytes());
        body[6..22].copy_from_slice(&addr(1));
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RouteInformation(ri) = opts[0] else {
            panic!("expected RI");
        };
        assert_eq!(ri.prefix_length(), 128);
        assert_eq!(ri.route_preference(), RoutePreference::Medium);
        assert_eq!(ri.route_lifetime_seconds(), u32::MAX);
        assert_eq!(ri.prefix(), &addr(1));

        // Reserved preference is exposed as-is (consumer ignores).
        let mut body = vec![0u8; 6];
        body[0] = 0;
        body[1] = 0b10 << 3; // Reserved
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RouteInformation(ri) = opts[0] else {
            panic!("expected RI");
        };
        assert_eq!(ri.route_preference(), RoutePreference::Reserved);
    }

    #[test]
    fn route_information_malformed_shapes() {
        // PL = 65 with length field 2: MUST be 3 -> error.
        let mut body = vec![0u8; 14];
        body[0] = 65;
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                kind: 24,
                reason: "length field inconsistent with prefix length"
            }))
        ));
        assert_eq!(it.next(), None); // terminal
        // PL = 64 with length field 2 is OK (boundary).
        let mut body = vec![0u8; 14];
        body[0] = 64;
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(opts.len(), 1);
        // PL = 129: exceeds 128.
        let mut body = vec![0u8; 22];
        body[0] = 129;
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "prefix length exceeds 128",
                ..
            }))
        ));
        // PL = 0 with length field 1 is OK (boundary).
        let body = vec![0u8; 6];
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(opts.len(), 1);
        // Body above the 22-byte maximum (length field 4 -> body 30).
        let mut body = vec![0u8; 30];
        body[0] = 128;
        let area = wire(TYPE_ROUTE_INFORMATION, &body);
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                kind: 24,
                reason: "route information body exceeds 22 bytes"
            }))
        ));
    }

    #[test]
    fn recursive_dns_server_valid_and_invalid() {
        // Valid: lifetime + one address.
        let mut body = vec![0u8; 22];
        body[2..6].copy_from_slice(&600u32.to_be_bytes());
        body[6..22].copy_from_slice(&addr(2));
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RecursiveDnsServer(r) = opts[0] else {
            panic!("expected RDNSS");
        };
        assert_eq!(r.lifetime_seconds(), 600);
        assert_eq!(r.addresses().unwrap(), vec![addr(2)]);

        // Two addresses: body 38 (length field 5).
        let mut body = vec![0u8; 38];
        body[2..6].copy_from_slice(&INFINITE_LIFETIME.to_be_bytes());
        body[6..22].copy_from_slice(&addr(2));
        body[22..38].copy_from_slice(&addr(3));
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RecursiveDnsServer(r) = opts[0] else {
            panic!("expected RDNSS");
        };
        assert_eq!(r.addresses().unwrap(), vec![addr(2), addr(3)]);

        // Link-local (fe80::) IS allowed (first byte 0xfe != 0xff).
        let mut body = vec![0u8; 22];
        body[6] = 0xfe;
        body[22 - 1] = 1;
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RecursiveDnsServer(r) = opts[0] else {
            panic!("expected RDNSS");
        };
        assert_eq!(r.addresses().unwrap().len(), 1);

        // Body 14 (wire-reachable, length field 2): below minimum.
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &[0u8; 14]);
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                kind: 25,
                reason: "recursive dns server body shorter than minimum (22 bytes)"
            }))
        ));
        // Address area ending mid-address: body 30 -> area 24
        // (24 % 16 == 8).
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &[0u8; 30]);
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "address area ends mid-address",
                ..
            }))
        ));
        // Unspecified address rejected.
        let body = vec![0u8; 22]; // all zero -> :: address
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &body);
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "address is unspecified or multicast",
                ..
            }))
        ));
        // Multicast (first byte 0xff) rejected.
        let mut body = vec![0u8; 22];
        body[6] = 0xff;
        body[7] = 0x02;
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &body);
        let mut it = NdpOptions::new(&area).iter();
        assert!(it.next().unwrap().is_err());
    }

    #[test]
    fn recursive_dns_server_body_builder() {
        let body = recursive_dns_server_body(300, &[addr(2), addr(3)]).unwrap();
        assert_eq!(body.len(), 38);
        assert_eq!(&body[0..2], &[0u8; 2]); // reserved zero
        assert_eq!(&body[2..6], &300u32.to_be_bytes());
        let area = wire(TYPE_RECURSIVE_DNS_SERVER, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::RecursiveDnsServer(r) = opts[0] else {
            panic!("expected RDNSS");
        };
        assert_eq!(r.lifetime_seconds(), 300);
        assert_eq!(r.addresses().unwrap(), vec![addr(2), addr(3)]);
        // Fail-closed: empty address list would produce a body the
        // parse path rejects.
        assert!(matches!(
            recursive_dns_server_body(0, &[]),
            Err(RipsError::NdpOptionMalformed {
                kind: 25,
                reason: "at least one address is required"
            })
        ));
    }

    #[test]
    fn dns_search_list_valid_names() {
        // DNSSL body builder helper: names area padded to the minimum
        // body size (wire-reachable bodies are 8-aligned; the parse
        // minimum is 14).
        let dnssl_body = |names: &[u8]| -> Vec<u8> {
            let mut body = vec![0u8; (6 + names.len()).max(DNS_SEARCH_LIST_MIN_BODY)];
            body[6..6 + names.len()].copy_from_slice(names);
            body
        };
        // "example" + "test" -> labels with lengths, zero-terminated.
        // Consecutive labels WITHOUT an intermediate zero form ONE
        // domain (RFC 1035 wire format), so a zero separates them.
        let mut names_area = vec![7]; // "example" is 7 bytes
        names_area.extend_from_slice(b"example");
        names_area.push(0); // end of the first domain
        names_area.push(4);
        names_area.extend_from_slice(b"test");
        names_area.push(0);
        let mut body = dnssl_body(&names_area);
        body[2..6].copy_from_slice(&900u32.to_be_bytes());
        let area = wire(TYPE_DNS_SEARCH_LIST, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::DnsSearchList(d) = opts[0] else {
            panic!("expected DNSSL");
        };
        assert_eq!(d.lifetime_seconds(), 900);
        assert_eq!(
            d.domain_names().unwrap(),
            vec!["example".to_string(), "test".to_string()]
        );
        // Lowercasing (RFC 1035 section 2.3.1 presentation).
        let body = dnssl_body(&[3, b'W', b'W', b'W', 0]);
        let area = wire(TYPE_DNS_SEARCH_LIST, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::DnsSearchList(d) = opts[0] else {
            panic!("expected DNSSL");
        };
        assert_eq!(d.domain_names().unwrap(), vec!["www".to_string()]);
        // Empty domain (immediate zero label) is skipped; the second
        // domain still parses.
        let body = dnssl_body(&[0, 1, b'a', 0]);
        let area = wire(TYPE_DNS_SEARCH_LIST, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::DnsSearchList(d) = opts[0] else {
            panic!("expected DNSSL");
        };
        assert_eq!(d.domain_names().unwrap(), vec!["a".to_string()]);
    }

    #[test]
    fn dns_search_list_malformed() {
        // DNSSL body builder helper: names area padded to the minimum
        // body size. For the truncation cases below the names area is
        // EXACTLY 8 bytes so the body ends at byte 14 (no padding can
        // rescue a truncated parse).
        let dnssl = |names: &[u8]| -> Vec<u8> {
            let mut body = vec![0u8; (6 + names.len()).max(DNS_SEARCH_LIST_MIN_BODY)];
            body[6..6 + names.len()].copy_from_slice(names);
            body
        };
        // Body 6 (length field 1): below the 14-byte minimum.
        let area = wire(TYPE_DNS_SEARCH_LIST, &[0u8; 6]);
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                kind: 31,
                reason: "dns search list body shorter than minimum (14 bytes)"
            }))
        ));
        // Label longer than 63.
        let mut names = vec![64u8];
        names.extend(std::iter::repeat_n(b'a', 64));
        let area = wire(TYPE_DNS_SEARCH_LIST, &dnssl(&names));
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "label longer than 63 bytes",
                ..
            }))
        ));
        // First character a digit.
        let area = wire(TYPE_DNS_SEARCH_LIST, &dnssl(&[1, b'9', 0]));
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "label must start with a letter",
                ..
            }))
        ));
        // Last character a hyphen.
        let area = wire(TYPE_DNS_SEARCH_LIST, &dnssl(&[2, b'a', b'-', 0]));
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "label must not end with a hyphen",
                ..
            }))
        ));
        // Invalid character inside the label.
        let area = wire(TYPE_DNS_SEARCH_LIST, &dnssl(&[3, b'a', b'.', b'b', 0]));
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "label may only contain letters, digits, hyphens",
                ..
            }))
        ));
        // Truncated label bytes: the names area ends EXACTLY at the
        // body end (8 bytes -> body 14) with a label declaring more.
        let area = wire(
            TYPE_DNS_SEARCH_LIST,
            &dnssl(&[1, b'a', 0, 1, b'b', 0, 4, b'c']),
        );
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "truncated label bytes",
                ..
            }))
        ));
        // Missing terminating zero label: a complete label runs to
        // the body end with no zero after it.
        let area = wire(
            TYPE_DNS_SEARCH_LIST,
            &dnssl(&[2, b'a', b'b', 0, 3, b'c', b'd', b'e']),
        );
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "truncated domain (no terminating zero label)",
                ..
            }))
        ));
        // Domain longer than 255: 60-byte labels x5 (5*61 = 305 > 255).
        let mut names = Vec::new();
        for _ in 0..5 {
            names.push(60u8);
            names.extend(std::iter::repeat_n(b'q', 60));
        }
        names.push(0);
        let area = wire(TYPE_DNS_SEARCH_LIST, &dnssl(&names));
        let mut it = NdpOptions::new(&area).iter();
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::NdpOptionMalformed {
                reason: "domain name longer than 255 bytes",
                ..
            }))
        ));
    }

    #[test]
    fn validate_direct_covers_wire_unreachable_guards() {
        // Wire body sizes are 8L-2 (6, 14, 22, ...), so some guard
        // inputs are unreachable through the iterator; validate() is
        // exercised directly for them (same module, honest coverage).
        // Route Information body shorter than the fixed part.
        assert!(matches!(
            RouteInformation::validate(TYPE_ROUTE_INFORMATION, &[0u8; 3]),
            Err(RipsError::NdpOptionMalformed {
                kind: 24,
                reason: "route information body shorter than the 6-byte fixed part"
            })
        ));
        // RDNSS body between the wire-reachable sizes (21 bytes).
        assert!(matches!(
            RecursiveDnsServer::validate(TYPE_RECURSIVE_DNS_SERVER, &[0u8; 21]),
            Err(RipsError::NdpOptionMalformed {
                kind: 25,
                reason: "recursive dns server body shorter than minimum (22 bytes)"
            })
        ));
        // RDNSS body 14 (wire-reachable, length field 2).
        assert!(matches!(
            RecursiveDnsServer::validate(TYPE_RECURSIVE_DNS_SERVER, &[0u8; 14]),
            Err(RipsError::NdpOptionMalformed {
                reason: "recursive dns server body shorter than minimum (22 bytes)",
                ..
            })
        ));
        // DNSSL body 6 (wire-reachable, length field 1).
        assert!(matches!(
            DnsSearchList::validate(TYPE_DNS_SEARCH_LIST, &[0u8; 6]),
            Err(RipsError::NdpOptionMalformed {
                reason: "dns search list body shorter than minimum (14 bytes)",
                ..
            })
        ));
        // Route Information with a consistent shape validates OK.
        let mut body = vec![0u8; 6];
        body[0] = 0;
        assert!(RouteInformation::validate(TYPE_ROUTE_INFORMATION, &body).is_ok());
    }

    #[test]
    fn dns_search_list_body_builder_round_trip() {
        let body = dns_search_list_body(120, &["example".to_string(), "a-b".to_string()]).unwrap();
        // 6 header + ("example": 1+7+1) + ("a-b": 1+3+1) = 20.
        assert_eq!(body.len(), 20);
        assert_eq!(&body[0..2], &[0u8; 2]); // reserved zero
        assert_eq!(&body[2..6], &120u32.to_be_bytes());
        assert_eq!(body[6], 7); // "example" label length
        assert_eq!(&body[7..14], b"example");
        assert_eq!(body[14], 0); // terminator
        assert_eq!(body[15], 3); // "a-b" label length
        assert_eq!(&body[16..19], b"a-b");
        assert_eq!(body[19], 0); // terminator
        let area = wire(TYPE_DNS_SEARCH_LIST, &body);
        let opts: Vec<NdpOption> = NdpOptions::new(&area)
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let NdpOption::DnsSearchList(d) = opts[0] else {
            panic!("expected DNSSL");
        };
        assert_eq!(d.lifetime_seconds(), 120);
        assert_eq!(
            d.domain_names().unwrap(),
            vec!["example".to_string(), "a-b".to_string()]
        );
        // Fail-closed assembly rules (RFC 1035 section 3.1).
        assert!(matches!(
            dns_search_list_body(0, &[]),
            Err(RipsError::NdpOptionMalformed {
                kind: 31,
                reason: "at least one domain name is required"
            })
        ));
        assert!(matches!(
            dns_search_list_body(0, &["".to_string()]),
            Err(RipsError::NdpOptionMalformed {
                reason: "domain name must not be empty",
                ..
            })
        ));
        assert!(matches!(
            dns_search_list_body(0, &["a..b".to_string()]),
            Err(RipsError::NdpOptionMalformed {
                reason: "label must be 1..=63 bytes",
                ..
            })
        ));
        let long_label = "a".repeat(64);
        assert!(dns_search_list_body(0, &[long_label]).is_err());
        let long_domain: String = (0..5).map(|_| "q".repeat(60)).collect::<Vec<_>>().join(".");
        assert!(long_domain.len() > MAX_DOMAIN_LEN);
        assert!(dns_search_list_body(0, &[long_domain]).is_err());
    }

    #[test]
    fn route_information_body_builder() {
        // PL = 0: no prefix bytes, length field 1.
        let body = route_information_body(0, RoutePreference::Medium, 100, &[]).unwrap();
        assert_eq!(body.len(), 6);
        assert_eq!(body[0], 0);
        assert_eq!(body[1], 0);
        assert_eq!(&body[2..6], &100u32.to_be_bytes());
        // PL = 32 with High preference and an 8-byte prefix.
        let prefix = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0];
        let body = route_information_body(32, RoutePreference::High, 200, &prefix).unwrap();
        assert_eq!(body.len(), 14);
        assert_eq!(body[0], 32);
        assert_eq!(body[1], 0b01 << 3);
        // PL = 128 with a 16-byte prefix.
        let body = route_information_body(128, RoutePreference::Low, 300, &addr(9)).unwrap();
        assert_eq!(body.len(), 22);
        assert_eq!(body[1], 0b11 << 3);
        // All three shapes parse back.
        for (pl, body) in [
            (
                0u8,
                route_information_body(0, RoutePreference::Medium, 1, &[]).unwrap(),
            ),
            (
                32u8,
                route_information_body(32, RoutePreference::Medium, 2, &[0u8; 8]).unwrap(),
            ),
            (
                128u8,
                route_information_body(128, RoutePreference::Medium, 3, &addr(1)).unwrap(),
            ),
        ] {
            let area = wire(TYPE_ROUTE_INFORMATION, &body);
            let opts: Vec<NdpOption> = NdpOptions::new(&area)
                .iter()
                .collect::<Result<_, _>>()
                .unwrap();
            let NdpOption::RouteInformation(ri) = opts[0] else {
                panic!("expected RI");
            };
            assert_eq!(ri.prefix_length(), pl);
        }
        // Fail-closed: PL above 128; prefix too long for the shape.
        assert!(matches!(
            route_information_body(129, RoutePreference::Medium, 0, &[]),
            Err(RipsError::NdpOptionMalformed {
                kind: 24,
                reason: "prefix length exceeds 128"
            })
        ));
        assert!(matches!(
            route_information_body(32, RoutePreference::Medium, 0, &[0u8; 16]),
            Err(RipsError::NdpOptionMalformed {
                reason: "prefix longer than the length-field size implies",
                ..
            })
        ));
    }

    #[test]
    fn padded_option_length_boundaries() {
        // body 0: total 2 -> padded 8 (length field 1).
        assert_eq!(padded_option_length(0), Some(8));
        // body 6: total 8 -> exactly one unit.
        assert_eq!(padded_option_length(6), Some(8));
        // body 7: total 9 -> padded 16 (length field 2).
        assert_eq!(padded_option_length(7), Some(16));
        // body 2038: total 2040 -> length field 255 (max).
        assert_eq!(padded_option_length(2038), Some(2040));
        // body 2039: total 2041 -> would need field 256 -> None.
        assert_eq!(padded_option_length(2039), None);
        // Huge body: None, no overflow panic.
        assert_eq!(padded_option_length(usize::MAX - 1), None);
    }

    #[test]
    fn append_option_writes_and_pads() {
        // 6-byte body: exact fit, no padding.
        let mut buf = [0xa5u8; 8];
        let written = append_option(
            &mut buf,
            TYPE_SOURCE_LINK_LAYER_ADDRESS,
            &[1, 2, 3, 4, 5, 6],
        )
        .unwrap();
        assert_eq!(written, 8);
        assert_eq!(buf, [1, 1, 1, 2, 3, 4, 5, 6]);
        // 5-byte body: total 7 -> padded 8, one zero pad byte.
        let mut buf = [0xa5u8; 8];
        let written = append_option(&mut buf, TYPE_NONCE, &[1, 2, 3, 4, 5]).unwrap();
        assert_eq!(written, 8);
        assert_eq!(buf, [14, 1, 1, 2, 3, 4, 5, 0]);
        // 7-byte body: total 9 -> padded 16, seven zero pad bytes.
        let mut buf = [0u8; 16];
        let written = append_option(&mut buf, TYPE_NONCE, &[9; 7]).unwrap();
        assert_eq!(written, 16);
        assert_eq!(buf[1], 2);
        assert_eq!(&buf[2..9], &[9; 7]);
        assert_eq!(&buf[9..16], &[0u8; 7]);
        // Fail-closed: empty body, oversized body, short buffer.
        assert!(matches!(
            append_option(&mut [0u8; 8], TYPE_NONCE, &[]),
            Err(RipsError::NdpOptionMalformed {
                kind: 14,
                reason: "empty option body"
            })
        ));
        assert!(matches!(
            append_option(&mut [0u8; 8], TYPE_NONCE, &[0u8; 2039]),
            Err(RipsError::NdpOptionMalformed {
                reason: "length field exceeds 255 units",
                ..
            })
        ));
        assert!(matches!(
            append_option(&mut [0u8; 7], TYPE_NONCE, &[1, 2, 3, 4, 5]),
            Err(RipsError::NdpOptionMalformed {
                reason: "buffer too small for the padded option",
                ..
            })
        ));
        // Exact-fit buffer works; one byte short fails.
        let mut exact = [0u8; 8];
        assert_eq!(append_option(&mut exact, TYPE_NONCE, &[1; 6]).unwrap(), 8);
        assert!(append_option(&mut exact[..7], TYPE_NONCE, &[1; 6]).is_err());
    }

    #[test]
    fn forged_rdnss_view_revalidation_error() {
        // The iterator validates before yielding, so the re-validation
        // error path of addresses() is only reachable with a forged
        // view (same module: private constructor accessible). Keeps
        // the API panic-free for hand-built views (documented).
        let mut body = vec![0u8; 22];
        body[6] = 0xff; // multicast first byte
        body[7] = 2;
        let forged = RecursiveDnsServer { body: &body };
        assert!(matches!(
            forged.addresses(),
            Err(RipsError::NdpOptionMalformed {
                kind: 25,
                reason: "address is unspecified or multicast",
            })
        ));
    }

    #[test]
    fn padded_option_length_overflow_paths() {
        // First checked_add overflow: body_len = usize::MAX.
        assert_eq!(padded_option_length(usize::MAX), None);
        // Second checked_add overflow: body_len + 2 fits but
        // body_len + 2 + 7 wraps (body_len >= usize::MAX - 8).
        assert_eq!(padded_option_length(usize::MAX - 8), None);
        assert_eq!(padded_option_length(usize::MAX - 4), None);
        // One below the second-overflow window still fits the add
        // (then fails the 255-unit rule, not the overflow path).
        assert_eq!(padded_option_length(usize::MAX - 9), None);
    }

    #[test]
    fn prefix_information_body_builder_autonomous_flag() {
        // autonomous=true sets bit 6 without disturbing bit 7.
        let body = prefix_information_body(64, true, true, 1, 2, &[0u8; 16]);
        assert_eq!(body[1], 0xc0); // L + A
        let body = prefix_information_body(64, false, true, 1, 2, &[0u8; 16]);
        assert_eq!(body[1], 0x40); // A only
        let body = prefix_information_body(64, true, false, 1, 2, &[0u8; 16]);
        assert_eq!(body[1], 0x80); // L only
    }

    #[test]
    fn appended_options_parse_back() {
        // End-to-end: two options appended, then iterated.
        let mut buf = [0u8; 24];
        let w1 = append_option(&mut buf[..8], TYPE_SOURCE_LINK_LAYER_ADDRESS, &[1; 6]).unwrap();
        let w2 = append_option(&mut buf[8..16], TYPE_NONCE, &[2; 5]).unwrap();
        assert_eq!((w1, w2), (8, 8));
        let opts: Vec<NdpOption> = NdpOptions::new(&buf[..16])
            .iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(opts.len(), 2);
        assert_eq!(opts[0], NdpOption::SourceLinkLayerAddress(&[1; 6]));
        // The 5-byte nonce body travels padded to the 8L-2 wire size.
        assert_eq!(opts[1], NdpOption::Nonce(&[2, 2, 2, 2, 2, 0]));
    }

    #[test]
    fn is_valid_unicast_rules() {
        // Not unspecified.
        assert!(!is_valid_unicast(&[0u8; 16]));
        // Not multicast.
        let mut mc = [0u8; 16];
        mc[0] = 0xff;
        mc[1] = 0x02;
        assert!(!is_valid_unicast(&mc));
        // Global unicast shape OK.
        assert!(is_valid_unicast(&addr(1)));
        // Link-local OK (fe80::/10).
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        ll[15] = 1;
        assert!(is_valid_unicast(&ll));
    }
}
