//! IPv6 extension-header chain walking (RFC 8200 sections 4.1-4.7).
//!
//! Clean-room against sing-tun `28b73db`
//! `internal/gtcpip/header/ipv6_extension_headers.go` +
//! `ipv6_fragment.go` and the gvisor endpoint processing rules
//! (`pkg/tcpip/network/ipv6/ipv6.go`): length-based headers are at
//! least 8 bytes with 8-byte alignment; the option grammar uses the
//! RFC 8200 section 4.2 layout (Length counts option data ONLY,
//! excluding Type and Length octets); Pad1/PadN are consumed by the
//! iterator and never surfaced; Router Alert carries a 16-bit value.
//!
//! Policy rules that belong to the endpoint (HBH-must-be-first,
//! forwarding stop at first non-HBH, no known extension header after
//! a Fragment header) are the caller's responsibility (C.7 wiring);
//! this module provides the syntactic walk plus typed items.

use crate::error::RipsError;

/// Hop-by-Hop Options extension header identifier (RFC 8200 section
/// 4.3).
pub const EXT_HOP_BY_HOP: u8 = 0;
/// Routing extension header identifier (RFC 8200 section 4.4).
pub const EXT_ROUTING: u8 = 43;
/// Fragment extension header identifier (RFC 8200 section 4.5).
pub const EXT_FRAGMENT: u8 = 44;
/// Destination Options extension header identifier (RFC 8200 section
/// 4.6).
pub const EXT_DESTINATION_OPTIONS: u8 = 60;
/// No Next Header: end of the extension-header chain (RFC 8200
/// section 4.5 note / IANA).
pub const NEXT_NO_NEXT_HEADER: u8 = 59;
/// Experimental use extension header 1 (IANA reserved).
pub const EXT_EXPERIMENT_1: u8 = 253;
/// Experimental use extension header 2 (IANA reserved).
pub const EXT_EXPERIMENT_2: u8 = 254;
/// Minimum size of any length-based extension header (8 bytes).
pub const MIN_EXT_HEADER_SIZE: usize = 8;
/// Fragment extension header fixed size (RFC 8200 section 4.5).
pub const FRAGMENT_HEADER_SIZE: usize = 8;
/// Bytes per fragment offset unit (RFC 8200 section 4.5).
pub const FRAGMENT_OFFSET_UNIT: usize = 8;

// ===================== Items =====================

/// One item of the extension-header chain walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtHeaderItem<'a> {
    /// Hop-by-Hop Options header.
    HopByHop(Ipv6HopByHopOptions<'a>),
    /// Routing header.
    Routing(Ipv6RoutingHeader<'a>),
    /// Fragment header.
    Fragment(Ipv6FragmentHeader),
    /// Destination Options header.
    DestinationOptions(Ipv6DestinationOptions<'a>),
    /// No Next Header marker (chain ends, no upper layer).
    NoNextHeader,
    /// Experimental-use header (253/254): accepted, content skipped
    /// (reference no-op semantics), chain continues.
    Experiment { id: u8 },
    /// Upper-layer protocol reached (TCP/UDP/ICMPv6/...): terminal.
    UpperLayer { protocol: u8 },
}

/// Hop-by-Hop Options header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6HopByHopOptions<'a> {
    /// Next Header field.
    pub next_header: u8,
    /// Total header size in bytes: (Hdr Ext Len + 1) * 8.
    pub total_len: usize,
    /// Raw options data (after the 2-byte prefix).
    pub options_data: &'a [u8],
}

impl<'a> Ipv6HopByHopOptions<'a> {
    /// Iterates the options (Pad1/PadN consumed internally).
    #[must_use]
    pub fn options(&self) -> Ipv6OptionsIterator<'a> {
        Ipv6OptionsIterator {
            buf: self.options_data,
            offset: 0,
            done: false,
        }
    }
}

/// Routing header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6RoutingHeader<'a> {
    /// Next Header field.
    pub next_header: u8,
    /// Routing Type (RFC 8200 section 4.4; only Type 0 was defined by
    /// RFC 2460 and is deprecated by RFC 5095).
    pub routing_type: u8,
    /// Segments Left.
    pub segments_left: u8,
    /// Routing data (type-specific, after the 4-byte prefix).
    pub data: &'a [u8],
}

/// Fragment header (fixed 8 bytes, RFC 8200 section 4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6FragmentHeader {
    /// Next Header field (protocol of the fragment payload).
    pub next_header: u8,
    /// Fragment Offset in 8-byte units (13-bit field).
    pub fragment_offset: u16,
    /// More Fragments flag.
    pub more_fragments: bool,
    /// Identification field (32 bits).
    pub id: u32,
}

impl Ipv6FragmentHeader {
    /// Fragment offset in BYTES (offset field * 8).
    #[must_use]
    pub fn fragment_offset_bytes(&self) -> usize {
        usize::from(self.fragment_offset) * FRAGMENT_OFFSET_UNIT
    }

    /// `true` for an atomic fragment (RFC 6946: offset 0 and More
    /// clear) - such packets must NOT pass through reassembly.
    #[must_use]
    pub fn is_atomic(&self) -> bool {
        !self.more_fragments && self.fragment_offset == 0
    }
}

/// Destination Options header (same grammar as Hop-by-Hop).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6DestinationOptions<'a> {
    /// Next Header field.
    pub next_header: u8,
    /// Total header size in bytes: (Hdr Ext Len + 1) * 8.
    pub total_len: usize,
    /// Raw options data (after the 2-byte prefix).
    pub options_data: &'a [u8],
}

impl<'a> Ipv6DestinationOptions<'a> {
    /// Iterates the options (Pad1/PadN consumed internally).
    #[must_use]
    pub fn options(&self) -> Ipv6OptionsIterator<'a> {
        Ipv6OptionsIterator {
            buf: self.options_data,
            offset: 0,
            done: false,
        }
    }
}

// ===================== Options =====================

/// Action to take for an unrecognized option type (RFC 8200 section
/// 4.2: high-order 2 bits of the option Type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownOptionAction {
    /// Skip the option and continue processing.
    Skip,
    /// Silently discard the packet.
    Discard,
    /// Discard the packet and send ICMP Parameter Problem.
    DiscardSendIcmp,
    /// Discard and send ICMP Parameter Problem unless the destination
    /// is multicast.
    DiscardSendIcmpNoMulticastDest,
}

/// Maps an unrecognized option identifier to its action (reference
/// semantics: `(id & 0xC0) >> 6`).
#[must_use]
pub fn unknown_option_action(id: u8) -> UnknownOptionAction {
    match (id & 0xc0) >> 6 {
        0 => UnknownOptionAction::Skip,
        1 => UnknownOptionAction::Discard,
        2 => UnknownOptionAction::DiscardSendIcmp,
        _ => UnknownOptionAction::DiscardSendIcmpNoMulticastDest,
    }
}

/// One surfaced extension-header option (Pad1/PadN are consumed by the
/// iterator and never surfaced - reference semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6ExtOption<'a> {
    /// Router Alert option (identifier 5): 16-bit alert value.
    RouterAlert { value: u16 },
    /// Unrecognized option: identifier plus data.
    Unknown { id: u8, data: &'a [u8] },
}

/// Iterator over extension-header options.
///
/// Grammar (RFC 8200 section 4.2): Pad1 (type 0) is a single byte;
/// every other option carries a Data Length octet counting ONLY the
/// option data (total size = length + 2). Router Alert requires
/// length == 2. Truncated options are malformed errors.
#[derive(Debug)]
pub struct Ipv6OptionsIterator<'a> {
    buf: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> Iterator for Ipv6OptionsIterator<'a> {
    type Item = Result<Ipv6ExtOption<'a>, RipsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            if self.offset >= self.buf.len() {
                self.done = true;
                return None;
            }
            let id = self.buf[self.offset];
            // Pad1: single byte, no length/data; consumed silently.
            if id == 0 {
                self.offset += 1;
                continue;
            }
            // Length octet must be present.
            if self.offset + 2 > self.buf.len() {
                self.done = true;
                return Some(Err(RipsError::Ipv6ExtMalformed {
                    reason: "option length octet outside options area",
                }));
            }
            let length = self.buf[self.offset + 1];
            let data_start = self.offset + 2;
            if data_start + usize::from(length) > self.buf.len() {
                self.done = true;
                return Some(Err(RipsError::Ipv6ExtMalformed {
                    reason: "option data exceeds options area",
                }));
            }
            let data = &self.buf[data_start..data_start + usize::from(length)];
            self.offset = data_start + usize::from(length);
            match id {
                1 => {
                    // PadN: consumed silently (reference semantics).
                    continue;
                }
                5 => {
                    // Router Alert: exactly 2 data bytes.
                    if length != 2 {
                        self.done = true;
                        return Some(Err(RipsError::Ipv6ExtMalformed {
                            reason: "router alert option length must be 2",
                        }));
                    }
                    let value = u16::from_be_bytes([data[0], data[1]]);
                    return Some(Ok(Ipv6ExtOption::RouterAlert { value }));
                }
                _ => {
                    return Some(Ok(Ipv6ExtOption::Unknown { id, data }));
                }
            }
        }
    }
}

// ===================== Chain iterator =====================

/// Syntactic walker of the IPv6 extension-header chain.
///
/// Construct via [`Ipv6PayloadIterator::new`] with the buffer of bytes
/// AFTER the fixed header and the fixed header's Next Header field.
/// Terminal items: [`ExtHeaderItem::UpperLayer`],
/// [`ExtHeaderItem::NoNextHeader`], or a malformed/unsupported error
/// (fail-closed, D-35).
#[derive(Debug)]
pub struct Ipv6PayloadIterator<'a> {
    buf: &'a [u8],
    offset: usize,
    next_protocol: u8,
    done: bool,
}

impl<'a> Ipv6PayloadIterator<'a> {
    /// Creates the walker; `first_protocol` is the fixed header's
    /// Next Header field, `buf` starts right after the fixed header.
    #[must_use]
    pub fn new(buf: &'a [u8], first_protocol: u8) -> Self {
        Self {
            buf,
            offset: 0,
            next_protocol: first_protocol,
            done: false,
        }
    }

    /// Parse offset within the payload buffer (diagnostics pointer,
    /// mirrors the reference `ParseOffset`).
    #[must_use]
    pub fn parse_offset(&self) -> usize {
        self.offset
    }

    /// `true` once a terminal item was returned.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Parses a length-based extension header at the current offset.
    /// Returns (next_header, total_len) or an error.
    fn parse_length_based(&self) -> Result<(u8, usize), RipsError> {
        if self.offset + 2 > self.buf.len() {
            return Err(RipsError::Ipv6ExtMalformed {
                reason: "truncated extension header prefix",
            });
        }
        let next_header = self.buf[self.offset];
        let ext_len = self.buf[self.offset + 1];
        let total = (usize::from(ext_len) + 1) * MIN_EXT_HEADER_SIZE;
        if self.offset + total > self.buf.len() {
            return Err(RipsError::Ipv6ExtMalformed {
                reason: "truncated extension header",
            });
        }
        Ok((next_header, total))
    }
}

impl<'a> Iterator for Ipv6PayloadIterator<'a> {
    type Item = Result<ExtHeaderItem<'a>, RipsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.next_protocol {
            NEXT_NO_NEXT_HEADER => {
                self.done = true;
                Some(Ok(ExtHeaderItem::NoNextHeader))
            }
            EXT_HOP_BY_HOP | EXT_DESTINATION_OPTIONS => {
                let is_hbh = self.next_protocol == EXT_HOP_BY_HOP;
                match self.parse_length_based() {
                    Ok((next_header, total)) => {
                        let options_data = &self.buf[self.offset + 2..self.offset + total];
                        self.offset += total;
                        self.next_protocol = next_header;
                        if is_hbh {
                            Some(Ok(ExtHeaderItem::HopByHop(Ipv6HopByHopOptions {
                                next_header,
                                total_len: total,
                                options_data,
                            })))
                        } else {
                            Some(Ok(ExtHeaderItem::DestinationOptions(
                                Ipv6DestinationOptions {
                                    next_header,
                                    total_len: total,
                                    options_data,
                                },
                            )))
                        }
                    }
                    Err(e) => {
                        self.done = true;
                        Some(Err(e))
                    }
                }
            }
            EXT_ROUTING => match self.parse_length_based() {
                Ok((next_header, total)) => {
                    if total < 4 {
                        // J (P3-C C.3): (ext_len + 1) * 8 >= 8 > 4 by
                        // construction; defensive guard kept for
                        // contract clarity.
                        self.done = true;
                        return Some(Err(RipsError::Ipv6ExtMalformed {
                            reason: "routing header shorter than prefix",
                        }));
                    }
                    let routing_type = self.buf[self.offset + 2];
                    let segments_left = self.buf[self.offset + 3];
                    let data = &self.buf[self.offset + 4..self.offset + total];
                    self.offset += total;
                    self.next_protocol = next_header;
                    Some(Ok(ExtHeaderItem::Routing(Ipv6RoutingHeader {
                        next_header,
                        routing_type,
                        segments_left,
                        data,
                    })))
                }
                Err(e) => {
                    self.done = true;
                    Some(Err(e))
                }
            },
            EXT_FRAGMENT => {
                if self.offset + FRAGMENT_HEADER_SIZE > self.buf.len() {
                    self.done = true;
                    return Some(Err(RipsError::Ipv6ExtMalformed {
                        reason: "truncated fragment header",
                    }));
                }
                let next_header = self.buf[self.offset];
                // bytes [2..4]: offset(13) | reserved(2) | M(1)
                let raw =
                    u16::from_be_bytes([self.buf[self.offset + 2], self.buf[self.offset + 3]]);
                let fragment_offset = raw >> 3;
                let more_fragments = raw & 1 != 0;
                let id = u32::from_be_bytes([
                    self.buf[self.offset + 4],
                    self.buf[self.offset + 5],
                    self.buf[self.offset + 6],
                    self.buf[self.offset + 7],
                ]);
                self.offset += FRAGMENT_HEADER_SIZE;
                self.next_protocol = next_header;
                Some(Ok(ExtHeaderItem::Fragment(Ipv6FragmentHeader {
                    next_header,
                    fragment_offset,
                    more_fragments,
                    id,
                })))
            }
            EXT_EXPERIMENT_1 | EXT_EXPERIMENT_2 => {
                // Reference no-op semantics: content skipped, chain
                // continues via the Next Header field.
                let id = self.next_protocol;
                match self.parse_length_based() {
                    Ok((next_header, total)) => {
                        self.offset += total;
                        self.next_protocol = next_header;
                        Some(Ok(ExtHeaderItem::Experiment { id }))
                    }
                    Err(e) => {
                        self.done = true;
                        Some(Err(e))
                    }
                }
            }
            protocol => {
                // Anything else is an upper-layer protocol (TCP/UDP/
                // ICMPv6/...): terminal. Known-but-unsupported extension
                // identifiers (ESP 50, AH 51, Mobility 135, ...) reach
                // here too and are rejected explicitly by the caller's
                // protocol dispatch in C.4/C.7; this crate's scope is
                // TCP/UDP/ICMP per the stage-9 plan.
                self.done = true;
                Some(Ok(ExtHeaderItem::UpperLayer { protocol }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::RipsError;

    // ---- helpers ----

    /// Builds a length-based extension header (next_header, ext_len,
    /// payload after the 2-byte prefix).
    fn len_based_hdr(next_header: u8, ext_len: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![next_header, ext_len];
        v.extend_from_slice(payload);
        // Pad payload to (ext_len + 1) * 8 total bytes.
        let total = (usize::from(ext_len) + 1) * 8;
        while v.len() < total {
            v.push(0);
        }
        v
    }

    fn frag_hdr(next_header: u8, offset_units: u16, more: bool, id: u32) -> Vec<u8> {
        let mut v = vec![next_header, 0];
        let raw = (offset_units << 3) | if more { 1 } else { 0 };
        v.extend_from_slice(&raw.to_be_bytes());
        v.extend_from_slice(&id.to_be_bytes());
        v
    }

    // ---- chain walk ----

    #[test]
    fn chain_direct_upper_layer() {
        // Fixed header next_header = TCP (6): terminal immediately.
        let mut it = Ipv6PayloadIterator::new(&[], 6);
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::UpperLayer { protocol } => assert_eq!(protocol, 6),
            other => panic!("unexpected {other:?}"),
        }
        assert!(it.is_done());
        assert!(it.next().is_none());
    }

    #[test]
    fn chain_no_next_header() {
        let mut it = Ipv6PayloadIterator::new(&[], NEXT_NO_NEXT_HEADER);
        assert_eq!(it.next().unwrap().unwrap(), ExtHeaderItem::NoNextHeader);
        assert!(it.is_done());
    }

    #[test]
    fn chain_hbh_then_tcp() {
        // HBH: ext_len=0 -> 8 bytes, no options; next = TCP.
        let buf = len_based_hdr(6, 0, &[]);
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_HOP_BY_HOP);
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::HopByHop(h) => {
                assert_eq!(h.next_header, 6);
                assert_eq!(h.total_len, 8);
                // Hdr Ext Len = 0: the 6-byte options area is pure
                // Pad1 padding; the iterator absorbs it (nothing
                // surfaced).
                assert_eq!(h.options_data, &[0u8; 6]);
                assert!(h.options().next().is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::UpperLayer { protocol } => assert_eq!(protocol, 6),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn chain_routing_then_dest_then_udp() {
        // Routing (type 43, ext_len 1 -> 16 bytes): type 0, segleft 0.
        let mut routing_payload = vec![0u8, 0]; // type, segments left
        routing_payload.extend_from_slice(&[0u8; 12]); // padding/data to 16 total
        let mut buf = len_based_hdr(EXT_DESTINATION_OPTIONS, 1, &routing_payload[..12]);
        // Dest options: ext_len 0 -> 8 bytes; the options area carries
        // Router Alert (type 5, len 2, value 1) + two Pad1 bytes;
        // next = UDP.
        let dest_opts = [5u8, 2, 0x00, 0x01, 0, 0];
        let dest = len_based_hdr(17, 0, &dest_opts);
        buf.extend_from_slice(&dest);
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_ROUTING);
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::Routing(r) => {
                assert_eq!(r.next_header, EXT_DESTINATION_OPTIONS);
                assert_eq!(r.routing_type, 0);
                assert_eq!(r.segments_left, 0);
                assert_eq!(r.data.len(), 12);
            }
            other => panic!("unexpected {other:?}"),
        }
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::DestinationOptions(d) => {
                assert_eq!(d.next_header, 17);
                assert_eq!(d.total_len, 8);
                // RouterAlert surfaced; the two Pad1 bytes absorbed.
                let collected: Vec<_> = d.options().collect();
                assert_eq!(collected.len(), 1);
                match &collected[0] {
                    Ok(Ipv6ExtOption::RouterAlert { value }) => assert_eq!(*value, 1),
                    other => panic!("unexpected {other:?}"),
                }
            }
            other => panic!("unexpected {other:?}"),
        }
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::UpperLayer { protocol } => assert_eq!(protocol, 17),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn chain_routing_truncated() {
        // Routing prefix present but the declared total (8 bytes)
        // exceeds the buffer (4): fail-closed error, walker done.
        let buf = [EXT_ROUTING, 1, 0, 0];
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_ROUTING);
        assert!(matches!(
            it.next().unwrap(),
            Err(RipsError::Ipv6ExtMalformed {
                reason: "truncated extension header"
            })
        ));
        assert!(it.is_done());
        assert!(it.next().is_none());
    }

    #[test]
    fn chain_fragment_header_fields() {
        // Fragment: offset 3 units, more=1, id 0xDEADBEEF, next TCP.
        let mut buf = frag_hdr(6, 3, true, 0xdead_beef);
        buf.extend_from_slice(&[0u8; 10]); // payload
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_FRAGMENT);
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::Fragment(f) => {
                assert_eq!(f.next_header, 6);
                assert_eq!(f.fragment_offset, 3);
                assert_eq!(f.fragment_offset_bytes(), 24);
                assert!(f.more_fragments);
                assert_eq!(f.id, 0xdead_beef);
                assert!(!f.is_atomic());
            }
            other => panic!("unexpected {other:?}"),
        }
        // After fragment: next protocol TCP -> upper layer.
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::UpperLayer { protocol } => assert_eq!(protocol, 6),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn fragment_atomic_detection() {
        let f = Ipv6FragmentHeader {
            next_header: 6,
            fragment_offset: 0,
            more_fragments: false,
            id: 1,
        };
        assert!(f.is_atomic());
        let f2 = Ipv6FragmentHeader {
            next_header: 6,
            fragment_offset: 0,
            more_fragments: true,
            id: 1,
        };
        assert!(!f2.is_atomic());
        let f3 = Ipv6FragmentHeader {
            next_header: 6,
            fragment_offset: 1,
            more_fragments: false,
            id: 1,
        };
        assert!(!f3.is_atomic());
    }

    #[test]
    fn chain_truncated_fragment() {
        // Only 4 bytes of the fixed 8-byte fragment header.
        let buf = vec![6, 0, 0, 0];
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_FRAGMENT);
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::Ipv6ExtMalformed {
                reason: "truncated fragment header"
            }))
        ));
    }

    #[test]
    fn chain_truncated_length_based() {
        // Prefix claims ext_len 1 (16 bytes) but only 6 bytes remain.
        let buf = vec![6, 1, 0, 0, 0, 0];
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_HOP_BY_HOP);
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::Ipv6ExtMalformed {
                reason: "truncated extension header"
            }))
        ));
    }

    #[test]
    fn chain_truncated_prefix() {
        // Single byte: not even the 2-byte prefix fits.
        let buf = vec![6];
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_HOP_BY_HOP);
        assert!(matches!(
            it.next(),
            Some(Err(RipsError::Ipv6ExtMalformed {
                reason: "truncated extension header prefix"
            }))
        ));
    }

    #[test]
    fn chain_experiment_noop() {
        // Experiment 253: content skipped, chain continues.
        let mut buf = len_based_hdr(EXT_EXPERIMENT_2, 0, &[0xaa, 0xbb]);
        buf.extend_from_slice(&len_based_hdr(6, 0, &[]));
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_EXPERIMENT_1);
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::Experiment { id } => assert_eq!(id, EXT_EXPERIMENT_1),
            other => panic!("unexpected {other:?}"),
        }
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::Experiment { id } => assert_eq!(id, EXT_EXPERIMENT_2),
            other => panic!("unexpected {other:?}"),
        }
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::UpperLayer { protocol } => assert_eq!(protocol, 6),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn chain_long_hop_by_hop_with_options() {
        // HBH ext_len 2 -> 24 bytes; options: RouterAlert(5, len 2,
        // value 0) + Pad1 + PadN(len 2) + unknown(0x84, len 1).
        let mut opts = vec![5u8, 2, 0x00, 0x20]; // Router Alert value 0x20
        opts.push(0); // Pad1
        opts.push(1); // PadN
        opts.push(2); // length
        opts.push(0); // pad data
        opts.push(0); // pad data
        opts.push(0x84); // unknown option
        opts.push(1); // length 1
        opts.push(0x7f); // data
        // total 13 bytes -> pad to 22? (ext_len+1)*8: need 24 total,
        // prefix 2 + data 22. Pad with Pad1 bytes.
        while opts.len() < 22 {
            opts.push(0);
        }
        let buf = len_based_hdr(6, 2, &opts);
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_HOP_BY_HOP);
        match it.next().unwrap().unwrap() {
            ExtHeaderItem::HopByHop(h) => {
                let collected: Vec<_> = h.options().collect();
                // Pad1/PadN consumed silently -> RouterAlert + unknown.
                assert_eq!(collected.len(), 2);
                match &collected[0] {
                    Ok(Ipv6ExtOption::RouterAlert { value }) => assert_eq!(*value, 0x20),
                    other => panic!("unexpected {other:?}"),
                }
                match &collected[1] {
                    Ok(Ipv6ExtOption::Unknown { id, data }) => {
                        assert_eq!(*id, 0x84);
                        assert_eq!(data, &[0x7f]);
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    // ---- options ----

    #[test]
    fn options_pad1_only() {
        let it = Ipv6OptionsIterator {
            buf: &[0, 0, 0],
            offset: 0,
            done: false,
        };
        assert!(it.collect::<Vec<_>>().is_empty());
    }

    #[test]
    fn options_padn_only() {
        let buf = [1u8, 3, 0, 0, 0]; // PadN len 3
        let it = Ipv6OptionsIterator {
            buf: &buf,
            offset: 0,
            done: false,
        };
        assert!(it.collect::<Vec<_>>().is_empty());
    }

    #[test]
    fn options_router_alert_value() {
        let buf = [5u8, 2, 0x00, 0x01]; // value 1
        let it = Ipv6OptionsIterator {
            buf: &buf,
            offset: 0,
            done: false,
        };
        let items: Vec<_> = it.collect();
        match &items[0] {
            Ok(Ipv6ExtOption::RouterAlert { value }) => assert_eq!(*value, 1),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn options_router_alert_wrong_length() {
        let buf = [5u8, 3, 0, 0, 0];
        let it = Ipv6OptionsIterator {
            buf: &buf,
            offset: 0,
            done: false,
        };
        let items: Vec<_> = it.collect();
        assert!(matches!(
            &items[0],
            Err(RipsError::Ipv6ExtMalformed {
                reason: "router alert option length must be 2"
            })
        ));
    }

    #[test]
    fn options_unknown_zero_length() {
        // Unknown option with length 0: data empty, still surfaced.
        let buf = [0x84u8, 0];
        let it = Ipv6OptionsIterator {
            buf: &buf,
            offset: 0,
            done: false,
        };
        let items: Vec<_> = it.collect();
        match &items[0] {
            Ok(Ipv6ExtOption::Unknown { id, data }) => {
                assert_eq!(*id, 0x84);
                assert!(data.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn options_truncated_length_octet() {
        // Type byte without its length octet.
        let buf = [0x84u8];
        let it = Ipv6OptionsIterator {
            buf: &buf,
            offset: 0,
            done: false,
        };
        let items: Vec<_> = it.collect();
        assert!(matches!(
            &items[0],
            Err(RipsError::Ipv6ExtMalformed {
                reason: "option length octet outside options area"
            })
        ));
    }

    #[test]
    fn options_truncated_data() {
        // Length claims 4 data bytes but only 2 remain.
        let buf = [0x84u8, 4, 0, 0];
        let it = Ipv6OptionsIterator {
            buf: &buf,
            offset: 0,
            done: false,
        };
        let items: Vec<_> = it.collect();
        assert!(matches!(
            &items[0],
            Err(RipsError::Ipv6ExtMalformed {
                reason: "option data exceeds options area"
            })
        ));
    }

    #[test]
    fn options_multiple_mixed() {
        // Pad1 + RouterAlert + PadN + unknown + trailing Pad1.
        let buf = [0u8, 5, 2, 0, 5, 1, 3, 0, 0, 0, 0x81, 1, 0x42, 0];
        let it = Ipv6OptionsIterator {
            buf: &buf,
            offset: 0,
            done: false,
        };
        let items: Vec<_> = it.collect();
        assert_eq!(items.len(), 2);
        match &items[0] {
            Ok(Ipv6ExtOption::RouterAlert { value }) => assert_eq!(*value, 5),
            other => panic!("unexpected {other:?}"),
        }
        match &items[1] {
            Ok(Ipv6ExtOption::Unknown { id, data }) => {
                assert_eq!(*id, 0x81);
                assert_eq!(data, &[0x42]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unknown_option_action_mapping() {
        assert_eq!(unknown_option_action(0x00), UnknownOptionAction::Skip);
        assert_eq!(unknown_option_action(0x3f), UnknownOptionAction::Skip);
        assert_eq!(unknown_option_action(0x40), UnknownOptionAction::Discard);
        assert_eq!(unknown_option_action(0x7f), UnknownOptionAction::Discard);
        assert_eq!(
            unknown_option_action(0x80),
            UnknownOptionAction::DiscardSendIcmp
        );
        assert_eq!(
            unknown_option_action(0xbf),
            UnknownOptionAction::DiscardSendIcmp
        );
        assert_eq!(
            unknown_option_action(0xc0),
            UnknownOptionAction::DiscardSendIcmpNoMulticastDest
        );
        assert_eq!(
            unknown_option_action(0xff),
            UnknownOptionAction::DiscardSendIcmpNoMulticastDest
        );
    }

    #[test]
    fn parse_offset_tracks_position() {
        let buf = len_based_hdr(6, 1, &[0; 6]); // 16 bytes
        let mut it = Ipv6PayloadIterator::new(&buf, EXT_HOP_BY_HOP);
        assert_eq!(it.parse_offset(), 0);
        let _ = it.next().unwrap();
        assert_eq!(it.parse_offset(), 16);
    }

    #[test]
    fn constants_match_reference() {
        assert_eq!(EXT_HOP_BY_HOP, 0);
        assert_eq!(EXT_ROUTING, 43);
        assert_eq!(EXT_FRAGMENT, 44);
        assert_eq!(EXT_DESTINATION_OPTIONS, 60);
        assert_eq!(NEXT_NO_NEXT_HEADER, 59);
        assert_eq!(EXT_EXPERIMENT_1, 253);
        assert_eq!(EXT_EXPERIMENT_2, 254);
        assert_eq!(MIN_EXT_HEADER_SIZE, 8);
        assert_eq!(FRAGMENT_HEADER_SIZE, 8);
        assert_eq!(FRAGMENT_OFFSET_UNIT, 8);
    }
}
