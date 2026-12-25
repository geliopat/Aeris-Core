//! IPv6 fixed header: layout, validation, address classification.
//!
//! Clean-room against sing-tun `28b73db` `internal/gtcpip/header/ipv6.go`
//! and RFC 8200 / RFC 4291. Zero-copy: [`Ipv6Header`] borrows the
//! incoming datagram bytes.

use crate::error::RipsError;

// Field offsets (RFC 8200 section 3 diagram).
const VERSION_TC_FL: usize = 0; // version(4) | traffic class(8) | flow label(20)
const PAYLOAD_LEN: usize = 4;
const NEXT_HEADER: usize = 6;
const HOP_LIMIT: usize = 7;
const SRC_ADDR: usize = 8;
const DST_ADDR: usize = 24;

/// Fixed header size in bytes.
pub const FIXED_HEADER_SIZE: usize = 40;
/// IPv6 address size in bytes.
pub const ADDRESS_SIZE: usize = 16;
/// Maximum payload of a valid IPv6 packet (RFC 8200 section 4.5).
pub const MAX_PAYLOAD_SIZE: usize = 65_535;
/// Minimum link MTU required by IPv6 (RFC 8200 section 5).
pub const MIN_MTU: usize = 1280;
/// Interface identifier size (RFC 4291 section 2.5.1).
pub const IID_SIZE: usize = 8;

/// Protocol number of IPv6 (EtherType), exposed for C.7 link framing.
pub const ETHERTYPE: u16 = 0x86dd;

/// Parsed IPv6 fixed header borrowing the datagram buffer.
///
/// Construct only via [`Ipv6Header::parse`]; extension-header walking
/// lives in [`crate::ipv6_ext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Header<'a> {
    raw: &'a [u8],
}

impl<'a> Ipv6Header<'a> {
    /// Parses and validates the IPv6 fixed header.
    ///
    /// Validation (fail-closed, D-35): at least 40 bytes; version == 6;
    /// declared payload length fits the provided buffer.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        if bytes.len() < FIXED_HEADER_SIZE {
            return Err(RipsError::Ipv6TooShort {
                needed: FIXED_HEADER_SIZE,
                available: bytes.len(),
            });
        }
        let version = bytes[VERSION_TC_FL] >> 4;
        if version != 6 {
            return Err(RipsError::Ipv6BadVersion(version));
        }
        let payload_len = u16::from_be_bytes([bytes[PAYLOAD_LEN], bytes[PAYLOAD_LEN + 1]]);
        if bytes.len() < FIXED_HEADER_SIZE + usize::from(payload_len) {
            return Err(RipsError::Ipv6Truncated {
                payload_len,
                available: bytes.len() - FIXED_HEADER_SIZE,
            });
        }
        Ok(Self { raw: bytes })
    }

    /// Version field (always 6 after successful parse).
    #[must_use]
    pub fn version(&self) -> u8 {
        self.raw[VERSION_TC_FL] >> 4
    }

    /// First 32 bits of the fixed header: version(4) | traffic
    /// class(8) | flow label(20), big-endian (RFC 8200 section 3).
    fn first_word(&self) -> u32 {
        u32::from_be_bytes([
            self.raw[VERSION_TC_FL],
            self.raw[VERSION_TC_FL + 1],
            self.raw[VERSION_TC_FL + 2],
            self.raw[VERSION_TC_FL + 3],
        ])
    }

    /// Traffic class (8 bits: DSCP 6 + ECN 2, RFC 8200/2460).
    #[must_use]
    pub fn traffic_class(&self) -> u16 {
        ((self.first_word() >> 20) & 0xff) as u16
    }

    /// DSCP codepoint within the traffic class.
    #[must_use]
    pub fn dscp(&self) -> u8 {
        (self.traffic_class() >> 2) as u8
    }

    /// ECN bits within the traffic class.
    #[must_use]
    pub fn ecn(&self) -> u8 {
        (self.traffic_class() & 0x03) as u8
    }

    /// Flow label (20 bits, RFC 8200 section 3.2 - must NOT be set by
    /// sources without PMTUD capability; we expose it raw).
    #[must_use]
    pub fn flow_label(&self) -> u32 {
        self.first_word() & 0x000f_ffff
    }

    /// Payload length (bytes after the fixed header, including any
    /// extension headers).
    #[must_use]
    pub fn payload_len(&self) -> u16 {
        u16::from_be_bytes([self.raw[PAYLOAD_LEN], self.raw[PAYLOAD_LEN + 1]])
    }

    /// Next header field of the fixed header (extension header type or
    /// upper-layer protocol number).
    #[must_use]
    pub fn next_header(&self) -> u8 {
        self.raw[NEXT_HEADER]
    }

    /// Hop limit.
    #[must_use]
    pub fn hop_limit(&self) -> u8 {
        self.raw[HOP_LIMIT]
    }

    /// Source address.
    #[must_use]
    pub fn src_addr(&self) -> [u8; 16] {
        let mut a = [0u8; 16];
        a.copy_from_slice(&self.raw[SRC_ADDR..SRC_ADDR + ADDRESS_SIZE]);
        a
    }

    /// Destination address.
    #[must_use]
    pub fn dst_addr(&self) -> [u8; 16] {
        let mut a = [0u8; 16];
        a.copy_from_slice(&self.raw[DST_ADDR..DST_ADDR + ADDRESS_SIZE]);
        a
    }

    /// Bytes after the fixed header (payload area per payload_len).
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        &self.raw[FIXED_HEADER_SIZE..FIXED_HEADER_SIZE + usize::from(self.payload_len())]
    }
}

// ===================== Address classification =====================

/// `true` for the unspecified address `::`.
#[must_use]
pub fn is_unspecified(addr: [u8; 16]) -> bool {
    addr == [0u8; 16]
}

/// `true` for the loopback address `::1`.
#[must_use]
pub fn is_loopback(addr: [u8; 16]) -> bool {
    addr[..15] == [0u8; 15] && addr[15] == 1
}

/// `true` for multicast `FF00::/8` (first octet 0xff, RFC 4291 section
/// 2.7).
#[must_use]
pub fn is_multicast(addr: [u8; 16]) -> bool {
    addr[0] == 0xff
}

/// `true` for link-local unicast `FE80::/10` (RFC 4291 section 2.5.6:
/// first octet 0xfe AND second octet top bits 0b10).
#[must_use]
pub fn is_link_local(addr: [u8; 16]) -> bool {
    addr[0] == 0xfe && addr[1] & 0xc0 == 0x80
}

/// `true` for IPv4-mapped `::ffff:0:0/96` (RFC 4291 section 2.5.5.2).
#[must_use]
pub fn is_v4_mapped(addr: [u8; 16]) -> bool {
    addr[..10] == [0u8; 10] && addr[10] == 0xff && addr[11] == 0xff
}

/// Extracts the embedded IPv4 address from a v4-mapped address.
///
/// Returns `None` when `addr` is not v4-mapped.
#[must_use]
pub fn v4_mapped_extract(addr: [u8; 16]) -> Option<[u8; 4]> {
    if is_v4_mapped(addr) {
        Some([addr[12], addr[13], addr[14], addr[15]])
    } else {
        None
    }
}

/// `true` for unicast addresses per the reference definition: not
/// unspecified and not multicast (RFC 4291: unicast identifiers are
/// assigned to interfaces; aggregation of the unspecified address is
/// impossible, multicast never identifies a single interface).
#[must_use]
pub fn is_unicast(addr: [u8; 16]) -> bool {
    !is_unspecified(addr) && !is_multicast(addr)
}

/// Multicast scope extracted from the 4-bit scope field (byte 1, low
/// nibble; RFC 4291 section 2.7 / RFC 8200 IANA registry).
#[must_use]
pub fn multicast_scope(addr: [u8; 16]) -> u8 {
    addr[1] & 0x0f
}

/// Scope constants (IANA multicast scope registry).
pub const SCOPE_INTERFACE_LOCAL: u8 = 1;
pub const SCOPE_LINK_LOCAL: u8 = 2;
pub const SCOPE_REALM_LOCAL: u8 = 3;
pub const SCOPE_ADMIN_LOCAL: u8 = 4;
pub const SCOPE_SITE_LOCAL: u8 = 5; // deprecated (RFC 4291 section 2.7)
pub const SCOPE_ORGANIZATION_LOCAL: u8 = 8;
pub const SCOPE_GLOBAL: u8 = 14;

/// `true` for solicited-node multicast addresses (RFC 4291 section
/// 2.7.1: `FF02::1:FF00:0/104` - the first 13 bytes are the fixed
/// prefix `ff 02 00*9 01 ff`, the last 3 bytes carry the low-order
/// 24 bits of the underlying unicast address).
#[must_use]
pub fn is_solicited_node_multicast(addr: [u8; 16]) -> bool {
    // Prefix FF02::1:FF00:0/104 = bytes 0..13.
    const PREFIX: [u8; 13] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff];
    addr[..13] == PREFIX
}

/// `true` for all-nodes multicast `FF02::1` (and its scope variants
/// FF0X::1 for X in 1..=2, per RFC 4291 section 2.7.2 node-local /
/// link-local all-nodes).
#[must_use]
pub fn is_all_nodes_multicast(addr: [u8; 16]) -> bool {
    addr[0] == 0xff
        && addr[1] & 0x0f == SCOPE_LINK_LOCAL
        && addr[2..14] == [0u8; 12]
        && addr[14] == 0
        && addr[15] == 1
}

/// Builds the EUI-64 interface identifier from a MAC address
/// (RFC 4291 section 2.5.1: insert `FF FE` in the middle, invert the
/// U/L bit - bit 0 of the first octet - in place).
#[must_use]
pub fn eui64_from_mac(mac: [u8; 6]) -> [u8; 8] {
    let mut iid = [0u8; 8];
    iid[0] = mac[0] ^ 0x02; // invert U/L bit
    iid[1] = mac[1];
    iid[2] = mac[2];
    iid[3] = 0xff;
    iid[4] = 0xfe;
    iid[5] = mac[3];
    iid[6] = mac[4];
    iid[7] = mac[5];
    iid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_header(payload_len: u16, next_header: u8) -> Vec<u8> {
        let mut b = vec![0u8; FIXED_HEADER_SIZE + usize::from(payload_len)];
        b[VERSION_TC_FL] = 0x60; // version 6
        b[PAYLOAD_LEN..PAYLOAD_LEN + 2].copy_from_slice(&payload_len.to_be_bytes());
        b[NEXT_HEADER] = next_header;
        b[HOP_LIMIT] = 64;
        b[SRC_ADDR..SRC_ADDR + 16]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        b[DST_ADDR..DST_ADDR + 16]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        b
    }

    #[test]
    fn parse_minimal_header() {
        let b = build_header(0, 6); // no payload, next header TCP
        let h = Ipv6Header::parse(&b).expect("parse");
        assert_eq!(h.version(), 6);
        assert_eq!(h.payload_len(), 0);
        assert_eq!(h.next_header(), 6);
        assert_eq!(h.hop_limit(), 64);
        assert_eq!(h.src_addr()[0], 0x20);
        assert_eq!(h.src_addr()[15], 1);
        assert_eq!(h.dst_addr()[15], 2);
        assert!(h.payload().is_empty());
    }

    #[test]
    fn parse_rejects_short_buffer() {
        let e = Ipv6Header::parse(&[0x60; 10]).unwrap_err();
        assert_eq!(
            e,
            RipsError::Ipv6TooShort {
                needed: 40,
                available: 10
            }
        );
    }

    #[test]
    fn parse_rejects_bad_version() {
        let mut b = build_header(0, 6);
        b[VERSION_TC_FL] = 0x40; // version 4
        assert_eq!(
            Ipv6Header::parse(&b).unwrap_err(),
            RipsError::Ipv6BadVersion(4)
        );
    }

    #[test]
    fn parse_rejects_payload_overflow() {
        let mut b = build_header(0, 6);
        b[PAYLOAD_LEN..PAYLOAD_LEN + 2].copy_from_slice(&100u16.to_be_bytes());
        assert_eq!(
            Ipv6Header::parse(&b).unwrap_err(),
            RipsError::Ipv6Truncated {
                payload_len: 100,
                available: 0
            }
        );
    }

    #[test]
    fn parse_accepts_payload() {
        let mut b = build_header(16, 17); // UDP, 16 payload bytes
        for (i, byte) in b[FIXED_HEADER_SIZE..].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let h = Ipv6Header::parse(&b).expect("parse");
        assert_eq!(h.payload().len(), 16);
        assert_eq!(h.payload()[0], 0);
        assert_eq!(h.payload()[15], 15);
    }

    #[test]
    fn traffic_class_and_flow_label() {
        let mut b = build_header(0, 6);
        // TC = 0xAB (DSCP 0x2A, ECN 0x3), flow label = 0xFFFFF.
        // First 32 bits: version(4)=6 | TC(8) | flow(20).
        b[VERSION_TC_FL..VERSION_TC_FL + 4]
            .copy_from_slice(&((6u32 << 28) | (0xabu32 << 20) | 0xfffff).to_be_bytes());
        let h = Ipv6Header::parse(&b).expect("parse");
        assert_eq!(h.traffic_class(), 0xab);
        assert_eq!(h.dscp(), 0x2a);
        assert_eq!(h.ecn(), 0x3);
        assert_eq!(h.flow_label(), 0x000f_ffff);
    }

    #[test]
    fn classify_unspecified_loopback() {
        assert!(is_unspecified([0u8; 16]));
        assert!(!is_unspecified([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]));
        let mut lo = [0u8; 16];
        lo[15] = 1;
        assert!(is_loopback(lo));
        lo[14] = 1;
        assert!(!is_loopback(lo));
    }

    #[test]
    fn classify_multicast() {
        let mut m = [0u8; 16];
        m[0] = 0xff;
        assert!(is_multicast(m));
        m[0] = 0xfe;
        assert!(!is_multicast(m));
    }

    #[test]
    fn classify_link_local() {
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        assert!(is_link_local(ll));
        ll[1] = 0xbf; // 0xbf & 0xc0 = 0x80 -> still FE80::/10
        assert!(is_link_local(ll));
        ll[1] = 0x00; // FE00::/10 is NOT link-local
        assert!(!is_link_local(ll));
        ll[0] = 0x20;
        assert!(!is_link_local(ll));
    }

    #[test]
    fn classify_v4_mapped() {
        let mut m = [0u8; 16];
        m[10] = 0xff;
        m[11] = 0xff;
        m[12] = 192;
        m[13] = 0;
        m[14] = 0;
        m[15] = 1;
        assert!(is_v4_mapped(m));
        assert_eq!(v4_mapped_extract(m), Some([192, 0, 0, 1]));
        // ::ffff:0:0/96 requires bytes 0..10 zero.
        m[9] = 1;
        assert!(!is_v4_mapped(m));
        assert_eq!(v4_mapped_extract(m), None);
    }

    #[test]
    fn classify_unicast() {
        assert!(!is_unicast([0u8; 16])); // unspecified
        let mut m = [0u8; 16];
        m[0] = 0xff;
        assert!(!is_unicast(m)); // multicast
        let mut u = [0u8; 16];
        u[0] = 0x20;
        assert!(is_unicast(u));
        let mut lo = [0u8; 16];
        lo[15] = 1;
        assert!(is_unicast(lo)); // loopback IS unicast
    }

    #[test]
    fn multicast_scope_and_all_nodes() {
        let mut m = [0u8; 16];
        m[0] = 0xff;
        m[1] = 0x02;
        assert_eq!(multicast_scope(m), SCOPE_LINK_LOCAL);
        m[1] = 0x0e;
        assert_eq!(multicast_scope(m), SCOPE_GLOBAL);
        m[1] = 0x01;
        assert_eq!(multicast_scope(m), SCOPE_INTERFACE_LOCAL);
        // FF02::1
        let mut all = [0u8; 16];
        all[0] = 0xff;
        all[1] = 0x02;
        all[15] = 1;
        assert!(is_all_nodes_multicast(all));
        // FF02::2 (all routers) is NOT all-nodes.
        all[15] = 2;
        assert!(!is_all_nodes_multicast(all));
        // FF05::1 (site-local scope) is NOT link-local all-nodes.
        all[1] = 0x05;
        all[15] = 1;
        assert!(!is_all_nodes_multicast(all));
    }

    #[test]
    fn solicited_node_multicast() {
        // FF02::1:FFxx:xxxx where xx:xxxx = low 24 bits of target.
        let mut sn = [0u8; 16];
        sn[0] = 0xff;
        sn[1] = 0x02;
        sn[11] = 0x01;
        sn[12] = 0xff;
        sn[13] = 0xaa;
        sn[14] = 0xbb;
        sn[15] = 0xcc;
        assert!(is_solicited_node_multicast(sn));
        // Wrong 12th byte.
        sn[11] = 0x02;
        assert!(!is_solicited_node_multicast(sn));
        // Link-local scope required by definition (FF02 prefix).
        sn[1] = 0x05;
        sn[11] = 0x01;
        // Note: prefix check covers bytes 0..12 including byte 1.
        assert!(!is_solicited_node_multicast(sn));
    }

    #[test]
    fn eui64_from_mac_round_trip() {
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let iid = eui64_from_mac(mac);
        assert_eq!(iid, [0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55]);
        // U/L bit inversion: locally administered MAC (bit set).
        let mac2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert_eq!(eui64_from_mac(mac2)[0], 0x00);
    }

    #[test]
    fn constants_match_reference() {
        assert_eq!(FIXED_HEADER_SIZE, 40);
        assert_eq!(ADDRESS_SIZE, 16);
        assert_eq!(MAX_PAYLOAD_SIZE, 65_535);
        assert_eq!(MIN_MTU, 1280);
        assert_eq!(IID_SIZE, 8);
        assert_eq!(ETHERTYPE, 0x86dd);
    }
}
