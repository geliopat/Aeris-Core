//! ICMPv4 message grammar: header layout, type/code registry,
//! checksum computation (RFC 792, RFC 1122 section 3.2.2, RFC 1812).
//!
//! Reference basis (clean-room semantics, pinned revisions - semantics
//! and RFC behaviour only, no code copied from Apache-2.0 sources):
//! the gtcpip ICMPv4 grammar of sing-tun `28b73db` (field offsets, the
//! type/code registry, the 8-byte minimum, the 8-byte minimum error
//! payload, and the checksum routine that skips the checksum field).
//!
//! # Conventions (documented divergences)
//!
//! - ICMPv4 has NO pseudo-header: the checksum covers the whole ICMP
//!   message (reference `ICMPv4Checksum`: payload contribution comes
//!   in separately, the header words around the field are summed
//!   here).
//! - [`Icmp4Header::is_checksum_valid`] is an Aeris addition for the
//!   C.7 receive path (the reference only generates): verification
//!   sums the WHOLE message including the stored field; validity
//!   means the fold equals `0xffff` (RFC 1071 verification property).
//!   Odd message lengths pad consistently on both paths (the payload
//!   tail IS the message tail).
//! - Type/Code are plain `u8` with named constants instead of the
//!   reference's byte newtypes (Rust idiom: the constants carry the
//!   RFC names; accessors stay allocation-free).
//! - No `Fields`/`encode` pair: ICMPv4 bodies are type-variable (the
//!   8-byte header is universal, everything after it depends on the
//!   type); the field setters + checksum primitives cover assembly
//!   (echo-reply wiring lands in C.7).

use crate::checksum;
use crate::error::RipsError;

/// Minimum ICMPv4 message size, bytes: type + code + checksum + 4
/// unused bytes (RFC 792 layout is universal across types).
pub const MIN_SIZE: usize = 8;
/// Smallest number of bytes of the original datagram's transport layer
/// an ICMP error message must embed (RFC 792 + RFC 1122 section
/// 3.2.2: "at least the first 8 data octets").
pub const MIN_ERROR_PAYLOAD_SIZE: usize = 8;
/// IANA protocol number of ICMP.
pub const PROTOCOL_NUMBER: u8 = 1;

// Field offsets (private; the public API is accessors).
const TYPE: usize = 0;
const CODE: usize = 1;
const CHECKSUM: usize = 2;
const IDENT_POINTER: usize = 4; // echo ident / param-problem pointer
const SEQUENCE_MTU: usize = 6; // echo sequence / fragmentation-needed MTU

// ======================== type registry (RFC 792) ========================

/// Echo Reply (RFC 792).
pub const TYPE_ECHO_REPLY: u8 = 0;
/// Destination Unreachable (RFC 792, codes per RFC 1122/RFC 1812).
pub const TYPE_DST_UNREACHABLE: u8 = 3;
/// Source Quench (RFC 792; deprecated by RFC 6633 but on the wire).
pub const TYPE_SRC_QUENCH: u8 = 4;
/// Redirect (RFC 792).
pub const TYPE_REDIRECT: u8 = 5;
/// Echo (RFC 792).
pub const TYPE_ECHO: u8 = 8;
/// Time Exceeded (RFC 792).
pub const TYPE_TIME_EXCEEDED: u8 = 11;
/// Parameter Problem (RFC 792).
pub const TYPE_PARAM_PROBLEM: u8 = 12;
/// Timestamp (RFC 792).
pub const TYPE_TIMESTAMP: u8 = 13;
/// Timestamp Reply (RFC 792).
pub const TYPE_TIMESTAMP_REPLY: u8 = 14;
/// Information Request (RFC 792; obsolete, kept for registry parity).
pub const TYPE_INFO_REQUEST: u8 = 15;
/// Information Reply (RFC 792; obsolete, kept for registry parity).
pub const TYPE_INFO_REPLY: u8 = 16;

// ==================== Destination Unreachable codes ====================

/// Net Unreachable.
pub const CODE_DST_NET_UNREACHABLE: u8 = 0;
/// Host Unreachable.
pub const CODE_DST_HOST_UNREACHABLE: u8 = 1;
/// Protocol Unreachable.
pub const CODE_DST_PROTO_UNREACHABLE: u8 = 2;
/// Port Unreachable.
pub const CODE_DST_PORT_UNREACHABLE: u8 = 3;
/// Fragmentation Needed and Don't Fragment was Set.
pub const CODE_DST_FRAG_NEEDED: u8 = 4;
/// Source Route Failed.
pub const CODE_DST_SOURCE_ROUTE_FAILED: u8 = 5;
/// Destination Network Unknown.
pub const CODE_DST_NET_UNKNOWN: u8 = 6;
/// Destination Host Unknown.
pub const CODE_DST_HOST_UNKNOWN: u8 = 7;
/// Source Host Isolated.
pub const CODE_DST_HOST_ISOLATED: u8 = 8;
/// Communication with Destination Network Administratively Prohibited.
pub const CODE_DST_NET_PROHIBITED: u8 = 9;
/// Communication with Destination Host Administratively Prohibited.
pub const CODE_DST_HOST_PROHIBITED: u8 = 10;
/// Destination Network Unreachable for Type of Service.
pub const CODE_DST_NET_UNREACHABLE_TOS: u8 = 11;
/// Destination Host Unreachable for Type of Service.
pub const CODE_DST_HOST_UNREACHABLE_TOS: u8 = 12;
/// Communication Administratively Prohibited.
pub const CODE_DST_ADMIN_PROHIBITED: u8 = 13;
/// Host Precedence Violation.
pub const CODE_DST_HOST_PRECEDENCE_VIOLATION: u8 = 14;
/// Precedence Cutoff in Effect.
pub const CODE_DST_PRECEDENCE_CUTOFF: u8 = 15;

// ====================== Time Exceeded codes (RFC 792) ======================

/// Time to Live Exceeded in Transit.
pub const CODE_TTL_EXCEEDED: u8 = 0;
/// Fragment Reassembly Time Exceeded.
pub const CODE_REASSEMBLY_TIMEOUT: u8 = 1;

/// Code value used where the type defines no codes (reference
/// `ICMPv4UnusedCode` parity).
pub const CODE_UNUSED: u8 = 0;

// ============================ header view ============================

/// Parsed ICMPv4 message borrowing the buffer.
///
/// Construct only via [`Icmp4Header::parse`], which validates the
/// 8-byte minimum (fail-closed); accessors then never fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmp4Header<'a> {
    raw: &'a [u8],
}

impl<'a> Icmp4Header<'a> {
    /// Parses and validates an ICMPv4 message (minimum size,
    /// fail-closed).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        if bytes.len() < MIN_SIZE {
            return Err(RipsError::IcmpTooShort {
                needed: MIN_SIZE,
                available: bytes.len(),
            });
        }
        Ok(Self { raw: bytes })
    }

    /// Type field.
    #[must_use]
    pub fn msg_type(&self) -> u8 {
        self.raw[TYPE]
    }

    /// Code field (meaning depends on the type).
    #[must_use]
    pub fn code(&self) -> u8 {
        self.raw[CODE]
    }

    /// Checksum field.
    #[must_use]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.raw[CHECKSUM], self.raw[CHECKSUM + 1]])
    }

    /// Identifier field (Echo Request/Reply; reference
    /// `icmpv4IdentOffset`).
    #[must_use]
    pub fn ident(&self) -> u16 {
        u16::from_be_bytes([self.raw[IDENT_POINTER], self.raw[IDENT_POINTER + 1]])
    }

    /// Sequence field (Echo Request/Reply; reference
    /// `icmpv4SequenceOffset`).
    #[must_use]
    pub fn sequence(&self) -> u16 {
        u16::from_be_bytes([self.raw[SEQUENCE_MTU], self.raw[SEQUENCE_MTU + 1]])
    }

    /// MTU field (Destination Unreachable / Fragmentation Needed;
    /// reference `icmpv4MTUOffset`).
    #[must_use]
    pub fn mtu(&self) -> u16 {
        u16::from_be_bytes([self.raw[SEQUENCE_MTU], self.raw[SEQUENCE_MTU + 1]])
    }

    /// Pointer field (Parameter Problem; reference
    /// `icmpv4PointerOffset`).
    #[must_use]
    pub fn pointer(&self) -> u8 {
        self.raw[IDENT_POINTER]
    }

    /// Message body (`raw[MIN_SIZE..]`): for error messages, the
    /// embedded original datagram header + first bytes (RFC 1122
    /// section 3.2.2); for echo, the identifying data.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        &self.raw[MIN_SIZE..]
    }

    /// Final checksum value to store in the field (reference
    /// `ICMPv4Checksum` parity): sums the header words AROUND the
    /// checksum field (offsets 2..4 skipped) seeded with the payload
    /// checksum contribution, and complements. NO pseudo-header
    /// (ICMPv4 has none).
    #[must_use]
    pub fn calculate_checksum(&self, payload_checksum: u16) -> u16 {
        let xsum = checksum::sum_with(&self.raw[..TYPE + 2], payload_checksum);
        let total = checksum::sum_with(&self.raw[CHECKSUM + 2..MIN_SIZE], xsum);
        !total
    }

    /// Verifies the message checksum (Aeris addition, documented):
    /// sums the WHOLE message including the stored checksum field;
    /// validity means the fold equals `0xffff` (RFC 1071 verification
    /// property).
    #[must_use]
    pub fn is_checksum_valid(&self) -> bool {
        checksum::sum(self.raw) == 0xffff
    }
}

// ========================= mutation helpers =========================

fn require(buf: &[u8], needed: usize) -> Result<(), RipsError> {
    if buf.len() < needed {
        return Err(RipsError::IcmpTooShort {
            needed,
            available: buf.len(),
        });
    }
    Ok(())
}

fn read_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([buf[offset], buf[offset + 1]])
}

fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

/// Sets the type field (needs [`MIN_SIZE`] bytes - the universal
/// header).
pub fn set_type(buf: &mut [u8], t: u8) -> Result<(), RipsError> {
    require(buf, MIN_SIZE)?;
    buf[TYPE] = t;
    Ok(())
}

/// Sets the code field.
pub fn set_code(buf: &mut [u8], c: u8) -> Result<(), RipsError> {
    require(buf, MIN_SIZE)?;
    buf[CODE] = c;
    Ok(())
}

/// Sets the checksum field verbatim (computed values come from
/// [`Icmp4Header::calculate_checksum`]).
pub fn set_checksum(buf: &mut [u8], xsum: u16) -> Result<(), RipsError> {
    require(buf, MIN_SIZE)?;
    write_u16(buf, CHECKSUM, xsum);
    Ok(())
}

/// Sets the identifier field (echo messages).
pub fn set_ident(buf: &mut [u8], ident: u16) -> Result<(), RipsError> {
    require(buf, IDENT_POINTER + 2)?;
    write_u16(buf, IDENT_POINTER, ident);
    Ok(())
}

/// Replaces the identifier field, updating the checksum incrementally
/// (RFC 1071 section 3 paragraph 4; reference
/// `SetIdentWithChecksumUpdate` parity - ICMPv4 checksums are
/// mandatory, no zero rule).
pub fn set_ident_with_checksum_update(buf: &mut [u8], new: u16) -> Result<(), RipsError> {
    require(buf, MIN_SIZE)?;
    let old = read_u16(buf, IDENT_POINTER);
    write_u16(buf, IDENT_POINTER, new);
    let xsum = read_u16(buf, CHECKSUM);
    let updated = checksum::update_u16(!xsum, old, new);
    write_u16(buf, CHECKSUM, !updated);
    Ok(())
}

/// Sets the sequence field (echo messages).
pub fn set_sequence(buf: &mut [u8], sequence: u16) -> Result<(), RipsError> {
    require(buf, SEQUENCE_MTU + 2)?;
    write_u16(buf, SEQUENCE_MTU, sequence);
    Ok(())
}

/// Sets the MTU field (Fragmentation Needed messages).
pub fn set_mtu(buf: &mut [u8], mtu: u16) -> Result<(), RipsError> {
    require(buf, SEQUENCE_MTU + 2)?;
    write_u16(buf, SEQUENCE_MTU, mtu);
    Ok(())
}

/// Sets the pointer field (Parameter Problem messages).
pub fn set_pointer(buf: &mut [u8], pointer: u8) -> Result<(), RipsError> {
    require(buf, IDENT_POINTER + 1)?;
    buf[IDENT_POINTER] = pointer;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal ICMPv4 message with the given type/code and
    /// body.
    fn message(t: u8, code: u8, xsum: u16, body: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; MIN_SIZE + body.len()];
        buf[TYPE] = t;
        buf[CODE] = code;
        write_u16(&mut buf, CHECKSUM, xsum);
        buf[MIN_SIZE..].copy_from_slice(body);
        buf
    }

    #[test]
    fn parse_validates_min_size_fail_closed() {
        let err = Icmp4Header::parse(&[0u8; 7]).unwrap_err();
        assert!(matches!(
            err,
            RipsError::IcmpTooShort {
                needed: 8,
                available: 7
            }
        ));
        assert!(Icmp4Header::parse(&[0u8; 8]).is_ok());
    }

    #[test]
    fn accessors_read_fields() {
        // Echo request: ident + sequence in the header tail.
        let mut msg = message(TYPE_ECHO, CODE_UNUSED, 0, &[0xde, 0xad]);
        write_u16(&mut msg, IDENT_POINTER, 0x1234);
        write_u16(&mut msg, SEQUENCE_MTU, 0x5678);
        let hdr = Icmp4Header::parse(&msg).unwrap();
        assert_eq!(hdr.msg_type(), TYPE_ECHO);
        assert_eq!(hdr.code(), 0);
        assert_eq!(hdr.ident(), 0x1234);
        assert_eq!(hdr.sequence(), 0x5678);
        assert_eq!(hdr.payload(), &[0xde, 0xad]);
        // Fragmentation needed: MTU in the same slot.
        let mut frag = message(TYPE_DST_UNREACHABLE, CODE_DST_FRAG_NEEDED, 0, &[]);
        write_u16(&mut frag, SEQUENCE_MTU, 1500);
        let hdr2 = Icmp4Header::parse(&frag).unwrap();
        assert_eq!(hdr2.mtu(), 1500);
        // Parameter problem: pointer in the ident slot.
        let mut param = message(TYPE_PARAM_PROBLEM, 0, 0, &[]);
        param[IDENT_POINTER] = 12;
        let hdr3 = Icmp4Header::parse(&param).unwrap();
        assert_eq!(hdr3.pointer(), 12);
    }

    #[test]
    fn type_code_registry_matches_rfc() {
        // RFC 792 type values.
        assert_eq!(TYPE_ECHO_REPLY, 0);
        assert_eq!(TYPE_DST_UNREACHABLE, 3);
        assert_eq!(TYPE_SRC_QUENCH, 4);
        assert_eq!(TYPE_REDIRECT, 5);
        assert_eq!(TYPE_ECHO, 8);
        assert_eq!(TYPE_TIME_EXCEEDED, 11);
        assert_eq!(TYPE_PARAM_PROBLEM, 12);
        assert_eq!(TYPE_TIMESTAMP, 13);
        assert_eq!(TYPE_TIMESTAMP_REPLY, 14);
        assert_eq!(TYPE_INFO_REQUEST, 15);
        assert_eq!(TYPE_INFO_REPLY, 16);
        // DstUnreachable codes 0..=15 (RFC 792/1122/1812).
        assert_eq!(CODE_DST_NET_UNREACHABLE, 0);
        assert_eq!(CODE_DST_HOST_UNREACHABLE, 1);
        assert_eq!(CODE_DST_PROTO_UNREACHABLE, 2);
        assert_eq!(CODE_DST_PORT_UNREACHABLE, 3);
        assert_eq!(CODE_DST_FRAG_NEEDED, 4);
        assert_eq!(CODE_DST_SOURCE_ROUTE_FAILED, 5);
        assert_eq!(CODE_DST_NET_UNKNOWN, 6);
        assert_eq!(CODE_DST_HOST_UNKNOWN, 7);
        assert_eq!(CODE_DST_HOST_ISOLATED, 8);
        assert_eq!(CODE_DST_NET_PROHIBITED, 9);
        assert_eq!(CODE_DST_HOST_PROHIBITED, 10);
        assert_eq!(CODE_DST_NET_UNREACHABLE_TOS, 11);
        assert_eq!(CODE_DST_HOST_UNREACHABLE_TOS, 12);
        assert_eq!(CODE_DST_ADMIN_PROHIBITED, 13);
        assert_eq!(CODE_DST_HOST_PRECEDENCE_VIOLATION, 14);
        assert_eq!(CODE_DST_PRECEDENCE_CUTOFF, 15);
        // Time exceeded codes.
        assert_eq!(CODE_TTL_EXCEEDED, 0);
        assert_eq!(CODE_REASSEMBLY_TIMEOUT, 1);
        // Module constants.
        assert_eq!(MIN_SIZE, 8);
        assert_eq!(MIN_ERROR_PAYLOAD_SIZE, 8);
        assert_eq!(PROTOCOL_NUMBER, 1);
        assert_eq!(CODE_UNUSED, 0);
    }

    #[test]
    fn checksum_hand_computed_and_round_trip() {
        // Echo message: header words around the field = type/code word
        // (0x0800) + ident/sequence words; payload separate.
        let body = [0x01, 0x02, 0x03, 0x04]; // words 0x0102 + 0x0304
        let mut msg = message(TYPE_ECHO, CODE_UNUSED, 0, &body);
        write_u16(&mut msg, IDENT_POINTER, 0x0001);
        write_u16(&mut msg, SEQUENCE_MTU, 0x0002);
        let payload_xsum = checksum::sum(&body); // 0x0406
        let hdr = Icmp4Header::parse(&msg).unwrap();
        // Hand computation: payload 0x0406 + type/code 0x0800 +
        // ident 0x0001 + sequence 0x0002 = 0x0C09 -> complement.
        let stored = hdr.calculate_checksum(payload_xsum);
        assert_eq!(stored, !0x0C09);
        msg[CHECKSUM..CHECKSUM + 2].copy_from_slice(&stored.to_be_bytes());
        // Whole-message verification passes.
        let hdr2 = Icmp4Header::parse(&msg).unwrap();
        assert!(hdr2.is_checksum_valid());
        // Corruption breaks it.
        let mut corrupt = msg.clone();
        corrupt[MIN_SIZE] ^= 0x01;
        assert!(!Icmp4Header::parse(&corrupt).unwrap().is_checksum_valid());
    }

    #[test]
    fn checksum_odd_payload_pads_consistently() {
        // Odd-length body: generation pads the payload tail; whole
        // message verification pads the same position (documented
        // equivalence).
        let body = [0xaa, 0xbb, 0xcc]; // odd: tail pads as high byte
        let mut msg = message(TYPE_ECHO, 0, 0, &body);
        write_u16(&mut msg, IDENT_POINTER, 0x000a);
        let hdr = Icmp4Header::parse(&msg).unwrap();
        let stored = hdr.calculate_checksum(checksum::sum(&body));
        msg[CHECKSUM..CHECKSUM + 2].copy_from_slice(&stored.to_be_bytes());
        assert!(Icmp4Header::parse(&msg).unwrap().is_checksum_valid());
    }

    #[test]
    fn ident_update_checksum_mirrors_recompute() {
        let body = [0x07u8; 4];
        let mut msg = message(TYPE_ECHO, 0, 0, &body);
        write_u16(&mut msg, IDENT_POINTER, 0x0001);
        let hdr = Icmp4Header::parse(&msg).unwrap();
        let stored = hdr.calculate_checksum(checksum::sum(&body));
        msg[CHECKSUM..CHECKSUM + 2].copy_from_slice(&stored.to_be_bytes());
        assert!(Icmp4Header::parse(&msg).unwrap().is_checksum_valid());
        // Incremental ident update keeps validity.
        set_ident_with_checksum_update(&mut msg, 0x0002).unwrap();
        let hdr2 = Icmp4Header::parse(&msg).unwrap();
        assert_eq!(hdr2.ident(), 0x0002);
        assert!(hdr2.is_checksum_valid(), "incremental update must hold");
        // Cross-check against full recomputation.
        let mut recompute = msg.clone();
        recompute[CHECKSUM..CHECKSUM + 2].copy_from_slice(&[0, 0]);
        let full = Icmp4Header::parse(&recompute)
            .unwrap()
            .calculate_checksum(checksum::sum(&body));
        assert_eq!(hdr2.checksum(), full);
        // Fail-closed on short buffers.
        assert!(matches!(
            set_ident_with_checksum_update(&mut msg[..4], 1),
            Err(RipsError::IcmpTooShort { .. })
        ));
    }

    #[test]
    fn setters_write_fields_and_fail_closed() {
        let mut msg = message(TYPE_ECHO, 0, 0, &[]);
        set_type(&mut msg, TYPE_ECHO_REPLY).unwrap();
        set_code(&mut msg, 3).unwrap();
        set_checksum(&mut msg, 0xbeef).unwrap();
        set_ident(&mut msg, 0x1111).unwrap();
        set_sequence(&mut msg, 0x2222).unwrap();
        let hdr = Icmp4Header::parse(&msg).unwrap();
        assert_eq!(hdr.msg_type(), TYPE_ECHO_REPLY);
        assert_eq!(hdr.code(), 3);
        assert_eq!(hdr.checksum(), 0xbeef);
        assert_eq!(hdr.ident(), 0x1111);
        assert_eq!(hdr.sequence(), 0x2222);
        // Per-field minimums (fail-closed, precise): type/code/
        // checksum need the universal 8-byte header; ident/sequence/
        // mtu/pointer need their own field end.
        let four = &mut msg[..4];
        assert!(set_type(four, 0).is_err()); // universal header needed
        assert!(set_checksum(&mut msg[..3], 1).is_err()); // field ends at 4
        assert!(set_ident(&mut msg[..5], 1).is_err()); // ident ends at 6
        assert!(set_sequence(&mut msg[..7], 1).is_err()); // sequence ends at 8
        assert!(set_pointer(&mut msg[..4], 1).is_err()); // pointer ends at 5
        set_pointer(&mut msg, 9).unwrap();
        assert_eq!(Icmp4Header::parse(&msg).unwrap().pointer(), 9);
        set_mtu(&mut msg, 1280).unwrap();
        assert_eq!(Icmp4Header::parse(&msg).unwrap().mtu(), 1280);
    }
}
