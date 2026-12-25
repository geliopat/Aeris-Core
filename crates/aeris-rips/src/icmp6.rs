//! ICMPv6 message grammar: header layout, type/code registry,
//! error-class classification, pseudo-header checksum computation
//! (RFC 4443, RFC 4861 for the NDP hop limit).
//!
//! Reference basis (clean-room semantics, pinned revisions - semantics
//! and RFC behaviour only, no code copied from Apache-2.0 sources):
//! the gtcpip ICMPv6 grammar of sing-tun `28b73db` (4-byte header,
//! 8-byte minimum for echo/error messages, type/code registry, the
//! error-class bit rule, type-specific u32 at offset 4, and the
//! pseudo-header checksum routine that skips the checksum field).
//!
//! # Conventions (documented divergences)
//!
//! - [`Icmpv6Header::parse`] enforces the 4-byte HEADER (type, code,
//!   checksum), NOT the 8-byte message minimum: Router Solicitation
//!   messages are header plus a reserved quad plus options (RFC 4861
//!   section 4.1), so a blanket minimum would reject valid NDP shapes.
//!   Per-type minimums are enforced by the callers: echo/error message
//!   bodies (C.7) use [`MIN_SIZE`]; NDP message bodies land in
//!   `ndp.rs` (C.4a-c).
//! - [`Icmpv6Header::payload`] is fail-SOFT on short messages (empty
//!   slice below [`MIN_SIZE`]) for the same NDP reason; it never
//!   panics (D-35).
//! - The pseudo-header transport length is the whole message length
//!   (`raw.len()` as `u16`, wrapping): ICMPv6 messages cannot exceed
//!   the IP total-length bound (65535), so the wrap is unreachable;
//!   documented instead of asserted.
//! - [`Icmpv6Header::is_checksum_valid`] is an Aeris addition for the
//!   C.7 receive path (the reference only generates): pseudo-header +
//!   whole message including the stored field must fold to `0xffff`
//!   (RFC 1071 verification property).
//! - Type/Code are plain `u8` with named constants instead of the
//!   reference's byte newtypes (Rust idiom, same as [`crate::icmp4`]).
//! - NDP message minimum sizes (NS/NA/RS/RA) live in `ndp.rs`
//!   (C.4a-c), where their bodies are defined.

use crate::checksum;
use crate::error::RipsError;

/// ICMPv6 header size, bytes: type + code + checksum (RFC 4443
/// section 2.1); the message body starts right after.
pub const HEADER_SIZE: usize = 4;
/// Minimum size of a full ICMPv6 message with type-specific data
/// (echo/error per RFC 4443; RS is shorter - see module docs).
pub const MIN_SIZE: usize = 8;
/// Offset of the message payload (after the 4-byte header + 4-byte
/// type-specific field).
pub const PAYLOAD_OFFSET: usize = 8;
/// IANA protocol number of ICMPv6.
pub const PROTOCOL_NUMBER: u8 = 58;
/// Expected IP hop limit of received NDP packets and the value all
/// outgoing NDP packets must use (RFC 4861 sections 4.1-4.5, 6.1.1,
/// 6.1.2, 7.1.1, 7.1.2, 8.1: anything else MUST be silently dropped).
pub const NDP_HOP_LIMIT: u8 = 255;

// Field offsets (private; the public API is accessors).
const TYPE: usize = 0;
const CODE: usize = 1;
const CHECKSUM: usize = 2;
const TYPE_SPECIFIC: usize = 4; // u32: pointer / MTU / (echo) ident slot
const IDENT: usize = 4; // echo ident (u16, first half of type-specific)
const SEQUENCE: usize = 6; // echo sequence (u16, second half)

// ========================= type registry (RFC 4443) =========================

/// Destination Unreachable.
pub const TYPE_DST_UNREACHABLE: u8 = 1;
/// Packet Too Big.
pub const TYPE_PACKET_TOO_BIG: u8 = 2;
/// Time Exceeded.
pub const TYPE_TIME_EXCEEDED: u8 = 3;
/// Parameter Problem.
pub const TYPE_PARAM_PROBLEM: u8 = 4;
/// Multicast Listener Query (RFC 2710).
pub const TYPE_MLD_QUERY: u8 = 130;
/// Multicast Listener Report (RFC 2710).
pub const TYPE_MLD_REPORT: u8 = 131;
/// Multicast Listener Done (RFC 2710).
pub const TYPE_MLD_DONE: u8 = 132;
/// Router Solicitation (RFC 4861).
pub const TYPE_ROUTER_SOLICIT: u8 = 133;
/// Router Advertisement (RFC 4861).
pub const TYPE_ROUTER_ADVERT: u8 = 134;
/// Neighbor Solicitation (RFC 4861).
pub const TYPE_NEIGHBOR_SOLICIT: u8 = 135;
/// Neighbor Advertisement (RFC 4861).
pub const TYPE_NEIGHBOR_ADVERT: u8 = 136;
/// Redirect (RFC 4861).
pub const TYPE_REDIRECT: u8 = 137;
/// Echo Request (RFC 4443).
pub const TYPE_ECHO_REQUEST: u8 = 128;
/// Echo Reply (RFC 4443).
pub const TYPE_ECHO_REPLY: u8 = 129;
/// Multicast Listener Report Version 2 (RFC 3810).
pub const TYPE_MLD_V2_REPORT: u8 = 143;

// ==================== Destination Unreachable codes ====================

/// No route to destination.
pub const CODE_DST_NETWORK_UNREACHABLE: u8 = 0;
/// Communication with destination administratively prohibited.
pub const CODE_DST_PROHIBITED: u8 = 1;
/// Beyond scope of address.
pub const CODE_DST_BEYOND_SCOPE: u8 = 2;
/// Address unreachable.
pub const CODE_DST_ADDRESS_UNREACHABLE: u8 = 3;
/// Port unreachable.
pub const CODE_DST_PORT_UNREACHABLE: u8 = 4;
/// Reject route to destination.
pub const CODE_DST_POLICY: u8 = 5;
/// Reject route to destination (RFC 4443 section 3.1 name).
pub const CODE_DST_REJECT_ROUTE: u8 = 6;

// ====================== Time Exceeded codes (RFC 4443) ======================

/// Hop Limit exceeded in transit.
pub const CODE_HOPLIMIT_EXCEEDED: u8 = 0;
/// Fragment reassembly time exceeded.
pub const CODE_REASSEMBLY_TIMEOUT: u8 = 1;

// ===================== Parameter Problem codes (RFC 4443) =====================

/// Erroneous header field encountered.
pub const CODE_ERRONEOUS_HEADER: u8 = 0;
/// Unrecognized Next Header type encountered.
pub const CODE_UNKNOWN_HEADER: u8 = 1;
/// Unrecognized IPv6 option encountered.
pub const CODE_UNKNOWN_OPTION: u8 = 2;

/// Code value used where the type defines no codes (reference
/// `ICMPv6UnusedCode` parity).
pub const CODE_UNUSED: u8 = 0;

/// Whether `typ` is an ICMPv6 ERROR message class (RFC 4443 section
/// 2.1: error messages have types 0..=127 - the high-order bit of the
/// type field is zero; informational messages are 128..=255).
#[must_use]
pub const fn is_error_type(typ: u8) -> bool {
    typ & 0x80 == 0
}

// ============================ header view ============================

/// Parsed ICMPv6 message borrowing the buffer.
///
/// Construct only via [`Icmpv6Header::parse`], which validates the
/// 4-byte header (fail-closed); accessors then never fail. Per-type
/// body minimums are caller-enforced (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmpv6Header<'a> {
    raw: &'a [u8],
}

impl<'a> Icmpv6Header<'a> {
    /// Parses and validates an ICMPv6 header (4-byte minimum,
    /// fail-closed; see module docs for per-type minimums).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        if bytes.len() < HEADER_SIZE {
            return Err(RipsError::IcmpTooShort {
                needed: HEADER_SIZE,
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

    /// True when the message is an error-class message (RFC 4443
    /// section 2.1 high-order-bit rule).
    #[must_use]
    pub fn is_error(&self) -> bool {
        is_error_type(self.raw[TYPE])
    }

    /// Checksum field (mandatory for ICMPv6 - never a "disabled"
    /// marker).
    #[must_use]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.raw[CHECKSUM], self.raw[CHECKSUM + 1]])
    }

    /// Type-specific field (u32 at offset 4): the pointer for
    /// Parameter Problem, the MTU for Packet Too Big, the upper 16
    /// bits of the echo ident slot (RFC 4443 Appendix A item 4:
    /// errors carry exactly 32 bits of type-specific data).
    #[must_use]
    pub fn type_specific(&self) -> u32 {
        u32::from_be_bytes([
            self.raw[TYPE_SPECIFIC],
            self.raw[TYPE_SPECIFIC + 1],
            self.raw[TYPE_SPECIFIC + 2],
            self.raw[TYPE_SPECIFIC + 3],
        ])
    }

    /// MTU field (Packet Too Big; u32 at offset 4 - same slot as
    /// type-specific).
    #[must_use]
    pub fn mtu(&self) -> u32 {
        self.type_specific()
    }

    /// Identifier field (Echo Request/Reply; u16 at offset 4).
    #[must_use]
    pub fn ident(&self) -> u16 {
        u16::from_be_bytes([self.raw[IDENT], self.raw[IDENT + 1]])
    }

    /// Sequence field (Echo Request/Reply; u16 at offset 6).
    #[must_use]
    pub fn sequence(&self) -> u16 {
        u16::from_be_bytes([self.raw[SEQUENCE], self.raw[SEQUENCE + 1]])
    }

    /// Message body per RFC 4443 section 2.1: everything after the
    /// 4-byte header (safe after [`Self::parse`]).
    #[must_use]
    pub fn message_body(&self) -> &'a [u8] {
        &self.raw[HEADER_SIZE..]
    }

    /// Message payload (after the 8-byte header + type-specific
    /// area). Fail-soft: messages shorter than [`MIN_SIZE`] (e.g.
    /// Router Solicitation) have no payload area - returns empty
    /// instead of panicking (module docs).
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        self.raw.get(PAYLOAD_OFFSET..).unwrap_or(&[])
    }

    /// Final checksum value to store in the field (reference
    /// `ICMPv6Checksum` parity): pseudo-header over protocol 58 with
    /// the whole message length, combined with the payload checksum
    /// contribution, plus the header words AROUND the checksum field
    /// (offsets 2..4 skipped), complemented. The ICMPv6 checksum is
    /// MANDATORY (RFC 4443 section 2.2) - no zero rule, no
    /// normalization.
    ///
    /// # Payload contract (panic-free for every parsed length)
    ///
    /// - Complete messages (len >= [`PAYLOAD_OFFSET`]): `payload_checksum`
    ///   is the one's complement sum of `raw[PAYLOAD_OFFSET..]`; the
    ///   function sums the type-specific slot `raw[4..8]` itself.
    /// - Short messages (RS shape, len < [`PAYLOAD_OFFSET`]): the
    ///   type-specific slot is partial - the function sums
    ///   `raw[4..len]` (all option bytes) and `payload_checksum` must
    ///   cover nothing (pass 0).
    ///
    /// Both cases cover every byte exactly once (no overlap, no gap).
    #[must_use]
    pub fn calculate_checksum(&self, src: &[u8], dst: &[u8], payload_checksum: u16) -> u16 {
        let pseudo = checksum::pseudo_header_checksum(
            PROTOCOL_NUMBER,
            src,
            dst,
            // Transport length = whole ICMP message; wrapping mirrors
            // the reference uint16 cast (unreachable overflow: message
            // length bounded by the IP total-length limit).
            self.raw.len() as u16,
        );
        let mut xsum = checksum::combine(pseudo, payload_checksum);
        xsum = checksum::sum_with(&self.raw[..TYPE + 2], xsum);
        xsum = checksum::sum_with(
            &self.raw[CHECKSUM + 2..self.raw.len().min(PAYLOAD_OFFSET)],
            xsum,
        );
        !xsum
    }

    /// Verifies the message checksum (Aeris addition, documented):
    /// pseudo-header + whole message INCLUDING the stored checksum
    /// field must fold to `0xffff` (RFC 1071 verification property).
    #[must_use]
    pub fn is_checksum_valid(&self, src: &[u8], dst: &[u8]) -> bool {
        let pseudo =
            checksum::pseudo_header_checksum(PROTOCOL_NUMBER, src, dst, self.raw.len() as u16);
        checksum::sum_with(self.raw, pseudo) == 0xffff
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

/// Sets the type field (needs 1 byte - the type is always present).
pub fn set_type(buf: &mut [u8], t: u8) -> Result<(), RipsError> {
    require(buf, TYPE + 1)?;
    buf[TYPE] = t;
    Ok(())
}

/// Sets the code field (needs 2 bytes).
pub fn set_code(buf: &mut [u8], c: u8) -> Result<(), RipsError> {
    require(buf, CODE + 1)?;
    buf[CODE] = c;
    Ok(())
}

/// Sets the checksum field verbatim (computed values come from
/// [`Icmpv6Header::calculate_checksum`]; needs the 4-byte header).
pub fn set_checksum(buf: &mut [u8], xsum: u16) -> Result<(), RipsError> {
    require(buf, CHECKSUM + 2)?;
    write_u16(buf, CHECKSUM, xsum);
    Ok(())
}

/// Sets the type-specific u32 field (needs 8 bytes).
pub fn set_type_specific(buf: &mut [u8], value: u32) -> Result<(), RipsError> {
    require(buf, TYPE_SPECIFIC + 4)?;
    buf[TYPE_SPECIFIC..TYPE_SPECIFIC + 4].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Sets the MTU field (Packet Too Big; u32, needs 8 bytes).
pub fn set_mtu(buf: &mut [u8], mtu: u32) -> Result<(), RipsError> {
    set_type_specific(buf, mtu)
}

/// Sets the identifier field (echo messages; needs 6 bytes).
pub fn set_ident(buf: &mut [u8], ident: u16) -> Result<(), RipsError> {
    require(buf, IDENT + 2)?;
    write_u16(buf, IDENT, ident);
    Ok(())
}

/// Replaces the identifier field, updating the checksum incrementally
/// (RFC 1071 section 3 paragraph 4; reference
/// `SetIdentWithChecksumUpdate` parity). NOTE: the stored checksum
/// covers the pseudo-header too - an incremental field update keeps
/// the pseudo-header contribution intact, so validity is preserved.
pub fn set_ident_with_checksum_update(buf: &mut [u8], new: u16) -> Result<(), RipsError> {
    require(buf, CHECKSUM + 2)?;
    let old = read_u16(buf, IDENT);
    write_u16(buf, IDENT, new);
    let xsum = read_u16(buf, CHECKSUM);
    let updated = checksum::update_u16(!xsum, old, new);
    write_u16(buf, CHECKSUM, !updated);
    Ok(())
}

/// Sets the sequence field (echo messages; needs 8 bytes).
pub fn set_sequence(buf: &mut [u8], sequence: u16) -> Result<(), RipsError> {
    require(buf, SEQUENCE + 2)?;
    write_u16(buf, SEQUENCE, sequence);
    Ok(())
}

/// Replaces an address in the pseudo-header contribution of the
/// checksum (reference `UpdateChecksumPseudoHeaderAddress` parity).
///
/// ICMPv6 checksums are MANDATORY: always the complete-checksum
/// convention (invert before and after), no zero-checksum rule.
/// Address lengths must match and be even (IPv6: 16); violations
/// yield [`RipsError::ChecksumAddressUpdate`] instead of the
/// reference panic (fail-closed divergence, documented).
pub fn update_checksum_pseudo_header_address(
    buf: &mut [u8],
    old_addr: &[u8],
    new_addr: &[u8],
) -> Result<(), RipsError> {
    require(buf, CHECKSUM + 2)?;
    let xsum = !read_u16(buf, CHECKSUM);
    let Some(updated) = checksum::update_address(xsum, old_addr, new_addr) else {
        return Err(RipsError::ChecksumAddressUpdate {
            reason: "address lengths differ or are odd",
        });
    };
    write_u16(buf, CHECKSUM, !updated);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal ICMPv6 message with the given type/code and
    /// body.
    fn message(t: u8, code: u8, xsum: u16, body: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_SIZE + body.len()];
        buf[TYPE] = t;
        buf[CODE] = code;
        write_u16(&mut buf, CHECKSUM, xsum);
        buf[HEADER_SIZE..].copy_from_slice(body);
        buf
    }

    #[test]
    fn parse_validates_header_min_fail_closed() {
        let err = Icmpv6Header::parse(&[0u8; 3]).unwrap_err();
        assert!(matches!(
            err,
            RipsError::IcmpTooShort {
                needed: 4,
                available: 3
            }
        ));
        // 4 bytes suffice for the header (RS messages exist).
        assert!(Icmpv6Header::parse(&[0u8; 4]).is_ok());
    }

    #[test]
    fn error_class_bit_rule() {
        // RFC 4443 section 2.1: types 0..=127 are errors.
        assert!(is_error_type(TYPE_DST_UNREACHABLE));
        assert!(is_error_type(TYPE_PACKET_TOO_BIG));
        assert!(is_error_type(TYPE_TIME_EXCEEDED));
        assert!(is_error_type(TYPE_PARAM_PROBLEM));
        assert!(!is_error_type(TYPE_ECHO_REQUEST));
        assert!(!is_error_type(TYPE_ECHO_REPLY));
        assert!(!is_error_type(TYPE_ROUTER_SOLICIT));
        assert!(!is_error_type(TYPE_MLD_QUERY));
        // Boundary: 127 error, 128 informational.
        assert!(is_error_type(127));
        assert!(!is_error_type(128));
        let msg = message(TYPE_DST_UNREACHABLE, 0, 0, &[]);
        assert!(Icmpv6Header::parse(&msg).unwrap().is_error());
        let echo = message(TYPE_ECHO_REQUEST, 0, 0, &[]);
        assert!(!Icmpv6Header::parse(&echo).unwrap().is_error());
    }

    #[test]
    fn type_code_registry_matches_rfc() {
        assert_eq!(TYPE_DST_UNREACHABLE, 1);
        assert_eq!(TYPE_PACKET_TOO_BIG, 2);
        assert_eq!(TYPE_TIME_EXCEEDED, 3);
        assert_eq!(TYPE_PARAM_PROBLEM, 4);
        assert_eq!(TYPE_MLD_QUERY, 130);
        assert_eq!(TYPE_MLD_REPORT, 131);
        assert_eq!(TYPE_MLD_DONE, 132);
        assert_eq!(TYPE_ROUTER_SOLICIT, 133);
        assert_eq!(TYPE_ROUTER_ADVERT, 134);
        assert_eq!(TYPE_NEIGHBOR_SOLICIT, 135);
        assert_eq!(TYPE_NEIGHBOR_ADVERT, 136);
        assert_eq!(TYPE_REDIRECT, 137);
        assert_eq!(TYPE_ECHO_REQUEST, 128);
        assert_eq!(TYPE_ECHO_REPLY, 129);
        assert_eq!(TYPE_MLD_V2_REPORT, 143);
        // DstUnreachable codes 0..=6.
        assert_eq!(CODE_DST_NETWORK_UNREACHABLE, 0);
        assert_eq!(CODE_DST_PROHIBITED, 1);
        assert_eq!(CODE_DST_BEYOND_SCOPE, 2);
        assert_eq!(CODE_DST_ADDRESS_UNREACHABLE, 3);
        assert_eq!(CODE_DST_PORT_UNREACHABLE, 4);
        assert_eq!(CODE_DST_POLICY, 5);
        assert_eq!(CODE_DST_REJECT_ROUTE, 6);
        // Time exceeded / parameter problem codes.
        assert_eq!(CODE_HOPLIMIT_EXCEEDED, 0);
        assert_eq!(CODE_REASSEMBLY_TIMEOUT, 1);
        assert_eq!(CODE_ERRONEOUS_HEADER, 0);
        assert_eq!(CODE_UNKNOWN_HEADER, 1);
        assert_eq!(CODE_UNKNOWN_OPTION, 2);
        assert_eq!(CODE_UNUSED, 0);
        // Module constants.
        assert_eq!(HEADER_SIZE, 4);
        assert_eq!(MIN_SIZE, 8);
        assert_eq!(PAYLOAD_OFFSET, 8);
        assert_eq!(PROTOCOL_NUMBER, 58);
        assert_eq!(NDP_HOP_LIMIT, 255);
    }

    #[test]
    fn accessors_read_fields() {
        // Echo request: 4-byte type-specific slot (ident + sequence)
        // + 2-byte payload.
        let mut msg = message(TYPE_ECHO_REQUEST, CODE_UNUSED, 0, &[0, 0, 0, 0, 0xca, 0xfe]);
        write_u16(&mut msg, IDENT, 0x1234);
        write_u16(&mut msg, SEQUENCE, 0x5678);
        let hdr = Icmpv6Header::parse(&msg).unwrap();
        assert_eq!(hdr.msg_type(), TYPE_ECHO_REQUEST);
        assert_eq!(hdr.ident(), 0x1234);
        assert_eq!(hdr.sequence(), 0x5678);
        assert_eq!(hdr.message_body(), &[0x12, 0x34, 0x56, 0x78, 0xca, 0xfe]);
        assert_eq!(hdr.payload(), &[0xca, 0xfe]);
        // Packet Too Big: MTU u32 in the type-specific slot (the
        // message() helper appends the body after the 4-byte header,
        // so the slot IS the first body quad).
        let ptb = message(TYPE_PACKET_TOO_BIG, 0, 0, &1500u32.to_be_bytes());
        let hdr2 = Icmpv6Header::parse(&ptb).unwrap();
        assert_eq!(hdr2.mtu(), 1500);
        assert_eq!(hdr2.type_specific(), 1500);
        // Parameter problem: pointer is the type-specific u32.
        let param = message(
            TYPE_PARAM_PROBLEM,
            CODE_UNKNOWN_HEADER,
            0,
            &12u32.to_be_bytes(),
        );
        let hdr3 = Icmpv6Header::parse(&param).unwrap();
        assert_eq!(hdr3.type_specific(), 12);
        // Short message (RS shape): no payload area - fail-soft empty.
        let rs = message(TYPE_ROUTER_SOLICIT, 0, 0, &[]);
        let hdr4 = Icmpv6Header::parse(&rs).unwrap();
        assert_eq!(hdr4.payload(), &[] as &[u8]);
        assert_eq!(hdr4.message_body(), &[] as &[u8]);
    }

    #[test]
    fn checksum_hand_computed_and_round_trip() {
        // Echo request: 4-byte type-specific slot + 4-byte payload
        // (12 bytes total). The message() helper appends the body
        // after the 4-byte header: the leading zero quad is the
        // ident/sequence slot the writes below fill in, the trailing
        // quad is the payload.
        let body = [0x01, 0x02, 0x03, 0x04]; // payload words 0x0102+0x0304
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut msg = message(
            TYPE_ECHO_REQUEST,
            CODE_UNUSED,
            0,
            &[0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04],
        );
        write_u16(&mut msg, IDENT, 0x0001);
        write_u16(&mut msg, SEQUENCE, 0x0002);
        let payload_xsum = checksum::sum(&body);
        let hdr = Icmpv6Header::parse(&msg).unwrap();
        // Hand computation: pseudo(src, dst, len 12) + payload 0x0406
        // + type/code 0x8000 + ident 0x0001 + sequence 0x0002, folded
        // word by word, then complemented.
        let pseudo = checksum::pseudo_header_checksum(58, &src, &dst, 12);
        let mut x = checksum::combine(pseudo, payload_xsum);
        x = checksum::sum_with(&[0x80, 0x00], x);
        x = checksum::sum_with(&[0x00, 0x01], x);
        x = checksum::sum_with(&[0x00, 0x02], x);
        let stored = hdr.calculate_checksum(&src, &dst, payload_xsum);
        assert_eq!(stored, !x, "hand-computed checksum");
        msg[CHECKSUM..CHECKSUM + 2].copy_from_slice(&stored.to_be_bytes());
        // Whole-message verification passes.
        let hdr2 = Icmpv6Header::parse(&msg).unwrap();
        assert!(hdr2.is_checksum_valid(&src, &dst));
        // Wrong addresses break it.
        let other = [0u8; 16];
        assert!(!hdr2.is_checksum_valid(&other, &dst));
    }

    #[test]
    fn checksum_odd_body_pads_consistently() {
        // Odd-length payload (11-byte message): generation pads the
        // payload tail; whole-message verification pads the same
        // position (the payload tail IS the message tail).
        let body = [0xaa, 0xbb, 0xcc];
        let src = [0u8; 16];
        let dst = [1u8; 16];
        let mut msg = message(TYPE_ECHO_REQUEST, 0, 0, &[0, 0, 0, 0, 0xaa, 0xbb, 0xcc]);
        let hdr = Icmpv6Header::parse(&msg).unwrap();
        let stored = hdr.calculate_checksum(&src, &dst, checksum::sum(&body));
        msg[CHECKSUM..CHECKSUM + 2].copy_from_slice(&stored.to_be_bytes());
        assert!(
            Icmpv6Header::parse(&msg)
                .unwrap()
                .is_checksum_valid(&src, &dst)
        );
    }

    #[test]
    fn ident_update_checksum_mirrors_recompute() {
        let body = [0x07u8; 4];
        let src = [9u8; 16];
        let dst = [8u8; 16];
        let mut msg = message(
            TYPE_ECHO_REQUEST,
            0,
            0,
            &[0, 0, 0, 0, 0x07, 0x07, 0x07, 0x07],
        );
        write_u16(&mut msg, IDENT, 0x0001);
        let hdr = Icmpv6Header::parse(&msg).unwrap();
        let stored = hdr.calculate_checksum(&src, &dst, checksum::sum(&body));
        msg[CHECKSUM..CHECKSUM + 2].copy_from_slice(&stored.to_be_bytes());
        assert!(
            Icmpv6Header::parse(&msg)
                .unwrap()
                .is_checksum_valid(&src, &dst)
        );
        // Incremental ident update keeps validity (pseudo-header
        // contribution untouched).
        set_ident_with_checksum_update(&mut msg, 0x0002).unwrap();
        let hdr2 = Icmpv6Header::parse(&msg).unwrap();
        assert_eq!(hdr2.ident(), 0x0002);
        assert!(
            hdr2.is_checksum_valid(&src, &dst),
            "incremental update must hold"
        );
        // Fail-closed on short buffers.
        assert!(matches!(
            set_ident_with_checksum_update(&mut msg[..3], 1),
            Err(RipsError::IcmpTooShort { .. })
        ));
    }

    #[test]
    fn pseudo_header_address_update_full_convention() {
        let body = [0x09u8; 6];
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut new_src = src;
        new_src[15] = 2;
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
        let mut msg = message(
            TYPE_ECHO_REQUEST,
            0,
            0,
            &[0, 0, 0, 0, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09],
        );
        let hdr = Icmpv6Header::parse(&msg).unwrap();
        let stored = hdr.calculate_checksum(&src, &dst, checksum::sum(&body));
        msg[CHECKSUM..CHECKSUM + 2].copy_from_slice(&stored.to_be_bytes());
        // After the rewrite, verification with the NEW source passes.
        update_checksum_pseudo_header_address(&mut msg, &src, &new_src).unwrap();
        assert!(
            Icmpv6Header::parse(&msg)
                .unwrap()
                .is_checksum_valid(&new_src, &dst)
        );
        // Length mismatch -> typed error (fail-closed).
        let mut bad = message(TYPE_ECHO_REQUEST, 0, 0, &[]);
        assert!(matches!(
            update_checksum_pseudo_header_address(&mut bad, &[1, 2], &[1, 2, 3]),
            Err(RipsError::ChecksumAddressUpdate { .. })
        ));
        // Short buffer guard.
        assert!(matches!(
            update_checksum_pseudo_header_address(&mut bad[..3], &src, &new_src),
            Err(RipsError::IcmpTooShort { .. })
        ));
    }

    #[test]
    fn setters_write_fields_and_fail_closed() {
        let mut msg = message(TYPE_ECHO_REQUEST, 0, 0, &[0u8; 4]);
        set_type(&mut msg, TYPE_ECHO_REPLY).unwrap();
        set_code(&mut msg, 1).unwrap();
        set_checksum(&mut msg, 0xbeef).unwrap();
        set_ident(&mut msg, 0x1111).unwrap();
        set_sequence(&mut msg, 0x2222).unwrap();
        // ident + sequence live in the type-specific u32 slot; check
        // them BEFORE the MTU setter overwrites the same slot.
        let hdr = Icmpv6Header::parse(&msg).unwrap();
        assert_eq!(hdr.msg_type(), TYPE_ECHO_REPLY);
        assert_eq!(hdr.code(), 1);
        assert_eq!(hdr.checksum(), 0xbeef);
        assert_eq!(hdr.ident(), 0x1111);
        assert_eq!(hdr.sequence(), 0x2222);
        // MTU uses the SAME slot (u32 at offset 4) - documented
        // alias. 1280 = 0x0000_0500 big-endian: the ident half of the
        // slot reads 0x0000, the sequence half reads 0x0500.
        set_mtu(&mut msg, 1280).unwrap();
        let hdr2 = Icmpv6Header::parse(&msg).unwrap();
        assert_eq!(hdr2.mtu(), 1280);
        assert_eq!(hdr2.ident(), 0x0000);
        assert_eq!(hdr2.sequence(), 0x0500);
        // Per-field minimums (fail-closed, precise).
        assert!(set_type(&mut msg[..1], 0).is_ok()); // type ends at 1
        assert!(set_code(&mut msg[..1], 0).is_err()); // code ends at 2
        assert!(set_checksum(&mut msg[..3], 0).is_err()); // field ends at 4
        assert!(set_ident(&mut msg[..5], 0).is_err()); // ident ends at 6
        assert!(set_sequence(&mut msg[..7], 0).is_err()); // sequence ends at 8
        assert!(set_mtu(&mut msg[..7], 0).is_err()); // u32 ends at 8
        assert!(set_type_specific(&mut msg[..8], 0).is_ok());
    }
}
