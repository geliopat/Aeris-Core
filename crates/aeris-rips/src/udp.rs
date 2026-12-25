//! UDP datagram grammar: header layout, validation, checksum rules
//! (RFC 768 for IPv4, RFC 2460 section 8.1 / RFC 8200 for IPv6).
//!
//! Reference basis (clean-room semantics, pinned revisions - semantics
//! and RFC behaviour only, no code copied from Apache-2.0 sources):
//! the gtcpip UDP grammar of sing-tun `28b73db` (field offsets, bounds,
//! the nf_conntrack-parity `UDPValid` verdict matrix, the IPv4
//! checksum-optional rule, and `NormalizeUDPChecksum`).
//!
//! # Checksum conventions (documented divergences)
//!
//! - `calculate_checksum` returns the FINAL value to store in the
//!   checksum field: the one's complement of the header-word sum seeded
//!   with the partial contribution, normalized per RFC 768 (a computed
//!   zero becomes `0xffff`). The reference splits this across
//!   `CalculateChecksum` (uninverted sum) + caller-side `^` +
//!   `NormalizeUDPChecksum`; Aeris keeps one obvious API (same
//!   convention as [`crate::tcp`]). The "checksum omitted" case is
//!   represented EXPLICITLY by storing zero ([`set_checksum`] with 0),
//!   never by the compute path.
//! - `udp_valid` takes the payload checksum eagerly (`u16`) instead of
//!   the reference's lazy closure: semantics are equal (the closure is
//!   only invoked on the validating path) and the Rust API stays free
//!   of allocation/closure plumbing.
//! - The length sanity check uses honest arithmetic (`payload_size +
//!   MIN_SIZE` in `u32`) instead of the reference's wrapping `u16`
//!   add: the wrapping case needs a payload beyond the maximum UDP
//!   datagram (impossible from a real IP datagram, max IP total length
//!   65535), so the honest form is strictly safer and equal in
//!   practice.
//! - Address-length contract violations in
//!   [`update_checksum_pseudo_header_address`] yield
//!   [`RipsError::ChecksumAddressUpdate`] instead of the reference
//!   panic (fail-closed, D-35).

use crate::checksum;
use crate::error::RipsError;

/// Minimum UDP header size, bytes (RFC 768: header + at least an empty
/// payload).
pub const MIN_SIZE: usize = 8;
/// Maximum UDP packet size: the length field is 16 bits and covers
/// header + payload (RFC 768).
pub const MAX_SIZE: u16 = 0xffff;
/// IANA protocol number of UDP.
pub const PROTOCOL_NUMBER: u8 = 17;

// Fixed-header field offsets (private; the public API is accessors).
const SRC_PORT: usize = 0;
const DST_PORT: usize = 2;
const LENGTH: usize = 4;
const CHECKSUM: usize = 6;

/// Parsed UDP header borrowing the datagram buffer.
///
/// Construct only via [`UdpHeader::parse`], which validates the minimum
/// size; accessors then never fail. `bytes` must cover the WHOLE
/// datagram (header + payload) for [`UdpHeader::payload`]; the length
/// FIELD is validated separately by [`udp_valid`] (reference split:
/// grammar vs. conntrack-parity validation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader<'a> {
    raw: &'a [u8],
}

impl<'a> UdpHeader<'a> {
    /// Parses and validates a UDP header (minimum size, fail-closed).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        if bytes.len() < MIN_SIZE {
            return Err(RipsError::UdpTooShort {
                needed: MIN_SIZE,
                available: bytes.len(),
            });
        }
        Ok(Self { raw: bytes })
    }

    /// Source port field.
    #[must_use]
    pub fn source_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[SRC_PORT], self.raw[SRC_PORT + 1]])
    }

    /// Destination port field.
    #[must_use]
    pub fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[DST_PORT], self.raw[DST_PORT + 1]])
    }

    /// Length field: header + payload, bytes (RFC 768).
    #[must_use]
    pub fn length(&self) -> u16 {
        u16::from_be_bytes([self.raw[LENGTH], self.raw[LENGTH + 1]])
    }

    /// Checksum field (zero on IPv4 means "not computed", RFC 768).
    #[must_use]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.raw[CHECKSUM], self.raw[CHECKSUM + 1]])
    }

    /// Datagram payload (`raw[MIN_SIZE..]`).
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        &self.raw[MIN_SIZE..]
    }

    /// Final checksum value to store in the field, given the partial
    /// contribution of pseudo-header + payload (RFC 768 / RFC 2460
    /// section 8.1): sums the header words AROUND the checksum field
    /// (offsets 6..8 skipped - the field must hold zero or the previous
    /// value consistently), complements, and normalizes a computed zero
    /// to `0xffff` (RFC 768).
    #[must_use]
    pub fn calculate_checksum(&self, partial_checksum: u16) -> u16 {
        let xsum = checksum::sum_with(&self.raw[..CHECKSUM], partial_checksum);
        let total = checksum::sum_with(&self.raw[CHECKSUM + 2..MIN_SIZE], xsum);
        normalize_checksum(!total)
    }

    /// Verifies the datagram checksum with pseudo-header contribution
    /// (RFC 768 / RFC 2460 section 8.1): the transport length taken
    /// from the LENGTH FIELD (reference parity - the field is the
    /// datagram's own declaration), combined with the payload checksum,
    /// summed with the header INCLUDING the checksum field; validity
    /// means the fold equals `0xffff` (RFC 1071 verification property).
    #[must_use]
    pub fn is_checksum_valid(&self, src: &[u8], dst: &[u8], payload_checksum: u16) -> bool {
        let pseudo = checksum::pseudo_header_checksum(PROTOCOL_NUMBER, src, dst, self.length());
        let combined = checksum::combine(pseudo, payload_checksum);
        checksum::sum_with(&self.raw[..MIN_SIZE], combined) == 0xffff
    }
}

/// Encodes a computed zero checksum as all ones (RFC 768: "An all zero
/// transmitted checksum value means that the transmitter generated no
/// checksum" - on the wire a COMPUTED zero must instead be sent as
/// `0xffff` to keep the verification property). Only applies to
/// complete checksums, never to partial ones or the IPv4
/// checksum-disabled marker.
#[must_use]
pub fn normalize_checksum(xsum: u16) -> u16 {
    if xsum == 0 { 0xffff } else { xsum }
}

/// Field set describing a UDP header to encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Fields {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Length field (header + payload).
    pub length: u16,
    /// Checksum field value (zero = disabled on IPv4 only).
    pub checksum: u16,
}

/// Encodes the fixed UDP header into `buf` (fail-closed: buffer must
/// cover [`MIN_SIZE`] bytes).
pub fn encode(fields: &Fields, buf: &mut [u8]) -> Result<(), RipsError> {
    require_min(buf)?;
    write_u16(buf, SRC_PORT, fields.src_port);
    write_u16(buf, DST_PORT, fields.dst_port);
    write_u16(buf, LENGTH, fields.length);
    write_u16(buf, CHECKSUM, fields.checksum);
    Ok(())
}

fn require_min(buf: &[u8]) -> Result<(), RipsError> {
    if buf.len() < MIN_SIZE {
        return Err(RipsError::UdpTooShort {
            needed: MIN_SIZE,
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

/// Sets the checksum field verbatim (no normalization - callers that
/// computed a value must normalize themselves; storing 0 is the IPv4
/// "checksum disabled" marker).
pub fn set_checksum(buf: &mut [u8], xsum: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    write_u16(buf, CHECKSUM, xsum);
    Ok(())
}

/// Replaces the source port, updating the checksum incrementally
/// (RFC 1071 section 3 paragraph 4) - UNLESS the checksum field is
/// zero (IPv4 "not computed" marker stays untouched, reference parity).
pub fn source_port_with_checksum_update(buf: &mut [u8], new: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    let old = read_u16(buf, SRC_PORT);
    write_u16(buf, SRC_PORT, new);
    let xsum = read_u16(buf, CHECKSUM);
    if xsum == 0 {
        return Ok(());
    }
    let updated = checksum::update_u16(!xsum, old, new);
    write_u16(buf, CHECKSUM, normalize_checksum(!updated));
    Ok(())
}

/// Replaces the destination port, updating the checksum incrementally
/// (zero-checksum skip, reference parity).
pub fn destination_port_with_checksum_update(buf: &mut [u8], new: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    let old = read_u16(buf, DST_PORT);
    write_u16(buf, DST_PORT, new);
    let xsum = read_u16(buf, CHECKSUM);
    if xsum == 0 {
        return Ok(());
    }
    let updated = checksum::update_u16(!xsum, old, new);
    write_u16(buf, CHECKSUM, normalize_checksum(!updated));
    Ok(())
}

/// Replaces an address in the pseudo-header contribution of the
/// checksum (NAT rewriting / loopback reflection, reference
/// `UpdateChecksumPseudoHeaderAddress` parity).
///
/// `full_checksum` selects the complete-checksum convention (invert
/// before and after the update; a zero field means "not computed" and
/// is left untouched) versus a partial contribution. Address lengths
/// must match and be even (IPv4: 4, IPv6: 16); violations yield
/// [`RipsError::ChecksumAddressUpdate`] instead of the reference panic
/// (fail-closed divergence, documented).
pub fn update_checksum_pseudo_header_address(
    buf: &mut [u8],
    old_addr: &[u8],
    new_addr: &[u8],
    full_checksum: bool,
) -> Result<(), RipsError> {
    require_min(buf)?;
    let mut xsum = read_u16(buf, CHECKSUM);
    if full_checksum {
        if xsum == 0 {
            // Zero = checksum not computed (IPv4); nothing to update.
            return Ok(());
        }
        xsum = !xsum;
    }
    let Some(updated) = checksum::update_address(xsum, old_addr, new_addr) else {
        return Err(RipsError::ChecksumAddressUpdate {
            reason: "address lengths differ or are odd",
        });
    };
    xsum = updated;
    if full_checksum {
        xsum = normalize_checksum(!xsum);
    }
    write_u16(buf, CHECKSUM, xsum);
    Ok(())
}

/// Outcome of datagram validation ([`udp_valid`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpValidity {
    /// The length field is consistent with the actual payload size.
    pub length_valid: bool,
    /// The checksum verdict (see [`udp_valid`] for the zero-checksum
    /// and skip rules).
    pub checksum_valid: bool,
}

/// Validates a UDP datagram end to end (reference `UDPValid` analogue,
/// nf_conntrack_proto_udp parity):
///
/// - length field outside `[MIN_SIZE, payload_size + MIN_SIZE]` ->
///   `(false, false)`;
/// - checksum field zero: length verdict stands; the checksum verdict
///   is `true` ONLY for IPv4 (RFC 768: zero means "not computed") and
///   `false` for IPv6 (RFC 2460 section 8.1: UDP checksum is
///   mandatory);
/// - `skip_checksum_validation` set (RX-offload environments): the
///   checksum verdict is `true` without verification;
/// - otherwise the full pseudo-header verification runs.
#[must_use]
pub fn udp_valid(
    bytes: &[u8],
    payload_checksum: u16,
    payload_size: u16,
    src: &[u8],
    dst: &[u8],
    is_ipv4: bool,
    skip_checksum_validation: bool,
) -> Option<UdpValidity> {
    let header = UdpHeader::parse(bytes).ok()?;
    let length = header.length();
    // Honest arithmetic (documented divergence from the reference's
    // wrapping u16 add - unreachable difference in practice).
    if length < MIN_SIZE as u16 || u32::from(length) > u32::from(payload_size) + MIN_SIZE as u32 {
        return Some(UdpValidity {
            length_valid: false,
            checksum_valid: false,
        });
    }
    if header.checksum() == 0 {
        return Some(UdpValidity {
            length_valid: true,
            checksum_valid: is_ipv4,
        });
    }
    if skip_checksum_validation {
        return Some(UdpValidity {
            length_valid: true,
            checksum_valid: true,
        });
    }
    Some(UdpValidity {
        length_valid: true,
        checksum_valid: header.is_checksum_valid(src, dst, payload_checksum),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal UDP datagram with the given fields/payload.
    fn datagram(sport: u16, dport: u16, length: u16, xsum: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; MIN_SIZE + payload.len()];
        write_u16(&mut buf, SRC_PORT, sport);
        write_u16(&mut buf, DST_PORT, dport);
        write_u16(&mut buf, LENGTH, length);
        write_u16(&mut buf, CHECKSUM, xsum);
        buf[MIN_SIZE..].copy_from_slice(payload);
        buf
    }

    #[test]
    fn parse_validates_min_size_fail_closed() {
        let err = UdpHeader::parse(&[0u8; 7]).unwrap_err();
        assert!(matches!(
            err,
            RipsError::UdpTooShort {
                needed: 8,
                available: 7
            }
        ));
        assert!(UdpHeader::parse(&[0u8; 8]).is_ok());
        // Exact minimum with empty payload.
        let empty = datagram(1, 2, 8, 0, &[]);
        let hdr = UdpHeader::parse(&empty).unwrap();
        assert_eq!(hdr.payload(), &[] as &[u8]);
    }

    #[test]
    fn accessors_read_fields() {
        let payload = [0xaa, 0xbb, 0xcc];
        let seg = datagram(0x1234, 0x5678, 11, 0x9abc, &payload);
        let hdr = UdpHeader::parse(&seg).unwrap();
        assert_eq!(hdr.source_port(), 0x1234);
        assert_eq!(hdr.destination_port(), 0x5678);
        assert_eq!(hdr.length(), 11);
        assert_eq!(hdr.checksum(), 0x9abc);
        assert_eq!(hdr.payload(), &payload);
    }

    #[test]
    fn constants_sane() {
        assert_eq!(MIN_SIZE, 8);
        assert_eq!(MAX_SIZE, 0xffff);
        assert_eq!(PROTOCOL_NUMBER, 17);
    }

    #[test]
    fn normalize_checksum_zero_to_ones() {
        // RFC 768: computed zero goes on the wire as all ones.
        assert_eq!(normalize_checksum(0), 0xffff);
        assert_eq!(normalize_checksum(0x1234), 0x1234);
        assert_eq!(normalize_checksum(0xffff), 0xffff);
    }

    #[test]
    fn checksum_round_trip_with_normalize() {
        // Hand-computed case: header words around the field + payload.
        let payload = [0x01, 0x02, 0x03, 0x04]; // words 0x0102 + 0x0304
        let src = [192, 0, 2, 1];
        let dst = [192, 0, 2, 2];
        let transport_len = 8 + payload.len() as u16;
        // pseudo: src 0xc000+0x0201 = 0xc201; dst 0xc000+0x0202;
        // + len 0x000c; + [0, 17].
        let pseudo = checksum::pseudo_header_checksum(17, &src, &dst, transport_len);
        let payload_xsum = checksum::sum(&payload);
        let partial = checksum::combine(pseudo, payload_xsum);
        // Header words around the checksum field: sport + dport + length.
        let mut seg = datagram(0x1234, 0x5678, transport_len, 0, &payload);
        let hdr = UdpHeader::parse(&seg).unwrap();
        let stored = hdr.calculate_checksum(partial);
        seg[6..8].copy_from_slice(&stored.to_be_bytes());
        // Verification passes with the same inputs.
        let hdr2 = UdpHeader::parse(&seg).unwrap();
        assert!(hdr2.is_checksum_valid(&src, &dst, payload_xsum));
        // A corrupted payload contribution breaks it.
        assert!(!hdr2.is_checksum_valid(&src, &dst, payload_xsum ^ 0x0001));
    }

    #[test]
    fn checksum_zero_normalizes_to_ones_on_compute() {
        // Craft a datagram whose computed checksum folds to zero: the
        // compute path must store 0xffff instead (RFC 768).
        // Header words: 0xff00 + 0x00ee + 0x0000 = 0xffee; partial
        // (zero addresses, zero length, protocol 17) = 0x0011; total
        // folds to 0xffff -> complement 0x0000 -> normalize 0xffff.
        let mut seg = datagram(0xff00, 0x00ee, 0x0000, 0, &[]);
        let hdr = UdpHeader::parse(&seg).unwrap();
        let pseudo = checksum::pseudo_header_checksum(17, &[0; 4], &[0; 4], 0);
        assert_eq!(pseudo, 0x0011, "hand-computed zero-address pseudo");
        let stored = hdr.calculate_checksum(pseudo);
        assert_eq!(stored, 0xffff, "computed zero must normalize");
        seg[6..8].copy_from_slice(&stored.to_be_bytes());
        // The normalized value still verifies (0x0011 + 0xffee words +
        // 0xffff stored field folds to 0xffff).
        let hdr2 = UdpHeader::parse(&seg).unwrap();
        assert!(hdr2.is_checksum_valid(&[0; 4], &[0; 4], 0));
    }

    #[test]
    fn encode_writes_fields_and_validates() {
        let fields = Fields {
            src_port: 53,
            dst_port: 5353,
            length: 12,
            checksum: 0xbeef,
        };
        let mut buf = [0u8; 8];
        encode(&fields, &mut buf).unwrap();
        let hdr = UdpHeader::parse(&buf).unwrap();
        assert_eq!(hdr.source_port(), 53);
        assert_eq!(hdr.destination_port(), 5353);
        assert_eq!(hdr.length(), 12);
        assert_eq!(hdr.checksum(), 0xbeef);
        // Short buffer fails closed.
        assert!(matches!(
            encode(&fields, &mut [0u8; 7]),
            Err(RipsError::UdpTooShort { .. })
        ));
        // set_checksum verbatim (no normalization).
        let mut seg = datagram(1, 2, 8, 0, &[]);
        set_checksum(&mut seg, 0).unwrap();
        assert_eq!(UdpHeader::parse(&seg).unwrap().checksum(), 0);
        assert!(matches!(
            set_checksum(&mut seg[..4], 1),
            Err(RipsError::UdpTooShort { .. })
        ));
    }

    #[test]
    fn port_update_checksum_zero_skipped() {
        // Zero checksum (IPv4 disabled marker): port update must NOT
        // invent a checksum.
        let mut seg = datagram(0x1111, 0x2222, 8, 0, &[]);
        source_port_with_checksum_update(&mut seg, 0x3333).unwrap();
        let hdr = UdpHeader::parse(&seg).unwrap();
        assert_eq!(hdr.source_port(), 0x3333);
        assert_eq!(hdr.checksum(), 0, "zero checksum stays zero");
        destination_port_with_checksum_update(&mut seg, 0x4444).unwrap();
        assert_eq!(UdpHeader::parse(&seg).unwrap().destination_port(), 0x4444);
        assert_eq!(UdpHeader::parse(&seg).unwrap().checksum(), 0);
    }

    #[test]
    fn port_update_checksum_nonzero_mirrors_recompute() {
        // Nonzero checksum: incremental update keeps validity.
        let payload = [0x07u8; 4];
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let transport_len = 8 + payload.len() as u16;
        let partial = checksum::combine(
            checksum::pseudo_header_checksum(17, &src, &dst, transport_len),
            checksum::sum(&payload),
        );
        let mut seg = datagram(0x1111, 0x2222, transport_len, 0, &payload);
        let stored = UdpHeader::parse(&seg).unwrap().calculate_checksum(partial);
        seg[6..8].copy_from_slice(&stored.to_be_bytes());
        // Baseline validity.
        assert!(UdpHeader::parse(&seg).unwrap().is_checksum_valid(
            &src,
            &dst,
            checksum::sum(&payload)
        ));
        source_port_with_checksum_update(&mut seg, 0x9999).unwrap();
        assert!(
            UdpHeader::parse(&seg)
                .unwrap()
                .is_checksum_valid(&src, &dst, checksum::sum(&payload)),
            "incremental port update must keep validity"
        );
        destination_port_with_checksum_update(&mut seg, 0x8888).unwrap();
        assert!(UdpHeader::parse(&seg).unwrap().is_checksum_valid(
            &src,
            &dst,
            checksum::sum(&payload)
        ));
    }

    #[test]
    fn pseudo_header_address_update_conventions() {
        let payload = [0x09u8; 6];
        let src = [192, 0, 2, 1];
        let new_src = [198, 51, 100, 1];
        let dst = [192, 0, 2, 2];
        let transport_len = 8 + payload.len() as u16;
        let partial = checksum::combine(
            checksum::pseudo_header_checksum(17, &src, &dst, transport_len),
            checksum::sum(&payload),
        );
        let mut seg = datagram(0x1111, 0x2222, transport_len, 0, &payload);
        let stored = UdpHeader::parse(&seg).unwrap().calculate_checksum(partial);
        seg[6..8].copy_from_slice(&stored.to_be_bytes());
        // Full convention: after rewriting the pseudo-header address,
        // verification with the NEW address passes.
        update_checksum_pseudo_header_address(&mut seg, &src, &new_src, true).unwrap();
        assert!(UdpHeader::parse(&seg).unwrap().is_checksum_valid(
            &new_src,
            &dst,
            checksum::sum(&payload)
        ));
        // Full convention with a zero field: no-op (not computed).
        let mut zero_seg = datagram(1, 2, 8, 0, &[]);
        update_checksum_pseudo_header_address(&mut zero_seg, &src, &new_src, true).unwrap();
        assert_eq!(UdpHeader::parse(&zero_seg).unwrap().checksum(), 0);
        // Partial convention: direct (non-inverted) update.
        let mut part_seg = datagram(1, 2, 8, 0x0042, &[]);
        update_checksum_pseudo_header_address(&mut part_seg, &src, &new_src, false).unwrap();
        let expected = checksum::update_address(0x0042, &src, &new_src).unwrap();
        assert_eq!(UdpHeader::parse(&part_seg).unwrap().checksum(), expected);
        // Length mismatch -> typed error (fail-closed).
        let mut bad = datagram(1, 2, 8, 0x0042, &[]);
        assert!(matches!(
            update_checksum_pseudo_header_address(&mut bad, &[1, 2], &[1, 2, 3], false),
            Err(RipsError::ChecksumAddressUpdate { .. })
        ));
        // Short buffer guard.
        assert!(matches!(
            update_checksum_pseudo_header_address(&mut bad[..4], &src, &new_src, true),
            Err(RipsError::UdpTooShort { .. })
        ));
        // IPv6 addresses (16 bytes) work too.
        let old6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut new6 = old6;
        new6[15] = 2;
        let mut seg6 = datagram(1, 2, 8, 0x0042, &[]);
        update_checksum_pseudo_header_address(&mut seg6, &old6, &new6, false).unwrap();
        let expected6 = checksum::update_address(0x0042, &old6, &new6).unwrap();
        assert_eq!(UdpHeader::parse(&seg6).unwrap().checksum(), expected6);
    }

    #[test]
    fn udp_valid_verdict_matrix() {
        let payload = [0x05u8; 4];
        let src = [172, 16, 0, 1];
        let dst = [172, 16, 0, 2];
        let transport_len = 8 + payload.len() as u16;
        let payload_xsum = checksum::sum(&payload);
        // Well-formed datagram with a valid checksum.
        let partial = checksum::combine(
            checksum::pseudo_header_checksum(17, &src, &dst, transport_len),
            payload_xsum,
        );
        let mut good = datagram(1, 2, transport_len, 0, &payload);
        let stored = UdpHeader::parse(&good).unwrap().calculate_checksum(partial);
        good[6..8].copy_from_slice(&stored.to_be_bytes());

        // Length too large -> (false, false).
        let v = udp_valid(&good, payload_xsum, 3, &src, &dst, true, false).unwrap();
        assert!(!v.length_valid && !v.checksum_valid);
        // Length too small (field < 8) -> (false, false).
        let mut small_len = good.clone();
        write_u16(&mut small_len, LENGTH, 7);
        let v = udp_valid(&small_len, payload_xsum, 4, &src, &dst, true, false).unwrap();
        assert!(!v.length_valid && !v.checksum_valid);
        // Malformed header -> None.
        assert!(udp_valid(&[0u8; 4], 0, 0, &src, &dst, true, false).is_none());
        // Zero checksum: IPv4 -> checksum valid; IPv6 -> invalid.
        let zero = datagram(1, 2, transport_len, 0, &payload);
        let v4 = udp_valid(&zero, payload_xsum, 4, &src, &dst, true, false).unwrap();
        assert!(
            v4.length_valid && v4.checksum_valid,
            "RFC 768: zero ok on IPv4"
        );
        let v6 = udp_valid(&zero, payload_xsum, 4, &src, &dst, false, false).unwrap();
        assert!(
            v6.length_valid && !v6.checksum_valid,
            "RFC 2460: mandatory on IPv6"
        );
        // Skip flag: valid without verification.
        let mut corrupt = good.clone();
        corrupt[6] ^= 0xff;
        let v = udp_valid(&corrupt, payload_xsum, 4, &src, &dst, true, true).unwrap();
        assert!(v.length_valid && v.checksum_valid);
        // Without skip: corruption detected.
        let v = udp_valid(&corrupt, payload_xsum, 4, &src, &dst, true, false).unwrap();
        assert!(v.length_valid && !v.checksum_valid);
        // Exact length boundary: length == payload_size + 8 is valid.
        let exact = udp_valid(&good, payload_xsum, 4, &src, &dst, true, false).unwrap();
        assert!(exact.length_valid && exact.checksum_valid);
    }
}
