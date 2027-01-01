//! C.7d3 UDP reply frame builder (the write-back half of the payload
//! pipeline, contract decision 8).
//!
//! The handler side of the pipeline dequeues a datagram from the flow
//! registry, dials the selected proxy and reads the response; the
//! response leaves through the device as a COMPLETE layer-3 frame via
//! the dispatch write-back ([`crate::forwarder::FrameDispatch`]).
//! This module is the frame grammar half: it builds the fixed IP header
//! (the additive rips encoders, reference `putIPHeader` parity) plus a
//! fresh UDP header (RFC 768) carrying the response payload.
//!
//! Direction is the CALLER's job (documented division): the builder is
//! direction-agnostic — it encodes exactly what it is given. The
//! pipeline reverses the received datagram (reply src = datagram dst,
//! reply dst = datagram src, ports reversed) before calling it.
//!
//! House checksum profile (d1 decision 8 parity): the outgoing UDP
//! checksum is ALWAYS computed — zero is never transmitted as
//! "not computed" on own sends; a computed zero normalizes to `0xffff`
//! (RFC 768). IPv6 has no header checksum; the UDP checksum is
//! mandatory there (RFC 8200 section 8.1 — the builder never emits a
//! zero v6 checksum for the same normalization reason).
//!
//! The IPv4 header profile matches the house send profile: TOS 0, DF
//! CLEAR (a UDP datagram may fragment — PMTUD arrives via ICMP, not
//! the DF flag), TTL 64, identification 0. IPv6: traffic class 0, flow
//! label 0, hop limit 64.
//!
//! Refusal posture (fail-closed, the caller counts the drop): mixed
//! address families cannot form one frame; the UDP length field is
//! u16 (header + payload ≤ 65535) and the IPv4 total length is u16
//! (header + datagram ≤ 65535) — oversized payloads refuse instead of
//! wrapping.

use aeris_rips::udp_transport::UdpAddr;
use aeris_rips::{checksum, ipv4, ipv6, udp};

/// The IPv4 fixed header length (the templates carry no options).
const V4_HEADER_LEN: usize = 20;
/// The IPv6 fixed header length.
const V6_HEADER_LEN: usize = 40;
/// The house TTL/hop-limit profile (reference `putIPHeader` parity).
const PROFILE_HOPS: u8 = 64;

/// Build a complete IP frame for a UDP reply (reference `putIPHeader` +
/// UDP encode parity).
///
/// `src`/`dst` are the reply's own addresses (MUST be the same
/// family), the ports are the reply's source/destination, `payload`
/// is the response body (the UDP header rides behind the IP header).
///
/// `None` refuses (the caller counts the drop): mixed families, a UDP
/// length beyond u16, or an IPv4 total length beyond u16.
#[must_use]
pub fn build_udp_reply_frame(
    src: UdpAddr,
    dst: UdpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    // The UDP length field is u16: header + payload must fit.
    let udp_len = udp::MIN_SIZE.checked_add(payload.len())?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;
    match (src, dst) {
        (UdpAddr::V4(src_addr), UdpAddr::V4(dst_addr)) => {
            // The IPv4 total length is u16: fixed header + datagram.
            let total = V4_HEADER_LEN.checked_add(udp_len)?;
            if total > usize::from(u16::MAX) {
                return None;
            }
            let mut frame = vec![0u8; total];
            ipv4::encode(
                &ipv4::EncodeFields {
                    tos: 0,
                    identification: 0,
                    // DF clear: UDP may fragment (PMTUD via ICMP).
                    df: false,
                    ttl: PROFILE_HOPS,
                    protocol: udp::PROTOCOL_NUMBER,
                    src: src_addr,
                    dst: dst_addr,
                },
                udp_len,
                &mut frame,
            )
            .ok()?;
            let udp_slice = &mut frame[V4_HEADER_LEN..];
            // The checksum field stays zero while the sum runs.
            udp::encode(
                &udp::Fields {
                    src_port,
                    dst_port,
                    length: udp_len_u16,
                    checksum: 0,
                },
                udp_slice,
            )
            .ok()?;
            udp_slice[udp::MIN_SIZE..].copy_from_slice(payload);
            // The sum covers the header (field zero) + payload + the
            // pseudo-header contribution (RFC 768 / RFC 1071).
            let xsum = checksum::sum_with(
                udp_slice,
                checksum::pseudo_header_checksum(
                    udp::PROTOCOL_NUMBER,
                    &src_addr,
                    &dst_addr,
                    udp_len_u16,
                ),
            );
            udp::set_checksum(udp_slice, udp::normalize_checksum(!xsum)).ok()?;
            Some(frame)
        }
        (UdpAddr::V6(src_addr), UdpAddr::V6(dst_addr)) => {
            let mut frame = vec![0u8; V6_HEADER_LEN + udp_len];
            ipv6::encode(
                &ipv6::EncodeFields {
                    traffic_class: 0,
                    flow_label: 0,
                    next_header: udp::PROTOCOL_NUMBER,
                    hop_limit: PROFILE_HOPS,
                    src: src_addr,
                    dst: dst_addr,
                },
                udp_len,
                &mut frame,
            )
            .ok()?;
            // The IPv6 payload-length field is u16 (checked above).
            let udp_slice = &mut frame[V6_HEADER_LEN..];
            udp::encode(
                &udp::Fields {
                    src_port,
                    dst_port,
                    length: udp_len_u16,
                    checksum: 0,
                },
                udp_slice,
            )
            .ok()?;
            udp_slice[udp::MIN_SIZE..].copy_from_slice(payload);
            let xsum = checksum::sum_with(
                udp_slice,
                checksum::pseudo_header_checksum(
                    udp::PROTOCOL_NUMBER,
                    &src_addr,
                    &dst_addr,
                    udp_len_u16,
                ),
            );
            // RFC 8200 section 8.1: the v6 UDP checksum is mandatory —
            // the same normalization keeps a computed zero off the wire.
            udp::set_checksum(udp_slice, udp::normalize_checksum(!xsum)).ok()?;
            Some(frame)
        }
        // Mixed families cannot form one frame (fail-closed).
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_rips::ipv4::Ipv4Header;
    use aeris_rips::ipv6::Ipv6Header;
    use aeris_rips::udp::UdpHeader;

    const V4_SRC: UdpAddr = UdpAddr::V4([10, 0, 0, 1]);
    const V4_DST: UdpAddr = UdpAddr::V4([10, 0, 0, 2]);
    const V6_SRC: UdpAddr =
        UdpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    const V6_DST: UdpAddr =
        UdpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

    #[test]
    fn v4_reply_roundtrips_through_the_grammar() {
        let payload = b"reply-body";
        let frame = build_udp_reply_frame(V4_SRC, V4_DST, 5353, 40000, payload).expect("v4 frame");
        let header = Ipv4Header::parse(&frame).expect("v4 header");
        assert_eq!(header.protocol(), udp::PROTOCOL_NUMBER);
        assert_eq!(header.ttl(), PROFILE_HOPS);
        assert_eq!(header.src_addr(), [10, 0, 0, 1]);
        assert_eq!(header.dst_addr(), [10, 0, 0, 2]);
        // The IPv4 header checksum verifies over the built header.
        assert!(header.verify_checksum());
        let udp = UdpHeader::parse(&frame[V4_HEADER_LEN..]).expect("udp header");
        assert_eq!(udp.source_port(), 5353);
        assert_eq!(udp.destination_port(), 40000);
        assert_eq!(usize::from(udp.length()), udp::MIN_SIZE + payload.len());
        assert_eq!(udp.payload(), payload);
        // End-to-end checksum validity (the verification property).
        let validity = udp::udp_valid(
            &frame[V4_HEADER_LEN..],
            checksum::sum(payload),
            payload.len() as u16,
            &[10, 0, 0, 1],
            &[10, 0, 0, 2],
            true,
            false,
        )
        .expect("udp_valid");
        assert!(validity.length_valid);
        assert!(validity.checksum_valid);
    }

    #[test]
    fn v6_reply_roundtrips_through_the_grammar() {
        let payload = b"v6-body";
        let frame = build_udp_reply_frame(V6_SRC, V6_DST, 443, 51784, payload).expect("v6 frame");
        let header = Ipv6Header::parse(&frame).expect("v6 header");
        assert_eq!(header.next_header(), udp::PROTOCOL_NUMBER);
        assert_eq!(header.hop_limit(), PROFILE_HOPS);
        assert_eq!(header.traffic_class(), 0);
        let udp = UdpHeader::parse(&frame[V6_HEADER_LEN..]).expect("udp header");
        assert_eq!(udp.source_port(), 443);
        assert_eq!(udp.destination_port(), 51784);
        assert_eq!(udp.payload(), payload);
        // The v6 checksum is mandatory: the field is never zero and the
        // verification property holds.
        assert_ne!(udp.checksum(), 0);
        let validity = udp::udp_valid(
            &frame[V6_HEADER_LEN..],
            checksum::sum(payload),
            payload.len() as u16,
            &V6_SRC_BYTES,
            &V6_DST_BYTES,
            false,
            false,
        )
        .expect("udp_valid");
        assert!(validity.length_valid);
        assert!(validity.checksum_valid);
    }

    const V6_SRC_BYTES: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const V6_DST_BYTES: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    #[test]
    fn mixed_families_refuse() {
        assert!(build_udp_reply_frame(V4_SRC, V6_DST, 1, 2, b"x").is_none());
        assert!(build_udp_reply_frame(V6_SRC, V4_DST, 1, 2, b"x").is_none());
    }

    #[test]
    fn udp_length_overflow_refuses() {
        // The UDP length field is u16: 8 + 65527 = 65535 fits, one byte
        // more overflows. The boundary is reachable on v6 only (the v4
        // total length refuses earlier — the dedicated test below).
        let fits = vec![0u8; 65527];
        assert!(build_udp_reply_frame(V6_SRC, V6_DST, 1, 2, &fits).is_some());
        let overflow = vec![0u8; 65528];
        assert!(build_udp_reply_frame(V6_SRC, V6_DST, 1, 2, &overflow).is_none());
    }

    #[test]
    fn v4_total_length_overflow_refuses_before_encoding() {
        // v4: 20 + 8 + 65507 = 65535 fits; one byte more overflows.
        let fits = vec![0u8; 65507];
        let frame = build_udp_reply_frame(V4_SRC, V4_DST, 1, 2, &fits).expect("fits");
        assert_eq!(frame.len(), 65535);
        let overflow = vec![0u8; 65508];
        assert!(build_udp_reply_frame(V4_SRC, V4_DST, 1, 2, &overflow).is_none());
    }

    #[test]
    fn v6_payload_length_boundary() {
        // v6: the IP payload-length field is u16 — 65527 fits, 65528
        // refuses (the UDP length overflow guards first).
        let fits = vec![0u8; 65527];
        assert!(build_udp_reply_frame(V6_SRC, V6_DST, 1, 2, &fits).is_some());
        let overflow = vec![0u8; 65528];
        assert!(build_udp_reply_frame(V6_SRC, V6_DST, 1, 2, &overflow).is_none());
    }

    #[test]
    fn computed_zero_checksum_normalizes_to_ones() {
        // Crafted collision: zero addresses, zero ports, payload
        // [0xff, 0xda] — pseudo(10+17) + header(10) + payload(0xffda)
        // = 0xffff, so the complement is zero and RFC 768 normalization
        // must store 0xffff on the wire.
        let zero = UdpAddr::V4([0, 0, 0, 0]);
        let frame = build_udp_reply_frame(zero, zero, 0, 0, &[0xff, 0xda]).expect("frame");
        let udp = UdpHeader::parse(&frame[V4_HEADER_LEN..]).expect("udp");
        assert_eq!(udp.checksum(), 0xffff);
    }

    #[test]
    fn empty_payload_builds_a_valid_frame() {
        let frame = build_udp_reply_frame(V4_SRC, V4_DST, 1, 2, &[]).expect("frame");
        assert_eq!(frame.len(), V4_HEADER_LEN + udp::MIN_SIZE);
        let udp = UdpHeader::parse(&frame[V4_HEADER_LEN..]).expect("udp");
        assert_eq!(udp.length(), udp::MIN_SIZE as u16);
        assert!(udp.payload().is_empty());
        let validity = udp::udp_valid(
            &frame[V4_HEADER_LEN..],
            0,
            0,
            &[10, 0, 0, 1],
            &[10, 0, 0, 2],
            true,
            false,
        )
        .expect("udp_valid");
        assert!(validity.length_valid && validity.checksum_valid);
    }

    #[test]
    fn direction_reversal_produces_a_consistent_pair() {
        // The caller reverses the datagram: the reply frame carries the
        // mirrored addresses/ports of the request direction.
        let request = build_udp_reply_frame(V4_DST, V4_SRC, 40000, 5353, b"q").expect("request");
        let reply = build_udp_reply_frame(V4_SRC, V4_DST, 5353, 40000, b"a").expect("reply");
        let req_hdr = Ipv4Header::parse(&request).expect("req header");
        let rep_hdr = Ipv4Header::parse(&reply).expect("rep header");
        assert_eq!(req_hdr.src_addr(), rep_hdr.dst_addr());
        assert_eq!(req_hdr.dst_addr(), rep_hdr.src_addr());
        let req_udp = UdpHeader::parse(&request[V4_HEADER_LEN..]).expect("req udp");
        let rep_udp = UdpHeader::parse(&reply[V4_HEADER_LEN..]).expect("rep udp");
        assert_eq!(req_udp.source_port(), rep_udp.destination_port());
        assert_eq!(req_udp.destination_port(), rep_udp.source_port());
    }

    #[test]
    fn v4_header_profile_matches_the_house_send_profile() {
        // TOS 0, DF CLEAR, TTL 64, identification 0 (the UDP profile
        // differs from the TCP one: DF stays clear).
        let frame = build_udp_reply_frame(V4_SRC, V4_DST, 1, 2, b"x").expect("frame");
        let header = Ipv4Header::parse(&frame).expect("header");
        assert_eq!(header.tos(), 0);
        assert!(!header.dont_fragment());
        assert_eq!(header.ttl(), 64);
        assert_eq!(header.id(), 0);
    }

    #[test]
    fn v6_header_profile_matches_the_house_send_profile() {
        let frame = build_udp_reply_frame(V6_SRC, V6_DST, 1, 2, b"x").expect("frame");
        let header = Ipv6Header::parse(&frame).expect("header");
        assert_eq!(header.traffic_class(), 0);
        assert_eq!(header.flow_label(), 0);
        assert_eq!(header.hop_limit(), 64);
    }
}
