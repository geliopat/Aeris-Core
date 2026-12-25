//! C.7d2 fragment-capable reply write path (Xray `writeFragments`
//! parity, packet.go 235-288, clean-room).
//!
//! A reply larger than the device MTU leaves the handler side as a
//! sequence of IP fragments: IPv4 carries the identification in its
//! own header and the offset/MF bits in the flags word (RFC 791);
//! IPv6 inserts a fragment header behind the fixed header (RFC 8200
//! section 4.5) and marks the fixed header's Next Header as the
//! fragment protocol (44).
//!
//! Offset encoding (documented, reference-parity): every fragment
//! except the last carries a multiple-of-8 payload, so the byte
//! offset is always a multiple of 8; writing the byte offset raw into
//! the v6 offset word equals writing the 13-bit field value shifted
//! left by three (the standard receiver computes `(word >> 3) << 3`,
//! which recovers the byte offset - the reference `writeFragments`
//! spelling, line 265). The v4 word carries `offset / 8` with the MF
//! bit at 0x2000 and clears the reserved/DF bits (line 271-275).
//!
//! The identification number comes from the CALLER (the reply
//! producers draw it from their injected source): the reference keeps
//! a per-path counter group, Aeris injects one sequence per producer
//! (documented divergence - the collision posture stays probabilistic
//! in both, D-54 keeps the test deterministic). The v4 identification
//! field is 16 bits: the u32 draw truncates (reference line 467).

use aeris_rips::checksum;

/// The IANA fragment protocol number (RFC 8200 section 4.5).
const PROTO_FRAGMENT: u8 = 44;
/// The IPv4 header minimum (the fragment templates carry no options).
const V4_HEADER_LEN: usize = 20;
/// The IPv6 fixed header length.
const V6_HEADER_LEN: usize = 40;
/// The RFC 8200 fragment header length.
const V6_FRAGMENT_HEADER_LEN: usize = 8;
/// The fragment offset unit (bytes).
const OFFSET_UNIT: usize = 8;

/// The reply family of the fragment writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragmentFamily {
    /// IPv4: the identification rides the header itself.
    V4,
    /// IPv6: a fragment header rides behind the fixed header.
    V6,
}

/// Split a reply into MTU-sized IP fragments (reference `writeFragments`).
///
/// `ip_header` is the fixed template: exactly [`V4_HEADER_LEN`] bytes
/// for [`FragmentFamily::V4`], [`V6_HEADER_LEN`] bytes for
/// [`FragmentFamily::V6`] (no extension headers - the producers build
/// the fixed header themselves). `payload` is everything behind it
/// (for a UDP reply the caller passes the UDP header + data together;
/// the header rides the first fragment naturally). `id` is the
/// identification draw (the v4 field truncates to 16 bits).
///
/// A reply that already fits the MTU leaves as ONE frame (no fragment
/// header - the reference `write` path, line 469-473). `None` means
/// the frame cannot be fragmented: a wrong template length, or an MTU
/// that leaves no room for an 8-byte fragment payload (the caller
/// counts the drop).
#[must_use]
pub fn fragment_frames(
    family: FragmentFamily,
    ip_header: &[u8],
    payload: &[u8],
    mtu: u32,
    id: u32,
) -> Option<Vec<Vec<u8>>> {
    let header_len = match family {
        FragmentFamily::V4 => V4_HEADER_LEN,
        FragmentFamily::V6 => V6_HEADER_LEN,
    };
    if ip_header.len() != header_len {
        return None;
    }
    let mtu = mtu as usize;
    let total = payload.len();
    // The atomic case: the whole reply fits (reference write() line
    // 469-473 - no fragment header, the plain frame).
    if header_len + total <= mtu {
        let mut frame = ip_header.to_vec();
        frame.extend_from_slice(payload);
        return Some(vec![frame]);
    }
    // The prefix per fragment: the fixed header, plus the fragment
    // header for v6.
    let prefix = match family {
        FragmentFamily::V4 => V4_HEADER_LEN,
        FragmentFamily::V6 => V6_HEADER_LEN + V6_FRAGMENT_HEADER_LEN,
    };
    // Every fragment but the last carries a multiple of 8 bytes
    // (reference line 256-260).
    if mtu <= prefix {
        return None;
    }
    let room = (mtu - prefix) & !(OFFSET_UNIT - 1);
    if room < OFFSET_UNIT {
        return None;
    }
    // The v6 fixed header's Next Header field carries the ORIGINAL
    // protocol; the fragment header takes over the wire dispatch.
    let original_proto = match family {
        FragmentFamily::V4 => None,
        FragmentFamily::V6 => Some(ip_header[6]),
    };
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < total {
        let part = room.min(total - offset);
        let last = offset + part == total;
        let data = &payload[offset..offset + part];
        let frame = match family {
            FragmentFamily::V4 => {
                let mut header = ip_header.to_vec();
                // Total length (RFC 791).
                let total_len = (V4_HEADER_LEN + part) as u16;
                header[2..4].copy_from_slice(&total_len.to_be_bytes());
                // Identification: the 16-bit field truncates the draw
                // (reference line 466-468).
                header[4..6].copy_from_slice(&(id as u16).to_be_bytes());
                // Flags/fragment word: offset in 8-byte units, the MF
                // bit at 0x2000, reserved/DF cleared (reference line
                // 271-275).
                let mut word = (offset / OFFSET_UNIT) as u16;
                if !last {
                    word |= 0x2000;
                }
                header[6..8].copy_from_slice(&word.to_be_bytes());
                // Header checksum: zero the field, fold the header.
                header[10..12].copy_from_slice(&[0, 0]);
                let xsum = checksum::compute(&header);
                header[10..12].copy_from_slice(&xsum.to_be_bytes());
                let mut frame = header;
                frame.extend_from_slice(data);
                frame
            }
            FragmentFamily::V6 => {
                let mut fixed = ip_header.to_vec();
                // Payload length: the fragment header plus this part
                // (reference setIPLength, line 179).
                let payload_len = (V6_FRAGMENT_HEADER_LEN + part) as u16;
                fixed[4..6].copy_from_slice(&payload_len.to_be_bytes());
                // The fixed header points at the fragment header.
                fixed[6] = PROTO_FRAGMENT;
                let mut frag = [0u8; V6_FRAGMENT_HEADER_LEN];
                frag[0] = original_proto.expect("v6 original protocol");
                // Offset word: the byte offset raw (a multiple of 8 -
                // the module docs), the MF bit at bit 0 (reference
                // line 264-269).
                let mut word = offset as u16;
                if !last {
                    word |= 1;
                }
                frag[2..4].copy_from_slice(&word.to_be_bytes());
                // Identification: the full 32-bit field.
                frag[4..8].copy_from_slice(&id.to_be_bytes());
                let mut frame = fixed;
                frame.extend_from_slice(&frag);
                frame.extend_from_slice(data);
                frame
            }
        };
        frames.push(frame);
        offset += part;
    }
    Some(frames)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_rips::ipv4::Ipv4Header;

    /// A minimal valid IPv4 template (parses clean).
    fn v4_template() -> Vec<u8> {
        let mut header = vec![0u8; V4_HEADER_LEN];
        header[0] = 0x45;
        header[8] = 64; // TTL
        header[9] = 17; // UDP
        header[12..16].copy_from_slice(&[10, 0, 0, 1]);
        header[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let xsum = checksum::compute(&header);
        header[10..12].copy_from_slice(&xsum.to_be_bytes());
        header
    }

    /// A minimal valid IPv6 template (parses clean).
    fn v6_template() -> Vec<u8> {
        let mut header = vec![0u8; V6_HEADER_LEN];
        header[0] = 0x60;
        header[6] = 17; // UDP
        header[7] = 64; // hop limit
        header[8..24].fill(0x20);
        header[24..40].fill(0x30);
        header
    }

    #[test]
    fn atomic_reply_stays_one_frame() {
        let header = v4_template();
        let payload = vec![7u8; 50];
        let frames = fragment_frames(FragmentFamily::V4, &header, &payload, 1500, 99);
        let frames = frames.expect("fits the MTU");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0], [header.as_slice(), payload.as_slice()].concat());
    }

    #[test]
    fn v4_fragment_matrix() {
        let header = v4_template();
        let payload: Vec<u8> = (0..250u32).map(|i| (i % 251) as u8).collect();
        // MTU 100: prefix 20, room = 80.
        let frames = fragment_frames(FragmentFamily::V4, &header, &payload, 100, 0xABCD)
            .expect("fragmentable");
        assert_eq!(frames.len(), 4, "80 + 80 + 80 + 10");
        // Offsets/MF/identification/total-length per fragment.
        let expected = [
            (0u16, true, 100u16),
            (10, true, 100),
            (20, true, 100),
            (30, false, 30),
        ];
        for (frame, (word, mf, total_len)) in frames.iter().zip(expected) {
            let header = Ipv4Header::parse(frame).expect("valid fragment header");
            assert!(header.is_fragment());
            assert_eq!(header.more_fragments(), mf);
            assert_eq!(header.fragment_offset(), word * 8);
            assert_eq!(header.id(), 0xABCD);
            assert_eq!(usize::from(header.total_len()), total_len as usize);
            assert!(checksum::verify(frame.get(..20).expect("header slice")));
        }
        // The payload reassembles byte-for-byte.
        let reassembled: Vec<u8> = frames
            .iter()
            .flat_map(|f| f[V4_HEADER_LEN..].iter().copied())
            .collect();
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn v6_fragment_matrix() {
        let header = v6_template();
        let payload: Vec<u8> = (0..100u32).map(|i| (i % 251) as u8).collect();
        // MTU 100: prefix 48, room = 48.
        let frames = fragment_frames(FragmentFamily::V6, &header, &payload, 100, 0x1234_5678)
            .expect("fragmentable");
        assert_eq!(frames.len(), 3, "48 + 48 + 4");
        let expected = [(0u16, true, 56u16), (48, true, 56), (96, false, 12)];
        for (frame, (word, mf, payload_len)) in frames.iter().zip(expected) {
            assert_eq!(
                frame.len(),
                V6_HEADER_LEN + V6_FRAGMENT_HEADER_LEN + (payload_len - 8) as usize
            );
            // Fixed header: the fragment protocol, the payload length.
            assert_eq!(frame[6], PROTO_FRAGMENT);
            assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), payload_len);
            // Fragment header (bytes 40..48): the original protocol,
            // reserved zero, the offset word, the identification.
            assert_eq!(frame[40], 17);
            assert_eq!(frame[41], 0);
            let word_field = u16::from_be_bytes([frame[42], frame[43]]);
            assert_eq!(word_field & !1, word);
            assert_eq!(word_field & 1, u16::from(mf));
            assert_eq!(
                u32::from_be_bytes([frame[44], frame[45], frame[46], frame[47]]),
                0x1234_5678
            );
        }
        // The payload reassembles byte-for-byte.
        let reassembled: Vec<u8> = frames
            .iter()
            .flat_map(|f| f[V6_HEADER_LEN + V6_FRAGMENT_HEADER_LEN..].iter().copied())
            .collect();
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn v4_offset_word_clears_reserved_and_df() {
        // The template with DF set: the fragments clear the reserved
        // and DF bits (reference line 271-275 writes the word raw).
        let mut header = v4_template();
        header[6] = 0x40; // DF set in the flags byte
        let payload = vec![3u8; 200];
        let frames = fragment_frames(FragmentFamily::V4, &header, &payload, 100, 1).expect("ok");
        for frame in &frames {
            // The flags byte (offset 6): the reserved and DF bits
            // clear (the top two bits of the byte); only MF may ride.
            assert_eq!(frame[6] & 0xC0, 0, "reserved and DF cleared");
        }
    }

    #[test]
    fn wrong_template_length_refuses() {
        assert!(fragment_frames(FragmentFamily::V4, &[0u8; 40], &[1, 2, 3], 1500, 0).is_none());
        assert!(fragment_frames(FragmentFamily::V6, &[0u8; 20], &[1, 2, 3], 1500, 0).is_none());
    }

    #[test]
    fn tiny_mtu_leaves_no_fragment_room() {
        // v4: MTU 20 - the prefix eats everything.
        assert!(fragment_frames(FragmentFamily::V4, &v4_template(), &[1u8; 100], 20, 0).is_none());
        // v4: MTU 24 - room = (24-20)&!7 = 0 < 8.
        assert!(fragment_frames(FragmentFamily::V4, &v4_template(), &[1u8; 100], 24, 0).is_none());
        // v6: MTU 48 - the prefix eats everything.
        assert!(fragment_frames(FragmentFamily::V6, &v6_template(), &[1u8; 100], 48, 0).is_none());
    }

    #[test]
    fn v4_identification_truncates_to_sixteen_bits() {
        let header = v4_template();
        let payload = vec![5u8; 200];
        let frames =
            fragment_frames(FragmentFamily::V4, &header, &payload, 100, 0x1_2345).expect("ok");
        for frame in &frames {
            assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), 0x2345);
        }
    }
}
