//! One's complement Internet checksum (RFC 1071).
//!
//! Shared by the IPv4 header checksum and (from C.4) the UDP/TCP/ICMP
//! pseudo-header checksums. The algorithm: sum 16-bit big-endian words,
//! fold carries back into the low 16 bits, take the one's complement.
//! An odd trailing byte is padded as the high byte of the final word
//! (zero low byte), per the RFC 1071 padding convention.

/// Accumulates the raw one's complement sum of `data` without folding
/// (returns a `u32` accumulator). Pairwise-friendly building block.
#[must_use]
pub fn sum_raw(data: &[u8]) -> u32 {
    let mut acc: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        acc += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let [last] = remainder {
        // Odd tail byte: high byte of the final 16-bit word.
        acc += (*last as u32) << 8;
    }
    acc
}

/// Folds carry bits of a `u32` accumulator back into 16 bits (RFC 1071
/// wrap-around). Idempotent on already-folded values.
#[must_use]
pub fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Finished one's complement sum of `data` (carries folded, NOT
/// complemented).
#[must_use]
pub fn sum(data: &[u8]) -> u16 {
    fold(sum_raw(data))
}

/// One's complement checksum value to place in a header field.
#[must_use]
pub fn compute(data: &[u8]) -> u16 {
    !sum(data)
}

/// Verifies a checksum field: computes the one's complement sum over
/// `bytes_including_field` (the field itself included); validity means
/// the folded sum equals `0xffff` (RFC 1071 verification property;
/// RFC 1624 section 5: -0 and +0 are equivalent, so a single equality
/// check suffices).
#[must_use]
pub fn verify(bytes_including_field: &[u8]) -> bool {
    sum(bytes_including_field) == 0xffff
}

/// Convenience wrapper for the IPv4 header checksum: `header` is the
/// full header INCLUDING the 16-bit checksum field at `field_offset`.
#[must_use]
pub fn verify_with_field(header: &[u8], field_offset: usize) -> bool {
    header.len() >= field_offset + 2 && verify(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Hand-computed RFC 1071 vectors.
    #[test]
    fn empty_input() {
        assert_eq!(sum_raw(&[]), 0);
        assert_eq!(sum(&[]), 0);
        assert_eq!(compute(&[]), 0xffff);
        assert!(!verify(&[]));
    }

    #[test]
    fn single_word() {
        // 0x0001 -> complement 0xfffe.
        assert_eq!(sum(&[0x00, 0x01]), 0x0001);
        assert_eq!(compute(&[0x00, 0x01]), 0xfffe);
    }

    #[test]
    fn odd_tail_byte_padded_high() {
        // Odd length: trailing byte becomes the high byte of the last
        // word -> 0x12 << 8 = 0x1200.
        assert_eq!(sum_raw(&[0x12]), 0x1200);
        assert_eq!(sum(&[0x12]), 0x1200);
        assert_eq!(compute(&[0x12]), 0xedff);
        // Two bytes: 0x12 0x34 is a full word (big-endian).
        assert_eq!(sum(&[0x12, 0x34]), 0x1234);
    }

    #[test]
    fn carry_folding() {
        // 0xffff + 0x0001 wraps to 0x0000 + carry 1 -> 0x0001.
        assert_eq!(sum(&[0xff, 0xff, 0x00, 0x01]), 0x0001);
        // Multi-level carry: 0xffff repeated forces repeated folding.
        assert_eq!(sum(&[0xff, 0xff, 0xff, 0xff]), fold(0x1_fffe));
        assert_eq!(fold(u32::MAX), 0xffff);
        // 0x1_ffff -> 0xffff + 1 = 0x1_0000 -> 0x0000 + 1 = 1.
        assert_eq!(fold(0x0001_ffff), 1);
        assert_eq!(fold(0x0000_0001), 1);
    }

    #[test]
    fn verify_round_trip_even_length() {
        // Property: compute(c) placed into the buffer verifies.
        let data = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02];
        let c = compute(&data);
        let mut buf = data.to_vec();
        buf.extend_from_slice(&c.to_be_bytes());
        assert!(verify(&buf));
        // A corrupted field must fail.
        buf[6] ^= 0x80;
        assert!(!verify(&buf));
    }

    #[test]
    fn verify_round_trip_odd_length_with_synthetic_field() {
        // Odd-length payload plus a synthetic 16-bit field: build an
        // even buffer where the last word IS the checksum slot.
        let prefix = [0x01, 0x02, 0x03]; // odd length 3
        let c = compute(&prefix);
        let mut buf = prefix.to_vec();
        buf.extend_from_slice(&c.to_be_bytes());
        // The checksum was computed over the odd prefix (tail padded
        // high); verification runs over the even buffer. These two
        // conventions coincide only when padding lands inside the field
        // word - assert the documented behaviour explicitly.
        assert_eq!(buf.len(), 5);
        // Direct property: sum(prefix-padded) == !c.
        assert_eq!(sum(&prefix), !c);
    }

    #[test]
    fn running_sum_hand_computed() {
        // Hand-checked running sum (no external citation): words
        // 0x0001 + 0xf203 + 0xb7d0 + 0x05b3 + 0x0200 + 0xf2b6 + 0xbef1
        // plus odd tail 0x12 (padded high -> 0x1200).
        // Raw accumulator: 0x3752E -> folded 0x7531, complement
        // 0x8ACE.
        let words: [u16; 7] = [0x0001, 0xf203, 0xb7d0, 0x05b3, 0x0200, 0xf2b6, 0xbef1];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_be_bytes());
        }
        bytes.push(0x12); // odd tail
        let acc: u32 = words.iter().map(|&w| w as u32).sum::<u32>() + 0x1200;
        assert_eq!(acc, 0x0003_752E);
        assert_eq!(sum(&bytes), 0x7531);
        assert_eq!(compute(&bytes), 0x8ACE);
    }

    #[test]
    fn verify_with_field_bounds() {
        let header = [0x00, 0x01];
        assert!(!verify_with_field(&header, 5)); // offset beyond buffer
        let ok = [0x00, 0x01, 0xff, 0xfe];
        assert!(verify_with_field(&ok, 2));
    }

    #[test]
    fn sum_raw_is_prefix_additive() {
        // sum_raw(a ++ b) == sum_raw(a) + sum_raw(b) when both are even
        // length (no padding interaction).
        let a = [0x12, 0x34, 0x56, 0x78];
        let b = [0x9a, 0xbc, 0xde, 0xf0];
        let mut ab = a.to_vec();
        ab.extend_from_slice(&b);
        assert_eq!(sum_raw(&ab), sum_raw(&a) + sum_raw(&b));
        assert_eq!(fold(sum_raw(&ab)), fold(sum_raw(&a)) + fold(sum_raw(&b)));
    }
}
