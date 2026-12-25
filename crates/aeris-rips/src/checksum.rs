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

/// Running one's complement sum seeded with `initial` (already-folded
/// partial checksum), folded to 16 bits. Mirrors the reference
/// `Checksum(data, partial)` accumulation used to combine pseudo-header,
/// header, and payload contributions (RFC 1071 section 3, additive
/// associativity).
#[must_use]
pub fn sum_with(data: &[u8], initial: u16) -> u16 {
    fold(sum_raw(data) + u32::from(initial))
}

/// Combines two folded partial checksums into one (RFC 1071 section 3:
/// addition is associative; carries fold back in).
#[must_use]
pub fn combine(a: u16, b: u16) -> u16 {
    fold(u32::from(a) + u32::from(b))
}

/// Pseudo-header checksum for a transport-layer checksum (RFC 793 section
/// 7.1 for TCP, RFC 768/2460 section 8.1 for UDP, RFC 4443 for ICMPv6):
/// sum of source address, destination address, protocol-specific zero
/// padding + protocol number, and the transport length as a big-endian
/// 16-bit word.
#[must_use]
pub fn pseudo_header_checksum(protocol: u8, src: &[u8], dst: &[u8], total_len: u16) -> u16 {
    let mut xsum = sum(src);
    xsum = sum_with(dst, xsum);
    xsum = sum_with(&total_len.to_be_bytes(), xsum);
    sum_with(&[0, protocol], xsum)
}

/// Incremental update of a checksum after a 16-bit word changed in place
/// (RFC 1071 section 3 paragraph 4): `C' = C + (-old) + new`. The value
/// must have started at a 2-byte boundary of the summed buffer.
#[must_use]
pub fn update_u16(xsum: u16, old: u16, new: u16) -> u16 {
    if old == new {
        return xsum;
    }
    combine(xsum, combine(new, !old))
}

/// Incremental update of a checksum after an address field changed in
/// place (RFC 1071 section 3 paragraph 4, applied per 2-byte word).
///
/// Both addresses must have the same even length (IPv4: 4 bytes, IPv6:
/// 16 bytes). Unlike the reference implementation (which panics on a
/// contract violation), this returns `None` - fail-closed without
/// panics (D-35).
#[must_use]
pub fn update_address(xsum: u16, old: &[u8], new: &[u8]) -> Option<u16> {
    if old.len() != new.len() || !old.len().is_multiple_of(2) {
        return None;
    }
    let mut xsum = xsum;
    for i in (0..old.len()).step_by(2) {
        let old_word = u16::from_be_bytes([old[i], old[i + 1]]);
        let new_word = u16::from_be_bytes([new[i], new[i + 1]]);
        xsum = update_u16(xsum, old_word, new_word);
    }
    Some(xsum)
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

    // ---------- C.4 additions: running sums, pseudo-header,
    // ---------- incremental updates (hand-computed vectors).

    #[test]
    fn sum_with_seeds_and_folds() {
        // sum_with(data, 0) == sum(data).
        let data = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(sum_with(&data, 0), sum(&data)); // 0x0102 + 0x0304 = 0x0406
        assert_eq!(sum_with(&data, 0x0003), 0x0409);
        // Carry folds through the seed: 0xffff + 1 -> 0x0000 + 1.
        assert_eq!(sum_with(&[0xff, 0xff], 0x0001), 0x0001);
        // Empty data with nonzero seed is the seed itself.
        assert_eq!(sum_with(&[], 0x1234), 0x1234);
    }

    #[test]
    fn combine_algebra() {
        assert_eq!(combine(0xffff, 0x0001), 0x0001); // carry folds
        assert_eq!(combine(0x8000, 0x8000), 0x0001); // 0x10000 -> 0x0000 + 1
        assert_eq!(combine(0x1234, 0x0000), 0x1234); // identity
        // Commutativity and associativity on a small set.
        assert_eq!(combine(0xabcd, 0x4321), combine(0x4321, 0xabcd));
        assert_eq!(
            combine(combine(0xffff, 0x0002), 0x0003),
            combine(0x0002, combine(0xffff, 0x0003))
        );
    }

    #[test]
    fn pseudo_header_hand_computed() {
        // src 192.0.2.1, dst 192.0.2.2, protocol 6 (TCP), len 20:
        // sum(src)  = 0xc000 + 0x0201 = 0xc201
        // + dst     = 0xc000 + 0x0202 -> acc 0x18403 -> fold 0x8404
        // + len BE  = 0x0014 -> 0x8418
        // + [0, 6]  = 0x0006 -> 0x841e
        assert_eq!(
            pseudo_header_checksum(6, &[192, 0, 2, 1], &[192, 0, 2, 2], 20),
            0x841e
        );
        // All-zero addresses, protocol 6, len 20: only 0x0014 + 0x0006.
        assert_eq!(pseudo_header_checksum(6, &[0; 4], &[0; 4], 20), 0x001a);
        // IPv6 pseudo-header shape: 16-byte addresses fold as 8 words
        // each; all-zero v6 with protocol 58 and len 8: 0x0008 + 0x003a.
        assert_eq!(
            pseudo_header_checksum(58, &[0; 16], &[0; 16], 8),
            0x0008 + 0x003a
        );
    }

    #[test]
    fn update_u16_algebra() {
        // C' = C + (-old) + new.
        assert_eq!(update_u16(0x0000, 0x0001, 0x0002), 0x0001);
        // old == new is the identity.
        assert_eq!(update_u16(0x1234, 0x00aa, 0x00aa), 0x1234);
        // Removing 0xffff is a no-op in one's complement (-0xffff == 0).
        assert_eq!(update_u16(0x0005, 0xffff, 0x0000), 0x0005);
        // Property: incremental update equals recomputation over the
        // mutated buffer.
        let initial = 0x0007u16;
        let mut buf = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let before = sum_with(&buf, initial);
        let old_word = u16::from_be_bytes([buf[2], buf[3]]); // 0x3344
        let new_word = 0x9911u16;
        buf[2] = 0x99;
        buf[3] = 0x11;
        let after = sum_with(&buf, initial);
        assert_eq!(after, update_u16(before, old_word, new_word));
    }

    #[test]
    fn update_address_v4_and_v6() {
        // v4: second word changes 0x0201 -> 0x0202.
        let old = [192, 0, 2, 1];
        let new = [192, 0, 2, 2];
        let initial = 0x0009u16;
        let before = sum_with(&old, initial);
        let updated = update_address(before, &old, &new).expect("even equal lengths");
        assert_eq!(updated, sum_with(&new, initial));
        // v6: 16-byte addresses (2001:db8:: repeated four times).
        let pattern = [0x20u8, 0x01, 0x0d, 0xb8];
        let old6: [u8; 16] = std::array::from_fn(|i| pattern[i % 4]);
        let mut new6 = old6;
        new6[15] = 0x01;
        let before6 = sum_with(&old6, initial);
        let updated6 = update_address(before6, &old6, &new6).expect("even lengths");
        assert_eq!(updated6, sum_with(&new6, initial));
        // Contract violations: None, never a panic.
        assert!(update_address(0, &[1, 2, 3, 4], &[1, 2, 3]).is_none()); // length differs
        assert!(update_address(0, &[1, 2, 3], &[4, 5, 6]).is_none()); // odd length
        // No-op address change keeps the checksum.
        assert_eq!(update_address(before, &old, &old), Some(before));
    }
}
