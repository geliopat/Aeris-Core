//! Internet checksums — parity `checksum.c` (zapret2 @
//! `b2be05b5b98`): `from64to16`/`do_csum`/`csum_partial`,
//! `csum_tcpudp_magic`/`csum_ipv6_magic`, `ip4_compute_csum`,
//! `ip4_fix_checksum`, the `tcp4/6`/`udp4/6`/`icmp4/6` fix family and
//! the family dispatchers.
//!
//! Clean room (D-26/D-40): an independent transcription. The
//! reference `do_csum` is the Linux source alignment/endian
//! optimisation (byte-wise odd head, native-width word loads, a
//! 64-bit carry trick). Its OBSERVABLE semantics are the standard
//! RFC 1071 one's-complement sum of 16-bit BIG-endian words (odd
//! trailing byte shifted left by 8), folded — the LE compensation
//! (byte layout + final swap + native field store) is
//! endian-invariant, so the bytes landing in the header equal the
//! standard algorithm's result regardless of host endianness or
//! buffer alignment. Aeris transcribes the standard algorithm
//! directly — alignment and endianness never enter (divergence:
//! structural only, the invariant «bytes in the header = standard
//! checksum» holds).
//!
//! `csum_tcpudp_magic` parity adds `saddr + daddr + sum +
//! htonl(len + proto)` as host-order numbers; the portable
//! transcription sums the pseudo-header as BE words
//! `[saddr][daddr][0, proto][len]`. The `len + proto` carry case
//! (len near 65536) is equivalent under the one's-complement fold:
//! the carry the reference puts into the high word is exactly what
//! the fold absorbs from the standard split words.
//!
//! Field offsets (network headers, big-endian fields):
//! IPv4 checksum 10..12, TCP 16..18, UDP 6..8, ICMP 2..4.
//!
//! Verification identity used by the tests: after a fix, the folded
//! sum over (pseudo-header words + segment INCLUDING the checksum)
//! is 0xFFFF (all ones); for the IPv4 header alone it is 0xFFFF.

use crate::error::DpiError;

/// IPPROTO_TCP (IANA).
pub const IPPROTO_TCP: u8 = 6;
/// IPPROTO_UDP (IANA).
pub const IPPROTO_UDP: u8 = 17;
/// IPPROTO_ICMPV6 (IANA).
pub const IPPROTO_ICMPV6: u8 = 58;

/// Parity `from64to16` (checksum.c:8-14): one's-complement fold of a
/// 64-bit accumulator into 16 bits (three fixed folds, final
/// truncation — transcribed literally).
pub fn from64to16(x: u64) -> u16 {
    let x = (x as u32) as u64 + (x >> 32);
    let mut u: u32 = (x as u16) as u32 + (x >> 16) as u32;
    u = (u as u16) as u32 + (u >> 16);
    ((u as u16) as u32 + (u >> 16)) as u16
}

/// Parity `do_csum`/`csum_partial` (checksum.c:19-98): RFC 1071
/// one's-complement sum of 16-bit big-endian words (an odd trailing
/// byte is shifted left by 8), folded. NO complement (the callers
/// complement where the reference does).
pub fn csum_partial(data: &[u8]) -> u16 {
    let mut acc: u64 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for w in chunks {
        acc += u16::from_be_bytes([w[0], w[1]]) as u64;
    }
    if let [tail] = remainder {
        acc += (*tail as u64) << 8;
    }
    from64to16(acc)
}

/// Parity `ip4_compute_csum` (checksum.c:107-110): `~csum_partial`.
pub fn ip4_compute_csum(data: &[u8]) -> u16 {
    !csum_partial(data)
}

/// Parity `csum_tcpudp_magic` (checksum.c:102-105), IPv4 pseudo-header.
/// `sum` is the already-computed [`csum_partial`] of the segment with
/// its checksum field zeroed; addresses stay in network byte order.
pub fn csum_tcpudp_magic(saddr: &[u8; 4], daddr: &[u8; 4], len: u32, proto: u8, sum: u16) -> u16 {
    let mut acc: u64 = sum as u64;
    for w in saddr.chunks(2) {
        acc += u16::from_be_bytes([w[0], w[1]]) as u64;
    }
    for w in daddr.chunks(2) {
        acc += u16::from_be_bytes([w[0], w[1]]) as u64;
    }
    // [zero, proto] as one BE word, then the length word.
    acc += proto as u64;
    acc += len as u64;
    !from64to16(acc)
}

/// Parity `csum_ipv6_magic` (checksum.c:117-123).
pub fn csum_ipv6_magic(saddr: &[u8; 16], daddr: &[u8; 16], len: u32, proto: u8, sum: u16) -> u16 {
    let mut acc: u64 = sum as u64;
    for w in saddr.chunks(2) {
        acc += u16::from_be_bytes([w[0], w[1]]) as u64;
    }
    for w in daddr.chunks(2) {
        acc += u16::from_be_bytes([w[0], w[1]]) as u64;
    }
    acc += proto as u64;
    acc += len as u64;
    !from64to16(acc)
}

/// Short-buffer guard — parity has no bounds checks (C struct fields);
/// Aeris fails explicitly (DpiError::ChecksumBufferTooShort).
fn need(len: usize, need: usize) -> Result<(), DpiError> {
    if len >= need {
        Ok(())
    } else {
        Err(DpiError::ChecksumBufferTooShort { need, len })
    }
}

/// Parity `ip4_fix_checksum` (checksum.c:111-115): zero the checksum
/// field (bytes 10..12) and recompute over `ip_hl << 2` bytes. The
/// slice must cover the full header the reference would see.
pub fn ip4_fix_checksum(hdr: &mut [u8]) -> Result<(), DpiError> {
    need(hdr.len(), 12)?;
    let hl = ((hdr[0] & 0x0F) as usize) * 4;
    need(hdr.len(), hl)?;
    hdr[10] = 0;
    hdr[11] = 0;
    let csum = ip4_compute_csum(&hdr[..hl]);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Parity `tcp4_fix_checksum` (checksum.c:125-129): the slice is the
/// whole segment (header + payload) whose length IS the pseudo-header
/// `len` (parity call sites pass the transport length). Checksum field
/// at bytes 16..18.
pub fn tcp4_fix_checksum(
    tcp: &mut [u8],
    src_addr: &[u8; 4],
    dest_addr: &[u8; 4],
) -> Result<(), DpiError> {
    need(tcp.len(), 18)?;
    tcp[16] = 0;
    tcp[17] = 0;
    let sum = csum_partial(tcp);
    let csum = csum_tcpudp_magic(src_addr, dest_addr, tcp.len() as u32, IPPROTO_TCP, sum);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Parity `tcp6_fix_checksum` (checksum.c:130-134).
pub fn tcp6_fix_checksum(
    tcp: &mut [u8],
    src_addr: &[u8; 16],
    dest_addr: &[u8; 16],
) -> Result<(), DpiError> {
    need(tcp.len(), 18)?;
    tcp[16] = 0;
    tcp[17] = 0;
    let sum = csum_partial(tcp);
    let csum = csum_ipv6_magic(src_addr, dest_addr, tcp.len() as u32, IPPROTO_TCP, sum);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Parity `tcp_fix_checksum` (checksum.c:135-141): family dispatcher —
/// the addresses come from the (fixed) L3 header bytes; `len` is the
/// segment length the pseudo-header carries (parity second argument).
pub fn tcp_fix_checksum(
    tcp: &mut [u8],
    len: usize,
    ip: Option<&[u8]>,
    ip6hdr: Option<&[u8]>,
) -> Result<(), DpiError> {
    need(tcp.len(), 18)?;
    if let Some(ip) = ip {
        need(ip.len(), 20)?;
        need(len, 18)?;
        let src: &[u8; 4] = ip[12..16].try_into().unwrap();
        let dst: &[u8; 4] = ip[16..20].try_into().unwrap();
        tcp4_fix_checksum(&mut tcp[..len], src, dst)
    } else if let Some(ip6) = ip6hdr {
        need(ip6.len(), 40)?;
        need(len, 18)?;
        let src: &[u8; 16] = ip6[8..24].try_into().unwrap();
        let dst: &[u8; 16] = ip6[24..40].try_into().unwrap();
        tcp6_fix_checksum(&mut tcp[..len], src, dst)
    } else {
        // parity: neither pointer — no addresses to pseudo-header
        // (the reference call sites never reach this shape; the
        // pipeline gates on family validity first).
        Err(DpiError::ChecksumBufferTooShort { need: 20, len: 0 })
    }
}

/// Parity `udp4_fix_checksum` (checksum.c:143-148): RFC 768 — a
/// computed zero is stored as 0xFFFF. Checksum field at bytes 6..8.
pub fn udp4_fix_checksum(
    udp: &mut [u8],
    src_addr: &[u8; 4],
    dest_addr: &[u8; 4],
) -> Result<(), DpiError> {
    need(udp.len(), 8)?;
    udp[6] = 0;
    udp[7] = 0;
    let sum = csum_partial(udp);
    let mut csum = csum_tcpudp_magic(src_addr, dest_addr, udp.len() as u32, IPPROTO_UDP, sum);
    if csum == 0 {
        csum = 0xFFFF; // RFC 768
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Parity `udp6_fix_checksum` (checksum.c:149-154).
pub fn udp6_fix_checksum(
    udp: &mut [u8],
    src_addr: &[u8; 16],
    dest_addr: &[u8; 16],
) -> Result<(), DpiError> {
    need(udp.len(), 8)?;
    udp[6] = 0;
    udp[7] = 0;
    let sum = csum_partial(udp);
    let mut csum = csum_ipv6_magic(src_addr, dest_addr, udp.len() as u32, IPPROTO_UDP, sum);
    if csum == 0 {
        csum = 0xFFFF; // RFC 768
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Parity `udp_fix_checksum` (checksum.c:155-161).
pub fn udp_fix_checksum(
    udp: &mut [u8],
    len: usize,
    ip: Option<&[u8]>,
    ip6hdr: Option<&[u8]>,
) -> Result<(), DpiError> {
    need(udp.len(), 8)?;
    if let Some(ip) = ip {
        need(ip.len(), 20)?;
        need(len, 8)?;
        let src: &[u8; 4] = ip[12..16].try_into().unwrap();
        let dst: &[u8; 4] = ip[16..20].try_into().unwrap();
        udp4_fix_checksum(&mut udp[..len], src, dst)
    } else if let Some(ip6) = ip6hdr {
        need(ip6.len(), 40)?;
        need(len, 8)?;
        let src: &[u8; 16] = ip6[8..24].try_into().unwrap();
        let dst: &[u8; 16] = ip6[24..40].try_into().unwrap();
        udp6_fix_checksum(&mut udp[..len], src, dst)
    } else {
        Err(DpiError::ChecksumBufferTooShort { need: 20, len: 0 })
    }
}

/// Parity `icmp4_fix_checksum` (checksum.c:163-167): checksum field at
/// bytes 2..4.
pub fn icmp4_fix_checksum(icmp: &mut [u8]) -> Result<(), DpiError> {
    need(icmp.len(), 4)?;
    icmp[2] = 0;
    icmp[3] = 0;
    let csum = !csum_partial(icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Parity `icmp6_fix_checksum` (checksum.c:168-172).
pub fn icmp6_fix_checksum(icmp: &mut [u8], ip6hdr: &[u8]) -> Result<(), DpiError> {
    need(icmp.len(), 4)?;
    need(ip6hdr.len(), 40)?;
    icmp[2] = 0;
    icmp[3] = 0;
    let sum = csum_partial(icmp);
    let src: &[u8; 16] = ip6hdr[8..24].try_into().unwrap();
    let dst: &[u8; 16] = ip6hdr[24..40].try_into().unwrap();
    let csum = csum_ipv6_magic(src, dst, icmp.len() as u32, IPPROTO_ICMPV6, sum);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Parity `icmp_fix_checksum` (checksum.c:173-179): IPv6 when the v6
/// header is present, IPv4 otherwise.
pub fn icmp_fix_checksum(
    icmp: &mut [u8],
    len: usize,
    ip6hdr: Option<&[u8]>,
) -> Result<(), DpiError> {
    need(len, 4)?;
    if let Some(ip6) = ip6hdr {
        icmp6_fix_checksum(&mut icmp[..len], ip6)
    } else {
        icmp4_fix_checksum(&mut icmp[..len])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent oracle: straightforward BE-word one's-complement
    /// sum with a u32 accumulator and an iterative fold (no carry
    /// tricks) — the semantic contract `do_csum` implements.
    fn oracle(data: &[u8]) -> u16 {
        let mut acc: u32 = 0;
        let (chunks, remainder) = data.as_chunks::<2>();
        for w in chunks {
            acc = acc.wrapping_add(u16::from_be_bytes([w[0], w[1]]) as u32);
        }
        if let [t] = remainder {
            acc = acc.wrapping_add(*t as u32 * 256);
        }
        while acc >> 16 != 0 {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
        acc as u16
    }

    /// Deterministic pseudo-random byte pattern (no rand dep).
    fn pattern(seed: u32, len: usize) -> Vec<u8> {
        let mut s = seed.wrapping_add(1);
        (0..len)
            .map(|_| {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (s >> 16) as u8
            })
            .collect()
    }

    #[test]
    fn from64to16_fold_parity() {
        // hand-checked against the C fold sequence
        assert_eq!(from64to16(0), 0);
        assert_eq!(from64to16(0xFFFF), 0xFFFF);
        assert_eq!(from64to16(0x1_0000), 0x0001);
        assert_eq!(from64to16(0x0001_0001), 0x0002);
        assert_eq!(from64to16(0x1_FFFF), 0x0001);
        // all-ones 64-bit: 0xFFFFFFFF + 0xFFFFFFFF = 0x1_FFFF_FFFE;
        // folds: 0xFFFE + 0x1_FFFF = 0x2_FFFD -> 0xFFFD + 0x2 = 0xFFFF
        assert_eq!(from64to16(u64::MAX), 0xFFFF);
    }

    #[test]
    fn csum_partial_hand_vectors() {
        // four BE words: 0x0001 + 0x0203 + 0x0405 + 0x0607 = 0x0C10
        assert_eq!(
            csum_partial(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]),
            0x0C10
        );
        // odd trailing byte shifts left by 8
        assert_eq!(csum_partial(&[0x01]), 0x0100);
        assert_eq!(csum_partial(&[0x00, 0x01, 0xFF]), 0x0001 + 0xFF00);
        // empty
        assert_eq!(csum_partial(&[]), 0);
    }

    #[test]
    fn csum_partial_matches_oracle() {
        // every length 0..=33 over several seeds — alignment and odd
        // tails included (the do_csum LE compensation never surfaces)
        for seed in 0..4u32 {
            for len in 0..=33usize {
                let data = pattern(seed, len);
                assert_eq!(csum_partial(&data), oracle(&data), "seed {seed} len {len}");
            }
        }
    }

    #[test]
    fn ip4_compute_csum_complements() {
        let data = pattern(7, 20);
        assert_eq!(ip4_compute_csum(&data), !csum_partial(&data));
        // all-zero header -> 0xFFFF
        assert_eq!(ip4_compute_csum(&[0u8; 20]), 0xFFFF);
    }

    /// A valid IPv4 header (hl=5) with zero checksum, reference field
    /// layout: 45 00 len ... ttl proto csum src dst.
    fn v4_header(src: [u8; 4], dst: [u8; 4], proto: u8, total_len: u16) -> Vec<u8> {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[2..4].copy_from_slice(&total_len.to_be_bytes());
        h[8] = 64; // ttl
        h[9] = proto;
        h[12..16].copy_from_slice(&src);
        h[16..20].copy_from_slice(&dst);
        h
    }

    #[test]
    fn ip4_fix_checksum_roundtrip() {
        let mut hdr = v4_header([10, 0, 0, 1], [10, 0, 0, 2], IPPROTO_TCP, 40);
        ip4_fix_checksum(&mut hdr).unwrap();
        // verification identity: the folded sum over the fixed header
        // (checksum included) is all-ones
        assert_eq!(csum_partial(&hdr), 0xFFFF);
        // a corrupted byte breaks it
        hdr[8] ^= 0xFF;
        assert_ne!(csum_partial(&hdr), 0xFFFF);
    }

    #[test]
    fn ip4_fix_checksum_hl_options() {
        // hl=6 (one option word): the fix covers ip_hl<<2 = 24 bytes
        let mut hdr = v4_header([1, 2, 3, 4], [5, 6, 7, 8], IPPROTO_UDP, 44);
        hdr.resize(24, 0);
        hdr[0] = 0x46;
        hdr[20..24].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        ip4_fix_checksum(&mut hdr).unwrap();
        assert_eq!(csum_partial(&hdr[..24]), 0xFFFF);
    }

    #[test]
    fn ip4_fix_checksum_short_buffer_typed_error() {
        let mut hdr = [0x45u8; 11];
        assert_eq!(
            ip4_fix_checksum(&mut hdr),
            Err(DpiError::ChecksumBufferTooShort { need: 12, len: 11 })
        );
    }

    /// Verification helper: pseudo-header words + segment (checksum
    /// INCLUDED) must fold to all-ones after the fix.
    fn tcp_validates_v4(seg: &[u8], src: [u8; 4], dst: [u8; 4]) -> bool {
        let mut acc: u64 = 0;
        for w in src.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        for w in dst.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        acc += IPPROTO_TCP as u64;
        acc += seg.len() as u64;
        acc += csum_partial(seg) as u64;
        from64to16(acc) == 0xFFFF
    }

    #[test]
    fn tcp4_fix_checksum_roundtrip_v4() {
        let src = [192, 0, 2, 1];
        let dst = [192, 0, 2, 2];
        let mut seg = vec![0u8; 20];
        seg[0..2].copy_from_slice(&1234u16.to_be_bytes());
        seg[2..4].copy_from_slice(&80u16.to_be_bytes());
        seg[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes()); // seq
        seg[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes()); // ack
        seg[12] = 0x50;
        seg[13] = 0x18;
        seg[14..16].copy_from_slice(&8192u16.to_be_bytes());
        seg[16..20].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        tcp4_fix_checksum(&mut seg, &src, &dst).unwrap();
        assert!(tcp_validates_v4(&seg, src, dst));
        // corruption breaks validation
        seg[5] ^= 0x01;
        assert!(!tcp_validates_v4(&seg, src, dst));
    }

    #[test]
    fn tcp_fix_checksum_dispatcher_v4_v6() {
        let src4 = [10, 0, 0, 1];
        let dst4 = [10, 0, 0, 2];
        let ip = v4_header(src4, dst4, IPPROTO_TCP, 40);
        let mut seg = vec![0u8; 24]; // header + 4 payload bytes
        seg[12] = 0x50;
        tcp_fix_checksum(&mut seg, 24, Some(&ip), None).unwrap();
        assert!(tcp_validates_v4(&seg, src4, dst4));

        let mut s6 = [0u8; 16];
        s6[0] = 0x20;
        s6[1] = 0x01;
        let mut d6 = [0u8; 16];
        d6[15] = 1;
        let mut ip6 = vec![0u8; 40];
        ip6[0] = 0x60;
        ip6[8..24].copy_from_slice(&s6);
        ip6[24..40].copy_from_slice(&d6);
        let mut seg6 = vec![0u8; 20];
        seg6[12] = 0x50;
        tcp_fix_checksum(&mut seg6, 20, None, Some(&ip6)).unwrap();
        // v6 verification: pseudo words + segment fold to all-ones
        let mut acc: u64 = 0;
        for w in s6.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        for w in d6.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        acc += IPPROTO_TCP as u64 + 20;
        acc += csum_partial(&seg6) as u64;
        assert_eq!(from64to16(acc), 0xFFFF);
    }

    #[test]
    fn udp_zero_computed_checksum_becomes_ffff() {
        // RFC 768 rule: force a genuinely ZERO computed checksum —
        // every pseudo+segment word must sum to 0xFFFF.
        let src = [0u8; 4];
        let dst = [0u8; 4];
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&0xFFE6u16.to_be_bytes()); // data word
        // pseudo words: [0,17] + [8] = 0x0019; fold(0x0019 + 0xFFE6) =
        // 0xFFFF -> magic = ~0xFFFF = 0 -> the RFC 768 rule fires
        udp4_fix_checksum(&mut udp, &src, &dst).unwrap();
        assert_eq!(u16::from_be_bytes([udp[6], udp[7]]), 0xFFFF);
        // verification identity holds with the stored 0xFFFF
        let mut acc: u64 = IPPROTO_UDP as u64 + 8;
        acc += csum_partial(&udp) as u64;
        assert_eq!(from64to16(acc), 0xFFFF);
    }

    #[test]
    fn udp4_fix_checksum_roundtrip() {
        let src = [172, 16, 0, 1];
        let dst = [172, 16, 0, 2];
        let mut udp = vec![0u8; 12];
        udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&12u16.to_be_bytes());
        udp[8..12].copy_from_slice(b"test");
        udp4_fix_checksum(&mut udp, &src, &dst).unwrap();
        let mut acc: u64 = 0;
        for w in src.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        for w in dst.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        acc += IPPROTO_UDP as u64 + udp.len() as u64;
        acc += csum_partial(&udp) as u64;
        assert_eq!(from64to16(acc), 0xFFFF);
    }

    #[test]
    fn icmp4_fix_checksum_roundtrip() {
        let mut icmp = vec![0u8; 8];
        icmp[0] = 8; // echo request
        icmp4_fix_checksum(&mut icmp).unwrap();
        assert_eq!(csum_partial(&icmp), 0xFFFF);
    }

    #[test]
    fn short_buffers_typed_errors() {
        let mut tcp = [0u8; 17];
        assert!(tcp4_fix_checksum(&mut tcp, &[0; 4], &[0; 4]).is_err());
        let mut udp = [0u8; 7];
        assert!(udp4_fix_checksum(&mut udp, &[0; 4], &[0; 4]).is_err());
        let mut icmp = [0u8; 3];
        assert!(icmp4_fix_checksum(&mut icmp).is_err());
        // dispatcher without addresses
        let mut seg = [0u8; 20];
        assert!(tcp_fix_checksum(&mut seg, 20, None, None).is_err());
    }
}
