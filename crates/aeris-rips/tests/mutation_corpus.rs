//! The C.6d mutation corpus (TUN-01, P3-C slice C.6, STABILITY).
//!
//! Contract (journal `plan_p3c.md`, C.6d CONTRACT, 25.12): systematic
//! deterministic mutations of hand-built VALID packets through every
//! wire parser of `aeris-rips`, plus the engine state-machine boundary
//! and the IPv6 extension-chain walker. "Ни один невалидный/враждебный
//! пакет не роняет процесс" (ROADMAP STABILITY) is enforced here as a
//! regression corpus, not as a one-off edge list.
//!
//! # Mutation families (no randomness - D-54 determinism)
//!
//! 1. **truncation** - every prefix length `0..len`;
//! 2. **byte flip** - every position x the replacement set
//!    `{0x00, 0xff, orig^0x80, orig+1, orig-1, orig^0xff}` (wrapping;
//!    a replacement equal to the original is skipped - it is not a
//!    mutation);
//! 3. **garbage tail** - suffixes of 1..8 bytes in three patterns
//!    (zero, all-ones, alternating);
//! 4. **structured field extremes** - per-protocol tables that reach
//!    multi-byte fields and field combinations single-byte flips
//!    cannot (IHL sweep, total-length domain, fragment offset domain,
//!    data-offset sweep, flag combinations, length-field extremes).
//!
//! # Invariants (every mutant)
//!
//! - **no panic** (a panic fails the test - that IS the assertion);
//! - the result is exactly one of `{Ok, Err(RipsError)}` and every
//!   `Err` is a variant of the parser's own family (no error leaks
//!   across parsers);
//! - `Ok` => the accessor readback agrees with the mutated bytes and
//!   the structural pins of the unit tests keep holding (IPv4
//!   version/IHL/total-length, TCP data-offset, ...);
//! - the corpus checks CONSISTENCY, not a new acceptance policy: a
//!   mutant that exposes a disagreement between parse decisions and
//!   accessors is a product bug fixed in the same commit (D-36).
//!
//! # Scope boundary
//!
//! Wire parsers only (public API, integration-test visibility). The
//! Go harness parsers keep their own refusal corpora (C.6a-c); the
//! loss/retransmission behaviour axis lives in `loss_scenarios.rs`;
//! the env-gated soak lives in `soak.rs`.

use aeris_rips::engine::{Engine, EngineConfig, InSegment};
use aeris_rips::error::RipsError;
use aeris_rips::icmp4::Icmp4Header;
use aeris_rips::icmp6::Icmpv6Header;
use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::ipv6::Ipv6Header;
use aeris_rips::ipv6_ext::{ExtHeaderItem, Ipv6PayloadIterator};
use aeris_rips::seqnum::Value;
use aeris_rips::state::TcpState;
use aeris_rips::tcp::{Flags, SackBlock, SynOptions, TcpHeader};
use aeris_rips::udp::UdpHeader;

// ============================== seeds ==============================
//
// Hand-built VALID packets (the corpus mutates validity; a seed that
// does not parse would make every mutant meaningless). Offsets follow
// the wire layouts pinned by the unit tests of each module.

/// IPv4: 20-byte header (IHL 5, total 32) + 12 payload bytes.
fn ipv4_seed() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0] = 0x45; // version 4, IHL 5
    b[1] = 0x00; // DSCP/ECN
    b[2..4].copy_from_slice(&32u16.to_be_bytes()); // total_len = 32
    b[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // id
    // b[6..8]: flags/fragment offset = 0
    b[8] = 64; // ttl
    b[9] = 6; // protocol: TCP
    // b[10..12]: checksum (parse does not validate it)
    b[12..16].copy_from_slice(&[192, 0, 2, 1]); // src
    b[16..20].copy_from_slice(&[192, 0, 2, 2]); // dst
    b[20..32].fill(0xa0); // payload
    b
}

/// IPv6: 40-byte fixed header (payload_len 8) + 8 payload bytes.
fn ipv6_seed() -> Vec<u8> {
    let mut b = vec![0u8; 48];
    b[0] = 0x60; // version 6
    // b[1..4]: traffic class / flow label = 0
    b[4] = 0x00;
    b[5] = 8; // payload_len = 8
    b[6] = 6; // next header: TCP
    b[7] = 64; // hop limit
    b[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    b[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    b[40..48].fill(0xb0); // payload
    b
}

/// TCP: 20-byte header (data offset 5, PSH|ACK) + 10 payload bytes.
fn tcp_seed() -> Vec<u8> {
    let mut b = vec![0u8; 30];
    b[0..2].copy_from_slice(&443u16.to_be_bytes()); // src port
    b[2..4].copy_from_slice(&80u16.to_be_bytes()); // dst port
    b[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes()); // seq
    b[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes()); // ack
    b[12] = 0x50; // data offset 5 (top nibble)
    b[13] = 0x18; // PSH | ACK
    b[14..16].copy_from_slice(&64_240u16.to_be_bytes()); // window
    b[16..18].copy_from_slice(&0xabcd_u16.to_be_bytes()); // checksum
    // b[18..20]: urgent pointer = 0
    b[20..30].fill(0xc0); // payload
    b
}

/// UDP: 8-byte header (length 20) + 12 payload bytes.
fn udp_seed() -> Vec<u8> {
    let mut b = vec![0u8; 20];
    b[0..2].copy_from_slice(&5353u16.to_be_bytes()); // src port
    b[2..4].copy_from_slice(&5353u16.to_be_bytes()); // dst port
    b[4..6].copy_from_slice(&20u16.to_be_bytes()); // length
    b[6..8].copy_from_slice(&0x9999u16.to_be_bytes()); // checksum
    b[8..20].fill(0xd0); // payload
    b
}

/// ICMPv4: echo request (type 8, code 0) + 8 payload bytes.
fn icmp4_seed() -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[0] = 8; // type: echo request
    b[1] = 0; // code
    b[2..4].copy_from_slice(&0x3c3c_u16.to_be_bytes()); // checksum
    b[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // ident
    b[6..8].copy_from_slice(&1u16.to_be_bytes()); // sequence
    b[8..16].fill(0xe0); // payload
    b
}

/// ICMPv6: echo request (type 128, code 0) + 8 payload bytes.
fn icmp6_seed() -> Vec<u8> {
    let mut b = vec![0u8; 12];
    b[0] = 128; // type: echo request
    b[1] = 0; // code
    b[2..4].copy_from_slice(&0x4d4d_u16.to_be_bytes()); // checksum
    b[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // ident
    b[6..8].copy_from_slice(&1u16.to_be_bytes()); // sequence
    b[8..12].fill(0xf0); // payload
    b
}

// ===================== mutation families =====================

/// Family 1: every strict prefix (lengths `0..len`).
fn truncations(seed: &[u8]) -> Vec<Vec<u8>> {
    (0..seed.len()).map(|i| seed[..i].to_vec()).collect()
}

/// Family 2: every position x the replacement set (skipping
/// no-op replacements).
fn byte_flips(seed: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for pos in 0..seed.len() {
        let orig = seed[pos];
        for candidate in [
            0x00,
            0xff,
            orig ^ 0x80,
            orig.wrapping_add(1),
            orig.wrapping_sub(1),
            orig ^ 0xff,
        ] {
            if candidate == orig {
                continue;
            }
            let mut m = seed.to_vec();
            m[pos] = candidate;
            out.push(m);
        }
    }
    out
}

/// Family 3: garbage suffixes of 1..8 bytes (zero / all-ones /
/// alternating patterns).
fn garbage_tails(seed: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for n in 1..=8usize {
        for pattern in [0x00u8, 0xff, 0x55] {
            let mut m = seed.to_vec();
            m.extend(std::iter::repeat_n(pattern, n));
            out.push(m);
        }
    }
    out
}

// ===================== per-parser runners =====================

/// IPv4 corpus runner: consistency of every mutant.
fn check_ipv4(bytes: &[u8]) {
    match Ipv4Header::parse(bytes) {
        Ok(seg) => {
            assert_eq!(seg.version(), 4, "version readback");
            let hl = seg.header_len();
            assert!((20..=60).contains(&hl), "header_len {hl} out of pin");
            assert!(hl <= bytes.len(), "header beyond buffer");
            let tl = seg.total_len() as usize;
            assert!(
                tl >= hl && tl <= bytes.len(),
                "total_len {tl} vs hl {hl} len {}",
                bytes.len()
            );
            assert_eq!(
                seg.payload_len() as usize,
                tl - hl,
                "payload_len arithmetic"
            );
            // Field readback agrees with the mutated bytes.
            assert_eq!(seg.id(), u16::from_be_bytes([bytes[4], bytes[5]]));
            assert_eq!(seg.ttl(), bytes[8]);
            assert_eq!(seg.protocol(), bytes[9]);
            assert_eq!(seg.checksum(), u16::from_be_bytes([bytes[10], bytes[11]]));
            assert_eq!(seg.dscp(), bytes[1] >> 2);
            assert_eq!(seg.ecn(), bytes[1] & 0x03);
            let mut src = [0u8; 4];
            src.copy_from_slice(&bytes[12..16]);
            assert_eq!(seg.src_addr(), src);
            let mut dst = [0u8; 4];
            dst.copy_from_slice(&bytes[16..20]);
            assert_eq!(seg.dst_addr(), dst);
            // Flag/offset readback (RFC 791: the 16-bit word is
            // [flags(3) | offset(13)]; flags() right-aligns the top
            // 3 bits, fragment_offset() returns BYTES).
            let word = u16::from_be_bytes([bytes[6], bytes[7]]);
            assert_eq!(seg.flags(), (word >> 13) as u8);
            assert_eq!(seg.more_fragments(), word & 0x2000 != 0);
            assert_eq!(seg.dont_fragment(), word & 0x4000 != 0);
            assert_eq!(seg.reserved_bit(), word & 0x8000 != 0);
            assert_eq!(seg.fragment_offset(), (word & 0x1fff) << 3);
        }
        Err(err) => assert!(
            matches!(
                err,
                RipsError::Ipv4TooShort { .. }
                    | RipsError::Ipv4BadVersion(_)
                    | RipsError::Ipv4BadHeaderLength(_)
                    | RipsError::Ipv4Truncated { .. }
            ),
            "unexpected error family for IPv4: {err:?}"
        ),
    }
}

/// IPv6 corpus runner.
fn check_ipv6(bytes: &[u8]) {
    match Ipv6Header::parse(bytes) {
        Ok(seg) => {
            assert_eq!(seg.version(), 6, "version readback");
            let pl = seg.payload_len() as usize;
            assert!(pl <= bytes.len() - 40, "payload_len {pl} beyond buffer");
            assert_eq!(seg.payload().len(), pl, "payload slice length");
            assert_eq!(seg.next_header(), bytes[6]);
            assert_eq!(seg.hop_limit(), bytes[7]);
            let mut src = [0u8; 16];
            src.copy_from_slice(&bytes[8..24]);
            assert_eq!(seg.src_addr(), src);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&bytes[24..40]);
            assert_eq!(seg.dst_addr(), dst);
            // Traffic class / flow label composition (first word).
            let first = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            assert_eq!(seg.traffic_class(), ((first >> 20) & 0xff) as u16);
            assert_eq!(seg.flow_label(), first & 0x000f_ffff);
        }
        Err(err) => assert!(
            matches!(
                err,
                RipsError::Ipv6TooShort { .. }
                    | RipsError::Ipv6BadVersion(_)
                    | RipsError::Ipv6Truncated { .. }
            ),
            "unexpected error family for IPv6: {err:?}"
        ),
    }
}

/// TCP corpus runner.
fn check_tcp(bytes: &[u8]) {
    match TcpHeader::parse(bytes) {
        Ok(seg) => {
            let doff = seg.data_offset();
            assert!(doff >= 20, "data_offset {doff} below pin");
            assert!(doff <= bytes.len(), "data_offset beyond buffer");
            assert_eq!(seg.source_port(), u16::from_be_bytes([bytes[0], bytes[1]]));
            assert_eq!(
                seg.destination_port(),
                u16::from_be_bytes([bytes[2], bytes[3]])
            );
            assert_eq!(
                seg.sequence_number(),
                u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
            );
            assert_eq!(
                seg.ack_number(),
                u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]])
            );
            assert_eq!(seg.flags().bits(), bytes[13]);
            assert_eq!(
                seg.window_size(),
                u16::from_be_bytes([bytes[14], bytes[15]])
            );
            assert_eq!(seg.checksum(), u16::from_be_bytes([bytes[16], bytes[17]]));
            assert_eq!(
                seg.urgent_pointer(),
                u16::from_be_bytes([bytes[18], bytes[19]])
            );
            assert_eq!(seg.options(), &bytes[20..doff], "options slice");
            assert_eq!(seg.payload(), &bytes[doff..], "payload slice");
        }
        Err(err) => assert!(
            matches!(
                err,
                RipsError::TcpTooShort { .. } | RipsError::TcpBadDataOffset { .. }
            ),
            "unexpected error family for TCP: {err:?}"
        ),
    }
}

/// UDP corpus runner. `parse` is minimal by contract (semantic length
/// checks live in `udp_valid`); the corpus pins the readback and the
/// panic-freedom of BOTH entry points on every mutant.
fn check_udp(bytes: &[u8]) {
    match UdpHeader::parse(bytes) {
        Ok(seg) => {
            assert_eq!(seg.source_port(), u16::from_be_bytes([bytes[0], bytes[1]]));
            assert_eq!(
                seg.destination_port(),
                u16::from_be_bytes([bytes[2], bytes[3]])
            );
            assert_eq!(seg.length(), u16::from_be_bytes([bytes[4], bytes[5]]));
            assert_eq!(seg.checksum(), u16::from_be_bytes([bytes[6], bytes[7]]));
            assert_eq!(seg.payload(), &bytes[8..], "payload slice");
        }
        Err(err) => assert!(
            matches!(err, RipsError::UdpTooShort { .. }),
            "unexpected error family for UDP: {err:?}"
        ),
    }
    // The semantic validator must also survive every mutant without a
    // panic (pure function; verdict correctness is the unit tests').
    let _ = aeris_rips::udp::udp_valid(bytes, 0, 0, &[0, 0, 0, 0], &[0, 0, 0, 0], true, false);
}

/// ICMPv4 corpus runner.
fn check_icmp4(bytes: &[u8]) {
    match Icmp4Header::parse(bytes) {
        Ok(seg) => {
            assert_eq!(seg.msg_type(), bytes[0]);
            assert_eq!(seg.code(), bytes[1]);
            assert_eq!(seg.checksum(), u16::from_be_bytes([bytes[2], bytes[3]]));
            if bytes.len() >= 8 {
                assert_eq!(seg.ident(), u16::from_be_bytes([bytes[4], bytes[5]]));
                assert_eq!(seg.sequence(), u16::from_be_bytes([bytes[6], bytes[7]]));
                assert_eq!(seg.payload(), &bytes[8..], "payload slice");
            }
        }
        Err(err) => assert!(
            matches!(err, RipsError::IcmpTooShort { .. }),
            "unexpected error family for ICMPv4: {err:?}"
        ),
    }
}

/// ICMPv6 corpus runner.
fn check_icmp6(bytes: &[u8]) {
    match Icmpv6Header::parse(bytes) {
        Ok(seg) => {
            assert_eq!(seg.msg_type(), bytes[0]);
            assert_eq!(seg.code(), bytes[1]);
            assert_eq!(seg.checksum(), u16::from_be_bytes([bytes[2], bytes[3]]));
            // Payload accessor is get-based (module contract: never
            // panics for short buffers).
            let expected = if bytes.len() > 8 { &bytes[8..] } else { &[] };
            assert_eq!(seg.payload(), expected, "payload slice");
        }
        Err(err) => assert!(
            matches!(err, RipsError::IcmpTooShort { .. }),
            "unexpected error family for ICMPv6: {err:?}"
        ),
    }
}

// ===================== corpus tests =====================

#[test]
fn ipv4_mutation_corpus() {
    let seed = ipv4_seed();
    // Baseline: the seed itself is valid (mutating validity is the
    // point; an invalid seed would void the corpus).
    assert!(Ipv4Header::parse(&seed).is_ok(), "seed must parse");

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_ipv4(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_ipv4(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_ipv4(&m);
        count += 1;
    }

    // Structured extremes (family 4).
    // IHL sweep 0..=15 with a consistent total length and buffer.
    for ihl in 0..=15u8 {
        let hl = usize::from(ihl) * 4;
        let mut b = vec![0x01u8; hl + 12]; // options area padded with NOPs
        b[0] = 0x40 | ihl;
        b[2] = 0;
        b[3] = ((hl + 12) as u16).to_be_bytes()[1];
        b[8] = 64;
        b[9] = 6;
        b[hl..].fill(0xa0);
        match Ipv4Header::parse(&b) {
            Ok(_) if ihl < 5 => panic!("IHL {ihl} must be rejected"),
            // Buffers below 20 bytes hit the length check FIRST
            // (parse order: length -> version -> IHL).
            Err(RipsError::Ipv4TooShort { .. }) if ihl < 5 => {}
            Err(RipsError::Ipv4BadHeaderLength(got)) if ihl < 5 => {
                assert_eq!(got, ihl, "IHL pin");
            }
            Ok(seg) => {
                assert_eq!(seg.header_len(), hl);
                assert_eq!(seg.total_len() as usize, hl + 12);
            }
            Err(other) => panic!("IHL {ihl} unexpected rejection: {other:?}"),
        }
        count += 1;
    }
    // total_len domain extremes on the seed buffer.
    for (tl, expect_ok) in [
        (19u16, false),  // below the 20-byte header pin
        (20, true),      // header only
        (31, true),      // one payload byte short of the seed
        (32, true),      // exact seed
        (33, false),     // beyond the buffer
        (65_535, false), // u16 ceiling vs a 32-byte buffer
    ] {
        let mut b = seed.clone();
        b[2..4].copy_from_slice(&tl.to_be_bytes());
        if Ipv4Header::parse(&b).is_ok() != expect_ok {
            panic!("total_len {tl}: expect_ok={expect_ok}");
        }
        count += 1;
    }
    // Flag/offset domain: MF (byte6 0x20), DF (0x40), reserved
    // (0x80) - the top 3 bits of the 16-bit word; offset in BYTES.
    for (byte6, byte7, mf, df, reserved, off_bytes) in [
        (0x20u8, 0x00u8, true, false, false, 0u16),
        (0x40, 0x00, false, true, false, 0),
        (0x80, 0x00, false, false, true, 0),
        (0xff, 0xff, true, true, true, 65_528), // 8191 units * 8
    ] {
        let mut b = seed.clone();
        b[6] = byte6;
        b[7] = byte7;
        let seg = Ipv4Header::parse(&b).expect("flag mutations stay parseable");
        assert_eq!(seg.more_fragments(), mf);
        assert_eq!(seg.dont_fragment(), df);
        assert_eq!(seg.reserved_bit(), reserved);
        assert_eq!(seg.fragment_offset(), off_bytes);
        count += 1;
    }
    // D-54 depth visibility: the corpus is exhaustive, not a sample.
    assert!(count >= 250, "ipv4 corpus too shallow: {count}");
}

#[test]
fn ipv6_mutation_corpus() {
    let seed = ipv6_seed();
    assert!(Ipv6Header::parse(&seed).is_ok(), "seed must parse");

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_ipv6(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_ipv6(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_ipv6(&m);
        count += 1;
    }

    // Structured extremes: payload_len domain, next_header, hop_limit.
    for (pl, expect_ok) in [
        (0u16, true),
        (8, true),       // exact seed
        (9, false),      // one byte beyond the buffer
        (65_535, false), // u16 ceiling vs a 48-byte buffer
    ] {
        let mut b = seed.clone();
        b[4..6].copy_from_slice(&pl.to_be_bytes());
        if Ipv6Header::parse(&b).is_ok() != expect_ok {
            panic!("payload_len {pl}: expect_ok={expect_ok}");
        }
        count += 1;
    }
    for nh in [0u8, 6, 44, 59, 253, 254, 255] {
        let mut b = seed.clone();
        b[6] = nh;
        let seg = Ipv6Header::parse(&b).expect("next_header is free-form");
        assert_eq!(seg.next_header(), nh);
        count += 1;
    }
    for hl in [0u8, 1, 64, 255] {
        let mut b = seed.clone();
        b[7] = hl;
        let seg = Ipv6Header::parse(&b).expect("hop_limit is free-form");
        assert_eq!(seg.hop_limit(), hl);
        count += 1;
    }
    assert!(count >= 300, "ipv6 corpus too shallow: {count}");
}

#[test]
fn tcp_mutation_corpus() {
    let seed = tcp_seed();
    assert!(TcpHeader::parse(&seed).is_ok(), "seed must parse");

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_tcp(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_tcp(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_tcp(&m);
        count += 1;
    }

    // Structured extremes: data-offset sweep and flag combinations.
    for doff in 0..=15u8 {
        let mut b = seed.clone();
        b[12] = doff << 4;
        let parsed = TcpHeader::parse(&b);
        let want_doff = usize::from(doff) * 4;
        if want_doff < 20 || want_doff > b.len() {
            assert!(parsed.is_err(), "data_offset {want_doff} must be rejected");
        } else {
            let seg = parsed.expect("in-range data_offset parses");
            assert_eq!(seg.data_offset(), want_doff);
            assert_eq!(seg.payload(), &b[want_doff..]);
        }
        count += 1;
    }
    // Window domain and flag combinations (parse keeps them raw).
    for window in [0u16, 1, 64_240, 65_535] {
        let mut b = seed.clone();
        b[14..16].copy_from_slice(&window.to_be_bytes());
        let seg = TcpHeader::parse(&b).expect("window is free-form");
        assert_eq!(seg.window_size(), window);
        count += 1;
    }
    for bits in [0x00u8, 0x02, 0x10, 0x11, 0x18, 0x20, 0x40, 0x80, 0xff] {
        let mut b = seed.clone();
        b[13] = bits;
        let seg = TcpHeader::parse(&b).expect("flags are free-form at parse level");
        assert_eq!(seg.flags().bits(), bits);
        count += 1;
    }
    assert!(count >= 200, "tcp corpus too shallow: {count}");
}

#[test]
fn udp_mutation_corpus() {
    let seed = udp_seed();
    assert!(UdpHeader::parse(&seed).is_ok(), "seed must parse");

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_udp(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_udp(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_udp(&m);
        count += 1;
    }

    // Structured extremes: the length field domain (parse is minimal
    // by contract; udp_valid is exercised on every mutant above).
    for length in [0u16, 7, 8, 20, 19, 65_535] {
        let mut b = seed.clone();
        b[4..6].copy_from_slice(&length.to_be_bytes());
        let seg = UdpHeader::parse(&b).expect("length is not pinned by parse");
        assert_eq!(seg.length(), length);
        count += 1;
    }
    assert!(count >= 120, "udp corpus too shallow: {count}");
}

#[test]
fn icmp4_mutation_corpus() {
    let seed = icmp4_seed();
    assert!(Icmp4Header::parse(&seed).is_ok(), "seed must parse");

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_icmp4(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_icmp4(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_icmp4(&m);
        count += 1;
    }

    // Structured extremes: type/code domain.
    for (t, c) in [(0u8, 0u8), (8, 0), (11, 0), (255, 255), (0, 255)] {
        let mut b = seed.clone();
        b[0] = t;
        b[1] = c;
        let seg = Icmp4Header::parse(&b).expect("type/code are free-form at parse level");
        assert_eq!(seg.msg_type(), t);
        assert_eq!(seg.code(), c);
        count += 1;
    }
    assert!(count >= 100, "icmp4 corpus too shallow: {count}");
}

#[test]
fn icmp6_mutation_corpus() {
    let seed = icmp6_seed();
    assert!(Icmpv6Header::parse(&seed).is_ok(), "seed must parse");

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_icmp6(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_icmp6(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_icmp6(&m);
        count += 1;
    }

    // Structured extremes: error-class rule (RFC 4443 section 2.1:
    // error messages are types 0..=127, high-order bit CLEAR) and
    // the type/code domain.
    for t in [1u8, 128, 129, 255] {
        let mut b = seed.clone();
        b[0] = t;
        let seg = Icmpv6Header::parse(&b).expect("type is free-form at parse level");
        assert_eq!(seg.is_error(), t & 0x80 == 0);
        count += 1;
    }
    assert!(count >= 80, "icmp6 corpus too shallow: {count}");
}

// ===================== IPv6 extension-chain walker =====================

/// A valid 24-byte chain after the fixed header:
/// HBH (next=44) -> Fragment (next=60) -> DestinationOptions (next=59).
fn ext_chain_seed() -> Vec<u8> {
    let mut b = vec![0u8; 24];
    // HBH: next=44, ext_len=0 (total 8), options all zero (EOL).
    b[0] = 44;
    b[1] = 0;
    // Fragment header (8 bytes): next=60, reserved, offset=0, id=0.
    b[8] = 60;
    // b[9..16] zero.
    // DestinationOptions: next=59, ext_len=0 (total 8), options zero.
    b[16] = 59;
    b[17] = 0;
    b
}

/// Walks a chain with a hard iteration cap: the walker must terminate
/// (done) on every mutant - a non-terminating walk is a hang, which
/// the cap turns into a failure.
fn walk_chain(buf: &[u8], first_protocol: u8) -> usize {
    let mut it = Ipv6PayloadIterator::new(buf, first_protocol);
    let mut items = 0usize;
    let mut last_offset = 0usize;
    loop {
        if items > 64 {
            panic!("extension walk did not terminate (cap exceeded)");
        }
        match it.next() {
            None => break,
            Some(item) => {
                items += 1;
                // The parse offset never goes backwards.
                assert!(
                    it.parse_offset() >= last_offset,
                    "offset went backwards: {} -> {}",
                    last_offset,
                    it.parse_offset()
                );
                last_offset = it.parse_offset();
                match item {
                    Ok(ExtHeaderItem::HopByHop(_))
                    | Ok(ExtHeaderItem::Routing(_))
                    | Ok(ExtHeaderItem::Fragment(_))
                    | Ok(ExtHeaderItem::DestinationOptions(_)) => {}
                    Ok(ExtHeaderItem::NoNextHeader) | Ok(ExtHeaderItem::UpperLayer { .. }) => {
                        assert!(it.is_done(), "terminal item must close the walk");
                        break;
                    }
                    Ok(ExtHeaderItem::Experiment { .. }) => {}
                    Err(_) => {
                        assert!(it.is_done(), "error must close the walk");
                        break;
                    }
                }
            }
        }
    }
    items
}

#[test]
fn ipv6_ext_chain_mutation_corpus() {
    let seed = ext_chain_seed();
    // Baseline: the valid chain walks to the NoNextHeader terminal.
    let items = walk_chain(&seed, 0);
    assert_eq!(items, 4, "HBH + Fragment + DestOptions + NoNextHeader");

    let mut count = 0usize;
    for m in truncations(&seed) {
        walk_chain(&m, 0);
        count += 1;
    }
    for m in byte_flips(&seed) {
        walk_chain(&m, 0);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        walk_chain(&m, 0);
        count += 1;
    }

    // Structured extremes: length-byte ceiling, unknown next headers.
    let mut b = seed.clone();
    b[1] = 255; // ext_len ceiling: total 2048 > buffer -> malformed
    walk_chain(&b, 0);
    count += 1;
    for nh in [0u8, 43, 253, 254] {
        let mut c = vec![0u8; 16];
        c[0] = nh; // HBH/Routing/Experiment with ext_len 0
        c[1] = 0;
        walk_chain(&c, 0);
        count += 1;
    }
    // Empty buffer with an upper-layer first protocol: immediate terminal.
    walk_chain(&[], 6);
    count += 1;
    assert!(count >= 150, "ext-chain corpus too shallow: {count}");
}

// ===================== engine state-machine boundary =====================

const T0_NS: u64 = 1_000_000;
const STEP_NS: u64 = 1_000_000;
const ENGINE_ISS: u32 = 0x1234_5678;
const PEER_ISS: u32 = 0x9abc_def0;

static PAYLOAD_SMALL: [u8; 64] = [0x5au8; 64];
static PAYLOAD_BIG: [u8; 512] = [0x7bu8; 512];
static NO_SACK: [SackBlock; 0] = [];
/// A malformed block (start > end): upstream parsers reject it, the
/// engine must survive it without a panic regardless.
static BAD_SACK: [SackBlock; 1] = [SackBlock {
    start: Value::from_raw(50),
    end: Value::from_raw(10),
}];

fn config() -> EngineConfig {
    EngineConfig::try_new(1460, 65_535, 4096, Value::from_raw(ENGINE_ISS), true, None)
        .expect("valid engine config")
}

fn seg(
    seq: u32,
    ack: u32,
    flags: Flags,
    window: u32,
    payload: &'static [u8],
    sack: &'static [SackBlock],
    syn: Option<SynOptions>,
) -> InSegment<'static> {
    InSegment {
        seq: Value::from_raw(seq),
        ack: Value::from_raw(ack),
        flags,
        window,
        payload,
        sack_blocks: sack,
        syn,
    }
}

/// Drives a fresh engine through a valid handshake; returns the
/// established engine and the virtual clock.
fn established_engine() -> (Engine, u64) {
    let mut now = T0_NS;
    let mut eng = Engine::dial(config(), now);
    // SYN-ACK (correct ack covering the SYN).
    now += STEP_NS;
    eng.ingest(
        &seg(
            PEER_ISS,
            ENGINE_ISS + 1,
            Flags::SYN.union(Flags::ACK),
            65_535,
            &[],
            &NO_SACK,
            Some(SynOptions::default()),
        ),
        now,
    );
    eng.tick(now);
    // The handshake completes on the SYN-ACK itself (the engine owes
    // an ACK); a follow-up peer ACK is fed only if the state has not
    // settled (budget-bounded, mirrors the driver handshake phase).
    for _ in 0..3 {
        if eng.established() {
            break;
        }
        now += STEP_NS;
        eng.ingest(
            &seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::ACK,
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
            now,
        );
        eng.tick(now);
    }
    assert!(eng.established(), "handshake must complete");
    assert_eq!(eng.state(), TcpState::Established);
    (eng, now)
}

/// Post-feed invariants shared by every engine case.
fn engine_invariants(eng: &mut Engine, stage: &str) {
    // The accessors and the outbox drain must never panic.
    let _ = eng.take_outbox();
    let _ = eng.queued();
    let _ = eng.state().as_str();
    // An errored connection is stopped: it is not "established-active"
    // in any sense that would allow new writes to matter.
    if eng.error().is_some() {
        // write/close on an errored engine are no-ops by contract;
        // calling them is part of the panic-freedom surface.
        eng.write(&PAYLOAD_SMALL, T0_NS);
    }
    let _ = stage;
}

#[test]
fn engine_adversarial_established() {
    // One fresh established engine per case: an error in one case must
    // not mask the next.
    let cases: Vec<(&str, InSegment<'static>)> = vec![
        (
            "rst-acceptable",
            seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::RST.union(Flags::ACK),
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "seq-far-future",
            seg(
                PEER_ISS + 100_000,
                ENGINE_ISS + 1,
                Flags::ACK,
                65_535,
                &PAYLOAD_SMALL,
                &NO_SACK,
                None,
            ),
        ),
        (
            "seq-old-duplicate",
            seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::ACK,
                65_535,
                &PAYLOAD_SMALL,
                &NO_SACK,
                None,
            ),
        ),
        (
            "ack-too-far",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1_000_000,
                Flags::ACK,
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "ack-duplicate-old",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS,
                Flags::ACK,
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "window-zero",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::ACK,
                0,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "window-max",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::ACK,
                u32::MAX,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "empty-probe-at-rcv-nxt",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::ACK,
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "syn-ack-retransmit",
            seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::SYN.union(Flags::ACK),
                65_535,
                &[],
                &NO_SACK,
                Some(SynOptions::default()),
            ),
        ),
        (
            "fin",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::FIN.union(Flags::ACK),
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "fin-rst",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::FIN.union(Flags::RST),
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "urg-payload",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::URG.union(Flags::PSH).union(Flags::ACK),
                65_535,
                &PAYLOAD_SMALL,
                &NO_SACK,
                None,
            ),
        ),
        (
            "payload-over-window",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::ACK,
                100,
                &PAYLOAD_BIG,
                &NO_SACK,
                None,
            ),
        ),
        (
            "bad-sack-block",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::ACK,
                65_535,
                &[],
                &BAD_SACK,
                None,
            ),
        ),
        (
            "all-flags",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::from_bits(0xff),
                65_535,
                &PAYLOAD_SMALL,
                &NO_SACK,
                None,
            ),
        ),
    ];
    for (name, inbound) in cases {
        let (mut eng, mut now) = established_engine();
        now += STEP_NS;
        eng.ingest(&inbound, now);
        eng.tick(now);
        engine_invariants(&mut eng, name);
        // A second storm on the same engine: repeat feeds must not
        // revive or corrupt the state machine.
        now += STEP_NS;
        eng.ingest(&inbound, now);
        eng.tick(now);
        engine_invariants(&mut eng, name);
    }
}

#[test]
fn engine_adversarial_syn_sent() {
    let cases: Vec<(&str, InSegment<'static>)> = vec![
        (
            "wrong-ack-synack",
            seg(
                PEER_ISS,
                ENGINE_ISS,
                Flags::SYN.union(Flags::ACK),
                65_535,
                &[],
                &NO_SACK,
                Some(SynOptions::default()),
            ),
        ),
        (
            "rst-refused",
            seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::RST.union(Flags::ACK),
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "plain-ack",
            seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::ACK,
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "data-no-syn",
            seg(
                PEER_ISS + 1,
                ENGINE_ISS + 1,
                Flags::PSH.union(Flags::ACK),
                65_535,
                &PAYLOAD_SMALL,
                &NO_SACK,
                None,
            ),
        ),
        (
            "synack-no-options",
            seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::SYN.union(Flags::ACK),
                65_535,
                &[],
                &NO_SACK,
                None,
            ),
        ),
        (
            "syn-ack-window-max",
            seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::SYN.union(Flags::ACK),
                u32::MAX,
                &[],
                &NO_SACK,
                Some(SynOptions::default()),
            ),
        ),
    ];
    for (name, inbound) in cases {
        let mut now = T0_NS;
        let mut eng = Engine::dial(config(), now);
        now += STEP_NS;
        eng.ingest(&inbound, now);
        eng.tick(now);
        engine_invariants(&mut eng, name);
    }
}

#[test]
fn engine_error_freezes_state() {
    // Drive to a Refused error (RST in SYN-SENT with an acceptable
    // ack), then prove the engine is frozen: state and error never
    // move again, whatever arrives.
    let mut now = T0_NS;
    let mut eng = Engine::dial(config(), now);
    now += STEP_NS;
    eng.ingest(
        &seg(
            PEER_ISS,
            ENGINE_ISS + 1,
            Flags::RST.union(Flags::ACK),
            65_535,
            &[],
            &NO_SACK,
            None,
        ),
        now,
    );
    eng.tick(now);
    assert!(eng.error().is_some(), "RST in SYN-SENT must error");
    let frozen_state = eng.state();
    for i in 0..5 {
        now += STEP_NS;
        // Assorted feeds: valid handshake material, garbage, closes.
        eng.ingest(
            &seg(
                PEER_ISS,
                ENGINE_ISS + 1,
                Flags::SYN.union(Flags::ACK),
                65_535,
                &[],
                &NO_SACK,
                Some(SynOptions::default()),
            ),
            now,
        );
        eng.ingest(
            &seg(
                0,
                0,
                Flags::from_bits(u8::MAX),
                0,
                &PAYLOAD_SMALL,
                &BAD_SACK,
                None,
            ),
            now,
        );
        eng.tick(now);
        assert_eq!(
            eng.state(),
            frozen_state,
            "state moved after error (iter {i})"
        );
        assert!(
            eng.error().is_some(),
            "error cleared after error (iter {i})"
        );
    }
    engine_invariants(&mut eng, "frozen");
}

#[test]
fn engine_tick_storm_syn_give_up() {
    // A silent peer: the SYN retransmit budget must expire into a
    // typed error (never a hang, never a panic); the engine stays
    // frozen afterwards.
    let mut now = T0_NS;
    let mut eng = Engine::dial(config(), now);
    let mut iterations = 0;
    while eng.error().is_none() && iterations < 10_000 {
        now += STEP_NS;
        eng.tick(now);
        iterations += 1;
    }
    assert!(
        eng.error().is_some(),
        "SYN budget must expire into an error"
    );
    let frozen = eng.state();
    now += STEP_NS;
    eng.ingest(
        &seg(
            PEER_ISS,
            ENGINE_ISS + 1,
            Flags::SYN.union(Flags::ACK),
            65_535,
            &[],
            &NO_SACK,
            Some(SynOptions::default()),
        ),
        now,
    );
    eng.tick(now);
    assert_eq!(eng.state(), frozen, "state moved after timeout error");
    engine_invariants(&mut eng, "tick-storm");
}

#[test]
fn engine_write_storm_window_exhaustion() {
    // Push more data than the peer window allows, tick, close: the
    // send path must stay panic-free and the queued accounting must
    // never go negative or unbounded relative to the pushed data.
    let (mut eng, mut now) = established_engine();
    let pushed = 8192usize;
    let data: Vec<u8> = PAYLOAD_BIG.iter().cycle().take(pushed).copied().collect();
    eng.write(&data, now);
    for _ in 0..50 {
        now += STEP_NS;
        eng.tick(now);
        // Drain the outbox like a device would.
        let _ = eng.take_outbox();
    }
    assert!(eng.queued() <= pushed as u64, "queued exceeds pushed");
    now += STEP_NS;
    eng.close(now);
    now += 10_000 * STEP_NS;
    eng.tick(now);
    engine_invariants(&mut eng, "write-storm");
}

// ===================== corpus depth guard =====================

#[test]
fn mutation_families_are_deep() {
    // D-54 depth visibility: the generators themselves are exhaustive
    // (every prefix, every position x replacement set), not sampled.
    let seed = ipv4_seed();
    assert_eq!(truncations(&seed).len(), seed.len());
    // 32 positions x at most 6 replacements (no-ops skipped: byte 0
    // 0x45 has 5 distinct candidates, etc.) - a lower bound keeps the
    // guard honest without pinning the exact count.
    assert!(byte_flips(&seed).len() >= seed.len() * 4);
    assert_eq!(garbage_tails(&seed).len(), 24);
}
