//! The D-71 срез 4 mutation corpus: the terminator re-parse boundary
//! (aeris-tun `UdpTerminator::on_udp`) under systematic deterministic
//! mutations of hand-built VALID frames.
//!
//! Precedent: the C.6d corpus (`aeris-rips tests/mutation_corpus.rs`) —
//! «ни один невалидный/враждебный пакет не роняет процесс» enforced as
//! a regression corpus, not a one-off edge list (D-54: NO randomness).
//!
//! # Mutation families (the C.6d generators, verbatim discipline)
//!
//! 1. **truncation** — every prefix length `0..len`;
//! 2. **byte flip** — every position x the replacement set
//!    `{0x00, 0xff, orig^0x80, orig+1, orig-1, orig^0xff}` (no-ops
//!    skipped);
//! 3. **garbage tail** — suffixes of 1..8 bytes (zero / all-ones /
//!    alternating);
//! 4. **structured field extremes** — the terminator boundary fields:
//!    the protocol gates (v4 protocol, v6 next header, embedded v4
//!    protocol), the UDP length domain (below the minimum pin, exact,
//!    beyond the frame, u16 ceiling), the v4 IHL sweep, the version
//!    nibble domain, the v6 payload_len domain.
//!
//! # Invariants (every mutant, FRESH terminator per mutant)
//!
//! - **no panic** (a panic fails the test — that IS the assertion);
//! - the enqueue decision AGREES with the independent reference
//!   policy below (the documented D-71 срез 2 semantics: v4 / v6 /
//!   4in6-embedded, fail-closed bounds) — the corpus checks
//!   CONSISTENCY of the boundary against the documented policy, not a
//!   new acceptance policy (the C.6d discipline);
//! - when the reference accepts: the datagram dequeues under the
//!   full-cone key (src addr:port ONLY) and EVERY field reads back
//!   byte-exactly from the mutated frame (ports, addressing, payload
//!   slice);
//! - when the reference refuses: the terminator stays empty (no flow
//!   materialised, no pending datagram) and NO transport drop counter
//!   moved (a grammar refusal never reaches the machine — the
//!   boundary discipline).
//!
//! # Scope boundary
//!
//! The terminator boundary only (the raw frame IN); the transport
//! machine carries its own corpus in `aeris-rips` (срез 1 домен +
//! срез 1 тесты); the wire grammars keep their C.6d corpora.

use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::ipv6::Ipv6Header;
use aeris_rips::udp::{self as udp_grammar, UdpHeader};
use aeris_rips::udp_transport::{DequeueOutcome, UdpAddr, UdpDatagram, UdpFlowKey};
use aeris_tun::{FrameDispatch, TimeSource, UdpTerminator};

// ===================== seeds =====================
//
// Hand-built VALID frames (the corpus mutates validity; a seed that
// the boundary would refuse would void every mutant). The builders
// mirror the forwarder fixture grammars (the same frames cross the
// dispatch boundary in production).

/// IPv4 + UDP: 20-byte header (IHL 5, proto 17, total 40) + 20-byte
/// UDP (length 20, 12 payload bytes).
fn v4_seed() -> Vec<u8> {
    let mut b = vec![0u8; 40];
    b[0] = 0x45; // version 4, IHL 5
    b[2..4].copy_from_slice(&40u16.to_be_bytes()); // total_len
    b[8] = 64; // TTL
    b[9] = udp_grammar::PROTOCOL_NUMBER;
    b[12..16].copy_from_slice(&[198, 51, 100, 1]); // src
    b[16..20].copy_from_slice(&[203, 0, 113, 2]); // dst
    b[20..22].copy_from_slice(&5353u16.to_be_bytes()); // src port
    b[22..24].copy_from_slice(&53u16.to_be_bytes()); // dst port
    b[24..26].copy_from_slice(&20u16.to_be_bytes()); // UDP length
    // b[26..28]: checksum placeholder (вход не верифицируется — D-71 п.3)
    b[28..40].fill(0xd0); // payload (12 bytes)
    b
}

/// IPv6 + UDP: 40-byte fixed header (next header 17, payload_len 20)
/// + 20-byte UDP.
fn v6_seed() -> Vec<u8> {
    let mut b = vec![0u8; 60];
    b[0] = 0x60; // version 6
    b[4] = 0;
    b[5] = 20; // payload_len
    b[6] = udp_grammar::PROTOCOL_NUMBER; // next header: UDP
    b[7] = 64; // hop limit
    b[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    b[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    b[40..42].copy_from_slice(&3333u16.to_be_bytes()); // src port
    b[42..44].copy_from_slice(&4444u16.to_be_bytes()); // dst port
    b[44..46].copy_from_slice(&20u16.to_be_bytes()); // UDP length
    b[48..60].fill(0xe0); // payload (12 bytes)
    b
}

/// IPv6 (AIL) + embedded IPv4 + UDP: the embedded v4 header carries
/// the effective addressing (the срез 2 documented identity policy).
fn v6_4in6_seed() -> Vec<u8> {
    let mut b = vec![0u8; 40 + 40]; // v6 fixed + v4 header + UDP
    b[0] = 0x60;
    b[4] = 0;
    b[5] = 40; // payload_len = embedded v4 packet
    b[6] = 4; // next header: IPv4 encapsulation (AIL)
    b[7] = 64;
    b[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
    // v4-mapped dst (::ffff:203.0.113.2): 10 zero bytes + ff ff + v4.
    b[34] = 0xff;
    b[35] = 0xff;
    b[36..40].copy_from_slice(&[203, 0, 113, 2]);
    // Embedded IPv4 at offset 40:
    b[40] = 0x45;
    b[42..44].copy_from_slice(&40u16.to_be_bytes()); // total_len
    b[48] = 64;
    b[49] = udp_grammar::PROTOCOL_NUMBER;
    b[52..56].copy_from_slice(&[198, 51, 100, 1]); // embedded src
    b[56..60].copy_from_slice(&[203, 0, 113, 2]); // embedded dst
    // Embedded UDP at offset 60:
    b[60..62].copy_from_slice(&1111u16.to_be_bytes());
    b[62..64].copy_from_slice(&2222u16.to_be_bytes());
    b[64..66].copy_from_slice(&12u16.to_be_bytes()); // UDP length (header only)
    b
}

// ===================== mutation families (C.6d generators) =====================

/// Family 1: every strict prefix (lengths `0..len`).
fn truncations(seed: &[u8]) -> Vec<Vec<u8>> {
    (0..seed.len()).map(|i| seed[..i].to_vec()).collect()
}

/// Family 2: every position x the replacement set (skipping no-ops).
fn byte_flips(seed: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for pos in 0..seed.len() {
        let orig = seed[pos];
        for candidate in [
            0x00u8,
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

// ===================== the reference policy =====================

/// The stepping clock (D-54: injection only; the corpus asserts the
/// counters, not the grid alignment).
struct StepClock {
    value: u64,
}

impl TimeSource for StepClock {
    fn now_ns(&mut self) -> u64 {
        let current = self.value;
        self.value = self.value.saturating_add(1_000_000);
        current
    }
}

fn fresh_terminator() -> UdpTerminator {
    UdpTerminator::new(StepClock { value: 0 })
}

/// The INDEPENDENT reference of the documented срез 2 policy (the
/// module docs of `udp_terminator.rs`: v4 / v6 direct / 4in6-embedded,
/// fail-closed bounds, the embedded v4 identity). The corpus checks
/// the terminator's DECISION against it — CONSISTENCY, not a new
/// acceptance policy (the C.6d discipline). The wire grammars ride
/// the public `aeris_rips` parsers (the same boundary the terminator
/// sits behind); the policy glue below mirrors the documented bounds.
fn reference_datagram(frame: &[u8]) -> Option<UdpDatagram> {
    fn assemble(
        src: UdpAddr,
        dst: UdpAddr,
        udp: &UdpHeader<'_>,
        udp_start: usize,
        frame: &[u8],
    ) -> Option<UdpDatagram> {
        let udp_len = usize::from(udp.length());
        if udp_len < udp_grammar::MIN_SIZE || udp_start + udp_len > frame.len() {
            return None;
        }
        Some(UdpDatagram {
            src,
            src_port: udp.source_port(),
            dst,
            dst_port: udp.destination_port(),
            payload: frame[udp_start + udp_grammar::MIN_SIZE..udp_start + udp_len].to_vec(),
        })
    }

    match frame.first()? >> 4 {
        4 => {
            let header = Ipv4Header::parse(frame).ok()?;
            if header.protocol() != udp_grammar::PROTOCOL_NUMBER {
                return None;
            }
            let udp_start = header.header_len();
            let udp = UdpHeader::parse(frame.get(udp_start..)?).ok()?;
            assemble(
                UdpAddr::V4(header.src_addr()),
                UdpAddr::V4(header.dst_addr()),
                &udp,
                udp_start,
                frame,
            )
        }
        6 => {
            let header = Ipv6Header::parse(frame).ok()?;
            match header.next_header() {
                udp_grammar::PROTOCOL_NUMBER => {
                    let udp =
                        UdpHeader::parse(frame.get(aeris_rips::ipv6::FIXED_HEADER_SIZE..)?).ok()?;
                    assemble(
                        UdpAddr::V6(header.src_addr()),
                        UdpAddr::V6(header.dst_addr()),
                        &udp,
                        aeris_rips::ipv6::FIXED_HEADER_SIZE,
                        frame,
                    )
                }
                4 => {
                    let embedded =
                        Ipv4Header::parse(frame.get(aeris_rips::ipv6::FIXED_HEADER_SIZE..)?)
                            .ok()?;
                    if embedded.protocol() != udp_grammar::PROTOCOL_NUMBER {
                        return None;
                    }
                    let udp_start = aeris_rips::ipv6::FIXED_HEADER_SIZE + embedded.header_len();
                    let udp = UdpHeader::parse(frame.get(udp_start..)?).ok()?;
                    assemble(
                        UdpAddr::V4(embedded.src_addr()),
                        UdpAddr::V4(embedded.dst_addr()),
                        &udp,
                        udp_start,
                        frame,
                    )
                }
                _ => None,
            }
        }
        _ => None,
    }
}

// ===================== the boundary runner =====================

/// One mutant through a FRESH terminator: the decision agrees with
/// the reference; on acceptance the datagram reads back byte-exactly
/// under the full-cone key; on refusal the machine stays untouched.
fn check_terminator(frame: &[u8]) {
    let expected = reference_datagram(frame);
    let mut terminator = fresh_terminator();

    // The boundary must survive every mutant without a panic.
    FrameDispatch::on_udp(&mut terminator, frame);

    let enqueued = terminator.stats().enqueued;
    match expected {
        None => {
            // Silent refusal: nothing materialised, NO transport drop
            // counter moved (a grammar refusal never reaches the
            // machine — the boundary discipline).
            assert_eq!(enqueued, 0, "a refused mutant enqueued");
            assert_eq!(terminator.transport().flow_count(), 0);
            assert_eq!(terminator.transport().pending_total(), 0);
            let drops = terminator.stats();
            assert_eq!(drops.dropped_flow_full, 0);
            assert_eq!(drops.dropped_nic_cap, 0);
            assert_eq!(drops.dropped_closed, 0);
        }
        Some(dg) => {
            // Accepted: exactly one datagram, dequeues under the
            // full-cone key (src addr:port ONLY).
            assert_eq!(enqueued, 1, "an accepted mutant must enqueue once");
            assert_eq!(terminator.transport().pending_total(), 1);
            let key = UdpFlowKey {
                src: dg.src,
                src_port: dg.src_port,
            };
            match terminator.transport_mut().dequeue(&key, 0) {
                DequeueOutcome::Datagram(actual) => {
                    // Byte-exact readback against the reference (the
                    // payload slice and the addressing ride the
                    // mutated frame bytes).
                    assert_eq!(actual, dg, "readback disagrees with the reference");
                }
                other => panic!("the accepted datagram must dequeue: {other:?}"),
            }
        }
    }
}

// ===================== corpus tests =====================

#[test]
fn udp_terminator_v4_mutation_corpus() {
    let seed = v4_seed();
    // Baseline: the seed itself crosses the boundary (an invalid seed
    // would void the corpus).
    assert!(reference_datagram(&seed).is_some(), "seed must parse");
    let mut terminator = fresh_terminator();
    FrameDispatch::on_udp(&mut terminator, &seed);
    assert_eq!(terminator.stats().enqueued, 1);

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_terminator(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_terminator(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_terminator(&m);
        count += 1;
    }

    // Structured extremes (family 4): the protocol gate, the IHL
    // sweep, the UDP length domain, the version nibble.
    // (a) Protocol gate: a non-UDP protocol must refuse.
    for proto in [6u8, 1, 58, 255] {
        let mut b = seed.clone();
        b[9] = proto;
        check_terminator(&b);
        count += 1;
    }
    // (b) IHL sweep with a consistent total length and buffer (the
    // options area padded; below 5 the grammar refuses).
    for ihl in 0..=15u8 {
        let hl = usize::from(ihl) * 4;
        let mut b = vec![0x01u8; hl + 20];
        b[0] = 0x40 | ihl;
        b[2..4].copy_from_slice(&((hl + 20) as u16).to_be_bytes());
        b[8] = 64;
        b[9] = udp_grammar::PROTOCOL_NUMBER;
        b[hl..hl + 20].copy_from_slice(&seed[20..40]);
        check_terminator(&b);
        count += 1;
    }
    // (c) UDP length domain: below the pin, exact, beyond the frame,
    // u16 ceiling.
    for length in [0u16, 7, 8, 19, 20, 21, 65_535] {
        let mut b = seed.clone();
        b[24..26].copy_from_slice(&length.to_be_bytes());
        check_terminator(&b);
        count += 1;
    }
    // (d) Version nibble domain: only 4/6 ride the boundary policy.
    for nibble in [0u8, 1, 5, 7, 0xf] {
        let mut b = seed.clone();
        b[0] = (nibble << 4) | 0x5;
        check_terminator(&b);
        count += 1;
    }
    // D-54 depth visibility: the corpus is exhaustive, not a sample.
    assert!(count >= 300, "v4 corpus too shallow: {count}");
}

#[test]
fn udp_terminator_v6_mutation_corpus() {
    let seed = v6_seed();
    assert!(reference_datagram(&seed).is_some(), "seed must parse");
    let mut terminator = fresh_terminator();
    FrameDispatch::on_udp(&mut terminator, &seed);
    assert_eq!(terminator.stats().enqueued, 1);

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_terminator(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_terminator(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_terminator(&m);
        count += 1;
    }

    // Structured extremes: the next-header gate, the payload_len
    // domain, the UDP length domain, the version nibble.
    // (a) Next-header gate: UDP (17) and AIL (4) ride; anything else
    // refuses.
    for nh in [6u8, 58, 0, 59, 255] {
        let mut b = seed.clone();
        b[6] = nh;
        check_terminator(&b);
        count += 1;
    }
    // (b) payload_len domain (the grammar bounds the fixed header
    // against the buffer).
    for pl in [0u16, 1, 20, 21, 65_535] {
        let mut b = seed.clone();
        b[4..6].copy_from_slice(&pl.to_be_bytes());
        check_terminator(&b);
        count += 1;
    }
    // (c) UDP length domain.
    for length in [0u16, 7, 8, 19, 20, 21, 65_535] {
        let mut b = seed.clone();
        b[44..46].copy_from_slice(&length.to_be_bytes());
        check_terminator(&b);
        count += 1;
    }
    // (d) Version nibble domain.
    for nibble in [0u8, 4, 5, 6, 0xf] {
        let mut b = seed.clone();
        b[0] = nibble << 4;
        check_terminator(&b);
        count += 1;
    }
    assert!(count >= 350, "v6 corpus too shallow: {count}");
}

#[test]
fn udp_terminator_4in6_mutation_corpus() {
    let seed = v6_4in6_seed();
    assert!(reference_datagram(&seed).is_some(), "seed must parse");
    let mut terminator = fresh_terminator();
    FrameDispatch::on_udp(&mut terminator, &seed);
    assert_eq!(terminator.stats().enqueued, 1);
    // The baseline identity: the EMBEDDED v4 source rides the key
    // (the срез 2 documented policy — not the outer v6 addresses).
    let key = UdpFlowKey {
        src: UdpAddr::V4([198, 51, 100, 1]),
        src_port: 1111,
    };
    assert_eq!(
        terminator.transport().last_activity(&key),
        Some(0),
        "the embedded v4 identity must ride the full-cone key"
    );

    let mut count = 0usize;
    for m in truncations(&seed) {
        check_terminator(&m);
        count += 1;
    }
    for m in byte_flips(&seed) {
        check_terminator(&m);
        count += 1;
    }
    for m in garbage_tails(&seed) {
        check_terminator(&m);
        count += 1;
    }

    // Structured extremes: the outer next header, the embedded
    // protocol gate, the embedded UDP length domain.
    // (a) Outer next header: AIL (4) rides; UDP (17) rides as the
    // direct family; anything else refuses.
    for nh in [6u8, 58, 0, 59] {
        let mut b = seed.clone();
        b[6] = nh;
        check_terminator(&b);
        count += 1;
    }
    // (b) Embedded protocol gate.
    for proto in [6u8, 1, 58, 255] {
        let mut b = seed.clone();
        b[49] = proto;
        check_terminator(&b);
        count += 1;
    }
    // (c) Embedded UDP length domain (UDP starts at offset 60).
    for length in [0u16, 7, 8, 12, 13, 65_535] {
        let mut b = seed.clone();
        b[64..66].copy_from_slice(&length.to_be_bytes());
        check_terminator(&b);
        count += 1;
    }
    assert!(count >= 400, "4in6 corpus too shallow: {count}");
}
