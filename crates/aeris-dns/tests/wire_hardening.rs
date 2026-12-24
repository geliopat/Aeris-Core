//! Wave-1 hardening seeds for the DNS wire parser (D-52/D-53):
//! deterministic fuzz corpora over `parse_response` (random bytes, valid-
//! message mutations, truncations), compression-pointer pathologies
//! (self-pointer, out-of-message pointer, mutual loops), label-length
//! boundaries (63/64), truncated sections, and encoder input limits.
//! Property under test: no panic on any input, typed fail-closed errors.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aeris_dns::wire::{
    DnsResponse, DnsWireError, Qtype, RecordData, encode_query, encode_query_do, encode_query_ecs,
    encode_query_plain, encode_rcode_response, first_a, first_aaaa, first_addr, parse_response,
};

/// Deterministic LCG for reproducible corpora (no external fuzz dependency
/// — DEPENDENCY-POLICY).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A minimal valid response: question `www.example.com` A, one answer with
/// a compression pointer to the question name and one A rdata.
fn valid_response() -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&0x1234u16.to_be_bytes()); // id
    msg.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA, NOERROR
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    // Question: 3www 7example 3com 0, QTYPE A, QCLASS IN.
    msg.push(3);
    msg.extend_from_slice(b"www");
    msg.push(7);
    msg.extend_from_slice(b"example");
    msg.push(3);
    msg.extend_from_slice(b"com");
    msg.push(0);
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS
    // Answer: pointer to offset 12 (the question name), type A, class IN,
    // TTL 300, RDLEN 4, one IPv4 address.
    msg.push(0xC0);
    msg.push(12);
    msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE
    msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS
    msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
    msg.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
    msg.extend_from_slice(&[93, 184, 216, 34]); // 93.184.216.34
    msg
}

/// Parses without letting a panic escape as a bare abort: a panic on
/// adversarial input is itself the finding, reported with the exact input.
fn try_parse(msg: &[u8], round: usize, kind: &str) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_response(msg)));
    match result {
        Ok(_) => {}
        Err(_) => panic!("{kind} panicked at round {round} on input: {msg:?}"),
    }
}

// ---------------------------------------------------------------------------
// Corpora: random bytes and mutations of a valid message.
// ---------------------------------------------------------------------------

#[test]
fn random_corpus_never_panics() {
    let mut lcg = Lcg(0x0123_4567_89AB_CDEF);
    for round in 0..3000usize {
        // Lengths sweep from empty up to beyond the max realistic size.
        let len = lcg.below(300);
        let mut msg = vec![0u8; len];
        for byte in msg.iter_mut() {
            *byte = lcg.next() as u8;
        }
        // Sometimes steer toward plausible header shapes.
        if round % 4 == 0 && len >= 12 {
            msg[2] |= 0x80; // QR
            let ancount = lcg.below(3);
            msg[6] = (ancount >> 8) as u8;
            msg[7] = (ancount & 0xFF) as u8;
        }
        try_parse(&msg, round, "random corpus");
    }
}

#[test]
fn mutated_valid_response_never_panics() {
    let valid = valid_response();
    let mut lcg = Lcg(0xDEAD_BEEF_1234_5678);
    for round in 0..3000usize {
        let mut msg = valid.clone();
        // 1-3 random mutations: bit flips, byte replacements, insertions,
        // deletions, and length truncations.
        let mutations = 1 + lcg.below(3);
        for _ in 0..mutations {
            match lcg.below(5) {
                0 if !msg.is_empty() => {
                    let pos = lcg.below(msg.len());
                    msg[pos] ^= 1u8 << lcg.below(8);
                }
                1 if !msg.is_empty() => {
                    let pos = lcg.below(msg.len());
                    msg[pos] = lcg.next() as u8;
                }
                2 if msg.len() < 600 => {
                    let pos = lcg.below(msg.len() + 1);
                    msg.insert(pos, lcg.next() as u8);
                }
                3 if msg.len() > 1 => {
                    let pos = lcg.below(msg.len());
                    msg.remove(pos);
                }
                _ if msg.len() > 1 => {
                    let cut = lcg.below(msg.len());
                    msg.truncate(cut);
                }
                _ => {}
            }
        }
        try_parse(&msg, round, "mutation corpus");
    }
}

#[test]
fn every_truncation_of_valid_response_never_panics() {
    let valid = valid_response();
    for cut in 0..valid.len() {
        try_parse(&valid[..cut], cut, "truncation corpus");
    }
    // The full message still parses after all the truncation attempts.
    let resp = parse_response(&valid).expect("valid response parses");
    assert_eq!(resp.id, 0x1234);
    assert_eq!(resp.answers.len(), 1);
    assert!(!resp.truncated);
}

// ---------------------------------------------------------------------------
// Compression-pointer pathologies (fail-closed guards).
// ---------------------------------------------------------------------------

/// Builds a response whose answer name is a pointer computed by `target`.
fn response_with_pointer_at(target: u16, pointer_pos: usize) -> Vec<u8> {
    let mut msg = valid_response();
    // Overwrite the answer's pointer pair (located right after the question
    // section) with the requested target offset.
    msg[pointer_pos] = 0xC0;
    msg[pointer_pos + 1] = target as u8;
    msg
}

#[test]
fn pointer_to_self_is_rejected_as_loop() {
    // Question name `3www 7example 3com 0` = 17 bytes at offsets 12..29,
    // then QTYPE (2) + QCLASS (2) -> the answer section starts at 33. A
    // pointer at 33 targeting 33 loops on itself until the jump guard fires.
    let answer_pos = 12 + (1 + 3 + 1 + 7 + 1 + 3 + 1) + 4; // + QTYPE/QCLASS
    assert_eq!(answer_pos, 33);
    let msg = response_with_pointer_at(33, answer_pos);
    let error = parse_response(&msg).expect_err("self-pointer must be rejected");
    assert!(
        matches!(error, DnsWireError::PointerLoop),
        "expected PointerLoop, got: {error:?}"
    );
}

#[test]
fn pointer_outside_message_is_rejected() {
    let answer_pos = 33;
    // Offset 200 is beyond the message end — structural defect.
    let msg = response_with_pointer_at(200, answer_pos);
    let error = parse_response(&msg).expect_err("out-of-message pointer rejected");
    assert!(
        matches!(error, DnsWireError::MalformedRecord),
        "expected MalformedRecord, got: {error:?}"
    );
    // The maximum pointer offset (0x3FFF) is also out of range.
    let msg = response_with_pointer_at(0x3FFF, answer_pos);
    assert!(parse_response(&msg).is_err());
}

#[test]
fn mutual_pointer_loop_is_rejected() {
    // A two-pointer cycle: the pointer at offset P targets offset P+2, and
    // the pointer at P+2 targets P. read_name bounces between them until
    // the jump guard fires. Built directly (not appended) so the offsets
    // are exact.
    let mut msg = Vec::new();
    msg.extend_from_slice(&0x0001u16.to_be_bytes()); // id
    msg.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA, NOERROR
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    // Question: one label "a", then QTYPE + QCLASS. Name = [1,'a',0] at
    // offsets 12..15, QTYPE 15..17, QCLASS 17..19 -> answer starts at 19.
    msg.push(1);
    msg.push(b'a');
    msg.push(0);
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS
    let p = msg.len(); // 19
    assert_eq!(p, 19);
    // Pointer at P targeting P+2 (both bytes fit in one byte since P+2 < 256).
    msg.push(0xC0);
    msg.push((p + 2) as u8);
    // Pointer at P+2 targeting P.
    msg.push(0xC0);
    msg.push(p as u8);
    let error = parse_response(&msg).expect_err("mutual pointer loop rejected");
    assert!(
        matches!(error, DnsWireError::PointerLoop),
        "expected PointerLoop, got: {error:?}"
    );
}

#[test]
fn pointer_into_truncated_target_is_rejected() {
    // Pointer targets a position whose "label length" runs off the message.
    let mut msg = valid_response();
    let answer_pos = 33;
    msg[answer_pos] = 0xC0;
    msg[answer_pos + 1] = (msg.len() - 1) as u8; // points at the last byte
    let error = parse_response(&msg).expect_err("pointer into truncated target rejected");
    // The target byte is 0x00 (root terminator) only if the last byte is 0;
    // otherwise it is a label length running off the end. Either way the
    // parser must fail closed, not panic.
    assert!(matches!(
        error,
        DnsWireError::TruncatedQuestion | DnsWireError::MalformedRecord | DnsWireError::PointerLoop
    ));
}

// ---------------------------------------------------------------------------
// Label-length boundaries and structural limits.
// ---------------------------------------------------------------------------

/// Builds a response whose question name is one label of `label_len` bytes.
fn response_with_label(label_len: u8) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&0x0001u16.to_be_bytes()); // id
    msg.extend_from_slice(&0x8180u16.to_be_bytes()); // flags
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0 (8 bytes).
    msg.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    msg.push(label_len);
    msg.extend(std::iter::repeat_n(b'a', label_len as usize));
    msg.push(0); // root terminator
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS
    msg
}

#[test]
fn label_length_boundary_63_ok_64_rejected() {
    // 63 bytes is the maximum legal label length (RFC 1035 §2.3.4).
    let ok = response_with_label(63);
    let resp = parse_response(&ok).expect("63-byte label must parse");
    assert_eq!(resp.answers.len(), 0);
    // 64 bytes overflows the 6-bit length field semantics — fail closed.
    let bad = response_with_label(64);
    let error = parse_response(&bad).expect_err("64-byte label must be rejected");
    assert!(
        matches!(error, DnsWireError::MalformedRecord),
        "expected MalformedRecord, got: {error:?}"
    );
}

#[test]
fn truncated_sections_fail_closed() {
    // Header only, QDCOUNT = 1: the question section is missing entirely.
    let mut msg = vec![0u8; 12];
    msg[4] = 0;
    msg[5] = 1;
    let error = parse_response(&msg).expect_err("header-only must fail");
    assert!(
        matches!(
            error,
            DnsWireError::TruncatedQuestion | DnsWireError::MalformedRecord
        ),
        "expected question-section error, got: {error:?}"
    );

    // Question name present but QTYPE/QCLASS missing.
    let mut msg = response_with_label(3);
    msg.truncate(msg.len() - 4);
    assert!(parse_response(&msg).is_err());

    // ANCOUNT huge with no answer data: the first record read runs off.
    let mut msg = valid_response();
    msg[6] = 0xFF;
    msg[7] = 0xFF;
    // Remove everything after the question section.
    msg.truncate(12 + 15 + 4);
    assert!(parse_response(&msg).is_err());

    // Answer RDLEN claims more bytes than the message holds.
    let mut msg = valid_response();
    let rdlen_pos = msg.len() - 6; // RDLEN sits before the 4-byte rdata
    msg[rdlen_pos] = 0x03;
    msg[rdlen_pos + 1] = 0xe8; // 1000
    let error = parse_response(&msg).expect_err("RDLEN overflow must fail");
    assert!(
        matches!(error, DnsWireError::MalformedRecord),
        "expected MalformedRecord, got: {error:?}"
    );
}

#[test]
fn root_question_name_is_rejected() {
    // A question whose owner name is the root (single 0x00) decompresses to
    // an empty string — the parser must reject it, not accept a nameless
    // question.
    let mut msg = Vec::new();
    msg.extend_from_slice(&0x0001u16.to_be_bytes());
    msg.extend_from_slice(&0x8180u16.to_be_bytes());
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0 (8 bytes).
    msg.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    msg.push(0); // root name
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    let error = parse_response(&msg).expect_err("root question name must be rejected");
    assert!(
        matches!(error, DnsWireError::MalformedRecord),
        "expected MalformedRecord, got: {error:?}"
    );
}

#[test]
fn tc_and_rcode_are_surfaced() {
    // TC=1 and RCODE=3 (NXDOMAIN) must be visible to the orchestrator.
    let mut msg = valid_response();
    msg[2] |= 0x02; // TC bit
    msg[3] = 3; // RCODE = NXDOMAIN
    let resp = parse_response(&msg).expect("parses");
    assert!(resp.truncated);
    assert_eq!(resp.rcode, 3);
}

// ---------------------------------------------------------------------------
// Encoder input limits (the encode side fails closed too).
// ---------------------------------------------------------------------------

#[test]
fn encoder_rejects_malformed_names_and_options() {
    // Empty label ("a..b") and over-long label are rejected.
    assert!(matches!(
        encode_query(1, "a..b", Qtype::A),
        Err(DnsWireError::MalformedRecord)
    ));
    assert!(matches!(
        encode_query(1, &format!("{}.com", "a".repeat(64)), Qtype::A),
        Err(DnsWireError::MalformedRecord)
    ));
    // The root name is legal (off-path root DNSKEY fetches, P3-B).
    assert!(encode_query_do(1, ".", Qtype::Dnskey).is_ok());
    // A 63-byte label is legal.
    assert!(encode_query(1, &"a".repeat(63), Qtype::A).is_ok());
    // ECS prefix length beyond 32 is rejected; 32 is legal.
    assert!(matches!(
        encode_query_ecs(1, "example.com", Qtype::A, [192, 0, 2, 0].into(), 33),
        Err(DnsWireError::MalformedRecord)
    ));
    assert!(encode_query_ecs(1, "example.com", Qtype::A, [192, 0, 2, 0].into(), 32).is_ok());
}

#[test]
fn rcode_response_encoder_limits() {
    let query = encode_query(7, "example.com", Qtype::A).expect("query encodes");
    // RCODE above the 4-bit field is rejected.
    assert!(matches!(
        encode_rcode_response(&query, 16),
        Err(DnsWireError::MalformedRecord)
    ));
    // A short message cannot be echoed.
    assert!(matches!(
        encode_rcode_response(&[0u8; 11], 0),
        Err(DnsWireError::ShortHeader(11))
    ));
    // Legal echo: QR set, RCODE placed, question preserved.
    let resp = encode_rcode_response(&query, 3).expect("rcode response");
    assert_eq!(resp[2] & 0x80, 0x80);
    assert_eq!(resp[3] & 0x0F, 3);
    assert_eq!(resp[0..2], query[0..2]); // id echoed
}

#[test]
fn query_round_trips_through_the_response_parser() {
    // parse_response tolerates a query-shaped message (no QR check — the
    // orchestrator matches the id itself): zero answers, question skipped.
    let query = encode_query(0xABCD, "example.com", Qtype::A).expect("query encodes");
    let resp = parse_response(&query).expect("query parses as empty response");
    assert_eq!(resp.id, 0xABCD);
    assert!(resp.answers.is_empty());
    // The DO query encodes a well-formed EDNS section the parser skips too.
    let do_query = encode_query_do(0x1234, "example.com", Qtype::Dnskey).expect("DO query");
    let resp = parse_response(&do_query).expect("DO query parses");
    assert_eq!(resp.id, 0x1234);
    assert!(resp.answers.is_empty());
}

// ---------------------------------------------------------------------------
// Typed record parsing (every answer-type arm) and convenience extractors
// (D-54: the AAAA/CNAME arms of the rtype match and the A-over-AAAA
// priority of first_addr were not exercised by any existing test).
// ---------------------------------------------------------------------------

/// Response skeleton with one answer of the given type appended after a
/// `www.example.com` A question (owner name via compression pointer 12).
fn response_with_answer(rtype: u16, rdlen: u16, rdata: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&0x1234u16.to_be_bytes()); // id
    msg.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA, NOERROR
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    // Question: 3www 7example 3com 0, QTYPE A, QCLASS IN.
    msg.push(3);
    msg.extend_from_slice(b"www");
    msg.push(7);
    msg.extend_from_slice(b"example");
    msg.push(3);
    msg.extend_from_slice(b"com");
    msg.push(0);
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS
    // Answer: pointer to the question name, then the typed rdata.
    msg.push(0xC0);
    msg.push(12);
    msg.extend_from_slice(&rtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
    msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
    msg.extend_from_slice(&rdlen.to_be_bytes());
    msg.extend_from_slice(rdata);
    msg
}

/// 2001:db8::1 as wire bytes.
fn aaaa_2001_db8_1() -> [u8; 16] {
    let mut v6 = [0u8; 16];
    v6[0..4].copy_from_slice(&[0x20, 0x01, 0x0D, 0xB8]);
    v6[15] = 1;
    v6
}

#[test]
fn parse_response_decodes_aaaa_and_cname_records() {
    // AAAA arm: type 28 with RDLEN 16 maps to RecordData::Aaaa + Qtype::Aaaa.
    let v6 = aaaa_2001_db8_1();
    let resp = parse_response(&response_with_answer(28, 16, &v6)).expect("AAAA response parses");
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(resp.answers[0].name, "www.example.com");
    assert_eq!(resp.answers[0].qtype, Qtype::Aaaa);
    assert_eq!(resp.answers[0].data, RecordData::Aaaa(Ipv6Addr::from(v6)));

    // CNAME arm: type 5 rdata is a label sequence (compression resolved).
    let mut cname_rdata = Vec::new();
    cname_rdata.push(3);
    cname_rdata.extend_from_slice(b"www");
    cname_rdata.push(7);
    cname_rdata.extend_from_slice(b"example");
    cname_rdata.push(3);
    cname_rdata.extend_from_slice(b"com");
    cname_rdata.push(0);
    let resp = parse_response(&response_with_answer(
        5,
        cname_rdata.len() as u16,
        &cname_rdata,
    ))
    .expect("CNAME response parses");
    assert_eq!(resp.answers[0].qtype, Qtype::Cname);
    assert_eq!(
        resp.answers[0].data,
        RecordData::Cname("www.example.com".to_owned())
    );

    // The RDLEN guard stays fail-closed for the AAAA arm: type 28 with a
    // wrong RDLEN is skipped by the catch-all arm, not misparsed.
    let resp = parse_response(&response_with_answer(28, 4, &v6[..4])).expect("parses");
    assert!(resp.answers.is_empty());
}

#[test]
fn convenience_extractors_cover_every_record_kind() {
    // A-only response: first_a yields the address, first_aaaa is None
    // (the non-A arm of first_aaaa), first_addr prefers V4.
    let a_resp = parse_response(&valid_response()).expect("A response parses");
    let expected_v4 = Ipv4Addr::new(93, 184, 216, 34);
    assert_eq!(first_a(&a_resp), Some(expected_v4));
    assert_eq!(first_aaaa(&a_resp), None);
    assert_eq!(first_addr(&a_resp), Some(IpAddr::V4(expected_v4)));

    // AAAA-only response: first_a is None (the non-A arm of first_a),
    // first_aaaa yields the address, first_addr falls back to V6.
    let v6 = aaaa_2001_db8_1();
    let v6_resp = parse_response(&response_with_answer(28, 16, &v6)).expect("AAAA response parses");
    assert_eq!(first_a(&v6_resp), None);
    assert_eq!(first_aaaa(&v6_resp), Some(Ipv6Addr::from(v6)));
    assert_eq!(first_addr(&v6_resp), Some(IpAddr::V6(Ipv6Addr::from(v6))));

    // Empty answer set: every extractor is None.
    let empty = DnsResponse {
        id: 1,
        rcode: 0,
        truncated: false,
        answers: Vec::new(),
    };
    assert_eq!(first_a(&empty), None);
    assert_eq!(first_aaaa(&empty), None);
    assert_eq!(first_addr(&empty), None);

    // Mixed response: A preferred over AAAA regardless of record order.
    let mut mixed = response_with_answer(28, 16, &v6);
    // Append a second answer (A) to the same message: ANCOUNT 1 -> 2.
    mixed[7] = 2; // low byte of the big-endian ANCOUNT field
    mixed.push(0xC0);
    mixed.push(12);
    mixed.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    mixed.extend_from_slice(&1u16.to_be_bytes()); // CLASS
    mixed.extend_from_slice(&300u32.to_be_bytes()); // TTL
    mixed.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
    mixed.extend_from_slice(&[93, 184, 216, 34]);
    let mixed_resp = parse_response(&mixed).expect("mixed response parses");
    assert_eq!(mixed_resp.answers.len(), 2);
    // AAAA comes first in the record order; first_addr must still pick V4.
    assert_eq!(first_addr(&mixed_resp), Some(IpAddr::V4(expected_v4)));
    assert_eq!(first_aaaa(&mixed_resp), Some(Ipv6Addr::from(v6)));
}

// ---------------------------------------------------------------------------
// Root-name encoding across every query variant + DO-variant label limits.
// ---------------------------------------------------------------------------

#[test]
fn encoder_accepts_root_name_in_every_query_variant() {
    // Root queries are needed for off-path root DNSKEY fetches (P3-B);
    // every encoder variant must emit the single zero-length root label
    // as the question name (encode_query_inner root arm).
    for query in [
        encode_query(1, ".", Qtype::Dnskey).expect("root query"),
        encode_query_plain(1, ".", Qtype::Dnskey).expect("root plain query"),
        encode_query_ecs(1, ".", Qtype::Dnskey, [192, 0, 2, 0].into(), 24).expect("root ECS query"),
    ] {
        // The question section starts at offset 12 with the root label.
        assert_eq!(query[12], 0, "question must start with the root label");
    }
    // The DO variant enforces the same label limits as the plain one.
    assert!(matches!(
        encode_query_do(1, "a..b", Qtype::Dnskey),
        Err(DnsWireError::MalformedRecord)
    ));
    assert!(matches!(
        encode_query_do(1, &"a".repeat(64), Qtype::Dnskey),
        Err(DnsWireError::MalformedRecord)
    ));
    // A 63-byte label stays legal for the DO variant.
    assert!(encode_query_do(1, &"a".repeat(63), Qtype::Dnskey).is_ok());
}
