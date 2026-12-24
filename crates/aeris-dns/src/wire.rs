//! DNS wire format (RFC 1035 subset sufficient for stage 7): query
//! encode + response parse with name-compression pointers, typed errors,
//! fail-closed on any structural defect.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// DNS query type (subset needed for stage 7 resolution, fake-ip tests
/// and off-path DNSSEC fetching (P3-B): DS/DNSKEY queries carry the DO
/// bit and are issued by the resolver wiring, never parsed into
/// [`Record`] — answer parsing stays at the resolution subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Qtype {
    /// A record (IPv4).
    A = 1,
    /// CNAME.
    Cname = 5,
    /// AAAA record (IPv6).
    Aaaa = 28,
    /// DS record (delegation signer) — off-path DNSSEC fetching only.
    Ds = 43,
    /// DNSKEY record — off-path DNSSEC fetching only.
    Dnskey = 48,
}

impl Qtype {
    /// Map a wire type number to [`Qtype`]; `None` for type numbers
    /// outside the modeled subset (callers fail closed).
    pub fn from_u16(rtype: u16) -> Option<Qtype> {
        match rtype {
            1 => Some(Qtype::A),
            5 => Some(Qtype::Cname),
            28 => Some(Qtype::Aaaa),
            43 => Some(Qtype::Ds),
            48 => Some(Qtype::Dnskey),
            _ => None,
        }
    }
}

/// One parsed answer record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa(Ipv6Addr),
    /// Canonical name (compression pointers already resolved).
    Cname(String),
}

/// One answer-section record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Owner name (decompressed).
    pub name: String,
    /// Record type.
    pub qtype: Qtype,
    /// TTL in seconds.
    pub ttl: u32,
    /// Payload.
    pub data: RecordData,
}

/// Parsed DNS response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResponse {
    /// Transaction id (echoed from the query).
    pub id: u16,
    /// RCODE (0 = NOERROR).
    pub rcode: u8,
    /// TC bit (RFC 1035 §4.1.1): the response was truncated and the
    /// client MUST retry over TCP (mihomo `dns/client.go` parity: the
    /// UDP schema retries on TC=1).
    pub truncated: bool,
    /// Answer-section records.
    pub answers: Vec<Record>,
}

/// Wire-level defects (fail-closed: never guess a broken message).
#[derive(Debug, Error)]
pub enum DnsWireError {
    /// Message shorter than the fixed header.
    #[error("dns: short header ({0} bytes)")]
    ShortHeader(usize),
    /// Question section truncated.
    #[error("dns: truncated question section")]
    TruncatedQuestion,
    /// Answer RR failed to parse (type/class/rdlen/name).
    #[error("dns: malformed answer record")]
    MalformedRecord,
    /// Name-compression pointer loop (fail-closed guard, RFC 1035 §6.1).
    #[error("dns: name pointer loop")]
    PointerLoop,
    /// Unsupported query type requested at encode time.
    #[error("dns: unsupported qtype for encode")]
    UnsupportedQtype,
}

/// Encode a query requesting DNSSEC records: EDNS0 OPT with the DO bit
/// set (RFC 6891 §6.1.3, flags bit 15), advertised UDP payload size
/// 1232 bytes (RFC 6891 recommendation). No ECS option.
pub fn encode_query_do(id: u16, name: &str, qtype: Qtype) -> Result<Vec<u8>, DnsWireError> {
    let mut out = Vec::with_capacity(12 + name.len() + 4 + 11);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    // Root name: a single zero-length label (RFC 1035 §3.1) — needed for
    // off-path DNSKEY fetches of the root zone (P3-B). Any other name is
    // encoded label-wise; empty labels are rejected.
    if name == "." {
        out.push(0);
    } else {
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsWireError::MalformedRecord);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }
    out.extend_from_slice(&(qtype as u16).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    out[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
    // OPT pseudo-record: root name, type 41, CLASS = payload size 1232,
    // RDLEN = 0, TTL carries the DO flag in its low 16 bits: 0x00008000
    // (RFC 6891 FLAGS field; empirically confirmed against dns.google and
    // 1.1.1.1 on 23.12 — the 0x00800000 placement yields empty answers).
    out.push(0); // root name
    out.extend_from_slice(&41u16.to_be_bytes()); // OPT type
    out.extend_from_slice(&1232u16.to_be_bytes()); // CLASS = payload size
    out.extend_from_slice(&0x0000_8000u32.to_be_bytes()); // TTL = DO flag
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
    Ok(out)
}

/// Encode a DNS query message (RFC 1035, one question, no EDNS).
pub fn encode_query(id: u16, name: &str, qtype: Qtype) -> Result<Vec<u8>, DnsWireError> {
    encode_query_inner(id, name, qtype, None)
}

/// Plain-DNS query parity with the reference stack: miekg/dns
/// `D.Client{UDPSize: 4096}` (mihomo `dns/client.go`) advertises an
/// EDNS0 OPT record with a 4096-byte UDP payload so large answers
/// (DNSSEC, TXT bundles) fit in one datagram instead of forcing the
/// TC=1 → TCP retry path. No DO bit, no options.
pub fn encode_query_plain(id: u16, name: &str, qtype: Qtype) -> Result<Vec<u8>, DnsWireError> {
    let mut out = encode_query_inner(id, name, qtype, None)?;
    out[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
    // OPT pseudo-record: root name, type 41, CLASS = requested UDP
    // payload size, TTL = 0 (no flags), RDLEN = 0.
    out.push(0); // root name
    out.extend_from_slice(&41u16.to_be_bytes()); // OPT type
    out.extend_from_slice(&4096u16.to_be_bytes()); // CLASS = payload size
    out.extend_from_slice(&0u32.to_be_bytes()); // TTL (no EDNS flags)
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
    Ok(out)
}

/// Synthesize the response for an `rcode://` endpoint (mihomo
/// `dns/rcode.go` parity): echo the query message with QR set and the
/// requested RCODE in the flags low nibble; question and any additional
/// section (e.g. the EDNS0 OPT of a plain query) pass through
/// unchanged, answer/authority counts stay as sent. Pure function —
/// no network involved.
pub fn encode_rcode_response(query: &[u8], rcode: u8) -> Result<Vec<u8>, DnsWireError> {
    if query.len() < 12 {
        return Err(DnsWireError::ShortHeader(query.len()));
    }
    if rcode > 0x0F {
        return Err(DnsWireError::MalformedRecord);
    }
    let mut out = query.to_vec();
    out[2] |= 0x80; // QR = response
    out[3] = rcode; // AA/TC clear, RCODE = requested
    Ok(out)
}

/// Encode a query with an EDNS Client Subnet option (RFC 7871 §6,
/// ECS option code 8, family 1 / IPv4). `prefix_len` is the truncated
/// address length advertised to the server (0..=32). Mihomo/Clash use
/// ECS for CDN-aware routing; servers ignore it gracefully.
pub fn encode_query_ecs(
    id: u16,
    name: &str,
    qtype: Qtype,
    addr: std::net::Ipv4Addr,
    prefix_len: u8,
) -> Result<Vec<u8>, DnsWireError> {
    if prefix_len > 32 {
        return Err(DnsWireError::MalformedRecord);
    }
    encode_query_inner(id, name, qtype, Some((addr, prefix_len)))
}

fn encode_query_inner(
    id: u16,
    name: &str,
    qtype: Qtype,
    ecs: Option<(std::net::Ipv4Addr, u8)>,
) -> Result<Vec<u8>, DnsWireError> {
    let mut out = Vec::with_capacity(12 + name.len() + 4);
    out.extend_from_slice(&id.to_be_bytes());
    // Standard query, recursion desired, no error.
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]); // counts below patched after question
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    // Name labels; the root name is a single zero-length label
    // (RFC 1035 §3.1), needed for root-zone DNSKEY fetches (P3-B).
    if name == "." {
        out.push(0);
    } else {
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsWireError::MalformedRecord);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0); // root label
    }
    out.extend_from_slice(&(qtype as u16).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    if let Some((addr, prefix_len)) = ecs {
        // OPT pseudo-record (RFC 6891): root name, type 41,
        // CLASS = requested prefix length, TTL = 0, RDLEN = option len.
        let mut opt = Vec::with_capacity(12);
        opt.extend_from_slice(&8u16.to_be_bytes()); // option code ECS
        opt.extend_from_slice(&8u16.to_be_bytes()); // option length (below)
        opt.extend_from_slice(&1u16.to_be_bytes()); // family 1 (IPv4)
        opt.push(prefix_len); // source prefix length
        opt.push(0); // scope prefix length
        opt.extend_from_slice(&addr.octets());
        out.push(0); // root name
        out.extend_from_slice(&41u16.to_be_bytes()); // OPT type
        out.extend_from_slice(&(prefix_len as u16).to_be_bytes()); // CLASS = subnet size
        out.extend_from_slice(&0u32.to_be_bytes()); // TTL
        out.extend_from_slice(&(opt.len() as u16).to_be_bytes());
        out.extend_from_slice(&opt);
        out[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
    }
    Ok(out)
}

/// Read a domain name starting at `pos`, following compression pointers.
/// Returns the decompressed name and the position after the name as it
/// appears in the message (i.e. past the first label sequence, pointers
/// consumed mid-stream are allowed by the format).
pub(crate) fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize), DnsWireError> {
    let mut out = String::new();
    let mut jumps = 0usize;
    let mut end_pos = pos;
    let mut first = true;
    loop {
        if pos >= msg.len() {
            return Err(DnsWireError::TruncatedQuestion);
        }
        let len = msg[pos] as usize;
        if len == 0 {
            pos += 1;
            if first {
                end_pos = pos;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: next 6 bits + next byte = offset.
            if pos + 1 >= msg.len() {
                return Err(DnsWireError::TruncatedQuestion);
            }
            let offset = ((len & 0x3F) << 8) | msg[pos + 1] as usize;
            if offset >= msg.len() {
                return Err(DnsWireError::MalformedRecord);
            }
            jumps += 1;
            if jumps > 32 {
                return Err(DnsWireError::PointerLoop);
            }
            if first {
                // End position is right after the 2-byte pointer pair,
                // NOT after the followed offset (RFC 1035 §6.1.2).
                end_pos = pos + 2;
            }
            pos = offset;
            continue;
        }
        if len > 63 {
            return Err(DnsWireError::MalformedRecord);
        }
        if pos + 1 + len > msg.len() {
            return Err(DnsWireError::TruncatedQuestion);
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(&msg[pos + 1..pos + 1 + len]));
        pos += 1 + len;
        first = false;
    }
    if out.is_empty() {
        return Err(DnsWireError::MalformedRecord);
    }
    Ok((out, end_pos.max(pos)))
}

/// Parse a DNS response message (header + question + answers).
pub fn parse_response(msg: &[u8]) -> Result<DnsResponse, DnsWireError> {
    if msg.len() < 12 {
        return Err(DnsWireError::ShortHeader(msg.len()));
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let rcode = msg[3] & 0x0F;
    // TC bit lives in the flags low byte (msg[2]), bit 0x02 (RFC 1035
    // §4.1.1). Surfed so the orchestrator can retry truncated UDP
    // answers over TCP (mihomo client.go parity).
    let truncated = msg[2] & 0x02 != 0;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);

    // Skip the question section.
    let mut pos = 12;
    let (_, next) = read_name(msg, pos)?;
    pos = next + 4; // QTYPE + QCLASS
    if pos > msg.len() {
        return Err(DnsWireError::TruncatedQuestion);
    }

    let mut answers = Vec::with_capacity(ancount as usize);
    for _ in 0..ancount {
        let (name, p) = read_name(msg, pos)?;
        pos = p;
        if pos + 10 > msg.len() {
            return Err(DnsWireError::MalformedRecord);
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let ttl = u32::from_be_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            return Err(DnsWireError::MalformedRecord);
        }
        let data = match rtype {
            1 if rdlen == 4 => RecordData::A(Ipv4Addr::new(
                msg[pos],
                msg[pos + 1],
                msg[pos + 2],
                msg[pos + 3],
            )),
            28 if rdlen == 16 => {
                let bytes: [u8; 16] = msg[pos..pos + 16]
                    .try_into()
                    .expect("rdlen == 16 checked above");
                RecordData::Aaaa(Ipv6Addr::from(bytes))
            }
            5 => {
                let (cname, _) = read_name(msg, pos)?;
                RecordData::Cname(cname)
            }
            _ => {
                // Unknown type: keep the record only if harmless? No —
                // fail-closed per D-36 would reject the whole message;
                // instead we skip it but surface nothing (answers with
                // other types are not used by stage 7 resolution).
                pos += rdlen;
                continue;
            }
        };
        answers.push(Record {
            name,
            qtype: match rtype {
                1 => Qtype::A,
                5 => Qtype::Cname,
                _ => Qtype::Aaaa,
            },
            ttl,
            data,
        });
        pos += rdlen;
    }

    Ok(DnsResponse {
        id,
        rcode,
        truncated,
        answers,
    })
}

/// Convenience: first A record as an IPv4 address.
pub fn first_a(resp: &DnsResponse) -> Option<Ipv4Addr> {
    resp.answers.iter().find_map(|r| match &r.data {
        RecordData::A(ip) => Some(*ip),
        _ => None,
    })
}

/// Convenience: first AAAA record.
pub fn first_aaaa(resp: &DnsResponse) -> Option<Ipv6Addr> {
    resp.answers.iter().find_map(|r| match &r.data {
        RecordData::Aaaa(ip) => Some(*ip),
        _ => None,
    })
}

/// Convenience: resolve to an `IpAddr` (A preferred).
pub fn first_addr(resp: &DnsResponse) -> Option<IpAddr> {
    first_a(resp)
        .map(IpAddr::V4)
        .or_else(|| first_aaaa(resp).map(IpAddr::V6))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qtype_from_u16_maps_modeled_subset() {
        // P3-B: DS/DNSKEY exist for off-path fetching; anything else
        // outside the modeled subset fails closed (None).
        assert_eq!(Qtype::from_u16(1), Some(Qtype::A));
        assert_eq!(Qtype::from_u16(5), Some(Qtype::Cname));
        assert_eq!(Qtype::from_u16(28), Some(Qtype::Aaaa));
        assert_eq!(Qtype::from_u16(43), Some(Qtype::Ds));
        assert_eq!(Qtype::from_u16(48), Some(Qtype::Dnskey));
        assert_eq!(Qtype::from_u16(2), None);
        assert_eq!(Qtype::from_u16(255), None);
        // Wire values are stable (RFC 1035 / RFC 4034 / RFC 2538).
        assert_eq!(Qtype::Ds as u16, 43);
        assert_eq!(Qtype::Dnskey as u16, 48);
    }

    #[test]
    fn ecs_query_carries_opt_record() {
        let q = encode_query_ecs(
            0x1234,
            "www.example.com",
            Qtype::A,
            std::net::Ipv4Addr::new(203, 0, 113, 7),
            24,
        )
        .expect("encode");
        // ARCOUNT = 1.
        assert_eq!(u16::from_be_bytes([q[10], q[11]]), 1);
        // OPT type 41 present in additional section; ECS option code 8.
        assert!(q.windows(2).any(|w| w == [0x00, 0x29]));
        assert!(q.windows(2).any(|w| w == [0x00, 0x08]));
        // Source address bytes carried untruncated (24-bit prefix advertised).
        assert!(q.windows(4).any(|w| w == [203, 0, 113, 7]));
        // Plain query must NOT carry an OPT record.
        let plain = encode_query(0x1234, "www.example.com", Qtype::A).expect("plain");
        assert_eq!(u16::from_be_bytes([plain[10], plain[11]]), 0);
    }

    #[test]
    fn ecs_prefix_over_32_fail_closed() {
        assert!(
            encode_query_ecs(1, "x.example", Qtype::A, std::net::Ipv4Addr::LOCALHOST, 33).is_err()
        );
    }

    #[test]
    fn query_encode_shape() {
        let msg = encode_query(0x1234, "www.youtube.com", Qtype::A).expect("encode");
        assert!(msg.len() >= 17);
        assert_eq!(&msg[0..2], &[0x12, 0x34]); // id
        assert_eq!(u16::from_be_bytes([msg[4], msg[5]]), 1); // QDCOUNT
        // Question name labels present.
        let text = String::from_utf8_lossy(&msg);
        assert!(text.contains("www") && text.contains("youtube"));
        // QTYPE=A at the end.
        assert_eq!(&msg[msg.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
    }

    /// Hand-built response: header + question + one A record with a
    /// compression pointer for the owner name.
    fn build_response() -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&[0xAB, 0xCD]); // id
        m.extend_from_slice(&[0x81, 0x80]); // flags: QR, RA
        m.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        m.extend_from_slice(&[0x00, 0x01]); // ANCOUNT=1
        m.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // Question: www.youtube.com A IN (uncompressed).
        m.push(3);
        m.extend_from_slice(b"www");
        m.push(7);
        m.extend_from_slice(b"youtube");
        m.push(3);
        m.extend_from_slice(b"com");
        m.push(0);
        m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // Answer: pointer to question name (0xC00C), type A, class IN,
        // ttl 300, rdlen 4, 93.184.216.34.
        m.extend_from_slice(&[0xC0, 0x0C]);
        m.extend_from_slice(&[0x00, 0x01]); // TYPE = A
        m.extend_from_slice(&[0x00, 0x01]); // CLASS = IN
        m.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // ttl 300
        m.extend_from_slice(&[0x00, 0x04]); // rdlen
        m.extend_from_slice(&[93, 184, 216, 34]);
        m
    }

    #[test]
    fn response_parse_with_pointer() {
        let resp = parse_response(&build_response()).expect("parse");
        assert_eq!(resp.id, 0xABCD);
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers.len(), 1);
        let r = &resp.answers[0];
        assert_eq!(r.name, "www.youtube.com");
        assert_eq!(r.ttl, 300);
        assert_eq!(r.data, RecordData::A(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(first_a(&resp), Some(Ipv4Addr::new(93, 184, 216, 34)));
    }

    #[test]
    fn short_header_rejected() {
        assert!(matches!(
            parse_response(&[0x00; 8]),
            Err(DnsWireError::ShortHeader(_))
        ));
    }

    #[test]
    fn truncated_answer_rejected() {
        let mut m = build_response();
        m.truncate(m.len() - 2); // rdlen claims 4 but payload cut
        assert!(parse_response(&m).is_err());
    }

    #[test]
    fn pointer_loop_guard() {
        // Self-referencing pointer: 0xC0 pointing at itself.
        let mut m = Vec::new();
        m.extend_from_slice(&[0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0]);
        m.push(0xC0);
        m.push(0x0C);
        m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert!(parse_response(&m).is_err());
    }

    #[test]
    fn roundtrip_query_decode_question() {
        // A response echoing the question must parse the name back.
        let q = encode_query(0x4242, "ipleak.net", Qtype::Aaaa).expect("encode");
        let mut resp = q.clone();
        resp[2] |= 0x80; // QR flag
        resp[6..8].copy_from_slice(&[0, 0]); // no answers
        let parsed = parse_response(&resp).expect("parse question echo");
        assert_eq!(parsed.id, 0x4242);
        assert!(parsed.answers.is_empty());
    }

    #[test]
    fn plain_query_carries_edns0_4096() {
        // Parity with miekg UDPSize 4096 (mihomo dns/client.go).
        let q = encode_query_plain(0x9999, "www.example.com", Qtype::A).expect("encode");
        assert_eq!(u16::from_be_bytes([q[10], q[11]]), 1); // ARCOUNT = 1
        // OPT pseudo-record tail (11 bytes): root, type 41, class 4096,
        // ttl 0, rdlen 0.
        let tail = &q[q.len() - 11..];
        assert_eq!(tail[0], 0); // root name
        assert_eq!(u16::from_be_bytes([tail[1], tail[2]]), 41); // OPT type
        assert_eq!(u16::from_be_bytes([tail[3], tail[4]]), 4096); // payload size
        assert_eq!(u32::from_be_bytes([tail[5], tail[6], tail[7], tail[8]]), 0); // no flags
        assert_eq!(u16::from_be_bytes([tail[9], tail[10]]), 0); // RDLEN
        // Question section untouched vs encode_query (ARCOUNT differs
        // by design: the plain query carries the OPT record; plain ends
        // exactly at the question end, so the slice bounds align).
        let plain = encode_query(0x9999, "www.example.com", Qtype::A).expect("plain");
        assert_eq!(&q[..10], &plain[..10]);
        assert_eq!(&q[12..plain.len()], &plain[12..]);
    }

    #[test]
    fn tc_bit_surfaced_on_parse() {
        let mut m = build_response();
        m[2] |= 0x02; // TC = 1
        let resp = parse_response(&m).expect("parse");
        assert!(resp.truncated);
        // Baseline fixture has TC clear.
        assert!(!parse_response(&build_response()).expect("parse").truncated);
    }

    #[test]
    fn rcode_response_synthesis_all_values() {
        // mihomo dns/rcode.go parity: six supported values.
        let cases: [(&str, u8); 6] = [
            ("success", 0),
            ("format_error", 1),
            ("server_failure", 2),
            ("name_error", 3),
            ("not_implemented", 4),
            ("refused", 5),
        ];
        let q = encode_query_plain(0x7777, "www.example.com", Qtype::A).expect("encode");
        for (_, code) in cases {
            let synth = encode_rcode_response(&q, code).expect("synth");
            let parsed = parse_response(&synth).expect("parse synth");
            assert_eq!(parsed.rcode, code);
            assert!(parsed.answers.is_empty());
            assert_eq!(parsed.id, 0x7777);
            // QR set, question echoed (name survives round-trip).
            assert!(synth[2] & 0x80 != 0);
        }
    }

    #[test]
    fn rcode_response_fail_closed() {
        let q = encode_query(0x1111, "x.example", Qtype::A).expect("encode");
        // Short input rejected.
        assert!(matches!(
            encode_rcode_response(&[0u8; 8], 0),
            Err(DnsWireError::ShortHeader(_))
        ));
        // RCODE above the 4-bit field rejected.
        assert!(encode_rcode_response(&q, 16).is_err());
    }
}
