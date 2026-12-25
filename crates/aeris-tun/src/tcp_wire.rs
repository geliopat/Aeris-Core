//! C.7d1 TCP wire serialization: incoming frame parsing and outgoing
//! segment framing (contract decisions 7-8).
//!
//! Provenance (clean-room, journal 25.12 facts):
//! - Option order in SYN/SYN-ACK: [MSS][WS][SACK-permitted][NOP
//!   padding to the 4-byte stride]; SACK blocks ride established
//!   segments (contract decision 7; the order is an internal decision -
//!   parsing walks by kind/length, so interop is safe).
//! - Checksum: `pseudo_header_checksum(6, src, dst, doff + payload_len)`
//!   folded with the payload, then [`TcpHeader::calculate_checksum`]
//!   over the encoded header (RFC 9293 section 8.1; the stored field is
//!   zeroed before the fold - the documented caller contract).
//! - IP wrapper parity (reference `putIPHeader`): v4 0x45 / TOS 0 / ID
//!   0 / DF set for TCP / TTL 64 / header checksum; v6 0x60 / TC 0 /
//!   flow label 0 / hop limit 64 (no header checksum exists).
//! - 4in6 replies: the SYMMETRIC v6 wrapper - both the wrapper and the
//!   embedded v4 addressing swap (documented policy; the effective
//!   flow identity stays the extracted v4 pair).
//! - Inbound TCP checksums are NOT verified (contract decision 8: the
//!   trusted local TUN posture, C.7c parity); outbound ones are ALWAYS
//!   computed.
//! - v6 frames carry the DIRECT next-header policy (no extension-header
//!   walking - the C.7c bounded path; extension traversal joins C.7d2).

use aeris_rips::checksum;
use aeris_rips::engine::{InSegment, OutSegment};
use aeris_rips::ipv4::{self as ipv4_grammar, Ipv4Header};
use aeris_rips::ipv6::{self as ipv6_grammar, Ipv6Header};
use aeris_rips::seqnum::Value;
use aeris_rips::tcp::{self as tcp_grammar, Flags, SackBlock, SynOptions, TcpHeader};

// Aeris wire profile constants (reference `putIPHeader` parity).
const PROFILE_TOS: u8 = 0;
const PROFILE_ID: u16 = 0;
const PROFILE_TTL: u8 = 64;
const PROFILE_TC: u16 = 0;
const PROFILE_FLOW_LABEL: u32 = 0;
const PROFILE_HOP_LIMIT: u8 = 64;

/// A TCP flow endpoint address (family-tagged; the directed-flow key
/// component). Distinct from the UDP full-cone key address type: TCP
/// flows are directed pairs, UDP flows are source-only (documented).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TcpAddr {
    /// IPv4 address.
    V4([u8; 4]),
    /// IPv6 address.
    V6([u8; 16]),
}

impl TcpAddr {
    /// The address bytes (pseudo-header material).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(addr) => addr,
            Self::V6(addr) => addr,
        }
    }
}

/// The wire framing family of an incoming TCP frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TcpWireFamily {
    /// Pure IPv4 frame.
    V4,
    /// Pure IPv6 frame (direct next header TCP).
    V6,
    /// IPv6 frame carrying an embedded IPv4 header (AIL); the EFFECTIVE
    /// addressing is the extracted v4 pair (documented policy).
    V4InV6,
}

/// The reply addressing derived from an incoming frame: the reversed
/// flow (source and destination swap), the swapped ports and - for 4in6
/// - the symmetrically swapped v6 wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyTarget {
    /// The framing family of the reply (matches the incoming frame).
    pub family: TcpWireFamily,
    /// Reply source address (the incoming destination).
    pub src: TcpAddr,
    /// Reply destination address (the incoming source).
    pub dst: TcpAddr,
    /// Reply source port (the incoming destination port).
    pub src_port: u16,
    /// Reply destination port (the incoming source port).
    pub dst_port: u16,
    /// The swapped v6 wrapper for 4in6 replies: `(src, dst)`; `None`
    /// for pure v4/v6 frames.
    pub v6_wrap: Option<([u8; 16], [u8; 16])>,
}

/// One parsed incoming TCP frame: the addressing, the segment fields
/// and the parsed options (contract decision 7 view).
#[derive(Clone, Debug)]
pub struct ParsedTcpFrame<'a> {
    /// The framing family.
    pub family: TcpWireFamily,
    /// Source address (EFFECTIVE: the extracted v4 pair for 4in6).
    pub src: TcpAddr,
    /// Destination address (effective).
    pub dst: TcpAddr,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// SEG.SEQ.
    pub seq: u32,
    /// SEG.ACK.
    pub ack: u32,
    /// The flag byte.
    pub flags: Flags,
    /// The raw 16-bit window field.
    pub window: u16,
    /// The parsed handshake options (SYN segments only).
    pub syn: Option<SynOptions>,
    /// The parsed SACK blocks (established segments only).
    pub sack_blocks: Vec<SackBlock>,
    /// The payload bytes (everything past the TCP header).
    pub payload: &'a [u8],
    /// The incoming v6 wrapper `(src, dst)` for 4in6 frames; `None`
    /// for pure v4/v6.
    pub v6_wrapper: Option<([u8; 16], [u8; 16])>,
}

impl ParsedTcpFrame<'_> {
    /// True for the bare SYN admission trigger: SYN set, ACK and RST
    /// clear (Xray `handleTCP` mask parity: the SYN/ACK/RST mask equals
    /// SYN alone).
    #[must_use]
    pub fn is_bare_syn(&self) -> bool {
        self.flags.contains(Flags::SYN)
            && !self.flags.contains(Flags::ACK)
            && !self.flags.contains(Flags::RST)
    }

    /// The reply addressing (reversed flow, swapped ports, symmetric
    /// 4in6 wrapper).
    #[must_use]
    pub fn reply_target(&self) -> ReplyTarget {
        ReplyTarget {
            family: self.family,
            src: self.dst,
            dst: self.src,
            src_port: self.dst_port,
            dst_port: self.src_port,
            v6_wrap: self.v6_wrapper.map(|(src, dst)| (dst, src)),
        }
    }

    /// The engine segment view of this frame (the registry feeds it to
    /// [`aeris_rips::engine::Engine::ingest`] /
    /// [`aeris_rips::engine::Engine::passive`]).
    #[must_use]
    pub fn to_in_segment(&self) -> InSegment<'_> {
        InSegment {
            seq: Value::from_raw(self.seq),
            ack: Value::from_raw(self.ack),
            flags: self.flags,
            // The raw wire value: the engine scales it when window
            // scaling is active (contract decision 2).
            window: u32::from(self.window),
            payload: self.payload,
            sack_blocks: &self.sack_blocks,
            syn: self.syn,
        }
    }
}

/// Parse one incoming frame into its TCP view. Fail-closed (D-35): any
/// grammar failure (IP parse, protocol mismatch, TCP header) yields
/// `None` - the caller drops silently (the trusted local TUN posture;
/// reference `handleTCP` length/offset guards return silently too).
///
/// The inbound TCP checksum is NOT verified (contract decision 8).
#[must_use]
pub fn parse_tcp_frame(frame: &[u8]) -> Option<ParsedTcpFrame<'_>> {
    match frame.first()? >> 4 {
        4 => {
            let header = Ipv4Header::parse(frame).ok()?;
            if header.protocol() != tcp_grammar::PROTOCOL_NUMBER {
                return None;
            }
            let tcp = TcpHeader::parse(frame.get(header.header_len()..)?).ok()?;
            Some(build_view(
                TcpWireFamily::V4,
                TcpAddr::V4(header.src_addr()),
                TcpAddr::V4(header.dst_addr()),
                None,
                tcp,
            ))
        }
        6 => {
            let header = Ipv6Header::parse(frame).ok()?;
            match header.next_header() {
                // Direct next-header policy: TCP itself.
                n if n == tcp_grammar::PROTOCOL_NUMBER => {
                    let tcp =
                        TcpHeader::parse(frame.get(ipv6_grammar::FIXED_HEADER_SIZE..)?).ok()?;
                    Some(build_view(
                        TcpWireFamily::V6,
                        TcpAddr::V6(header.src_addr()),
                        TcpAddr::V6(header.dst_addr()),
                        None,
                        tcp,
                    ))
                }
                // IPv4 encapsulation (AIL): the embedded v4 header
                // carries the effective addressing.
                4 => {
                    let embedded =
                        Ipv4Header::parse(frame.get(ipv6_grammar::FIXED_HEADER_SIZE..)?).ok()?;
                    if embedded.protocol() != tcp_grammar::PROTOCOL_NUMBER {
                        return None;
                    }
                    let tcp_offset = ipv6_grammar::FIXED_HEADER_SIZE + embedded.header_len();
                    let tcp = TcpHeader::parse(frame.get(tcp_offset..)?).ok()?;
                    Some(build_view(
                        TcpWireFamily::V4InV6,
                        TcpAddr::V4(embedded.src_addr()),
                        TcpAddr::V4(embedded.dst_addr()),
                        Some((header.src_addr(), header.dst_addr())),
                        tcp,
                    ))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Assemble the parsed view from the validated header pieces: the
/// option parse splits by the SYN bit (handshake options vs SACK
/// blocks - a handshake segment carries no SACK blocks).
fn build_view<'a>(
    family: TcpWireFamily,
    src: TcpAddr,
    dst: TcpAddr,
    v6_wrapper: Option<([u8; 16], [u8; 16])>,
    tcp: TcpHeader<'a>,
) -> ParsedTcpFrame<'a> {
    let flags = tcp.flags();
    let is_syn = flags.contains(Flags::SYN);
    let syn = if is_syn {
        Some(tcp_grammar::parse_syn_options(
            tcp.options(),
            flags.contains(Flags::ACK),
        ))
    } else {
        None
    };
    let sack_blocks = if is_syn {
        Vec::new()
    } else {
        tcp.parsed_options().sack_blocks
    };
    ParsedTcpFrame {
        family,
        src,
        dst,
        src_port: tcp.source_port(),
        dst_port: tcp.destination_port(),
        seq: tcp.sequence_number(),
        ack: tcp.ack_number(),
        flags,
        window: tcp.window_size(),
        syn,
        sack_blocks,
        payload: tcp.payload(),
        v6_wrapper,
    }
}

/// Encode one engine segment into a reply frame (contract decision 7).
///
/// Fail-closed: any encode rejection (window beyond the 16-bit wire
/// field, transport length beyond the IP fields, wrapper/addressing
/// mismatch) yields `None` - the caller counts the drop.
#[must_use]
pub fn encode_reply_frame(seg: &OutSegment, target: &ReplyTarget) -> Option<Vec<u8>> {
    let window = u16::try_from(seg.window).ok()?;
    // The options area: handshake options for SYN segments, SACK
    // blocks for established ones (contract decision 7 order).
    let (opts_len, doff) = match seg.syn {
        Some(opts) => {
            let mut len = 0usize;
            if opts.mss != 0 {
                len += tcp_grammar::OPTION_MSS_LEN;
            }
            if opts.ws.is_some() {
                len += tcp_grammar::OPTION_WS_LEN;
            }
            if opts.sack_permitted {
                len += tcp_grammar::OPTION_SACK_PERMITTED_LEN;
            }
            let padded = len.div_ceil(4) * 4;
            (len, tcp_grammar::MIN_HEADER_SIZE + padded)
        }
        None => {
            let blocks = seg.sack_blocks.len().min(tcp_grammar::MAX_SACK_BLOCKS);
            let len = if blocks == 0 { 0 } else { 2 + blocks * 8 };
            let padded = len.div_ceil(4) * 4;
            (len, tcp_grammar::MIN_HEADER_SIZE + padded)
        }
    };
    let payload_len = seg.payload.len();
    let transport_len = doff + payload_len;
    if transport_len > usize::from(u16::MAX) {
        return None;
    }
    let mut tcp = vec![0u8; transport_len];
    let fields = tcp_grammar::Fields {
        src_port: target.src_port,
        dst_port: target.dst_port,
        seq_num: seg.seq.raw(),
        ack_num: seg.ack.raw(),
        data_offset: doff,
        flags: seg.flags,
        window_size: window,
        // Zeroed for the checksum fold (the documented caller
        // contract); filled below.
        checksum: 0,
        urgent_pointer: 0,
    };
    tcp_grammar::encode(&fields, &mut tcp).ok()?;
    // Fill the options area.
    match seg.syn {
        Some(opts) => {
            let mut off = tcp_grammar::MIN_HEADER_SIZE;
            if opts.mss != 0 {
                off += tcp_grammar::encode_mss_option(opts.mss, &mut tcp[off..]);
            }
            if let Some(ws) = opts.ws {
                off += tcp_grammar::encode_ws_option(ws, &mut tcp[off..]);
            }
            if opts.sack_permitted {
                // The last option: the stride padding below consumes
                // the precomputed opts_len, so no accumulation here.
                tcp_grammar::encode_sack_permitted_option(&mut tcp[off..]);
            }
            // NOP padding to the 4-byte stride (data-offset granularity).
            tcp_grammar::add_option_padding(&mut tcp[tcp_grammar::MIN_HEADER_SIZE..doff], opts_len)
                .ok()?;
        }
        None => {
            if !seg.sack_blocks.is_empty() {
                let written = tcp_grammar::encode_sack_blocks(
                    &seg.sack_blocks[..seg.sack_blocks.len().min(tcp_grammar::MAX_SACK_BLOCKS)],
                    &mut tcp[tcp_grammar::MIN_HEADER_SIZE..doff],
                );
                tcp_grammar::add_option_padding(
                    &mut tcp[tcp_grammar::MIN_HEADER_SIZE..doff],
                    written,
                )
                .ok()?;
            }
        }
    }
    // The payload rides past the header.
    tcp[doff..].copy_from_slice(&seg.payload);
    // The transport checksum (contract decision 8: ALWAYS computed).
    let pseudo = checksum::pseudo_header_checksum(
        tcp_grammar::PROTOCOL_NUMBER,
        target.src.as_bytes(),
        target.dst.as_bytes(),
        transport_len as u16,
    );
    let partial = checksum::sum_with(&seg.payload, pseudo);
    let header = TcpHeader::parse(&tcp[..doff]).ok()?;
    let xsum = header.calculate_checksum(partial);
    tcp[16..18].copy_from_slice(&xsum.to_be_bytes());
    // The IP wrapper.
    wrap_tcp(&tcp, target)
}

/// Encode the reference `refuse()` RST answer (contract decision 5,
/// Xray `refuse` parity): the reversed addressing, no options, window
/// zero.
///
/// - The incoming segment carries ACK: SEQ = SEG.ACK, flags = RST.
/// - Otherwise: SEQ = 0, ACK = SEG.SEQ + payload length (+1 when SYN
///   or FIN occupies sequence space), flags = RST | ACK.
///
/// Sequence arithmetic wraps (uint32 parity). Fail-closed: `None` on
/// encode rejection.
#[must_use]
pub fn encode_refusal(frame: &ParsedTcpFrame<'_>) -> Option<Vec<u8>> {
    let target = frame.reply_target();
    let has_ack = frame.flags.contains(Flags::ACK);
    // Xray `refuse` parity: the ACK-carrying answer puts SEG.ACK in
    // the SEQ field (RST only); the non-ACK answer puts the covered
    // edge in the ACK field (SEQ stays zero, RST|ACK).
    let seq_num: u32;
    let ack_num: u32;
    let mut flags = Flags::RST;
    if has_ack {
        seq_num = frame.ack;
        ack_num = 0;
    } else {
        seq_num = 0;
        // The acknowledgement covers the incoming segment (SYN/FIN
        // consume one sequence number each).
        let mut ack = frame.seq.wrapping_add(frame.payload.len() as u32);
        if frame.flags.contains(Flags::SYN) || frame.flags.contains(Flags::FIN) {
            ack = ack.wrapping_add(1);
        }
        ack_num = ack;
        flags |= Flags::ACK;
    }
    let fields = tcp_grammar::Fields {
        src_port: target.src_port,
        dst_port: target.dst_port,
        seq_num,
        ack_num,
        data_offset: tcp_grammar::MIN_HEADER_SIZE,
        flags,
        window_size: 0,
        checksum: 0,
        urgent_pointer: 0,
    };
    let mut tcp = vec![0u8; tcp_grammar::MIN_HEADER_SIZE];
    tcp_grammar::encode(&fields, &mut tcp).ok()?;
    // No payload: the partial checksum is the pseudo-header alone.
    let pseudo = checksum::pseudo_header_checksum(
        tcp_grammar::PROTOCOL_NUMBER,
        target.src.as_bytes(),
        target.dst.as_bytes(),
        tcp_grammar::MIN_HEADER_SIZE as u16,
    );
    let header = TcpHeader::parse(&tcp).ok()?;
    let xsum = header.calculate_checksum(pseudo);
    tcp[16..18].copy_from_slice(&xsum.to_be_bytes());
    wrap_tcp(&tcp, &target)
}

/// Wrap finished TCP bytes into the IP frame (reference `putIPHeader`
/// parity; contract decision 7). The 4in6 arm builds the embedded v4
/// frame first, then the symmetric v6 wrapper (next header 4).
fn wrap_tcp(tcp: &[u8], target: &ReplyTarget) -> Option<Vec<u8>> {
    match target.family {
        TcpWireFamily::V4 => {
            let TcpAddr::V4(src) = target.src else {
                return None;
            };
            let TcpAddr::V4(dst) = target.dst else {
                return None;
            };
            let fields = ipv4_grammar::EncodeFields {
                tos: PROFILE_TOS,
                identification: PROFILE_ID,
                // DF for TCP (reference putIPHeader parity).
                df: true,
                ttl: PROFILE_TTL,
                protocol: tcp_grammar::PROTOCOL_NUMBER,
                src,
                dst,
            };
            let mut frame = vec![0u8; ipv4_grammar::MIN_HEADER_SIZE + tcp.len()];
            ipv4_grammar::encode(&fields, tcp.len(), &mut frame).ok()?;
            frame[ipv4_grammar::MIN_HEADER_SIZE..].copy_from_slice(tcp);
            Some(frame)
        }
        TcpWireFamily::V6 => {
            let TcpAddr::V6(src) = target.src else {
                return None;
            };
            let TcpAddr::V6(dst) = target.dst else {
                return None;
            };
            let fields = ipv6_grammar::EncodeFields {
                traffic_class: PROFILE_TC,
                flow_label: PROFILE_FLOW_LABEL,
                next_header: tcp_grammar::PROTOCOL_NUMBER,
                hop_limit: PROFILE_HOP_LIMIT,
                src,
                dst,
            };
            let mut frame = vec![0u8; ipv6_grammar::FIXED_HEADER_SIZE + tcp.len()];
            ipv6_grammar::encode(&fields, tcp.len(), &mut frame).ok()?;
            frame[ipv6_grammar::FIXED_HEADER_SIZE..].copy_from_slice(tcp);
            Some(frame)
        }
        TcpWireFamily::V4InV6 => {
            let TcpAddr::V4(src) = target.src else {
                return None;
            };
            let TcpAddr::V4(dst) = target.dst else {
                return None;
            };
            let (wrap_src, wrap_dst) = target.v6_wrap?;
            // The embedded v4 frame (DF for TCP, same profile).
            let v4_fields = ipv4_grammar::EncodeFields {
                tos: PROFILE_TOS,
                identification: PROFILE_ID,
                df: true,
                ttl: PROFILE_TTL,
                protocol: tcp_grammar::PROTOCOL_NUMBER,
                src,
                dst,
            };
            let mut embedded = vec![0u8; ipv4_grammar::MIN_HEADER_SIZE + tcp.len()];
            ipv4_grammar::encode(&v4_fields, tcp.len(), &mut embedded).ok()?;
            embedded[ipv4_grammar::MIN_HEADER_SIZE..].copy_from_slice(tcp);
            // The symmetric v6 wrapper (next header 4).
            let v6_fields = ipv6_grammar::EncodeFields {
                traffic_class: PROFILE_TC,
                flow_label: PROFILE_FLOW_LABEL,
                next_header: 4,
                hop_limit: PROFILE_HOP_LIMIT,
                src: wrap_src,
                dst: wrap_dst,
            };
            let mut frame = vec![0u8; ipv6_grammar::FIXED_HEADER_SIZE + embedded.len()];
            ipv6_grammar::encode(&v6_fields, embedded.len(), &mut frame).ok()?;
            frame[ipv6_grammar::FIXED_HEADER_SIZE..].copy_from_slice(&embedded);
            Some(frame)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_rips::tcp::{MAX_SACK_BLOCKS, MIN_SEND_MSS};

    // ===== Frame builders (test-local grammars) =====

    /// A v4 frame carrying `payload` (the test builds the TCP bytes).
    fn v4_frame(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00];
        frame.extend_from_slice(&[0, 0]); // total_len placeholder
        frame.extend_from_slice(&[0, 1]); // id
        frame.extend_from_slice(&[0, 0]); // flags/fragment
        frame.push(64); // TTL
        frame.push(tcp_grammar::PROTOCOL_NUMBER);
        frame.extend_from_slice(&[0, 0]); // checksum placeholder
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(payload);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = checksum::compute(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// A v6 frame carrying `payload`.
    fn v6_frame(next_header: u8, src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x60, 0, 0, 0];
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.push(next_header);
        frame.push(64); // hop limit
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(payload);
        frame
    }

    /// A raw TCP segment: fixed header (data offset 20) + options +
    /// payload. The checksum stays zero (the inbound posture does not
    /// verify it).
    // The eight arguments mirror the wire grammar's independent
    // fields one-to-one (the dnssec.rs test-helper precedent); a
    // struct would obscure the frame shape the tests assert on.
    #[allow(clippy::too_many_arguments)]
    fn tcp_segment(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let doff = 20 + options.len();
        let mut seg = vec![0u8; doff + payload.len()];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = u8::try_from((doff / 4) << 4).unwrap();
        seg[13] = flags;
        seg[14..16].copy_from_slice(&window.to_be_bytes());
        seg[20..doff].copy_from_slice(options);
        seg[doff..].copy_from_slice(payload);
        seg
    }

    /// An MSS option wire block.
    fn mss_option(mss: u32) -> Vec<u8> {
        let mut buf = [0u8; 4];
        let n = tcp_grammar::encode_mss_option(mss, &mut buf);
        assert_eq!(n, 4);
        buf.to_vec()
    }

    /// The RFC 1071 verification property over an encoded reply frame:
    /// the stored TCP checksum folds to 0xffff with the pseudo-header.
    fn reply_checksum_ok(frame: &[u8], src: &[u8], dst: &[u8]) -> bool {
        // Locate the TCP segment: skip the IP header (and the embedded
        // v4 header for 4in6).
        let tcp_offset = match frame[0] >> 4 {
            4 => usize::from(frame[0] & 0x0f) * 4,
            6 => {
                if frame[6] == 4 {
                    // The embedded v4 IHL sits at the wrapper end
                    // (byte 40), not in the v6 fixed header.
                    40 + usize::from(frame[40] & 0x0f) * 4
                } else {
                    40
                }
            }
            _ => return false,
        };
        let Ok(header) = TcpHeader::parse(&frame[tcp_offset..]) else {
            return false;
        };
        let payload = header.payload();
        // The verification oracle takes the RAW folded payload sum
        // (the udp.rs precedent pins the convention): the stored field
        // is the complement of the whole fold, so the check folds the
        // header back to 0xffff.
        let payload_xsum = checksum::sum(payload);
        header.is_checksum_valid(src, dst, payload_xsum, payload.len() as u16)
    }

    // ===== parse_tcp_frame =====

    #[test]
    fn parse_v4_syn_frame() {
        let opts = mss_option(1460);
        let seg = tcp_segment(4000, 80, 1000, 0, 0x02, 64240, &opts, b"");
        let frame = v4_frame([198, 51, 100, 1], [203, 0, 113, 2], &seg);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        assert_eq!(parsed.family, TcpWireFamily::V4);
        assert_eq!(parsed.src, TcpAddr::V4([198, 51, 100, 1]));
        assert_eq!(parsed.dst, TcpAddr::V4([203, 0, 113, 2]));
        assert_eq!(parsed.src_port, 4000);
        assert_eq!(parsed.dst_port, 80);
        assert_eq!(parsed.seq, 1000);
        assert_eq!(parsed.ack, 0);
        assert!(parsed.flags.contains(Flags::SYN));
        assert!(!parsed.flags.contains(Flags::ACK));
        assert!(parsed.is_bare_syn());
        let syn = parsed.syn.expect("SYN options");
        assert_eq!(syn.mss, 1460);
        assert_eq!(syn.ws, None);
        assert!(parsed.sack_blocks.is_empty());
        assert!(parsed.payload.is_empty());
        assert_eq!(parsed.v6_wrapper, None);
    }

    #[test]
    fn parse_v6_data_frame_with_sack() {
        // One SACK block: kind 5, length 10.
        let mut opts = vec![5u8, 10];
        opts.extend_from_slice(&500u32.to_be_bytes());
        opts.extend_from_slice(&900u32.to_be_bytes());
        // NOP padding to the stride (doff must stay a multiple of 4).
        opts.push(1);
        opts.push(1);
        let seg = tcp_segment(5000, 443, 7000, 8000, 0x10, 100, &opts, b"payload");
        let src = [0x20, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let frame = v6_frame(tcp_grammar::PROTOCOL_NUMBER, src, dst, &seg);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        assert_eq!(parsed.family, TcpWireFamily::V6);
        assert_eq!(parsed.src, TcpAddr::V6(src));
        assert_eq!(parsed.dst, TcpAddr::V6(dst));
        assert!(!parsed.is_bare_syn());
        assert_eq!(parsed.syn, None);
        assert_eq!(parsed.sack_blocks.len(), 1);
        assert_eq!(parsed.sack_blocks[0].start.raw(), 500);
        assert_eq!(parsed.sack_blocks[0].end.raw(), 900);
        assert_eq!(parsed.payload, b"payload");
    }

    #[test]
    fn parse_4in6_frame_extracts_v4_identity() {
        let seg = tcp_segment(6000, 22, 100, 0, 0x02, 4096, &mss_option(1400), b"");
        let embedded = v4_frame([10, 0, 0, 5], [10, 0, 0, 6], &seg);
        let v6_src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut v6_dst = [0u8; 16];
        v6_dst[10] = 0xff;
        v6_dst[11] = 0xff;
        v6_dst[12..16].copy_from_slice(&[10, 0, 0, 6]);
        let frame = v6_frame(4, v6_src, v6_dst, &embedded);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        assert_eq!(parsed.family, TcpWireFamily::V4InV6);
        // The EFFECTIVE addressing is the extracted v4 pair.
        assert_eq!(parsed.src, TcpAddr::V4([10, 0, 0, 5]));
        assert_eq!(parsed.dst, TcpAddr::V4([10, 0, 0, 6]));
        assert_eq!(parsed.v6_wrapper, Some((v6_src, v6_dst)));
        // The reply target swaps BOTH layers.
        let target = parsed.reply_target();
        assert_eq!(target.src, TcpAddr::V4([10, 0, 0, 6]));
        assert_eq!(target.dst, TcpAddr::V4([10, 0, 0, 5]));
        assert_eq!(target.v6_wrap, Some((v6_dst, v6_src)));
    }

    #[test]
    fn parse_rejects_malformed_frames() {
        // Too short for any IP header.
        assert!(parse_tcp_frame(&[0x45, 0, 0]).is_none());
        // v4 with a non-TCP protocol byte (UDP): the frame is not TCP.
        let mut udp_frame = v4_frame([1, 1, 1, 1], [2, 2, 2, 2], &[0u8; 8]);
        udp_frame[9] = 17;
        let xsum = checksum::compute(&udp_frame[..20]);
        udp_frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        assert!(parse_tcp_frame(&udp_frame).is_none());
        // An unknown IP version nibble: the outer match refuses.
        assert!(parse_tcp_frame(&[0x50; 40]).is_none());
        // v4 with a truncated TCP header (doff beyond the buffer).
        let mut broken = v4_frame([1, 1, 1, 1], [2, 2, 2, 2], &[]);
        broken.push(0xf0); // doff nibble 15 -> 60 bytes, absent.
        broken[2] = 0;
        broken[3] = 21;
        let xsum = checksum::compute(&broken[..20]);
        broken[10..12].copy_from_slice(&xsum.to_be_bytes());
        assert!(parse_tcp_frame(&broken).is_none());
        // v6 with an unknown next header.
        let v6 = v6_frame(58, [0; 16], [1; 16], b"x");
        assert!(parse_tcp_frame(&v6).is_none());
        // 4in6 whose embedded v4 carries a non-TCP protocol byte:
        // the effective protocol check refuses.
        let mut mapped_dst = [0u8; 16];
        mapped_dst[10] = 0xff;
        mapped_dst[11] = 0xff;
        mapped_dst[12..16].copy_from_slice(&[203, 0, 113, 2]);
        let mut embedded = vec![0x45, 0x00, 0, 20, 0, 1, 0, 0, 64, 17, 0, 0];
        embedded.extend_from_slice(&[10, 0, 0, 6]);
        embedded.extend_from_slice(&[10, 0, 0, 5]);
        let frame = v6_frame(4, [0; 16], mapped_dst, &embedded);
        assert!(parse_tcp_frame(&frame).is_none());
    }

    // ===== encode_reply_frame round trips =====

    #[test]
    fn syn_ack_round_trip_with_options() {
        let seg = OutSegment {
            seq: Value::from_raw(5000),
            ack: Value::from_raw(1001),
            flags: Flags::SYN | Flags::ACK,
            window: 64240, // raw handshake window (contract decision 2)
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: Some(SynOptions {
                mss: 1460,
                ws: Some(7),
                sack_permitted: true,
                ..Default::default()
            }),
        };
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4([203, 0, 113, 2]),
            dst: TcpAddr::V4([198, 51, 100, 1]),
            src_port: 80,
            dst_port: 4000,
            v6_wrap: None,
        };
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        // Option order: [MSS(4)][WS(3)][SACK-perm(2)] = 9 -> padded 12.
        assert_eq!(frame.len(), 20 + 32);
        let parsed = parse_tcp_frame(&frame).expect("re-parses");
        assert_eq!(parsed.seq, 5000);
        assert_eq!(parsed.ack, 1001);
        assert!(parsed.flags.contains(Flags::SYN));
        assert!(parsed.flags.contains(Flags::ACK));
        assert_eq!(parsed.window, 64240);
        assert_eq!(parsed.src_port, 80);
        assert_eq!(parsed.dst_port, 4000);
        let syn = parsed.syn.expect("SYN options");
        assert_eq!(syn.mss, 1460);
        assert_eq!(syn.ws, Some(7));
        assert!(syn.sack_permitted);
        // The checksum verifies over the REPLY addressing.
        assert!(reply_checksum_ok(
            &frame,
            target.src.as_bytes(),
            target.dst.as_bytes()
        ));
        // v4 wrapper profile: DF set, TTL 64, ID 0, TOS 0.
        assert_eq!(frame[0], 0x45);
        // DF is bit 14 of the flags/fragment word: 0x40 of byte 6.
        assert_eq!(frame[6] & 0x40, 0x40);
        assert_eq!(frame[8], 64);
        assert_eq!(&frame[4..6], &[0, 0]);
        assert_eq!(frame[9], tcp_grammar::PROTOCOL_NUMBER);
    }

    #[test]
    fn data_segment_round_trip_with_sack_blocks() {
        let blocks = vec![
            SackBlock {
                start: Value::from_raw(100),
                end: Value::from_raw(200),
            },
            SackBlock {
                start: Value::from_raw(300),
                end: Value::from_raw(400),
            },
        ];
        let seg = OutSegment {
            seq: Value::from_raw(9000),
            ack: Value::from_raw(9500),
            flags: Flags::ACK,
            window: 32, // scaled wire value
            payload: b"hello".to_vec(),
            sack_blocks: blocks.clone(),
            syn: None,
        };
        let target = ReplyTarget {
            family: TcpWireFamily::V6,
            src: TcpAddr::V6([0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            dst: TcpAddr::V6([0x20, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            src_port: 443,
            dst_port: 5000,
            v6_wrap: None,
        };
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        // SACK option: 2 + 2*8 = 18 -> padded 20; doff 40.
        assert_eq!(frame.len(), 40 + 40 + 5);
        let parsed = parse_tcp_frame(&frame).expect("re-parses");
        assert_eq!(parsed.seq, 9000);
        assert_eq!(parsed.ack, 9500);
        assert_eq!(parsed.window, 32);
        assert_eq!(parsed.payload, b"hello");
        assert_eq!(parsed.sack_blocks.len(), 2);
        assert_eq!(parsed.sack_blocks[0].start.raw(), 100);
        assert_eq!(parsed.sack_blocks[1].end.raw(), 400);
        // v6 profile: hop limit 64, TC/flow zero.
        assert_eq!(frame[0] >> 4, 6);
        assert_eq!(&frame[0..4], &[0x60, 0, 0, 0]);
        assert_eq!(frame[6], tcp_grammar::PROTOCOL_NUMBER);
        assert_eq!(frame[7], 64);
        assert!(reply_checksum_ok(
            &frame,
            target.src.as_bytes(),
            target.dst.as_bytes()
        ));
    }

    #[test]
    fn data_segment_round_trip_plain_ack() {
        let seg = OutSegment {
            seq: Value::from_raw(1),
            ack: Value::from_raw(2),
            flags: Flags::ACK,
            window: 8192,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4([9, 9, 9, 9]),
            dst: TcpAddr::V4([8, 8, 8, 8]),
            src_port: 1,
            dst_port: 2,
            v6_wrap: None,
        };
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        assert_eq!(frame.len(), 20 + 20); // no options.
        let parsed = parse_tcp_frame(&frame).expect("re-parses");
        assert_eq!(parsed.flags, Flags::ACK);
        assert!(parsed.sack_blocks.is_empty());
        assert!(reply_checksum_ok(
            &frame,
            target.src.as_bytes(),
            target.dst.as_bytes()
        ));
    }

    #[test]
    fn reply_4in6_is_symmetric_wrapper() {
        let seg = OutSegment {
            seq: Value::from_raw(7),
            ack: Value::from_raw(8),
            flags: Flags::ACK | Flags::PSH,
            window: 100,
            payload: b"ail".to_vec(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        let target = ReplyTarget {
            family: TcpWireFamily::V4InV6,
            src: TcpAddr::V4([10, 0, 0, 6]),
            dst: TcpAddr::V4([10, 0, 0, 5]),
            src_port: 22,
            dst_port: 6000,
            v6_wrap: Some(([2; 16], [3; 16])),
        };
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        // v6 wrapper: next header 4, payload = embedded v4 frame
        // (20 v4 header + 20 TCP + 3 payload = 43).
        assert_eq!(frame[0] >> 4, 6);
        assert_eq!(frame[6], 4);
        assert_eq!(frame[7], 64);
        assert_eq!(&frame[4..6], &43u16.to_be_bytes());
        // The embedded v4 header carries the SWAPPED v4 pair.
        assert_eq!(&frame[40 + 12..40 + 16], &[10, 0, 0, 6]);
        assert_eq!(&frame[40 + 16..40 + 20], &[10, 0, 0, 5]);
        // DF set for the embedded TCP (bit 14 of the v4 word).
        assert_eq!(frame[40 + 6] & 0x40, 0x40);
        // The pseudo-header uses the EFFECTIVE v4 addressing.
        assert!(reply_checksum_ok(&frame, &[10, 0, 0, 6], &[10, 0, 0, 5]));
    }

    #[test]
    fn encode_rejects_window_beyond_wire_field() {
        let seg = OutSegment {
            seq: Value::from_raw(1),
            ack: Value::from_raw(2),
            flags: Flags::ACK,
            window: 70000, // beyond the 16-bit field.
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4([1, 1, 1, 1]),
            dst: TcpAddr::V4([2, 2, 2, 2]),
            src_port: 1,
            dst_port: 2,
            v6_wrap: None,
        };
        assert_eq!(encode_reply_frame(&seg, &target), None);
    }

    #[test]
    fn encode_rejects_family_addressing_mismatch() {
        // V4 family but v6 addresses: fail closed.
        let seg = OutSegment {
            seq: Value::from_raw(1),
            ack: Value::from_raw(2),
            flags: Flags::ACK,
            window: 10,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V6([0; 16]),
            dst: TcpAddr::V6([0; 16]),
            src_port: 1,
            dst_port: 2,
            v6_wrap: None,
        };
        assert_eq!(encode_reply_frame(&seg, &target), None);
        // 4in6 without the wrapper: fail closed.
        let target = ReplyTarget {
            family: TcpWireFamily::V4InV6,
            src: TcpAddr::V4([1, 1, 1, 1]),
            dst: TcpAddr::V4([2, 2, 2, 2]),
            src_port: 1,
            dst_port: 2,
            v6_wrap: None,
        };
        assert_eq!(encode_reply_frame(&seg, &target), None);
    }

    // ===== encode_refusal =====

    #[test]
    fn refusal_with_ack_echoes_seg_ack_rst_only() {
        // Xray refuse parity: ACK set -> SEQ = SEG.ACK, flags = RST.
        let seg = tcp_segment(4000, 80, 1000, 555, 0x10, 0, &[], b"data");
        let frame = v4_frame([198, 51, 100, 1], [203, 0, 113, 2], &seg);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let reply = encode_refusal(&parsed).expect("encodes");
        // 20 IP + 20 TCP.
        assert_eq!(reply.len(), 40);
        // The reply addressing is reversed.
        assert_eq!(&reply[12..16], &[203, 0, 113, 2]);
        assert_eq!(&reply[16..20], &[198, 51, 100, 1]);
        // TCP: ports swapped, SEQ = 555, flags = RST only.
        assert_eq!(&reply[20..22], &80u16.to_be_bytes());
        assert_eq!(&reply[22..24], &4000u16.to_be_bytes());
        assert_eq!(&reply[24..28], &555u32.to_be_bytes());
        assert_eq!(reply[33], 0x04); // RST.
        assert_eq!(reply[32] >> 4, 5); // doff 20.
        // Window zero.
        assert_eq!(&reply[34..36], &[0, 0]);
        // Checksum over the reversed effective addressing.
        assert!(reply_checksum_ok(
            &reply,
            &[203, 0, 113, 2],
            &[198, 51, 100, 1]
        ));
    }

    #[test]
    fn refusal_without_ack_covers_segment_plus_flags() {
        // A bare SYN: ACK = SEQ + 0 payload + 1 (SYN occupies space).
        let seg = tcp_segment(4000, 80, 1000, 0, 0x02, 0, &[], b"");
        let frame = v4_frame([198, 51, 100, 1], [203, 0, 113, 2], &seg);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let reply = encode_refusal(&parsed).expect("encodes");
        assert_eq!(&reply[24..28], &0u32.to_be_bytes()); // SEQ = 0.
        assert_eq!(&reply[28..32], &1001u32.to_be_bytes()); // ACK = 1000 + 1.
        assert_eq!(reply[33], 0x04 | 0x10); // RST | ACK.
        assert!(reply_checksum_ok(
            &reply,
            &[203, 0, 113, 2],
            &[198, 51, 100, 1]
        ));

        // A data segment without ACK (PSH only): ACK = SEQ + payload.
        let seg = tcp_segment(4000, 80, 2000, 0, 0x08, 0, &[], b"abcd");
        let frame = v4_frame([198, 51, 100, 1], [203, 0, 113, 2], &seg);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let reply = encode_refusal(&parsed).expect("encodes");
        assert_eq!(&reply[28..32], &2004u32.to_be_bytes()); // 2000 + 4.
        assert_eq!(reply[33], 0x04 | 0x10);
    }

    #[test]
    fn refusal_fin_occupies_sequence_space() {
        // FIN without ACK: +1 for the FIN.
        let seg = tcp_segment(4000, 80, 3000, 0, 0x01, 0, &[], b"");
        let frame = v4_frame([198, 51, 100, 1], [203, 0, 113, 2], &seg);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let reply = encode_refusal(&parsed).expect("encodes");
        assert_eq!(&reply[28..32], &3001u32.to_be_bytes());
    }

    #[test]
    fn refusal_4in6_symmetric_wrapper() {
        let seg = tcp_segment(6000, 22, 100, 200, 0x10, 0, &[], b"x");
        let embedded = v4_frame([10, 0, 0, 5], [10, 0, 0, 6], &seg);
        let v6_src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut v6_dst = [0u8; 16];
        v6_dst[10] = 0xff;
        v6_dst[11] = 0xff;
        v6_dst[12..16].copy_from_slice(&[10, 0, 0, 6]);
        let frame = v6_frame(4, v6_src, v6_dst, &embedded);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let reply = encode_refusal(&parsed).expect("encodes");
        // v6 wrapper swapped.
        assert_eq!(&reply[8..24], &v6_dst);
        assert_eq!(&reply[24..40], &v6_src);
        // Embedded v4 swapped.
        assert_eq!(&reply[40 + 12..40 + 16], &[10, 0, 0, 6]);
        assert_eq!(&reply[40 + 16..40 + 20], &[10, 0, 0, 5]);
        // DF set for the embedded TCP (bit 14 of the v4 word).
        assert_eq!(reply[40 + 6] & 0x40, 0x40);
        assert!(reply_checksum_ok(&reply, &[10, 0, 0, 6], &[10, 0, 0, 5]));
    }

    #[test]
    fn sack_block_ceiling_is_four() {
        // More blocks than the wire ceiling: the encoder caps at 4.
        let blocks: Vec<SackBlock> = (0..6)
            .map(|i| SackBlock {
                start: Value::from_raw(i * 100),
                end: Value::from_raw(i * 100 + 50),
            })
            .collect();
        let seg = OutSegment {
            seq: Value::from_raw(1),
            ack: Value::from_raw(2),
            flags: Flags::ACK,
            window: 10,
            payload: Vec::new(),
            sack_blocks: blocks,
            syn: None,
        };
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4([1, 1, 1, 1]),
            dst: TcpAddr::V4([2, 2, 2, 2]),
            src_port: 1,
            dst_port: 2,
            v6_wrap: None,
        };
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        let parsed = parse_tcp_frame(&frame).expect("re-parses");
        assert_eq!(parsed.sack_blocks.len(), MAX_SACK_BLOCKS);
    }

    #[test]
    fn min_send_mss_profile_floor_sanity() {
        // The wire profile floor constant matches the engine domain.
        assert_eq!(MIN_SEND_MSS, 48);
    }

    // ===== encode_reply_frame: option domains and refusals =====

    /// The v4 reply target shared by the encoder-domain tests.
    fn v4_target() -> ReplyTarget {
        ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4([203, 0, 113, 2]),
            dst: TcpAddr::V4([198, 51, 100, 1]),
            src_port: 80,
            dst_port: 4000,
            v6_wrap: None,
        }
    }

    /// A minimal established ACK segment (no options, no payload).
    fn plain_ack_segment() -> OutSegment {
        OutSegment {
            seq: Value::from_raw(100),
            ack: Value::from_raw(200),
            flags: Flags::ACK,
            window: 1024,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        }
    }

    #[test]
    fn encode_reply_frame_syn_option_variants() {
        let target = v4_target();
        let syn_seg = |syn: SynOptions| OutSegment {
            seq: Value::from_raw(1000),
            ack: Value::from_raw(2000),
            flags: Flags::SYN | Flags::ACK,
            window: 64240,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: Some(syn),
        };
        // The TCP data-offset byte sits at frame[20 + 12] (v4 wrapper).
        let doff_nibble = |frame: &[u8]| frame[32] >> 4;

        // (a) No options at all: the bare 20-byte header (doff 5).
        let seg = syn_seg(SynOptions {
            mss: 0,
            ws: None,
            sack_permitted: false,
            ..SynOptions::default()
        });
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        assert_eq!(doff_nibble(&frame), 5);
        assert!(reply_checksum_ok(
            &frame,
            target.src.as_bytes(),
            target.dst.as_bytes()
        ));

        // (b) MSS only: the 4-byte option, no padding needed (doff 6).
        let seg = syn_seg(SynOptions {
            mss: 1460,
            ws: None,
            sack_permitted: false,
            ..SynOptions::default()
        });
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        assert_eq!(doff_nibble(&frame), 6);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let opts = parsed.syn.expect("SYN segment keeps the syn view");
        assert_eq!(opts.mss, 1460);
        assert_eq!(opts.ws, None);
        assert!(!opts.sack_permitted);

        // (c) WS only: the 3-byte option pads to the stride (doff 6).
        let seg = syn_seg(SynOptions {
            mss: 0,
            ws: Some(7),
            sack_permitted: false,
            ..SynOptions::default()
        });
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        assert_eq!(doff_nibble(&frame), 6);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let opts = parsed.syn.expect("SYN segment keeps the syn view");
        assert_eq!(opts.ws, Some(7));
        assert!(!opts.sack_permitted);

        // (d) SACK-permitted only: the 2-byte option pads to the
        // stride (doff 6).
        let seg = syn_seg(SynOptions {
            mss: 0,
            ws: None,
            sack_permitted: true,
            ..SynOptions::default()
        });
        let frame = encode_reply_frame(&seg, &target).expect("encodes");
        assert_eq!(doff_nibble(&frame), 6);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let opts = parsed.syn.expect("SYN segment keeps the syn view");
        assert!(opts.sack_permitted);
    }

    #[test]
    fn encode_reply_frame_rejects_unencodable_segments() {
        let target = v4_target();
        // (a) The window beyond the 16-bit wire field: refused.
        let seg = OutSegment {
            window: 70000,
            ..plain_ack_segment()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
        // (b) The transport length beyond the 16-bit grammar bound:
        // refused (20-byte header + 65520 payload bytes).
        let seg = OutSegment {
            payload: vec![0u8; 65520],
            ..plain_ack_segment()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
    }

    #[test]
    fn wrap_rejects_address_family_mismatches() {
        let seg = plain_ack_segment();
        // (a1) V4 family target with a v6 source.
        let target = ReplyTarget {
            src: TcpAddr::V6([0; 16]),
            ..v4_target()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
        // (a2) V4 family target with a v6 destination.
        let target = ReplyTarget {
            dst: TcpAddr::V6([1; 16]),
            ..v4_target()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
        // (b1) V6 family target with a v4 source.
        let target = ReplyTarget {
            family: TcpWireFamily::V6,
            src: TcpAddr::V4([1, 1, 1, 1]),
            dst: TcpAddr::V6([0; 16]),
            ..v4_target()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
        // (b2) V6 family target with a v4 destination.
        let target = ReplyTarget {
            family: TcpWireFamily::V6,
            src: TcpAddr::V6([0; 16]),
            dst: TcpAddr::V4([1, 1, 1, 1]),
            ..v4_target()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
        // (c1) 4in6 target with v6 effective addresses.
        let target = ReplyTarget {
            family: TcpWireFamily::V4InV6,
            src: TcpAddr::V6([0; 16]),
            dst: TcpAddr::V6([1; 16]),
            v6_wrap: Some(([0; 16], [1; 16])),
            ..v4_target()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
        // (c2) 4in6 target with v4 source but v6 destination.
        let target = ReplyTarget {
            family: TcpWireFamily::V4InV6,
            src: TcpAddr::V4([10, 0, 0, 6]),
            dst: TcpAddr::V6([1; 16]),
            v6_wrap: Some(([0; 16], [1; 16])),
            ..v4_target()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
        // (c3) 4in6 target without the symmetric wrapper: refused.
        let target = ReplyTarget {
            family: TcpWireFamily::V4InV6,
            v6_wrap: None,
            ..v4_target()
        };
        assert!(encode_reply_frame(&seg, &target).is_none());
    }

    #[test]
    fn checksum_oracle_defensive_refusals() {
        // Unknown IP version: the oracle refuses.
        assert!(!reply_checksum_ok(&[0x50; 40], &[0; 4], &[0; 4]));
        // A payload too short for the TCP grammar: the oracle refuses.
        let short = v4_frame([1, 1, 1, 1], [2, 2, 2, 2], b"x");
        assert!(!reply_checksum_ok(&short, &[1, 1, 1, 1], &[2, 2, 2, 2]));
    }
}
