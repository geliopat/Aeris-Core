//! C.7d2 ICMP handlers (Xray `handleICMP`/`undelivered` parity,
//! stack.go 563-633, clean-room).
//!
//! # Echo
//!
//! An echo request (v4 type 8 code 0 / v6 type 128 code 0) is answered
//! as its destination would: the request with the type swapped (8→0 /
//! 128→129), the code zeroed, the checksum recomputed (v4 - the clean
//! whole-message fold, the field participating as zero; v6 - the
//! pseudo-header over the REPLY addresses plus the message), the
//! identification/sequence/payload preserved. The reply header follows
//! the reference `putIPHeader`: v4 0x45 / TOS 0 / DF CLEAR (the 0x40
//! flag is TCP-only) / TTL 64 / the drawn identification; v6 0x60 / TC
//! 0 / hop 64. A reply larger than the device MTU leaves through
//! [`crate::frag_write::fragment_frames`] (the assembled request may
//! exceed the MTU - the reference `write` fragments it too).
//!
//! The reference stack checks the destination against its address list
//! only for a connection-less stack; the Aeris terminator ACCEPTS
//! (d1 admission parity), so every dispatched echo is answered (journal
//! FACT 3). The inbound checksum is NOT verified (the trusted local
//! TUN posture - the C.7c forwarder discipline stands).
//!
//! # PMTUD reports
//!
//! v4 type 3 code 4 (fragmentation needed) quotes the path MTU from
//! message bytes 6..8, floored at [`IPV4_SMALLEST_MTU`]; v6 type 2
//! (packet too big) quotes it from the 32-bit type-specific slot,
//! floored at [`IPV6_SMALLEST_MTU`]; v4 type 3 (other codes) and v6
//! type 1 carry no MTU - the report means "no way at all". The embedded
//! datagram starts after the 8-byte ICMP header (reference `m[8:]`) and
//! is parsed by its OWN version nibble: v4 with the IHL clamp
//! (`b[min(IHL*4, len)..]`), v6 with the fixed 40-byte cut and NO
//! extension walk (parity). A quoted TCP segment of at least 8 bytes
//! yields the reverse key - the incoming frame key (the embedded header
//! is the stack's outgoing segment: its destination IS the incoming
//! source) - and the embedded sequence number;
//! [`crate::tcp_session::TcpSessionRegistry::apply_pmtud`] delivers
//! them to the session. An unknown flow is silence (the reference
//! `c == nil` parity).
//!
//! # Documented divergences
//!
//! - Identification: the reference keeps a per-path counter group
//!   (64 counters, random seed, group by the destination tail bytes);
//!   Aeris injects ONE sequence per producer (the collision posture
//!   stays probabilistic in both; D-54 keeps the tests deterministic).
//!   The v4 field rides every reply (the reference fills it before the
//!   MTU check); a v6 reply draws only when fragmenting - an atomic v6
//!   reply carries no identification on the wire, so drawing would
//!   waste entropy.
//! - Embedded family misses: an embedded v4-MAPPED v6 header keys V6
//!   addresses that never match the extracted-v4 admission keys (the
//!   C.7c admission policy); an embedded 4in6 header fails the
//!   protocol guard (its next-header field is 4, not TCP). Both drop
//!   silently - the behavior class equals the Xray lookup miss.

use aeris_rips::checksum;
use aeris_rips::icmp4::Icmp4Header;
use aeris_rips::icmp6::Icmpv6Header;
use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::ipv6::Ipv6Header;
use aeris_rips::seqnum::Value;

use crate::frag_write::{FragmentFamily, fragment_frames};
use crate::tcp_session::{IssSource, PmtudOutcome, TcpSessionKey, TcpSessionRegistry};
use crate::tcp_wire::TcpAddr;

/// The smallest MTU believed for IPv4 (reference `ipv4SmallestMTU`:
/// what every IPv4 host takes).
const IPV4_SMALLEST_MTU: u32 = 576;
/// The smallest MTU believed for IPv6 (reference `ipv6SmallestMTU`:
/// the smallest link IPv6 runs on).
const IPV6_SMALLEST_MTU: u32 = 1280;
/// The IPv4 fixed header length.
const V4_HEADER_LEN: usize = 20;
/// The IPv6 fixed header length.
const V6_HEADER_LEN: usize = 40;
/// The ICMP message minimum (the reference `len(m) < 8` guard).
const ICMP_MIN_SIZE: usize = 8;
/// RFC 792 type values (v4).
const V4_TYPE_DST_UNREACHABLE: u8 = 3;
const V4_CODE_FRAG_NEEDED: u8 = 4;
const V4_TYPE_ECHO: u8 = 8;
const V4_REPLY_ECHO: u8 = 0;
/// RFC 4443 type values (v6).
const V6_TYPE_DST_UNREACHABLE: u8 = 1;
const V6_TYPE_PACKET_TOO_BIG: u8 = 2;
const V6_TYPE_ECHO_REQUEST: u8 = 128;
const V6_REPLY_ECHO: u8 = 129;
/// IANA protocol numbers (wire dispatch).
const PROTO_ICMP_V4: u8 = 1;
const PROTO_ICMP_V6: u8 = 58;
const PROTO_TCP: u8 = 6;
/// The reply header profile values (reference `putIPHeader`).
const REPLY_TTL: u8 = 64;
const REPLY_HOP_LIMIT: u8 = 64;

/// The outcome of one handled ICMP frame (the terminator counts the
/// reply/drop diagnostics from it; the silent outcomes need no
/// counting - parity silence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpOutcome {
    /// An echo request was answered (reply frames produced).
    EchoReply,
    /// A fragmentation-needed report reached a known session
    /// (`apply_pmtud` shrank it).
    PmtudShrunk,
    /// An unreachable report reached a known opening session
    /// (`apply_pmtud` aborted it).
    PmtudUnreachable,
    /// An error report quoted an unknown flow, or carried no
    /// actionable TCP quote: silence (the reference guards).
    PmtudUnknownFlow,
    /// The message was not actionable (type/code mismatch, short
    /// message, unsupported wire family): silence.
    Ignored,
    /// An echo reply owed the identification source a draw and the
    /// source failed: the reply dropped (fail-closed, AGENTS §2).
    ReplyDroppedIss,
    /// An echo reply could not be fragmented (the MTU leaves no
    /// fragment room): the reply dropped.
    ReplyDroppedFragment,
}

/// The ICMP handler (contract item 3, C.7d2): echo answers + PMTUD
/// reports feeding the TCP session registry.
pub struct IcmpHandler {
    mtu: u32,
    // The Send bound (C.7d4): the runtime loop executes the session
    // layer on a dedicated thread — the injected sources cross the
    // thread boundary.
    ids: Box<dyn IssSource + Send>,
}

impl std::fmt::Debug for IcmpHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The injected source is an opaque handle: the trait does not
        // require Debug (the TcpSessionRegistry precedent).
        f.debug_struct("IcmpHandler")
            .field("mtu", &self.mtu)
            .finish()
    }
}

impl IcmpHandler {
    /// Build over the device MTU and the injected identification
    /// source (the reference draws from its per-path counter group;
    /// Aeris injects one sequence - documented divergence). The Send
    /// bound rides the C.7d4 threaded-runtime amendment.
    pub fn new(mtu: u32, ids: impl IssSource + Send + 'static) -> Self {
        Self {
            mtu,
            ids: Box::new(ids),
        }
    }

    /// Handle one dispatched ICMP frame (raw frame bytes). The wire
    /// family comes from the version nibble; every grammar failure
    /// drops silently (the trusted local TUN posture - the forwarder
    /// validated the frame upstream, the handler stays fail-closed).
    pub fn handle(
        &mut self,
        frame: &[u8],
        registry: &mut TcpSessionRegistry,
        replies: &mut Vec<Vec<u8>>,
        now_ns: u64,
    ) -> IcmpOutcome {
        match frame.first().map(|byte| byte >> 4) {
            Some(4) => self.handle_v4(frame, registry, replies, now_ns),
            Some(6) => self.handle_v6(frame, registry, replies, now_ns),
            _ => IcmpOutcome::Ignored,
        }
    }

    fn handle_v4(
        &mut self,
        frame: &[u8],
        registry: &mut TcpSessionRegistry,
        replies: &mut Vec<Vec<u8>>,
        now_ns: u64,
    ) -> IcmpOutcome {
        let Ok(header) = Ipv4Header::parse(frame) else {
            return IcmpOutcome::Ignored;
        };
        if header.protocol() != PROTO_ICMP_V4 {
            return IcmpOutcome::Ignored;
        }
        let msg = frame.get(header.header_len()..).unwrap_or(&[]);
        let Ok(icmp) = Icmp4Header::parse(msg) else {
            return IcmpOutcome::Ignored;
        };
        match (icmp.msg_type(), icmp.code()) {
            (V4_TYPE_DST_UNREACHABLE, V4_CODE_FRAG_NEEDED) => {
                // The Next-Hop MTU field rides the message bytes 6..8
                // (the reference reads BigEndian.Uint16(m[6:])); the
                // belief floor is the smallest MTU every v4 host takes.
                let mtu = u32::from(icmp.mtu()).max(IPV4_SMALLEST_MTU);
                self.apply_error(msg, mtu, registry, replies, now_ns)
            }
            (V4_TYPE_DST_UNREACHABLE, _) => {
                // Any other destination-unreachable code: no way at
                // all (the reference undelivered(m[8:], 0) arm).
                self.apply_error(msg, 0, registry, replies, now_ns)
            }
            (V4_TYPE_ECHO, 0) => {
                self.answer_echo_v4(msg, header.dst_addr(), header.src_addr(), replies)
            }
            _ => IcmpOutcome::Ignored,
        }
    }

    fn handle_v6(
        &mut self,
        frame: &[u8],
        registry: &mut TcpSessionRegistry,
        replies: &mut Vec<Vec<u8>>,
        now_ns: u64,
    ) -> IcmpOutcome {
        let Ok(header) = Ipv6Header::parse(frame) else {
            return IcmpOutcome::Ignored;
        };
        if header.next_header() != PROTO_ICMP_V6 {
            return IcmpOutcome::Ignored;
        }
        let msg = frame.get(V6_HEADER_LEN..).unwrap_or(&[]);
        let Ok(icmp) = Icmpv6Header::parse(msg) else {
            return IcmpOutcome::Ignored;
        };
        match (icmp.msg_type(), icmp.code()) {
            (V6_TYPE_PACKET_TOO_BIG, _) => {
                // The MTU rides the 32-bit type-specific slot (message
                // bytes 4..8, reference m[4:]); the belief floor is the
                // smallest link IPv6 runs on.
                let mtu = icmp.mtu().max(IPV6_SMALLEST_MTU);
                self.apply_error(msg, mtu, registry, replies, now_ns)
            }
            (V6_TYPE_DST_UNREACHABLE, _) => self.apply_error(msg, 0, registry, replies, now_ns),
            (V6_TYPE_ECHO_REQUEST, 0) => {
                self.answer_echo_v6(msg, header.dst_addr(), header.src_addr(), replies)
            }
            _ => IcmpOutcome::Ignored,
        }
    }

    /// Deliver one error report to the quoted session (the reference
    /// `undelivered` 604-633): extract the embedded datagram, reverse
    /// the key, apply the hint.
    fn apply_error(
        &mut self,
        msg: &[u8],
        mtu_hint: u32,
        registry: &mut TcpSessionRegistry,
        replies: &mut Vec<Vec<u8>>,
        now_ns: u64,
    ) -> IcmpOutcome {
        // The embedded datagram starts after the 8-byte ICMP header
        // (reference m[8:]).
        let embedded = msg.get(ICMP_MIN_SIZE..).unwrap_or(&[]);
        let Some((key, seq, ip_size)) = extract_flow(embedded) else {
            // Not a quoted TCP segment (proto mismatch, short header,
            // family miss): silence (the reference guards).
            return IcmpOutcome::PmtudUnknownFlow;
        };
        match registry.apply_pmtud(&key, seq, mtu_hint, ip_size, now_ns, replies) {
            PmtudOutcome::Shrunk => IcmpOutcome::PmtudShrunk,
            PmtudOutcome::Unreachable => IcmpOutcome::PmtudUnreachable,
            PmtudOutcome::UnknownFlow => IcmpOutcome::PmtudUnknownFlow,
        }
    }

    /// Answer a v4 echo request (the reference 585-598 + `write`
    /// 458-474): the request with the type swapped and the checksum
    /// recomputed, framed behind the reversed header, fragmented when
    /// the assembly exceeds the MTU.
    fn answer_echo_v4(
        &mut self,
        msg: &[u8],
        reply_src: [u8; 4],
        reply_dst: [u8; 4],
        replies: &mut Vec<Vec<u8>>,
    ) -> IcmpOutcome {
        // The identification rides EVERY v4 reply (the reference fills
        // the field before the MTU check - write() line 465-468): draw
        // per reply; an entropy failure drops the reply (fail-closed).
        let id = match self.ids.next_u32() {
            Ok(id) => id,
            Err(_) => return IcmpOutcome::ReplyDroppedIss,
        };
        // The reply message: the type swapped, the code zeroed, the
        // checksum field cleared for the recompute (the reference
        // 592-596); id/seq/payload preserved.
        let mut reply = msg.to_vec();
        reply[0] = V4_REPLY_ECHO;
        reply[1] = 0;
        reply[2] = 0;
        reply[3] = 0;
        // The checksum: the whole-message fold with the field
        // participating as zero - the rips helper sums the header
        // words AROUND the field, seeded with the payload contribution
        // (equivalent: the cleared bytes add nothing).
        let payload_xsum = checksum::sum(reply.get(ICMP_MIN_SIZE..).unwrap_or(&[]));
        let xsum = {
            // Parse cannot fail: the request parsed (>= 8 bytes) and
            // the reply inherits the size.
            let view = Icmp4Header::parse(&reply)
                .expect("the request parsed: the reply inherits the size");
            view.calculate_checksum(payload_xsum)
        };
        reply[2..4].copy_from_slice(&xsum.to_be_bytes());
        // The reply header (reference putIPHeader v4 + setIPLength):
        // 0x45, TOS 0, DF CLEAR (the 0x40 flag is TCP-only), TTL 64,
        // protocol ICMP, the reversed addresses, the drawn id (the
        // u16 field truncates - reference line 467).
        let mut header = [0u8; V4_HEADER_LEN];
        header[0] = 0x45;
        header[4..6].copy_from_slice(&(id as u16).to_be_bytes());
        header[8] = REPLY_TTL;
        header[9] = PROTO_ICMP_V4;
        header[12..16].copy_from_slice(&reply_src);
        header[16..20].copy_from_slice(&reply_dst);
        let total_len = (V4_HEADER_LEN + reply.len()) as u16;
        header[2..4].copy_from_slice(&total_len.to_be_bytes());
        let header_xsum = checksum::compute(&header);
        header[10..12].copy_from_slice(&header_xsum.to_be_bytes());
        // The frame rides the fragment writer: the atomic case yields
        // the single completed frame (the template above carries the
        // length/checksum/id), the oversized case fragments.
        match fragment_frames(FragmentFamily::V4, &header, &reply, self.mtu, id) {
            Some(frames) => {
                replies.extend(frames);
                IcmpOutcome::EchoReply
            }
            None => IcmpOutcome::ReplyDroppedFragment,
        }
    }

    /// Answer a v6 echo request: the same shape as v4 with the v6
    /// checksum (pseudo-header over the REPLY addresses) and the
    /// fragment-header framing; an atomic reply draws no
    /// identification (nothing rides the wire - documented).
    fn answer_echo_v6(
        &mut self,
        msg: &[u8],
        reply_src: [u8; 16],
        reply_dst: [u8; 16],
        replies: &mut Vec<Vec<u8>>,
    ) -> IcmpOutcome {
        let mut reply = msg.to_vec();
        reply[0] = V6_REPLY_ECHO;
        reply[1] = 0;
        reply[2] = 0;
        reply[3] = 0;
        // The v6 checksum is MANDATORY (RFC 4443 section 2.2): the
        // pseudo-header over protocol 58 with the whole-message length
        // plus the type-specific slot, folded inside the rips helper.
        let payload_xsum = checksum::sum(reply.get(ICMP_MIN_SIZE..).unwrap_or(&[]));
        let xsum = {
            let view = Icmpv6Header::parse(&reply)
                .expect("the request parsed: the reply inherits the size");
            view.calculate_checksum(&reply_src, &reply_dst, payload_xsum)
        };
        reply[2..4].copy_from_slice(&xsum.to_be_bytes());
        // The reply header (reference putIPHeader v6): 0x60, TC 0,
        // flow label 0, hop 64, the reversed addresses.
        let mut header = [0u8; V6_HEADER_LEN];
        header[0] = 0x60;
        header[4..6].copy_from_slice(&(reply.len() as u16).to_be_bytes());
        header[6] = PROTO_ICMP_V6;
        header[7] = REPLY_HOP_LIMIT;
        header[8..24].copy_from_slice(&reply_src);
        header[24..40].copy_from_slice(&reply_dst);
        // The atomic case: the plain frame, no identification drawn
        // (an atomic v6 reply carries no identification - documented).
        if V6_HEADER_LEN + reply.len() <= self.mtu as usize {
            let mut frame = header.to_vec();
            frame.extend_from_slice(&reply);
            replies.push(frame);
            return IcmpOutcome::EchoReply;
        }
        // Fragmenting: the identification rides the fragment header.
        let id = match self.ids.next_u32() {
            Ok(id) => id,
            Err(_) => return IcmpOutcome::ReplyDroppedIss,
        };
        match fragment_frames(FragmentFamily::V6, &header, &reply, self.mtu, id) {
            Some(frames) => {
                replies.extend(frames);
                IcmpOutcome::EchoReply
            }
            None => IcmpOutcome::ReplyDroppedFragment,
        }
    }
}

/// Extract the reverse session key + sequence from an embedded
/// datagram (the reference `undelivered` 604-633, FACT D2-2). The
/// embedded header parses by its OWN version nibble: v4 with the IHL
/// clamp, v6 with the fixed 40-byte cut and NO extension walk (parity).
/// Family misses are silent (the module docs).
fn extract_flow(embedded: &[u8]) -> Option<(TcpSessionKey, Value, u32)> {
    match embedded.first()? >> 4 {
        4 => {
            if embedded.len() < V4_HEADER_LEN {
                return None;
            }
            // The reference clamp: IHL*4 bounded by the buffer length
            // (`b[min(int(b[0]&0xf)*4, len(b)):]`) - a malformed IHL
            // yields a short remainder that fails the 8-byte guard.
            let header_len = (usize::from(embedded[0] & 0x0f) * 4).min(embedded.len());
            let rest = embedded.get(header_len..).unwrap_or(&[]);
            tcp_quote(
                embedded[9],
                TcpAddr::V4([embedded[12], embedded[13], embedded[14], embedded[15]]),
                TcpAddr::V4([embedded[16], embedded[17], embedded[18], embedded[19]]),
                rest,
                20,
            )
        }
        6 => {
            if embedded.len() < V6_HEADER_LEN {
                return None;
            }
            let mut src = [0u8; 16];
            src.copy_from_slice(&embedded[8..24]);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&embedded[24..40]);
            tcp_quote(
                embedded[6],
                TcpAddr::V6(src),
                TcpAddr::V6(dst),
                &embedded[V6_HEADER_LEN..],
                40,
            )
        }
        _ => None,
    }
}

/// Build the reverse key from the embedded addressing (the embedded
/// datagram is the stack's OUTGOING segment: its destination IS the
/// incoming source). The reference key (undelivered 620-623): flow src
/// = the embedded destination address + the embedded TCP destination
/// port (`b[2:4]`), flow dst = the embedded source address + the
/// embedded TCP source port (`b[0:2]`); the sequence at `b[4:8]`.
fn tcp_quote(
    proto: u8,
    src_addr: TcpAddr,
    dst_addr: TcpAddr,
    rest: &[u8],
    ip_size: u32,
) -> Option<(TcpSessionKey, Value, u32)> {
    if proto != PROTO_TCP || rest.len() < 8 {
        // The reference guard: of the segment there are the ports and
        // the sequence number at least.
        return None;
    }
    let src_port = u16::from_be_bytes([rest[0], rest[1]]);
    let dst_port = u16::from_be_bytes([rest[2], rest[3]]);
    let seq = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
    Some((
        TcpSessionKey {
            src: dst_addr,
            src_port: dst_port,
            dst: src_addr,
            dst_port: src_port,
        },
        Value::from_raw(seq),
        ip_size,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp_session::{IssError, TcpSessionKey, TcpTerminationProfile};
    use crate::tcp_wire::parse_tcp_frame;

    const LOCAL: [u8; 4] = [198, 51, 100, 1];
    const REMOTE: [u8; 4] = [203, 0, 113, 2];
    const LOCAL6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const REMOTE6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    const ISS: u32 = 1234;
    const PEER_SEQ: u32 = 1000;

    // ===== Test doubles =====

    /// The deterministic ISS source (the D-54 double).
    struct FixedIss(u32);

    impl IssSource for FixedIss {
        fn next_u32(&mut self) -> Result<u32, IssError> {
            let value = self.0;
            self.0 = self.0.wrapping_add(0x9e37_79b9);
            Ok(value)
        }
    }

    /// The failing ISS source (the fail-closed drop test).
    struct BrokenIss;

    impl IssSource for BrokenIss {
        fn next_u32(&mut self) -> Result<u32, IssError> {
            Err(IssError)
        }
    }

    // ===== Frame builders (test-local grammars) =====

    /// The registry key of the test flow.
    fn key(src_port: u16) -> TcpSessionKey {
        TcpSessionKey {
            src: TcpAddr::V4(LOCAL),
            src_port,
            dst: TcpAddr::V4(REMOTE),
            dst_port: 80,
        }
    }

    /// A v4 frame carrying the TCP segment with the given options
    /// (the test-local grammar; the inbound checksum posture does not
    /// verify it).
    fn v4_tcp_frame(
        src_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let doff = 20 + options.len();
        let mut seg = vec![0u8; doff + payload.len()];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&80u16.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = u8::try_from((doff / 4) << 4).expect("the data offset fits");
        seg[13] = flags;
        seg[14..16].copy_from_slice(&64240u16.to_be_bytes());
        seg[20..doff].copy_from_slice(options);
        seg[doff..].copy_from_slice(payload);
        let mut frame = vec![0x45, 0x00, 0, 0, 0, 1, 0, 0, 64, 6, 0, 0];
        frame.extend_from_slice(&LOCAL);
        frame.extend_from_slice(&REMOTE);
        frame.extend_from_slice(&seg);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = checksum::compute(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// The MSS option (kind 2, length 4, the value 1460): the peer
    /// advertises it so the engine send MSS reaches the profile bound.
    fn mss_opts() -> Vec<u8> {
        let mut opts = vec![2, 4];
        opts.extend_from_slice(&1460u16.to_be_bytes());
        opts
    }

    /// Wraps an ICMP message into a v4 frame (LOCAL -> REMOTE,
    /// protocol 1).
    fn v4_icmp_frame(icmp: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00, 0, 0, 0, 1, 0, 0, 64, 1, 0, 0];
        frame.extend_from_slice(&LOCAL);
        frame.extend_from_slice(&REMOTE);
        frame.extend_from_slice(icmp);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = checksum::compute(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// A v4 echo request frame (type 8 code 0, the fixed ident/seq,
    /// the payload filler).
    fn echo_v4(payload_len: usize) -> Vec<u8> {
        let mut icmp = vec![8, 0, 0, 0];
        icmp.extend_from_slice(&0x1234u16.to_be_bytes());
        icmp.extend_from_slice(&0x5678u16.to_be_bytes());
        icmp.resize(8 + payload_len, 0xAB);
        let xsum = checksum::compute(&icmp);
        icmp[2..4].copy_from_slice(&xsum.to_be_bytes());
        v4_icmp_frame(&icmp)
    }

    /// A v4 ICMP error frame (type/code, the MTU field at bytes 6..8)
    /// quoting the embedded datagram after the 8-byte header.
    fn error_v4(typ: u8, code: u8, mtu_field: u16, embedded: &[u8]) -> Vec<u8> {
        let mut icmp = vec![typ, code, 0, 0, 0, 0];
        icmp.extend_from_slice(&mtu_field.to_be_bytes());
        icmp.extend_from_slice(embedded);
        v4_icmp_frame(&icmp)
    }

    /// The embedded v4 datagram: REMOTE -> LOCAL, protocol TCP, the
    /// given TCP ports/sequence (the stack's outgoing segment shape).
    fn embedded_v4(src_port: u16, dst_port: u16, seq: u32) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 5 << 4;
        let mut dgram = vec![0x45, 0x00, 0, 0, 0, 1, 0, 0, 64, 6, 0, 0];
        dgram.extend_from_slice(&REMOTE);
        dgram.extend_from_slice(&LOCAL);
        dgram.extend_from_slice(&tcp);
        let total = dgram.len() as u16;
        dgram[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = checksum::compute(&dgram[..20]);
        dgram[10..12].copy_from_slice(&xsum.to_be_bytes());
        dgram
    }

    /// Wraps an ICMP message into a v6 frame (LOCAL6 -> REMOTE6,
    /// next header 58) with the mandatory checksum over the REQUEST
    /// addressing.
    fn v6_icmp_frame(icmp: &[u8]) -> Vec<u8> {
        let xsum = {
            let view = Icmpv6Header::parse(icmp).expect("the message clears the minimum");
            view.calculate_checksum(&LOCAL6, &REMOTE6, checksum::sum(&icmp[8..]))
        };
        let mut msg = icmp.to_vec();
        msg[2..4].copy_from_slice(&xsum.to_be_bytes());
        let mut frame = vec![0x60, 0, 0, 0, 0, 0, 58, 64];
        frame[4..6].copy_from_slice(&(msg.len() as u16).to_be_bytes());
        frame.extend_from_slice(&LOCAL6);
        frame.extend_from_slice(&REMOTE6);
        frame.extend_from_slice(&msg);
        frame
    }

    /// A v6 echo request frame.
    fn echo_v6(payload_len: usize) -> Vec<u8> {
        let mut icmp = vec![128, 0, 0, 0];
        icmp.extend_from_slice(&0x1234u16.to_be_bytes());
        icmp.extend_from_slice(&0x5678u16.to_be_bytes());
        icmp.resize(8 + payload_len, 0xCD);
        v6_icmp_frame(&icmp)
    }

    /// A v6 ICMP error frame (type, the 32-bit MTU slot) quoting the
    /// embedded datagram.
    fn error_v6(typ: u8, mtu_field: u32, embedded: &[u8]) -> Vec<u8> {
        let mut icmp = vec![typ, 0, 0, 0];
        icmp.extend_from_slice(&mtu_field.to_be_bytes());
        icmp.extend_from_slice(embedded);
        v6_icmp_frame(&icmp)
    }

    /// The embedded v6 datagram: REMOTE6 -> LOCAL6, protocol TCP.
    fn embedded_v6(src_port: u16, dst_port: u16, seq: u32) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 5 << 4;
        let mut frame = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
        frame[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
        frame.extend_from_slice(&REMOTE6);
        frame.extend_from_slice(&LOCAL6);
        frame.extend_from_slice(&tcp);
        frame
    }

    /// An established registry session (SYN + final ACK) with a 500-byte
    /// outstanding flight; the quoted sequence starts at ISS + 1.
    fn registry_with_flight() -> TcpSessionRegistry {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let syn_wire = v4_tcp_frame(4000, PEER_SEQ, 0, 0x02, &mss_opts(), b"");
        let syn = parse_tcp_frame(&syn_wire).expect("SYN");
        registry.ingest_frame(&syn, 1, &mut replies);
        let ack_wire = v4_tcp_frame(4000, PEER_SEQ + 1, ISS + 1, 0x10, &[], b"");
        let ack = parse_tcp_frame(&ack_wire).expect("final ACK");
        registry.ingest_frame(&ack, 2, &mut replies);
        registry.write_to_session(&key(4000), &[b'Z'; 500], 3, &mut Vec::new());
        registry
    }

    /// An opening registry session (the bare SYN admitted).
    fn registry_opening() -> TcpSessionRegistry {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let syn_wire = v4_tcp_frame(4000, PEER_SEQ, 0, 0x02, &mss_opts(), b"");
        let syn = parse_tcp_frame(&syn_wire).expect("SYN");
        registry.ingest_frame(&syn, 1, &mut replies);
        registry
    }

    // ===== extract_flow (the reference undelivered extraction) =====

    #[test]
    fn extract_flow_reverses_the_v4_quote() {
        // The embedded datagram is the stack's outgoing segment
        // (REMOTE -> LOCAL, ports 80 -> 4000): the reverse key is the
        // incoming frame key {LOCAL:4000 -> REMOTE:80}.
        let embedded = embedded_v4(80, 4000, 777);
        let (extracted, seq, ip_size) = extract_flow(&embedded).expect("the quote extracts");
        assert_eq!(
            extracted,
            TcpSessionKey {
                src: TcpAddr::V4(LOCAL),
                src_port: 4000,
                dst: TcpAddr::V4(REMOTE),
                dst_port: 80,
            }
        );
        assert_eq!(seq.raw(), 777);
        assert_eq!(ip_size, 20);
    }

    #[test]
    fn extract_flow_reverses_the_v6_quote() {
        let embedded = embedded_v6(80, 4000, 888);
        let (key, seq, ip_size) = extract_flow(&embedded).expect("the quote extracts");
        assert_eq!(key.src, TcpAddr::V6(LOCAL6));
        assert_eq!(key.src_port, 4000);
        assert_eq!(key.dst, TcpAddr::V6(REMOTE6));
        assert_eq!(key.dst_port, 80);
        assert_eq!(seq.raw(), 888);
        assert_eq!(ip_size, 40);
    }

    #[test]
    fn extract_flow_guards() {
        // A non-TCP protocol: the reference guard (proto != TCP).
        let mut embedded = embedded_v4(80, 4000, 1);
        embedded[9] = 17; // UDP
        assert!(extract_flow(&embedded).is_none());
        // A short remainder: fewer than 8 bytes after the header.
        let mut truncated = embedded_v4(80, 4000, 1);
        truncated.truncate(24); // header 20 + 4 bytes
        assert!(extract_flow(&truncated).is_none());
        // The IHL clamp: an IHL past the buffer length clamps to the
        // length, the remainder stays short -> None.
        let mut clamped = embedded_v4(80, 4000, 1);
        clamped[0] = 0x4f; // IHL 15 -> 60 bytes, clamped to the length
        assert!(extract_flow(&clamped).is_none());
        // An unknown version nibble: None.
        let mut unknown = embedded_v4(80, 4000, 1);
        unknown[0] = 0x55;
        assert!(extract_flow(&unknown).is_none());
        // Too short for the family minimum - the version nibble must
        // ROUTE into the family arm (0x45/0x60: a raw 4/6 reads as
        // nibble 0 and never reaches the length guard).
        assert!(extract_flow(&[0x45; 19]).is_none());
        assert!(extract_flow(&[0x60; 39]).is_none());
    }

    // ===== echo answers =====

    #[test]
    fn echo_v4_answer_preserves_ident_seq_payload() {
        // The seed's LOW 16 bits ride the field (the u16 truncation):
        // the draw 0x0000_ABCD yields the identification 0xABCD.
        let mut handler = IcmpHandler::new(1500, FixedIss(0x0000_ABCD));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let outcome = handler.handle(&echo_v4(16), &mut registry, &mut replies, 0);
        assert_eq!(outcome, IcmpOutcome::EchoReply);
        assert_eq!(replies.len(), 1);
        let reply = &replies[0];
        let header = Ipv4Header::parse(reply).expect("the reply header parses");
        assert_eq!(header.protocol(), PROTO_ICMP_V4);
        assert_eq!(header.src_addr(), REMOTE, "the addresses reversed");
        assert_eq!(header.dst_addr(), LOCAL);
        assert_eq!(header.ttl(), REPLY_TTL);
        // DF clear (the 0x40 flag is TCP-only - putIPHeader parity).
        assert!(!header.dont_fragment());
        // The identification rode the field (the u16 truncation of
        // the first draw from the 0x0000_ABCD seed).
        assert_eq!(header.id(), 0xABCD);
        assert!(checksum::verify(&reply[..20]), "the header checksum");
        let msg = &reply[header.header_len()..];
        assert_eq!(msg[0], V4_REPLY_ECHO);
        assert_eq!(msg[1], 0);
        assert_eq!(u16::from_be_bytes([msg[4], msg[5]]), 0x1234);
        assert_eq!(u16::from_be_bytes([msg[6], msg[7]]), 0x5678);
        assert!(checksum::verify(msg), "the ICMP checksum");
        assert!(msg[8..].iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn echo_v4_fragments_beyond_the_mtu() {
        // The assembled reply (20 + 8 + 2000) exceeds the MTU 100:
        // the fragment writer splits it (room 80 per fragment).
        let mut handler = IcmpHandler::new(100, FixedIss(7));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let outcome = handler.handle(&echo_v4(2000), &mut registry, &mut replies, 0);
        assert_eq!(outcome, IcmpOutcome::EchoReply);
        assert_eq!(replies.len(), 26, "2008 payload bytes / 80 room");
        // Every fragment fits the MTU; the payload reassembles.
        let mut reassembled = Vec::new();
        for (index, frame) in replies.iter().enumerate() {
            assert!(frame.len() <= 100, "fragment {index} fits the MTU");
            let header = Ipv4Header::parse(frame).expect("fragment header parses");
            assert!(header.is_fragment());
            assert_eq!(header.id(), 7, "the identification rides every fragment");
            reassembled.extend_from_slice(&frame[header.header_len()..]);
        }
        assert_eq!(reassembled.len(), 2008, "the ICMP message reassembles");
        // The last fragment clears MF.
        let last = Ipv4Header::parse(replies.last().expect("non-empty")).expect("parses");
        assert!(!last.more_fragments());
    }

    #[test]
    fn echo_v4_iss_failure_drops_the_reply() {
        let mut handler = IcmpHandler::new(1500, BrokenIss);
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        // The v4 reply ALWAYS owes a draw (the field rides the wire).
        assert_eq!(
            handler.handle(&echo_v4(16), &mut registry, &mut replies, 0),
            IcmpOutcome::ReplyDroppedIss
        );
        assert!(replies.is_empty());
    }

    #[test]
    fn echo_v4_tiny_mtu_drops_the_reply() {
        // MTU 24: the v4 prefix eats the frame, the fragment room
        // stays below 8 - the reply cannot leave.
        let mut handler = IcmpHandler::new(24, FixedIss(7));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        assert_eq!(
            handler.handle(&echo_v4(16), &mut registry, &mut replies, 0),
            IcmpOutcome::ReplyDroppedFragment
        );
        assert!(replies.is_empty());
    }

    #[test]
    fn echo_v6_atomic_draws_no_identification() {
        // The atomic v6 reply carries no identification on the wire:
        // the failing source must NOT matter (documented divergence
        // from the reference, which draws per packet).
        let mut handler = IcmpHandler::new(1500, BrokenIss);
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        assert_eq!(
            handler.handle(&echo_v6(16), &mut registry, &mut replies, 0),
            IcmpOutcome::EchoReply
        );
        let reply = &replies[0];
        let header = Ipv6Header::parse(reply).expect("the reply header parses");
        assert_eq!(header.next_header(), PROTO_ICMP_V6);
        assert_eq!(header.hop_limit(), REPLY_HOP_LIMIT);
        assert_eq!(header.src_addr(), REMOTE6, "the addresses reversed");
        assert_eq!(header.dst_addr(), LOCAL6);
        let msg = &reply[V6_HEADER_LEN..];
        assert_eq!(msg[0], V6_REPLY_ECHO);
        assert_eq!(msg[1], 0);
        // The mandatory checksum verifies over the REPLY addressing.
        let view = Icmpv6Header::parse(msg).expect("parses");
        assert!(view.is_checksum_valid(&REMOTE6, &LOCAL6));
        assert!(msg[8..].iter().all(|&b| b == 0xCD));
    }

    #[test]
    fn echo_v6_fragments_beyond_the_mtu() {
        // The assembled reply (40 + 8 + 2000) exceeds the MTU 100:
        // prefix 48, room 48 per fragment.
        let mut handler = IcmpHandler::new(100, FixedIss(9));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let outcome = handler.handle(&echo_v6(2000), &mut registry, &mut replies, 0);
        assert_eq!(outcome, IcmpOutcome::EchoReply);
        // 2008 payload bytes / 48 room = 42 fragments.
        assert_eq!(replies.len(), 42);
        let mut reassembled = Vec::new();
        for frame in &replies {
            assert!(frame.len() <= 100, "fragment fits the MTU");
            assert_eq!(frame[6], 44, "the fragment protocol");
            reassembled.extend_from_slice(&frame[V6_HEADER_LEN + 8..]);
        }
        assert_eq!(reassembled.len(), 2008);
        // The identification rides every fragment header.
        for frame in &replies {
            assert_eq!(
                u32::from_be_bytes([frame[44], frame[45], frame[46], frame[47]]),
                9
            );
        }
    }

    #[test]
    fn echo_v6_fragmented_iss_failure_drops_the_reply() {
        // The atomic v6 reply draws nothing; ONLY the fragmented path
        // owes the identification source - an oversized reply with a
        // failing source drops (fail-closed, AGENTS §2).
        let mut handler = IcmpHandler::new(1500, BrokenIss);
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        assert_eq!(
            handler.handle(&echo_v6(2000), &mut registry, &mut replies, 0),
            IcmpOutcome::ReplyDroppedIss
        );
        assert!(replies.is_empty());
    }

    #[test]
    fn echo_v6_tiny_mtu_drops_the_reply() {
        // MTU 48: the v6 prefix (40 + the 8-byte fragment header)
        // eats the frame - the fragment room stays below 8.
        let mut handler = IcmpHandler::new(48, FixedIss(9));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        assert_eq!(
            handler.handle(&echo_v6(16), &mut registry, &mut replies, 0),
            IcmpOutcome::ReplyDroppedFragment
        );
        assert!(replies.is_empty());
    }

    // ===== PMTUD reports =====

    #[test]
    fn frag_needed_v4_shrinks_with_the_mtu_floor() {
        // The MTU field 100 sits below the v4 floor: the belief floor
        // 576 wins - the new MSS is 576 - 20 - 20 = 536, so the whole
        // 500-byte flight retransmits at once (min(536, 500) window).
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = registry_with_flight();
        let mut replies = Vec::new();
        let embedded = embedded_v4(80, 4000, ISS + 1);
        let outcome = handler.handle(
            &error_v4(3, 4, 100, &embedded),
            &mut registry,
            &mut replies,
            4,
        );
        assert_eq!(outcome, IcmpOutcome::PmtudShrunk);
        assert_eq!(registry.stats().pmtud_shrunk, 1);
        assert_eq!(replies.len(), 1, "the retransmit window rides the replies");
        let segment = parse_tcp_frame(&replies[0]).expect("the retransmit parses");
        assert_eq!(segment.seq, ISS + 1);
        assert_eq!(
            segment.payload.len(),
            500,
            "the floor applied, not the raw field"
        );
    }

    #[test]
    fn frag_needed_v4_without_a_smaller_mss_is_reported_but_inert() {
        // The MTU field 1500 derives the CURRENT MSS (1460): the
        // engine guard no-ops the shrink, the registry still counts
        // the reported event (documented counter semantics).
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = registry_with_flight();
        let mut replies = Vec::new();
        let embedded = embedded_v4(80, 4000, ISS + 1);
        let outcome = handler.handle(
            &error_v4(3, 4, 1500, &embedded),
            &mut registry,
            &mut replies,
            4,
        );
        assert_eq!(outcome, IcmpOutcome::PmtudShrunk);
        assert_eq!(registry.stats().pmtud_shrunk, 1);
        assert!(replies.is_empty(), "the inert shrink owes no frame");
    }

    #[test]
    fn frag_needed_v4_unknown_flow_is_silent() {
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let embedded = embedded_v4(80, 4000, ISS + 1);
        let outcome = handler.handle(
            &error_v4(3, 4, 600, &embedded),
            &mut registry,
            &mut replies,
            4,
        );
        assert_eq!(outcome, IcmpOutcome::PmtudUnknownFlow);
        assert!(replies.is_empty());
        assert_eq!(registry.stats().pmtud_shrunk, 0);
    }

    #[test]
    fn unreachable_v4_aborts_the_opening_session() {
        // Type 3 with another code: no MTU hint - the opening wait
        // ends (the reference undelivered(m[8:], 0) arm).
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = registry_opening();
        let mut replies = Vec::new();
        // The quoted sequence is the unacknowledged head (ISS).
        let embedded = embedded_v4(80, 4000, ISS);
        let outcome = handler.handle(
            &error_v4(3, 0, 0, &embedded),
            &mut registry,
            &mut replies,
            4,
        );
        assert_eq!(outcome, IcmpOutcome::PmtudUnreachable);
        assert_eq!(registry.stats().pmtud_unreachable, 1);
        assert!(replies.is_empty(), "the abort is silent on the wire");
    }

    #[test]
    fn unreachable_v6_quotes_the_embedded_family() {
        // The v6 report quoting a V4 datagram: the extraction follows
        // the embedded version nibble (parity), the opening wait ends
        // (the type-1 arm carries no MTU - "no way at all").
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = registry_opening();
        let mut replies = Vec::new();
        let embedded = embedded_v4(80, 4000, ISS);
        let outcome = handler.handle(&error_v6(1, 0, &embedded), &mut registry, &mut replies, 4);
        assert_eq!(outcome, IcmpOutcome::PmtudUnreachable);
        assert_eq!(registry.stats().pmtud_unreachable, 1);
        assert!(replies.is_empty(), "the abort is silent on the wire");
    }

    #[test]
    fn packet_too_big_v6_routes_to_the_registry() {
        // The v6 report with an empty registry: the extraction runs,
        // the lookup misses (the family keys never meet the v4
        // admission keys - the documented miss class).
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let embedded = embedded_v6(80, 4000, ISS + 1);
        let outcome = handler.handle(
            &error_v6(2, 1400, &embedded),
            &mut registry,
            &mut replies,
            4,
        );
        assert_eq!(outcome, IcmpOutcome::PmtudUnknownFlow);
        assert!(replies.is_empty());
    }

    #[test]
    fn non_tcp_quote_is_silent() {
        // The embedded datagram carries UDP: the reference guard
        // (proto != TCP) drops the report silently.
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = registry_with_flight();
        let mut replies = Vec::new();
        let mut embedded = embedded_v4(80, 4000, ISS + 1);
        embedded[9] = 17; // UDP
        let outcome = handler.handle(
            &error_v4(3, 4, 600, &embedded),
            &mut registry,
            &mut replies,
            4,
        );
        assert_eq!(outcome, IcmpOutcome::PmtudUnknownFlow);
        assert_eq!(registry.stats().pmtud_shrunk, 0);
    }

    // ===== silence paths =====

    #[test]
    fn non_actionable_messages_are_ignored() {
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        // An unknown type: silence (the ICMP type byte rides frame
        // offset 20 - past the 20-byte IP header).
        let mut odd = echo_v4(16);
        odd[20] = 11;
        assert_eq!(
            handler.handle(&odd, &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // An echo with a non-zero code: silence (the reference guard).
        let mut bad_code = echo_v4(16);
        bad_code[21] = 1;
        assert_eq!(
            handler.handle(&bad_code, &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // A short ICMP message (< 8 bytes): silence.
        let short = v4_icmp_frame(&[8, 0, 0, 0]);
        assert_eq!(
            handler.handle(&short, &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // A TCP frame at the ICMP boundary: protocol mismatch.
        let tcp_wire = v4_tcp_frame(4000, PEER_SEQ, 0, 0x02, &mss_opts(), b"");
        assert_eq!(
            handler.handle(&tcp_wire, &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // An unknown wire family: silence.
        assert_eq!(
            handler.handle(&[0x55; 24], &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // A short v4 frame: the fixed header does not parse.
        assert_eq!(
            handler.handle(&[0x45; 10], &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        assert!(replies.is_empty());
    }

    #[test]
    fn v6_grammar_guards_are_silent() {
        let mut handler = IcmpHandler::new(1500, FixedIss(ISS));
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        // A short v6 frame: the version nibble routes to handle_v6,
        // the fixed header does not parse.
        assert_eq!(
            handler.handle(&[0x60; 20], &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // A non-ICMP v6 frame: the raw next-header mismatch.
        let mut not_icmp = echo_v6(16);
        not_icmp[6] = 17; // UDP
        assert_eq!(
            handler.handle(&not_icmp, &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // A short ICMPv6 message: below the 4-byte header minimum.
        // The declared payload length stays consistent (the frame
        // parses - the MESSAGE does not).
        let mut frame = vec![0x60, 0, 0, 0];
        frame.extend_from_slice(&[0, 0]); // bytes 4..6: payload length
        frame.push(58); // byte 6: next header (ICMPv6)
        frame.push(64); // byte 7: hop limit
        frame.extend_from_slice(&LOCAL6);
        frame.extend_from_slice(&REMOTE6);
        frame[4..6].copy_from_slice(&2u16.to_be_bytes());
        frame.extend_from_slice(&[0x80, 0x00]);
        assert_eq!(
            handler.handle(&frame, &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        // An unhandled v6 type (the echo REPLY 129): silence.
        let mut odd = echo_v6(16);
        odd[40] = 129; // the v6 message rides frame offset 40
        assert_eq!(
            handler.handle(&odd, &mut registry, &mut replies, 0),
            IcmpOutcome::Ignored
        );
        assert!(replies.is_empty());
    }

    // ===== diagnostics =====

    #[test]
    fn handler_debug_output_omits_the_identification_source() {
        let handler = IcmpHandler::new(1500, FixedIss(ISS));
        let formatted = format!("{handler:?}");
        assert!(formatted.contains("IcmpHandler"));
        assert!(formatted.contains("mtu"));
        // The opaque identification handle stays out (the manual impl
        // contract - the TcpSessionRegistry precedent).
        assert!(!formatted.contains("FixedIss"));
    }
}
