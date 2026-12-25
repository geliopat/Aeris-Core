//! The wire adapter (C.6a contract: wire-to-wire equivalence).
//!
//! The harness drives the stack the way a device layer would (C.7):
//! segments leave the engine as [`OutSegment`] values and must become
//! wire bytes; wire bytes arrive and must become [`InSegment`] values.
//! This module composes the EXISTING crate primitives for both
//! directions - nothing here re-implements stack logic, and nothing
//! here is product code (it is test scripting; the C.7 device layer
//! lands its own, product-grade, serialization):
//!
//! - outbound: options layout ([`aeris_rips::tcp::encode_mss_option`],
//!   [`aeris_rips::tcp::encode_sack_blocks`]) + fixed header
//!   ([`aeris_rips::tcp::encode`]) + pseudo-header checksum
//!   ([`aeris_rips::checksum`] + [`aeris_rips::tcp::TcpHeader::
//!   calculate_checksum`]) + IPv4 wrapping (header + checksum via
//!   [`aeris_rips::checksum::compute`]);
//! - inbound: [`aeris_rips::ipv4::Ipv4Header::parse`] + checksum +
//!   destination gate + [`aeris_rips::tcp::TcpHeader::parse`] +
//!   TCP checksum verification + option parsing.
//!
//! Fail-closed (D-35): every malformed or mismatched input is a typed
//! error - never a panic, never a silent accept.
//!
//! # C.6d scope note (extends the C.6a clean-channel note)
//!
//! Established-segment SACK blocks ARE parsed on the inbound side
//! since C.6d (the loss scenarios need them: out-of-order arrivals
//! answer with SACK-carrying duplicate ACKs). SYN-flagged segments
//! keep the SYN-option route (SACK-permitted lives in [`SynOptions`]);
//! non-SYN segments parse established options via
//! [`aeris_rips::tcp::parse_options`]. The clean-channel measurement
//! path is unaffected: its segments never carry SACK blocks, so the
//! parsed slice stays empty there (pinned by the wire tests).

use aeris_rips::checksum;
use aeris_rips::engine::{InSegment, OutSegment};
use aeris_rips::error::RipsError;
use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::seqnum::Value;
use aeris_rips::tcp::{Flags, SackBlock, SynOptions, TcpHeader};

/// The harness-local address plan (one unfragmented subnet, MTU 1500
/// scale: MSS never exceeds 1460 by the workload guardrail).
pub const LOCAL_IP: [u8; 4] = [10, 0, 2, 20];
/// The scripted peer's address.
pub const PEER_IP: [u8; 4] = [10, 0, 2, 10];
/// The harness-local (stack-side) port.
pub const LOCAL_PORT: u16 = 4000;
/// The scripted peer's port.
pub const PEER_PORT: u16 = 5000;
/// The datagram TTL (the harness never exercises TTL expiry in C.6a).
pub const TTL: u8 = 64;
/// The IANA protocol number of TCP.
pub const PROTOCOL_TCP: u8 = 6;
/// The IPv4 header size the adapter emits (no options: IHL 5).
pub const IPV4_HEADER_LEN: usize = 20;

/// One wire-adapter violation (fail-closed, D-35).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The datagram is shorter than the minimum header.
    TooShort {
        /// Bytes required.
        need: usize,
        /// Bytes available.
        have: usize,
    },
    /// The destination does not match the expected local address.
    NotForUs {
        /// The destination seen on the wire.
        dst: [u8; 4],
    },
    /// The source is not the scripted peer.
    UnexpectedSource {
        /// The source seen on the wire.
        src: [u8; 4],
    },
    /// The IP payload is not TCP.
    NotTcp {
        /// The protocol number seen.
        protocol: u8,
    },
    /// The IPv4 header checksum does not verify.
    BadIpChecksum,
    /// The TCP checksum does not verify over the pseudo-header route.
    BadTcpChecksum,
    /// The IPv4 layer rejected the bytes.
    Ip(RipsError),
    /// The TCP layer rejected the bytes.
    Tcp(RipsError),
    /// The outbound serialization cannot represent the segment
    /// (reason; window scale is off in C.6a, data offset over 60 is
    /// unrepresentable).
    Encode(String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort { need, have } => {
                write!(f, "datagram too short: need {need}, have {have}")
            }
            Self::NotForUs { dst } => write!(f, "datagram not for us: dst {dst:?}"),
            Self::UnexpectedSource { src } => write!(f, "unexpected source: {src:?}"),
            Self::NotTcp { protocol } => write!(f, "not TCP: protocol {protocol}"),
            Self::BadIpChecksum => write!(f, "IPv4 header checksum mismatch"),
            Self::BadTcpChecksum => write!(f, "TCP checksum mismatch"),
            Self::Ip(err) => write!(f, "IPv4: {err}"),
            Self::Tcp(err) => write!(f, "TCP: {err}"),
            Self::Encode(reason) => write!(f, "encode: {reason}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Builds IPv4 datagrams with an incrementing identification counter.
#[derive(Debug, Clone)]
pub struct DatagramBuilder {
    /// The next identification value (wraps at 2^16, RFC 791 is fine
    /// with reuse on a harness timescale).
    pub next_id: u16,
}

impl DatagramBuilder {
    /// A fresh builder (identification starts at 1).
    pub fn new() -> Self {
        Self { next_id: 1 }
    }

    /// Wraps `payload` in an IPv4 header (version 4, IHL 5, TOS 0,
    /// DF set, fragmentation off, [`TTL`], the header checksum
    /// computed). The caller guarantees `payload` fits the 16-bit
    /// total length (the workload guardrail keeps one segment per
    /// datagram at MTU-1500 scale).
    pub fn ipv4(&mut self, src: [u8; 4], dst: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = IPV4_HEADER_LEN + payload.len();
        debug_assert!(
            total_len <= u16::MAX as usize,
            "datagram within the u16 total length"
        );
        let mut header = [0u8; IPV4_HEADER_LEN];
        header[0] = 0x45; // version 4, IHL 5 (no options)
        header[1] = 0; // TOS/ECN
        header[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        header[4..6].copy_from_slice(&self.next_id.to_be_bytes());
        self.next_id = self.next_id.wrapping_add(1);
        // Flags/fragmentation: DF set (0x4000), MF clear, offset 0.
        header[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        header[8] = TTL;
        header[9] = protocol;
        // header[10..12]: the checksum field (zero while computing).
        header[12..16].copy_from_slice(&src);
        header[16..20].copy_from_slice(&dst);
        let computed = checksum::compute(&header);
        header[10..12].copy_from_slice(&computed.to_be_bytes());

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        out
    }
}

impl Default for DatagramBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Serializes one engine segment into one IPv4 datagram: options area
/// (MSS on handshake segments, SACK blocks when owed) + fixed header +
/// payload + TCP checksum (pseudo-header route) + IPv4 wrapping.
///
/// Fail-closed: a window beyond the u16 wire field (scaling is off in
/// C.6a) or an options area beyond the 40-byte ceiling is an
/// [`WireError::Encode`], never a truncation.
pub fn build_segment(
    seg: &OutSegment,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    builder: &mut DatagramBuilder,
) -> Result<Vec<u8>, WireError> {
    // The options area: MSS on handshake segments; SACK blocks when
    // owed. Both at once stays within the 40-byte ceiling (4 + 34).
    let mut options: Vec<u8> = Vec::new();
    if let Some(syn) = &seg.syn {
        let mut buf = [0u8; 4];
        let written = aeris_rips::tcp::encode_mss_option(syn.mss, &mut buf);
        debug_assert_eq!(written, 4);
        options.extend_from_slice(&buf);
    }
    if !seg.sack_blocks.is_empty() {
        let mut buf = [0u8; 40];
        let written = aeris_rips::tcp::encode_sack_blocks(&seg.sack_blocks, &mut buf);
        options.extend_from_slice(&buf[..written]);
    }
    // TCP options must end on a 4-byte boundary (the data offset
    // counts 4-byte units): pad with NOP.
    while !options.len().is_multiple_of(4) {
        let mut buf = [0u8; 1];
        let written = aeris_rips::tcp::encode_nop(&mut buf);
        debug_assert_eq!(written, 1);
        options.push(buf[0]);
    }
    if options.len() > aeris_rips::tcp::MAX_OPTIONS_SIZE {
        return Err(WireError::Encode(format!(
            "options area {} bytes exceeds the {}-byte ceiling",
            options.len(),
            aeris_rips::tcp::MAX_OPTIONS_SIZE
        )));
    }
    let window = u16::try_from(seg.window).map_err(|_| {
        WireError::Encode(format!(
            "window {} exceeds the u16 wire field (scaling off in C.6a)",
            seg.window
        ))
    })?;
    let doff = aeris_rips::tcp::MIN_HEADER_SIZE + options.len();
    let mut tcp = vec![0u8; doff + seg.payload.len()];
    let fields = aeris_rips::tcp::Fields {
        src_port,
        dst_port,
        seq_num: seg.seq.raw(),
        ack_num: seg.ack.raw(),
        data_offset: doff,
        flags: seg.flags,
        window_size: window,
        checksum: 0,
        urgent_pointer: 0,
    };
    // The buffer is sized to the declared data offset above, so the
    // encode contract holds by construction.
    aeris_rips::tcp::encode(&fields, &mut tcp[..doff])
        .map_err(|err| WireError::Encode(err.to_string()))?;
    // The options area rides between the fixed header and the
    // payload (encode writes the fixed fields only).
    tcp[aeris_rips::tcp::MIN_HEADER_SIZE..doff].copy_from_slice(&options);
    tcp[doff..].copy_from_slice(&seg.payload);
    // The checksum: partial = pseudo-header + payload; the parsed
    // header adds every remaining word (ports through options), then
    // the complement lands in the field (the crate test pins the same
    // route).
    let partial = checksum::combine(
        checksum::pseudo_header_checksum(
            PROTOCOL_TCP,
            &src_ip,
            &dst_ip,
            (doff + seg.payload.len()) as u16,
        ),
        checksum::sum(&seg.payload),
    );
    let header = TcpHeader::parse(&tcp).map_err(WireError::Tcp)?;
    let stored = header.calculate_checksum(partial);
    tcp[16..18].copy_from_slice(&stored.to_be_bytes());
    Ok(builder.ipv4(src_ip, dst_ip, PROTOCOL_TCP, &tcp))
}

/// One parsed inbound datagram, ready to feed the engine.
// (Copy dropped in C.6d: the SACK board is a Vec.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed<'a> {
    /// The source address.
    pub src_ip: [u8; 4],
    /// The destination address.
    pub dst_ip: [u8; 4],
    /// SEG.SEQ.
    pub seq: Value,
    /// SEG.ACK.
    pub ack: Value,
    /// The flag byte.
    pub flags: Flags,
    /// The advertised window in bytes (scaling off in C.6a).
    pub window: u32,
    /// The payload bytes.
    pub payload: &'a [u8],
    /// The parsed SYN options (present on SYN / SYN-ACK segments).
    pub syn: Option<SynOptions>,
    /// The SACK blocks of an established segment (C.6d: empty on the
    /// clean channel and on SYN-flagged segments).
    pub sack_blocks: Vec<SackBlock>,
}

/// Parses one inbound datagram for the local side, fail-closed: the
/// minimum size, the destination gate ([`LOCAL_IP`] expected), the
/// protocol gate (TCP), the IPv4 header checksum, the TCP checksum
/// over the pseudo-header route. SYN options parse on SYN-flagged
/// segments (TSEcr read when the segment also acks, RFC 7323 3.2).
pub fn parse_datagram(
    bytes: &[u8],
    expected_src: [u8; 4],
    expected_dst: [u8; 4],
) -> Result<Parsed<'_>, WireError> {
    if bytes.len() < IPV4_HEADER_LEN {
        return Err(WireError::TooShort {
            need: IPV4_HEADER_LEN,
            have: bytes.len(),
        });
    }
    let ip = Ipv4Header::parse(bytes).map_err(WireError::Ip)?;
    if ip.dst_addr() != expected_dst {
        return Err(WireError::NotForUs { dst: ip.dst_addr() });
    }
    if ip.src_addr() != expected_src {
        return Err(WireError::UnexpectedSource { src: ip.src_addr() });
    }
    if ip.protocol() != PROTOCOL_TCP {
        return Err(WireError::NotTcp {
            protocol: ip.protocol(),
        });
    }
    if !ip.verify_checksum() {
        return Err(WireError::BadIpChecksum);
    }
    let header = TcpHeader::parse(ip.payload()).map_err(WireError::Tcp)?;
    let payload_xsum = checksum::sum(header.payload());
    if !header.is_checksum_valid(
        &ip.src_addr(),
        &ip.dst_addr(),
        payload_xsum,
        header.payload().len() as u16,
    ) {
        return Err(WireError::BadTcpChecksum);
    }
    let syn = header.flags().contains(Flags::SYN).then(|| {
        aeris_rips::tcp::parse_syn_options(header.options(), header.flags().contains(Flags::ACK))
    });
    // C.6d: established-segment options carry the SACK blocks; the
    // SYN route keeps SACK-permitted inside the SYN options instead.
    let sack_blocks = if header.flags().contains(Flags::SYN) {
        Vec::new()
    } else {
        aeris_rips::tcp::parse_options(header.options()).sack_blocks
    };
    Ok(Parsed {
        src_ip: ip.src_addr(),
        dst_ip: ip.dst_addr(),
        seq: Value::from_raw(header.sequence_number()),
        ack: Value::from_raw(header.ack_number()),
        flags: header.flags(),
        window: u32::from(header.window_size()),
        payload: header.payload(),
        syn,
        sack_blocks,
    })
}

/// Builds an [`InSegment`] from a parsed datagram for
/// [`aeris_rips::engine::Engine::ingest`]. The returned segment borrows
/// the payload from the wire bytes and the SACK blocks from `parsed`
/// (C.6d: the two-source lifetime split keeps both views live for the
/// duration of the ingest call).
pub fn to_in_segment<'a, 'b>(parsed: &'b Parsed<'a>) -> InSegment<'b> {
    InSegment {
        seq: parsed.seq,
        ack: parsed.ack,
        flags: parsed.flags,
        window: parsed.window,
        payload: parsed.payload,
        sack_blocks: &parsed.sack_blocks,
        syn: parsed.syn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_rips::seqnum::Size;
    use aeris_rips::tcp::SackBlock;

    fn iss() -> Value {
        Value::from_raw(0x1234_5678)
    }

    fn peer_iss() -> Value {
        Value::from_raw(0x7777_0001)
    }

    fn data_seg(seq_offset: u32, payload: &[u8]) -> OutSegment {
        OutSegment {
            seq: iss().add(Size::from_raw(1 + seq_offset)),
            ack: Value::from_raw(0),
            flags: Flags::ACK.union(Flags::PSH),
            window: 65_535,
            payload: payload.to_vec(),
            sack_blocks: Vec::new(),
            syn: None,
        }
    }

    #[test]
    fn ipv4_wrapping_is_wellformed() {
        let mut builder = DatagramBuilder::new();
        let wire = builder.ipv4(LOCAL_IP, PEER_IP, PROTOCOL_TCP, &[1, 2, 3, 4, 5]);
        assert_eq!(wire.len(), IPV4_HEADER_LEN + 5);
        let ip = Ipv4Header::parse(&wire).expect("parse");
        assert_eq!(ip.version(), 4);
        assert_eq!(ip.header_len(), IPV4_HEADER_LEN);
        assert_eq!(ip.total_len() as usize, wire.len());
        assert_eq!(ip.protocol(), PROTOCOL_TCP);
        assert_eq!(ip.ttl(), TTL);
        assert!(ip.dont_fragment());
        assert!(!ip.more_fragments());
        assert_eq!(ip.fragment_offset(), 0);
        assert_eq!(ip.src_addr(), LOCAL_IP);
        assert_eq!(ip.dst_addr(), PEER_IP);
        assert!(ip.verify_checksum());
        // The identification counter advances.
        let first = u16::from_be_bytes([wire[4], wire[5]]);
        let wire2 = builder.ipv4(LOCAL_IP, PEER_IP, PROTOCOL_TCP, &[]);
        let second = u16::from_be_bytes([wire2[4], wire2[5]]);
        assert_eq!(second, first.wrapping_add(1));
    }

    #[test]
    fn syn_segment_roundtrip_with_mss_option() {
        let mut builder = DatagramBuilder::new();
        let seg = OutSegment {
            seq: iss(),
            ack: Value::from_raw(0),
            flags: Flags::SYN,
            window: 65_535,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: Some(SynOptions {
                mss: 1460,
                ..SynOptions::default()
            }),
        };
        let wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        let parsed = parse_datagram(&wire, LOCAL_IP, PEER_IP).expect("parse");
        assert_eq!(parsed.seq, iss());
        assert_eq!(parsed.flags, Flags::SYN);
        assert_eq!(parsed.window, 65_535);
        assert!(parsed.payload.is_empty());
        let syn = parsed.syn.expect("SYN options");
        assert_eq!(syn.mss, 1460);
        // The data offset covers the 4-byte MSS option.
        let ip = Ipv4Header::parse(&wire).expect("ip");
        let header = TcpHeader::parse(ip.payload()).expect("tcp");
        assert_eq!(header.data_offset(), 24);
    }

    #[test]
    fn data_segment_roundtrip_odd_payload() {
        let mut builder = DatagramBuilder::new();
        // Odd length exercises the RFC 1071 padding route on both
        // sides of the checksum.
        let payload: Vec<u8> = (0..251u32).map(|i| (i % 251) as u8).collect();
        let seg = data_seg(0, &payload);
        let wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        let parsed = parse_datagram(&wire, LOCAL_IP, PEER_IP).expect("parse");
        assert_eq!(parsed.payload, &payload[..]);
        assert_eq!(parsed.flags, Flags::ACK.union(Flags::PSH));
        assert_eq!(parsed.seq, iss().add(Size::from_raw(1)));
        assert!(parsed.syn.is_none());
    }

    #[test]
    fn syn_ack_roundtrip_reads_tsecr_gate() {
        let mut builder = DatagramBuilder::new();
        let seg = OutSegment {
            seq: peer_iss(),
            ack: iss().add(Size::from_raw(1)),
            flags: Flags::SYN.union(Flags::ACK),
            window: 65_535,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: Some(SynOptions {
                mss: 1460,
                ..SynOptions::default()
            }),
        };
        let wire = build_segment(&seg, PEER_IP, LOCAL_IP, PEER_PORT, LOCAL_PORT, &mut builder)
            .expect("encode");
        let parsed = parse_datagram(&wire, PEER_IP, LOCAL_IP).expect("parse");
        // The SYN-ACK acknowledges, so TSEcr would be read if present
        // (absent here: the default options carry no timestamp).
        let syn = parsed.syn.expect("SYN options");
        assert_eq!(syn.mss, 1460);
        assert!(!syn.ts);
    }

    #[test]
    fn sack_blocks_roundtrip() {
        let mut builder = DatagramBuilder::new();
        let seg = OutSegment {
            seq: iss(),
            ack: Value::from_raw(0),
            flags: Flags::ACK,
            window: 65_535,
            payload: Vec::new(),
            sack_blocks: vec![SackBlock {
                start: Value::from_raw(100),
                end: Value::from_raw(200),
            }],
            syn: None,
        };
        let wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        // The datagram itself must verify (the adapter's own output).
        let ip = Ipv4Header::parse(&wire).expect("ip");
        let header = TcpHeader::parse(ip.payload()).expect("tcp");
        // Data offset: 20 + (2 + 8) padded to the 4-byte boundary
        // = 20 + 12 = 32.
        assert_eq!(header.data_offset(), 32);
        assert!(header.is_checksum_valid(&LOCAL_IP, &PEER_IP, checksum::sum(&[]), 0,));
    }

    #[test]
    fn corrupt_ip_checksum_is_rejected() {
        let mut builder = DatagramBuilder::new();
        let seg = data_seg(0, &[7; 10]);
        let mut wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        wire[10] ^= 0xff; // flip a checksum byte
        assert_eq!(
            parse_datagram(&wire, LOCAL_IP, PEER_IP),
            Err(WireError::BadIpChecksum)
        );
    }

    #[test]
    fn corrupt_tcp_payload_is_rejected() {
        let mut builder = DatagramBuilder::new();
        let seg = data_seg(0, &[7; 10]);
        let mut wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        let last = wire.len() - 1;
        wire[last] ^= 0x01; // flip a payload byte
        assert_eq!(
            parse_datagram(&wire, LOCAL_IP, PEER_IP),
            Err(WireError::BadTcpChecksum)
        );
    }

    #[test]
    fn wrong_destination_is_rejected() {
        let mut builder = DatagramBuilder::new();
        let seg = data_seg(0, &[1, 2, 3]);
        let wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        // The datagram addresses PEER_IP; a third host must refuse it.
        let other = [10, 0, 9, 9];
        let err = parse_datagram(&wire, LOCAL_IP, other).expect_err("not for the other host");
        assert_eq!(err, WireError::NotForUs { dst: PEER_IP });
    }

    #[test]
    fn unexpected_source_is_rejected() {
        let mut builder = DatagramBuilder::new();
        let seg = data_seg(0, &[1, 2, 3]);
        let wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        let err = parse_datagram(&wire, PEER_IP, PEER_IP).expect_err("source mismatch");
        assert!(matches!(err, WireError::UnexpectedSource { .. }));
    }

    #[test]
    fn short_datagram_is_rejected() {
        assert_eq!(
            parse_datagram(&[0x45, 0x00], LOCAL_IP, PEER_IP),
            Err(WireError::TooShort {
                need: IPV4_HEADER_LEN,
                have: 2
            })
        );
    }

    #[test]
    fn non_tcp_protocol_is_rejected() {
        // Hand-build an IPv4 header carrying protocol 17 (UDP).
        let mut builder = DatagramBuilder::new();
        let wire = builder.ipv4(LOCAL_IP, PEER_IP, 17, &[0; 8]);
        let err = parse_datagram(&wire, LOCAL_IP, PEER_IP).expect_err("not TCP");
        assert_eq!(err, WireError::NotTcp { protocol: 17 });
    }

    #[test]
    fn oversized_window_is_refused_not_truncated() {
        let mut builder = DatagramBuilder::new();
        let seg = OutSegment {
            seq: iss(),
            ack: Value::from_raw(0),
            flags: Flags::ACK,
            window: 65_536, // beyond the u16 field
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        assert!(matches!(
            build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder),
            Err(WireError::Encode(_))
        ));
    }

    #[test]
    fn to_in_segment_carries_the_parsed_view() {
        let mut builder = DatagramBuilder::new();
        let seg = data_seg(5, &[9; 3]);
        let wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        let parsed = parse_datagram(&wire, LOCAL_IP, PEER_IP).expect("parse");
        let in_seg = to_in_segment(&parsed);
        assert_eq!(in_seg.seq, parsed.seq);
        assert_eq!(in_seg.flags, parsed.flags);
        assert_eq!(in_seg.window, parsed.window);
        assert_eq!(in_seg.payload, &[9, 9, 9]);
        assert!(in_seg.sack_blocks.is_empty());
        assert!(in_seg.syn.is_none());
    }

    #[test]
    fn sack_blocks_roundtrip_through_the_wire() {
        // C.6d: an established segment carrying two SACK blocks must
        // survive build -> parse -> to_in_segment with the blocks
        // intact (wire order preserved by the encode/parse pair).
        let mut builder = DatagramBuilder::new();
        let mut seg = data_seg(5, &[9; 3]);
        seg.sack_blocks = vec![
            SackBlock {
                start: Value::from_raw(1000),
                end: Value::from_raw(2000),
            },
            SackBlock {
                start: Value::from_raw(3000),
                end: Value::from_raw(4000),
            },
        ];
        let wire = build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("encode");
        let parsed = parse_datagram(&wire, LOCAL_IP, PEER_IP).expect("parse");
        assert_eq!(parsed.sack_blocks.len(), 2);
        assert_eq!(parsed.sack_blocks[0].start.raw(), 1000);
        assert_eq!(parsed.sack_blocks[0].end.raw(), 2000);
        assert_eq!(parsed.sack_blocks[1].start.raw(), 3000);
        assert_eq!(parsed.sack_blocks[1].end.raw(), 4000);
        let in_seg = to_in_segment(&parsed);
        assert_eq!(in_seg.sack_blocks.len(), 2);
        assert_eq!(in_seg.sack_blocks[1].end, Value::from_raw(4000));
        // The clean-channel truth stays pinned: a segment WITHOUT
        // blocks parses to an empty slice (not garbage options).
        let plain = data_seg(5, &[9; 3]);
        let wire2 = build_segment(
            &plain,
            LOCAL_IP,
            PEER_IP,
            LOCAL_PORT,
            PEER_PORT,
            &mut builder,
        )
        .expect("encode plain");
        let parsed2 = parse_datagram(&wire2, LOCAL_IP, PEER_IP).expect("parse plain");
        assert!(parsed2.sack_blocks.is_empty());
    }
}
