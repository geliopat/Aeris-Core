//! TCP segment grammar: fixed header, options, validation, encoding
//! (RFC 793 / RFC 9293 field layout; RFC 6691 MSS; RFC 7323 window
//! scale + timestamps; RFC 2018 SACK).
//!
//! Reference basis (clean-room semantics, pinned revisions - semantics
//! and RFC behaviour only, no code copied from Apache-2.0 sources):
//! the gtcpip TCP header grammar of sing-tun `28b73db` (field offsets,
//! validation bounds, option kinds/lengths, fail-soft parsing rules,
//! Linux-parity `Acceptable` semantics) and the Xray-core `cb0b20e`
//! interception stack (option walk bounds).
//!
//! # Fail-soft option parsing (parity, documented divergence)
//!
//! Option grammars ([`parse_syn_options`], [`parse_options`]) stop at
//! the first malformed construct and RETURN what was accumulated so
//! far, instead of failing the whole segment. This mirrors the
//! reference grammar exactly (a TCP stack must keep working with
//! partially valid options - RFC 793 section 3.1 requires ignoring
//! unknown/malformed options rather than dropping the segment). The
//! fixed-header validation ([`TcpHeader::parse`]) remains fail-closed:
//! a segment whose data offset cannot be honoured is rejected with a
//! typed error.
//!
//! # Representational divergences (documented, semantics equal)
//!
//! - Window scale absent: reference uses `WS = -1` sentinel; this API
//!   uses [`SynOptions::ws`] = `None` (same information, no sentinel).
//! - [`SynOptions`] carries no output-flags field: the reference struct
//!   has one that its parser never populates (caller-side concern of
//!   that stack; C.4c sets flags explicitly).
//! - Mutation helpers are free functions over `&mut [u8]` instead of
//!   in-place slice methods; each validates the minimum fixed-header
//!   size (fail-closed).
//! - [`set_data_offset`] validates the offset (20..=60, multiple of 4)
//!   instead of silently truncating an arbitrary byte value.
//! - [`encode_sack_blocks`] guards against sub-2-byte buffers (the
//!   reference formula would index out of bounds there).

use core::fmt;

use crate::checksum;
use crate::error::RipsError;
use crate::seqnum;

/// Minimum fixed TCP header size, bytes (RFC 793 section 3.1).
pub const MIN_HEADER_SIZE: usize = 20;
/// Maximum options area, bytes (data offset ceiling 60 - fixed 20).
pub const MAX_OPTIONS_SIZE: usize = 40;
/// Maximum TCP header size, bytes.
pub const MAX_HEADER_SIZE: usize = MIN_HEADER_SIZE + MAX_OPTIONS_SIZE;
/// Maximum size of all headers a TCP segment may carry in one packet
/// (reference `MAX_TCP_HEADER` analogue; Linux uses 160).
pub const MAX_TOTAL_HEADER_SIZE: usize = 160;
/// IANA protocol number of TCP.
pub const PROTOCOL_NUMBER: u8 = 6;
/// Maximum window scale (RFC 7323 section 2.2: shift is 4 bits, values
/// above 14 are clamped by the reference grammar).
pub const MAX_WND_SCALE: u8 = 14;
/// Maximum SACK blocks encodable in one option (RFC 2018 section 4.2
/// accounting for the 40-byte option ceiling: (40-2)/8 = 4).
pub const MAX_SACK_BLOCKS: usize = 4;
/// Minimum acceptable received MSS: 60 + 60 + 8 - 20 - 20 = 88
/// (IPv4 max header + TCP max header + min fragment payload - IPv4 min
/// header - TCP min header; reference `TCP_MIN_MSS` analogue).
pub const MIN_MSS: usize =
    IPV4_MAX_HEADER + MAX_HEADER_SIZE + IPV4_MIN_FRAG_PAYLOAD - IPV4_MIN_HEADER - MIN_HEADER_SIZE;
/// Minimum MSS a sender may use: 40 + 8 (reference `TCP_MIN_SND_MSS`
/// analogue: options ceiling + min fragment payload).
pub const MIN_SEND_MSS: usize = MAX_OPTIONS_SIZE + IPV4_MIN_FRAG_PAYLOAD;
/// Maximum MSS value (16-bit wire field).
pub const MAX_MSS: u32 = 0xffff;
/// Default send MSS when no MSS option was received (RFC 1122 section
/// 4.2.2.6: "TCP MUST assume a default send MSS of 536").
pub const DEFAULT_MSS: u32 = 536;

// Helper constants keep MIN_MSS/MIN_SEND_MSS arithmetic honest without
// a circular module dependency at const-eval time (plain consts: the
// values fold in at compile time, no runtime function bodies).
const IPV4_MAX_HEADER: usize = crate::ipv4::MAX_HEADER_SIZE;
const IPV4_MIN_HEADER: usize = crate::ipv4::MIN_HEADER_SIZE;
const IPV4_MIN_FRAG_PAYLOAD: usize = crate::ipv4::MIN_FRAGMENT_PAYLOAD_SIZE;

// Fixed-header field offsets (private; the public API is accessors).
const SRC_PORT: usize = 0;
const DST_PORT: usize = 2;
const SEQ_NUM: usize = 4;
const ACK_NUM: usize = 8;
const DATA_OFFSET: usize = 12;
const FLAGS: usize = 13;
const WINDOW: usize = 14;
const CHECKSUM: usize = 16;
const URGENT: usize = 18;

/// Option kind: end of option list (RFC 793 section 3.1).
pub const OPTION_EOL: u8 = 0;
/// Option kind: no-operation (padding, 1 byte).
pub const OPTION_NOP: u8 = 1;
/// Option kind: maximum segment size (RFC 6691).
pub const OPTION_MSS: u8 = 2;
/// Option kind: window scale (RFC 7323 section 2).
pub const OPTION_WS: u8 = 3;
/// Option kind: SACK permitted (RFC 2018 section 2).
pub const OPTION_SACK_PERMITTED: u8 = 4;
/// Option kind: SACK blocks (RFC 2018 section 3).
pub const OPTION_SACK: u8 = 5;
/// Option kind: timestamp (RFC 7323 section 2).
pub const OPTION_TS: u8 = 8;

/// Wire length of the MSS option (kind + length + 2-byte value).
pub const OPTION_MSS_LEN: usize = 4;
/// Wire length of the window-scale option (kind + length + 1 byte).
pub const OPTION_WS_LEN: usize = 3;
/// Wire length of the SACK-permitted option (kind + length).
pub const OPTION_SACK_PERMITTED_LEN: usize = 2;
/// Wire length of the timestamp option (kind + length + 2x u32).
pub const OPTION_TS_LEN: usize = 10;

// ============================== flags ==============================

/// TCP flag byte (RFC 793 section 3.1; RFC 3168 ECN/CWR bits).
///
/// Bit order matches the wire: FIN is bit 0 ... CWR is bit 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags(u8);

impl Flags {
    /// FIN flag.
    pub const FIN: Flags = Flags(1 << 0);
    /// SYN flag.
    pub const SYN: Flags = Flags(1 << 1);
    /// RST flag.
    pub const RST: Flags = Flags(1 << 2);
    /// PSH flag.
    pub const PSH: Flags = Flags(1 << 3);
    /// ACK flag.
    pub const ACK: Flags = Flags(1 << 4);
    /// URG flag.
    pub const URG: Flags = Flags(1 << 5);
    /// ECE flag (RFC 3168).
    pub const ECE: Flags = Flags(1 << 6);
    /// CWR flag (RFC 3168).
    pub const CWR: Flags = Flags(1 << 7);

    /// Wraps a raw flag byte.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// The raw flag byte.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// True iff any flag of `self` is also set in `other`.
    #[must_use]
    pub const fn intersects(self, other: Flags) -> bool {
        self.0 & other.0 != 0
    }

    /// True iff all flags of `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union of two flag sets.
    #[must_use]
    pub const fn union(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }

    /// Intersection of two flag sets.
    #[must_use]
    pub const fn intersection(self, other: Flags) -> Flags {
        Flags(self.0 & other.0)
    }
}

impl fmt::Display for Flags {
    /// Renders the 8-character mask `FSRPAUEC` (set flags as letters,
    /// clear flags as spaces) - the reference diagnostics format.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: &[u8; 8] = b"FSRPAUEC";
        for (i, name) in NAMES.iter().enumerate() {
            let ch = if self.0 & (1 << i) != 0 { *name } else { b' ' };
            write!(f, "{}", ch as char)?;
        }
        Ok(())
    }
}

impl std::ops::BitOr for Flags {
    type Output = Flags;

    fn bitor(self, rhs: Flags) -> Flags {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for Flags {
    fn bitor_assign(&mut self, rhs: Flags) {
        self.0 |= rhs.0;
    }
}

impl std::ops::BitAnd for Flags {
    type Output = Flags;

    fn bitand(self, rhs: Flags) -> Flags {
        self.intersection(rhs)
    }
}

// ============================ SACK blocks ============================

/// One contiguous SACK block: `[start, end)` in sequence space
/// (RFC 2018 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SackBlock {
    /// Lowest sequence number in the block.
    pub start: seqnum::Value,
    /// Sequence number immediately following the last one of the block.
    pub end: seqnum::Value,
}

impl SackBlock {
    /// True iff `other` is completely contained in `self` (boundary
    /// equality counts as containment, matching the reference).
    #[must_use]
    pub fn contains(&self, other: SackBlock) -> bool {
        self.start.less_than_or_equal(other.start) && other.end.less_than_or_equal(self.end)
    }
}

// ============================ header view ============================

/// Parsed TCP header borrowing the segment buffer.
///
/// Construct only via [`TcpHeader::parse`], which validates the fixed
/// header contract (minimum size, data offset); accessors then never
/// fail. `bytes` must cover the WHOLE segment (header + payload): the
/// data offset is validated against the provided length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader<'a> {
    raw: &'a [u8],
}

impl<'a> TcpHeader<'a> {
    /// Parses and validates a TCP segment header.
    ///
    /// Fail-closed (D-35): at least [`MIN_HEADER_SIZE`] bytes; data
    /// offset (top nibble of byte 12, in 4-byte units) at least 20 and
    /// not beyond the provided buffer.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        if bytes.len() < MIN_HEADER_SIZE {
            return Err(RipsError::TcpTooShort {
                needed: MIN_HEADER_SIZE,
                available: bytes.len(),
            });
        }
        let data_offset = data_offset_of(bytes);
        if data_offset < MIN_HEADER_SIZE || data_offset > bytes.len() {
            return Err(RipsError::TcpBadDataOffset {
                data_offset,
                available: bytes.len(),
            });
        }
        Ok(Self { raw: bytes })
    }

    /// Source port field.
    #[must_use]
    pub fn source_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[SRC_PORT], self.raw[SRC_PORT + 1]])
    }

    /// Destination port field.
    #[must_use]
    pub fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[DST_PORT], self.raw[DST_PORT + 1]])
    }

    /// Sequence number field.
    #[must_use]
    pub fn sequence_number(&self) -> u32 {
        u32::from_be_bytes([
            self.raw[SEQ_NUM],
            self.raw[SEQ_NUM + 1],
            self.raw[SEQ_NUM + 2],
            self.raw[SEQ_NUM + 3],
        ])
    }

    /// Acknowledgement number field.
    #[must_use]
    pub fn ack_number(&self) -> u32 {
        u32::from_be_bytes([
            self.raw[ACK_NUM],
            self.raw[ACK_NUM + 1],
            self.raw[ACK_NUM + 2],
            self.raw[ACK_NUM + 3],
        ])
    }

    /// Data offset field in BYTES (top nibble of byte 12 * 4).
    #[must_use]
    pub fn data_offset(&self) -> usize {
        data_offset_of(self.raw)
    }

    /// Flags byte.
    #[must_use]
    pub fn flags(&self) -> Flags {
        Flags::from_bits(self.raw[FLAGS])
    }

    /// Window size field (RFC 7323: scaled by the negotiated shift).
    #[must_use]
    pub fn window_size(&self) -> u16 {
        u16::from_be_bytes([self.raw[WINDOW], self.raw[WINDOW + 1]])
    }

    /// Checksum field.
    #[must_use]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.raw[CHECKSUM], self.raw[CHECKSUM + 1]])
    }

    /// Urgent pointer field (RFC 793 section 3.1).
    #[must_use]
    pub fn urgent_pointer(&self) -> u16 {
        u16::from_be_bytes([self.raw[URGENT], self.raw[URGENT + 1]])
    }

    /// Unparsed options area (`raw[20..data_offset]`).
    #[must_use]
    pub fn options(&self) -> &'a [u8] {
        &self.raw[MIN_HEADER_SIZE..self.data_offset()]
    }

    /// Segment payload (`raw[data_offset..]`).
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        &self.raw[self.data_offset()..]
    }

    /// Parsed SYN options (handshake segments) or regular options
    /// (established segments) - see [`parse_syn_options`] /
    /// [`parse_options`].
    #[must_use]
    pub fn parsed_options(&self) -> Options {
        parse_options(self.options())
    }

    /// TCP checksum value to store in the checksum field, given the
    /// partial checksum of pseudo-header + payload (RFC 9293 section
    /// 8.1): sums the header words AROUND the checksum field (offsets
    /// 16..18 skipped, the field must hold zero or the previous value
    /// consistently - callers zero it before computing) and returns
    /// the one's complement (the stored value; parity with the
    /// reference `Checksum` routine). For verification of a segment
    /// that already carries its checksum, use
    /// [`TcpHeader::is_checksum_valid`].
    #[must_use]
    pub fn calculate_checksum(&self, partial_checksum: u16) -> u16 {
        let doff = self.data_offset();
        let xsum = checksum::sum_with(&self.raw[..CHECKSUM], partial_checksum);
        let total = checksum::sum_with(&self.raw[CHECKSUM + 2..doff], xsum);
        !total
    }

    /// Verifies the segment checksum with pseudo-header contribution
    /// (RFC 9293 section 8.1): pseudo-header over protocol 6 with the
    /// transport total length `data_offset + payload_len`, combined
    /// with the payload checksum, summed with the header INCLUDING the
    /// checksum field; validity means the fold equals `0xffff` (RFC
    /// 1071 verification property, RFC 1624 section 5).
    #[must_use]
    pub fn is_checksum_valid(
        &self,
        src: &[u8],
        dst: &[u8],
        payload_checksum: u16,
        payload_len: u16,
    ) -> bool {
        let pseudo = checksum::pseudo_header_checksum(
            PROTOCOL_NUMBER,
            src,
            dst,
            // Transport total length; wrapping mirrors the reference
            // uint16 arithmetic (consistent inputs cannot overflow:
            // transport length <= IP total length <= 65535).
            (self.data_offset() as u16).wrapping_add(payload_len),
        );
        let combined = checksum::combine(pseudo, payload_checksum);
        checksum::sum_with(&self.raw[..self.data_offset()], combined) == 0xffff
    }
}

fn data_offset_of(bytes: &[u8]) -> usize {
    usize::from(bytes[DATA_OFFSET] >> 4) * 4
}

// ======================= option structures =======================

/// Options parsed from a SYN/SYN-ACK segment (handshake state).
///
/// Fail-soft grammar: parsing stops at the first malformed construct
/// and returns what was accumulated (module docs). Defaults per RFC
/// 1122 section 4.2.2.6: MSS 536 when absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynOptions {
    /// Maximum segment size advertised by the peer; [`DEFAULT_MSS`]
    /// when the option is absent or malformed before it.
    pub mss: u32,
    /// Window scale shift advertised by the peer (RFC 7323 section
    /// 2, clamped to [`MAX_WND_SCALE`]); `None` when absent.
    pub ws: Option<u8>,
    /// True when a timestamp option was present.
    pub ts: bool,
    /// TSval field of the timestamp option.
    pub ts_val: u32,
    /// TSEcr field of the timestamp option; only meaningful (read)
    /// when the segment acknowledges (SYN-ACK), RFC 7323 section 3.2.
    pub ts_ecr: u32,
    /// True when SACK-permitted was offered.
    pub sack_permitted: bool,
}

impl Default for SynOptions {
    fn default() -> Self {
        Self {
            mss: DEFAULT_MSS,
            ws: None,
            ts: false,
            ts_val: 0,
            ts_ecr: 0,
            sack_permitted: false,
        }
    }
}

/// Options parsed from an established-segment header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// True when a timestamp option was present.
    pub ts: bool,
    /// TSval field.
    pub ts_val: u32,
    /// TSEcr field.
    pub ts_ecr: u32,
    /// SACK blocks (RFC 2018 section 3), in wire order.
    pub sack_blocks: Vec<SackBlock>,
}

/// Parses the options of a SYN/SYN-ACK segment.
///
/// `is_ack` selects whether the TSEcr field is read (RFC 7323 section
/// 3.2: the echo reply is only meaningful in acknowledged segments).
///
/// Grammar (reference parity, fail-soft): EOL terminates; NOP is
/// skipped; each known kind requires its exact wire length, a length
/// mismatch stops parsing with the accumulated result; MSS clamps to
/// [`MIN_SEND_MSS`] and `MSS == 0` stops parsing (reference keeps the
/// defaults); WS clamps to [`MAX_WND_SCALE`]; unknown kinds are
/// skipped by their length field (length below 2 or spanning past the
/// buffer stops parsing).
#[must_use]
pub fn parse_syn_options(opts: &[u8], is_ack: bool) -> SynOptions {
    let mut out = SynOptions::default();
    let limit = opts.len();
    let mut i = 0;
    while i < limit {
        match opts[i] {
            OPTION_EOL => break,
            OPTION_NOP => i += 1,
            OPTION_MSS => {
                if i + OPTION_MSS_LEN > limit
                    || opts[i + 1] != u8::try_from(OPTION_MSS_LEN).unwrap()
                {
                    break;
                }
                let mss = u16::from_be_bytes([opts[i + 2], opts[i + 3]]) as u32;
                if mss == 0 {
                    // Reference semantics: a zero MSS means "use the
                    // defaults", parsing stops with them.
                    break;
                }
                out.mss = mss.max(u32::try_from(MIN_SEND_MSS).unwrap_or(0));
                i += OPTION_MSS_LEN;
            }
            OPTION_WS => {
                if i + OPTION_WS_LEN > limit || opts[i + 1] != u8::try_from(OPTION_WS_LEN).unwrap()
                {
                    break;
                }
                out.ws = Some(opts[i + 2].min(MAX_WND_SCALE));
                i += OPTION_WS_LEN;
            }
            OPTION_TS => {
                if i + OPTION_TS_LEN > limit || opts[i + 1] != u8::try_from(OPTION_TS_LEN).unwrap()
                {
                    break;
                }
                out.ts_val =
                    u32::from_be_bytes([opts[i + 2], opts[i + 3], opts[i + 4], opts[i + 5]]);
                if is_ack {
                    out.ts_ecr =
                        u32::from_be_bytes([opts[i + 6], opts[i + 7], opts[i + 8], opts[i + 9]]);
                }
                out.ts = true;
                i += OPTION_TS_LEN;
            }
            OPTION_SACK_PERMITTED => {
                if i + OPTION_SACK_PERMITTED_LEN > limit
                    || opts[i + 1] != u8::try_from(OPTION_SACK_PERMITTED_LEN).unwrap()
                {
                    break;
                }
                out.sack_permitted = true;
                i += OPTION_SACK_PERMITTED_LEN;
            }
            // Unknown kind: skip by length (reference parity).
            other => match unknown_option_span(opts, i, other) {
                Some(span) => i += span,
                None => break,
            },
        }
    }
    out
}

/// Parses the options of an established (non-SYN) segment.
///
/// Grammar (reference parity, fail-soft): EOL terminates; NOP skips;
/// timestamp and SACK parse as in [`parse_syn_options`] plus RFC 2018
/// SACK blocks (wire length minus 2 must be a multiple of 8 and at
/// least 2); a repeated SACK option REPLACES previously collected
/// blocks (reference semantics); unknown kinds skip by length.
#[must_use]
pub fn parse_options(opts: &[u8]) -> Options {
    let mut out = Options::default();
    let limit = opts.len();
    let mut i = 0;
    while i < limit {
        match opts[i] {
            OPTION_EOL => break,
            OPTION_NOP => i += 1,
            OPTION_TS => {
                if i + OPTION_TS_LEN > limit || opts[i + 1] != u8::try_from(OPTION_TS_LEN).unwrap()
                {
                    break;
                }
                out.ts_val =
                    u32::from_be_bytes([opts[i + 2], opts[i + 3], opts[i + 4], opts[i + 5]]);
                out.ts_ecr =
                    u32::from_be_bytes([opts[i + 6], opts[i + 7], opts[i + 8], opts[i + 9]]);
                out.ts = true;
                i += OPTION_TS_LEN;
            }
            OPTION_SACK => {
                if i + 2 > limit {
                    break;
                }
                let sack_len = usize::from(opts[i + 1]);
                // Length below 2 makes (len - 2) negative in the
                // reference int arithmetic (malformed); usize would
                // underflow - the guard below is the exact parity.
                if sack_len < 2 || (sack_len - 2) % 8 != 0 || i + sack_len > limit {
                    break;
                }
                let blocks = (sack_len - 2) / 8;
                // Reference semantics: a fresh SACK option replaces
                // any previously collected blocks.
                out.sack_blocks = Vec::with_capacity(blocks);
                for j in 0..blocks {
                    let base = i + 2 + j * 8;
                    out.sack_blocks.push(SackBlock {
                        start: seqnum::Value::from_raw(u32::from_be_bytes([
                            opts[base],
                            opts[base + 1],
                            opts[base + 2],
                            opts[base + 3],
                        ])),
                        end: seqnum::Value::from_raw(u32::from_be_bytes([
                            opts[base + 4],
                            opts[base + 5],
                            opts[base + 6],
                            opts[base + 7],
                        ])),
                    });
                }
                i += sack_len;
            }
            // Unknown kind: skip by length (reference parity).
            other => match unknown_option_span(opts, i, other) {
                Some(span) => i += span,
                None => break,
            },
        }
    }
    out
}

/// Span of an unknown option at `i`: `Some(length)` when the length
/// byte is present, at least 2, and the option fits the buffer; `None`
/// when parsing must stop (reference parity).
fn unknown_option_span(opts: &[u8], i: usize, _kind: u8) -> Option<usize> {
    if i + 2 > opts.len() {
        return None;
    }
    let len = usize::from(opts[i + 1]);
    if len < 2 || i + len > opts.len() {
        return None;
    }
    Some(len)
}

// ======================= acceptance semantics =======================

/// Whether a segment starting at `seg_seq` with length `seg_len` is
/// "acceptable" for a receive window starting at `rcv_nxt` and ending
/// before `rcv_acc` (RFC 793 sections 3.8/4.2 acceptance rules with
/// Linux-parity refinements documented in the reference grammar):
///
/// - `rcv_nxt == rcv_acc` (window closed): only an empty segment
///   exactly at `rcv_nxt` is acceptable (pure ACK/keepalive probe).
/// - empty segment: acceptable anywhere in `[rcv_nxt, rcv_acc]`
///   inclusive of `rcv_acc` (Linux increments the window by 1 despite
///   the RFC).
/// - data segment: acceptable when it overlaps the window after
///   trimming (`rcv_nxt < seg_seq + seg_len`) and starts no later
///   than `rcv_acc` (Linux-parity `<=`, RFC-strict would be `<`).
#[must_use]
pub fn acceptable(
    seg_seq: seqnum::Value,
    seg_len: seqnum::Size,
    rcv_nxt: seqnum::Value,
    rcv_acc: seqnum::Value,
) -> bool {
    if rcv_nxt == rcv_acc {
        return seg_len.is_zero() && seg_seq == rcv_nxt;
    }
    if seg_len.is_zero() {
        let end = rcv_acc.add(seqnum::Size::from_raw(1));
        return seg_seq.in_range(rcv_nxt, end);
    }
    rcv_nxt.less_than(seg_seq.add(seg_len)) && seg_seq.less_than_or_equal(rcv_acc)
}

// ======================= validation entry =======================

/// Outcome of whole-segment validation ([`tcp_valid`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpValidity {
    /// Checksum field value (only populated when validation ran).
    pub checksum: u16,
    /// Checksum verdict.
    pub checksum_valid: bool,
}

/// Validates a TCP segment end to end (reference `TCPValid` analogue,
/// nf_conntrack parity): header bounds via [`TcpHeader::parse`], then
/// the checksum with pseudo-header contribution.
///
/// `None` mirrors the reference `ok == false` (header structurally
/// invalid). When `skip_checksum_validation` is set (RX-offload
/// environments), the checksum verdict is `true` and the checksum
/// field stays zero - mirroring the reference exactly (its `csum`
/// return is only populated on the validating path).
#[must_use]
pub fn tcp_valid(
    bytes: &[u8],
    payload_checksum: u16,
    payload_size: u16,
    src: &[u8],
    dst: &[u8],
    skip_checksum_validation: bool,
) -> Option<TcpValidity> {
    let header = TcpHeader::parse(bytes).ok()?;
    if skip_checksum_validation {
        return Some(TcpValidity {
            checksum: 0,
            checksum_valid: true,
        });
    }
    Some(TcpValidity {
        checksum: header.checksum(),
        checksum_valid: header.is_checksum_valid(src, dst, payload_checksum, payload_size),
    })
}

// ======================= mutation helpers =======================

fn require_min(buf: &[u8]) -> Result<(), RipsError> {
    if buf.len() < MIN_HEADER_SIZE {
        return Err(RipsError::TcpTooShort {
            needed: MIN_HEADER_SIZE,
            available: buf.len(),
        });
    }
    Ok(())
}

fn read_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([buf[offset], buf[offset + 1]])
}

fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

/// Sets the source port field.
pub fn set_source_port(buf: &mut [u8], port: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    write_u16(buf, SRC_PORT, port);
    Ok(())
}

/// Sets the destination port field.
pub fn set_destination_port(buf: &mut [u8], port: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    write_u16(buf, DST_PORT, port);
    Ok(())
}

/// Sets the sequence number field.
pub fn set_sequence_number(buf: &mut [u8], seq: u32) -> Result<(), RipsError> {
    require_min(buf)?;
    buf[SEQ_NUM..SEQ_NUM + 4].copy_from_slice(&seq.to_be_bytes());
    Ok(())
}

/// Sets the acknowledgement number field.
pub fn set_ack_number(buf: &mut [u8], ack: u32) -> Result<(), RipsError> {
    require_min(buf)?;
    buf[ACK_NUM..ACK_NUM + 4].copy_from_slice(&ack.to_be_bytes());
    Ok(())
}

/// Sets the flags byte.
pub fn set_flags(buf: &mut [u8], flags: Flags) -> Result<(), RipsError> {
    require_min(buf)?;
    buf[FLAGS] = flags.bits();
    Ok(())
}

/// Sets the window size field.
pub fn set_window_size(buf: &mut [u8], window: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    write_u16(buf, WINDOW, window);
    Ok(())
}

/// Sets the checksum field.
pub fn set_checksum(buf: &mut [u8], xsum: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    write_u16(buf, CHECKSUM, xsum);
    Ok(())
}

/// Sets the urgent pointer field.
pub fn set_urgent_pointer(buf: &mut [u8], urgent: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    write_u16(buf, URGENT, urgent);
    Ok(())
}

/// Sets the data offset field from a header length in bytes.
///
/// Fail-closed divergence (documented): the length must be in
/// 20..=60 and a multiple of 4; the reference formula truncates
/// arbitrary values silently.
pub fn set_data_offset(buf: &mut [u8], header_len: usize) -> Result<(), RipsError> {
    require_min(buf)?;
    if !(MIN_HEADER_SIZE..=MAX_HEADER_SIZE).contains(&header_len) || !header_len.is_multiple_of(4) {
        return Err(RipsError::TcpBadDataOffset {
            data_offset: header_len,
            available: buf.len(),
        });
    }
    // Proven bound: header_len in 20..=60 and a multiple of 4 puts
    // (header_len / 4) << 4 in 80..=240, which always fits u8 - the
    // validation above IS the guard (no unreachable error branch).
    debug_assert!((header_len / 4) << 4 <= u8::MAX as usize);
    buf[DATA_OFFSET] = ((header_len / 4) << 4) as u8;
    Ok(())
}

/// Replaces the source port, updating the checksum incrementally
/// (RFC 1071 section 3 paragraph 4). TCP always carries a checksum -
/// unlike UDP there is no zero-checksum skip (reference parity).
pub fn source_port_with_checksum_update(buf: &mut [u8], new: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    let old = read_u16(buf, SRC_PORT);
    write_u16(buf, SRC_PORT, new);
    let xsum = read_u16(buf, CHECKSUM);
    let updated = checksum::update_u16(!xsum, old, new);
    write_u16(buf, CHECKSUM, !updated);
    Ok(())
}

/// Replaces the destination port, updating the checksum incrementally.
pub fn destination_port_with_checksum_update(buf: &mut [u8], new: u16) -> Result<(), RipsError> {
    require_min(buf)?;
    let old = read_u16(buf, DST_PORT);
    write_u16(buf, DST_PORT, new);
    let xsum = read_u16(buf, CHECKSUM);
    let updated = checksum::update_u16(!xsum, old, new);
    write_u16(buf, CHECKSUM, !updated);
    Ok(())
}

/// Replaces an address in the pseudo-header contribution of the
/// checksum (loopback reflection / NAT rewriting, reference
/// `UpdateChecksumPseudoHeaderAddress` parity).
///
/// `full_checksum` selects the complete-checksum convention (invert
/// before and after the update; the checksum field holds the final
/// inverted value) versus a partial contribution. Address lengths
/// must match and be even (IPv4: 4, IPv6: 16); violations yield
/// [`RipsError::ChecksumAddressUpdate`] instead of the reference
/// panic (fail-closed divergence, documented).
pub fn update_checksum_pseudo_header_address(
    buf: &mut [u8],
    old_addr: &[u8],
    new_addr: &[u8],
    full_checksum: bool,
) -> Result<(), RipsError> {
    require_min(buf)?;
    let mut xsum = read_u16(buf, CHECKSUM);
    if full_checksum {
        xsum = !xsum;
    }
    let Some(updated) = checksum::update_address(xsum, old_addr, new_addr) else {
        return Err(RipsError::ChecksumAddressUpdate {
            reason: "address lengths differ or are odd",
        });
    };
    xsum = updated;
    if full_checksum {
        xsum = !xsum;
    }
    write_u16(buf, CHECKSUM, xsum);
    Ok(())
}

// ============================ encoding ============================

/// Field set describing a TCP header to encode (reference `TCPFields`
/// analogue).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Fields {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq_num: u32,
    /// Acknowledgement number.
    pub ack_num: u32,
    /// Header length in bytes (20..=60, multiple of 4).
    pub data_offset: usize,
    /// Flags byte.
    pub flags: Flags,
    /// Window size field.
    pub window_size: u16,
    /// Checksum field value.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent_pointer: u16,
}

/// Encodes the fixed TCP header into `buf`.
///
/// Fail-closed (documented): `buf` must cover at least the declared
/// data offset (options area included, caller fills it separately);
/// the data offset must be 20..=60 and a multiple of 4.
pub fn encode(fields: &Fields, buf: &mut [u8]) -> Result<(), RipsError> {
    require_min(buf)?;
    if !(MIN_HEADER_SIZE..=MAX_HEADER_SIZE).contains(&fields.data_offset)
        || !fields.data_offset.is_multiple_of(4)
        || buf.len() < fields.data_offset
    {
        return Err(RipsError::TcpBadDataOffset {
            data_offset: fields.data_offset,
            available: buf.len(),
        });
    }
    write_u16(buf, SRC_PORT, fields.src_port);
    write_u16(buf, DST_PORT, fields.dst_port);
    buf[SEQ_NUM..SEQ_NUM + 4].copy_from_slice(&fields.seq_num.to_be_bytes());
    buf[ACK_NUM..ACK_NUM + 4].copy_from_slice(&fields.ack_num.to_be_bytes());
    // Proven bound: data_offset validated in 20..=60 and a multiple of
    // 4 above, so (data_offset / 4) << 4 is in 80..=240 and always
    // fits u8 (no unreachable error branch).
    debug_assert!((fields.data_offset / 4) << 4 <= u8::MAX as usize);
    buf[DATA_OFFSET] = ((fields.data_offset / 4) << 4) as u8;
    buf[FLAGS] = fields.flags.bits();
    write_u16(buf, WINDOW, fields.window_size);
    write_u16(buf, CHECKSUM, fields.checksum);
    write_u16(buf, URGENT, fields.urgent_pointer);
    Ok(())
}

/// Encodes a subset of fields (seq/ack/flags/window) and writes the
/// checksum from a partial checksum - the reference `EncodePartial`
/// incremental trick, mirroring its formula exactly:
///
/// - seed `partial_checksum` with the two words `[length_be, flags]`
///   (the flags byte sits at an odd offset and cannot be summed
///   directly from the header);
/// - encode seq/ack/flags/window into the header;
/// - add the encoded seq+ack (8 bytes) and window (2 bytes) words;
/// - store the one's complement as the checksum field.
///
/// # Caller contract (pinned by tests; re-verified in C.4c)
///
/// The reference caller contract is not part of the pinned revisions
/// (the helper is defined but never invoked there); Aeris defines its
/// own callers in the C.4c send path. The algebraic invariant the
/// tests pin: `partial_checksum` covers pseudo-header + payload + all
/// header words EXCEPT the src/dst port words, the data-offset byte,
/// seq, ack, flags and window (for a header-only segment with a zero
/// urgent pointer that is just the pseudo-header), and `length`
/// carries the folded contribution of the port words and the
/// data-offset byte (`ports_sum + (doff_byte << 8)`, where
/// `doff_byte = data_offset / 4 << 4`); then the stored checksum
/// equals [`TcpHeader::calculate_checksum`] over the encoded header.
/// The send path must keep this invariant when wiring (C.4c).
pub fn encode_partial(
    buf: &mut [u8],
    partial_checksum: u16,
    length: u16,
    seq: u32,
    ack: u32,
    flags: Flags,
    window: u16,
) -> Result<(), RipsError> {
    require_min(buf)?;
    // Seed with the length + flags contribution (two 16-bit words).
    // The flags byte sits at an odd header offset, so it cannot be
    // summed directly from the header: it travels here as its own
    // big-endian word (reference parity: PutUint16(tmp[2:], flags)).
    let mut tmp = [0u8; 4];
    tmp[..2].copy_from_slice(&length.to_be_bytes());
    tmp[2..].copy_from_slice(&(flags.bits() as u16).to_be_bytes());
    let mut xsum = checksum::sum_with(&tmp, partial_checksum);
    // Encode the subset fields.
    buf[SEQ_NUM..SEQ_NUM + 4].copy_from_slice(&seq.to_be_bytes());
    buf[ACK_NUM..ACK_NUM + 4].copy_from_slice(&ack.to_be_bytes());
    buf[FLAGS] = flags.bits();
    write_u16(buf, WINDOW, window);
    // Add the contributions of the encoded fields.
    xsum = checksum::sum_with(&buf[SEQ_NUM..SEQ_NUM + 8], xsum);
    xsum = checksum::sum_with(&buf[WINDOW..WINDOW + 2], xsum);
    // Store the checksum.
    write_u16(buf, CHECKSUM, !xsum);
    Ok(())
}

/// Encodes an MSS option; returns bytes written (0 when `buf` is too
/// small). The value is truncated to 16 bits like the reference wire
/// format (callers must pass an MSS <= [`MAX_MSS`]).
pub fn encode_mss_option(mss: u32, buf: &mut [u8]) -> usize {
    if buf.len() < OPTION_MSS_LEN {
        return 0;
    }
    buf[0] = OPTION_MSS;
    buf[1] = u8::try_from(OPTION_MSS_LEN).unwrap_or(4);
    buf[2..4].copy_from_slice(&mss.to_be_bytes()[2..]);
    OPTION_MSS_LEN
}

/// Encodes a window-scale option; returns bytes written (0 when `buf`
/// is too small).
pub fn encode_ws_option(ws: u8, buf: &mut [u8]) -> usize {
    if buf.len() < OPTION_WS_LEN {
        return 0;
    }
    buf[0] = OPTION_WS;
    buf[1] = u8::try_from(OPTION_WS_LEN).unwrap_or(3);
    buf[2] = ws;
    OPTION_WS_LEN
}

/// Encodes a timestamp option; returns bytes written (0 when `buf` is
/// too small).
pub fn encode_ts_option(ts_val: u32, ts_ecr: u32, buf: &mut [u8]) -> usize {
    if buf.len() < OPTION_TS_LEN {
        return 0;
    }
    buf[0] = OPTION_TS;
    buf[1] = u8::try_from(OPTION_TS_LEN).unwrap_or(10);
    buf[2..6].copy_from_slice(&ts_val.to_be_bytes());
    buf[6..10].copy_from_slice(&ts_ecr.to_be_bytes());
    OPTION_TS_LEN
}

/// Encodes a SACK-permitted option; returns bytes written (0 when
/// `buf` is too small).
pub fn encode_sack_permitted_option(buf: &mut [u8]) -> usize {
    if buf.len() < OPTION_SACK_PERMITTED_LEN {
        return 0;
    }
    buf[0] = OPTION_SACK_PERMITTED;
    buf[1] = u8::try_from(OPTION_SACK_PERMITTED_LEN).unwrap_or(2);
    OPTION_SACK_PERMITTED_LEN
}

/// Encodes up to [`MAX_SACK_BLOCKS`] SACK blocks (or as many as fit
/// `buf`) as one SACK option; returns bytes written (0 when no block
/// fits). Fail-closed divergence (documented): buffers shorter than 2
/// bytes yield 0 instead of the reference's out-of-bounds write.
pub fn encode_sack_blocks(blocks: &[SackBlock], buf: &mut [u8]) -> usize {
    if blocks.is_empty() || buf.len() < 2 {
        return 0;
    }
    let mut count = blocks.len().min(MAX_SACK_BLOCKS);
    let fits = (buf.len() - 2) / 8;
    if fits < count {
        count = fits;
    }
    if count == 0 {
        return 0;
    }
    buf[0] = OPTION_SACK;
    buf[1] = u8::try_from(count * 8 + 2).unwrap_or(2);
    for (i, block) in blocks.iter().take(count).enumerate() {
        let base = i * 8 + 2;
        buf[base..base + 4].copy_from_slice(&block.start.raw().to_be_bytes());
        buf[base + 4..base + 8].copy_from_slice(&block.end.raw().to_be_bytes());
    }
    count * 8 + 2
}

/// Writes an explicit NOP; returns bytes written (0 when `buf` is
/// empty).
pub fn encode_nop(buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    buf[0] = OPTION_NOP;
    1
}

/// Fills the padding needed to quad-align the options area starting at
/// `offset` with NOPs; returns the padding count. Fail-closed
/// divergence (documented): a buffer too small for the padding yields
/// [`RipsError::TcpTooShort`] instead of the reference's unchecked
/// writes.
pub fn add_option_padding(options: &mut [u8], offset: usize) -> Result<usize, RipsError> {
    let padding = (4 - offset % 4) % 4;
    let needed = offset + padding;
    if options.len() < needed {
        return Err(RipsError::TcpTooShort {
            needed,
            available: options.len(),
        });
    }
    for slot in &mut options[offset..needed] {
        *slot = OPTION_NOP;
    }
    Ok(padding)
}

#[cfg(test)]
#[allow(clippy::identity_op, clippy::erasing_op)] // hand-computed wire math
mod tests {
    use super::*;

    /// Builds a minimal valid TCP header segment with the given flags
    /// and an optional options area appended after the fixed header.
    /// `data_offset` is in BYTES; the wire nibble is bytes/4.
    fn segment(flags: u8, data_offset: usize, opts: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; data_offset + payload.len()];
        buf[0] = 0x1f; // sport 8080
        buf[1] = 0x90;
        buf[2] = 0x00; // dport 80
        buf[3] = 0x50;
        buf[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        buf[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes());
        buf[12] = u8::try_from((data_offset / 4) << 4).unwrap();
        buf[13] = flags;
        buf[14..16].copy_from_slice(&0x2000u16.to_be_bytes());
        buf[18..20].copy_from_slice(&0x0007u16.to_be_bytes()); // urgent ptr
        buf[MIN_HEADER_SIZE..data_offset].copy_from_slice(opts);
        buf[data_offset..].copy_from_slice(payload);
        buf
    }

    // ============================ flags ============================

    #[test]
    fn flag_constants_bit_layout() {
        // Wire bit order (RFC 793 section 3.1 + RFC 3168).
        assert_eq!(Flags::FIN.bits(), 0x01);
        assert_eq!(Flags::SYN.bits(), 0x02);
        assert_eq!(Flags::RST.bits(), 0x04);
        assert_eq!(Flags::PSH.bits(), 0x08);
        assert_eq!(Flags::ACK.bits(), 0x10);
        assert_eq!(Flags::URG.bits(), 0x20);
        assert_eq!(Flags::ECE.bits(), 0x40);
        assert_eq!(Flags::CWR.bits(), 0x80);
        assert_eq!(Flags::default(), Flags::from_bits(0));
    }

    #[test]
    fn flag_set_algebra_and_display() {
        let syn_ack = Flags::SYN.union(Flags::ACK);
        assert!(syn_ack.contains(Flags::SYN));
        assert!(syn_ack.contains(Flags::ACK));
        assert!(!syn_ack.contains(Flags::FIN));
        assert!(syn_ack.intersects(Flags::ACK));
        assert!(!syn_ack.intersects(Flags::FIN));
        let combined = Flags::PSH | Flags::ACK;
        assert_eq!(combined.bits(), 0x18);
        assert_eq!(combined & Flags::ACK, Flags::ACK);
        let mut acc = Flags::SYN;
        acc |= Flags::ACK;
        assert_eq!(acc, Flags::SYN.union(Flags::ACK));
        // Display mask "FSRPAUEC": set -> letter, clear -> space.
        // SYN is bit 1 ('S' at index 1), ACK bit 4 ('A' at index 4).
        assert_eq!(Flags::SYN.union(Flags::ACK).to_string(), " S  A   ");
        assert_eq!(Flags::from_bits(0xff).to_string(), "FSRPAUEC");
        assert_eq!(Flags::default().to_string(), "        ");
    }

    #[test]
    fn sack_block_containment() {
        let block = SackBlock {
            start: seqnum::Value::from_raw(100),
            end: seqnum::Value::from_raw(200),
        };
        // Boundary equality counts as containment (reference parity).
        assert!(block.contains(SackBlock {
            start: seqnum::Value::from_raw(100),
            end: seqnum::Value::from_raw(200)
        }));
        assert!(block.contains(SackBlock {
            start: seqnum::Value::from_raw(150),
            end: seqnum::Value::from_raw(160)
        }));
        assert!(!block.contains(SackBlock {
            start: seqnum::Value::from_raw(99),
            end: seqnum::Value::from_raw(150)
        }));
        assert!(!block.contains(SackBlock {
            start: seqnum::Value::from_raw(150),
            end: seqnum::Value::from_raw(201)
        }));
    }

    // ============================ header ============================

    #[test]
    fn parse_validates_bounds_fail_closed() {
        // Too short.
        let err = TcpHeader::parse(&[0u8; 19]).unwrap_err();
        assert!(matches!(
            err,
            RipsError::TcpTooShort {
                needed: 20,
                available: 19
            }
        ));
        // Data offset below minimum (nibble 4 -> 16 bytes).
        let mut short_off = segment(Flags::ACK.bits(), 20, &[], &[]);
        short_off[12] = 4 << 4;
        let err = TcpHeader::parse(&short_off).unwrap_err();
        assert!(matches!(
            err,
            RipsError::TcpBadDataOffset {
                data_offset: 16,
                available: 20
            }
        ));
        // Data offset past the buffer.
        let mut big_off = segment(Flags::ACK.bits(), 24, &[0u8; 4], &[]);
        big_off[12] = 6 << 4; // 24 bytes claimed
        big_off.truncate(22);
        let err = TcpHeader::parse(&big_off).unwrap_err();
        assert!(matches!(
            err,
            RipsError::TcpBadDataOffset {
                data_offset: 24,
                available: 22
            }
        ));
        // Valid minimum passes.
        assert!(TcpHeader::parse(&segment(Flags::ACK.bits(), 20, &[], &[])).is_ok());
    }

    #[test]
    fn accessors_read_fixed_fields() {
        let seg = segment(
            Flags::SYN.union(Flags::ACK).bits(),
            24,
            &[OPTION_MSS, 4, 0x05, 0xb4], // MSS 1460
            &[1, 2, 3],
        );
        let hdr = TcpHeader::parse(&seg).unwrap();
        assert_eq!(hdr.source_port(), 8080);
        assert_eq!(hdr.destination_port(), 80);
        assert_eq!(hdr.sequence_number(), 0x1122_3344);
        assert_eq!(hdr.ack_number(), 0x5566_7788);
        assert_eq!(hdr.data_offset(), 24);
        assert_eq!(hdr.flags(), Flags::SYN.union(Flags::ACK));
        assert_eq!(hdr.window_size(), 0x2000);
        assert_eq!(hdr.urgent_pointer(), 7);
        assert_eq!(hdr.options(), &[OPTION_MSS, 4, 0x05, 0xb4]);
        assert_eq!(hdr.payload(), &[1, 2, 3]);
    }

    #[test]
    fn checksum_full_and_incremental_agree() {
        // Build a segment with payload, compute the full checksum via
        // the pseudo-header route, then verify the incremental header
        // formula agrees.
        let payload = vec![0xabu8; 10];
        let mut seg = segment(Flags::PSH.union(Flags::ACK).bits(), 20, &[], &payload);
        let src = [192, 0, 2, 1];
        let dst = [192, 0, 2, 2];
        let payload_xsum = checksum::sum(&payload);
        let hdr = TcpHeader::parse(&seg).unwrap();
        // Partial = pseudo-header + payload (everything except the
        // header words calculate_checksum sums).
        let partial = checksum::combine(
            checksum::pseudo_header_checksum(
                6,
                &src,
                &dst,
                hdr.data_offset() as u16 + payload.len() as u16,
            ),
            payload_xsum,
        );
        let xsum = hdr.calculate_checksum(partial);
        seg[16..18].copy_from_slice(&xsum.to_be_bytes());
        // Verification over the stored checksum succeeds.
        let hdr2 = TcpHeader::parse(&seg).unwrap();
        assert!(hdr2.is_checksum_valid(&src, &dst, payload_xsum, 10));
        // Mutating the payload invalidates it.
        assert!(!hdr2.is_checksum_valid(&src, &dst, payload_xsum.wrapping_add(1), 10));
    }

    // ======================= syn options =======================

    #[test]
    fn syn_options_defaults_without_options() {
        let out = parse_syn_options(&[], false);
        assert_eq!(out, SynOptions::default());
        assert_eq!(out.mss, DEFAULT_MSS);
        assert_eq!(out.ws, None);
        assert!(!out.ts && !out.sack_permitted);
    }

    #[test]
    fn syn_options_full_walk() {
        // MSS(4) NOP WS(3) TS(10) SACK-PERM(2) EOL trailing garbage.
        let mut opts = Vec::new();
        opts.extend_from_slice(&[OPTION_MSS, 4, 0x05, 0xb4]);
        opts.push(OPTION_NOP);
        opts.extend_from_slice(&[OPTION_WS, 3, 7]);
        opts.extend_from_slice(&[
            OPTION_TS, 10, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x2a,
        ]);
        opts.extend_from_slice(&[OPTION_SACK_PERMITTED, 2]);
        opts.push(OPTION_EOL);
        opts.extend_from_slice(&[OPTION_MSS, 4, 0xff, 0xff]); // after EOL
        let out = parse_syn_options(&opts, true);
        assert_eq!(out.mss, 1460);
        assert_eq!(out.ws, Some(7));
        assert!(out.ts);
        assert_eq!(out.ts_val, 10);
        assert_eq!(out.ts_ecr, 0x2a);
        assert!(out.sack_permitted);
    }

    #[test]
    fn syn_options_tsecr_only_when_ack() {
        let opts = [OPTION_TS, 10, 0, 0, 0, 5, 0, 0, 0, 9];
        let syn = parse_syn_options(&opts, false);
        assert!(syn.ts);
        assert_eq!(syn.ts_val, 5);
        assert_eq!(syn.ts_ecr, 0, "TSEcr unread without ACK");
        let synack = parse_syn_options(&opts, true);
        assert_eq!(synack.ts_ecr, 9);
    }

    #[test]
    fn syn_options_mss_clamped_and_zero_stops() {
        // MSS below MIN_SEND_MSS clamps up (reference parity).
        let opts = [OPTION_MSS, 4, 0, 10]; // 10
        let out = parse_syn_options(&opts, false);
        assert_eq!(out.mss, MIN_SEND_MSS as u32);
        // MSS == 0: defaults, parsing stops.
        let opts0 = [OPTION_MSS, 4, 0, 0, OPTION_WS, 3, 3];
        let out0 = parse_syn_options(&opts0, false);
        assert_eq!(out0.mss, DEFAULT_MSS);
        assert_eq!(out0.ws, None, "stopped before WS");
    }

    #[test]
    fn syn_options_ws_clamped_to_max() {
        let opts = [OPTION_WS, 3, 0xff];
        let out = parse_syn_options(&opts, false);
        assert_eq!(out.ws, Some(MAX_WND_SCALE));
    }

    #[test]
    fn syn_options_malformed_stops_with_accumulated() {
        // WS ok, then truncated TS -> accumulated kept, TS dropped.
        let mut opts = vec![OPTION_WS, 3, 2];
        opts.extend_from_slice(&[OPTION_TS, 10, 0, 0]); // truncated
        let out = parse_syn_options(&opts, false);
        assert_eq!(out.ws, Some(2));
        assert!(!out.ts);
        // Length mismatch stops.
        let bad = [OPTION_MSS, 5, 0, 0];
        let out2 = parse_syn_options(&bad, false);
        assert_eq!(out2.mss, DEFAULT_MSS);
    }

    #[test]
    fn syn_options_unknown_kind_skipped_by_length() {
        // Unknown kind 33 with length 5 (kind+len+3 data bytes) then WS.
        let opts = [33u8, 5, 1, 2, 3, OPTION_WS, 3, 4];
        let out = parse_syn_options(&opts, false);
        assert_eq!(out.ws, Some(4));
        // Unknown with length < 2 stops parsing.
        let bad = [33u8, 1, OPTION_WS, 3, 4];
        let out2 = parse_syn_options(&bad, false);
        assert_eq!(out2.ws, None);
        // Unknown spanning past the buffer stops.
        let past = [33u8, 10, 1, 2];
        let out3 = parse_syn_options(&past, false);
        assert_eq!(out3.ws, None);
    }

    #[test]
    fn syn_options_ws_and_sack_perm_malformed() {
        // WS with a wrong length byte stops with accumulated defaults.
        let bad = [OPTION_WS, 4, 7];
        let out = parse_syn_options(&bad, false);
        assert_eq!(out.ws, None);
        // Truncated WS (value byte missing) stops.
        let trunc = [OPTION_WS, 3];
        let out2 = parse_syn_options(&trunc, false);
        assert_eq!(out2.ws, None);
        // SACK-permitted with a wrong length byte stops.
        let bad_sp = [OPTION_SACK_PERMITTED, 3];
        let out3 = parse_syn_options(&bad_sp, false);
        assert!(!out3.sack_permitted);
        // Lone SACK-permitted kind byte (no length byte) stops.
        let lone = [OPTION_SACK_PERMITTED];
        let out4 = parse_syn_options(&lone, false);
        assert!(!out4.sack_permitted);
        // Accumulated state survives the stop: WS parsed, then bad SP.
        let mixed = [OPTION_WS, 3, 5, OPTION_SACK_PERMITTED, 9];
        let out5 = parse_syn_options(&mixed, false);
        assert_eq!(out5.ws, Some(5));
        assert!(!out5.sack_permitted);
    }

    // ======================= established options =======================

    #[test]
    fn established_options_ts_and_sack() {
        // TS then two SACK blocks.
        let mut opts = vec![OPTION_NOP];
        opts.extend_from_slice(&[OPTION_TS, 10, 0, 0, 1, 0, 0, 0, 2, 0]);
        opts.extend_from_slice(&[
            OPTION_SACK,
            18, // 2 + 2 blocks
            0,
            0,
            0,
            10,
            0,
            0,
            0,
            20,
            0,
            0,
            0,
            30,
            0,
            0,
            0,
            40,
        ]);
        let out = parse_options(&opts);
        assert!(out.ts);
        assert_eq!(out.ts_val, 256);
        assert_eq!(out.ts_ecr, 512);
        assert_eq!(out.sack_blocks.len(), 2);
        assert_eq!(out.sack_blocks[0].start.raw(), 10);
        assert_eq!(out.sack_blocks[0].end.raw(), 20);
        assert_eq!(out.sack_blocks[1].start.raw(), 30);
        assert_eq!(out.sack_blocks[1].end.raw(), 40);
    }

    #[test]
    fn established_options_repeat_sack_replaces() {
        // First SACK with block [0,10], second with [90,100]: the
        // reference replaces accumulated blocks.
        let mut opts = vec![OPTION_SACK, 10, 0, 0, 0, 0, 0, 0, 0, 10];
        opts.extend_from_slice(&[OPTION_SACK, 10, 0, 0, 0, 90, 0, 0, 0, 100]);
        let out = parse_options(&opts);
        assert_eq!(out.sack_blocks.len(), 1);
        assert_eq!(out.sack_blocks[0].start.raw(), 90);
    }

    #[test]
    fn established_options_sack_guards() {
        // Length < 2 stops (the usize underflow guard).
        let bad = [OPTION_SACK, 1];
        let out = parse_options(&bad);
        assert!(out.sack_blocks.is_empty());
        // (len - 2) % 8 != 0 stops.
        let bad2 = [OPTION_SACK, 11, 0];
        let out2 = parse_options(&bad2);
        assert!(out2.sack_blocks.is_empty());
        // Spanning past the buffer stops.
        let past = [OPTION_SACK, 18, 0, 0, 0];
        let out3 = parse_options(&past);
        assert!(out3.sack_blocks.is_empty());
    }

    #[test]
    fn established_options_eol_and_truncations() {
        // EOL terminates.
        let opts = [
            OPTION_NOP, OPTION_EOL, OPTION_TS, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0,
        ];
        let out = parse_options(&opts);
        assert!(!out.ts);
        // Truncated TS stops.
        let trunc = [OPTION_TS, 10, 0, 0];
        let out2 = parse_options(&trunc);
        assert!(!out2.ts);
    }

    #[test]
    fn established_options_trailing_guards() {
        // Lone SACK kind byte at the end (no length byte) stops.
        let lone = [OPTION_SACK];
        let out = parse_options(&lone);
        assert!(out.sack_blocks.is_empty());
        // Lone unknown kind byte at the end (no length byte) stops via
        // the unknown-option bounds guard.
        let lone_unknown = [33u8];
        let out2 = parse_options(&lone_unknown);
        assert!(out2.sack_blocks.is_empty());
        // Unknown kind with length below 2 stops.
        let bad_unknown = [33u8, 1];
        let out3 = parse_options(&bad_unknown);
        assert!(out3.sack_blocks.is_empty());
        // Accumulated state survives: NOP + TS parsed, then a lone
        // unknown kind byte stops the walk.
        let mut mixed = vec![OPTION_NOP];
        mixed.extend_from_slice(&[OPTION_TS, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0]);
        mixed.push(33);
        let out4 = parse_options(&mixed);
        assert!(out4.ts);
        // TSval bytes are [0, 0, 0, 1] -> 1; TSEcr [0, 0, 0, 2] -> 2.
        assert_eq!(out4.ts_val, 1);
        assert_eq!(out4.ts_ecr, 2);
    }

    // ============================ acceptable ============================

    fn val(raw: u32) -> seqnum::Value {
        seqnum::Value::from_raw(raw)
    }

    fn size(raw: u32) -> seqnum::Size {
        seqnum::Size::from_raw(raw)
    }

    #[test]
    fn acceptable_closed_window_only_empty_probe() {
        // rcv_nxt == rcv_acc: only empty segment exactly at nxt.
        assert!(acceptable(val(100), size(0), val(100), val(100)));
        assert!(!acceptable(val(100), size(1), val(100), val(100)));
        assert!(!acceptable(val(101), size(0), val(100), val(100)));
    }

    #[test]
    fn acceptable_empty_segment_reaches_acc_inclusive() {
        // Empty segments in [rcv_nxt, rcv_acc] inclusive (Linux +1).
        assert!(acceptable(val(100), size(0), val(100), val(200)));
        assert!(acceptable(val(200), size(0), val(100), val(200)));
        assert!(!acceptable(val(201), size(0), val(100), val(200)));
        assert!(!acceptable(val(99), size(0), val(100), val(200)));
    }

    #[test]
    fn acceptable_data_segment_overlap_and_start_bound() {
        // Overlaps the window: [150, 250) vs window [100, 200).
        assert!(acceptable(val(150), size(100), val(100), val(200)));
        // Fully ahead of the window: starts exactly at rcv_acc ->
        // acceptable by the Linux-parity <= rule.
        assert!(acceptable(val(200), size(10), val(100), val(200)));
        // Starting past rcv_acc is not acceptable.
        assert!(!acceptable(val(201), size(10), val(100), val(200)));
        // Entirely before the window: trimmed range empty.
        assert!(!acceptable(val(50), size(50), val(100), val(200)));
    }

    // ============================ tcp_valid ============================

    #[test]
    fn tcp_valid_full_path_and_skip() {
        let payload = vec![7u8; 6];
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let mut seg = segment(Flags::ACK.bits(), 20, &[], &payload);
        let payload_xsum = checksum::sum(&payload);
        // Compute and store the correct checksum.
        {
            let hdr = TcpHeader::parse(&seg).unwrap();
            // Partial = pseudo-header + payload contribution.
            let partial = checksum::combine(
                checksum::pseudo_header_checksum(
                    6,
                    &src,
                    &dst,
                    hdr.data_offset() as u16 + payload.len() as u16,
                ),
                payload_xsum,
            );
            let xsum = hdr.calculate_checksum(partial);
            seg[16..18].copy_from_slice(&xsum.to_be_bytes());
        }
        let ok = tcp_valid(&seg, payload_xsum, 6, &src, &dst, false).unwrap();
        assert!(ok.checksum_valid);
        assert_eq!(ok.checksum, u16::from_be_bytes([seg[16], seg[17]]));
        // Wrong payload checksum -> invalid verdict.
        let bad = tcp_valid(&seg, payload_xsum ^ 0x1111, 6, &src, &dst, false).unwrap();
        assert!(!bad.checksum_valid);
        // Skip path: verdict true, checksum field zero (reference parity).
        let skip = tcp_valid(&seg, payload_xsum, 6, &src, &dst, true).unwrap();
        assert!(skip.checksum_valid);
        assert_eq!(skip.checksum, 0);
        // Malformed header -> None (structural fail).
        assert!(tcp_valid(&[0u8; 5], 0, 0, &src, &dst, false).is_none());
    }

    // ======================= mutation helpers =======================

    #[test]
    fn setters_write_fields_and_fail_short() {
        let mut seg = segment(Flags::ACK.bits(), 20, &[], &[]);
        set_source_port(&mut seg, 0xbeef).unwrap();
        set_destination_port(&mut seg, 0xcafe).unwrap();
        set_sequence_number(&mut seg, 0xdead_beef).unwrap();
        set_ack_number(&mut seg, 0xfeed_face).unwrap();
        set_flags(&mut seg, Flags::PSH).unwrap();
        set_window_size(&mut seg, 0x9999).unwrap();
        set_checksum(&mut seg, 0x1234).unwrap();
        set_urgent_pointer(&mut seg, 0x77).unwrap();
        let hdr = TcpHeader::parse(&seg).unwrap();
        assert_eq!(hdr.source_port(), 0xbeef);
        assert_eq!(hdr.destination_port(), 0xcafe);
        assert_eq!(hdr.sequence_number(), 0xdead_beef);
        assert_eq!(hdr.ack_number(), 0xfeed_face);
        assert_eq!(hdr.flags(), Flags::PSH);
        assert_eq!(hdr.window_size(), 0x9999);
        assert_eq!(hdr.checksum(), 0x1234);
        assert_eq!(hdr.urgent_pointer(), 0x77);
        // All setters fail-closed on short buffers.
        let short = &mut seg[..10];
        assert!(matches!(
            set_source_port(short, 1),
            Err(RipsError::TcpTooShort { .. })
        ));
        assert!(matches!(
            set_flags(short, Flags::ACK),
            Err(RipsError::TcpTooShort { .. })
        ));
        // set_data_offset validation.
        set_data_offset(&mut seg, 24).unwrap();
        assert_eq!(seg[12] >> 4, 6);
        assert!(matches!(
            set_data_offset(&mut seg, 18),
            Err(RipsError::TcpBadDataOffset { .. })
        ));
        assert!(matches!(
            set_data_offset(&mut seg, 22),
            Err(RipsError::TcpBadDataOffset { .. })
        ));
        assert!(matches!(
            set_data_offset(&mut seg, 64),
            Err(RipsError::TcpBadDataOffset { .. })
        ));
    }

    #[test]
    fn port_update_checksum_mirrors_recompute() {
        // Incremental port update equals recomputing over the mutated
        // buffer (RFC 1071 verification property).
        let payload = vec![3u8; 4];
        let src = [172, 16, 0, 1];
        let dst = [172, 16, 0, 2];
        let mut seg = segment(Flags::ACK.bits(), 20, &[], &payload);
        let payload_xsum = checksum::sum(&payload);
        {
            let hdr = TcpHeader::parse(&seg).unwrap();
            // Partial = pseudo-header + payload contribution.
            let partial = checksum::combine(
                checksum::pseudo_header_checksum(
                    6,
                    &src,
                    &dst,
                    hdr.data_offset() as u16 + payload.len() as u16,
                ),
                payload_xsum,
            );
            let xsum = hdr.calculate_checksum(partial);
            seg[16..18].copy_from_slice(&xsum.to_be_bytes());
        }
        source_port_with_checksum_update(&mut seg, 0x1357).unwrap();
        let hdr = TcpHeader::parse(&seg).unwrap();
        assert!(
            hdr.is_checksum_valid(&src, &dst, payload_xsum, 4),
            "incremental update must keep the checksum valid"
        );
        destination_port_with_checksum_update(&mut seg, 0x2468).unwrap();
        let hdr2 = TcpHeader::parse(&seg).unwrap();
        assert!(hdr2.is_checksum_valid(&src, &dst, payload_xsum, 4));
    }

    #[test]
    fn pseudo_header_address_update_full_and_partial() {
        let payload = vec![9u8; 6];
        let src = [192, 0, 2, 1];
        let dst = [192, 0, 2, 2];
        let new_src = [198, 51, 100, 1];
        let mut seg = segment(Flags::ACK.bits(), 20, &[], &payload);
        let payload_xsum = checksum::sum(&payload);
        {
            let hdr = TcpHeader::parse(&seg).unwrap();
            // Partial = pseudo-header + payload contribution.
            let partial = checksum::combine(
                checksum::pseudo_header_checksum(
                    6,
                    &src,
                    &dst,
                    hdr.data_offset() as u16 + payload.len() as u16,
                ),
                payload_xsum,
            );
            let xsum = hdr.calculate_checksum(partial);
            seg[16..18].copy_from_slice(&xsum.to_be_bytes());
        }
        // Full-checksum convention: the stored field inverts around the
        // update; afterwards the pseudo-header contribution must match
        // the NEW address for verification to pass.
        update_checksum_pseudo_header_address(&mut seg, &src, &new_src, true).unwrap();
        let hdr = TcpHeader::parse(&seg).unwrap();
        assert!(hdr.is_checksum_valid(&new_src, &dst, payload_xsum, 6));
        // Length mismatch -> typed error (fail-closed, no panic).
        let mut seg2 = segment(Flags::ACK.bits(), 20, &[], &[]);
        assert!(matches!(
            update_checksum_pseudo_header_address(&mut seg2, &[1, 2], &[1, 2, 3], false),
            Err(RipsError::ChecksumAddressUpdate { .. })
        ));
        // Short buffer guard.
        assert!(matches!(
            update_checksum_pseudo_header_address(&mut seg2[..4], &src, &new_src, true),
            Err(RipsError::TcpTooShort { .. })
        ));
        // Partial convention: the field holds the NON-inverted partial
        // contribution; the address update applies directly (no
        // inversion before and after).
        set_checksum(&mut seg2, 0x0042).unwrap();
        update_checksum_pseudo_header_address(&mut seg2, &src, &new_src, false).unwrap();
        let expected = checksum::update_address(0x0042, &src, &new_src).unwrap();
        assert_eq!(TcpHeader::parse(&seg2).unwrap().checksum(), expected);
    }

    // ============================ encoding ============================

    #[test]
    fn encode_writes_all_fields_and_validates() {
        let mut buf = vec![0u8; 24];
        let fields = Fields {
            src_port: 443,
            dst_port: 8080,
            seq_num: 1,
            ack_num: 2,
            data_offset: 24,
            flags: Flags::SYN,
            window_size: 65_535,
            checksum: 0xabcd,
            urgent_pointer: 3,
        };
        encode(&fields, &mut buf).unwrap();
        let hdr = TcpHeader::parse(&buf).unwrap();
        assert_eq!(hdr.source_port(), 443);
        assert_eq!(hdr.destination_port(), 8080);
        assert_eq!(hdr.sequence_number(), 1);
        assert_eq!(hdr.ack_number(), 2);
        assert_eq!(hdr.data_offset(), 24);
        assert_eq!(hdr.flags(), Flags::SYN);
        assert_eq!(hdr.window_size(), 65_535);
        assert_eq!(hdr.checksum(), 0xabcd);
        // Validation: short buffer, bad offset, offset > buffer.
        assert!(matches!(
            encode(&fields, &mut [0u8; 4]),
            Err(RipsError::TcpTooShort { .. })
        ));
        let mut bad = Fields {
            data_offset: 18,
            ..fields
        };
        assert!(matches!(
            encode(&bad, &mut buf),
            Err(RipsError::TcpBadDataOffset { .. })
        ));
        bad.data_offset = 22; // not a multiple of 4
        assert!(matches!(
            encode(&bad, &mut buf),
            Err(RipsError::TcpBadDataOffset { .. })
        ));
        bad.data_offset = 60;
        assert!(matches!(
            encode(&bad, &mut [0u8; 24]),
            Err(RipsError::TcpBadDataOffset { .. })
        ));
    }

    #[test]
    fn encode_partial_matches_full_formula() {
        // The documented invariant: partial_checksum covers the
        // pseudo-header (header-only segment, zero urgent pointer);
        // `length` carries the folded contribution of the port words
        // and the data-offset byte.
        let ports_sum = checksum::combine(8080u16, 80u16);
        // doff byte at offset 12 = (20/4)<<4 = 0x50; being the HIGH
        // byte of word 6 it contributes 0x50 << 8 = 0x5000.
        let length = checksum::combine(ports_sum, 0x5000);
        let partial = checksum::pseudo_header_checksum(
            6,
            &[192, 0, 2, 1],
            &[192, 0, 2, 2],
            20, // doff 20, no payload: transport length 20
        );
        let mut buf = vec![0u8; 20];
        // Port words + doff byte written first (the "length" seed stands
        // in for their contribution in encode_partial).
        buf[0..2].copy_from_slice(&8080u16.to_be_bytes());
        buf[2..4].copy_from_slice(&80u16.to_be_bytes());
        buf[12] = 5 << 4;
        encode_partial(
            &mut buf,
            partial,
            length,
            0x1111_2222,
            0x3333_4444,
            Flags::ACK,
            0x7777,
        )
        .unwrap();
        // The stored checksum must equal the full-header computation
        // (both are the one's complement of the same folded sum).
        let hdr = TcpHeader::parse(&buf).unwrap();
        let full = hdr.calculate_checksum(partial);
        assert_eq!(hdr.checksum(), full, "encode_partial invariant broken");
        // Short buffer fails closed.
        assert!(matches!(
            encode_partial(&mut [0u8; 10], partial, length, 0, 0, Flags::ACK, 0),
            Err(RipsError::TcpTooShort { .. })
        ));
    }

    #[test]
    fn option_encoders_wire_format() {
        // MSS
        let mut buf = [0u8; 4];
        assert_eq!(encode_mss_option(1460, &mut buf), 4);
        assert_eq!(buf, [2, 4, 0x05, 0xb4]);
        // WS
        let mut buf = [0u8; 3];
        assert_eq!(encode_ws_option(7, &mut buf), 3);
        assert_eq!(buf, [3, 3, 7]);
        // TS
        let mut buf = [0u8; 10];
        assert_eq!(encode_ts_option(0x0102_0304, 0x0506_0708, &mut buf), 10);
        assert_eq!(buf[0], OPTION_TS);
        assert_eq!(buf[1], 10);
        assert_eq!(&buf[2..6], &0x0102_0304u32.to_be_bytes());
        assert_eq!(&buf[6..10], &0x0506_0708u32.to_be_bytes());
        // SACK-permitted
        let mut buf = [0u8; 2];
        assert_eq!(encode_sack_permitted_option(&mut buf), 2);
        assert_eq!(buf, [4, 2]);
        // NOP
        let mut buf = [0u8; 1];
        assert_eq!(encode_nop(&mut buf), 1);
        assert_eq!(buf[0], OPTION_NOP);
        // Truncated buffers return 0 and leave content untouched.
        let mut small = [0xffu8; 3];
        assert_eq!(encode_mss_option(1460, &mut small[..3]), 0);
        assert_eq!(encode_ws_option(7, &mut small[..2]), 0);
        assert_eq!(encode_ts_option(1, 2, &mut [0u8; 9]), 0);
        assert_eq!(encode_sack_permitted_option(&mut small[..1]), 0);
        assert_eq!(encode_nop(&mut small[..0]), 0);
    }

    #[test]
    fn sack_blocks_encoder_and_guards() {
        let blocks = [
            SackBlock {
                start: val(10),
                end: val(20),
            },
            SackBlock {
                start: val(30),
                end: val(40),
            },
        ];
        // 2 blocks fit exactly.
        let mut buf = [0u8; 18];
        assert_eq!(encode_sack_blocks(&blocks, &mut buf), 18);
        assert_eq!(buf[0], OPTION_SACK);
        assert_eq!(buf[1], 18);
        assert_eq!(&buf[2..6], &10u32.to_be_bytes());
        assert_eq!(&buf[6..10], &20u32.to_be_bytes());
        assert_eq!(&buf[10..14], &30u32.to_be_bytes());
        // More blocks than fit: truncated to space.
        let mut buf2 = [0u8; 10];
        assert_eq!(encode_sack_blocks(&blocks, &mut buf2), 10); // 1 block
        assert_eq!(buf2[1], 10);
        // Guards: empty blocks, sub-2-byte buffer (reference would
        // index out of bounds), 4-byte buffer fits no block.
        assert_eq!(encode_sack_blocks(&[], &mut buf), 0);
        assert_eq!(encode_sack_blocks(&blocks, &mut [0u8; 1]), 0);
        assert_eq!(encode_sack_blocks(&blocks, &mut [0u8; 2]), 0);
        // Beyond MAX_SACK_BLOCKS: clamp to the ceiling.
        let many = [blocks[0], blocks[0], blocks[0], blocks[0], blocks[0]];
        let mut buf3 = [0u8; 34];
        assert_eq!(encode_sack_blocks(&many, &mut buf3), 34);
        assert_eq!(buf3[1], 34);
    }

    #[test]
    fn option_padding_alignment() {
        let mut opts = [0u8; 8];
        // Offset 0: already aligned, no padding.
        assert_eq!(add_option_padding(&mut opts, 0).unwrap(), 0);
        // Offset 1: 3 NOPs fill [1..4); byte 0 stays untouched.
        let mut opts = [0u8; 8];
        assert_eq!(add_option_padding(&mut opts, 1).unwrap(), 3);
        assert_eq!(&opts[..4], &[opts[0], OPTION_NOP, OPTION_NOP, OPTION_NOP]);
        // Offset 2: 2 NOPs fill [2..4); bytes 0-1 stay untouched.
        let mut opts = [0u8; 8];
        opts[2] = 0xaa;
        assert_eq!(add_option_padding(&mut opts, 2).unwrap(), 2);
        assert_eq!(&opts[..4], &[opts[0], opts[1], OPTION_NOP, OPTION_NOP]);
        // Buffer too small for the padding: typed error.
        let mut tiny = [0u8; 2];
        let err = add_option_padding(&mut tiny, 1).unwrap_err();
        assert!(matches!(err, RipsError::TcpTooShort { needed: 4, .. }));
    }

    #[test]
    fn module_constants_sane() {
        assert_eq!(MIN_HEADER_SIZE, 20);
        assert_eq!(MAX_OPTIONS_SIZE, 40);
        assert_eq!(MAX_HEADER_SIZE, 60);
        assert_eq!(MAX_TOTAL_HEADER_SIZE, 160);
        assert_eq!(PROTOCOL_NUMBER, 6);
        assert_eq!(MAX_WND_SCALE, 14);
        assert_eq!(MAX_SACK_BLOCKS, 4);
        // MIN_MSS derivation: 60 + 60 + 8 - 20 - 20 = 88.
        assert_eq!(MIN_MSS, 88);
        // MIN_SEND_MSS: 40 + 8 = 48.
        assert_eq!(MIN_SEND_MSS, 48);
        assert_eq!(DEFAULT_MSS, 536);
    }

    #[test]
    fn header_view_via_parsed_options_dispatch() {
        // SYN-flagged segment goes through parse_syn_options by the
        // caller in C.4c; parsed_options here documents the
        // established-segment route. Options area: 8 bytes (doff 28).
        let seg = segment(
            Flags::SYN.bits(),
            28,
            &[OPTION_MSS, 4, 0x02, 0x00, OPTION_WS, 3, 6, OPTION_NOP],
            &[],
        );
        let hdr = TcpHeader::parse(&seg).unwrap();
        let out = hdr.parsed_options(); // established grammar: MSS/WS unknown-kind skip
        assert_eq!(out.sack_blocks, Vec::new());
        // The SYN grammar reads the same bytes properly.
        let syn = parse_syn_options(hdr.options(), false);
        assert_eq!(syn.mss, 512);
        assert_eq!(syn.ws, Some(6));
    }
}
