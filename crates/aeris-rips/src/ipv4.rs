//! IPv4 header: layout, validation, options, address classification.
//!
//! Clean-room against sing-tun `28b73db` `internal/gtcpip/header/ipv4.go`
//! (field offsets, validation bounds, option grammar) and RFC 791.
//! Zero-copy: [`Ipv4Header`] borrows the incoming datagram bytes.

use crate::checksum;
use crate::error::RipsError;

// Field offsets (RFC 791 page 11 diagram; sing-tun offsets mirror).
const VERS_IHL: usize = 0;
const TOS: usize = 1;
const TOTAL_LEN: usize = 2;
const ID: usize = 4;
const FLAGS_FRAG: usize = 6;
const TTL: usize = 8;
const PROTOCOL: usize = 9;
const CHECKSUM: usize = 10;
const SRC_ADDR: usize = 12;
const DST_ADDR: usize = 16;
const OPTIONS: usize = 20;

/// Minimum size of a valid IPv4 packet (header with no options).
pub const MIN_HEADER_SIZE: usize = 20;
/// Maximum header size (IHL max 15 * 4-byte stride).
pub const MAX_HEADER_SIZE: usize = 60;
/// Largest size of the options area.
pub const MAX_OPTIONS_SIZE: usize = MAX_HEADER_SIZE - MIN_HEADER_SIZE;
/// Maximum payload of a valid IPv4 datagram (RFC 791 section 3.2 design
/// discussion: 65,536 octets total; mirrors the reference bound).
pub const MAX_PAYLOAD_SIZE: usize = 65_536;
/// Minimum datagram every IPv4 host must be able to process (RFC 791
/// section 3.2).
pub const MIN_PROCESSABLE_DATAGRAM_SIZE: usize = 576;
/// Minimum MTU required by IPv4 (RFC 791 section 3.2).
pub const MIN_MTU: usize = 68;
/// Minimum payload bytes of the first fragment when fragmented.
pub const MIN_FRAGMENT_PAYLOAD_SIZE: usize = 8;

/// Flag bit positions inside the 3-bit flags word (`raw >> 13`).
const FLAG_MORE: u8 = 1 << 0;
const FLAG_DONT_FRAG: u8 = 1 << 1;

/// Parsed IPv4 header borrowing the datagram buffer.
///
/// Construct only via [`Ipv4Header::parse`], which validates the full
/// header contract (size, version, IHL, total length); accessors then
/// never fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header<'a> {
    raw: &'a [u8],
}

impl<'a> Ipv4Header<'a> {
    /// Parses and validates an IPv4 header.
    ///
    /// Validation (fail-closed, D-35): at least 20 bytes; version == 4;
    /// IHL*4 in 20..=60; declared total length >= header length and
    /// within the provided buffer.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        if bytes.len() < MIN_HEADER_SIZE {
            return Err(RipsError::Ipv4TooShort {
                needed: MIN_HEADER_SIZE,
                available: bytes.len(),
            });
        }
        let version = bytes[VERS_IHL] >> 4;
        if version != 4 {
            return Err(RipsError::Ipv4BadVersion(version));
        }
        let ihl = bytes[VERS_IHL] & 0x0f;
        let hdr_len = usize::from(ihl) * 4;
        if !(MIN_HEADER_SIZE..=MAX_HEADER_SIZE).contains(&hdr_len) {
            // IHL is 4 bits, so hdr_len <= 60 always; the lower bound
            // is the only reachable rejection, kept explicit for
            // contract clarity.
            return Err(RipsError::Ipv4BadHeaderLength(ihl));
        }
        let total_len = u16::from_be_bytes([bytes[TOTAL_LEN], bytes[TOTAL_LEN + 1]]);
        if total_len < hdr_len as u16 || bytes.len() < total_len as usize {
            return Err(RipsError::Ipv4Truncated {
                needed: hdr_len,
                total_len,
            });
        }
        Ok(Self { raw: bytes })
    }

    /// Version field (always 4 after successful parse).
    #[must_use]
    pub fn version(&self) -> u8 {
        self.raw[VERS_IHL] >> 4
    }

    /// Header length in bytes (IHL * 4).
    #[must_use]
    pub fn header_len(&self) -> usize {
        usize::from(self.raw[VERS_IHL] & 0x0f) * 4
    }

    /// Raw TOS/DSN field.
    #[must_use]
    pub fn tos(&self) -> u8 {
        self.raw[TOS]
    }

    /// DSCP codepoint (top 6 bits of TOS, RFC 2474/3168).
    #[must_use]
    pub fn dscp(&self) -> u8 {
        self.tos() >> 2
    }

    /// ECN capable transport bits (low 2 bits of TOS, RFC 3168).
    #[must_use]
    pub fn ecn(&self) -> u8 {
        self.tos() & 0x03
    }

    /// Total datagram length (header + payload), bytes.
    #[must_use]
    pub fn total_len(&self) -> u16 {
        u16::from_be_bytes([self.raw[TOTAL_LEN], self.raw[TOTAL_LEN + 1]])
    }

    /// Payload length in bytes (total_len - header_len).
    #[must_use]
    pub fn payload_len(&self) -> u16 {
        self.total_len() - self.header_len() as u16
    }

    /// Identification field.
    #[must_use]
    pub fn id(&self) -> u16 {
        u16::from_be_bytes([self.raw[ID], self.raw[ID + 1]])
    }

    /// Raw 3-bit flags word (bit0=More, bit1=DF, bit2=reserved).
    #[must_use]
    pub fn flags(&self) -> u8 {
        (u16::from_be_bytes([self.raw[FLAGS_FRAG], self.raw[FLAGS_FRAG + 1]]) >> 13) as u8
    }

    /// More Fragments flag (RFC 791).
    #[must_use]
    pub fn more_fragments(&self) -> bool {
        self.flags() & FLAG_MORE != 0
    }

    /// Don't Fragment flag (RFC 791).
    #[must_use]
    pub fn dont_fragment(&self) -> bool {
        self.flags() & FLAG_DONT_FRAG != 0
    }

    /// Reserved bit (top bit of the flags word; must be zero on send).
    #[must_use]
    pub fn reserved_bit(&self) -> bool {
        self.flags() & 0x04 != 0
    }

    /// Fragment offset in BYTES (13-bit field * 8, RFC 791). The
    /// offset field is the low 13 bits of the flags/fragment word;
    /// masking first prevents both flag-bit pollution and the << 3
    /// overflow (max 8191 * 8 = 65528 < u16::MAX). The C.6d mutation
    /// corpus caught a 9-bit mask (`0x1ff`) that silently truncated
    /// offsets above 4088 bytes - the 13-bit mask is the pinned RFC
    /// 791 semantics (unit test covers the 512/8191 boundary).
    #[must_use]
    pub fn fragment_offset(&self) -> u16 {
        let raw = u16::from_be_bytes([self.raw[FLAGS_FRAG], self.raw[FLAGS_FRAG + 1]]);
        (raw & 0x1fff) << 3
    }

    /// Time to Live.
    #[must_use]
    pub fn ttl(&self) -> u8 {
        self.raw[TTL]
    }

    /// Protocol number of the payload (IANA protocols).
    #[must_use]
    pub fn protocol(&self) -> u8 {
        self.raw[PROTOCOL]
    }

    /// Checksum field as transmitted.
    #[must_use]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.raw[CHECKSUM], self.raw[CHECKSUM + 1]])
    }

    /// Source address.
    #[must_use]
    pub fn src_addr(&self) -> [u8; 4] {
        [
            self.raw[SRC_ADDR],
            self.raw[SRC_ADDR + 1],
            self.raw[SRC_ADDR + 2],
            self.raw[SRC_ADDR + 3],
        ]
    }

    /// Destination address.
    #[must_use]
    pub fn dst_addr(&self) -> [u8; 4] {
        [
            self.raw[DST_ADDR],
            self.raw[DST_ADDR + 1],
            self.raw[DST_ADDR + 2],
            self.raw[DST_ADDR + 3],
        ]
    }

    /// Header bytes including the checksum field.
    #[must_use]
    pub fn header_bytes(&self) -> &'a [u8] {
        &self.raw[..self.header_len()]
    }

    /// Options area bytes (may be empty).
    #[must_use]
    pub fn options_bytes(&self) -> &'a [u8] {
        &self.raw[OPTIONS..self.header_len()]
    }

    /// Iterates options until End of Options List or end of header.
    ///
    /// Grammar (RFC 791, reference iterator semantics): type 0 (EOL)
    /// and type 1 (NOP) are single-byte; all other options carry a
    /// length octet at offset 1 which must exceed 1 and fit the header;
    /// known types get exact/minimal length checks (Timestamp >= 4,
    /// Record Route >= 3, Router Alert == 4). EOL TERMINATES iteration
    /// (remaining bytes are padding and ignored) - Linux-parity choice,
    /// the reference iterator additionally yields EOL as an item.
    #[must_use]
    pub fn options(&self) -> Ipv4OptionsIterator<'a> {
        Ipv4OptionsIterator {
            buf: self.options_bytes(),
            base: OPTIONS,
            offset: 0,
            done: false,
        }
    }

    /// Payload bytes as declared by total_len (bounded by parse()).
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        &self.raw[self.header_len()..self.total_len() as usize]
    }

    /// Verifies the header checksum (RFC 1071 method: sum over the
    /// whole header including the field must fold to 0xffff).
    #[must_use]
    pub fn verify_checksum(&self) -> bool {
        crate::checksum::verify(self.header_bytes())
    }

    /// Returns [`RipsError::Ipv4ChecksumMismatch`] when the checksum is
    /// wrong, else `Ok(())`.
    pub fn check_checksum(&self) -> Result<(), RipsError> {
        if self.verify_checksum() {
            Ok(())
        } else {
            Err(RipsError::Ipv4ChecksumMismatch {
                computed: crate::checksum::compute(self.header_bytes()),
                expected: self.checksum(),
            })
        }
    }

    /// `true` when this datagram is a fragment (MF set or non-zero
    /// offset), per the reference fragment gate.
    #[must_use]
    pub fn is_fragment(&self) -> bool {
        self.more_fragments() || self.fragment_offset() != 0
    }
}

/// One IPv4 header option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Option<'a> {
    /// Raw type octet.
    pub kind: u8,
    /// Copy flag (bit 0 of type).
    pub copy: bool,
    /// Option number (bits 1..=3 of type).
    pub number: u8,
    /// Option class (bits 4..=5 of type; 00=control, 0=debugging...
    /// RFC 791: class encodes in bits 4-5).
    pub class: u8,
    /// Total option length in bytes (including type and length octets).
    pub length: u8,
    /// Option data (length - 2 bytes).
    pub data: &'a [u8],
}

/// Iterator over IPv4 header options (see [`Ipv4Header::options`]).
#[derive(Debug)]
pub struct Ipv4OptionsIterator<'a> {
    buf: &'a [u8],
    base: usize,
    offset: usize,
    done: bool,
}

impl<'a> Ipv4OptionsIterator<'a> {
    /// Absolute header offset of the current option (for diagnostics).
    #[must_use]
    pub fn current_offset(&self) -> usize {
        self.base + self.offset
    }
}

impl<'a> Iterator for Ipv4OptionsIterator<'a> {
    type Item = Result<Ipv4Option<'a>, RipsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if self.offset >= self.buf.len() {
            self.done = true;
            return None;
        }
        let kind = self.buf[self.offset];
        // Single-byte options: End of List (0) and NOP (1).
        if kind == 0 {
            // EOL terminates; trailing bytes are padding (Linux parity).
            self.done = true;
            return Some(Ok(Ipv4Option {
                kind,
                copy: false,
                number: 0,
                class: 0,
                length: 1,
                data: &[],
            }));
        }
        if kind == 1 {
            let start = self.offset;
            self.offset += 1;
            return Some(Ok(Ipv4Option {
                kind,
                copy: false,
                number: 0,
                class: 0,
                length: 1,
                data: &self.buf[start..start + 1],
            }));
        }
        // Multi-byte options need the length octet.
        if self.offset + 1 >= self.buf.len() {
            // only one byte left for a length-bearing option
            self.done = true;
            return Some(Err(RipsError::Ipv4OptionMalformed {
                offset: self.current_offset(),
                reason: "length octet outside header",
            }));
        }
        let length = self.buf[self.offset + 1];
        if length <= 1 {
            self.done = true;
            return Some(Err(RipsError::Ipv4OptionMalformed {
                offset: self.current_offset(),
                reason: "length below minimum",
            }));
        }
        if usize::from(length) > self.buf.len() - self.offset {
            self.done = true;
            return Some(Err(RipsError::Ipv4OptionMalformed {
                offset: self.current_offset(),
                reason: "option exceeds header",
            }));
        }
        // Known-option length checks (reference semantics).
        let number = (kind >> 3) & 0x07;
        let min_len = match kind {
            68 => 4, // Timestamp (RFC 791)
            7 => 3,  // Record Route (RFC 791)
            0x94 => {
                // Router Alert: type 20 | 0x80 (RFC 2113 section 2.1);
                // exact length 4.
                if length != 4 {
                    self.done = true;
                    return Some(Err(RipsError::Ipv4OptionMalformed {
                        offset: self.current_offset(),
                        reason: "router alert length must be 4",
                    }));
                }
                4
            }
            _ => 2,
        };
        if length < min_len {
            self.done = true;
            return Some(Err(RipsError::Ipv4OptionMalformed {
                offset: self.current_offset(),
                reason: "length below option minimum",
            }));
        }
        let start = self.offset;
        self.offset += usize::from(length);
        Some(Ok(Ipv4Option {
            kind,
            copy: kind & 1 != 0,
            number,
            class: (kind >> 4) & 0x03,
            length,
            data: &self.buf[start + 2..start + usize::from(length)],
        }))
    }
}

// ===================== Address classification =====================

/// `true` for 127.0.0.0/8 loopback (RFC 1122).
#[must_use]
pub fn is_loopback(addr: [u8; 4]) -> bool {
    addr[0] == 127
}

/// `true` for the all-zeroes "this host on this network" address.
#[must_use]
pub fn is_unspecified(addr: [u8; 4]) -> bool {
    addr == [0, 0, 0, 0]
}

/// `true` for 224.0.0.0/4 multicast (first octet 0xe0..=0xef).
#[must_use]
pub fn is_multicast(addr: [u8; 4]) -> bool {
    (0xe0..=0xef).contains(&addr[0])
}

/// `true` for 169.254.0.0/16 link-local unicast (RFC 3927 section 2.1).
#[must_use]
pub fn is_link_local_unicast(addr: [u8; 4]) -> bool {
    addr[0] == 169 && addr[1] == 254
}

/// `true` for 224.0.0.0/24 link-local multicast (RFC 5771 section
/// 3.1: first octet exactly 0xe0, second and third octets zero).
#[must_use]
pub fn is_link_local_multicast(addr: [u8; 4]) -> bool {
    addr[0] == 0xe0 && addr[1] == 0 && addr[2] == 0
}

/// `true` for the limited broadcast address 255.255.255.255.
#[must_use]
pub fn is_broadcast(addr: [u8; 4]) -> bool {
    addr == [0xff, 0xff, 0xff, 0xff]
}

/// `true` for 198.18.0.0/15 benchmarking (RFC 2544 section 7).
#[must_use]
pub fn is_benchmarking(addr: [u8; 4]) -> bool {
    addr[0] == 198 && (18..=19).contains(&addr[1])
}

/// `true` for 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
/// documentation prefixes (RFC 5737).
#[must_use]
pub fn is_documentation(addr: [u8; 4]) -> bool {
    (addr[0] == 192 && addr[1] == 0 && addr[2] == 2)
        || (addr[0] == 198 && addr[1] == 51 && addr[2] == 100)
        || (addr[0] == 203 && addr[1] == 0 && addr[2] == 113)
}

/// `true` for 100.64.0.0/10 shared address space (RFC 6598).
#[must_use]
pub fn is_shared_address_space(addr: [u8; 4]) -> bool {
    addr[0] == 100 && (64..=127).contains(&addr[1])
}

/// `true` for 192.168.0.0/16, 172.16.0.0/12, 10.0.0.0/8 private
/// unicast (RFC 1918).
#[must_use]
pub fn is_private_unicast(addr: [u8; 4]) -> bool {
    (addr[0] == 10)
        || (addr[0] == 172 && (16..=31).contains(&addr[1]))
        || (addr[0] == 192 && addr[1] == 168)
}

// ===================== header encoding (C.7d1) =====================

/// The field set describing an IPv4 fixed header to encode (the
/// additive counterpart of the parser view; C.7d1 contract decision
/// 7). Options are NOT supported: the encoder emits the fixed 20-byte
/// header only (documented limitation — the Aeris wire profile never
/// uses IPv4 options).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeFields {
    /// TOS/DSN field (RFC 791; the Aeris profile uses 0).
    pub tos: u8,
    /// Identification field.
    pub identification: u16,
    /// Don't Fragment flag (the flags/fragment word bit 14; the Aeris
    /// TCP profile sets it — reference `putIPHeader` parity).
    pub df: bool,
    /// Time to Live.
    pub ttl: u8,
    /// Protocol number (IANA).
    pub protocol: u8,
    /// Source address.
    pub src: [u8; 4],
    /// Destination address.
    pub dst: [u8; 4],
}

/// Encodes the fixed IPv4 header into `buf` (at least
/// [`MIN_HEADER_SIZE`] bytes), filling the total-length field with
/// `MIN_HEADER_SIZE + payload_len` and computing the header checksum
/// over the finished header (RFC 791 section 3.1; reference
/// `putIPHeader`/`setIPLength` parity, clean-room).
///
/// Returns the header size (always [`MIN_HEADER_SIZE`]). Fail-closed
/// (D-35): a too-small buffer or a total length beyond the 16-bit
/// field is a typed error; the buffer is left untouched on rejection.
pub fn encode(
    fields: &EncodeFields,
    payload_len: usize,
    buf: &mut [u8],
) -> Result<usize, RipsError> {
    if buf.len() < MIN_HEADER_SIZE {
        return Err(RipsError::Ipv4TooShort {
            needed: MIN_HEADER_SIZE,
            available: buf.len(),
        });
    }
    let total_len = MIN_HEADER_SIZE + payload_len;
    if total_len > usize::from(u16::MAX) {
        return Err(RipsError::Ipv4TotalLengthOverflow { needed: total_len });
    }
    // Clear first (reference parity), then set the fields; the
    // checksum field stays zero while the checksum sums the header.
    buf[..MIN_HEADER_SIZE].fill(0);
    // Version 4; IHL 5 (fixed header only, no options area).
    buf[VERS_IHL] = 0x45;
    buf[TOS] = fields.tos;
    buf[TOTAL_LEN..TOTAL_LEN + 2].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[ID..ID + 2].copy_from_slice(&fields.identification.to_be_bytes());
    // The flags/fragment word: bit 14 = DF (the high byte carries it;
    // the fragment offset stays zero — the encoder never fragments).
    let flags_frag: u16 = if fields.df { 1 << 14 } else { 0 };
    buf[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&flags_frag.to_be_bytes());
    buf[TTL] = fields.ttl;
    buf[PROTOCOL] = fields.protocol;
    buf[SRC_ADDR..SRC_ADDR + 4].copy_from_slice(&fields.src);
    buf[DST_ADDR..DST_ADDR + 4].copy_from_slice(&fields.dst);
    let xsum = checksum::compute(&buf[..MIN_HEADER_SIZE]);
    buf[CHECKSUM..CHECKSUM + 2].copy_from_slice(&xsum.to_be_bytes());
    Ok(MIN_HEADER_SIZE)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Builds a minimal valid IPv4 header with a correct checksum;
    // tests override fields as needed. The options area is padded to
    // the 4-byte stride (IHL granularity) with zeroes - reaching such
    // a zero byte the iterator surfaces it as EOL and stops.
    fn build_header(opts: &[u8]) -> Vec<u8> {
        let padded = opts.len().div_ceil(4) * 4;
        let hdr_len = 20 + padded;
        let mut b = vec![0u8; hdr_len];
        // Version 4; IHL counts 4-byte WORDS (hdr_len / 4), not bytes.
        b[VERS_IHL] = 0x40 | ((hdr_len / 4) as u8);
        b[TOTAL_LEN..TOTAL_LEN + 2].copy_from_slice(&(hdr_len as u16).to_be_bytes());
        b[ID..ID + 2].copy_from_slice(&0x1234u16.to_be_bytes());
        b[TTL] = 64;
        b[PROTOCOL] = 6; // TCP
        b[SRC_ADDR..SRC_ADDR + 4].copy_from_slice(&[10, 0, 0, 1]);
        b[DST_ADDR..DST_ADDR + 4].copy_from_slice(&[10, 0, 0, 2]);
        b[OPTIONS..OPTIONS + opts.len()].copy_from_slice(opts);
        let c = crate::checksum::compute(&b[..hdr_len]);
        b[CHECKSUM..CHECKSUM + 2].copy_from_slice(&c.to_be_bytes());
        b
    }

    #[test]
    fn parse_minimal_header() {
        let b = build_header(&[]);
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.version(), 4);
        assert_eq!(h.header_len(), 20);
        assert_eq!(h.total_len(), 20);
        assert_eq!(h.payload_len(), 0);
        assert_eq!(h.id(), 0x1234);
        assert_eq!(h.ttl(), 64);
        assert_eq!(h.protocol(), 6);
        assert_eq!(h.src_addr(), [10, 0, 0, 1]);
        assert_eq!(h.dst_addr(), [10, 0, 0, 2]);
        assert!(h.payload().is_empty());
        assert!(h.options_bytes().is_empty());
        assert!(h.verify_checksum());
        assert!(h.check_checksum().is_ok());
        assert!(!h.is_fragment());
    }

    #[test]
    fn parse_rejects_short_buffer() {
        let e = Ipv4Header::parse(&[0x45, 0x00]).unwrap_err();
        assert_eq!(
            e,
            RipsError::Ipv4TooShort {
                needed: 20,
                available: 2
            }
        );
    }

    #[test]
    fn parse_rejects_bad_version() {
        let mut b = build_header(&[]);
        b[VERS_IHL] = 0x65; // version 6
        assert_eq!(
            Ipv4Header::parse(&b).unwrap_err(),
            RipsError::Ipv4BadVersion(6)
        );
        // Version 0 also rejected.
        let mut b0 = build_header(&[]);
        b0[VERS_IHL] = 0x05;
        assert_eq!(
            Ipv4Header::parse(&b0).unwrap_err(),
            RipsError::Ipv4BadVersion(0)
        );
    }

    #[test]
    fn parse_rejects_short_ihl() {
        let mut b = build_header(&[]);
        b[VERS_IHL] = 0x44; // IHL 4 -> 16 bytes < 20
        assert_eq!(
            Ipv4Header::parse(&b).unwrap_err(),
            RipsError::Ipv4BadHeaderLength(4)
        );
        // IHL 0 also rejected.
        let mut b0 = build_header(&[]);
        b0[VERS_IHL] = 0x40;
        assert_eq!(
            Ipv4Header::parse(&b0).unwrap_err(),
            RipsError::Ipv4BadHeaderLength(0)
        );
    }

    #[test]
    fn parse_rejects_total_len_below_header() {
        let mut b = build_header(&[]);
        b[TOTAL_LEN..TOTAL_LEN + 2].copy_from_slice(&10u16.to_be_bytes());
        // Recompute checksum over mutated header to isolate the length
        // check from checksum concerns (parse does not verify it).
        let c = crate::checksum::compute(&b[..20]);
        b[CHECKSUM..CHECKSUM + 2].copy_from_slice(&c.to_be_bytes());
        assert_eq!(
            Ipv4Header::parse(&b).unwrap_err(),
            RipsError::Ipv4Truncated {
                needed: 20,
                total_len: 10
            }
        );
    }

    #[test]
    fn parse_rejects_buffer_shorter_than_total_len() {
        let mut b = build_header(&[]);
        b[TOTAL_LEN..TOTAL_LEN + 2].copy_from_slice(&100u16.to_be_bytes());
        let c = crate::checksum::compute(&b[..20]);
        b[CHECKSUM..CHECKSUM + 2].copy_from_slice(&c.to_be_bytes());
        assert_eq!(
            Ipv4Header::parse(&b).unwrap_err(),
            RipsError::Ipv4Truncated {
                needed: 20,
                total_len: 100
            }
        );
    }

    #[test]
    fn parse_accepts_options_in_header() {
        // Two NOP options then EOL, padded to 4-byte stride.
        let opts = [1u8, 1, 0, 0];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.header_len(), 24);
        assert_eq!(h.total_len(), 24);
        let collected: Vec<_> = h.options().collect();
        assert_eq!(collected.len(), 3);
        assert!(collected[0].as_ref().unwrap().kind == 1);
        assert!(collected[1].as_ref().unwrap().kind == 1);
        assert_eq!(collected[2].as_ref().unwrap().kind, 0); // EOL terminates
        assert!(h.verify_checksum());
    }

    #[test]
    fn tos_dscp_ecn_split() {
        let mut b = build_header(&[]);
        b[TOS] = 0b10110100; // DSCP 0b101101 = 45, ECN 0b00
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.dscp(), 45);
        assert_eq!(h.ecn(), 0);
        b[TOS] = 0b00000011;
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.dscp(), 0);
        assert_eq!(h.ecn(), 3);
    }

    #[test]
    fn flags_and_fragment_fields() {
        let mut b = build_header(&[]);
        // MF set, DF clear, offset 0.
        b[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&(1u16 << 13).to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert!(h.more_fragments());
        assert!(!h.dont_fragment());
        assert!(!h.reserved_bit());
        assert_eq!(h.fragment_offset(), 0);
        assert!(h.is_fragment());
        // DF set, MF clear, offset units 23 -> 23 * 8 = 184 bytes.
        b[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&((1u16 << 14) | 23).to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert!(!h.more_fragments());
        assert!(h.dont_fragment());
        assert_eq!(h.fragment_offset(), 184);
        assert!(h.is_fragment());
        // Reserved bit visible.
        b[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&(1u16 << 15).to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert!(h.reserved_bit());
        // 13-bit offset domain boundaries (C.6d mutation corpus finding:
        // a 9-bit mask truncated everything above 4088 bytes). Units
        // 512 is the first value invisible to a 9-bit mask; units 8191
        // is the field ceiling (8191 * 8 = 65528 < u16::MAX).
        b[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&512u16.to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.fragment_offset(), 4096);
        assert!(h.is_fragment());
        b[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&8191u16.to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.fragment_offset(), 65528);
        assert!(h.is_fragment());
        // The full word with all flags set keeps the offset intact.
        b[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&0xffffu16.to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.flags(), 7);
        assert!(h.more_fragments() && h.dont_fragment() && h.reserved_bit());
        assert_eq!(h.fragment_offset(), 65528);
        // Clean datagram.
        b[FLAGS_FRAG..FLAGS_FRAG + 2].copy_from_slice(&0u16.to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert!(!h.is_fragment());
        assert_eq!(h.flags(), 0);
    }

    #[test]
    fn checksum_mismatch_detected() {
        let mut b = build_header(&[]);
        b[CHECKSUM] ^= 0xff;
        let h = Ipv4Header::parse(&b).expect("parse");
        assert!(!h.verify_checksum());
        let e = h.check_checksum().unwrap_err();
        assert!(matches!(e, RipsError::Ipv4ChecksumMismatch { .. }));
        // All-zeroes checksum over a non-zero header is invalid.
        let mut b2 = build_header(&[]);
        b2[CHECKSUM..CHECKSUM + 2].copy_from_slice(&0u16.to_be_bytes());
        let h2 = Ipv4Header::parse(&b2).expect("parse");
        assert!(!h2.verify_checksum());
    }

    #[test]
    fn payload_bounded_by_total_len() {
        let opts: Vec<u8> = vec![0u8; 4]; // padding after EOL
        let mut b = build_header(&opts);
        // Add 10 payload bytes beyond total_len declaration... first
        // set total_len to header+10.
        let hdr_len: usize = 24;
        b[TOTAL_LEN..TOTAL_LEN + 2].copy_from_slice(&((hdr_len + 10) as u16).to_be_bytes());
        b.resize(hdr_len + 10, 0xab);
        let c = crate::checksum::compute(&b[..hdr_len]);
        b[CHECKSUM..CHECKSUM + 2].copy_from_slice(&c.to_be_bytes());
        let h = Ipv4Header::parse(&b).expect("parse");
        assert_eq!(h.payload().len(), 10);
        assert!(h.payload().iter().all(|&x| x == 0xab));
    }

    // ===================== Options grammar =====================

    #[test]
    fn options_eol_terminates_and_padding_ignored() {
        // EOL followed by garbage padding: iteration stops at EOL.
        let opts = [0u8, 0xde, 0xad];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert_eq!(items.len(), 1);
        let o = items[0].as_ref().unwrap();
        assert_eq!(o.kind, 0);
        assert_eq!(o.length, 1);
        assert!(o.data.is_empty());
    }

    #[test]
    fn options_nop_multi() {
        // Three NOPs; the zero stride padding after them surfaces as
        // a trailing EOL item (iteration then stops).
        let opts = [1u8, 1, 1];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert_eq!(items.len(), 4);
        for item in &items[..3] {
            let o = item.as_ref().unwrap();
            assert_eq!(o.kind, 1);
            assert_eq!(o.length, 1);
        }
        assert_eq!(items[3].as_ref().unwrap().kind, 0); // EOL
    }

    #[test]
    fn options_generic_with_copy_and_class() {
        // Timestamp (type 68): the reference identifies known options
        // purely by the full type octet, so assert kind == 68 plus
        // the decoded copy/number/class fields. Zero stride padding
        // after the option surfaces as a trailing EOL item.
        let opts: Vec<u8> = vec![68, 5, 0, 0, 0]; // type, len=5, 3 data bytes
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert_eq!(items.len(), 2);
        let o = items[0].as_ref().unwrap();
        assert_eq!(o.kind, 68);
        assert_eq!(o.length, 5);
        assert_eq!(o.data.len(), 3);
        // 68 = 0b0100_0100: copy = bit0 = 0; number = (68 >> 3) & 7
        // = 8 & 7 = 0; class = (68 >> 4) & 3 = 4 & 3 = 0.
        assert!(!o.copy);
        assert_eq!(o.number, 0);
        assert_eq!(o.class, 0);
        // Trailing zero padding -> EOL terminates.
        assert_eq!(items[1].as_ref().unwrap().kind, 0);
    }

    #[test]
    fn options_copy_flag_decoded() {
        // Router Alert with copy bit set: 20 | 0x80 = 0x94 (copy = 0).
        // Copy-bit variant: 20 | 1 = 0x15.
        let opts = [0x15u8, 4, 0, 0];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        let o = items[0].as_ref().unwrap();
        assert_eq!(o.kind, 0x15);
        assert!(o.copy);
        assert_eq!(o.number, 2); // (0x15 >> 3) & 7 = 2
        assert_eq!(o.length, 4);
    }

    #[test]
    fn options_router_alert_exact_length() {
        // Type 0x94 with wrong length -> malformed.
        let opts = [0x94u8, 5, 0, 0, 0];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert!(items[0].is_err());
        let e = items[0].as_ref().unwrap_err();
        assert!(matches!(
            e,
            RipsError::Ipv4OptionMalformed {
                reason: "router alert length must be 4",
                ..
            }
        ));
        // Correct length passes.
        let opts2 = [0x94u8, 4, 0, 0];
        let b2 = build_header(&opts2);
        let h2 = Ipv4Header::parse(&b2).expect("parse");
        let items2: Vec<_> = h2.options().collect();
        assert!(items2[0].as_ref().unwrap().kind == 0x94);
    }

    #[test]
    fn options_timestamp_min_length() {
        // Timestamp (68) with length 3 < 4 -> malformed.
        let opts = [68u8, 3, 0];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert!(matches!(
            items[0],
            Err(RipsError::Ipv4OptionMalformed {
                reason: "length below option minimum",
                ..
            })
        ));
    }

    #[test]
    fn options_record_route_min_length() {
        // Record Route (7) with length 2 < 3 -> malformed.
        let opts = [7u8, 2, 0];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert!(matches!(
            items[0],
            Err(RipsError::Ipv4OptionMalformed { .. })
        ));
        // Length 3 passes.
        let opts2 = [7u8, 3, 0];
        let b2 = build_header(&opts2);
        let h2 = Ipv4Header::parse(&b2).expect("parse");
        let items2: Vec<_> = h2.options().collect();
        assert!(items2[0].is_ok());
    }

    #[test]
    fn options_length_below_minimum() {
        // Type 0x02 (number 0, class 0, copy 0 - reserved number) with
        // length 1 -> malformed ("length below minimum").
        let opts = [0x02u8, 1];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert!(matches!(
            items[0],
            Err(RipsError::Ipv4OptionMalformed {
                reason: "length below minimum",
                ..
            })
        ));
    }

    #[test]
    fn options_length_octet_missing() {
        // A length-bearing type byte in the LAST position of the
        // options area: the length octet falls outside the header ->
        // malformed, not a panic. Area (4 bytes): [type 0x02, len 3,
        // data 0xaa, type 0x02 (last byte, no length octet after)].
        let opts = [0x02u8, 0x03, 0xaa, 0x02];
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert_eq!(items.len(), 2);
        assert!(items[0].is_ok());
        assert!(matches!(
            items[1],
            Err(RipsError::Ipv4OptionMalformed {
                reason: "length octet outside header",
                ..
            })
        ));
    }

    #[test]
    fn options_exceed_header() {
        // Length claiming beyond the header area.
        let opts = [0x02u8, 10]; // length 10 but options area is 2
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let items: Vec<_> = h.options().collect();
        assert!(matches!(
            items[0],
            Err(RipsError::Ipv4OptionMalformed {
                reason: "option exceeds header",
                ..
            })
        ));
    }

    #[test]
    fn options_offsets_reported() {
        let opts = [1u8, 0x02, 0x00]; // NOP at 20, then type@21 len 2
        let b = build_header(&opts);
        let h = Ipv4Header::parse(&b).expect("parse");
        let mut it = h.options();
        assert_eq!(it.current_offset(), 20);
        let _ = it.next();
        assert_eq!(it.current_offset(), 21);
        let _ = it.next();
        assert!(it.next().is_none());
    }

    // ===================== Classification =====================

    #[test]
    fn classify_loopback() {
        assert!(is_loopback([127, 0, 0, 1]));
        assert!(is_loopback([127, 255, 255, 254]));
        assert!(!is_loopback([126, 0, 0, 1]));
        assert!(!is_loopback([128, 0, 0, 1]));
    }

    #[test]
    fn classify_unspecified() {
        assert!(is_unspecified([0, 0, 0, 0]));
        assert!(!is_unspecified([0, 0, 0, 1]));
    }

    #[test]
    fn classify_multicast() {
        assert!(is_multicast([0xe0, 0, 0, 0]));
        assert!(is_multicast([0xef, 0xff, 0xff, 0xff]));
        assert!(is_multicast([0xe0, 0, 0, 1])); // all systems
        assert!(is_multicast([0xe0, 0, 0, 2])); // all routers
        assert!(!is_multicast([0xdf, 0xff, 0xff, 0xff]));
        assert!(!is_multicast([0xf0, 0, 0, 0]));
    }

    #[test]
    fn classify_link_local() {
        assert!(is_link_local_unicast([169, 254, 0, 1]));
        assert!(!is_link_local_unicast([169, 253, 0, 1]));
        assert!(!is_link_local_unicast([168, 254, 0, 1]));
        assert!(is_link_local_multicast([0xe0, 0, 0, 1]));
        assert!(!is_link_local_multicast([0xe0, 0, 1, 0]));
        assert!(!is_link_local_multicast([0xe1, 0, 0, 0]));
    }

    #[test]
    fn classify_broadcast() {
        assert!(is_broadcast([0xff, 0xff, 0xff, 0xff]));
        assert!(!is_broadcast([0xff, 0xff, 0xff, 0xfe]));
    }

    #[test]
    fn classify_special_purposes() {
        assert!(is_benchmarking([198, 18, 0, 0]));
        assert!(is_benchmarking([198, 19, 255, 255]));
        assert!(!is_benchmarking([198, 17, 0, 0]));
        assert!(is_documentation([192, 0, 2, 1]));
        assert!(is_documentation([198, 51, 100, 1]));
        assert!(is_documentation([203, 0, 113, 1]));
        assert!(!is_documentation([192, 0, 3, 1]));
        assert!(is_shared_address_space([100, 64, 0, 0]));
        assert!(is_shared_address_space([100, 127, 255, 255]));
        assert!(!is_shared_address_space([100, 63, 255, 255]));
        assert!(!is_shared_address_space([100, 128, 0, 0]));
    }

    #[test]
    fn classify_private_unicast() {
        assert!(is_private_unicast([10, 0, 0, 0]));
        assert!(is_private_unicast([10, 255, 255, 255]));
        assert!(is_private_unicast([172, 16, 0, 0]));
        assert!(is_private_unicast([172, 31, 255, 255]));
        assert!(!is_private_unicast([172, 15, 0, 0]));
        assert!(!is_private_unicast([172, 32, 0, 0]));
        assert!(is_private_unicast([192, 168, 0, 0]));
        assert!(!is_private_unicast([192, 169, 0, 0]));
    }

    // Constants contract.
    #[test]
    fn constants_match_reference() {
        assert_eq!(MIN_HEADER_SIZE, 20);
        assert_eq!(MAX_HEADER_SIZE, 60);
        assert_eq!(MAX_OPTIONS_SIZE, 40);
        assert_eq!(MAX_PAYLOAD_SIZE, 65_536);
        assert_eq!(MIN_PROCESSABLE_DATAGRAM_SIZE, 576);
        assert_eq!(MIN_MTU, 68);
        assert_eq!(MIN_FRAGMENT_PAYLOAD_SIZE, 8);
    }

    // ===================== Encoding (C.7d1) =====================

    fn encode_fields() -> EncodeFields {
        EncodeFields {
            tos: 0,
            identification: 0x1234,
            df: true,
            ttl: 64,
            protocol: 6,
            src: [192, 0, 2, 1],
            dst: [198, 51, 100, 2],
        }
    }

    #[test]
    fn encode_writes_the_fixed_header_with_checksum() {
        let mut buf = [0u8; 40];
        let n = encode(&encode_fields(), 20, &mut buf).expect("encode");
        assert_eq!(n, 20);
        // Version 4, IHL 5.
        assert_eq!(buf[0], 0x45);
        assert_eq!(buf[1], 0); // TOS
        // Total length = 20 + 20.
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 40);
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 0x1234);
        // DF set (bit 14 of the flags/fragment word), offset zero.
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1 << 14);
        assert_eq!(buf[8], 64); // TTL
        assert_eq!(buf[9], 6); // protocol
        assert_eq!(&buf[12..16], &[192, 0, 2, 1]);
        assert_eq!(&buf[16..20], &[198, 51, 100, 2]);
        // The checksum verifies over the whole header (RFC 1071
        // verification property: the fold equals 0xffff).
        assert!(checksum::verify(&buf[..20]));
        // The parser accepts the encoded header and reads it back.
        // The declared total length spans the payload area too (the
        // parser validates it against the provided buffer), so the
        // roundtrip parses header + the zeroed payload room.
        let h = Ipv4Header::parse(&buf[..40]).expect("parse roundtrip");
        assert_eq!(h.header_len(), 20);
        assert_eq!(h.total_len(), 40);
        assert_eq!(h.payload_len(), 20);
        assert_eq!(h.id(), 0x1234);
        assert_eq!(h.ttl(), 64);
        assert_eq!(h.protocol(), 6);
        assert_eq!(h.src_addr(), [192, 0, 2, 1]);
        assert_eq!(h.dst_addr(), [198, 51, 100, 2]);
        assert!(h.dont_fragment()); // DF visible through the accessor
        assert!(!h.is_fragment());
        assert!(h.verify_checksum());
    }

    #[test]
    fn encode_without_df_clears_the_flag() {
        let fields = EncodeFields {
            df: false,
            ..encode_fields()
        };
        let mut buf = [0u8; 20];
        encode(&fields, 0, &mut buf).expect("encode");
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 20);
        assert!(checksum::verify(&buf[..20]));
    }

    #[test]
    fn encode_rejects_a_small_buffer_without_touching_it() {
        let mut buf = [0xaa; 19];
        let err = encode(&encode_fields(), 0, &mut buf).expect_err("too small");
        assert!(matches!(
            err,
            RipsError::Ipv4TooShort {
                needed: 20,
                available: 19
            }
        ));
        // Fail-closed: the buffer is untouched on rejection.
        assert!(buf.iter().all(|&b| b == 0xaa));
    }

    #[test]
    fn encode_rejects_total_length_overflow() {
        let mut buf = [0u8; 20];
        let err = encode(&encode_fields(), usize::from(u16::MAX), &mut buf).expect_err("overflow");
        assert!(matches!(
            err,
            RipsError::Ipv4TotalLengthOverflow { needed }
            if needed == 20 + usize::from(u16::MAX)
        ));
        // The boundary value itself encodes (total length exactly
        // 65535: payload 65515).
        encode(&encode_fields(), usize::from(u16::MAX) - 20, &mut buf).expect("boundary");
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), u16::MAX);
    }

    #[test]
    fn encode_checksum_covers_address_changes() {
        // Two headers differing only in the destination address carry
        // different checksums (the checksum coverage contract).
        let a = EncodeFields {
            dst: [1, 1, 1, 1],
            ..encode_fields()
        };
        let b = EncodeFields {
            dst: [8, 8, 8, 8],
            ..encode_fields()
        };
        let mut buf_a = [0u8; 20];
        let mut buf_b = [0u8; 20];
        encode(&a, 0, &mut buf_a).expect("encode a");
        encode(&b, 0, &mut buf_b).expect("encode b");
        assert_ne!(buf_a[10..12], buf_b[10..12]);
    }
}
