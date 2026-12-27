//! Packet dissection — parity with `proto_dissect_l3l4` / `proto_check_*`
//! / `proto_skip_*` (zapret2 `darkmagic.c` @ `b2be05b5b98`).
//!
//! Clean room (D-26/D-40): no upstream code copied — an independent
//! transcription of the parse semantics. The reference keeps a zero-copy
//! `struct dissect` of raw pointers into the packet and mutates headers
//! in place (checksum fix, `reverse_ip/tcp`). Safe Rust cannot mutate
//! through a shared borrow, so [`Dissect`] is a borrowed view (offsets +
//! parsed scalars); the mutation layer (checksum fix / mod-buffer
//! reconstruction) is a separate pipeline concern (slice 10e unit 6).
//!
//! Parity notes (divergences documented, D-36 discipline):
//!
//! 1. **Fragment offset byte order.** The reference computes the IPv4
//!    offset as `(ntohs(ip_off) & IP_OFFMASK) << 3` (swap → mask →
//!    shift) but the IPv6 offset as `ntohs(offlg & IP6F_OFF_MASK)`
//!    (mask → swap, no shift). The two orders are NOT equivalent on a
//!    little-endian host. Aeris transcribes the *semantic* intent for
//!    both families — the fragment offset in BYTES — i.e. IPv6 uses
//!    `(from_be(offlg) & IP6F_OFF_MASK)`, matching the IPv4 lane. This
//!    is a deliberate divergence from the reference's IPv6 quirk; it is
//!    flagged here and unit-tested (see [`Dissect::frag_off`]).
//! 2. **`no_payload_check`.** Mirrors the reference flag: when false the
//!    payload-length validators (`check_ipv4_payload`,
//!    `check_ipv6_payload`, `check_udp_payload`) gate the branch; a
//!    truncated packet then falls through to "invalid" exactly like the
//!    reference.

/// IPv4 fixed header length (bytes).
const IPV4_HDR_LEN: usize = 20;
/// IPv6 fixed header length (bytes).
const IPV6_HDR_LEN: usize = 40;
/// TCP fixed header length (bytes).
const TCP_HDR_LEN: usize = 20;
/// UDP header length (bytes).
const UDP_HDR_LEN: usize = 8;
/// ICMPv4/icmpv6 common header length (`struct icmp46`, bytes).
const ICMP_HDR_LEN: usize = 8;

// IPPROTO_* (IANA). Only the values the dissection branches need.
const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_AH: u8 = 51;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_NONE: u8 = 59;
const IPPROTO_DSTOPTS: u8 = 60;
const IPPROTO_MH: u8 = 135;
const IPPROTO_HIP: u8 = 140;
const IPPROTO_SHIM6: u8 = 141;

/// IPv4 fragment-offset mask (13 bits) and More-Fragments flag.
const IP_OFFMASK: u16 = 0x1FFF;
const IP_MF: u16 = 0x2000;
/// IPv6 fragment-offset mask (13 bits << 3) and More-Fragments flag.
const IP6F_OFF_MASK: u16 = 0xFFF8;
const IP6F_MORE_FRAG: u16 = 0x0001;

/// Address family of a dissected packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Family {
    /// Not IPv4 / not IPv6 (garbage, or an invalid header chain).
    #[default]
    None,
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// Parsed packet view — parity `struct dissect` (darkmagic.h:191).
///
/// Borrows the packet buffer; stores structural offsets and scalars.
/// Header field accessors read through the borrow at the computed
/// offsets (no heap copies — the zero-copy intent of the reference).
#[derive(Debug, Clone, Copy)]
pub struct Dissect<'a> {
    data: &'a [u8],
    family: Family,
    /// L4 protocol number after the L3 walk (0 = none / invalid).
    proto: u8,
    /// Bytes consumed by L3 (fixed header + options / extension headers).
    l3_len: usize,
    /// Bytes consumed by the L4 header (0 when fragmented or no L4 parse).
    l4_len: usize,
    /// Remaining length after L3 (L4 header + payload), clamped as the
    /// reference clamps by the declared IP length.
    transport_len: usize,
    /// True when the packet is a (non-initial) fragment.
    frag: bool,
    /// Fragment offset in bytes (semantic intent — see module note 1).
    frag_off: u16,
}

impl<'a> Dissect<'a> {
    /// An empty view (parity: the reference `memset`s then leaves
    /// `data_pkt`/`len_pkt` set; everything else zero).
    fn empty(data: &'a [u8]) -> Self {
        Self {
            data,
            family: Family::None,
            proto: 0,
            l3_len: 0,
            l4_len: 0,
            transport_len: 0,
            frag: false,
            frag_off: 0,
        }
    }

    /// Parse L3+L4 — parity `proto_dissect_l3l4` (darkmagic.c:556).
    ///
    /// `no_payload_check` skips the payload-length validators (the
    /// reference uses it for partial / attached buffers, desync.c:2105).
    pub fn parse(data: &'a [u8], no_payload_check: bool) -> Self {
        let mut dis = Self::empty(data);
        let mut len = data.len();

        if Self::check_ipv4(data) && (no_payload_check || Self::check_ipv4_payload(data)) {
            // --- IPv4 lane ---
            dis.family = Family::V4;
            dis.proto = data[9]; // ip_p
            let iplen = u16::from_be_bytes([data[2], data[3]]) as usize; // ip_len
            if iplen < len {
                len = iplen;
            }
            let off = (data[0] & 0x0F) as usize * 4; // ip_hl << 2
            let ip_off = u16::from_be_bytes([data[6], data[7]]);
            dis.frag_off = (ip_off & IP_OFFMASK) << 3;
            dis.frag = (ip_off & (IP_OFFMASK | IP_MF)) != 0;
            dis.l3_len = off;
            len -= off;
        } else if Self::check_ipv6(data) && (no_payload_check || Self::check_ipv6_payload(data)) {
            // --- IPv6 lane ---
            let plen = u16::from_be_bytes([data[4], data[5]]) as usize; // ip6_plen
            let iplen = plen + IPV6_HDR_LEN;
            if iplen < len {
                len = iplen;
            }
            let walk = Self::skip_ipv6(data, len);
            dis.proto = walk.proto;
            dis.frag = walk.frag;
            dis.frag_off = walk.frag_off;
            dis.l3_len = walk.consumed;
            len = walk.remaining;
            if !walk.ok {
                // parity: the reference resets ip6/proto/len_l3/frag and
                // returns — modelled as Family::None with zeroed fields.
                return Self::empty(data);
            }
            dis.family = Family::V6;
        } else {
            // not IPv4 / IPv6 (or payload check failed) — empty view.
            return dis;
        }

        dis.transport_len = len;
        dis.l4_len = 0;

        // L4 parse only for non-fragments (parity darkmagic.c:605).
        if !dis.frag {
            let l3 = dis.l3_len;
            // Safe: l3 + len <= data.len() by the clamps above.
            let l4 = &dis.data[l3..l3 + len];
            if dis.proto == IPPROTO_TCP && Self::check_tcp(l4) {
                dis.l4_len = (l4[12] >> 4) as usize * 4; // th_off << 2
            } else if dis.proto == IPPROTO_UDP
                && Self::check_udp(l4)
                && (no_payload_check || Self::check_udp_payload(l4))
            {
                dis.l4_len = UDP_HDR_LEN;
            } else if (dis.proto == IPPROTO_ICMP || dis.proto == IPPROTO_ICMPV6)
                && Self::check_icmp(l4)
            {
                dis.l4_len = ICMP_HDR_LEN;
            }
        }

        dis
    }

    // -- validation helpers (parity proto_check_*) --------------------

    fn check_ipv4(data: &[u8]) -> bool {
        if data.len() < IPV4_HDR_LEN {
            return false;
        }
        if data[0] >> 4 != 4 {
            return false;
        }
        let iplen = u16::from_be_bytes([data[2], data[3]]) as usize;
        let off = (data[0] & 0x0F) as usize * 4;
        off >= IPV4_HDR_LEN && iplen >= off && data.len() >= off
    }

    fn check_ipv4_payload(data: &[u8]) -> bool {
        data.len() >= u16::from_be_bytes([data[2], data[3]]) as usize
    }

    fn check_ipv6(data: &[u8]) -> bool {
        data.len() >= IPV6_HDR_LEN && (data[0] & 0xF0) == 0x60
    }

    fn check_ipv6_payload(data: &[u8]) -> bool {
        let plen = u16::from_be_bytes([data[4], data[5]]) as usize;
        data.len() >= plen + IPV6_HDR_LEN
    }

    fn check_tcp(l4: &[u8]) -> bool {
        if l4.len() < TCP_HDR_LEN {
            return false;
        }
        let off = (l4[12] >> 4) as usize * 4;
        off >= TCP_HDR_LEN && l4.len() >= off
    }

    fn check_udp(l4: &[u8]) -> bool {
        l4.len() >= UDP_HDR_LEN
    }

    fn check_udp_payload(l4: &[u8]) -> bool {
        let l = u16::from_be_bytes([l4[4], l4[5]]) as usize;
        l >= UDP_HDR_LEN && l4.len() >= l
    }

    fn check_icmp(l4: &[u8]) -> bool {
        l4.len() >= ICMP_HDR_LEN
    }

    /// IPv6 extension-header walk — parity `proto_skip_ipv6`
    /// (darkmagic.c:443). Returns the final protocol, fragment state,
    /// total consumed bytes, remaining length and validity.
    fn skip_ipv6(data: &[u8], mut len: usize) -> V6Walk {
        let mut walk = V6Walk {
            // proto_type starts at the base header's next-header field.
            proto: data[6],
            frag: false,
            frag_off: 0,
            consumed: IPV6_HDR_LEN,
            remaining: 0,
            ok: false,
        };
        let plen = u16::from_be_bytes([data[4], data[5]]) as usize;
        // skip base header
        len = len.saturating_sub(IPV6_HDR_LEN);
        if plen < len {
            len = plen;
        }
        walk.remaining = len;
        let mut header_type = data[6]; // ip6_nxt
        loop {
            let hdrlen;
            match header_type {
                IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS | IPPROTO_MH | IPPROTO_HIP
                | IPPROTO_SHIM6 => {
                    if len < 2 {
                        return walk; // error (ok=false)
                    }
                    hdrlen = 8 + ((data[walk.consumed + 1] as usize) << 3);
                }
                IPPROTO_FRAGMENT => {
                    hdrlen = 8;
                    if len < hdrlen {
                        return walk; // error
                    }
                    // parity semantic intent (module note 1): offset in bytes
                    let offlg =
                        u16::from_be_bytes([data[walk.consumed + 2], data[walk.consumed + 3]]);
                    walk.frag_off = offlg & IP6F_OFF_MASK;
                    walk.frag = (offlg & (IP6F_OFF_MASK | IP6F_MORE_FRAG)) != 0;
                }
                IPPROTO_AH => {
                    if len < 2 {
                        return walk; // error
                    }
                    // length in 32-bit words minus 2 → hdrlen = 8 + (word << 2)
                    hdrlen = 8 + ((data[walk.consumed + 1] as usize) << 2);
                }
                _ => {
                    // meaningful payload (tcp/udp/icmp/exotic) — stop.
                    walk.proto = header_type;
                    walk.ok = true;
                    return walk;
                }
            }
            if len < hdrlen {
                return walk; // error
            }
            // next header = first byte of the current extension header
            header_type = data[walk.consumed];
            walk.proto = header_type;
            len -= hdrlen;
            walk.consumed += hdrlen;
            walk.remaining = len;
            if walk.frag && walk.frag_off != 0 {
                // not the first fragment — stop analyzing the chain.
                walk.ok = true;
                return walk;
            }
            if len == 0 {
                break;
            }
        }
        // known extension header ends the packet; valid iff next == NONE.
        walk.ok = header_type == IPPROTO_NONE;
        walk
    }

    // -- accessors (read through the borrow) --------------------------

    /// The whole packet buffer (parity `data_pkt`).
    #[inline]
    pub fn packet(&self) -> &'a [u8] {
        self.data
    }

    /// Packet length as seen by the dissector (parity `len_pkt`, clamped
    /// to the declared IP length).
    #[inline]
    pub fn len_pkt(&self) -> usize {
        // The reference clamps len_pkt to iplen inside the lanes; the
        // clamped value equals l3_len + transport_len.
        if self.family == Family::None {
            self.data.len()
        } else {
            self.l3_len.saturating_add(self.transport_len)
        }
    }

    #[inline]
    pub fn family(&self) -> Family {
        self.family
    }

    /// L4 protocol number (0 = none / invalid / fragmented past L3).
    #[inline]
    pub fn proto(&self) -> u8 {
        self.proto
    }

    #[inline]
    pub fn is_frag(&self) -> bool {
        self.frag
    }

    /// Fragment offset in bytes (semantic intent — module note 1).
    #[inline]
    pub fn frag_off(&self) -> u16 {
        self.frag_off
    }

    /// Bytes consumed by the L3 header (fixed + options/exthdrs).
    #[inline]
    pub fn l3_len(&self) -> usize {
        self.l3_len
    }

    /// Bytes consumed by the L4 header (0 when fragmented / no L4).
    #[inline]
    pub fn l4_len(&self) -> usize {
        self.l4_len
    }

    /// Remaining length after L3 (L4 + payload).
    #[inline]
    pub fn transport_len(&self) -> usize {
        self.transport_len
    }

    /// The L4 header slice (empty when fragmented or no L4 parse).
    #[inline]
    pub fn l4(&self) -> &'a [u8] {
        if self.l4_len == 0 {
            &[]
        } else {
            let s = self.l3_len;
            &self.data[s..s + self.l4_len]
        }
    }

    /// The transport payload (parity `data_payload`/`len_payload`).
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        let start = self.l3_len + self.l4_len;
        let end = self.l3_len + self.transport_len;
        if start >= end || end > self.data.len() {
            &[]
        } else {
            &self.data[start..end]
        }
    }

    /// IPv4 identification field (parity `ip_id`, exposed to Lua in the
    /// reference). `None` for IPv6 / invalid.
    #[inline]
    pub fn ip_id(&self) -> Option<u16> {
        if self.family == Family::V4 && self.data.len() >= 4 {
            Some(u16::from_be_bytes([self.data[4], self.data[5]]))
        } else {
            None
        }
    }

    /// IPv4 TTL / IPv6 hop limit. `None` for invalid.
    #[inline]
    pub fn ttl(&self) -> Option<u8> {
        match self.family {
            Family::V4 if self.data.len() >= 9 => Some(self.data[8]),
            Family::V6 if self.data.len() >= 8 => Some(self.data[7]),
            _ => None,
        }
    }
}

/// Intermediate result of the IPv6 extension-header walk.
struct V6Walk {
    proto: u8,
    frag: bool,
    frag_off: u16,
    consumed: usize,
    remaining: usize,
    ok: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid IPv4/TCP packet with the given payload.
    fn v4_tcp(ihl_words: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV4_HDR_LEN + TCP_HDR_LEN + payload.len()];
        p[0] = (4 << 4) | ihl_words; // version + ihl
        let total = (IPV4_HDR_LEN + TCP_HDR_LEN + payload.len()) as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[8] = 64; // ttl
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]); // src
        p[16..20].copy_from_slice(&[10, 0, 0, 2]); // dst
        // TCP: data offset at byte 12 of the L4 header (= IPV4_HDR_LEN)
        p[IPV4_HDR_LEN + 12] = ((TCP_HDR_LEN / 4) << 4) as u8; // th_off = 5
        p[IPV4_HDR_LEN + 13] = 0x12; // SYN+ACK
        p[IPV4_HDR_LEN + TCP_HDR_LEN..].copy_from_slice(payload);
        p
    }

    fn v6_tcp(plen_override: Option<usize>, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HDR_LEN + TCP_HDR_LEN + payload.len()];
        p[0] = 0x60; // version 6
        let plen = plen_override.unwrap_or(TCP_HDR_LEN + payload.len());
        p[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
        p[6] = IPPROTO_TCP; // next header
        p[7] = 64; // hop limit
        p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // src
        p[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]); // dst
        p[IPV6_HDR_LEN + 12] = ((TCP_HDR_LEN / 4) << 4) as u8;
        p[IPV6_HDR_LEN + TCP_HDR_LEN..].copy_from_slice(payload);
        p
    }

    #[test]
    fn ipv4_tcp_minimal() {
        let p = v4_tcp(5, b"hello");
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::V4);
        assert_eq!(d.proto(), IPPROTO_TCP);
        assert_eq!(d.l3_len(), 20);
        assert_eq!(d.l4_len(), 20);
        assert_eq!(d.transport_len(), 20 + 5);
        assert_eq!(d.payload(), b"hello");
        assert!(!d.is_frag());
        assert_eq!(d.ttl(), Some(64));
        assert_eq!(d.len_pkt(), 20 + 20 + 5);
    }

    #[test]
    fn ipv4_with_options_ihl_gt_5() {
        // ihl = 6 → 24-byte header (4 option bytes), payload after.
        let mut q = vec![0u8; 24 + TCP_HDR_LEN + 2];
        q[0] = (4 << 4) | 6;
        let total = (24 + TCP_HDR_LEN + 2) as u16;
        q[2..4].copy_from_slice(&total.to_be_bytes());
        q[9] = IPPROTO_TCP;
        q[24 + 12] = 5 << 4;
        q[24 + TCP_HDR_LEN..].copy_from_slice(b"xy");
        let d = Dissect::parse(&q, false);
        assert_eq!(d.family(), Family::V4);
        assert_eq!(d.l3_len(), 24);
        assert_eq!(d.l4_len(), 20);
        assert_eq!(d.payload(), b"xy");
    }

    #[test]
    fn ipv4_fragment_mf_sets_frag() {
        let mut p = v4_tcp(5, b"frag");
        // set MF flag (bit 13 of ip_off) → frag true, offset 0
        let ip_off = u16::from_be_bytes([p[6], p[7]]);
        let new_off = (ip_off | IP_MF).to_be_bytes();
        p[6..8].copy_from_slice(&new_off);
        let d = Dissect::parse(&p, false);
        assert!(d.is_frag());
        assert_eq!(d.frag_off(), 0);
        assert_eq!(d.l4_len(), 0); // no L4 parse for fragments
        // parity darkmagic.c:630-631: for fragments the reference does
        // NOT advance data/len past L4 — payload spans the whole
        // transport region (the un-parsed L4 bytes included).
        assert_eq!(d.payload().len(), d.transport_len());
    }

    #[test]
    fn ipv4_fragment_offset_bytes() {
        let mut p = v4_tcp(5, b"x");
        // offset = 1 (×8 bytes = 8), no MF
        let ip_off = (1u16).to_be_bytes();
        p[6..8].copy_from_slice(&ip_off);
        let d = Dissect::parse(&p, false);
        assert!(d.is_frag());
        assert_eq!(d.frag_off(), 8); // semantic intent: bytes
    }

    #[test]
    fn ipv4_truncated_payload_check_fails() {
        // declared iplen > actual len → check_ipv4_payload false → invalid
        let mut p = v4_tcp(5, b"abc");
        let bogus = (p.len() + 100) as u16;
        p[2..4].copy_from_slice(&bogus.to_be_bytes());
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::None);
        // with no_payload_check the lane parses (clamp by iplen)
        let d2 = Dissect::parse(&p, true);
        assert_eq!(d2.family(), Family::V4);
    }

    #[test]
    fn ipv6_tcp_no_exthdr() {
        let p = v6_tcp(None, b"v6payload");
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::V6);
        assert_eq!(d.proto(), IPPROTO_TCP);
        assert_eq!(d.l3_len(), 40);
        assert_eq!(d.l4_len(), 20);
        assert_eq!(d.payload(), b"v6payload");
        assert_eq!(d.ttl(), Some(64));
    }

    #[test]
    fn ipv6_hopbyhop_exthdr_then_tcp() {
        // base(40) + hopbyhop(8, hdrlen field=0 → 8+0<<3=8) + tcp(20)
        let payload = b"eh";
        let exthdr_len = 8usize;
        let mut p = vec![0u8; IPV6_HDR_LEN + exthdr_len + TCP_HDR_LEN + payload.len()];
        p[0] = 0x60;
        let plen = (exthdr_len + TCP_HDR_LEN + payload.len()) as u16;
        p[4..6].copy_from_slice(&plen.to_be_bytes());
        p[6] = IPPROTO_HOPOPTS; // next header = hopbyhop
        p[7] = 64;
        // hopbyhop exthdr at offset 40: [nxt=TCP, hdrlen=0, ...8 bytes]
        p[IPV6_HDR_LEN] = IPPROTO_TCP;
        p[IPV6_HDR_LEN + 1] = 0; // hdrlen unit → 8 + 0<<3 = 8
        let tcp_off = IPV6_HDR_LEN + exthdr_len;
        p[tcp_off + 12] = 5 << 4;
        p[tcp_off + TCP_HDR_LEN..].copy_from_slice(payload);
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::V6);
        assert_eq!(d.proto(), IPPROTO_TCP);
        assert_eq!(d.l3_len(), 40 + 8);
        assert_eq!(d.l4_len(), 20);
        assert_eq!(d.payload(), b"eh");
    }

    #[test]
    fn ipv6_fragment_exthdr_sets_frag() {
        // base + fragment exthdr (offset 0, MF set) → frag, stop chain
        let mut p = vec![0u8; IPV6_HDR_LEN + 8 + 20];
        p[0] = 0x60;
        let plen = (8 + 20) as u16;
        p[4..6].copy_from_slice(&plen.to_be_bytes());
        p[6] = IPPROTO_FRAGMENT;
        p[7] = 64;
        // fragment exthdr at 40: [nxt=TCP, reserved=0, offlg]
        p[IPV6_HDR_LEN] = IPPROTO_TCP;
        p[IPV6_HDR_LEN + 1] = 0;
        let offlg = IP6F_MORE_FRAG; // offset 0, MF set
        p[IPV6_HDR_LEN + 2..IPV6_HDR_LEN + 4].copy_from_slice(&offlg.to_be_bytes());
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::V6);
        assert!(d.is_frag());
        assert_eq!(d.frag_off(), 0);
        assert_eq!(d.l4_len(), 0); // fragment → no L4 parse
    }

    #[test]
    fn ipv6_ah_exthdr_hdrlen_word() {
        // AH hdrlen = 8 + (word << 2); word=1 → 12
        let word = 1u8;
        let ah_len = 8 + ((word as usize) << 2); // 12
        let mut p = vec![0u8; IPV6_HDR_LEN + ah_len + 20];
        p[0] = 0x60;
        let plen = (ah_len + 20) as u16;
        p[4..6].copy_from_slice(&plen.to_be_bytes());
        p[6] = IPPROTO_AH;
        p[7] = 64;
        p[IPV6_HDR_LEN] = IPPROTO_TCP; // next
        p[IPV6_HDR_LEN + 1] = word; // hdr ext length (words minus 2... field)
        let tcp_off = IPV6_HDR_LEN + ah_len;
        p[tcp_off + 12] = 5 << 4;
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::V6);
        assert_eq!(d.proto(), IPPROTO_TCP);
        assert_eq!(d.l3_len(), 40 + ah_len);
    }

    #[test]
    fn ipv6_known_exthdr_ending_without_none_is_invalid() {
        // base + hopbyhop whose next-header is NOT IPPROTO_NONE → walk ends
        // on a known exthdr without NONE → invalid (parity :499-501).
        let mut p = vec![0u8; IPV6_HDR_LEN + 8];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes()); // plen = 8
        p[6] = IPPROTO_HOPOPTS;
        p[7] = 64;
        // exthdr: next = ROUTING (not NONE), hdrlen 0 → 8 bytes; but plen
        // ends the chain right after → HeaderType=ROUTING != NONE → invalid
        p[IPV6_HDR_LEN] = IPPROTO_ROUTING;
        p[IPV6_HDR_LEN + 1] = 0;
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::None);
    }

    #[test]
    fn garbage_is_invalid() {
        let p = [0xFFu8; 60];
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::None);
        assert_eq!(d.proto(), 0);
        assert!(d.payload().is_empty());
    }

    #[test]
    fn too_short_is_invalid() {
        let p = [0x45u8, 0, 0, 20]; // looks like v4 but < 20 bytes
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::None);
    }

    #[test]
    fn ipv4_udp_payload_length_gate() {
        let mut p = vec![0u8; IPV4_HDR_LEN + UDP_HDR_LEN + 4];
        p[0] = 0x45;
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[9] = IPPROTO_UDP;
        let udp_len = (UDP_HDR_LEN + 4) as u16;
        p[IPV4_HDR_LEN + 4..IPV4_HDR_LEN + 6].copy_from_slice(&udp_len.to_be_bytes());
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::V4);
        assert_eq!(d.proto(), IPPROTO_UDP);
        assert_eq!(d.l4_len(), UDP_HDR_LEN);
        // udp_len claims more than present → payload check fails → no L4
        let mut q = p.clone();
        let big = (p.len() + 50) as u16;
        q[IPV4_HDR_LEN + 4..IPV4_HDR_LEN + 6].copy_from_slice(&big.to_be_bytes());
        let dq = Dissect::parse(&q, false);
        // family still V4 (ip lane ok) but UDP payload check fails → l4_len 0
        assert_eq!(dq.family(), Family::V4);
        assert_eq!(dq.l4_len(), 0);
    }

    #[test]
    fn ipv6_plen_clamps_transport_len() {
        // buffer longer than declared plen → transport_len clamped to plen
        let mut p = v6_tcp(None, b"abcd");
        // append extra bytes beyond plen
        p.extend_from_slice(b"EXTRA");
        let d = Dissect::parse(&p, false);
        assert_eq!(d.family(), Family::V6);
        // plen = tcp(20)+payload(4) = 24; transport_len = 24
        assert_eq!(d.transport_len(), 24);
        assert_eq!(d.payload(), b"abcd");
    }

    #[test]
    fn frag_offset_semantic_parity_v4_v6() {
        // module note 1: both families yield the offset in BYTES.
        // v4: offset field 2 → 16 bytes
        let mut p4 = v4_tcp(5, b"x");
        p4[6..8].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(Dissect::parse(&p4, false).frag_off(), 16);
        // v6: offlg offset field 2 (<<3 stored) → 16 bytes
        let mut p6 = vec![0u8; IPV6_HDR_LEN + 8 + 20];
        p6[0] = 0x60;
        p6[4..6].copy_from_slice(&28u16.to_be_bytes()); // plen = 8 + 20
        p6[6] = IPPROTO_FRAGMENT;
        p6[7] = 64;
        p6[IPV6_HDR_LEN] = IPPROTO_TCP;
        p6[IPV6_HDR_LEN + 1] = 0;
        // offlg: offset field 2 → stored as 2<<3 = 16, no MF
        let offlg = 2u16 << 3;
        p6[IPV6_HDR_LEN + 2..IPV6_HDR_LEN + 4].copy_from_slice(&offlg.to_be_bytes());
        let d6 = Dissect::parse(&p6, false);
        assert_eq!(d6.frag_off(), 16);
    }
}
