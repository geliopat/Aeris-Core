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
// `pub(crate)`: the 6в desync_lua section builders / reconstruct
// family share the same protocol numbers (single source of truth).
pub(crate) const IPPROTO_HOPOPTS: u8 = 0;
pub(crate) const IPPROTO_ICMP: u8 = 1;
pub(crate) const IPPROTO_TCP: u8 = 6;
pub(crate) const IPPROTO_UDP: u8 = 17;
pub(crate) const IPPROTO_ROUTING: u8 = 43;
pub(crate) const IPPROTO_FRAGMENT: u8 = 44;
pub(crate) const IPPROTO_AH: u8 = 51;
pub(crate) const IPPROTO_ICMPV6: u8 = 58;
pub(crate) const IPPROTO_NONE: u8 = 59;
pub(crate) const IPPROTO_DSTOPTS: u8 = 60;
pub(crate) const IPPROTO_MH: u8 = 135;
pub(crate) const IPPROTO_HIP: u8 = 140;
pub(crate) const IPPROTO_SHIM6: u8 = 141;

/// IPv4 fragment-offset mask (13 bits) and More-Fragments flag.
pub(crate) const IP_OFFMASK: u16 = 0x1FFF;
pub(crate) const IP_MF: u16 = 0x2000;
/// IPv6 fragment-offset mask (13 bits << 3) and More-Fragments flag.
pub(crate) const IP6F_OFF_MASK: u16 = 0xFFF8;
pub(crate) const IP6F_MORE_FRAG: u16 = 0x0001;

// TCP option kinds (RFC 9293 §3).
pub(crate) const TCP_KIND_END: u8 = 0;
pub(crate) const TCP_KIND_NOOP: u8 = 1;
const TCP_KIND_MSS: u8 = 2;
const TCP_KIND_SCALE: u8 = 3;

/// Address family of a dissected packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Family {
    /// Not IPv4 / not IPv6 (garbage, or an invalid header chain).
    #[default]
    None,
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// Family-typed address view (parity `t_addr` union of `t_conn`).
/// Addresses stay in NETWORK byte order (the reference never converts
/// them — only ports and seq/ack are host-ordered).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpAddrView {
    /// IPv4 address.
    V4([u8; 4]),
    /// IPv6 address.
    V6([u8; 16]),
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
    // `pub(crate)`: the 6в csum/reconstruct host functions validate
    // raw script-provided bytes with the same predicates.

    pub(crate) fn check_ipv4(data: &[u8]) -> bool {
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

    pub(crate) fn check_ipv6(data: &[u8]) -> bool {
        data.len() >= IPV6_HDR_LEN && (data[0] & 0xF0) == 0x60
    }

    fn check_ipv6_payload(data: &[u8]) -> bool {
        let plen = u16::from_be_bytes([data[4], data[5]]) as usize;
        data.len() >= plen + IPV6_HDR_LEN
    }

    pub(crate) fn check_tcp(l4: &[u8]) -> bool {
        if l4.len() < TCP_HDR_LEN {
            return false;
        }
        let off = (l4[12] >> 4) as usize * 4;
        off >= TCP_HDR_LEN && l4.len() >= off
    }

    pub(crate) fn check_udp(l4: &[u8]) -> bool {
        l4.len() >= UDP_HDR_LEN
    }

    fn check_udp_payload(l4: &[u8]) -> bool {
        let l = u16::from_be_bytes([l4[4], l4[5]]) as usize;
        l >= UDP_HDR_LEN && l4.len() >= l
    }

    pub(crate) fn check_icmp(l4: &[u8]) -> bool {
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

    /// Source / destination address as a family-typed view (parity
    /// `t_addr` of `t_conn`; addresses stay in network byte order).
    #[inline]
    pub fn src_addr(&self) -> Option<IpAddrView> {
        match self.family {
            Family::V4 if self.data.len() >= 16 => Some(IpAddrView::V4([
                self.data[12],
                self.data[13],
                self.data[14],
                self.data[15],
            ])),
            Family::V6 if self.data.len() >= 24 => {
                Some(IpAddrView::V6(self.data[8..24].try_into().unwrap()))
            }
            _ => None,
        }
    }

    /// Destination address (parity `ip_dst` / `ip6_dst`).
    #[inline]
    pub fn dst_addr(&self) -> Option<IpAddrView> {
        match self.family {
            Family::V4 if self.data.len() >= 20 => Some(IpAddrView::V4([
                self.data[16],
                self.data[17],
                self.data[18],
                self.data[19],
            ])),
            Family::V6 if self.data.len() >= 40 => {
                Some(IpAddrView::V6(self.data[24..40].try_into().unwrap()))
            }
            _ => None,
        }
    }

    /// IPv6 traffic class + flow label as the raw 32-bit first word
    /// (parity `ntohl(ip6_un1_flow)` — the reference converts the WHOLE
    /// word including the version/TC nibbles; transcribed literally).
    #[inline]
    pub fn ip6_flow(&self) -> Option<u32> {
        if self.family == Family::V6 && self.data.len() >= 4 {
            Some(u32::from_be_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
            ]))
        } else {
            None
        }
    }

    // -- TCP field accessors (only when the L4 header was parsed) -----

    /// TCP flags byte (parity `th_flags` as the packed bit byte:
    /// bit0 FIN, bit1 SYN, bit2 RST, bit3 PSH, bit4 ACK, bit5 URG).
    #[inline]
    pub fn tcp_flags(&self) -> Option<u8> {
        let l4 = self.l4();
        (self.proto == IPPROTO_TCP && l4.len() >= 14).then(|| l4[13])
    }

    /// TCP sequence number, host order (parity `ntohl(th_seq)`).
    #[inline]
    pub fn tcp_seq(&self) -> Option<u32> {
        let l4 = self.l4();
        (self.proto == IPPROTO_TCP && l4.len() >= 8)
            .then(|| u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]))
    }

    /// TCP acknowledgement number, host order (parity `ntohl(th_ack)`).
    #[inline]
    pub fn tcp_ack(&self) -> Option<u32> {
        let l4 = self.l4();
        (self.proto == IPPROTO_TCP && l4.len() >= 12)
            .then(|| u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]))
    }

    /// TCP window size, host order (parity `ntohs(th_win)`).
    #[inline]
    pub fn tcp_window(&self) -> Option<u16> {
        let l4 = self.l4();
        (self.proto == IPPROTO_TCP && l4.len() >= 16).then(|| u16::from_be_bytes([l4[14], l4[15]]))
    }

    /// TCP source/destination ports, host order (parity `extract_ports`
    /// via `th_sport`/`th_dport`). `None` when no L4 parsed.
    #[inline]
    pub fn tcp_ports(&self) -> Option<(u16, u16)> {
        let l4 = self.l4();
        (self.proto == IPPROTO_TCP && l4.len() >= 4).then(|| {
            (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
            )
        })
    }

    // -- ICMP field accessors (only when the L4 header was parsed) -----
    // 6д(ii): the ICMP lane reads the type/code for the attached-
    // packet gate (desync.c:2086-2100) and the `dp_find` match data.

    /// ICMP type (parity `icmp46.icmp_type`). `None` = no L4 parsed —
    /// divergence (structural): the reference dereferences through a
    /// possibly-missing pointer (UB); the lane maps that case to the
    /// 0xFF «no ICMP filter» sentinel (IP-lane semantics).
    #[inline]
    pub fn icmp_type(&self) -> Option<u8> {
        let l4 = self.l4();
        ((self.proto == IPPROTO_ICMP || self.proto == IPPROTO_ICMPV6) && !l4.is_empty())
            .then(|| l4[0])
    }

    /// ICMP code (parity `icmp46.icmp_code`); `None` — как [`Self::icmp_type`].
    #[inline]
    pub fn icmp_code(&self) -> Option<u8> {
        let l4 = self.l4();
        ((self.proto == IPPROTO_ICMP || self.proto == IPPROTO_ICMPV6) && l4.len() >= 2)
            .then(|| l4[1])
    }

    /// UDP source/destination ports and length (parity `extract_ports`
    /// via `uh_sport`/`uh_dport`; the length is `uh_len`).
    #[inline]
    pub fn udp_ports(&self) -> Option<(u16, u16)> {
        let l4 = self.l4();
        (self.proto == IPPROTO_UDP && l4.len() >= 4).then(|| {
            (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
            )
        })
    }

    /// UDP length field, host order (parity `uh_len`, network order in
    /// the header — used by the payload-length gate).
    #[inline]
    pub fn udp_len(&self) -> Option<u16> {
        let l4 = self.l4();
        (self.proto == IPPROTO_UDP && l4.len() >= 6).then(|| u16::from_be_bytes([l4[4], l4[5]]))
    }

    /// TCP window-scale option value (parity `tcp_find_scale_factor` /
    /// `SCALE_NONE`: the walker stops at TCP_KIND_END, skips NOOP, and
    /// bounds-checks `kind,len,data`; SCALE is returned only when its
    /// length byte is exactly 3). `None` when no TCP header parsed.
    pub fn tcp_scale(&self) -> Option<Option<u8>> {
        // outer None = no TCP; inner None = SCALE_NONE (parity).
        let l4 = self.l4();
        if self.proto != IPPROTO_TCP || l4.len() < TCP_HDR_LEN {
            return None;
        }
        Some(Self::tcp_option_value(l4, TCP_KIND_SCALE, 3).map(|v| v[0]))
    }

    /// TCP MSS option value, host order (parity `tcp_find_mss`: MSS is
    /// returned only when its length byte is exactly 4; 0 otherwise).
    pub fn tcp_mss(&self) -> Option<u16> {
        let l4 = self.l4();
        if self.proto != IPPROTO_TCP || l4.len() < TCP_HDR_LEN {
            return None;
        }
        let v = Self::tcp_option_value(l4, TCP_KIND_MSS, 4)?;
        Some(u16::from_be_bytes([v[0], v[1]]))
    }

    /// TCP option walker (parity `tcp_find_option`, darkmagic.c:52-82):
    /// options live in `l4[20..th_off<<2]`; EOL stops the walk, NOOP
    /// advances one byte, anything else is `kind,len,data` with the
    /// bounds gates `len >= 2` and `data within the header`. Returns
    /// the option VALUE bytes when `kind` matches AND the length byte
    /// equals `want_len` (parity callers check the length themselves —
    /// folded here for both callers).
    fn tcp_option_value(l4: &'a [u8], kind: u8, want_len: u8) -> Option<&'a [u8]> {
        let end = l4.len().min(l4[12] as usize * 4); // th_off << 2
        let mut t = TCP_HDR_LEN;
        while t < end {
            match l4[t] {
                TCP_KIND_END => return None,
                TCP_KIND_NOOP => t += 1,
                _ => {
                    if t + 1 >= end || l4[t + 1] < 2 || t + (l4[t + 1] as usize) > end {
                        return None;
                    }
                    if l4[t] == kind {
                        if l4[t + 1] == want_len {
                            // The length byte counts kind+len+value, so
                            // the value spans t+2 .. t+len.
                            return Some(&l4[t + 2..t + want_len as usize]);
                        }
                        return None;
                    }
                    t += l4[t + 1] as usize;
                }
            }
        }
        None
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

#[cfg(test)]
mod accessor_tests {
    use super::*;

    /// v4/TCP packet with explicit seq/ack/flags/win and options.
    fn pkt(flags: u8, seq: u32, ack: u32, win: u16, payload: &[u8], opts: &[u8]) -> Vec<u8> {
        let opt_len = if opts.is_empty() {
            0
        } else {
            opts.len().div_ceil(4) * 4
        };
        let hdr_len = TCP_HDR_LEN + opt_len;
        let total = IPV4_HDR_LEN + hdr_len + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let t = IPV4_HDR_LEN;
        p[t..t + 2].copy_from_slice(&1234u16.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&80u16.to_be_bytes());
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
        p[t + 12] = ((hdr_len / 4) as u8) << 4;
        p[t + 13] = flags;
        p[t + 14..t + 16].copy_from_slice(&win.to_be_bytes());
        p[t + 20..t + 20 + opts.len()].copy_from_slice(opts);
        p[t + hdr_len..].copy_from_slice(payload);
        p
    }

    #[test]
    fn addresses_and_ports_and_seq() {
        let p = pkt(0x02, 0xDEAD_BEEF, 0x1234, 0xABCD, b"", b"");
        let d = Dissect::parse(&p, false);
        assert_eq!(d.src_addr(), Some(IpAddrView::V4([10, 0, 0, 1])));
        assert_eq!(d.dst_addr(), Some(IpAddrView::V4([10, 0, 0, 2])));
        assert_eq!(d.tcp_ports(), Some((1234, 80)));
        assert_eq!(d.tcp_seq(), Some(0xDEAD_BEEF));
        assert_eq!(d.tcp_ack(), Some(0x1234));
        assert_eq!(d.tcp_window(), Some(0xABCD));
        assert_eq!(d.tcp_flags(), Some(0x02));
    }

    #[test]
    fn ipv6_addresses_and_flow() {
        let mut p = vec![0u8; IPV6_HDR_LEN + TCP_HDR_LEN];
        p[0] = 0x60;
        p[1] = 0x0A; // vcfl high byte -> flow word 0x600A_0000
        let plen = TCP_HDR_LEN as u16;
        p[4..6].copy_from_slice(&plen.to_be_bytes());
        p[6] = IPPROTO_TCP;
        p[IPV6_HDR_LEN + 12] = 5 << 4;
        let d = Dissect::parse(&p, false);
        assert_eq!(d.src_addr(), Some(IpAddrView::V6([0u8; 16])));
        assert_eq!(d.ip6_flow(), Some(0x600A_0000));
    }

    #[test]
    fn udp_ports_and_len() {
        let total = IPV4_HDR_LEN + UDP_HDR_LEN + 4;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[9] = IPPROTO_UDP;
        let t = IPV4_HDR_LEN;
        p[t..t + 2].copy_from_slice(&5353u16.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&53u16.to_be_bytes());
        let ulen = (UDP_HDR_LEN + 4) as u16;
        p[t + 4..t + 6].copy_from_slice(&ulen.to_be_bytes());
        let d = Dissect::parse(&p, false);
        assert_eq!(d.udp_ports(), Some((5353, 53)));
        assert_eq!(d.udp_len(), Some(ulen));
    }

    #[test]
    fn scale_mss_option_walker() {
        // MSS(kind 2, len 4)=1460, NOOP(kind 1), SCALE(kind 3, len 3)=7
        let opts = [2u8, 4, 0x05, 0xB4, 1, 3, 3, 7];
        let p = pkt(0x02, 1, 0, 100, b"", &opts);
        let d = Dissect::parse(&p, false);
        assert_eq!(d.tcp_scale(), Some(Some(7)));
        assert_eq!(d.tcp_mss(), Some(1460));
    }

    #[test]
    fn option_walker_eol_and_bounds() {
        // EOL (kind 0) terminates the walk: nothing after is found.
        let opts = [0u8, 3, 3, 9]; // EOL then a trailing SCALE-like triple
        let p = pkt(0x02, 1, 0, 100, b"", &opts);
        let d = Dissect::parse(&p, false);
        assert_eq!(d.tcp_scale(), Some(None));
        // Option length byte claims beyond the header: stop, not found.
        let opts2 = [3u8, 8, 7];
        let p2 = pkt(0x02, 1, 0, 100, b"", &opts2);
        let d2 = Dissect::parse(&p2, false);
        assert_eq!(d2.tcp_scale(), Some(None));
        // Wrong length byte for SCALE (needs exactly 3): SCALE_NONE.
        let opts3 = [3u8, 4, 7, 0];
        let p3 = pkt(0x02, 1, 0, 100, b"", &opts3);
        let d3 = Dissect::parse(&p3, false);
        assert_eq!(d3.tcp_scale(), Some(None));
    }

    #[test]
    fn no_tcp_accessors_on_fragments() {
        let mut p = pkt(0x02, 1, 0, 100, b"", b"");
        p[6..8].copy_from_slice(&IP_MF.to_be_bytes());
        let d = Dissect::parse(&p, false);
        assert!(d.is_frag());
        assert_eq!(d.tcp_flags(), None);
        assert_eq!(d.tcp_ports(), None);
    }
}
