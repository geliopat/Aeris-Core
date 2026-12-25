//! C.7c forwarder semantics: policy, frame classification, destination
//! filtering, exception diagnostics, loopback reflection (UDP) and the
//! synchronous pump step.
//!
//! Provenance (clean-room, journal 25.12 facts):
//! - Loop shape: read → classify → filter → dispatch → write-back in
//!   one synchronous step (reference `wintunLoop`/`tunLoop` parity);
//!   threads/lifetime land with C.7d.
//! - Drop threshold: frames shorter than the IPv4 header minimum (20
//!   bytes) drop silently.
//! - Destination filter: the configured broadcast address or a
//!   non-forwardable destination drops SILENTLY (reference
//!   `processIPv4` parity) with a diagnostic counter. The rule set is
//!   Aeris's explicit spelling (clean-room) of the reference
//!   `!IsGlobalUnicast` predicate — documented in the functions.
//! - Checksum posture: selective — the local TUN is trusted (journal
//!   input-filter fact); the forwarder does NOT verify inbound
//!   checksums, only maintains its own on reflection.
//! - Loopback reflection (UDP): swap addresses + ports, recompute
//!   checksums via the rips helpers (zero-checksum marker parity);
//!   ICMP/TCP reflection and the concrete TCP/ICMP handlers land with
//!   C.7d (engine/proxy context).
//! - Fragmented frames: counted, not dispatched — the reassembler
//!   wiring lands with C.7d; the closed fragment semantics stay
//!   untouched (journal NIC-cap fact).
//! - Exception lists (route-exclude): a matching destination DROPS —
//!   excluded traffic never leaks through the tunnel (no-leak
//!   posture, AGENTS §2); routing-level prevention lands with C.7d.
//! - 4in6 frames: classified `V4InV6`; the destination filter applies
//!   the v4 rule set to the extracted v4 address (documented policy);
//!   reflection is NOT supported for 4in6 (C.7d candidate).

use aeris_rips::checksum;
use aeris_rips::ipv4::{self as ipv4_grammar, Ipv4Header};
use aeris_rips::ipv6::{self as ipv6_grammar, Ipv6Header};
use aeris_rips::udp::{self as udp_grammar, UdpHeader};

use crate::config::{Ipv4Cidr, Ipv6Cidr, TunWiring};
use crate::device::TunDevice;
use crate::error::TunError;
use crate::udp_flow::{EnqueueOutcome, UdpAddr, UdpDatagram, UdpFlowRegistry};

/// Minimum forwardable frame length: the IPv4 header minimum (the
/// reference loop drops anything shorter — journal fact).
pub const MIN_FRAME_LEN: usize = 20;

// RFC 791 fixed-header offsets (the grammar parser validated the
// layout; reflection operates on the validated copy).
const V4_SRC_OFF: usize = 12;
const V4_DST_OFF: usize = 16;
const V4_CHECKSUM_OFF: usize = 10;

// RFC 8200 fixed-header address offsets (same reasoning).
const V6_SRC_OFF: usize = 8;
const V6_DST_OFF: usize = 24;

// IANA protocol numbers (forwarder dispatch paths).
const PROTO_ICMP_V4: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_ICMP_V6: u8 = 58;

/// Forwarding policy configuration (contract decisions 5-6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardPolicy {
    /// Configured broadcast address (LinkEndpointFilter parity: the
    /// broadcast address from the TUN configuration; the
    /// configuration mapping lands with C.7d).
    pub broadcast_address: Option<[u8; 4]>,
    /// Loopback reflection enabled. Default `true` — parity with the
    /// reference gvisor forwarder inventory (loopback → reflection);
    /// documented internal decision.
    pub reflect_loopback: bool,
    /// Spoofing posture (documented semantics: source addresses are
    /// NOT validated against device addresses — the trusted local
    /// TUN posture, journal input-filter fact; consumption at
    /// stack-option construction lands with C.7d).
    pub spoofing: bool,
    /// Promiscuous posture (documented semantics: frames process
    /// regardless of destination match with device addresses — the
    /// forwardability filter decides; consumption lands with C.7d).
    pub promiscuous: bool,
}

impl Default for ForwardPolicy {
    fn default() -> Self {
        Self {
            broadcast_address: None,
            reflect_loopback: true,
            spoofing: true,
            promiscuous: true,
        }
    }
}

/// Frame classification result (contract decision 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameClass {
    /// Frame shorter than [`MIN_FRAME_LEN`] (reference drop threshold).
    TooShort,
    /// Grammar validation failed (unknown version, bad header).
    Invalid,
    /// IPv4 frame.
    V4,
    /// IPv6 frame.
    V6,
    /// IPv6 frame carrying an embedded IPv4 destination (4in6):
    /// classified V6; the destination filter applies the v4 rule set
    /// to the extracted v4 address (documented policy).
    V4InV6,
}

/// Classify a frame: length threshold first, then the version nibble,
/// then grammar validation via the rips parsers (fail-closed).
#[must_use]
pub fn classify_frame(frame: &[u8]) -> FrameClass {
    if frame.len() < MIN_FRAME_LEN {
        return FrameClass::TooShort;
    }
    match frame[0] >> 4 {
        4 => match Ipv4Header::parse(frame) {
            Ok(_) => FrameClass::V4,
            Err(_) => FrameClass::Invalid,
        },
        6 => match Ipv6Header::parse(frame) {
            Ok(header) => {
                if ipv6_grammar::is_v4_mapped(header.dst_addr()) {
                    FrameClass::V4InV6
                } else {
                    FrameClass::V6
                }
            }
            Err(_) => FrameClass::Invalid,
        },
        _ => FrameClass::Invalid,
    }
}

/// Whether an IPv4 destination is forwardable (contract decision 4 —
/// explicit Aeris rule set, clean-room spelling of the reference
/// `broadcast || !IsGlobalUnicast` drop):
/// the configured broadcast address, 0.0.0.0/8 ("this network",
/// RFC 1122), 127/8 loopback, 169.254/16 link-local, 224/4 multicast,
/// 240/4 reserved and 255.255.255.255 limited broadcast are NOT
/// forwardable. Private ranges (RFC 1918) remain forwardable (the
/// reference predicate keeps them global).
#[must_use]
pub fn is_forwardable_v4(policy: &ForwardPolicy, dst: [u8; 4]) -> bool {
    if Some(dst) == policy.broadcast_address {
        return false;
    }
    dst[0] != 0
        && !ipv4_grammar::is_loopback(dst)
        && !ipv4_grammar::is_link_local_unicast(dst)
        && !ipv4_grammar::is_multicast(dst)
        && dst[0] != 240
        && !ipv4_grammar::is_broadcast(dst)
}

/// Whether an IPv6 destination is forwardable (same policy family):
/// unspecified, loopback, multicast and fe80::/10 link-local are NOT
/// forwardable. The v4-scoped [`ForwardPolicy::broadcast_address`]
/// does not apply (documented).
#[must_use]
pub fn is_forwardable_v6(dst: [u8; 16]) -> bool {
    !ipv6_grammar::is_unspecified(dst)
        && !ipv6_grammar::is_loopback(dst)
        && !ipv6_grammar::is_multicast(dst)
        && !ipv6_grammar::is_link_local(dst)
}

/// Prefix containment for the exception diagnostics (route-exclude
/// lists; routing-level enforcement lands with C.7d).
fn contains_v4(cidr: &Ipv4Cidr, addr: [u8; 4]) -> bool {
    let cidr_octets = cidr.addr.octets();
    let mut remaining = cidr.bits;
    for index in 0..4 {
        let mask = if remaining >= 8 {
            0xff
        } else if remaining == 0 {
            0x00
        } else {
            0xff << (8 - remaining)
        };
        if (addr[index] & mask) != (cidr_octets[index] & mask) {
            return false;
        }
        remaining = remaining.saturating_sub(8);
    }
    true
}

/// IPv6 prefix containment (same grammar as [`contains_v4`]).
fn contains_v6(cidr: &Ipv6Cidr, addr: [u8; 16]) -> bool {
    let cidr_octets = cidr.addr.octets();
    let mut remaining = cidr.bits;
    for index in 0..16 {
        let mask = if remaining >= 8 {
            0xff
        } else if remaining == 0 {
            0x00
        } else {
            0xff << (8 - remaining)
        };
        if (addr[index] & mask) != (cidr_octets[index] & mask) {
            return false;
        }
        remaining = remaining.saturating_sub(8);
    }
    true
}

/// Reflection family: the caller classifies loopback frames as pure
/// v4/v6 BEFORE reflection (4in6 reflection is unsupported — the
/// wrapper never sees those classes). Exhaustive match, no dead arm
/// (AGENTS §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReflectFamily {
    /// IPv4 loopback frame.
    V4,
    /// IPv6 loopback frame.
    V6,
}

/// Reflect a loopback UDP frame (contract decision 5): swap source and
/// destination (addresses + ports), recompute checksums, hand the
/// frame back.
///
/// v4: the header checksum recomputes over the fixed header; the UDP
/// checksum updates incrementally via the rips helpers — a zero
/// checksum stays zero (IPv4 "not computed" marker parity).
/// v6: the UDP checksum is mandatory; a frame arriving with a zero
/// checksum is broken input — the forwarder does not fabricate one
/// (the handler side rejects fail-closed).
///
/// 4in6 reflection is NOT supported (documented; C.7d candidate).
fn reflect_udp_frame(frame: &[u8], family: ReflectFamily) -> Option<Vec<u8>> {
    match family {
        ReflectFamily::V4 => reflect_udp_v4(frame),
        ReflectFamily::V6 => reflect_udp_v6(frame),
    }
}

fn reflect_udp_v4(frame: &[u8]) -> Option<Vec<u8>> {
    let header = Ipv4Header::parse(frame).ok()?;
    if header.protocol() != udp_grammar::PROTOCOL_NUMBER {
        return None;
    }
    let hdr_len = header.header_len();
    let udp_header = UdpHeader::parse(frame.get(hdr_len..)?).ok()?;
    let udp_len = usize::from(udp_header.length());
    if udp_len < udp_grammar::MIN_SIZE || hdr_len + udp_len > frame.len() {
        return None;
    }
    // Snapshot the pre-swap values (the copy mutates below).
    let old_src_port = udp_header.source_port();
    let old_dst_port = udp_header.destination_port();
    let old_src = header.src_addr();
    let old_dst = header.dst_addr();

    let mut copy = frame.to_vec();
    // Address swap in the fixed header (RFC 791 offsets; layout
    // validated by the parse above).
    copy[V4_SRC_OFF..V4_SRC_OFF + 4].copy_from_slice(&old_dst);
    copy[V4_DST_OFF..V4_DST_OFF + 4].copy_from_slice(&old_src);
    // Header checksum recompute (zero the field, sum the header).
    copy[V4_CHECKSUM_OFF..V4_CHECKSUM_OFF + 2].copy_from_slice(&[0, 0]);
    let header_xsum = checksum::compute(&copy[..hdr_len]);
    copy[V4_CHECKSUM_OFF..V4_CHECKSUM_OFF + 2].copy_from_slice(&header_xsum.to_be_bytes());
    // UDP swap: ports, then pseudo-header addresses (incremental,
    // zero-checksum safe; RFC 1071 section 3 updates are
    // order-independent).
    let udp_buf = &mut copy[hdr_len..hdr_len + udp_len];
    udp_grammar::source_port_with_checksum_update(udp_buf, old_dst_port).ok()?;
    udp_grammar::destination_port_with_checksum_update(udp_buf, old_src_port).ok()?;
    udp_grammar::update_checksum_pseudo_header_address(udp_buf, &old_src, &old_dst, true).ok()?;
    udp_grammar::update_checksum_pseudo_header_address(udp_buf, &old_dst, &old_src, true).ok()?;
    Some(copy)
}

fn reflect_udp_v6(frame: &[u8]) -> Option<Vec<u8>> {
    let header = Ipv6Header::parse(frame).ok()?;
    if header.next_header() != udp_grammar::PROTOCOL_NUMBER {
        return None;
    }
    // Direct next-header policy: no extension-header walking in the
    // C.7c bounded path (documented limitation; C.7d candidate).
    let hdr_len = ipv6_grammar::FIXED_HEADER_SIZE;
    let udp_header = UdpHeader::parse(frame.get(hdr_len..)?).ok()?;
    let udp_len = usize::from(udp_header.length());
    if udp_len < udp_grammar::MIN_SIZE || hdr_len + udp_len > frame.len() {
        return None;
    }
    let old_src_port = udp_header.source_port();
    let old_dst_port = udp_header.destination_port();
    let old_src = header.src_addr();
    let old_dst = header.dst_addr();

    let mut copy = frame.to_vec();
    // Address swap in the fixed header (RFC 8200 offsets; no header
    // checksum exists for IPv6).
    copy[V6_SRC_OFF..V6_SRC_OFF + 16].copy_from_slice(&old_dst);
    copy[V6_DST_OFF..V6_DST_OFF + 16].copy_from_slice(&old_src);
    let udp_buf = &mut copy[hdr_len..hdr_len + udp_len];
    udp_grammar::source_port_with_checksum_update(udp_buf, old_dst_port).ok()?;
    udp_grammar::destination_port_with_checksum_update(udp_buf, old_src_port).ok()?;
    udp_grammar::update_checksum_pseudo_header_address(udp_buf, &old_src, &old_dst, true).ok()?;
    udp_grammar::update_checksum_pseudo_header_address(udp_buf, &old_dst, &old_src, true).ok()?;
    Some(copy)
}

/// Handler boundary (contract decision 10, C.7d1 amendment): the TCP
/// handler landed with C.7d1 (the session registry + terminator in
/// `tcp_session`); the ICMP handlers join with C.7d2. The UDP path is
/// complete in C.7c via the flow registry (the handler side dequeues).
pub trait FrameDispatch {
    /// A TCP frame reached the dispatch boundary (raw frame bytes;
    /// the C.7d1 terminator converts and terminates).
    fn on_tcp(&mut self, frame: &[u8]);

    /// An ICMP frame reached the dispatch boundary (echo/reject
    /// handling lands with C.7d2).
    fn on_icmp(&mut self, frame: &[u8]);

    /// The replies the dispatch side owes the wire (C.7d1 contract
    /// decision 6): the pump writes them back through the device
    /// after the dispatch (the drop state rides the stats counters).
    /// The default is empty - a dispatch side that owes nothing (the
    /// UDP path, test doubles) does not override it.
    fn drain_replies(&mut self, _out: &mut Vec<Vec<u8>>) {}
}

/// Cumulative pump diagnostics (contract decisions 4/9/11).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForwardStats {
    /// Frames read from the device.
    pub frames_read: u64,
    /// Drops: frame shorter than [`MIN_FRAME_LEN`].
    pub dropped_short: u64,
    /// Drops: grammar validation failed.
    pub dropped_invalid: u64,
    /// Drops: destination filter (broadcast/non-forwardable).
    pub dropped_filtered: u64,
    /// Drops: exception lists matched (route-exclude diagnostics).
    pub dropped_excluded: u64,
    /// Drops: fragmented frame (reassembler wiring lands with C.7d).
    pub dropped_fragmented: u64,
    /// Drops: protocol without a forwarder path.
    pub dropped_protocol: u64,
    /// Frames dispatched to the TCP handler.
    pub tcp_dispatched: u64,
    /// Frames dispatched to the ICMP handler.
    pub icmp_dispatched: u64,
    /// UDP datagrams enqueued (registry outcome `Queued`).
    pub udp_enqueued: u64,
    /// UDP datagram drops (flow full / NIC cap / closed).
    pub udp_dropped: u64,
    /// Loopback UDP frames reflected back to the device.
    pub udp_reflected: u64,
    /// Reflection write-back drops (send ring full).
    pub reflection_write_drops: u64,
    /// Dispatch replies written back to the device (C.7d1).
    pub replies_written: u64,
    /// Dispatch reply write-back drops (ring full / device error /
    /// oversized frame; C.7d1 contract decision 6).
    pub reply_write_drops: u64,
}

/// Outcome of one pump step (contract decision 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// TCP frame dispatched.
    TcpDispatched,
    /// ICMP frame dispatched.
    IcmpDispatched,
    /// UDP datagram entered the registry (outcome carried).
    UdpEnqueued(EnqueueOutcome),
    /// Loopback UDP frame reflected to the device (the write-back
    /// drop state is visible via the stats counters).
    UdpReflected,
    /// Destination filter dropped the frame.
    DroppedFiltered,
    /// Exception lists matched (drop — no leak through the tunnel).
    DroppedExcluded,
    /// Frame too short.
    DroppedShort,
    /// Grammar invalid.
    DroppedInvalid,
    /// Fragmented frame (reassembler pending — C.7d).
    DroppedFragmented,
    /// Protocol without a forwarder path.
    DroppedProtocol,
}

/// The synchronous forwarder (C.7c): device frames in, dispatch out.
///
/// Ownership: the device, the policy, the wiring snapshot and the UDP
/// flow registry all live here; the handler side reaches the registry
/// through [`Forwarder::registry`] / [`Forwarder::registry_mut`]
/// (drain API). Threads/lifetime land with C.7d.
pub struct Forwarder<D: TunDevice> {
    device: D,
    policy: ForwardPolicy,
    wiring: TunWiring,
    registry: UdpFlowRegistry,
    stats: ForwardStats,
}

impl<D: TunDevice> Forwarder<D> {
    /// Build a forwarder over a device with the policy and the derived
    /// wiring snapshot (exception lists; family split already done by
    /// [`TunConfig::wiring`](crate::TunConfig::wiring)).
    #[must_use]
    pub fn new(device: D, policy: ForwardPolicy, wiring: TunWiring) -> Self {
        Self {
            device,
            policy,
            wiring,
            registry: UdpFlowRegistry::new(),
            stats: ForwardStats::default(),
        }
    }

    /// Cumulative diagnostics.
    #[must_use]
    pub fn stats(&self) -> &ForwardStats {
        &self.stats
    }

    /// The UDP flow registry (handler-side drain API).
    #[must_use]
    pub fn registry(&self) -> &UdpFlowRegistry {
        &self.registry
    }

    /// Mutable registry access (drain/close).
    pub fn registry_mut(&mut self) -> &mut UdpFlowRegistry {
        &mut self.registry
    }

    /// The forwarding policy in effect.
    #[must_use]
    pub fn policy(&self) -> &ForwardPolicy {
        &self.policy
    }

    /// The device the forwarder drives (diagnostics; the write-back
    /// assertions and the C.7d loop inspect it through this handle).
    #[must_use]
    pub fn device(&self) -> &D {
        &self.device
    }

    /// One pump step (contract decision 2): read → classify → filter →
    /// dispatch → reflect/write-back.
    ///
    /// `Ok(None)` = the receive ring held no frame right now (the
    /// caller decides wait/retry — device trait docs); device errors
    /// propagate (closed device, etc.).
    pub fn pump_step(
        &mut self,
        dispatch: &mut impl FrameDispatch,
    ) -> Result<Option<StepOutcome>, TunError> {
        let Some(frame) = self.device.read_frame()? else {
            return Ok(None);
        };
        self.stats.frames_read += 1;
        let outcome = self.process_frame(&frame, dispatch);
        // The dispatch-side replies ride the write-back (C.7d1
        // contract decision 6): the device stays in the forwarder's
        // ownership, the allocations stay explicit.
        let mut replies = Vec::new();
        dispatch.drain_replies(&mut replies);
        for reply in replies {
            match self.device.write_frame(&reply) {
                Ok(crate::device::FrameWrite::Written) => {
                    self.stats.replies_written += 1;
                }
                Ok(crate::device::FrameWrite::DroppedRingFull) | Err(_) => {
                    // Ring full or device error (closed/inactive/
                    // oversized): counted as a drop, the step never
                    // propagates device write errors (the reference
                    // loop keeps running - the reflection parity).
                    self.stats.reply_write_drops += 1;
                }
            }
        }
        Ok(Some(outcome))
    }

    fn process_frame(&mut self, frame: &[u8], dispatch: &mut impl FrameDispatch) -> StepOutcome {
        match classify_frame(frame) {
            FrameClass::TooShort => {
                self.stats.dropped_short += 1;
                StepOutcome::DroppedShort
            }
            FrameClass::Invalid => {
                self.stats.dropped_invalid += 1;
                StepOutcome::DroppedInvalid
            }
            FrameClass::V4 => self.process_v4_family(frame, 0, false, dispatch),
            FrameClass::V4InV6 => {
                // 4in6: the embedded v4 header starts at the fixed v6
                // header end; the v4 rule set applies to the extracted
                // destination (documented policy).
                self.process_v4_family(frame, ipv6_grammar::FIXED_HEADER_SIZE, true, dispatch)
            }
            FrameClass::V6 => self.process_v6(frame, dispatch),
        }
    }

    /// Shared v4 processing for pure v4 frames (`ip_offset = 0`) and
    /// 4in6 frames (`ip_offset = 40`, `in_v6 = true`: reflection is
    /// unsupported there — documented).
    fn process_v4_family(
        &mut self,
        frame: &[u8],
        ip_offset: usize,
        in_v6: bool,
        dispatch: &mut impl FrameDispatch,
    ) -> StepOutcome {
        let Some(header) = Ipv4Header::parse(frame.get(ip_offset..).unwrap_or(&[])).ok() else {
            self.stats.dropped_invalid += 1;
            return StepOutcome::DroppedInvalid;
        };
        let dst = header.dst_addr();
        let protocol = header.protocol();

        // Loopback reflection precedes the forwardability filter
        // (loopback is "non-global" under the filter rule set; the
        // reference reflects loopback — documented order).
        if ipv4_grammar::is_loopback(dst) {
            if self.policy.reflect_loopback && !in_v6 && protocol == udp_grammar::PROTOCOL_NUMBER {
                return self.reflect_udp(frame, ReflectFamily::V4);
            }
            self.stats.dropped_filtered += 1;
            return StepOutcome::DroppedFiltered;
        }
        if !is_forwardable_v4(&self.policy, dst) {
            self.stats.dropped_filtered += 1;
            return StepOutcome::DroppedFiltered;
        }
        // Exception diagnostics: excluded traffic never leaks through
        // the tunnel (no-leak posture; routing prevention — C.7d).
        if self
            .wiring
            .route_exclude_addresses_v4
            .iter()
            .any(|cidr| contains_v4(cidr, dst))
        {
            self.stats.dropped_excluded += 1;
            return StepOutcome::DroppedExcluded;
        }
        // Fragmentation: the reassembler wiring lands with C.7d (the
        // closed fragment semantics stay untouched).
        if header.is_fragment() {
            self.stats.dropped_fragmented += 1;
            return StepOutcome::DroppedFragmented;
        }

        match protocol {
            PROTO_TCP => {
                self.stats.tcp_dispatched += 1;
                dispatch.on_tcp(frame);
                StepOutcome::TcpDispatched
            }
            PROTO_ICMP_V4 => {
                self.stats.icmp_dispatched += 1;
                dispatch.on_icmp(frame);
                StepOutcome::IcmpDispatched
            }
            udp_grammar::PROTOCOL_NUMBER => self.enqueue_udp(
                frame,
                ip_offset + header.header_len(),
                UdpAddr::V4(header.src_addr()),
                UdpAddr::V4(dst),
            ),
            _ => {
                self.stats.dropped_protocol += 1;
                StepOutcome::DroppedProtocol
            }
        }
    }

    fn process_v6(&mut self, frame: &[u8], dispatch: &mut impl FrameDispatch) -> StepOutcome {
        let Ok(header) = Ipv6Header::parse(frame) else {
            self.stats.dropped_invalid += 1;
            return StepOutcome::DroppedInvalid;
        };
        let dst = header.dst_addr();
        let next_header = header.next_header();

        // Loopback reflection precedes the filter (same order as v4).
        if ipv6_grammar::is_loopback(dst) {
            if self.policy.reflect_loopback && next_header == udp_grammar::PROTOCOL_NUMBER {
                return self.reflect_udp(frame, ReflectFamily::V6);
            }
            self.stats.dropped_filtered += 1;
            return StepOutcome::DroppedFiltered;
        }
        if !is_forwardable_v6(dst) {
            self.stats.dropped_filtered += 1;
            return StepOutcome::DroppedFiltered;
        }
        if self
            .wiring
            .route_exclude_addresses_v6
            .iter()
            .any(|cidr| contains_v6(cidr, dst))
        {
            self.stats.dropped_excluded += 1;
            return StepOutcome::DroppedExcluded;
        }

        match next_header {
            PROTO_TCP => {
                self.stats.tcp_dispatched += 1;
                dispatch.on_tcp(frame);
                StepOutcome::TcpDispatched
            }
            PROTO_ICMP_V6 => {
                self.stats.icmp_dispatched += 1;
                dispatch.on_icmp(frame);
                StepOutcome::IcmpDispatched
            }
            udp_grammar::PROTOCOL_NUMBER => {
                // Direct next-header policy: the UDP header starts at
                // the fixed header end (no extension walking — C.7c
                // bounded path, documented).
                self.enqueue_udp(
                    frame,
                    ipv6_grammar::FIXED_HEADER_SIZE,
                    UdpAddr::V6(header.src_addr()),
                    UdpAddr::V6(dst),
                )
            }
            _ => {
                self.stats.dropped_protocol += 1;
                StepOutcome::DroppedProtocol
            }
        }
    }

    /// Parse the UDP header at `udp_start`, build the datagram and
    /// enqueue it into the full-cone registry. The address family and
    /// the endpoints come from the caller (which parsed the frame
    /// header at the right offset): for 4in6 frames the caller passes
    /// the EXTRACTED v4 addressing — the embedded v4 identity is the
    /// effective flow identity (documented policy).
    fn enqueue_udp(
        &mut self,
        frame: &[u8],
        udp_start: usize,
        src: UdpAddr,
        dst: UdpAddr,
    ) -> StepOutcome {
        let Some(udp_header) = UdpHeader::parse(frame.get(udp_start..).unwrap_or(&[])).ok() else {
            self.stats.dropped_invalid += 1;
            return StepOutcome::DroppedInvalid;
        };
        let udp_len = usize::from(udp_header.length());
        if udp_len < udp_grammar::MIN_SIZE || udp_start + udp_len > frame.len() {
            self.stats.dropped_invalid += 1;
            return StepOutcome::DroppedInvalid;
        }
        let datagram = UdpDatagram {
            src,
            src_port: udp_header.source_port(),
            dst,
            dst_port: udp_header.destination_port(),
            payload: frame[udp_start + udp_grammar::MIN_SIZE..udp_start + udp_len].to_vec(),
        };
        let outcome = self.registry.enqueue(datagram);
        match outcome {
            EnqueueOutcome::Queued => self.stats.udp_enqueued += 1,
            EnqueueOutcome::DroppedFlowFull
            | EnqueueOutcome::DroppedNicCap
            | EnqueueOutcome::DroppedFlowClosed => {
                self.stats.udp_dropped += 1;
            }
        }
        StepOutcome::UdpEnqueued(outcome)
    }

    /// Reflect a loopback UDP frame back to the device (write-back
    /// drop state lands in the counters; the step outcome stays
    /// `UdpReflected` — the reflection path ran).
    fn reflect_udp(&mut self, frame: &[u8], family: ReflectFamily) -> StepOutcome {
        match reflect_udp_frame(frame, family) {
            Some(reflected) => match self.device.write_frame(&reflected) {
                Ok(crate::device::FrameWrite::Written) => {
                    self.stats.udp_reflected += 1;
                }
                Ok(crate::device::FrameWrite::DroppedRingFull) => {
                    self.stats.reflection_write_drops += 1;
                }
                Err(_) => {
                    // Device write error: counted as a drop, the step
                    // never propagates device write errors (the
                    // reference loop keeps running — documented).
                    self.stats.reflection_write_drops += 1;
                }
            },
            None => {
                // Loopback UDP but broken grammar: the frame cannot
                // be reflected — invalid.
                self.stats.dropped_invalid += 1;
            }
        }
        StepOutcome::UdpReflected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_test::FakeTunDevice;
    use crate::udp_flow::UdpFlowKey;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // ===== Frame builders (test-local grammars) =====

    fn v4_frame(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00];
        frame.extend_from_slice(&[0, 0]); // total_len placeholder
        frame.extend_from_slice(&[0, 1]); // id
        frame.extend_from_slice(&[0, 0]); // flags/fragment
        frame.push(64); // TTL
        frame.push(protocol);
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

    /// Build a UDP datagram (header + payload) with a correct
    /// checksum; `zero_checksum` emits the IPv4 "not computed" marker.
    fn udp_datagram(
        src_port: u16,
        dst_port: u16,
        data: &[u8],
        src_addr: &[u8],
        dst_addr: &[u8],
        zero_checksum: bool,
    ) -> Vec<u8> {
        let mut udp = Vec::with_capacity(8 + data.len());
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        let udp_len = (8 + data.len()) as u16;
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]); // checksum placeholder
        udp.extend_from_slice(data);
        if !zero_checksum {
            let pseudo = checksum::pseudo_header_checksum(
                udp_grammar::PROTOCOL_NUMBER,
                src_addr,
                dst_addr,
                udp_len,
            );
            let mut acc = pseudo;
            acc = checksum::sum_with(&udp[..8], acc);
            acc = checksum::sum_with(data, acc);
            udp[6..8].copy_from_slice(&(!acc).to_be_bytes());
        }
        udp
    }

    fn v4_udp_frame(
        src_port: u16,
        dst_port: u16,
        src: [u8; 4],
        dst: [u8; 4],
        data: &[u8],
        zero_checksum: bool,
    ) -> Vec<u8> {
        let udp = udp_datagram(src_port, dst_port, data, &src, &dst, zero_checksum);
        v4_frame(udp_grammar::PROTOCOL_NUMBER, src, dst, &udp)
    }

    /// RFC 1071 verification property over a UDP datagram buffer:
    /// pseudo-header + datagram (including the stored field) folds to
    /// 0xffff.
    fn udp_checksum_ok(udp_bytes: &[u8], src: &[u8], dst: &[u8]) -> bool {
        let len = u16::from_be_bytes([udp_bytes[4], udp_bytes[5]]);
        let pseudo = checksum::pseudo_header_checksum(udp_grammar::PROTOCOL_NUMBER, src, dst, len);
        checksum::combine(pseudo, checksum::sum(udp_bytes)) == 0xffff
    }

    fn test_wiring(exclude_v4: Vec<[u8; 4]>) -> TunWiring {
        TunWiring {
            inet4_address: Ipv4Cidr {
                addr: Ipv4Addr::new(198, 18, 0, 1),
                bits: 30,
            },
            inet6_addresses: Vec::new(),
            loopback_addresses: Vec::new(),
            route_addresses_v4: Vec::new(),
            route_addresses_v6: Vec::new(),
            route_exclude_addresses_v4: exclude_v4
                .into_iter()
                .map(|addr| Ipv4Cidr {
                    addr: Ipv4Addr::from(addr),
                    bits: 16,
                })
                .collect(),
            route_exclude_addresses_v6: Vec::new(),
            inet4_route_addresses: Vec::new(),
            inet4_route_exclude_addresses: Vec::new(),
            inet6_route_addresses: Vec::new(),
            inet6_route_exclude_addresses: Vec::new(),
        }
    }

    #[derive(Default)]
    struct RecordingDispatch {
        tcp: Vec<Vec<u8>>,
        icmp: Vec<Vec<u8>>,
    }

    impl FrameDispatch for RecordingDispatch {
        fn on_tcp(&mut self, frame: &[u8]) {
            self.tcp.push(frame.to_vec());
        }
        fn on_icmp(&mut self, frame: &[u8]) {
            self.icmp.push(frame.to_vec());
        }
    }

    #[test]
    fn classify_frame_matrix() {
        // Length threshold: 19 bytes too short, 20 bytes valid v4.
        assert_eq!(classify_frame(&[]), FrameClass::TooShort);
        assert_eq!(classify_frame(&[0x45; 19]), FrameClass::TooShort);
        assert_eq!(
            classify_frame(&v4_frame(PROTO_TCP, [1, 1, 1, 1], [2, 2, 2, 2], b"")),
            FrameClass::V4
        );
        // Unknown version nibbles: invalid.
        assert_eq!(classify_frame(&[0x50; 20]), FrameClass::Invalid);
        assert_eq!(classify_frame(&[0x30; 20]), FrameClass::Invalid);
        // v4 grammar failure: total_len beyond the buffer.
        let mut broken = v4_frame(PROTO_TCP, [1, 1, 1, 1], [2, 2, 2, 2], b"data");
        broken[2] = 0xff;
        broken[3] = 0xff;
        assert_eq!(classify_frame(&broken), FrameClass::Invalid);
        // v6 valid / truncated / 4in6. A 39-byte v6 frame passes the
        // 20-byte length threshold and fails the v6 GRAMMAR (needs 40)
        // — Invalid, not TooShort (the reference threshold precedes
        // parsing).
        let v6 = v6_frame(PROTO_TCP, [0; 16], [1; 16], b"data");
        assert_eq!(classify_frame(&v6), FrameClass::V6);
        assert_eq!(classify_frame(&v6[..39]), FrameClass::Invalid);
        let mut mapped_dst = [0u8; 16];
        mapped_dst[10] = 0xff;
        mapped_dst[11] = 0xff;
        mapped_dst[12..16].copy_from_slice(&[203, 0, 113, 2]);
        let v4in6 = v6_frame(4, [0; 16], mapped_dst, b"");
        assert_eq!(classify_frame(&v4in6), FrameClass::V4InV6);
    }

    #[test]
    fn forwardable_v4_matrix() {
        let policy = ForwardPolicy {
            broadcast_address: Some([192, 168, 1, 255]),
            ..ForwardPolicy::default()
        };
        // Exclusion classes.
        for dst in [
            [0, 0, 0, 1],
            [0, 255, 255, 255],
            [127, 0, 0, 1],
            [169, 254, 10, 10],
            [224, 0, 0, 1],
            [239, 255, 255, 255],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
            [192, 168, 1, 255], // configured broadcast
        ] {
            assert!(!is_forwardable_v4(&policy, dst), "{dst:?} must drop");
        }
        // Forwardable: global AND private (the reference predicate
        // keeps RFC 1918 global).
        for dst in [
            [8, 8, 8, 8],
            [192, 168, 1, 1],
            [10, 0, 0, 1],
            [172, 16, 0, 1],
            [198, 18, 0, 2],
        ] {
            assert!(is_forwardable_v4(&policy, dst), "{dst:?} must forward");
        }
    }

    #[test]
    fn forwardable_v6_matrix() {
        // Exclusion classes.
        for dst in [
            [0u8; 16],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ] {
            assert!(!is_forwardable_v6(dst), "{dst:?} must drop");
        }
        // Forwardable: global and unique-local.
        for dst in [
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ] {
            assert!(is_forwardable_v6(dst), "{dst:?} must forward");
        }
    }

    #[test]
    fn policy_defaults_match_reference_inventory() {
        let policy = ForwardPolicy::default();
        assert_eq!(policy.broadcast_address, None);
        // Reference gvisor inventory: reflection/spoofing/promisc ON.
        assert!(policy.reflect_loopback);
        assert!(policy.spoofing);
        assert!(policy.promiscuous);
    }

    #[test]
    fn prefix_containment_boundaries() {
        let cidr = Ipv4Cidr {
            addr: Ipv4Addr::new(192, 168, 0, 0),
            bits: 16,
        };
        assert!(contains_v4(&cidr, [192, 168, 0, 1]));
        assert!(contains_v4(&cidr, [192, 168, 255, 254]));
        assert!(!contains_v4(&cidr, [192, 169, 0, 1]));
        assert!(!contains_v4(&cidr, [192, 167, 255, 255]));
        // Boundary bit widths.
        let host = Ipv4Cidr {
            addr: Ipv4Addr::new(10, 0, 0, 1),
            bits: 32,
        };
        assert!(contains_v4(&host, [10, 0, 0, 1]));
        assert!(!contains_v4(&host, [10, 0, 0, 2]));
        let any = Ipv4Cidr {
            addr: Ipv4Addr::UNSPECIFIED,
            bits: 0,
        };
        assert!(contains_v4(&any, [203, 0, 113, 1]));
        // Non-octet-aligned prefix.
        let odd = Ipv4Cidr {
            addr: Ipv4Addr::new(100, 64, 0, 0),
            bits: 10,
        };
        assert!(contains_v4(&odd, [100, 70, 1, 1]));
        assert!(!contains_v4(&odd, [100, 128, 0, 1]));
        // v6 containment (fd00::/48 covers fd00::1, NOT fd00:1::).
        let v6cidr = Ipv6Cidr {
            addr: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
            bits: 48,
        };
        assert!(contains_v6(
            &v6cidr,
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ));
        assert!(!contains_v6(
            &v6cidr,
            [0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ));
    }

    #[test]
    fn pump_tcp_and_icmp_dispatch() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"tcp",
        ));
        device.push_rx_frame(v4_frame(
            PROTO_ICMP_V4,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"icmp4",
        ));
        device.push_rx_frame(v6_frame(
            PROTO_ICMP_V6,
            [0x20, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            b"icmp",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();

        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::IcmpDispatched);
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::IcmpDispatched);
        assert_eq!(forwarder.stats().tcp_dispatched, 1);
        assert_eq!(forwarder.stats().icmp_dispatched, 2);
        assert_eq!(dispatch.tcp.len(), 1);
        assert_eq!(dispatch.icmp.len(), 2);
        assert_eq!(forwarder.stats().frames_read, 3);
    }

    #[test]
    fn pump_udp_enqueues_full_cone_key() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let src = [198, 51, 100, 1];
        let dst = [203, 0, 113, 2];
        device.push_rx_frame(v4_udp_frame(5353, 80, src, dst, b"query", false));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();

        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert!(matches!(
            outcome,
            StepOutcome::UdpEnqueued(EnqueueOutcome::Queued)
        ));
        assert_eq!(forwarder.stats().udp_enqueued, 1);
        // The registry holds the datagram under the full-cone key.
        let key = UdpFlowKey {
            src: UdpAddr::V4(src),
            src_port: 5353,
        };
        let drained = forwarder.registry_mut().dequeue(&key);
        match drained {
            crate::udp_flow::DequeueOutcome::Datagram(datagram) => {
                assert_eq!(datagram.src_port, 5353);
                assert_eq!(datagram.dst_port, 80);
                assert_eq!(datagram.dst, UdpAddr::V4(dst));
                assert_eq!(datagram.payload, b"query");
            }
            other => panic!("unexpected dequeue: {other:?}"),
        }
    }

    #[test]
    fn pump_udp_v6_enqueues_with_v6_endpoints() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let udp = udp_datagram(5353, 53, b"v6query", &src, &dst, false);
        device.push_rx_frame(v6_frame(udp_grammar::PROTOCOL_NUMBER, src, dst, &udp));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert!(matches!(
            outcome,
            StepOutcome::UdpEnqueued(EnqueueOutcome::Queued)
        ));
        // The registry holds v6 endpoints (src AND dst — the v6 path
        // passes both explicitly; no src/dst aliasing).
        let key = UdpFlowKey {
            src: UdpAddr::V6(src),
            src_port: 5353,
        };
        match forwarder.registry_mut().dequeue(&key) {
            crate::udp_flow::DequeueOutcome::Datagram(datagram) => {
                assert_eq!(datagram.dst, UdpAddr::V6(dst));
                assert_eq!(datagram.dst_port, 53);
                assert_eq!(datagram.payload, b"v6query");
            }
            other => panic!("unexpected dequeue: {other:?}"),
        }
    }

    #[test]
    fn pump_loopback_udp_reflection_v4() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let src = [127, 0, 0, 1];
        let dst = [127, 0, 0, 2];
        device.push_rx_frame(v4_udp_frame(1111, 2222, src, dst, b"loop", false));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();

        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::UdpReflected);
        assert_eq!(forwarder.stats().udp_reflected, 1);
        // Exactly one reflected frame written back to the device.
        let tx = forwarder.device().tx_log();
        assert_eq!(tx.len(), 1);
        let reflected = &tx[0];
        // Address swap: reflected src == original dst, vice versa.
        assert_eq!(&reflected[V4_SRC_OFF..V4_SRC_OFF + 4], &dst);
        assert_eq!(&reflected[V4_DST_OFF..V4_DST_OFF + 4], &src);
        // IPv4 header checksum valid after the swap.
        let header = Ipv4Header::parse(reflected).unwrap();
        assert!(header.verify_checksum());
        // Port swap + UDP checksum valid (RFC 1071 property).
        let udp = &reflected[20..];
        let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), 2222);
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), 1111);
        assert!(udp_checksum_ok(&udp[..udp_len], &dst, &src));
        assert_eq!(&udp[8..12], &b"loop"[..]);
    }

    #[test]
    fn pump_loopback_disabled_reflects_to_drop() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_udp_frame(
            1111,
            2222,
            [127, 0, 0, 1],
            [127, 0, 0, 2],
            b"x",
            false,
        ));
        let policy = ForwardPolicy {
            reflect_loopback: false,
            ..ForwardPolicy::default()
        };
        let mut forwarder = Forwarder::new(device, policy, test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::DroppedFiltered);
        assert_eq!(forwarder.stats().dropped_filtered, 1);
        assert_eq!(forwarder.stats().udp_reflected, 0);
    }

    #[test]
    fn pump_filter_and_exception_and_fragment_paths() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // Multicast destination: filtered.
        device.push_rx_frame(v4_frame(PROTO_TCP, [198, 51, 100, 1], [224, 0, 0, 1], b"m"));
        // Excluded destination (route-exclude list): dropped excluded.
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [192, 168, 5, 5],
            b"e",
        ));
        // Fragmented frame: dropped fragmented.
        let mut fragmented = v4_frame(PROTO_TCP, [198, 51, 100, 1], [203, 0, 113, 2], b"f");
        fragmented[6] |= 0x01; // MF flag set.
        device.push_rx_frame(fragmented);
        // Unknown protocol (GRE): dropped protocol.
        device.push_rx_frame(v4_frame(47, [198, 51, 100, 1], [203, 0, 113, 2], b"g"));

        let mut forwarder = Forwarder::new(
            device,
            ForwardPolicy::default(),
            test_wiring(vec![[192, 168, 0, 0]]),
        );
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedFiltered
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedExcluded
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        let stats = forwarder.stats();
        assert_eq!(stats.dropped_filtered, 1);
        assert_eq!(stats.dropped_excluded, 1);
        assert_eq!(stats.dropped_fragmented, 1);
        assert_eq!(stats.dropped_protocol, 1);
        assert!(dispatch.tcp.is_empty(), "no dispatch on drop paths");
        // Empty ring: None.
        assert_eq!(forwarder.pump_step(&mut dispatch).unwrap(), None);
    }

    #[test]
    fn pump_short_and_invalid_frames() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(vec![0x45; 19]);
        let mut broken = v4_frame(PROTO_TCP, [1, 1, 1, 1], [2, 2, 2, 2], b"x");
        broken[2] = 0xff; // total_len beyond the buffer.
        device.push_rx_frame(broken);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedShort
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedInvalid
        );
        assert_eq!(forwarder.stats().dropped_short, 1);
        assert_eq!(forwarder.stats().dropped_invalid, 1);
    }

    #[test]
    fn pump_udp_zero_checksum_v4_stays_zero_on_reflection() {
        // IPv4 "not computed" marker parity: reflection leaves zero.
        let src = [127, 0, 0, 1];
        let dst = [127, 0, 0, 2];
        let frame = v4_udp_frame(1, 2, src, dst, b"z", true);
        let reflected = reflect_udp_frame(&frame, ReflectFamily::V4).expect("reflects");
        // The UDP checksum field stays zero (helper skip parity).
        assert_eq!(&reflected[26..28], &[0, 0]);
        // Ports still swapped.
        assert_eq!(u16::from_be_bytes([reflected[20], reflected[21]]), 2);
        assert_eq!(u16::from_be_bytes([reflected[22], reflected[23]]), 1);
    }

    #[test]
    fn pump_v6_loopback_reflection() {
        let src = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let udp = udp_datagram(3333, 4444, b"v6loop", &src, &dst, false);
        let frame = v6_frame(udp_grammar::PROTOCOL_NUMBER, src, dst, &udp);
        let reflected = reflect_udp_frame(&frame, ReflectFamily::V6).expect("reflects v6");
        // Address swap (RFC 8200 offsets).
        assert_eq!(&reflected[V6_SRC_OFF..V6_SRC_OFF + 16], &dst);
        assert_eq!(&reflected[V6_DST_OFF..V6_DST_OFF + 16], &src);
        // Port swap + checksum valid over the swapped addresses.
        let udp_ref = &reflected[40..];
        let udp_len = usize::from(u16::from_be_bytes([udp_ref[4], udp_ref[5]]));
        assert_eq!(u16::from_be_bytes([udp_ref[0], udp_ref[1]]), 4444);
        assert_eq!(u16::from_be_bytes([udp_ref[2], udp_ref[3]]), 3333);
        assert!(udp_checksum_ok(&udp_ref[..udp_len], &dst, &src));
    }

    #[test]
    fn pump_4in6_applies_v4_rules_to_extracted_destination() {
        // 4in6 frame: v6 fixed header + embedded v4 header + payload.
        let embedded_src = [198, 51, 100, 1];
        let embedded_dst = [203, 0, 113, 2];
        let udp = udp_datagram(5353, 80, b"tunnel", &embedded_src, &embedded_dst, false);
        let embedded = v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            embedded_src,
            embedded_dst,
            &udp,
        );
        let mut v6_dst = [0u8; 16];
        v6_dst[10] = 0xff;
        v6_dst[11] = 0xff;
        v6_dst[12..16].copy_from_slice(&embedded_dst);
        let frame = v6_frame(4, [0; 16], v6_dst, &embedded);
        assert_eq!(classify_frame(&frame), FrameClass::V4InV6);

        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(frame);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert!(matches!(
            outcome,
            StepOutcome::UdpEnqueued(EnqueueOutcome::Queued)
        ));
        // Registry key carries the EXTRACTED v4 source (documented).
        let key = UdpFlowKey {
            src: UdpAddr::V4(embedded_src),
            src_port: 5353,
        };
        assert!(matches!(
            forwarder.registry_mut().dequeue(&key),
            crate::udp_flow::DequeueOutcome::Datagram(_)
        ));
    }

    #[test]
    fn stats_accumulate_across_steps() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"a",
        ));
        device.push_rx_frame(v4_frame(PROTO_TCP, [198, 51, 100, 1], [224, 0, 0, 1], b"b"));
        device.push_rx_frame(vec![1, 2, 3]);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        for _ in 0..3 {
            forwarder.pump_step(&mut dispatch).unwrap();
        }
        let stats = forwarder.stats();
        assert_eq!(stats.frames_read, 3);
        assert_eq!(stats.tcp_dispatched, 1);
        assert_eq!(stats.dropped_filtered, 1);
        assert_eq!(stats.dropped_short, 1);
    }

    fn test_wiring_v6_excluded(exclude_v6: Vec<[u8; 16]>) -> TunWiring {
        TunWiring {
            inet4_address: Ipv4Cidr {
                addr: Ipv4Addr::new(198, 18, 0, 1),
                bits: 30,
            },
            inet6_addresses: Vec::new(),
            loopback_addresses: Vec::new(),
            route_addresses_v4: Vec::new(),
            route_addresses_v6: Vec::new(),
            route_exclude_addresses_v4: Vec::new(),
            route_exclude_addresses_v6: exclude_v6
                .into_iter()
                .map(|addr| Ipv6Cidr {
                    addr: Ipv6Addr::from(addr),
                    bits: 64,
                })
                .collect(),
            inet4_route_addresses: Vec::new(),
            inet4_route_exclude_addresses: Vec::new(),
            inet6_route_addresses: Vec::new(),
            inet6_route_exclude_addresses: Vec::new(),
        }
    }

    #[test]
    fn contains_v6_odd_prefix_branch() {
        // /52 = 48 aligned bits + 4 bits into byte 6: the odd-width
        // mask branch runs (the v4 odd branch is covered by /10 above).
        let cidr = Ipv6Cidr {
            addr: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
            bits: 52,
        };
        assert!(contains_v6(
            &cidr,
            [0xfd, 0, 0, 0, 0, 0, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ));
        assert!(!contains_v6(
            &cidr,
            [0xfd, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ));
    }

    #[test]
    fn reflect_rejects_non_udp_and_broken_grammar() {
        // v4: non-UDP protocol refuses.
        let tcp_loop = v4_frame(PROTO_TCP, [127, 0, 0, 1], [127, 0, 0, 2], b"t");
        assert!(reflect_udp_frame(&tcp_loop, ReflectFamily::V4).is_none());
        // v4: UDP length field below the minimum refuses.
        let mut short_len = v4_udp_frame(1, 2, [127, 0, 0, 1], [127, 0, 0, 2], b"", true);
        // The UDP datagram starts at offset 20; its length field at
        // datagram offset 4.
        short_len[24..26].copy_from_slice(&4u16.to_be_bytes());
        assert!(reflect_udp_frame(&short_len, ReflectFamily::V4).is_none());
        // v6: non-UDP next header refuses.
        let v6_src = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_dst = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let tcp_v6 = v6_frame(PROTO_TCP, v6_src, v6_dst, b"t");
        assert!(reflect_udp_frame(&tcp_v6, ReflectFamily::V6).is_none());
        // v6: UDP length beyond the frame refuses.
        let udp = udp_datagram(1, 2, b"z", &v6_src, &v6_dst, false);
        let mut frame = v6_frame(udp_grammar::PROTOCOL_NUMBER, v6_src, v6_dst, &udp);
        let udp_len_off = ipv6_grammar::FIXED_HEADER_SIZE + 4;
        frame[udp_len_off..udp_len_off + 2].copy_from_slice(&0x100u16.to_be_bytes());
        assert!(reflect_udp_frame(&frame, ReflectFamily::V6).is_none());
    }

    #[test]
    fn accessors_registry_and_policy() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_udp_frame(
            5353,
            53,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"q",
            false,
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        forwarder.pump_step(&mut dispatch).unwrap();
        // Immutable registry access (handler-side inspection).
        assert_eq!(forwarder.registry().flow_count(), 1);
        assert_eq!(forwarder.registry().pending_total(), 1);
        // Policy accessor mirrors construction.
        let policy = forwarder.policy();
        assert!(policy.reflect_loopback);
        assert!(policy.spoofing);
        assert!(policy.promiscuous);
        assert_eq!(policy.broadcast_address, None);
    }

    #[test]
    fn pump_4in6_broken_embedded_header_drops_invalid() {
        // 4in6 classification validates the OUTER v6 header and the
        // v4-mapped destination only; a broken embedded v4 header
        // (version nibble 5) fails the inner parse — fail-closed.
        let mut v6_dst = [0u8; 16];
        v6_dst[10] = 0xff;
        v6_dst[11] = 0xff;
        v6_dst[12..16].copy_from_slice(&[203, 0, 113, 2]);
        let broken_embedded = vec![0x50u8; 24]; // version 5: invalid
        let frame = v6_frame(4, [0; 16], v6_dst, &broken_embedded);
        assert_eq!(classify_frame(&frame), FrameClass::V4InV6);

        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(frame);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::DroppedInvalid);
        assert_eq!(forwarder.stats().dropped_invalid, 1);
    }

    #[test]
    fn process_v6_defensive_parse_refuses_broken_grammar() {
        // The pump classifies before processing; a direct call with a
        // broken v6 buffer exercises the fail-closed parse guard.
        let device = FakeTunDevice::new("aeris0", 1500);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        let outcome = forwarder.process_v6(&[0x50u8; 48], &mut dispatch);
        assert_eq!(outcome, StepOutcome::DroppedInvalid);
        assert_eq!(forwarder.stats().dropped_invalid, 1);
    }

    #[test]
    fn pump_v6_loopback_reflection_and_filter_paths() {
        // v6 loopback is exactly ::1 (no 127/8-style range — RFC 4291):
        // reflection triggers on a ::1 destination.
        let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_loop_dst = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let udp = udp_datagram(3333, 4444, b"v6loop", &v6_src, &v6_loop_dst, false);
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // Loopback UDP: reflected.
        device.push_rx_frame(v6_frame(
            udp_grammar::PROTOCOL_NUMBER,
            v6_src,
            v6_loop_dst,
            &udp,
        ));
        // Multicast: filtered.
        device.push_rx_frame(v6_frame(
            PROTO_TCP,
            v6_src,
            [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            b"m",
        ));
        // Excluded (fd00::/64 list): dropped excluded.
        device.push_rx_frame(v6_frame(
            PROTO_TCP,
            v6_src,
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
            b"e",
        ));
        // Global TCP: dispatched.
        device.push_rx_frame(v6_frame(
            PROTO_TCP,
            v6_src,
            [0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            b"t",
        ));
        // Unknown next header (GRE): dropped protocol.
        device.push_rx_frame(v6_frame(
            47,
            v6_src,
            [0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            b"g",
        ));
        // Loopback destination with a non-UDP next header: the
        // reflection path declines — filtered (no reflection for
        // TCP in C.7c).
        device.push_rx_frame(v6_frame(PROTO_TCP, v6_src, v6_loop_dst, b"t"));

        let mut forwarder = Forwarder::new(
            device,
            ForwardPolicy::default(),
            test_wiring_v6_excluded(vec![[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]),
        );
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::UdpReflected
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedFiltered
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedExcluded
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch).unwrap().unwrap(),
            StepOutcome::DroppedFiltered
        );
        let stats = forwarder.stats();
        assert_eq!(stats.udp_reflected, 1);
        assert_eq!(stats.dropped_filtered, 2);
        assert_eq!(stats.dropped_excluded, 1);
        assert_eq!(stats.tcp_dispatched, 1);
        assert_eq!(stats.dropped_protocol, 1);
        // The reflected frame landed in the device send log.
        assert_eq!(forwarder.device().tx_log().len(), 1);
    }

    #[test]
    fn pump_udp_broken_headers_drop_invalid() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // (a) Protocol UDP but fewer than 8 bytes of UDP present:
        // the header parse refuses.
        device.push_rx_frame(v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"abcd",
        ));
        // (b) UDP length field below the minimum.
        let mut short_len = v4_udp_frame(1, 2, [198, 51, 100, 1], [203, 0, 113, 2], b"", true);
        short_len[24..26].copy_from_slice(&4u16.to_be_bytes());
        device.push_rx_frame(short_len);
        // (c) UDP length beyond the frame.
        let mut long_len = v4_udp_frame(1, 2, [198, 51, 100, 1], [203, 0, 113, 2], b"", true);
        long_len[24..26].copy_from_slice(&100u16.to_be_bytes());
        device.push_rx_frame(long_len);

        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        for _ in 0..3 {
            let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
            assert_eq!(outcome, StepOutcome::DroppedInvalid);
        }
        assert_eq!(forwarder.stats().dropped_invalid, 3);
        assert_eq!(forwarder.stats().udp_enqueued, 0);
    }

    #[test]
    fn pump_loopback_reflection_write_drop_paths() {
        // (a) Ring full: the reflected frame drops with the counter;
        // the step outcome stays UdpReflected (the path ran).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.set_ring_full(true);
        device.push_rx_frame(v4_udp_frame(
            1111,
            2222,
            [127, 0, 0, 1],
            [127, 0, 0, 2],
            b"l",
            false,
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::UdpReflected);
        assert_eq!(forwarder.stats().udp_reflected, 0);
        assert_eq!(forwarder.stats().reflection_write_drops, 1);

        // (b) Write error (reflected frame over MTU): counted as a
        // drop; the step never propagates device write errors (the
        // reference loop keeps running).
        let mut device = FakeTunDevice::new("aeris1", 68);
        device.start_session().unwrap();
        device.push_rx_frame(v4_udp_frame(
            1111,
            2222,
            [127, 0, 0, 1],
            [127, 0, 0, 2],
            &[7u8; 60],
            false,
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::UdpReflected);
        assert_eq!(forwarder.stats().reflection_write_drops, 1);

        // (c) Broken loopback grammar via the pump: invalid, not
        // reflected (the reflector refuses; the counter records it).
        let mut device = FakeTunDevice::new("aeris2", 1500);
        device.start_session().unwrap();
        let mut broken = v4_udp_frame(1, 2, [127, 0, 0, 1], [127, 0, 0, 2], b"", true);
        broken[24..26].copy_from_slice(&4u16.to_be_bytes());
        device.push_rx_frame(broken);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::UdpReflected);
        assert_eq!(forwarder.stats().dropped_invalid, 1);
        assert_eq!(forwarder.stats().udp_reflected, 0);
    }

    /// A dispatch that owes canned replies (the C.7d1 write-back
    /// path): every drain hands the buffer over, mirroring the
    /// terminator's buffered-replies discipline.
    struct ReplyingDispatch {
        owed: Vec<Vec<u8>>,
    }

    impl FrameDispatch for ReplyingDispatch {
        fn on_tcp(&mut self, _frame: &[u8]) {}
        fn on_icmp(&mut self, _frame: &[u8]) {}
        fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
            out.append(&mut self.owed);
        }
    }

    #[test]
    fn pump_step_writes_back_dispatch_replies() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        device.push_rx_frame(v4_frame(
            PROTO_ICMP_V4,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"icmp",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = ReplyingDispatch {
            owed: vec![v4_frame(
                PROTO_TCP,
                [203, 0, 113, 2],
                [198, 51, 100, 1],
                b"syn-ack",
            )],
        };
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        // The dispatch outcome is unchanged by the write-back (the
        // dispatch path ran; the replies ride afterwards).
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        assert_eq!(forwarder.stats().replies_written, 1);
        assert_eq!(forwarder.stats().reply_write_drops, 0);
        // The reply rode the device write path.
        assert_eq!(forwarder.device().tx_log().len(), 1);
        // The drain emptied the owed buffer (the terminator parity:
        // a second step writes nothing new).
        assert!(dispatch.owed.is_empty());
        // The second step dispatches the ICMP frame (the double's
        // no-op body runs; the drain hands over nothing new).
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::IcmpDispatched);
        assert_eq!(forwarder.stats().replies_written, 1);
        assert_eq!(forwarder.device().tx_log().len(), 1);
    }

    #[test]
    fn pump_step_reply_write_drop_paths() {
        // (a) Ring full: the reply drops with the counter; the step
        // outcome stays TcpDispatched (the path ran).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.set_ring_full(true);
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = ReplyingDispatch {
            owed: vec![v4_frame(
                PROTO_TCP,
                [203, 0, 113, 2],
                [198, 51, 100, 1],
                b"syn-ack",
            )],
        };
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        assert_eq!(forwarder.stats().replies_written, 0);
        assert_eq!(forwarder.stats().reply_write_drops, 1);
        assert!(forwarder.device().tx_log().is_empty());

        // (b) Write error (reply over MTU): counted as a drop; the
        // step never propagates device write errors (the reference
        // loop keeps running - the reflection parity).
        let mut device = FakeTunDevice::new("aeris1", 68);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = ReplyingDispatch {
            owed: vec![v4_frame(
                PROTO_TCP,
                [203, 0, 113, 2],
                [198, 51, 100, 1],
                &[9u8; 60],
            )],
        };
        let outcome = forwarder.pump_step(&mut dispatch).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        assert_eq!(forwarder.stats().reply_write_drops, 1);
    }
}
