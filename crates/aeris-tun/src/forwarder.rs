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
//! - Fragmented frames (C.7d2): fed into the rips reassembler table
//!   (reference `add()` parity: boundary guards BEFORE the table,
//!   stale expiry on every pump step — counted as fragment drops,
//!   documented extension; memory-accounting eviction instead of the
//!   reference packet cap — the rips divergence). A completed
//!   datagram is rebuilt as a synthetic CLEAN frame (fixed header +
//!   payload) and re-enters the pipeline exactly once (depth-1
//!   recursion; the synthetic frame carries no extensions and is
//!   never fragmented). IPv6 extension chains are walked with the
//!   rips iterator (fail-closed); an atomic fragment skips the table
//!   (direct dispatch via reconstruction — documented divergence
//!   from the reference instant completion).
//! - Exception lists (route-exclude): the resolved
//!   `tun.route-exclude-action` decides (11-3c — D-58). `drop` (the
//!   default): a matching destination DROPS — excluded traffic never
//!   leaks through the tunnel (no-leak posture, AGENTS §2); `direct`/
//!   `pipeline`: the excluded flow rides the session layer (the
//!   pipeline decides the leg; the `excluded_passed` counter
//!   attributes the exclusion cause).
//! - 4in6 frames: classified `V4InV6`; the destination filter applies
//!   the v4 rule set to the extracted v4 address (documented policy);
//!   loopback reflection reverses the OUTER v6 addresses and reflects
//!   the embedded v4 through the existing v4 logic (C.7d2).
//! - D-71 срез 2 (01.01): the UDP side left the forwarder — the flow
//!   registry ownership migrated to the rips transport via the
//!   `UdpTerminator` (единый путь: EVERY UDP frame rides the rips
//!   transport regardless of the plane). The forwarder keeps the
//!   classification gate (the UDP grammar drops ride its counters),
//!   the loopback reflection and the dispatch boundary
//!   ([`FrameDispatch::on_udp`]); the queue outcomes ride the
//!   transport diagnostics (`UdpFlowStats`).

use std::net::{Ipv4Addr, Ipv6Addr};

use aeris_rips::checksum;
use aeris_rips::fragment::{
    self as fragment_grammar, FragmentKey, FragmentSpan, Fragmentation, ProcessOutcome,
};
use aeris_rips::ipv4::{self as ipv4_grammar, Ipv4Header};
use aeris_rips::ipv6::{self as ipv6_grammar, Ipv6Header};
use aeris_rips::ipv6_ext::{
    self as ipv6_ext_grammar, ExtHeaderItem, Ipv6FragmentHeader, Ipv6PayloadIterator,
};
use aeris_rips::udp::{self as udp_grammar, UdpHeader};

use crate::config::{
    Ipv4Cidr, Ipv6Cidr, RouteExcludeAction, TunWiring, cidr_contains_v4, cidr_contains_v6,
};
use crate::device::TunDevice;
use crate::error::TunError;
use crate::frag_write::{FragmentFamily, fragment_frames};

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

// RFC 8200 fixed-header field offsets for the synthetic rebuild
// (payload length, next header; the layout is validated by the
// parser before any rewrite — C.7d2).
const V6_PAYLOAD_LEN_OFF: usize = 4;
const V6_NEXT_HEADER_OFF: usize = 6;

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
/// lists; the byte-array call shape wraps the shared house grammar —
/// [`cidr_contains_v4`], the one implementation the forwarder and the
/// pipeline exclusion plan share).
fn contains_v4(cidr: &Ipv4Cidr, addr: [u8; 4]) -> bool {
    cidr_contains_v4(*cidr, Ipv4Addr::from(addr))
}

/// IPv6 prefix containment (same grammar as [`contains_v4`]).
fn contains_v6(cidr: &Ipv6Cidr, addr: [u8; 16]) -> bool {
    cidr_contains_v6(*cidr, Ipv6Addr::from(addr))
}

/// Reflection family: the caller classifies loopback frames BEFORE
/// reflection (C.7d2: 4in6 joins the families — the outer v6 addresses
/// reverse and the embedded v4 reflects). Exhaustive match, no dead
/// arm (AGENTS §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReflectFamily {
    /// IPv4 loopback frame.
    V4,
    /// IPv6 loopback frame.
    V6,
    /// 4in6 loopback frame (C.7d2): the embedded v4 destination is
    /// loopback; the reflection reverses the outer v6 addresses AND
    /// reflects the embedded v4 through the existing v4 logic.
    V4InV6,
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
/// 4in6 (C.7d2): the embedded v4 part reflects through the v4 logic
/// (the UDP pseudo-header covers the EMBEDDED addresses — the
/// effective flow identity), the outer v6 addresses reverse.
fn reflect_udp_frame(frame: &[u8], family: ReflectFamily) -> Option<Vec<u8>> {
    match family {
        ReflectFamily::V4 => reflect_udp_v4(frame),
        ReflectFamily::V6 => reflect_udp_v6(frame),
        ReflectFamily::V4InV6 => reflect_udp_v4in6(frame),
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

/// 4in6 reflection (C.7d2 contract item д): the embedded v4 part
/// reflects through the existing v4 logic on the sub-frame (addresses,
/// ports, header checksum, UDP pseudo-header over the EMBEDDED
/// addresses — the effective flow identity), then the outer v6
/// addresses reverse (RFC 8200 offsets; IPv6 has no header checksum).
fn reflect_udp_v4in6(frame: &[u8]) -> Option<Vec<u8>> {
    // The embedded reflection runs on the sub-frame starting at the
    // fixed v6 header end; a too-short frame refuses here.
    let embedded = reflect_udp_v4(frame.get(ipv6_grammar::FIXED_HEADER_SIZE..)?)?;
    let mut out = frame.to_vec();
    out[ipv6_grammar::FIXED_HEADER_SIZE..].copy_from_slice(&embedded);
    // Outer address reversal (both offsets live below the embedded
    // area; the source reads stay on the immutable original).
    out[V6_SRC_OFF..V6_SRC_OFF + 16].copy_from_slice(&frame[V6_DST_OFF..V6_DST_OFF + 16]);
    out[V6_DST_OFF..V6_DST_OFF + 16].copy_from_slice(&frame[V6_SRC_OFF..V6_SRC_OFF + 16]);
    Some(out)
}

/// Rebuild a clean synthetic frame for the depth-1 re-entry (C.7d2):
/// the fixed-header template of the source frame (version/TC/flow/
/// addresses/hop limit preserved) with the payload-length and
/// next-header fields rewritten (reference `setIPLength` parity),
/// followed by `payload`. The synthetic frame carries NO extension
/// headers, so the terminator's raw re-parse sees a clean grammar.
///
/// Soundness: every caller bounds `payload` by the declared u16
/// payload length (the parser validated it against the frame), so the
/// length field never overflows.
fn build_v6_synthetic(frame: &[u8], next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ipv6_grammar::FIXED_HEADER_SIZE + payload.len());
    out.extend_from_slice(&frame[..ipv6_grammar::FIXED_HEADER_SIZE]);
    out[V6_PAYLOAD_LEN_OFF..V6_PAYLOAD_LEN_OFF + 2]
        .copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[V6_NEXT_HEADER_OFF] = next_header;
    out.extend_from_slice(payload);
    out
}

/// Handler boundary (contract decision 10, C.7d1 amendment): the TCP
/// handler landed with C.7d1 (the session registry + terminator in
/// `tcp_session`); the ICMP handlers join with C.7d2. The UDP side
/// landed with D-71 срез 2: the dispatch boundary carries the raw UDP
/// frames to the `UdpTerminator` (the rips datagram machine — единый
/// путь: every plane's UDP rides the rips transport).
pub trait FrameDispatch {
    /// A TCP frame reached the dispatch boundary (raw frame bytes;
    /// the C.7d1 terminator converts and terminates).
    fn on_tcp(&mut self, frame: &[u8]);

    /// An ICMP frame reached the dispatch boundary (echo/reject
    /// handling lands with C.7d2).
    fn on_icmp(&mut self, frame: &[u8]);

    /// A UDP frame reached the dispatch boundary (D-71 срез 2: the
    /// UDP side terminates it into the rips datagram machine — the
    /// raw frame crosses the boundary, the terminator re-parses it
    /// (the `parse_tcp_frame` discipline: an extension chain never
    /// rides the boundary)). The default is empty — a dispatch side
    /// WITHOUT the UDP role (test doubles) does not override it (the
    /// `drain_replies` precedent).
    fn on_udp(&mut self, frame: &[u8]) {
        let _ = frame;
    }

    /// The replies the dispatch side owes the wire (C.7d1 contract
    /// decision 6): the pump writes them back through the device
    /// after the dispatch (the drop state rides the stats counters).
    /// The default is empty - a dispatch side that owes nothing (the
    /// UDP path, test doubles) does not override it.
    fn drain_replies(&mut self, _out: &mut Vec<Vec<u8>>) {}
}

/// Cumulative pump diagnostics (contract decisions 4/9/11). The UDP
/// queue diagnostics (enqueued / dropped per cause / idle lifecycle)
/// ride the transport side since D-71 срез 2 (`UdpFlowStats` — the
/// terminator owns the registry); this struct keeps the pump-side
/// counters (classification, reflection, write-back).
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
    /// Frames whose destination matched an exclusion list but rode the
    /// pipeline anyway (11-3c — `tun.route-exclude-action` ≠ `drop`,
    /// D-58: the `direct`/`pipeline` actions pass the excluded flow
    /// to the session layer; the forwarder cannot know WHICH leg the
    /// pipeline picks — the per-leg attribution rides the pipeline
    /// counters, the exclusion-specific count rides this one).
    pub excluded_passed: u64,
    /// Drops: fragmented frame — malformed grammar, overlap/conflict,
    /// boundary guard or stale expiry (C.7d2; the expiry extension is
    /// documented: the reference resets stale entries silently).
    pub dropped_fragmented: u64,
    /// Fragments buffered into the reassembler table (C.7d2).
    pub fragments_buffered: u64,
    /// Datagrams reassembled from fragments (C.7d2).
    pub reassembled: u64,
    /// Drops: protocol without a forwarder path.
    pub dropped_protocol: u64,
    /// Frames dispatched to the TCP handler.
    pub tcp_dispatched: u64,
    /// Frames dispatched to the ICMP handler.
    pub icmp_dispatched: u64,
    /// Loopback UDP frames reflected back to the device.
    pub udp_reflected: u64,
    /// Reflection write-back drops (send ring full).
    pub reflection_write_drops: u64,
    /// Dispatch replies written back to the device (C.7d1).
    pub replies_written: u64,
    /// Dispatch reply write-back drops (ring full / device error /
    /// oversized frame; C.7d1 contract decision 6).
    pub reply_write_drops: u64,
    /// Replies that left through the fragment writer (C.7d3: the
    /// reply exceeded the device MTU — counted per reply, success or
    /// drop alike; the atomic path never touches it).
    pub replies_fragmented: u64,
}

/// Outcome of one pump step (contract decision 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// TCP frame dispatched.
    TcpDispatched,
    /// ICMP frame dispatched.
    IcmpDispatched,
    /// UDP frame dispatched to the UDP side (D-71 срез 2): the queue
    /// outcomes (enqueued / dropped per cause) ride the transport
    /// diagnostics (`UdpFlowStats`), the step outcome stays at the
    /// dispatch granularity (the `TcpDispatched` mirror).
    UdpDispatched,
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
    /// Fragmented frame buffered into the reassembler table (C.7d2):
    /// the datagram completes on a later fragment or expires (the
    /// expiry counts as [`StepOutcome::DroppedFragmented`]).
    FragmentPending,
    /// Fragmented frame dropped: malformed grammar, overlap/conflict,
    /// boundary guard or stale expiry (C.7d2).
    DroppedFragmented,
    /// Protocol without a forwarder path.
    DroppedProtocol,
}

/// The synchronous forwarder (C.7c): device frames in, dispatch out.
///
/// Ownership: the device, the policy and the wiring snapshot live
/// here; the UDP flow registry lives on the DISPATCH side (D-71 срез
/// 2: the `UdpTerminator` owns the rips transport — единый путь) and
/// the handler side reaches it through the terminator; the device
/// through [`Forwarder::device`] / [`Forwarder::device_mut`]. The
/// threaded loop lifetime landed with C.7d4 (aeris-core `tun_runtime`).
pub struct Forwarder<D: TunDevice> {
    device: D,
    policy: ForwardPolicy,
    wiring: TunWiring,
    /// Fragment reassembly table (C.7d2; the rips defaults — the
    /// injectable configuration lands with d3 if the wiring needs it).
    fragments: Fragmentation,
    /// Identification sequence for the outgoing fragment writer
    /// (C.7d3; starts at 1, wraps — the collision posture stays
    /// probabilistic, the frag_write module docs).
    fragment_ids: u32,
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
            fragments: Fragmentation::with_defaults(),
            fragment_ids: 1,
            stats: ForwardStats::default(),
        }
    }

    /// Cumulative diagnostics.
    #[must_use]
    pub fn stats(&self) -> &ForwardStats {
        &self.stats
    }

    /// The forwarding policy in effect.
    #[must_use]
    pub fn policy(&self) -> &ForwardPolicy {
        &self.policy
    }

    /// The device the forwarder drives (diagnostics; the write-back
    /// assertions and the C.7d4 runtime loop inspect it through this
    /// handle).
    #[must_use]
    pub fn device(&self) -> &D {
        &self.device
    }

    /// The device the forwarder drives (mutable handle: the C.7d
    /// runtime loop closes it through this accessor on the shutdown
    /// path — the ownership stays with the forwarder).
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// One pump step (contract decision 2): expire stale fragments →
    /// read → classify → filter → dispatch → reflect/write-back.
    ///
    /// `now_ms` is the caller's monotonic milliseconds (C.7d2: the
    /// reassembler expiry needs a clock; the explicit parameter follows
    /// the consumer-API precedent of d1 — the signature change is a
    /// documented deviation).
    ///
    /// `Ok(None)` = the receive ring held no frame right now (the
    /// caller decides wait/retry — device trait docs); device errors
    /// propagate (closed device, etc.).
    pub fn pump_step(
        &mut self,
        dispatch: &mut impl FrameDispatch,
        now_ms: u64,
    ) -> Result<Option<StepOutcome>, TunError> {
        // C.7d2: stale reassemblers expire on EVERY step — time passes
        // regardless of ring activity. The reference resets a stale
        // entry silently on next use; Aeris counts each expiry as a
        // fragment drop (documented extension of `dropped_fragmented`).
        let expired = self.fragments.evict_expired(now_ms);
        self.stats.dropped_fragmented += expired as u64;
        let Some(frame) = self.device.read_frame()? else {
            return Ok(None);
        };
        self.stats.frames_read += 1;
        let outcome = self.process_frame(&frame, dispatch, now_ms, false);
        // The dispatch-side replies ride the write-back (C.7d1
        // contract decision 6): the device stays in the forwarder's
        // ownership, the allocations stay explicit. C.7d3: an
        // oversized reply leaves through the fragment writer
        // (contract decision 9) instead of failing the write.
        let mut replies = Vec::new();
        dispatch.drain_replies(&mut replies);
        self.write_back_replies(&mut replies);
        Ok(Some(outcome))
    }

    /// Write one dispatch reply back to the device (C.7d3).
    ///
    /// A reply that fits the MTU writes as-is (the C.7d1 path). An
    /// oversized reply leaves as a sequence of IP fragments: the
    /// family comes from the version nibble, the fixed-header template
    /// rides the leading bytes (the reply producers build fixed headers
    /// only — a v4 reply carrying options refuses), the identification
    /// draws from the forwarder sequence. The reply counts as written
    /// when every fragment landed; ANY failure drops the whole reply
    /// once — a partial write already on the ring cannot be undone (the
    /// receiver discards the incomplete datagram on timeout). The step
    /// never propagates device write errors (the reference loop keeps
    /// running — the reflection parity).
    fn write_back_reply(&mut self, reply: &[u8]) {
        let mtu = self.device.mtu() as usize;
        if reply.len() <= mtu {
            match self.device.write_frame(reply) {
                Ok(crate::device::FrameWrite::Written) => {
                    self.stats.replies_written += 1;
                }
                Ok(crate::device::FrameWrite::DroppedRingFull) | Err(_) => {
                    // Ring full or device error (closed/inactive):
                    // counted as a drop, the step keeps running.
                    self.stats.reply_write_drops += 1;
                }
            }
            return;
        }
        // C.7d3: oversized reply — the fragment writer takes over.
        self.stats.replies_fragmented += 1;
        let family = match reply.first().map(|byte| byte >> 4) {
            Some(4) => FragmentFamily::V4,
            Some(6) => FragmentFamily::V6,
            // Not an IP frame at all: refuse (fail-closed).
            _ => {
                self.stats.reply_write_drops += 1;
                return;
            }
        };
        // The v4 template is the fixed header only: an options word
        // would be cut by the 20-byte template (the producers never
        // emit options — parity posture).
        if family == FragmentFamily::V4 && reply.first().is_some_and(|byte| byte & 0x0f != 5) {
            self.stats.reply_write_drops += 1;
            return;
        }
        let template_len = match family {
            FragmentFamily::V4 => 20,
            FragmentFamily::V6 => 40,
        };
        let Some((template, payload)) = reply.split_at_checked(template_len) else {
            // Shorter than the fixed template: refuse.
            self.stats.reply_write_drops += 1;
            return;
        };
        let id = self.fragment_ids;
        self.fragment_ids = self.fragment_ids.wrapping_add(1);
        let Some(frames) = fragment_frames(family, template, payload, self.device.mtu(), id) else {
            // Not fragmentable (the MTU leaves no fragment room):
            // counted as a drop.
            self.stats.reply_write_drops += 1;
            return;
        };
        let mut written = true;
        for frame in frames {
            match self.device.write_frame(&frame) {
                Ok(crate::device::FrameWrite::Written) => {}
                Ok(crate::device::FrameWrite::DroppedRingFull) | Err(_) => {
                    written = false;
                    break;
                }
            }
        }
        if written {
            self.stats.replies_written += 1;
        } else {
            self.stats.reply_write_drops += 1;
        }
    }

    /// Write a batch of replies back to the device (C.7d4: the
    /// runtime loop's pipeline-replica entry point).
    ///
    /// Every reply rides [`Self::write_back_reply`] (the MTU-fit
    /// path or the fragment writer — the fragmentation discipline,
    /// the counters and the identification sequence are shared with
    /// the dispatch replies, NOT duplicated). On return the vector is
    /// CLEARED (the caller owns the buffer; the clear signals
    /// consumption — a stale reply never rides a second batch).
    pub fn write_back_replies(&mut self, replies: &mut Vec<Vec<u8>>) {
        for reply in replies.drain(..) {
            self.write_back_reply(&reply);
        }
    }

    /// Frame processing pipeline. `synthetic` marks a rebuilt frame
    /// re-entering exactly once (C.7d2 depth-1 recursion): the v6 arm
    /// bounds the unwrap budget there; the v4 arms ignore it (the v4
    /// synthetic frames are clean by construction — the encoder never
    /// fragments and carries no options).
    fn process_frame(
        &mut self,
        frame: &[u8],
        dispatch: &mut impl FrameDispatch,
        now_ms: u64,
        synthetic: bool,
    ) -> StepOutcome {
        match classify_frame(frame) {
            FrameClass::TooShort => {
                self.stats.dropped_short += 1;
                StepOutcome::DroppedShort
            }
            FrameClass::Invalid => {
                self.stats.dropped_invalid += 1;
                StepOutcome::DroppedInvalid
            }
            FrameClass::V4 => self.process_v4_family(frame, 0, false, dispatch, now_ms),
            FrameClass::V4InV6 => {
                // 4in6: the embedded v4 header starts at the fixed v6
                // header end; the v4 rule set applies to the extracted
                // destination (documented policy).
                self.process_v4_family(
                    frame,
                    ipv6_grammar::FIXED_HEADER_SIZE,
                    true,
                    dispatch,
                    now_ms,
                )
            }
            FrameClass::V6 => self.process_v6(frame, dispatch, now_ms, synthetic),
        }
    }

    /// Shared v4 processing for pure v4 frames (`ip_offset = 0`) and
    /// 4in6 frames (`ip_offset = 40`, `in_v6 = true`: the reflection
    /// reverses the outer v6 addresses — C.7d2).
    fn process_v4_family(
        &mut self,
        frame: &[u8],
        ip_offset: usize,
        in_v6: bool,
        dispatch: &mut impl FrameDispatch,
        now_ms: u64,
    ) -> StepOutcome {
        let Some(header) = Ipv4Header::parse(frame.get(ip_offset..).unwrap_or(&[])).ok() else {
            self.stats.dropped_invalid += 1;
            return StepOutcome::DroppedInvalid;
        };
        let dst = header.dst_addr();
        let protocol = header.protocol();

        // Loopback reflection precedes the forwardability filter
        // (loopback is "non-global" under the filter rule set; the
        // reference reflects loopback — documented order). The 4in6
        // family reverses the outer v6 addresses as well (C.7d2).
        if ipv4_grammar::is_loopback(dst) {
            if self.policy.reflect_loopback && protocol == udp_grammar::PROTOCOL_NUMBER {
                let family = if in_v6 {
                    ReflectFamily::V4InV6
                } else {
                    ReflectFamily::V4
                };
                return self.reflect_udp(frame, family);
            }
            self.stats.dropped_filtered += 1;
            return StepOutcome::DroppedFiltered;
        }
        if !is_forwardable_v4(&self.policy, dst) {
            self.stats.dropped_filtered += 1;
            return StepOutcome::DroppedFiltered;
        }
        // Exception handling (11-3c — D-58): the resolved action
        // decides. `drop` keeps the fail-closed posture (the no-leak
        // divergence: an excluded destination never leaks through the
        // tunnel — routing prevention, C.7d); `direct`/`pipeline`
        // pass the excluded flow to the session layer (the pipeline
        // decides the leg — the dedicated counter attributes the
        // exclusion cause).
        if self
            .wiring
            .route_exclude_addresses_v4
            .iter()
            .any(|cidr| contains_v4(cidr, dst))
        {
            match self.wiring.route_exclude_action {
                RouteExcludeAction::Drop => {
                    self.stats.dropped_excluded += 1;
                    return StepOutcome::DroppedExcluded;
                }
                RouteExcludeAction::Direct | RouteExcludeAction::Pipeline => {
                    self.stats.excluded_passed += 1;
                }
            }
        }
        // Fragmentation (C.7d2): the reassembler table (reference
        // `add()` parity: boundary guards BEFORE the table, stale
        // expiry on every pump step; the memory-accounting eviction
        // replaces the reference packet cap — documented rips
        // divergence). For 4in6 frames the key carries the EMBEDDED
        // v4 addresses (the effective flow identity — documented
        // policy) and the completion rebuilds a pure v4 frame.
        if header.is_fragment() {
            return self.feed_v4_fragment(&header, protocol, now_ms, dispatch);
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
            udp_grammar::PROTOCOL_NUMBER => {
                self.dispatch_udp(frame, ip_offset + header.header_len(), dispatch)
            }
            _ => {
                self.stats.dropped_protocol += 1;
                StepOutcome::DroppedProtocol
            }
        }
    }

    /// Feed one IPv4 fragment into the reassembler table (C.7d2).
    ///
    /// Identity: `{src, dst, id, proto}` (RFC 791 section 2.3; the id
    /// round-trips the wire u16 field). The boundary guard runs BEFORE
    /// the table (reference `add()` pre-check parity): non-empty
    /// payload + the v4 reassembly bound — 65535 − 20, the reference
    /// `most` check expressed in the inclusive-end convention (the
    /// last byte offset stays within 65515).
    fn feed_v4_fragment(
        &mut self,
        header: &Ipv4Header<'_>,
        protocol: u8,
        now_ms: u64,
        dispatch: &mut impl FrameDispatch,
    ) -> StepOutcome {
        let src = header.src_addr();
        let dst = header.dst_addr();
        // The fragment payload: everything after the v4 header,
        // bounded by the declared total length (the parser validated
        // the bound against the frame).
        let data = header.payload();
        let start = usize::from(header.fragment_offset());
        if fragment_grammar::validate_fragment_payload(
            start,
            data.len(),
            fragment_grammar::MAX_PAYLOAD_V4 - 20,
        )
        .is_err()
        {
            self.stats.dropped_fragmented += 1;
            return StepOutcome::DroppedFragmented;
        }
        let key = FragmentKey::V4 {
            src,
            dst,
            id: u32::from(header.id()),
            proto: protocol,
        };
        let span = FragmentSpan {
            first: header.fragment_offset(),
            // Soundness: the guard above bounds start + len <= 65516
            // (len >= 1 behind it), so the inclusive last fits the
            // u16 domain; the fallback degrades to a rips argument
            // rejection (fail-closed), never to corruption.
            last: u16::try_from(start + data.len() - 1).unwrap_or(u16::MAX),
        };
        match self
            .fragments
            .process(now_ms, key, span, header.more_fragments(), protocol, data)
        {
            Ok(ProcessOutcome::Incomplete) => {
                self.stats.fragments_buffered += 1;
                StepOutcome::FragmentPending
            }
            Ok(ProcessOutcome::Complete { proto, data }) => {
                self.stats.reassembled += 1;
                // The synthetic frame: the fixed 20-byte header
                // through the rips encoder (DF clear — the synthetic
                // frame is never fragmented; TTL 64 — the Aeris
                // profile default) + the reassembled payload.
                let mut hdr = [0u8; ipv4_grammar::MIN_HEADER_SIZE];
                let fields = ipv4_grammar::EncodeFields {
                    tos: 0,
                    identification: header.id(),
                    df: false,
                    ttl: 64,
                    protocol: proto,
                    src,
                    dst,
                };
                if ipv4_grammar::encode(&fields, data.len(), &mut hdr).is_err() {
                    // Edge: the reassembled payload fills the 16-bit
                    // total-length domain exactly (65516 + 20); the
                    // synthetic frame cannot be represented —
                    // fail-closed drop.
                    self.stats.dropped_fragmented += 1;
                    return StepOutcome::DroppedFragmented;
                }
                let mut synthetic = hdr.to_vec();
                synthetic.extend_from_slice(&data);
                // Depth-1 re-entry: the synthetic frame is clean
                // (atomic, no options) — it dispatches or drops on
                // this pass alone.
                self.process_frame(&synthetic, dispatch, now_ms, true)
            }
            Ok(ProcessOutcome::Dropped(_)) => {
                // Overlap/conflict: the whole reassembler is gone.
                self.stats.dropped_fragmented += 1;
                StepOutcome::DroppedFragmented
            }
            Err(_) => {
                // Malformed fragment grammar (MF alignment / span-data
                // mismatch — the latter unreachable behind the guard):
                // fail-closed drop.
                self.stats.dropped_fragmented += 1;
                StepOutcome::DroppedFragmented
            }
        }
    }

    fn process_v6(
        &mut self,
        frame: &[u8],
        dispatch: &mut impl FrameDispatch,
        now_ms: u64,
        synthetic: bool,
    ) -> StepOutcome {
        let Ok(header) = Ipv6Header::parse(frame) else {
            self.stats.dropped_invalid += 1;
            return StepOutcome::DroppedInvalid;
        };
        let dst = header.dst_addr();
        // The RAW next-header field drives the loopback reflection
        // check: the C.7c check order is preserved (the extension
        // walk below only refines the DISPATCH decision — documented).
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
        // Exception handling (11-3c — D-58: the v4 mirror — the
        // resolved action decides drop vs. pass-through).
        if self
            .wiring
            .route_exclude_addresses_v6
            .iter()
            .any(|cidr| contains_v6(cidr, dst))
        {
            match self.wiring.route_exclude_action {
                RouteExcludeAction::Drop => {
                    self.stats.dropped_excluded += 1;
                    return StepOutcome::DroppedExcluded;
                }
                RouteExcludeAction::Direct | RouteExcludeAction::Pipeline => {
                    self.stats.excluded_passed += 1;
                }
            }
        }

        // C.7d2: the extension-header chain walk (the rips iterator,
        // fail-closed, bounded by the declared payload length): the
        // chain refines WHICH protocol rides the payload; a fragment
        // header diverts to the reassembler (or to the direct atomic
        // dispatch).
        let payload = header.payload();
        let mut iter = Ipv6PayloadIterator::new(payload, next_header);
        loop {
            match iter.next() {
                // J (C.7d2): unreachable by construction — every
                // iterator arm yields a terminal item, an error
                // (done) or advances the chain, and this loop
                // consumes those. Defensive fail-closed guard.
                None => {
                    self.stats.dropped_invalid += 1;
                    return StepOutcome::DroppedInvalid;
                }
                Some(Err(_)) => {
                    // Malformed extension grammar: fail-closed.
                    self.stats.dropped_invalid += 1;
                    return StepOutcome::DroppedInvalid;
                }
                Some(Ok(
                    ExtHeaderItem::HopByHop(_)
                    | ExtHeaderItem::Routing(_)
                    | ExtHeaderItem::DestinationOptions(_)
                    | ExtHeaderItem::Experiment { .. },
                )) => continue,
                Some(Ok(ExtHeaderItem::NoNextHeader)) => {
                    self.stats.dropped_protocol += 1;
                    return StepOutcome::DroppedProtocol;
                }
                Some(Ok(ExtHeaderItem::Fragment(frag))) => {
                    if synthetic {
                        // Bounded unwrap budget (see the UpperLayer
                        // arm): a fragment header inside a synthetic
                        // frame is neither fed nor unwrapped again.
                        self.stats.dropped_protocol += 1;
                        return StepOutcome::DroppedProtocol;
                    }
                    // The fragment payload: everything after the
                    // 8-byte fragment header, bounded by the declared
                    // payload length. The table identity rides the
                    // key (RFC 8200 section 4.5: no protocol field).
                    let data = &payload[iter.parse_offset()..];
                    let key = FragmentKey::V6 {
                        src: header.src_addr(),
                        dst,
                        id: frag.id,
                    };
                    return self.handle_v6_fragment(frame, key, data, &frag, now_ms, dispatch);
                }
                Some(Ok(ExtHeaderItem::UpperLayer { protocol })) => {
                    let upper_offset = iter.parse_offset();
                    if upper_offset == 0 {
                        // Clean frame: dispatch the raw bytes directly.
                        return self.dispatch_v6_upper(frame, protocol, dispatch);
                    }
                    if synthetic {
                        // Bounded unwrap budget (documented): a
                        // synthetic frame gets exactly one chain walk;
                        // further extension unwrapping does not
                        // recurse. The reference drops these shapes
                        // after the fragment header anyway (its walk
                        // stops there).
                        self.stats.dropped_protocol += 1;
                        return StepOutcome::DroppedProtocol;
                    }
                    // Reconstruct: fixed header (next = upper
                    // protocol) + the upper-layer bytes. The
                    // terminator re-parses raw frames, so the
                    // extension chain cannot ride the dispatch
                    // boundary.
                    let upper = &payload[upper_offset..];
                    let rebuilt = build_v6_synthetic(frame, protocol, upper);
                    return self.process_frame(&rebuilt, dispatch, now_ms, true);
                }
            }
        }
    }

    /// The fragment-header arm of the v6 chain walk (C.7d2): atomic
    /// fragments dispatch directly (reconstruction, no table), the
    /// rest feed the reassembler. `data` is the fragment payload
    /// (after the fragment header, bounded by the declared length);
    /// `key` is the precomputed table identity (RFC 8200 section 4.5).
    /// The synthetic-budget guard lives at the call site (the flag
    /// never reaches this method).
    fn handle_v6_fragment(
        &mut self,
        frame: &[u8],
        key: FragmentKey,
        data: &[u8],
        frag: &Ipv6FragmentHeader,
        now_ms: u64,
        dispatch: &mut impl FrameDispatch,
    ) -> StepOutcome {
        if frag.is_atomic() {
            if frag.next_header == ipv6_ext_grammar::EXT_FRAGMENT {
                // A fragment header pointing at another fragment
                // header: the reference chain walk stops at the
                // fragment header and proto 44 has no dispatch
                // handler — parity drop.
                self.stats.dropped_protocol += 1;
                return StepOutcome::DroppedProtocol;
            }
            // Atomic fragment (offset 0, MF clear): direct dispatch
            // via reconstruction — the reassembler table is skipped
            // (the reference completes it instantly through `add()`;
            // the outcome is identical, the allocation is not —
            // documented divergence).
            let rebuilt = build_v6_synthetic(frame, frag.next_header, data);
            return self.process_frame(&rebuilt, dispatch, now_ms, true);
        }
        // Non-atomic: feed the reassembler table.
        // Guard BEFORE the table (reference `add()` pre-check parity):
        // non-empty payload + the family reassembly bound.
        let start = frag.fragment_offset_bytes();
        if fragment_grammar::validate_fragment_payload(
            start,
            data.len(),
            fragment_grammar::MAX_PAYLOAD_V6,
        )
        .is_err()
        {
            self.stats.dropped_fragmented += 1;
            return StepOutcome::DroppedFragmented;
        }
        let span = FragmentSpan {
            first: u16::try_from(start).unwrap_or(u16::MAX),
            // Soundness: the guard bounds start + len <= 65535 (len >=
            // 1 behind it); the fallback degrades to a rips argument
            // rejection (fail-closed), never to corruption.
            last: u16::try_from(start + data.len() - 1).unwrap_or(u16::MAX),
        };
        match self.fragments.process(
            now_ms,
            key,
            span,
            frag.more_fragments,
            frag.next_header,
            data,
        ) {
            Ok(ProcessOutcome::Incomplete) => {
                self.stats.fragments_buffered += 1;
                StepOutcome::FragmentPending
            }
            Ok(ProcessOutcome::Complete { proto, data }) => {
                self.stats.reassembled += 1;
                if proto == ipv6_ext_grammar::EXT_FRAGMENT {
                    // Fail-closed: the reassembled payload IS a
                    // fragment header — the synthetic frame would
                    // carry next 44, which has no dispatch handler
                    // (reference parity).
                    self.stats.dropped_fragmented += 1;
                    return StepOutcome::DroppedFragmented;
                }
                let rebuilt = build_v6_synthetic(frame, proto, &data);
                self.process_frame(&rebuilt, dispatch, now_ms, true)
            }
            Ok(ProcessOutcome::Dropped(_)) => {
                // Overlap/conflict: the whole reassembler is gone.
                self.stats.dropped_fragmented += 1;
                StepOutcome::DroppedFragmented
            }
            Err(_) => {
                // Malformed fragment grammar (MF alignment / span-data
                // mismatch — the latter unreachable behind the guard):
                // fail-closed drop.
                self.stats.dropped_fragmented += 1;
                StepOutcome::DroppedFragmented
            }
        }
    }

    /// Dispatch a clean v6 upper layer (C.7d2: the chain walk reached
    /// the terminal at offset 0 — the raw frame carries the protocol
    /// directly, or the synthetic rebuild made it so). The addressing
    /// no longer rides as a parameter (D-71 срез 2: the UDP side
    /// re-parses the raw frame — the `parse_tcp_frame` discipline).
    fn dispatch_v6_upper(
        &mut self,
        frame: &[u8],
        protocol: u8,
        dispatch: &mut impl FrameDispatch,
    ) -> StepOutcome {
        match protocol {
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
                // The upper layer rides at the fixed-header end: the
                // walk consumed the extensions, and a synthetic frame
                // carries none (C.7d2).
                self.dispatch_udp(frame, ipv6_grammar::FIXED_HEADER_SIZE, dispatch)
            }
            _ => {
                self.stats.dropped_protocol += 1;
                StepOutcome::DroppedProtocol
            }
        }
    }

    /// The UDP grammar gate + dispatch (D-71 срез 2): the forwarder
    /// owns the classification-side diagnostics (the broken-header
    /// drops ride `dropped_invalid`); the datagram machine owns the
    /// flow state — the raw frame crosses the dispatch boundary and
    /// the UDP side (the terminator) re-parses it (the
    /// `parse_tcp_frame` discipline: the extension chain cannot ride
    /// the boundary — the walk above rebuilds synthetic clean frames
    /// for exactly this reason). The queue outcomes (enqueued /
    /// dropped per cause) ride the transport diagnostics
    /// (`UdpFlowStats`), not the forwarder counters.
    fn dispatch_udp(
        &mut self,
        frame: &[u8],
        udp_start: usize,
        dispatch: &mut impl FrameDispatch,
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
        dispatch.on_udp(frame);
        StepOutcome::UdpDispatched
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
    use crate::tcp_session::TimeSource;
    use crate::udp_terminator::UdpTerminator;
    use aeris_rips::udp_transport::{DequeueOutcome, UdpAddr, UdpFlowKey};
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
            route_exclude_action: RouteExcludeAction::Drop,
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

    /// The stepping clock for the terminator-backed tests (D-54).
    struct StepClock {
        value: u64,
        step: u64,
    }

    impl TimeSource for StepClock {
        fn now_ns(&mut self) -> u64 {
            let current = self.value;
            self.value = self.value.saturating_add(self.step);
            current
        }
    }

    fn udp_terminator() -> UdpTerminator {
        UdpTerminator::new(StepClock {
            value: 0,
            step: 1_000_000,
        })
    }

    /// The composite dispatch (the loop composition mirror — the
    /// production shape rides aeris-core `tun_runtime`): the UDP side
    /// terminates into the rips machine, the TCP/ICMP frames ride the
    /// recorder.
    struct CompositeDispatch {
        udp: UdpTerminator,
        recorder: RecordingDispatch,
    }

    impl FrameDispatch for CompositeDispatch {
        fn on_tcp(&mut self, frame: &[u8]) {
            self.recorder.on_tcp(frame);
        }
        fn on_icmp(&mut self, frame: &[u8]) {
            self.recorder.on_icmp(frame);
        }
        fn on_udp(&mut self, frame: &[u8]) {
            self.udp.on_udp(frame);
        }
        fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
            self.udp.drain_replies(out);
            self.recorder.drain_replies(out);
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

        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::IcmpDispatched);
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        let mut dispatch = udp_terminator();

        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::UdpDispatched);
        assert_eq!(dispatch.stats().enqueued, 1);
        // The transport holds the datagram under the full-cone key.
        let key = UdpFlowKey {
            src: UdpAddr::V4(src),
            src_port: 5353,
        };
        let drained = dispatch.transport_mut().dequeue(&key, 0);
        match drained {
            DequeueOutcome::Datagram(datagram) => {
                assert_eq!(datagram.src_port, 5353);
                assert_eq!(datagram.dst_port, 80);
                assert_eq!(datagram.dst, UdpAddr::V4(dst));
                assert_eq!(datagram.payload, b"query");
            }
            other => panic!("unexpected dequeue: {other:?}"),
        }
    }

    #[test]
    fn pump_udp_late_datagram_after_flow_close_counts_the_drop() {
        // The C.7d2 per-flow close: a datagram arriving for a closed
        // flow refuses at the transport boundary — the registry counts
        // the drop (the `UdpFlowStats` diagnostics carry the causes
        // since D-71 срез 2).
        let src = [198, 51, 100, 1];
        let dst = [203, 0, 113, 2];
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_udp_frame(5353, 80, src, dst, b"first", false));
        device.push_rx_frame(v4_udp_frame(5353, 80, src, dst, b"late", false));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = udp_terminator();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::UdpDispatched
        );
        // The consumer closes the flow; the late datagram refuses.
        let key = UdpFlowKey {
            src: UdpAddr::V4(src),
            src_port: 5353,
        };
        dispatch.transport_mut().close(&key);
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::UdpDispatched
        );
        assert_eq!(dispatch.stats().enqueued, 1);
        assert_eq!(dispatch.stats().dropped_closed, 1);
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
        let mut dispatch = udp_terminator();
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::UdpDispatched);
        // The transport holds v6 endpoints (the terminator re-parse
        // carries both explicitly; no src/dst aliasing).
        let key = UdpFlowKey {
            src: UdpAddr::V6(src),
            src_port: 5353,
        };
        match dispatch.transport_mut().dequeue(&key, 0) {
            DequeueOutcome::Datagram(datagram) => {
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

        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        // Fragmented frame with a 1-byte MF payload: the reassembler
        // rejects it (MF sizes are multiples of 8 — reference `add()`
        // pre-check parity; C.7d2). The MF bit is bit 13 of the
        // flags/fragment word = 0x20 in the HIGH byte (offset 6).
        let mut fragmented = v4_frame(PROTO_TCP, [198, 51, 100, 1], [203, 0, 113, 2], b"f");
        fragmented[6] |= 0x20; // MF flag set.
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
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFiltered
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedExcluded
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        let stats = forwarder.stats();
        assert_eq!(stats.dropped_filtered, 1);
        assert_eq!(stats.dropped_excluded, 1);
        assert_eq!(stats.dropped_fragmented, 1);
        assert_eq!(stats.dropped_protocol, 1);
        assert!(dispatch.tcp.is_empty(), "no dispatch on drop paths");
        // Empty ring: None.
        assert_eq!(forwarder.pump_step(&mut dispatch, 0).unwrap(), None);
    }

    #[test]
    fn excluded_pass_through_follows_the_resolved_action() {
        // 11-3c (D-58): the resolved action decides — `drop` keeps
        // the fail-closed pin (the test above: DroppedExcluded +
        // dropped_excluded); `direct`/`pipeline` pass the excluded
        // frame to the session layer (the pipeline decides WHICH leg
        // carries it — the forwarder counts the exclusion cause only).
        for action in [RouteExcludeAction::Direct, RouteExcludeAction::Pipeline] {
            let mut wiring = test_wiring(vec![[192, 168, 0, 0]]);
            wiring.route_exclude_action = action;
            let mut device = FakeTunDevice::new("aeris0", 1500);
            device.start_session().unwrap();
            device.push_rx_frame(v4_frame(
                PROTO_TCP,
                [198, 51, 100, 1],
                [192, 168, 5, 5],
                b"e",
            ));
            let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), wiring);
            let mut dispatch = RecordingDispatch::default();
            // The excluded TCP frame dispatches like any other frame.
            assert_eq!(
                forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
                StepOutcome::TcpDispatched,
                "{action}"
            );
            let stats = forwarder.stats();
            assert_eq!(stats.excluded_passed, 1, "{action}");
            assert_eq!(stats.dropped_excluded, 0, "{action}");
            assert_eq!(stats.tcp_dispatched, 1, "{action}");
            assert_eq!(dispatch.tcp.len(), 1, "{action}");
        }
    }

    #[test]
    fn excluded_v6_pass_through_follows_the_resolved_action() {
        // The v6 mirror (D-58): the fd00::/64 exception list passes
        // under `pipeline`; the drop pin stays in the matrix test
        // below (DroppedExcluded).
        let mut wiring =
            test_wiring_v6_excluded(vec![[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]);
        wiring.route_exclude_action = RouteExcludeAction::Pipeline;
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v6_frame(
            PROTO_TCP,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
            b"e",
        ));
        let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), wiring);
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        let stats = forwarder.stats();
        assert_eq!(stats.excluded_passed, 1);
        assert_eq!(stats.dropped_excluded, 0);
        assert_eq!(dispatch.tcp.len(), 1);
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
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedShort
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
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
        let mut dispatch = udp_terminator();
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::UdpDispatched);
        // The flow key carries the EXTRACTED v4 source (documented:
        // the terminator re-parse applies the embedded-identity policy).
        let key = UdpFlowKey {
            src: UdpAddr::V4(embedded_src),
            src_port: 5353,
        };
        assert!(matches!(
            dispatch.transport_mut().dequeue(&key, 0),
            DequeueOutcome::Datagram(_)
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
            forwarder.pump_step(&mut dispatch, 0).unwrap();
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
            route_exclude_action: RouteExcludeAction::Drop,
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
    fn accessors_policy_and_terminator_transport() {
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
        let mut dispatch = udp_terminator();
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        // The UDP side lives on the terminator now (D-71 срез 2): the
        // handler-side inspection rides the transport handle.
        assert_eq!(dispatch.transport().flow_count(), 1);
        assert_eq!(dispatch.transport().pending_total(), 1);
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        let outcome = forwarder.process_v6(&[0x50u8; 48], &mut dispatch, 0, false);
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
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::UdpReflected
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFiltered
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedExcluded
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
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
        let mut dispatch = udp_terminator();
        for _ in 0..3 {
            let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
            assert_eq!(outcome, StepOutcome::DroppedInvalid);
        }
        assert_eq!(forwarder.stats().dropped_invalid, 3);
        // The grammar gate protects the terminator: nothing enqueued.
        assert_eq!(dispatch.stats().enqueued, 0);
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        // The dispatch outcome is unchanged by the write-back (the
        // dispatch path ran; the replies ride afterwards).
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        assert_eq!(forwarder.stats().replies_written, 1);
        assert_eq!(forwarder.stats().reply_write_drops, 0);
        // The reply fit the MTU: the atomic path, no fragmentation.
        assert_eq!(forwarder.stats().replies_fragmented, 0);
        // The reply rode the device write path.
        assert_eq!(forwarder.device().tx_log().len(), 1);
        // The drain emptied the owed buffer (the terminator parity:
        // a second step writes nothing new).
        assert!(dispatch.owed.is_empty());
        // The second step dispatches the ICMP frame (the double's
        // no-op body runs; the drain hands over nothing new).
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        assert_eq!(forwarder.stats().replies_written, 0);
        assert_eq!(forwarder.stats().reply_write_drops, 1);
        assert!(forwarder.device().tx_log().is_empty());

        // (b) C.7d3 behaviour change: the oversized reply no longer
        // fails the write — it leaves through the fragment writer.
        // MTU 68: the 80-byte reply becomes 48+12-byte fragments
        // (the room rounds down to a multiple of 8), both land.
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
        let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
        assert_eq!(outcome, StepOutcome::TcpDispatched);
        assert_eq!(forwarder.stats().reply_write_drops, 0);
        assert_eq!(forwarder.stats().replies_written, 1);
        assert_eq!(forwarder.stats().replies_fragmented, 1);
        assert_eq!(forwarder.device().tx_log().len(), 2);
    }

    // ===== C.7d3: fragment-capable reply write-back =====

    #[test]
    fn pump_step_fragmentes_oversized_v4_reply() {
        // MTU 1500: a 2020-byte reply leaves as 1480 + 520 fragments
        // (the fragment room rounds down to a multiple of 8). The
        // fragmentation path is protocol-agnostic — the oversized
        // UDP reply is the practical case, the grammar bytes here are
        // inert for the writer.
        let mut device = FakeTunDevice::new("aeris0", 1500);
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
                &[7u8; 2000],
            )],
        };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        let stats = forwarder.stats();
        assert_eq!(stats.replies_written, 1);
        assert_eq!(stats.replies_fragmented, 1);
        assert_eq!(stats.reply_write_drops, 0);
        let tx = forwarder.device().tx_log();
        assert_eq!(tx.len(), 2);
        // First fragment: MF set, offset 0, identification from the
        // forwarder sequence (starts at 1); the writer recomputes the
        // header checksum per fragment.
        let first = Ipv4Header::parse(&tx[0]).expect("first fragment");
        assert!(first.more_fragments());
        assert_eq!(first.fragment_offset(), 0);
        assert_eq!(first.id(), 1);
        assert!(first.verify_checksum());
        // Last fragment: MF clear, byte offset 1480.
        let last = Ipv4Header::parse(&tx[1]).expect("last fragment");
        assert!(!last.more_fragments());
        assert_eq!(last.fragment_offset(), 1480);
        assert_eq!(last.id(), 1);
        assert!(last.verify_checksum());
        // The template rides every fragment (same protocol/addresses).
        assert_eq!(first.protocol(), last.protocol());
        assert_eq!(first.src_addr(), last.src_addr());
    }

    #[test]
    fn pump_step_fragment_id_sequence_advances_per_reply() {
        // Two oversized replies draw the identification sequence in
        // order (1, then 2) — deterministic for tests (the collision
        // posture stays probabilistic, frag_write docs).
        let mut device = FakeTunDevice::new("aeris0", 68);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = ReplyingDispatch {
            owed: vec![
                v4_frame(PROTO_TCP, [203, 0, 113, 2], [198, 51, 100, 1], &[1u8; 60]),
                v4_frame(PROTO_TCP, [203, 0, 113, 2], [198, 51, 100, 1], &[2u8; 60]),
            ],
        };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        let tx = forwarder.device().tx_log();
        assert_eq!(tx.len(), 4);
        assert_eq!(Ipv4Header::parse(&tx[0]).expect("hdr").id(), 1);
        assert_eq!(Ipv4Header::parse(&tx[2]).expect("hdr").id(), 2);
    }

    #[test]
    fn pump_step_fragment_path_rejects_broken_templates() {
        // (a) Non-IP reply (version nibble outside {4, 6}): refuse.
        let mut device = FakeTunDevice::new("aeris0", 68);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut non_ip = vec![0u8; 80];
        non_ip[0] = 0x50; // version 5: not an IP frame
        let mut dispatch = ReplyingDispatch { owed: vec![non_ip] };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        assert_eq!(forwarder.stats().replies_fragmented, 1);
        assert_eq!(forwarder.stats().reply_write_drops, 1);
        assert_eq!(forwarder.stats().replies_written, 0);

        // (b) v4 with options (IHL != 5): the 20-byte template would
        // cut the options word — refuse (the producers emit fixed
        // headers only, parity posture).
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
        let mut optioned = v4_frame(PROTO_TCP, [203, 0, 113, 2], [198, 51, 100, 1], &[3u8; 60]);
        optioned[0] = 0x46; // version 4, IHL 6 (an options word)
        let mut dispatch = ReplyingDispatch {
            owed: vec![optioned],
        };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        assert_eq!(forwarder.stats().replies_fragmented, 1);
        assert_eq!(forwarder.stats().reply_write_drops, 1);
        assert_eq!(forwarder.stats().replies_written, 0);
    }

    #[test]
    fn pump_step_fragment_refuses_unfragmentable_mtu() {
        // The fragment writer refuses an MTU that leaves no fragment
        // room (mtu <= the 20-byte v4 prefix): the reply counts as a
        // drop (fail-closed). The test-double device takes the 19-byte
        // MTU (the domain bounds live in the config layer).
        let mut device = FakeTunDevice::new("aeris0", 19);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        // A 20-byte reply (fixed header only) exceeds the 19-byte MTU.
        let mut dispatch = ReplyingDispatch {
            owed: vec![v4_frame(
                PROTO_TCP,
                [203, 0, 113, 2],
                [198, 51, 100, 1],
                b"",
            )],
        };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        assert_eq!(forwarder.stats().replies_fragmented, 1);
        assert_eq!(forwarder.stats().reply_write_drops, 1);
        assert_eq!(forwarder.stats().replies_written, 0);
    }

    #[test]
    fn pump_step_fragmentes_oversized_v6_reply() {
        // The V6 family arm: an oversized v6 reply leaves through the
        // fragment writer (the 40-byte template + the v6 fragmentation
        // grammar the writer owns). The forwarder only routes the
        // family; the fragment count stays the writer's concern.
        let mut device = FakeTunDevice::new("aeris0", 1500);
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
            owed: vec![v6_frame(PROTO_TCP, V6_SRC, V6_DST, &[7u8; 2000])],
        };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        let stats = forwarder.stats();
        assert_eq!(stats.replies_written, 1);
        assert_eq!(stats.replies_fragmented, 1);
        assert_eq!(stats.reply_write_drops, 0);
        // The 2040-byte reply left as fragments (more than one frame).
        assert!(forwarder.device().tx_log().len() >= 2);
    }

    #[test]
    fn pump_step_ring_full_drops_mid_fragment() {
        // The fragment-path drop: the ring is full, so the FIRST
        // fragment write refuses — the writer stops mid-sequence and
        // the whole reply counts as a drop (a partial write cannot be
        // undone; the journal documents the posture).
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
                &[7u8; 2000],
            )],
        };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        let stats = forwarder.stats();
        assert_eq!(stats.replies_fragmented, 1);
        assert_eq!(stats.replies_written, 0);
        assert_eq!(stats.reply_write_drops, 1);
        // The first fragment refused: nothing landed on the wire.
        assert!(forwarder.device().tx_log().is_empty());
    }

    #[test]
    fn pump_step_refuses_reply_shorter_than_template() {
        // The truncated-frame guard: a reply longer than the MTU but
        // shorter than the fixed template refuses fail-closed. The
        // 15-byte v4-shaped frame exceeds the 10-byte MTU yet cannot
        // supply the 20-byte template (the domain bounds live in the
        // config layer; the double takes the small MTU).
        let mut device = FakeTunDevice::new("aeris0", 10);
        device.start_session().unwrap();
        device.push_rx_frame(v4_frame(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            b"syn",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut short = vec![0x45u8; 15]; // v4 version/IHL nibble + filler
        let mut dispatch = ReplyingDispatch {
            owed: vec![std::mem::take(&mut short)],
        };
        forwarder.pump_step(&mut dispatch, 0).unwrap();
        let stats = forwarder.stats();
        assert_eq!(stats.replies_fragmented, 1);
        assert_eq!(stats.reply_write_drops, 1);
        assert_eq!(stats.replies_written, 0);
    }

    // ===== C.7d2: fragmentation + v6 extension walk + 4in6 reflection =====

    const V6_SRC: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const V6_DST: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    /// An IPv4 fragment frame: the base v4 frame with the
    /// identification and the flags/fragment word patched (the
    /// inbound checksum goes stale — the forwarder does NOT verify
    /// inbound checksums, the trusted-local-TUN posture).
    fn v4_fragment(
        protocol: u8,
        src: [u8; 4],
        dst: [u8; 4],
        id: u16,
        offset_bytes: u16,
        more: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = v4_frame(protocol, src, dst, payload);
        frame[4..6].copy_from_slice(&id.to_be_bytes());
        // The flags/fragment word: bits 12..0 = the offset field in
        // 8-byte units, bit 13 = MF (0x2000 in the high byte).
        let word = (offset_bytes / 8) | if more { 0x2000 } else { 0 };
        frame[6..8].copy_from_slice(&word.to_be_bytes());
        frame
    }

    /// An IPv6 fragment header (the wire grammar: next, reserved,
    /// offset/reserved/M, id).
    fn v6_frag_hdr(next_header: u8, offset_bytes: u16, more: bool, id: u32) -> Vec<u8> {
        let mut v = vec![next_header, 0];
        let raw = ((offset_bytes / 8) << 3) | u16::from(more);
        v.extend_from_slice(&raw.to_be_bytes());
        v.extend_from_slice(&id.to_be_bytes());
        v
    }

    /// The v4-mapped IPv6 address form (::ffff:a.b.c.d).
    fn v4_mapped(v4: [u8; 4]) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[10] = 0xff;
        a[11] = 0xff;
        a[12..16].copy_from_slice(&v4);
        a
    }

    #[test]
    fn pump_v4_fragment_reassembly_completes_to_dispatch() {
        let src = [198, 51, 100, 1];
        let dst = [203, 0, 113, 2];
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // Fragment 1: offset 0, MF set, 8 bytes.
        device.push_rx_frame(v4_fragment(PROTO_TCP, src, dst, 7, 0, true, b"AAAAAAAA"));
        // Fragment 2: offset 8, MF clear, 8 bytes — completes.
        device.push_rx_frame(v4_fragment(PROTO_TCP, src, dst, 7, 8, false, b"BBBBBBBB"));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        // The completion re-enters the pipeline (depth 1) and
        // dispatches the synthetic CLEAN frame.
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        let stats = forwarder.stats();
        assert_eq!(stats.fragments_buffered, 1);
        assert_eq!(stats.reassembled, 1);
        assert_eq!(stats.tcp_dispatched, 1);
        // The re-entry does NOT inflate the read counter.
        assert_eq!(stats.frames_read, 2);
        assert_eq!(dispatch.tcp.len(), 1);
        let dispatched = &dispatch.tcp[0];
        let header = Ipv4Header::parse(dispatched).unwrap();
        assert_eq!(header.version(), 4);
        assert_eq!(header.header_len(), 20);
        assert_eq!(header.total_len(), 36);
        assert_eq!(header.payload_len(), 16);
        // The identification round-trips the wire field; the synthetic
        // header is atomic (DF clear, no fragment bits) and the
        // checksum is fresh.
        assert_eq!(header.id(), 7);
        assert_eq!(header.protocol(), PROTO_TCP);
        assert_eq!(header.src_addr(), src);
        assert_eq!(header.dst_addr(), dst);
        assert!(!header.dont_fragment());
        assert!(!header.is_fragment());
        assert!(header.verify_checksum());
        let mut expected = b"AAAAAAAA".to_vec();
        expected.extend_from_slice(b"BBBBBBBB");
        assert_eq!(&dispatched[20..], &expected);
    }

    #[test]
    fn pump_v4_fragment_boundary_guard_before_table() {
        // Offset 8191 units = 65528 bytes: the reassembled bound
        // (65535 - 20) rejects BEFORE the table (reference `add()`
        // pre-check parity).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            1,
            65528,
            true,
            b"AAAAAAAA",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
        assert_eq!(forwarder.stats().fragments_buffered, 0);
    }

    #[test]
    fn pump_v4_fragment_empty_payload_rejected() {
        // MF set but zero payload bytes: the guard rejects (the
        // reference `len(fragment) == 0` pre-check).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            2,
            0,
            true,
            b"",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
    }

    #[test]
    fn pump_v4_fragment_overlap_drops_whole_reassembler() {
        let src = [198, 51, 100, 1];
        let dst = [203, 0, 113, 2];
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // Fragments [0..15] and [8..23] overlap.
        device.push_rx_frame(v4_fragment(PROTO_TCP, src, dst, 3, 0, true, &[b'A'; 16]));
        device.push_rx_frame(v4_fragment(PROTO_TCP, src, dst, 3, 8, true, &[b'B'; 16]));
        // A fresh fragment of the SAME key after the drop: the
        // reassembler is gone — the new one starts empty.
        device.push_rx_frame(v4_fragment(PROTO_TCP, src, dst, 3, 0, true, &[b'C'; 8]));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
        assert_eq!(forwarder.stats().fragments_buffered, 2);
    }

    #[test]
    fn pump_v4_fragment_expiry_counts_dropped() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // Two distinct identities buffer; both expire at the v4
        // timeout (30 s default) on the NEXT step (the expiry runs
        // before the read — time passes regardless of the ring).
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            1,
            0,
            true,
            b"AAAAAAAA",
        ));
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            2,
            0,
            true,
            b"AAAAAAAA",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        // Empty ring at the expiry boundary: both reassemblers go.
        assert_eq!(forwarder.pump_step(&mut dispatch, 30_000).unwrap(), None);
        assert_eq!(forwarder.stats().dropped_fragmented, 2);
        // One millisecond earlier: nothing expires.
        let mut device2 = FakeTunDevice::new("aeris1", 1500);
        device2.start_session().unwrap();
        device2.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            1,
            0,
            true,
            b"AAAAAAAA",
        ));
        let mut forwarder2 =
            Forwarder::new(device2, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch2 = RecordingDispatch::default();
        forwarder2.pump_step(&mut dispatch2, 0).unwrap();
        assert_eq!(forwarder2.pump_step(&mut dispatch2, 29_999).unwrap(), None);
        assert_eq!(forwarder2.stats().dropped_fragmented, 0);
    }

    #[test]
    fn pump_v4_fragment_identity_separates_ids() {
        // The id is part of the key (RFC 791 section 2.3): fragments
        // with different ids never complete each other.
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            1,
            0,
            true,
            b"AAAAAAAA",
        ));
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            2,
            8,
            false,
            b"BBBBBBBB",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(forwarder.stats().reassembled, 0);
        assert_eq!(forwarder.stats().tcp_dispatched, 0);
    }

    #[test]
    fn pump_v4_fragment_completion_total_len_overflow_drops() {
        // The edge: the reassembled payload fills the 16-bit
        // total-length domain exactly (65516 + 20 > 65535) — the
        // synthetic frame cannot be represented: fail-closed drop.
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            3,
            0,
            true,
            &[b'A'; 65512],
        ));
        device.push_rx_frame(v4_fragment(
            PROTO_TCP,
            [198, 51, 100, 1],
            [203, 0, 113, 2],
            3,
            65512,
            false,
            b"BBBB",
        ));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(forwarder.stats().reassembled, 1);
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
        assert!(dispatch.tcp.is_empty());
    }

    #[test]
    fn pump_v6_fragment_reassembly_completes_to_dispatch() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // Fragment 1: next=TCP, offset 0, MF, 8 bytes.
        let mut frag1_payload = v6_frag_hdr(PROTO_TCP, 0, true, 9);
        frag1_payload.extend_from_slice(b"AAAAAAAA");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag1_payload));
        // Fragment 2: offset 8, MF clear, 8 bytes — completes.
        let mut frag2_payload = v6_frag_hdr(PROTO_TCP, 8, false, 9);
        frag2_payload.extend_from_slice(b"BBBBBBBB");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag2_payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        let stats = forwarder.stats();
        assert_eq!(stats.fragments_buffered, 1);
        assert_eq!(stats.reassembled, 1);
        assert_eq!(stats.tcp_dispatched, 1);
        assert_eq!(stats.frames_read, 2, "the re-entry does not re-read");
        assert_eq!(dispatch.tcp.len(), 1);
        let dispatched = &dispatch.tcp[0];
        let header = Ipv6Header::parse(dispatched).unwrap();
        // The synthetic frame: the template of the COMPLETING fragment
        // (addresses preserved), next = the first fragment's protocol,
        // the payload length rewritten.
        assert_eq!(header.next_header(), PROTO_TCP);
        assert_eq!(header.payload_len(), 16);
        assert_eq!(header.src_addr(), V6_SRC);
        assert_eq!(header.dst_addr(), V6_DST);
        let mut expected = b"AAAAAAAA".to_vec();
        expected.extend_from_slice(b"BBBBBBBB");
        assert_eq!(&dispatched[40..], &expected);
    }

    #[test]
    fn pump_v6_atomic_fragment_dispatches_without_table() {
        // Atomic fragment (offset 0, MF clear): direct dispatch via
        // reconstruction — the table stays untouched (the counters
        // prove the bypass; the reference completes instantly through
        // `add()` — the outcome is identical).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut payload = v6_frag_hdr(PROTO_TCP, 0, false, 3);
        payload.extend_from_slice(b"payload12");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        let stats = forwarder.stats();
        assert_eq!(stats.fragments_buffered, 0);
        assert_eq!(stats.reassembled, 0);
        assert_eq!(stats.tcp_dispatched, 1);
        let dispatched = &dispatch.tcp[0];
        let header = Ipv6Header::parse(dispatched).unwrap();
        assert_eq!(header.next_header(), PROTO_TCP);
        assert_eq!(header.payload_len(), 9);
        assert_eq!(&dispatched[40..], b"payload12");
    }

    #[test]
    fn pump_v6_atomic_fragment_next_fragment_header_drops_protocol() {
        // A fragment header pointing at another fragment header: the
        // reference chain walk stops at the fragment header and proto
        // 44 has no dispatch handler — parity drop.
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut payload = v6_frag_hdr(44, 0, false, 4);
        payload.extend_from_slice(b"nested");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        assert_eq!(forwarder.stats().dropped_protocol, 1);
    }

    #[test]
    fn pump_v6_fragment_misaligned_mf_rejected() {
        // MF set with a 4-byte payload: the size is not a multiple of
        // 8 — the rips argument validation rejects (fail-closed).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut payload = v6_frag_hdr(PROTO_TCP, 0, true, 5);
        payload.extend_from_slice(b"AAAA");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
    }

    #[test]
    fn pump_v6_fragment_boundary_guard_before_table() {
        // Offset 65528 bytes + 8 bytes of payload: beyond the family
        // bound (65535) — rejected BEFORE the table.
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut payload = v6_frag_hdr(PROTO_TCP, 65528, true, 6);
        payload.extend_from_slice(b"AAAAAAAA");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
    }

    #[test]
    fn pump_v6_fragment_overlap_drops_whole_reassembler() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // [0..15] and [8..23] overlap.
        let mut frag1 = v6_frag_hdr(PROTO_TCP, 0, true, 7);
        frag1.extend_from_slice(&[b'A'; 16]);
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag1));
        let mut frag2 = v6_frag_hdr(PROTO_TCP, 8, true, 7);
        frag2.extend_from_slice(&[b'B'; 16]);
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag2));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
    }

    #[test]
    fn pump_v6_completion_with_fragment_proto_rejected() {
        // The first fragment marks next=44: the completion carries
        // proto 44 — the synthetic frame would have no dispatch
        // handler: fail-closed drop (reference parity).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut frag1 = v6_frag_hdr(44, 0, true, 8);
        frag1.extend_from_slice(b"AAAAAAAA");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag1));
        let mut frag2 = v6_frag_hdr(udp_grammar::PROTOCOL_NUMBER, 8, false, 8);
        frag2.extend_from_slice(b"BBBBBBBB");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag2));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFragmented
        );
        assert_eq!(forwarder.stats().reassembled, 1);
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
    }

    #[test]
    fn pump_v6_fragment_expiry_counts_dropped() {
        // The v6 timeout default is 60 s.
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut payload = v6_frag_hdr(PROTO_TCP, 0, true, 9);
        payload.extend_from_slice(b"AAAAAAAA");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(forwarder.pump_step(&mut dispatch, 60_000).unwrap(), None);
        assert_eq!(forwarder.stats().dropped_fragmented, 1);
    }

    #[test]
    fn pump_v6_extension_chain_walks_to_upper_layer() {
        // [Hop-by-Hop, TCP]: the chain walk consumes the extension
        // and rebuilds the synthetic clean frame (next=TCP + the
        // upper-layer bytes).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut payload = vec![PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(b"seg1234");
        device.push_rx_frame(v6_frame(0, V6_SRC, V6_DST, &payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        let dispatched = &dispatch.tcp[0];
        let header = Ipv6Header::parse(dispatched).unwrap();
        assert_eq!(header.next_header(), PROTO_TCP);
        assert_eq!(header.payload_len(), 7);
        assert_eq!(&dispatched[40..], b"seg1234");
        // The routing and destination-options arms walk the same way.
        let mut device2 = FakeTunDevice::new("aeris1", 1500);
        device2.start_session().unwrap();
        // Routing: [next=TCP, ext_len=0, type=2, segments=0, pad].
        let mut routing_payload = vec![PROTO_TCP, 0, 2, 0, 0, 0, 0, 0];
        routing_payload.extend_from_slice(b"routed!");
        device2.push_rx_frame(v6_frame(43, V6_SRC, V6_DST, &routing_payload));
        // Destination options: [next=TCP, ext_len=0, pad...].
        let mut do_payload = vec![PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
        do_payload.extend_from_slice(b"destopt!");
        device2.push_rx_frame(v6_frame(60, V6_SRC, V6_DST, &do_payload));
        // Experiment (253): no-op semantics, the chain continues.
        let mut exp_payload = vec![PROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
        exp_payload.extend_from_slice(b"experi!");
        device2.push_rx_frame(v6_frame(253, V6_SRC, V6_DST, &exp_payload));
        let mut forwarder2 =
            Forwarder::new(device2, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch2 = RecordingDispatch::default();
        for _ in 0..3 {
            assert_eq!(
                forwarder2.pump_step(&mut dispatch2, 0).unwrap().unwrap(),
                StepOutcome::TcpDispatched
            );
        }
        assert_eq!(forwarder2.stats().tcp_dispatched, 3);
    }

    #[test]
    fn pump_v6_loopback_check_uses_raw_next_header() {
        // The C.7c check order is preserved: the loopback reflection
        // reads the RAW next-header field — a [HbH, UDP] frame to ::1
        // does NOT reflect (the raw field is 0), it filters.
        let mut v6_loop = [0u8; 16];
        v6_loop[15] = 1;
        let mut payload = vec![udp_grammar::PROTOCOL_NUMBER, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&udp_datagram(1, 2, b"x", &V6_SRC, &v6_loop, false));
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(v6_frame(0, V6_SRC, v6_loop, &payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedFiltered
        );
        assert_eq!(forwarder.stats().dropped_filtered, 1);
    }

    #[test]
    fn pump_v6_terminal_and_unknown_paths() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // No Next Header (59): no upper layer rides the frame.
        device.push_rx_frame(v6_frame(59, V6_SRC, V6_DST, b""));
        // GRE (47) at offset 0: the upper layer without a forwarder
        // path.
        device.push_rx_frame(v6_frame(47, V6_SRC, V6_DST, b"g"));
        // Malformed extension grammar: a 3-byte "HbH" (the declared
        // payload truncates the length-based header).
        device.push_rx_frame(v6_frame(0, V6_SRC, V6_DST, &[17, 0, 0]));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedInvalid
        );
        let stats = forwarder.stats();
        assert_eq!(stats.dropped_protocol, 2);
        assert_eq!(stats.dropped_invalid, 1);
    }

    #[test]
    fn pump_v6_hop_by_hop_udp_enqueues_and_icmp_dispatches() {
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        // [HbH, UDP]: the rebuild lands the datagram in the transport
        // under the v6 addressing.
        let mut udp_payload = vec![udp_grammar::PROTOCOL_NUMBER, 0, 0, 0, 0, 0, 0, 0];
        udp_payload.extend_from_slice(&udp_datagram(5353, 53, b"q", &V6_SRC, &V6_DST, false));
        device.push_rx_frame(v6_frame(0, V6_SRC, V6_DST, &udp_payload));
        // [HbH, ICMPv6]: the dispatch boundary receives the synthetic
        // frame (the handler side validates the grammar).
        let mut icmp_payload = vec![58, 0, 0, 0, 0, 0, 0, 0];
        icmp_payload.extend_from_slice(&[0x80, 0x00, 0x00, 0x00, 0, 0, 0, 0]);
        device.push_rx_frame(v6_frame(0, V6_SRC, V6_DST, &icmp_payload));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = CompositeDispatch {
            udp: udp_terminator(),
            recorder: RecordingDispatch::default(),
        };
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::UdpDispatched
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::IcmpDispatched
        );
        let key = UdpFlowKey {
            src: UdpAddr::V6(V6_SRC),
            src_port: 5353,
        };
        match dispatch.udp.transport_mut().dequeue(&key, 0) {
            DequeueOutcome::Datagram(dg) => {
                assert_eq!(dg.dst, UdpAddr::V6(V6_DST));
                assert_eq!(dg.dst_port, 53);
                assert_eq!(dg.payload, b"q");
            }
            other => panic!("unexpected dequeue: {other:?}"),
        }
        assert_eq!(dispatch.recorder.icmp.len(), 1);
        let icmp_frame = &dispatch.recorder.icmp[0];
        let header = Ipv6Header::parse(icmp_frame).unwrap();
        assert_eq!(header.next_header(), 58);
        assert_eq!(header.payload_len(), 8);
    }

    #[test]
    fn pump_v6_synthetic_frames_get_one_unwrap_budget() {
        // (a) An atomic fragment with next=HbH: the rebuild carries
        // the extension chain; the re-entry walk reaches the upper
        // layer at offset > 0 — the synthetic budget refuses further
        // reconstruction (the reference drops these shapes after the
        // fragment header anyway).
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let mut payload = v6_frag_hdr(0, 0, false, 10);
        payload.extend_from_slice(&[PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]);
        payload.extend_from_slice(b"seg");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &payload));
        // (b) A completion whose reassembled payload STARTS with a
        // fragment header (reached via an HbH marked next=44): the
        // re-entry Fragment arm refuses inside the synthetic frame.
        let mut frag1 = v6_frag_hdr(0, 0, true, 11);
        frag1.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
        frag1.extend_from_slice(&v6_frag_hdr(udp_grammar::PROTOCOL_NUMBER, 0, false, 12));
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag1));
        let mut frag2 = v6_frag_hdr(udp_grammar::PROTOCOL_NUMBER, 16, false, 11);
        frag2.extend_from_slice(b"BBBBBBBB");
        device.push_rx_frame(v6_frame(44, V6_SRC, V6_DST, &frag2));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        // (b): the fragments buffer...
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        // ...and the completion re-entering with the nested fragment
        // header hits the synthetic budget.
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::DroppedProtocol
        );
        assert_eq!(forwarder.stats().dropped_protocol, 2);
    }

    #[test]
    fn pump_4in6_loopback_reflection_reverses_both_layers() {
        // The embedded v4 loopback destination triggers the C.7d2
        // reflection: the embedded v4 reflects through the existing
        // logic AND the outer v6 addresses reverse.
        let embedded_src = [127, 0, 0, 1];
        let embedded_dst = [127, 0, 0, 2];
        let outer_src = V6_SRC;
        let outer_dst = v4_mapped(embedded_dst);
        let embedded = v4_udp_frame(1111, 2222, embedded_src, embedded_dst, b"loop4in6", false);
        let frame = v6_frame(4, outer_src, outer_dst, &embedded);
        assert_eq!(classify_frame(&frame), FrameClass::V4InV6);
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(frame);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::UdpReflected
        );
        assert_eq!(forwarder.stats().udp_reflected, 1);
        let tx = forwarder.device().tx_log();
        assert_eq!(tx.len(), 1);
        let reflected = &tx[0];
        // Outer v6 addresses reversed.
        assert_eq!(&reflected[V6_SRC_OFF..V6_SRC_OFF + 16], &outer_dst);
        assert_eq!(&reflected[V6_DST_OFF..V6_DST_OFF + 16], &outer_src);
        // The embedded v4 reflects: addresses + ports swapped, header
        // checksum fresh, UDP checksum valid under the swapped
        // EMBEDDED addresses.
        let embedded_header = Ipv4Header::parse(&reflected[40..]).unwrap();
        assert!(embedded_header.verify_checksum());
        assert_eq!(embedded_header.src_addr(), embedded_dst);
        assert_eq!(embedded_header.dst_addr(), embedded_src);
        let udp = &reflected[60..];
        let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), 2222);
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), 1111);
        assert!(udp_checksum_ok(
            &udp[..udp_len],
            &embedded_dst,
            &embedded_src
        ));
        assert_eq!(&udp[8..16], b"loop4in6");
    }

    #[test]
    fn pump_4in6_loopback_broken_embedded_udp_drops_invalid() {
        // The embedded reflection refuses (the UDP length field below
        // the minimum): the step counts an invalid drop (the existing
        // reflect_udp None discipline).
        let embedded_src = [127, 0, 0, 1];
        let embedded_dst = [127, 0, 0, 2];
        let mut embedded = v4_udp_frame(1111, 2222, embedded_src, embedded_dst, b"x", false);
        // The UDP datagram starts at the embedded offset 20; its
        // length field at embedded offset 24.
        embedded[24..26].copy_from_slice(&4u16.to_be_bytes());
        let frame = v6_frame(4, V6_SRC, v4_mapped(embedded_dst), &embedded);
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        device.push_rx_frame(frame);
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::UdpReflected
        );
        assert_eq!(forwarder.stats().dropped_invalid, 1);
        assert_eq!(forwarder.stats().udp_reflected, 0);
        assert!(forwarder.device().tx_log().is_empty());
    }

    #[test]
    fn pump_4in6_fragment_reassembles_to_pure_v4() {
        // The 4in6 fragments feed the V4 table key (the EMBEDDED
        // addresses — the effective flow identity) and the completion
        // rebuilds a PURE v4 frame (the synthetic header carries the
        // embedded addressing).
        let embedded_src = [198, 51, 100, 1];
        let embedded_dst = [203, 0, 113, 2];
        let outer_src = V6_SRC;
        let outer_dst = v4_mapped(embedded_dst);
        let mut device = FakeTunDevice::new("aeris0", 1500);
        device.start_session().unwrap();
        let frag1 = v4_fragment(
            PROTO_TCP,
            embedded_src,
            embedded_dst,
            5,
            0,
            true,
            b"AAAAAAAA",
        );
        device.push_rx_frame(v6_frame(4, outer_src, outer_dst, &frag1));
        let frag2 = v4_fragment(
            PROTO_TCP,
            embedded_src,
            embedded_dst,
            5,
            8,
            false,
            b"BBBBBBBB",
        );
        device.push_rx_frame(v6_frame(4, outer_src, outer_dst, &frag2));
        let mut forwarder =
            Forwarder::new(device, ForwardPolicy::default(), test_wiring(Vec::new()));
        let mut dispatch = RecordingDispatch::default();
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::FragmentPending
        );
        assert_eq!(
            forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
            StepOutcome::TcpDispatched
        );
        assert_eq!(forwarder.stats().reassembled, 1);
        assert_eq!(dispatch.tcp.len(), 1);
        let dispatched = &dispatch.tcp[0];
        // The synthetic frame is PURE v4 (20-byte fixed header).
        let header = Ipv4Header::parse(dispatched).unwrap();
        assert_eq!(header.version(), 4);
        assert_eq!(header.header_len(), 20);
        assert_eq!(header.id(), 5);
        assert_eq!(header.protocol(), PROTO_TCP);
        assert_eq!(header.src_addr(), embedded_src);
        assert_eq!(header.dst_addr(), embedded_dst);
        assert!(header.verify_checksum());
        let mut expected = b"AAAAAAAA".to_vec();
        expected.extend_from_slice(b"BBBBBBBB");
        assert_eq!(&dispatched[20..], &expected);
    }
}
