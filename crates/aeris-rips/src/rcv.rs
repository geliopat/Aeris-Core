//! Receive-side delivery engine (slice C.4c-4b).
//!
//! The machinery between "the state machine admitted the segment" and
//! "the bytes are delivered in order": the in-order delivery queue with
//! its out-of-order hold shelf, the receive-window trim, the FIN book
//! keeping (including a FIN that arrived inside a held segment), the
//! keepalive/probe answer rules, the delayed-ACK decision, and the
//! SACK-block selection for the outgoing acknowledgement ([`crate::sack`]
//! integration).
//!
//! Reference basis (clean-room semantics, pinned revisions, no code
//! copied):
//! - Xray `cb0b20e` (MPL-2.0) `proxy/tun/tcp_lightweight.go`: the
//!   receive pipeline (`receive` 756-833), the hold queue (`hold`
//!   850-878, `rcvHeld` field docs 166-169), the acknowledgement
//!   builder with SACK blocks (`sendAck` 386-427), the reader-side
//!   window rule (`taken` 1080-1087, `ReadMultiBuffer` 1089-1100), the
//!   per-send record of the acknowledged sequence and advertised window
//!   (`header` 325-350), the delayed-ACK expiry on the tick (979-981),
//!   the passive-open sequence bound (`synchronize` 239), and the
//!   constants `tcpHeld` 1024 (line 39) and `tcpTick` 100ms (line 57).
//! - sing-tun `28b73db` (Apache-2.0) `stack_gvisor.go` 160-174: the
//!   receive-buffer range (Min 1 / Default 20KiB / Max 20KiB), SACK
//!   enabled, `ModerateReceiveBuffer`.
//! - RFC 2018 (SACK), RFC 1122 section 4.2.2.14 (delayed acknowledgements),
//!   RFC 793 (the keepalive/probe answer behaviour).
//!
//! # Division of labour
//!
//! [`crate::state`] admits segments (Table 6 acceptability, RST verdict,
//! handshake edges); this module is the admitted-segment data path. The
//! engine (C.4c-5) owns the wire: it parses options and feeds
//! [`RcvQueue::synchronize`] / [`RcvQueue::set_peer_sack`] /
//! [`RcvQueue::set_stamps`], calls [`RcvQueue::ingest`] per admitted
//! segment, acts on the returned [`RxOutcome`] (send an acknowledgement,
//! arm the delayed-ACK tick, reset), drains the delivery queue with
//! [`RcvQueue::take`] toward the tunnel, and calls [`RcvQueue::note_sent`]
//! after building ANY outgoing segment - the reference records
//! `rcvAcked`/`rcvAdvertised` inside `header()` (lines 349-350), so every
//! sent segment acknowledges up to RCV.NXT.
//!
//! # Deliberate divergences from the reference (documented)
//!
//! - No zero-copy retention path: the reference keeps a large in-order
//!   segment in its pooled buffer when `size >= tcpKept` (line 759,
//!   `tcpKept = buf.Size/2` line 54) instead of copying it into the
//!   delivery queue. This engine owns plain bytes: every payload is
//!   copied once into the delivery queue and once out on drain. The
//!   gvisor parity that remains is the buffer RANGE (see the constants
//!   below), not the pooling.
//! - No `rest` tail: the reference segments carry a second buffer
//!   (`s.rest`) for oversized writes; `receive` merges `payload + rest`
//!   (line 758). One segment here carries one payload slice.
//! - `ModerateReceiveBuffer` (gvisor read-coalescing option, sing-tun
//!   line 173) has no analogue: the drain model is explicit
//!   ([`RcvQueue::take`]), not coalesced by a runtime option.
//! - A FIN cleared by the window trim is LOST, not re-armed: line 791
//!   clears `fin` when the payload is trimmed, so a FIN-only or
//!   FIN-carrying segment that does not fit the receive window never
//!   reaches `rcvEnd`/`rcvFin`. The peer retransmits; when the window
//!   opens the FIN is accepted at the edge. Kept as reference parity -
//!   the alternative (holding the FIN flag separately) would diverge
//!   from the pinned grammar for no wire-visible gain.
//! - After a FIN delivery the merge loop is skipped (line 811 `!fin`):
//!   held entries left below RCV.NXT are stale, unreachable (every later
//!   segment dies at the `rcvFin` guard, line 779) and are dropped at
//!   close (reference 1053-1056). Parity kept; they never surface in
//!   delivery or in SACK blocks after the FIN (the ack builder only runs
//!   while the connection lives, and a stale entry below RCV.NXT is
//!   merged-or-popped on the next delivery... which never comes after a
//!   FIN - hence "unreachable", not "corrected").
//! - [`RcvQueue::take`] copies the drained bytes out (`Vec<u8>`); the
//!   reference hands the pooled MultiBuffer over without copying. Same
//!   root cause as the first divergence.
//! - The reference's `int32(a - b)` wrapped-distance idiom appears here
//!   as [`seqnum::Value`] / [`seqnum::Size`] arithmetic under the same
//!   half-space assumption; admission bounds the distance (Table 6
//!   acceptability keeps segments within one window of RCV.NXT).
//!
//! # Serial arithmetic
//!
//! All sequence comparisons go through [`seqnum::Value`] /
//! [`seqnum::Size`]. Signed readings of wrapped distances (`as i32`)
//! appear exactly where the reference reads `int32(a - b)`.

use crate::sack::select_wire_blocks;
use crate::seqnum::{Size, Value};
use crate::tcp::SackBlock;

/// Minimum receive-buffer size (gvisor `TCPReceiveBufferSizeRangeOption`
/// Min, sing-tun `stack_gvisor.go` line 162): a window of zero bytes
/// would stall the peer immediately; one byte keeps the connection
/// alive.
pub const RECV_BUFFER_MIN: usize = 1;
/// Default receive-buffer size (sing-tun line 163: 20KiB).
pub const RECV_BUFFER_DEFAULT: usize = 20 * 1024;
/// Maximum receive-buffer size (sing-tun line 164: 20KiB - the range is
/// degenerate, Min <= Default <= Max all but the floor).
pub const RECV_BUFFER_MAX: usize = 20 * 1024;

/// Capacity of the hold queue: the reference `tcpHeld` (Xray
/// `tcp_lightweight.go` line 39, shared with the sender-side scoreboard
/// in that codebase). A non-mergeable held segment arriving at capacity
/// is dropped silently (parity, reference line 872); the peer
/// retransmits and the block reports it.
pub const MAX_HELD_SEGMENTS: usize = 1024;

/// Clamps a requested receive window into the gvisor-parity range
/// `[RECV_BUFFER_MIN, RECV_BUFFER_MAX]` (sing-tun `stack_gvisor.go`
/// 161-165). The C.7 stack configuration runs the requested size
/// through this before building the queue.
#[must_use]
pub fn clamp_recv_window(requested: usize) -> usize {
    requested.clamp(RECV_BUFFER_MIN, RECV_BUFFER_MAX)
}

/// One out-of-order segment parked on the hold shelf, waiting for the
/// sequence before it to arrive. The shelf stays sorted in serial order
/// and free of overlaps (insertion trims against both neighbours).
#[derive(Debug, Clone)]
pub struct HeldSegment {
    /// The segment's sequence number.
    pub seq: Value,
    /// The payload bytes (never empty: empty holds are dropped).
    pub data: Vec<u8>,
}

/// The admitted-segment slice [`RcvQueue::ingest`] consumes.
#[derive(Debug, Clone, Copy)]
pub struct RcvSegment<'a> {
    /// SEG.SEQ.
    pub seq: Value,
    /// The payload bytes (SYN/FIN sequence-space consumption is NOT
    /// included - the [`crate::state`] convention; the FIN flag is
    /// carried separately).
    pub payload: &'a [u8],
    /// The FIN flag.
    pub fin: bool,
}

/// What the engine owes after one [`RcvQueue::ingest`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RxOutcome {
    /// Send an acknowledgement now (pure, or with SACK blocks via
    /// [`RcvQueue::ack_blocks`]).
    pub send_ack: bool,
    /// Arm the delayed-ACK tick (the reference arms `tcpTick`, 100ms;
    /// the expiry rule is [`RcvQueue::ack_pending`]).
    pub arm_delayed_ack: bool,
    /// Send a RST (payload arrived at a closed connection, reference
    /// line 785).
    pub reset: bool,
    /// Bytes appended to the delivery queue by this segment (the
    /// in-order payload plus whatever the merge loop pulled off the
    /// hold shelf).
    pub delivered_bytes: u32,
    /// The FIN was consumed by this segment (RCV.FIN set, RCV.NXT
    /// advanced past it).
    pub delivered_fin: bool,
}

/// What [`RcvQueue::take`] drained: the bytes, the sequence they sit
/// at, and whether the reader-side rule asks for an acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drain {
    /// The sequence of the first drained byte.
    pub start: Value,
    /// The drained bytes, in order.
    pub bytes: Vec<u8>,
    /// The `taken` rule (reference 1081-1087): an acknowledgement is
    /// wanted when something is still unacknowledged, or the last
    /// advertised window sits below half the configured window (the
    /// reader may have stopped at the window it was told).
    pub ack_wanted: bool,
}

/// The receive-side engine of one connection.
///
/// State: the in-order delivery queue (`queue`, length `queue_len`,
/// covering `[rcv_nxt - queue_len, rcv_nxt)` in serial space), the hold
/// shelf (`held`), the receive window (`window`, bytes), the FIN state
/// (`fin`, `end`), the acknowledgement record (`acked`, `advertised`),
/// and the peer capabilities (`sack`, `stamps`).
///
/// Invariant: `queue_len <= window` (the trim bounds every delivery),
/// `held` sorted and non-overlapping with at most `MAX_HELD_SEGMENTS`
/// entries, and every sequence distance inside one half-space of 2^31.
#[derive(Debug, Clone)]
pub struct RcvQueue {
    /// RCV.NXT - the next sequence to receive.
    nxt: Value,
    /// RCV.ACKED - the acknowledgment number of the last sent segment
    /// (reference `rcvAcked`, recorded per send, line 349).
    acked: Value,
    /// The last advertised window in bytes (reference `rcvAdvertised`,
    /// recorded per send, line 350; zero until the first send).
    advertised: i64,
    /// The delivery queue: in-order bytes, contiguous in serial space.
    queue: Vec<u8>,
    /// Bytes in the delivery queue (reference `rcvLen`).
    queue_len: u32,
    /// The configured receive window in bytes.
    window: u32,
    /// RCV.FIN: the FIN was received and consumed.
    fin: bool,
    /// The sequence the FIN occupies when the FIN arrived inside a held
    /// segment (reference `rcvEnd`/`rcvEnds`): once RCV.NXT reaches it,
    /// the FIN fires.
    end: Option<Value>,
    /// The hold shelf (reference `rcvHeld`).
    held: Vec<HeldSegment>,
    /// The sequence of the last successfully held segment (reference
    /// `rcvLast`: the SACK block containing it goes first).
    held_last: Option<Value>,
    /// The peer understands SACK (SYN option; drives [`Self::ack_blocks`]).
    sack: bool,
    /// Timestamps are in use (shrinks the SACK option room).
    stamps: bool,
    /// The read side is closed (reference `closed`: payload arriving
    /// now resets the connection).
    closed: bool,
}

impl RcvQueue {
    /// A queue with the given receive window in bytes. RCV.NXT starts
    /// at zero; the engine binds it via [`Self::synchronize`] at the
    /// handshake edge (passive open) or when the SYN-ACK is consumed
    /// (active open).
    #[must_use]
    pub fn new(window: u32) -> Self {
        Self {
            nxt: Value::default(),
            acked: Value::default(),
            advertised: 0,
            queue: Vec::new(),
            queue_len: 0,
            window,
            fin: false,
            end: None,
            held: Vec::new(),
            held_last: None,
            sack: false,
            stamps: false,
            closed: false,
        }
    }

    /// Binds RCV.NXT to the sequence after the peer's SYN (reference
    /// `synchronize` line 239, passive open). The engine calls this for
    /// a TUN-side SYN, and for the active side when the SYN-ACK is
    /// consumed.
    pub fn synchronize(&mut self, peer_seq: Value) {
        self.nxt = peer_seq.add(Size::from_raw(1));
    }

    /// Records the peer's SACK capability (parsed from the SYN options
    /// by the engine).
    pub fn set_peer_sack(&mut self, sack: bool) {
        self.sack = sack;
    }

    /// Records that timestamps are in use (the SACK option room shrinks
    /// from [`crate::tcp::MAX_SACK_BLOCKS`] to three).
    pub fn set_stamps(&mut self, stamps: bool) {
        self.stamps = stamps;
    }

    /// Marks the read side closed: payload arriving now answers with a
    /// RST (reference line 783-786).
    pub fn set_closed(&mut self, closed: bool) {
        self.closed = closed;
    }

    /// RCV.NXT.
    #[must_use]
    pub fn rcv_nxt(&self) -> Value {
        self.nxt
    }

    /// Bytes waiting in the delivery queue.
    #[must_use]
    pub fn delivery_len(&self) -> u32 {
        self.queue_len
    }

    /// True when the FIN was consumed.
    #[must_use]
    pub fn fin(&self) -> bool {
        self.fin
    }

    /// The pending FIN end when a held segment carried the FIN
    /// (reference `rcvEnd`, valid while `rcvEnds`).
    #[must_use]
    pub fn held_fin_end(&self) -> Option<Value> {
        self.end
    }

    /// True when a received-but-unacknowledged byte exists: the
    /// delayed-ACK tick expiry rule (reference line 979).
    #[must_use]
    pub fn ack_pending(&self) -> bool {
        self.acked != self.nxt
    }

    /// The hold shelf in serial order (for tests and diagnostics).
    #[must_use]
    pub fn held_segments(&self) -> &[HeldSegment] {
        &self.held
    }

    /// Number of held segments.
    #[must_use]
    pub fn held_len(&self) -> usize {
        self.held.len()
    }

    /// The window the next outgoing segment advertises: the reference
    /// computes `max(window - rcvLen, 0)` in `header` (line 328) and
    /// scales it by the window shift on the wire (the engine does the
    /// scaling; this module works in bytes).
    #[must_use]
    pub fn advertised_window(&self) -> u32 {
        self.window.saturating_sub(self.queue_len)
    }

    /// Records that a segment went out (reference `header` lines
    /// 349-350): every sent segment carries ACK = RCV.NXT, so the
    /// acknowledged record and the advertised-window record update on
    /// ANY send - data, acknowledgement, or reset alike.
    pub fn note_sent(&mut self) {
        self.acked = self.nxt;
        self.advertised = self.advertised_window() as i64;
    }

    /// Processes one admitted segment (reference `receive` 756-833).
    ///
    /// The pipeline, in the reference order: keepalive/probe answer for
    /// an empty non-FIN segment behind RCV.NXT; fully-behind retransmit
    /// answer; drop-after-FIN answer; RST for payload at a closed read
    /// side; the window trim; the hold shelf for out-of-order segments
    /// (with the FIN-end bookkeeping); in-order delivery plus the hold
    /// merge; the FIN fire (direct or via the held end); and the
    /// acknowledgement decision (FIN / held-non-empty / trim / quarter
    /// of the window reached -> send now, otherwise arm the tick).
    pub fn ingest(&mut self, seg: &RcvSegment<'_>) -> RxOutcome {
        let mut out = RxOutcome::default();
        let mut seq = seg.seq;
        let mut payload = seg.payload;
        let mut fin = seg.fin;

        // Empty non-FIN: a keepalive, or a probe of a window the system
        // holds as closed - answered with what is expected (lines
        // 764-769).
        if payload.is_empty() && !fin {
            if seq.less_than(self.nxt) {
                out.send_ack = true;
            }
            return out;
        }
        // Behind RCV.NXT: fully-covered segments (and FIN-less exact
        // covers) are answered and dropped; a partial overlap trims the
        // covered head (lines 771-778).
        let before = seq.size(self.nxt).raw() as i32;
        if before > 0 {
            let before_us = before as usize;
            if before_us > payload.len() || (before_us == payload.len() && !fin) {
                out.send_ack = true;
                return out;
            }
            seq = self.nxt;
            payload = &payload[before_us..];
        }
        // After the FIN everything is answered and dropped (lines
        // 779-782).
        if self.fin {
            out.send_ack = true;
            return out;
        }
        // Payload at a closed read side: nobody reads it anymore (lines
        // 783-786).
        if self.closed && !payload.is_empty() {
            out.reset = true;
            return out;
        }
        // Held-non-empty or window-trimmed marks the acknowledgement as
        // due now (lines 789-792).
        let mut now = !self.held.is_empty();
        let gap = self.nxt.size(seq).raw() as i32;
        let room = self.window as i64 - self.queue_len as i64 - gap as i64;
        if payload.len() as i64 > room {
            let keep = if room > 0 { room as usize } else { 0 };
            payload = &payload[..keep];
            // The trim clears the FIN: a FIN that does not fit is lost
            // until the window opens and the peer retransmits it
            // (documented divergence above).
            fin = false;
            now = true;
        }
        // Out of order: the segment waits for the one before it, and so
        // does its FIN end if it carries one (lines 793-800).
        if seq != self.nxt {
            self.hold(seq, payload);
            if fin {
                self.end = Some(seq.add(Size::from_raw(payload.len() as u32)));
            }
            out.send_ack = true;
            return out;
        }

        // In-order delivery (lines 803-810).
        let len_before = self.queue_len;
        self.queue.extend_from_slice(payload);
        let size = payload.len() as u32;
        self.queue_len += size;
        self.nxt.update_forward(Size::from_raw(size));
        // The hold merge (lines 811-820): while the next held segment
        // sits at or behind RCV.NXT, merge its un-covered tail in. A
        // FIN delivery skips the merge (the stale shelf never surfaces,
        // documented divergence above).
        if !fin {
            loop {
                if self.held.is_empty() {
                    break;
                }
                let d = self.held[0].seq.size(self.nxt).raw() as i32;
                if d < 0 {
                    break;
                }
                let before = d as usize;
                let hlen = self.held[0].data.len();
                if before < hlen {
                    let rest = hlen - before;
                    self.queue
                        .extend_from_slice(&self.held[0].data[before..hlen]);
                    self.queue_len += rest as u32;
                    self.nxt.update_forward(Size::from_raw(rest as u32));
                }
                self.held.remove(0);
            }
        }
        // The FIN fires directly or via the held end (lines 821-824).
        if fin || self.end.is_some_and(|end| self.nxt == end) {
            self.fin = true;
            self.nxt.update_forward(Size::from_raw(1));
            out.delivered_fin = true;
        }
        out.delivered_bytes = self.queue_len - len_before;
        // The acknowledgement decision (lines 826-832): FIN, due-now,
        // or a quarter of the window received since the last send.
        if out.delivered_fin || now || self.acked.size(self.nxt).raw() >= self.window / 4 {
            out.send_ack = true;
        } else {
            out.arm_delayed_ack = true;
        }
        out
    }

    /// Parks an out-of-order segment on the hold shelf (reference
    /// `hold` 850-878): insertion point before every segment at or
    /// after it, head trimmed against the previous entry's tail, tail
    /// trimmed against the next entry's head, dropped when nothing
    /// remains or the shelf is full.
    fn hold(&mut self, mut seq: Value, mut payload: &[u8]) {
        let mut i = self.held.len();
        while i > 0 && seq.size(self.held[i - 1].seq).raw() as i32 >= 0 {
            i -= 1;
        }
        // Without what the one before carries (lines 856-863).
        if i > 0 {
            let prev_end = self.held[i - 1]
                .seq
                .add(Size::from_raw(self.held[i - 1].data.len() as u32));
            let over = seq.size(prev_end).raw() as i32;
            if over > 0 {
                if over as usize >= payload.len() {
                    return;
                }
                seq = seq.add(Size::from_raw(over as u32));
                payload = &payload[over as usize..];
            }
        }
        // Without what the one after carries (lines 864-871).
        if i < self.held.len() {
            let my_end = seq.add(Size::from_raw(payload.len() as u32));
            let over = self.held[i].seq.size(my_end).raw() as i32;
            if over > 0 {
                if over as usize >= payload.len() {
                    return;
                }
                payload = &payload[..payload.len() - over as usize];
            }
        }
        if payload.is_empty() || self.held.len() == MAX_HELD_SEGMENTS {
            return;
        }
        self.held.insert(
            i,
            HeldSegment {
                seq,
                data: payload.to_vec(),
            },
        );
        self.held_last = Some(seq);
    }

    /// Drains up to `max_bytes` from the delivery queue (reference
    /// `ReadMultiBuffer` 1089-1100 + `taken` 1080-1087). Returns
    /// `None` when the queue is empty or the budget is zero. The
    /// `taken` rule of the returned [`Drain`] tells the engine whether
    /// the drain wants an acknowledgement.
    pub fn take(&mut self, max_bytes: usize) -> Option<Drain> {
        if self.queue.is_empty() || max_bytes == 0 {
            return None;
        }
        let n = max_bytes.min(self.queue.len());
        // The queue covers [rcv_nxt - queue_len, rcv_nxt): the oldest
        // byte sits queue_len below RCV.NXT.
        let start = Value::from_raw(self.nxt.raw().wrapping_sub(self.queue_len));
        let bytes = self.queue[..n].to_vec();
        self.queue.drain(..n);
        self.queue_len -= n as u32;
        // taken (1081-1087): the system may have stopped at the window
        // it was told - answer when something is unacknowledged or the
        // last advertisement sits below half the window.
        let ack_wanted = self.acked != self.nxt || self.advertised < (self.window / 2) as i64;
        Some(Drain {
            start,
            bytes,
            ack_wanted,
        })
    }

    /// Selects the blocks for an outgoing SACK option into `out` and
    /// returns how many were written (reference `sendAck` 393-426):
    /// nothing when the peer lacks SACK or the shelf is empty (a pure
    /// acknowledgement goes out), otherwise the held segments merged
    /// over touching neighbours feed [`select_wire_blocks`] (newest
    /// block first, room four or three with timestamps).
    pub fn ack_blocks(&self, out: &mut [SackBlock]) -> usize {
        if !self.sack || self.held.is_empty() {
            return 0;
        }
        let merged = self.merged_blocks();
        select_wire_blocks(&merged, self.held_last, self.stamps, out)
    }

    /// The held segments merged over touching neighbours (the reference
    /// inner loop 404-416): shelf entries stay unmerged in storage, the
    /// wire option merges them.
    fn merged_blocks(&self) -> Vec<SackBlock> {
        let mut blocks: Vec<SackBlock> = Vec::with_capacity(self.held.len());
        let mut i = 0;
        while i < self.held.len() {
            let start = self.held[i].seq;
            let mut end = start;
            while i < self.held.len() && self.held[i].seq == end {
                end = end.add(Size::from_raw(self.held[i].data.len() as u32));
                i += 1;
            }
            blocks.push(SackBlock { start, end });
        }
        blocks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(raw: u32) -> Value {
        Value::from_raw(raw)
    }

    /// Deterministic non-trivial payload bytes.
    fn data(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| (i.wrapping_mul(7).wrapping_add(13)) as u8)
            .collect()
    }

    fn seg<'a>(seq: u32, payload: &'a [u8], fin: bool) -> RcvSegment<'a> {
        RcvSegment {
            seq: v(seq),
            payload,
            fin,
        }
    }

    /// An established queue: the passive SYN bound RCV.NXT, and the
    /// SYN-ACK went out (recording acked/advertised, reference lines
    /// 349-350).
    fn est(window: u32, syn_seq: u32) -> RcvQueue {
        let mut q = RcvQueue::new(window);
        q.synchronize(v(syn_seq));
        q.note_sent();
        q
    }

    fn block(start: u32, end: u32) -> SackBlock {
        SackBlock {
            start: v(start),
            end: v(end),
        }
    }

    // ==================== buffer range ====================

    #[test]
    fn clamp_window_into_gvisor_range() {
        assert_eq!(clamp_recv_window(0), RECV_BUFFER_MIN);
        assert_eq!(clamp_recv_window(1), RECV_BUFFER_MIN);
        assert_eq!(clamp_recv_window(1024), 1024);
        assert_eq!(clamp_recv_window(RECV_BUFFER_MAX), RECV_BUFFER_MAX);
        assert_eq!(clamp_recv_window(1024 * 1024), RECV_BUFFER_MAX);
        // The default sits inside the range.
        assert_eq!(clamp_recv_window(RECV_BUFFER_DEFAULT), RECV_BUFFER_DEFAULT);
    }

    // ==================== synchronize ====================

    #[test]
    fn synchronize_binds_nxt_after_syn() {
        let mut q = RcvQueue::new(1000);
        q.synchronize(v(1000));
        assert_eq!(q.rcv_nxt(), v(1001));
        // Wrapping at the circle edge.
        q.synchronize(v(u32::MAX));
        assert_eq!(q.rcv_nxt(), v(0));
    }

    // ==================== keepalive / probe answers ====================

    #[test]
    fn pure_ack_behind_answers() {
        let mut q = est(1000, 500);
        let out = q.ingest(&seg(100, &[], false));
        assert!(out.send_ack);
        assert!(!out.arm_delayed_ack);
        assert!(!out.reset);
        assert_eq!(out.delivered_bytes, 0);
        // No state moved.
        assert_eq!(q.rcv_nxt(), v(501));
        assert_eq!(q.held_len(), 0);
    }

    #[test]
    fn pure_ack_at_or_ahead_is_silent() {
        let mut q = est(1000, 500);
        // Exactly at RCV.NXT: no answer (reference 764-769: only a
        // segment BEHIND the expectation triggers the answer).
        let out = q.ingest(&seg(501, &[], false));
        assert!(!out.send_ack);
        assert!(!out.arm_delayed_ack);
        // Ahead: also silent.
        let out = q.ingest(&seg(600, &[], false));
        assert!(!out.send_ack);
        assert_eq!(q.rcv_nxt(), v(501));
    }

    #[test]
    fn empty_fin_at_edge_closes() {
        let mut q = est(1000, 500);
        let out = q.ingest(&seg(501, &[], true));
        assert!(out.delivered_fin);
        assert!(out.send_ack);
        assert!(q.fin());
        assert_eq!(q.rcv_nxt(), v(502));
    }

    #[test]
    fn empty_fin_behind_answers() {
        let mut q = est(1000, 500);
        // FIN with no payload entirely behind: the fully-covered rule
        // answers it (before > len).
        let out = q.ingest(&seg(400, &[], true));
        assert!(out.send_ack);
        assert!(!out.delivered_fin);
        assert_eq!(q.rcv_nxt(), v(501));
    }

    // ==================== retransmit answers ====================

    #[test]
    fn fully_behind_segment_answers() {
        let mut q = est(1000, 500);
        let out = q.ingest(&seg(100, &data(50), false));
        assert!(out.send_ack);
        assert_eq!(out.delivered_bytes, 0);
        assert_eq!(q.rcv_nxt(), v(501));
        assert_eq!(q.held_len(), 0);
    }

    #[test]
    fn fully_behind_with_fin_fires_at_edge() {
        let mut q = est(1000, 500);
        // Payload covers [401, 501) entirely, FIN rides along: before
        // == len && fin trims to an empty payload AT RCV.NXT, and the
        // FIN fires there (reference 771-778 + 821-824).
        let out = q.ingest(&seg(401, &data(100), true));
        assert!(out.delivered_fin);
        assert!(out.send_ack);
        assert_eq!(out.delivered_bytes, 0);
        assert!(q.fin());
        assert_eq!(q.rcv_nxt(), v(502));
    }

    #[test]
    fn partially_behind_trims_head() {
        let mut q = est(1000, 500);
        // [451, 551): the first 50 bytes are already in; the tail
        // [501, 551) delivers.
        let payload = data(100);
        let out = q.ingest(&seg(451, &payload, false));
        assert_eq!(out.delivered_bytes, 50);
        assert_eq!(q.rcv_nxt(), v(551));
        // Delayed ack: the quarter of window 1000 is 250, delta is 50.
        assert!(out.arm_delayed_ack);
        assert!(!out.send_ack);
        // The delivered bytes are the payload tail.
        let drain = q.take(100).expect("drain");
        assert_eq!(drain.start, v(501));
        assert_eq!(&drain.bytes[..], &payload[50..]);
    }

    #[test]
    fn partially_behind_with_fin_trims_and_fires() {
        let mut q = est(1000, 500);
        let payload = data(100);
        // [451, 551) + FIN: trim to [501, 551), deliver, FIN fires.
        let out = q.ingest(&seg(451, &payload, true));
        assert_eq!(out.delivered_bytes, 50);
        assert!(out.delivered_fin);
        assert!(q.fin());
        assert_eq!(q.rcv_nxt(), v(552));
    }

    // ==================== after FIN ====================

    #[test]
    fn after_fin_payload_drops_with_ack() {
        let mut q = est(1000, 500);
        q.ingest(&seg(501, &data(10), true));
        assert!(q.fin());
        // RCV.NXT sits at 512 (10 payload bytes + the FIN).
        assert_eq!(q.rcv_nxt(), v(512));
        q.take(1000); // drain the delivered payload
        // A segment AT RCV.NXT after the FIN: the retransmit rules stay
        // silent (before == 0), so the rcvFin guard answers and drops
        // (779-782).
        let out = q.ingest(&seg(512, &data(10), false));
        assert!(out.send_ack);
        assert_eq!(out.delivered_bytes, 0);
        assert_eq!(q.rcv_nxt(), v(512));
        assert_eq!(q.delivery_len(), 0);
    }

    #[test]
    fn after_fin_keepalive_answers() {
        let mut q = est(1000, 500);
        q.ingest(&seg(501, &[], true));
        // The keepalive rule runs BEFORE the rcvFin guard (reference
        // line order 764 before 779).
        let out = q.ingest(&seg(400, &[], false));
        assert!(out.send_ack);
        assert!(!out.reset);
    }

    // ==================== closed read side ====================

    #[test]
    fn closed_with_payload_resets() {
        let mut q = est(1000, 500);
        q.set_closed(true);
        let out = q.ingest(&seg(501, &data(10), false));
        assert!(out.reset);
        assert!(!out.send_ack);
        assert_eq!(q.rcv_nxt(), v(501));
    }

    #[test]
    fn closed_empty_fin_still_delivers() {
        let mut q = est(1000, 500);
        q.set_closed(true);
        // Empty payload: the reset guard needs payload > 0 (783).
        let out = q.ingest(&seg(501, &[], true));
        assert!(out.delivered_fin);
        assert!(!out.reset);
        assert!(q.fin());
    }

    #[test]
    fn closed_keepalive_answers_not_resets() {
        let mut q = est(1000, 500);
        q.set_closed(true);
        // The keepalive rule precedes the closed guard.
        let out = q.ingest(&seg(400, &[], false));
        assert!(out.send_ack);
        assert!(!out.reset);
    }

    // ==================== window trim ====================

    #[test]
    fn window_trims_payload_and_clears_fin() {
        let mut q = est(100, 500);
        // Window 100, queue empty, segment [501, 651) + FIN: room 100.
        let payload = data(150);
        let out = q.ingest(&seg(501, &payload, true));
        // Trimmed to 100 bytes, FIN cleared (documented divergence).
        assert_eq!(out.delivered_bytes, 100);
        assert!(!out.delivered_fin);
        assert!(!q.fin());
        assert_eq!(q.rcv_nxt(), v(601));
        // The trim marks the ack due now.
        assert!(out.send_ack);
        let drain = q.take(1000).expect("drain");
        assert_eq!(&drain.bytes[..], &payload[..100]);
    }

    #[test]
    fn window_fits_exactly_keeps_fin() {
        let mut q = est(100, 500);
        let payload = data(100);
        // Room exactly 100: no trim, FIN survives.
        let out = q.ingest(&seg(501, &payload, true));
        assert_eq!(out.delivered_bytes, 100);
        assert!(out.delivered_fin);
        assert!(q.fin());
        assert_eq!(q.rcv_nxt(), v(602));
    }

    #[test]
    fn negative_room_drops_without_holding() {
        let mut q = est(100, 500);
        // Segment at 700, gap 199 > window 100: room negative, the
        // payload trims to empty and the FIN clears; the empty hold is
        // dropped (reference 872).
        let out = q.ingest(&seg(700, &data(50), true));
        assert!(out.send_ack);
        assert_eq!(out.delivered_bytes, 0);
        assert_eq!(q.held_len(), 0);
        assert_eq!(q.rcv_nxt(), v(501));
        assert!(!q.fin());
    }

    #[test]
    fn trim_of_held_fin_segment_loses_the_end() {
        let mut q = est(200, 500);
        // Held segment [601, 751) + FIN, gap 100: room = 200 - 0 - 100
        // = 100 < 150: trim to 100 bytes, FIN cleared -> no rcvEnd.
        let out = q.ingest(&seg(601, &data(150), true));
        assert!(out.send_ack);
        assert_eq!(q.held_len(), 1);
        assert_eq!(q.held_segments()[0].data.len(), 100);
        assert_eq!(q.held_fin_end(), None);
        assert!(!q.fin());
    }

    // ==================== hold shelf ====================

    #[test]
    fn out_of_order_goes_to_hold() {
        let mut q = est(1000, 500);
        let payload = data(50);
        let out = q.ingest(&seg(601, &payload, false));
        assert!(out.send_ack);
        assert_eq!(out.delivered_bytes, 0);
        assert_eq!(q.rcv_nxt(), v(501));
        assert_eq!(q.held_len(), 1);
        assert_eq!(q.held_segments()[0].seq, v(601));
        assert_eq!(q.held_segments()[0].data, payload);
    }

    #[test]
    fn hold_inserts_in_serial_order() {
        let mut q = est(10000, 500);
        for seq in [900u32, 700, 800] {
            q.ingest(&seg(seq, &data(50), false));
        }
        let seqs: Vec<u32> = q.held_segments().iter().map(|h| h.seq.raw()).collect();
        assert_eq!(seqs, vec![700, 800, 900]);
    }

    #[test]
    fn hold_trims_head_overlap() {
        let mut q = est(10000, 500);
        q.ingest(&seg(700, &data(50), false)); // [700, 750)
        // [720, 820): the head 30 bytes duplicate the previous tail.
        let payload = data(100);
        q.ingest(&seg(720, &payload, false));
        assert_eq!(q.held_len(), 2);
        // The new entry starts at 750 with the un-covered 70 bytes.
        assert_eq!(q.held_segments()[1].seq, v(750));
        assert_eq!(&q.held_segments()[1].data[..], &payload[30..]);
        // The previous entry is untouched.
        assert_eq!(q.held_segments()[0].seq, v(700));
    }

    #[test]
    fn hold_trims_tail_overlap() {
        let mut q = est(10000, 500);
        q.ingest(&seg(800, &data(50), false)); // [800, 850)
        // [700, 850): the tail 50 bytes duplicate the next head.
        let payload = data(150);
        q.ingest(&seg(700, &payload, false));
        assert_eq!(q.held_len(), 2);
        assert_eq!(q.held_segments()[0].seq, v(700));
        assert_eq!(&q.held_segments()[0].data[..], &payload[..100]);
    }

    #[test]
    fn hold_drops_fully_covered() {
        let mut q = est(10000, 500);
        q.ingest(&seg(700, &data(100), false)); // [700, 800)
        // [720, 750): entirely inside the previous entry.
        q.ingest(&seg(720, &data(30), false));
        assert_eq!(q.held_len(), 1);
        assert_eq!(q.held_segments()[0].data.len(), 100);
    }

    #[test]
    fn hold_drops_duplicate_seq() {
        let mut q = est(10000, 500);
        q.ingest(&seg(700, &data(50), false)); // [700, 750)
        // Equal sequence: inserted before the equal entry, then the
        // next-entry overlap trims it to nothing (reference 864-868).
        q.ingest(&seg(700, &data(20), false));
        assert_eq!(q.held_len(), 1);
        assert_eq!(q.held_segments()[0].data.len(), 50);
    }

    #[test]
    fn hold_capacity_drops_the_new_segment() {
        let mut q = est(100_000, 500);
        // 1024 non-adjacent held segments fill the shelf.
        for i in 0..MAX_HELD_SEGMENTS {
            let seq = 1000 + (i as u32) * 10;
            q.ingest(&seg(seq, &data(5), false));
        }
        assert_eq!(q.held_len(), MAX_HELD_SEGMENTS);
        // The 1025th non-mergeable segment is dropped silently
        // (reference 872): a gap of 5 bytes after the last one.
        q.ingest(&seg(
            1000 + (MAX_HELD_SEGMENTS as u32) * 10,
            &data(5),
            false,
        ));
        assert_eq!(q.held_len(), MAX_HELD_SEGMENTS);
    }

    // ==================== hold merge ====================

    #[test]
    fn merge_fills_gap_from_hold() {
        let mut q = est(10000, 500);
        let held_payload = data(50);
        q.ingest(&seg(601, &held_payload, false)); // [601, 651)
        // In-order [501, 601): delivers 100, then the merge pulls the
        // whole held entry in.
        let in_order = data(100);
        let out = q.ingest(&seg(501, &in_order, false));
        assert_eq!(out.delivered_bytes, 150);
        assert_eq!(q.rcv_nxt(), v(651));
        assert_eq!(q.held_len(), 0);
        // Held-non-empty at entry marked the ack due now.
        assert!(out.send_ack);
        let drain = q.take(1000).expect("drain");
        let mut want = in_order.clone();
        want.extend_from_slice(&held_payload);
        assert_eq!(drain.bytes, want);
    }

    #[test]
    fn merge_pops_fully_covered_head() {
        let mut q = est(10000, 500);
        q.ingest(&seg(551, &data(50), false)); // [551, 601)
        // In-order [501, 651) covers the held entry entirely: it pops
        // without merging (reference 813 guard).
        let out = q.ingest(&seg(501, &data(150), false));
        assert_eq!(out.delivered_bytes, 150);
        assert_eq!(q.rcv_nxt(), v(651));
        assert_eq!(q.held_len(), 0);
        assert!(out.send_ack);
    }

    #[test]
    fn merge_chains_across_adjacent_holds() {
        let mut q = est(10000, 500);
        // Adjacent entries stay separate on the shelf; the merge walks
        // them as a chain.
        q.ingest(&seg(601, &data(50), false)); // [601, 651)
        q.ingest(&seg(651, &data(50), false)); // [651, 701)
        let out = q.ingest(&seg(501, &data(100), false));
        assert_eq!(out.delivered_bytes, 200);
        assert_eq!(q.rcv_nxt(), v(701));
        assert_eq!(q.held_len(), 0);
    }

    #[test]
    fn fin_delivery_skips_the_merge_loop() {
        let mut q = est(10000, 500);
        q.ingest(&seg(551, &data(50), false)); // [551, 601)
        // In-order [501, 601) + FIN: the merge loop is skipped (the
        // shelf entry below the new RCV.NXT stays stale and unreachable
        // - documented parity).
        let out = q.ingest(&seg(501, &data(100), true));
        assert_eq!(out.delivered_bytes, 100);
        assert!(out.delivered_fin);
        assert_eq!(q.rcv_nxt(), v(602));
        assert_eq!(q.held_len(), 1);
    }

    // ==================== FIN bookkeeping ====================

    #[test]
    fn held_fin_fires_when_nxt_reaches_the_end() {
        let mut q = est(10000, 500);
        // FIN inside a held segment: rcvEnd = 601 + 100 = 701.
        let out = q.ingest(&seg(601, &data(100), true));
        assert!(out.send_ack);
        assert_eq!(out.delivered_bytes, 0);
        assert_eq!(q.held_fin_end(), Some(v(701)));
        assert!(!q.fin());
        // In-order [501, 601): delivers, merges the held entry, RCV.NXT
        // reaches 701, and the FIN fires.
        let out = q.ingest(&seg(501, &data(100), false));
        assert_eq!(out.delivered_bytes, 200);
        assert!(out.delivered_fin);
        assert!(q.fin());
        assert_eq!(q.rcv_nxt(), v(702));
        assert!(out.send_ack);
    }

    #[test]
    fn held_fin_end_survives_the_fire() {
        let mut q = est(10000, 500);
        q.ingest(&seg(601, &data(100), true));
        q.ingest(&seg(501, &data(100), false));
        // The reference never clears rcvEnd/rcvEnds; after rcvFin every
        // segment dies at the guard, so the stale end is unreachable.
        assert_eq!(q.held_fin_end(), Some(v(701)));
    }

    // ==================== delayed ack ====================

    #[test]
    fn delayed_ack_arms_below_quarter() {
        let mut q = est(1000, 500);
        // Quarter of 1000 is 250; 100 bytes received: arm the tick.
        let out = q.ingest(&seg(501, &data(100), false));
        assert!(out.arm_delayed_ack);
        assert!(!out.send_ack);
        assert!(q.ack_pending());
    }

    #[test]
    fn quarter_threshold_sends_ack() {
        let mut q = est(1000, 500);
        // Exactly a quarter (250): send now.
        let out = q.ingest(&seg(501, &data(250), false));
        assert!(out.send_ack);
        assert!(!out.arm_delayed_ack);
        // One below: arm.
        let mut q2 = est(1000, 500);
        let out = q2.ingest(&seg(501, &data(249), false));
        assert!(out.arm_delayed_ack);
    }

    #[test]
    fn trim_forces_ack_even_below_quarter() {
        let mut q = est(1000, 500);
        // Fill 900 bytes and record the send: acked = 1401.
        q.ingest(&seg(501, &data(900), false));
        q.note_sent();
        // [1401, 1601) + FIN: room 100, trim to 100, FIN cleared.
        // Delta after delivery: 100 < 250 - but the trim marks now.
        let out = q.ingest(&seg(1401, &data(200), true));
        assert!(out.send_ack);
        assert_eq!(out.delivered_bytes, 100);
        assert!(!out.delivered_fin);
    }

    #[test]
    fn fin_delivery_forces_ack() {
        let mut q = est(1000, 500);
        // Delta 1 < 250, but the FIN forces the ack.
        let out = q.ingest(&seg(501, &[], true));
        assert!(out.send_ack);
        assert!(!out.arm_delayed_ack);
    }

    // ==================== note_sent / ack record ====================

    #[test]
    fn note_sent_records_acked_and_advertised() {
        let mut q = est(1000, 500);
        q.ingest(&seg(501, &data(100), false));
        assert!(q.ack_pending());
        q.note_sent();
        assert!(!q.ack_pending());
        // Advertised window drops with the queue.
        assert_eq!(q.advertised_window(), 900);
    }

    // ==================== take / taken rule ====================

    #[test]
    fn take_drains_in_order() {
        let mut q = est(1000, 500);
        let payload = data(100);
        q.ingest(&seg(501, &payload, false));
        // Partial drain: the ack rule wants an answer (something is
        // still unacknowledged).
        let first = q.take(50).expect("drain");
        assert_eq!(first.start, v(501));
        assert_eq!(first.bytes, payload[..50]);
        assert!(first.ack_wanted);
        assert_eq!(q.delivery_len(), 50);
        // Remainder drains from 551 (RCV.NXT 601 minus the 50 left).
        let rest = q.take(100).expect("drain");
        assert_eq!(rest.start, v(551));
        assert_eq!(&rest.bytes[..], &payload[50..]);
        assert_eq!(q.delivery_len(), 0);
        assert!(q.take(10).is_none());
        // A zero budget never drains.
        q.ingest(&seg(601, &data(10), false));
        assert!(q.take(0).is_none());
    }

    #[test]
    fn taken_rule_quiet_when_caught_up() {
        let mut q = est(1000, 500);
        q.ingest(&seg(501, &data(100), false));
        q.note_sent();
        // Caught up (acked == nxt) and advertised 900 >= 500: quiet.
        let drain = q.take(100).expect("drain");
        assert!(!drain.ack_wanted);
    }

    #[test]
    fn taken_rule_answers_below_half_window() {
        let mut q = est(1000, 500);
        q.ingest(&seg(501, &data(600), false));
        q.note_sent();
        // Caught up, but advertised 400 < 500 (half of 1000): the reader
        // may have stopped at the window it was told - answer.
        let drain = q.take(600).expect("drain");
        assert!(drain.ack_wanted);
    }

    #[test]
    fn take_start_wraps_at_the_circle() {
        let mut q = RcvQueue::new(1000);
        q.synchronize(v(u32::MAX - 50));
        q.note_sent();
        // RCV.NXT = MAX-49; delivering 100 bytes wraps past MAX.
        let payload = data(100);
        let out = q.ingest(&seg(u32::MAX - 49, &payload, false));
        assert_eq!(out.delivered_bytes, 100);
        // (MAX-49) + 100 wraps to 50 on the circle.
        assert_eq!(q.rcv_nxt(), v(50));
        let drain = q.take(100).expect("drain");
        assert_eq!(drain.start, v(u32::MAX - 49));
        assert_eq!(drain.bytes, payload);
    }

    // ==================== ack_blocks / SACK option ====================

    #[test]
    fn ack_blocks_need_peer_sack_and_a_shelf() {
        let mut q = est(10000, 500);
        let mut out = [block(0, 0); crate::tcp::MAX_SACK_BLOCKS];
        // No SACK capability: pure ack, zero blocks.
        q.ingest(&seg(601, &data(50), false));
        assert_eq!(q.ack_blocks(&mut out), 0);
        // SACK on, but the shelf empties: still zero.
        q.set_peer_sack(true);
        q.ingest(&seg(501, &data(100), false));
        assert_eq!(q.held_len(), 0);
        assert_eq!(q.ack_blocks(&mut out), 0);
    }

    #[test]
    fn ack_blocks_single_recent() {
        let mut q = est(10000, 500);
        q.set_peer_sack(true);
        q.ingest(&seg(601, &data(50), false));
        let mut out = [block(0, 0); crate::tcp::MAX_SACK_BLOCKS];
        let n = q.ack_blocks(&mut out);
        assert_eq!(n, 1);
        assert_eq!(out[0], block(601, 651));
    }

    #[test]
    fn ack_blocks_merges_touching_holds() {
        let mut q = est(10000, 500);
        q.set_peer_sack(true);
        q.ingest(&seg(601, &data(50), false)); // [601, 651)
        q.ingest(&seg(651, &data(50), false)); // [651, 701)
        // held_last = 651: inside the merged block [601, 701).
        let mut out = [block(0, 0); crate::tcp::MAX_SACK_BLOCKS];
        let n = q.ack_blocks(&mut out);
        assert_eq!(n, 1);
        assert_eq!(out[0], block(601, 701));
    }

    #[test]
    fn ack_blocks_puts_the_recent_block_first() {
        let mut q = est(10000, 500);
        q.set_peer_sack(true);
        // held order [601, 701]; held_last = 701 (the LAST insert): the
        // recent block is the SECOND in held order and must move first.
        q.ingest(&seg(601, &data(50), false));
        q.ingest(&seg(701, &data(50), false));
        let mut out = [block(0, 0); crate::tcp::MAX_SACK_BLOCKS];
        let n = q.ack_blocks(&mut out);
        assert_eq!(n, 2);
        assert_eq!(out[0], block(701, 751));
        assert_eq!(out[1], block(601, 651));
    }

    #[test]
    fn ack_blocks_stamps_shrink_the_room() {
        let mut q = est(10000, 500);
        q.set_peer_sack(true);
        q.set_stamps(true);
        // Four blocks; the LAST insert is 601, so held_last = 601 and
        // the block [601, 651) is the recent one.
        q.ingest(&seg(901, &data(50), false));
        q.ingest(&seg(801, &data(50), false));
        q.ingest(&seg(701, &data(50), false));
        q.ingest(&seg(601, &data(50), false));
        let mut out = [block(0, 0); crate::tcp::MAX_SACK_BLOCKS];
        let n = q.ack_blocks(&mut out);
        // Room three with timestamps: recent [601, 651) first, then
        // [701, 751) and [801, 851); [901, 951) does not fit.
        assert_eq!(n, 3);
        assert_eq!(out[0], block(601, 651));
        assert_eq!(out[1], block(701, 751));
        assert_eq!(out[2], block(801, 851));
    }

    #[test]
    fn ack_blocks_without_stamps_take_four() {
        let mut q = est(10000, 500);
        q.set_peer_sack(true);
        q.ingest(&seg(901, &data(50), false));
        q.ingest(&seg(801, &data(50), false));
        q.ingest(&seg(701, &data(50), false));
        q.ingest(&seg(601, &data(50), false));
        let mut out = [block(0, 0); crate::tcp::MAX_SACK_BLOCKS];
        let n = q.ack_blocks(&mut out);
        assert_eq!(n, 4);
        assert_eq!(out[0], block(601, 651));
        assert_eq!(out[3], block(901, 951));
    }

    #[test]
    fn ack_blocks_fail_soft_on_empty_output() {
        let mut q = est(10000, 500);
        q.set_peer_sack(true);
        q.ingest(&seg(601, &data(50), false));
        assert_eq!(q.ack_blocks(&mut []), 0);
    }

    // ==================== wrap-around interplay ====================

    #[test]
    fn hold_and_merge_across_the_circle() {
        let mut q = RcvQueue::new(1000);
        // RCV.NXT near the top of the circle.
        q.synchronize(v(u32::MAX - 200));
        q.note_sent();
        // Hold [MAX-100, MAX-50): ahead of RCV.NXT (MAX-199).
        let held_payload = data(50);
        q.ingest(&seg(u32::MAX - 100, &held_payload, false));
        assert_eq!(q.held_len(), 1);
        // In-order [MAX-199, MAX-149): delivers 50, then the merge
        // reaches the held entry across the wrap... the held entry sits
        // 99 past the new RCV.NXT (MAX-149): no merge yet.
        let out = q.ingest(&seg(u32::MAX - 199, &data(50), false));
        assert_eq!(out.delivered_bytes, 50);
        assert_eq!(q.rcv_nxt(), v(u32::MAX - 149));
        assert_eq!(q.held_len(), 1);
        // Close the gap exactly: [MAX-149, MAX-100) delivers 49 bytes
        // and lands ON the held entry's start; the merge then pulls the
        // whole held entry in (across the circle edge).
        let out = q.ingest(&seg(u32::MAX - 149, &data(49), false));
        assert_eq!(out.delivered_bytes, 49 + 50);
        assert_eq!(q.held_len(), 0);
        // RCV.NXT wrapped past the edge: MAX-100 + 50 = MAX-50.
        assert_eq!(q.rcv_nxt(), v(u32::MAX - 50));
    }
}
