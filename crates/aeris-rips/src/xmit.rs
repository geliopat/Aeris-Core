//! Send-side transmission control (slice C.4c-4a).
//!
//! The machinery between "the state machine said send" and "bytes are
//! on the wire" for one connection: the send queue that keeps what was
//! sent until it is acknowledged ([`SndQueue`]), and the congestion /
//! loss-recovery control that decides how much may go out, what is
//! lost, and what goes out again ([`TxControl`]).
//!
//! Reference basis (clean-room semantics, pinned revisions, no code
//! copied):
//! - Xray `cb0b20e` (MPL-2.0) `proxy/tun/tcp_lightweight.go`: the
//!   acknowledgement pipeline (`acknowledge` 534-626), the congestion
//!   reaction (`congested` 671-676 - its BOOKKEEPING half only; the
//!   window half is delegated, see C.7a below), the retransmission
//!   loops (`resend` 722-744, `retransmit` 883-903), the send-space
//!   rule (`space` 747-753), the flight accounting (`flight` 699-718),
//!   the send queue (`sndQueue`/`release` 836-846, `queued` 907-924),
//!   and the slow-start/congestion-avoidance growth rules (568-581) -
//!   which the reference keeps inline while C.7a delegates the whole
//!   window dynamic to [`crate::congestion`].
//! - mipstack `9a80a07` (MPL-2.0) `tcp.go`: the tail-loss-probe grammar
//!   (`selectRetransmission` TLP branch 3060-3069,
//!   `tailLossProbeDelay` 11317-11333, probe resolution 7880).
//! - RFC 5681 (slow start, fast retransmit, congestion avoidance),
//!   RFC 6298 (via [`crate::rto`]), RFC 2018 (via [`crate::sack`]).
//!
//! # Division of labour
//!
//! [`crate::state`] owns the sequence numbers and the state machine;
//! this module is pure control logic over caller-supplied `snd.una` /
//! `snd.nxt` values and returns ranges to retransmit plus flags for
//! the caller to act on (wire segments, timer stall reset via
//! [`crate::timer::RetransmitTimer::note_head_retransmit`], RTT sample
//! folding via [`crate::timer::RetransmitTimer::clocked`]). The wire
//! slicing of a retransmit range against [`SndQueue`] (including the
//! FIN special case of the reference `retransmit` 883-903) joins with
//! the integration slice C.4c-5.
//!
//! # Deliberate divergences from the reference (documented)
//!
//! - [`SndQueue::slice`] fails closed (`None`) when a range leaves the
//!   queued span; the reference `queued` silently sends whatever it
//!   finds (a short segment). Fail-closed at the public boundary
//!   (D-35); the caller decides what a `None` means on the wire.
//! - [`SndQueue`] has no `writing` count: the reference protects a
//!   concurrent writer releasing chunks mid-send; this engine is
//!   single-threaded per connection, so `release_acked` is pure.
//! - The head-of-line retransmission during recovery (reference 603-611)
//!   does NOT advance the reference's `resent` cursor, so the `resend`
//!   that follows in the same acknowledgement re-emits the very same
//!   head range - contradicting the reference's own comment ("It is
//!   sent once more, and only once"). We advance the cursor past the
//!   head-of-line range: one head retransmission per event, matching
//!   the stated intent.
//! - The tail-loss probe is a clean-room SUBSET of the mipstack
//!   grammar: no ECN-hold condition (our [`crate::congestion`] trait
//!   does not model an ECN hold), no controller hook when the probe
//!   recovers (joins with the CC-trait pacing extension), and the
//!   "RTT sample count advanced since the last probe" guard is
//!   simplified to "a sample exists" (the in-flight `tlp_active` flag
//!   already blocks re-arming; the consequence is that a probe may
//!   re-fire on a stale estimate, bounded by the RTO-deadline
//!   comparison anyway). The peer-SACK requirement (mipstack line
//!   3060 first condition) IS kept: a tail probe is only scheduled
//!   when the peer understands SACK.
//! - The reference keeps the congestion window INLINE: its growth
//!   rules (568-581) and `congested` halving (671-676). C.7a
//!   delegates the whole window dynamic to the selected
//!   [`crate::congestion`] controller (`{cubic, bbr, bbr3}`): this
//!   module keeps the bookkeeping (recovery episode, scoreboard,
//!   cursor, measurement, TLP) and feeds the controller the events
//!   (`on_send` / `on_ack` / `on_loss` / `on_timeout`). The window
//!   bound is the controller's; the peer/stack side of the space rule
//!   is unchanged. Consequence: the controller may grow `cwnd` past
//!   `stack_window` up to the RFC 7323 wire limit - the stack window
//!   still caps what actually goes out.
//! - The reference divides by `cwnd` unguarded in the congestion-
//!   avoidance branch; the C.7a controllers fail closed on a zero
//!   window instead of panicking (and `space` guards `flight >= cwnd`
//!   before subtracting).
//! - `begin_recovery` (the reference's `congested` bookkeeping half)
//!   also clears an armed tail-loss probe (mipstack clears
//!   `tailProbeActive` on every loss/recovery event, lines 8796/9998/
//!   10031); the reference has no TLP at all.
//!
//! # Serial arithmetic
//!
//! All sequence comparisons go through [`seqnum::Value`] /
//! [`seqnum::Size`] (RFC 1982 half-space rules). Raw-word wrapped
//! subtraction appears exactly where the reference computes uint32
//! distances (`int32(a - b)` idiom).

use crate::congestion::{
    self, AckInfo, CongestionAlgorithm, CongestionConfig, CongestionControl, LossInfo, SendInfo,
    TimeoutInfo, TlpRecoveredInfo,
};
use crate::rto::{RttEstimator, TCP_TICK_NS};
use crate::sack::SackScoreboard;
use crate::seqnum::{Size, Value};
use crate::tcp::SackBlock;

/// Initial congestion window in segments before any acknowledgement
/// (Xray `tcpStart`, pinned `cb0b20e` line 47; Linux parity).
pub const TCP_START_SEGMENTS: u32 = 10;

/// Floor of the tail-loss-probe delay (mipstack `tailLossProbeDelay`,
/// pinned `9a80a07` line 11326).
pub const TLP_MIN_DELAY_NS: u64 = 10 * 1_000_000;

/// Allowance added to the tail-loss-probe delay when a single segment
/// is outstanding (mipstack `tcpTailLossProbeACKDelay`, line 192): one
/// extra round for an unknown peer whose answer may be a bare ACK.
pub const TLP_SINGLE_SEGMENT_NS: u64 = 200 * 1_000_000;

/// The send queue: what was handed to the stack and is not yet
/// acknowledged, addressable by absolute sequence number.
///
/// The reference keeps a `buf.MultiBuffer` anchored at `sndBase` and
/// releases chunks only when the cumulative ACK covers them fully
/// (`release` 836-846); retransmissions read the same queue by
/// sequence (`queued` 907-924). This is the same model with plain
/// owned chunks: the queue covers `[base, base + queued_bytes)` in
/// serial space, chunks in order.
#[derive(Debug, Clone, Default)]
pub struct SndQueue {
    chunks: Vec<Vec<u8>>,
    base: Value,
    queued: u64,
}

impl SndQueue {
    /// An empty queue anchored at sequence zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty queue anchored at `base` (the reference sets `sndBase`
    /// to the acknowledged sequence at establishment, line 514).
    #[must_use]
    pub fn with_base(base: Value) -> Self {
        Self {
            chunks: Vec::new(),
            base,
            queued: 0,
        }
    }

    /// The sequence number of the first queued byte.
    #[must_use]
    pub fn base(&self) -> Value {
        self.base
    }

    /// Re-anchor an EMPTY queue at `base`. The connection engine calls
    /// this before the first push of a send burst so the queued bytes
    /// carry the current send-edge sequences (the reference anchors
    /// `sndBase` at establishment, line 514); a NON-empty queue keeps
    /// its anchor - the bytes already queued keep their sequences - so
    /// the caller must only call this while [`Self::queued_bytes`] is
    /// zero (debug-asserted; the engine guards it in release).
    ///
    /// Added with slice C.4c-5 for the connection engine.
    pub fn set_base(&mut self, base: Value) {
        debug_assert_eq!(self.queued, 0, "set_base on a non-empty queue");
        self.base = base;
    }

    /// Total bytes still queued (not yet released by ACKs).
    #[must_use]
    pub fn queued_bytes(&self) -> u64 {
        self.queued
    }

    /// Appends `data` after the last queued byte. An empty slice is a
    /// no-op (no zero-length chunk ever enters the queue).
    pub fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.queued += data.len() as u64;
        self.chunks.push(data.to_vec());
    }

    /// Drops every chunk the cumulative `una` covers fully and advances
    /// `base` past them (reference `release` parity, minus the
    /// concurrent-writer `writing` count - see the module docs). A
    /// chunk the ACK only partially covers stays; the scan stops at
    /// the first uncovered chunk.
    pub fn release_acked(&mut self, una: Value) {
        while let Some(first) = self.chunks.first() {
            let end = self.base.add(Size::from_raw(first.len() as u32));
            if una.less_than(end) {
                break;
            }
            self.base = end;
            self.queued -= first.len() as u64;
            self.chunks.remove(0);
        }
    }

    /// The bytes of `[start, end)` in serial space, or `None` when the
    /// range leaves the queued span (fail-closed divergence - see the
    /// module docs). An empty range (`start == end`) yields `Some`
    /// with an empty vector.
    #[must_use]
    pub fn slice(&self, start: Value, end: Value) -> Option<Vec<u8>> {
        if !start.less_than(end) {
            if start.raw() == end.raw() {
                return Some(Vec::new());
            }
            return None;
        }
        if start.less_than(self.base) {
            return None;
        }
        let need = start.size(end).raw() as usize;
        let mut out = Vec::with_capacity(need);
        let mut offset = self.base.size(start).raw() as usize;
        let mut consumed = 0usize;
        let mut pos = 0usize;
        for chunk in &self.chunks {
            if consumed == need {
                break;
            }
            let len = chunk.len();
            let start_off = pos;
            pos += len;
            if pos <= offset {
                continue;
            }
            let within = offset - start_off;
            let take = std::cmp::min(need - consumed, len - within);
            out.extend_from_slice(&chunk[within..within + take]);
            consumed += take;
            offset += take;
        }
        if consumed < need {
            return None;
        }
        Some(out)
    }
}

/// One acknowledgement's worth of input for [`TxControl::on_ack`].
///
/// Field semantics follow the reference `acknowledge` (Xray 534-626):
/// `ack`/`snd_una`/`snd_nxt` are the wire values and the connection's
/// current send edges; `peer_window` is the segment's window already
/// scaled by the window scale; `payload_len`/`fin` feed the duplicate-
/// ACK rule; `sack_blocks` are the parsed SACK blocks of the segment
/// (the wire site validates them further - see [`TxControl::on_ack`]);
/// `rtt` is read for the head-of-line threshold (the sample itself is
/// folded by the caller through the outcome's `measurement_ns`).
#[derive(Clone, Copy)]
pub struct AckInput<'a> {
    /// Monotonic timestamp of the acknowledgement (ns).
    pub now_ns: u64,
    /// The segment's acknowledgement number.
    pub ack: Value,
    /// The connection's current `snd.una` (BEFORE this ack applies).
    pub snd_una: Value,
    /// The connection's current `snd.nxt`.
    pub snd_nxt: Value,
    /// The segment's window, already scaled by the send window scale.
    pub peer_window: u32,
    /// The sender's current MSS.
    pub mss: u32,
    /// Payload bytes the segment carried.
    pub payload_len: u32,
    /// The segment carried FIN.
    pub fin: bool,
    /// The sender was application-limited during this acknowledgement
    /// interval (nothing queued to send). The engine derives this from
    /// its send queue; the controller uses it for rate sampling and the
    /// BBR ProbeRTT drain decision (C.7a wiring).
    pub app_limited: bool,
    /// Parsed SACK blocks of the segment (empty when the peer does
    /// not negotiate SACK).
    pub sack_blocks: &'a [SackBlock],
    /// The RTT estimator (read-only here).
    pub rtt: &'a RttEstimator,
}

/// What one [`TxControl::on_ack`] owes the caller.
#[derive(Debug, Default)]
pub struct AckOutcome {
    /// Ranges to put on the wire again, in order (head-of-line first,
    /// then the cwnd-bounded resend loop). The caller slices each
    /// range from the [`SndQueue`] and sends it.
    pub retransmits: Vec<(Value, Value)>,
    /// A fast-retransmit trigger fired on this acknowledgement (the
    /// congestion reaction already applied; `ssthresh`/`cwnd` moved).
    pub fast_retransmit: bool,
    /// A retransmission starting at `snd.una` went out: the caller
    /// resets the timer's stall counters
    /// ([`crate::timer::RetransmitTimer::note_head_retransmit`]).
    pub head_reset_stall: bool,
    /// An untimed-retransmitted segment's round trip completed: the
    /// caller folds the sample via
    /// [`crate::timer::RetransmitTimer::clocked`] (Karn's algorithm,
    /// RFC 6298 section 3).
    pub measurement_ns: Option<u64>,
    /// An armed tail-loss probe was resolved by this acknowledgement.
    pub tlp_cleared: bool,
    /// The acknowledgement was stale (behind `snd.una` or past
    /// `snd.nxt`) and nothing changed (reference lines 536-538).
    pub stale_ack: bool,
}

/// The tail-loss-probe plan handed to the caller's timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlpPlan {
    /// When the probe is due (monotonic ns).
    pub deadline_ns: u64,
    /// The sequence end the probe targets (the tail segment).
    pub end: Value,
}

/// Input for [`TxControl::plan_tail_loss_probe`].
pub struct TlpInput<'a> {
    /// When the LAST outstanding segment was transmitted (the probe
    /// base; mipstack line 3063).
    pub last_sent_ns: u64,
    /// The RTO deadline the probe must beat (mipstack line 3066).
    pub rto_deadline_ns: u64,
    /// The connection's current `snd.nxt` (the probe targets the tail).
    pub snd_nxt: Value,
    /// Outstanding segments in flight (the single-segment allowance).
    pub outstanding: usize,
    /// The peer's current window (zero blocks the probe, mipstack
    /// line 3060).
    pub peer_window: u32,
    /// The RTT estimator (needs a sample).
    pub rtt: &'a RttEstimator,
}

/// Congestion and loss-recovery control for one connection's send side
/// (Xray `tcpConn` send-half parity, clean-room).
///
/// Ownership (slice C.7a): the caller owns the sequence numbers
/// ([`crate::state`]) and the wire; this type owns the STACK
/// bookkeeping - the SACK scoreboard ([`crate::sack::SackScoreboard`]),
/// the recovery bookkeeping (`recover`/`lost`/`resent`), the
/// duplicate-ACK count, the Karn measurement anchor, and the tail-loss
/// probe state - and DELEGATES the congestion window itself to the
/// selected [`CongestionControl`] algorithm (owner decision 25.12:
/// `{cubic, bbr, bbr3}`, default cubic; PARITY §8). The window growth /
/// shrink dynamics are therefore the algorithm's, not this type's; the
/// Xray `tcp_lightweight` parity this module keeps is the acknowledgement
/// pipeline, the flight/space accounting, the recovery and retransmission
/// grammar, and the send queue (the documented divergence - the window
/// algorithm - is recorded in PARITY at the C.7 reporting slice).
///
/// Delivery attribution is interval-level: `retrans_since_ack` counts the
/// bytes re-sent since the last cumulative ACK advance so the controller
/// sees `delivered_bytes = acked - retrans` (the [`AckInfo`] contract).
/// Per-transmission packet-state cookies remain a refinement
/// ([`crate::congestion`] module docs).
pub struct TxControl {
    /// The stack's per-connection window ceiling (reference `window`:
    /// `tcpWindow` 256 KiB, or `tcpLargeWindow` 1 MiB with a
    /// segmenting TUN). Bounds the send via the peer/stack side of
    /// [`TxControl::space`]; the controller's own window grows to the
    /// RFC 7323 wire limit independently.
    stack_window: u32,
    /// The selected congestion-control algorithm; owns `cwnd`/`ssthresh`
    /// and the pacing rate (C.7a wiring). The Send bound rides the
    /// C.7d4 threaded-runtime amendment.
    controller: Box<dyn CongestionControl + Send>,
    scoreboard: SackScoreboard,
    recovering: bool,
    recover: Value,
    lost: Value,
    resent: Value,
    dup_acks: u32,
    /// The peer negotiated SACK (reference `sack`, set at SYN sync).
    peer_sacks: bool,
    /// The peer window last seen on a non-stale segment (reference
    /// `sndWnd`; the duplicate-ACK rule compares against it).
    snd_wnd: u32,
    /// End of the segment the pending RTT measurement spans (Karn).
    timed: Value,
    /// When that segment went out, if a measurement is pending.
    timed_at_ns: Option<u64>,
    /// When the head segment was retransmitted during recovery (the
    /// head-of-line retransmit clock; reference `headAt`).
    head_at_ns: Option<u64>,
    /// A tail-loss probe is armed and unanswered.
    tlp_active: bool,
    /// The sequence end the armed probe targets.
    tlp_end: Value,
    /// The armed probe went out (a retransmission of the tail segment):
    /// only a FIRED probe proves loss when it resolves (mipstack
    /// `tailProbeRetransmit`, C.7e e-1a).
    tlp_fired: bool,
    /// Size of the fired probe segment in bytes (the loss evidence the
    /// controller consumes on resolution).
    tlp_probe_bytes: u32,
    /// Bytes re-sent since the last cumulative ACK advance (interval
    /// delivery attribution; see the type docs).
    retrans_since_ack: u32,
}

impl std::fmt::Debug for TxControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hand-rolled: the boxed `dyn CongestionControl` is not itself
        // `Debug` (the trait does not require it); the algorithm name and
        // live window stand in for it.
        f.debug_struct("TxControl")
            .field("stack_window", &self.stack_window)
            .field("algorithm", &self.controller.name())
            .field("cwnd", &self.controller.cwnd())
            .field("ssthresh", &self.controller.ssthresh())
            .field("recovering", &self.recovering)
            .field("dup_acks", &self.dup_acks)
            .field("snd_wnd", &self.snd_wnd)
            .field("retrans_since_ack", &self.retrans_since_ack)
            .finish()
    }
}

impl TxControl {
    /// Control for a connection inside a `stack_window` ceiling, driven
    /// by the `algorithm` congestion controller under `cc_config`.
    ///
    /// The controller opens at its initial window (RFC 6928: ten
    /// segments by default) and owns it from here on; [`TxControl::
    /// synchronize`] adopts the peer window at establishment. Before
    /// synchronization the send side is idle anyway: `snd_wnd` is zero,
    /// so [`TxControl::space`] reports no room (and the engine only
    /// flushes once established).
    #[must_use]
    pub fn new(
        stack_window: u32,
        algorithm: CongestionAlgorithm,
        cc_config: CongestionConfig,
    ) -> Self {
        Self {
            stack_window,
            controller: congestion::create(algorithm, &cc_config),
            scoreboard: SackScoreboard::new(),
            recovering: false,
            recover: Value::from_raw(0),
            lost: Value::from_raw(0),
            resent: Value::from_raw(0),
            dup_acks: 0,
            peer_sacks: false,
            snd_wnd: 0,
            timed: Value::from_raw(0),
            timed_at_ns: None,
            head_at_ns: None,
            tlp_active: false,
            tlp_end: Value::from_raw(0),
            tlp_fired: false,
            tlp_probe_bytes: 0,
            retrans_since_ack: 0,
        }
    }

    /// Records whether the peer negotiated SACK (call at SYN sync,
    /// before establishment).
    pub fn set_peer_sacks(&mut self, peer_sacks: bool) {
        self.peer_sacks = peer_sacks;
    }

    /// The SYN exchange completed with the peer's advertised window:
    /// adopt the peer window (reference `synchronize` line 240:
    /// `sndWnd = syn.window`). The engine calls this once at
    /// establishment - the handshake segment never rides
    /// [`TxControl::on_ack`] (reference input 453-478), so this is the
    /// only path the peer window takes into the send side.
    ///
    /// The congestion window is NOT set here: the controller already
    /// opened at its initial window (C.7a), matching the reference's
    /// `tcpStart * mss` start (ten segments, [`TCP_START_SEGMENTS`] =
    /// [`CongestionConfig::DEFAULT_INITIAL_CWND_MSS`]). The `mss`
    /// parameter the pre-C.7a signature carried is gone for the same
    /// reason.
    pub fn synchronize(&mut self, peer_window: u32) {
        self.snd_wnd = peer_window;
    }

    /// The current congestion window in bytes (owned by the selected
    /// controller, C.7a).
    #[must_use]
    pub fn cwnd(&self) -> u32 {
        self.controller.cwnd()
    }

    /// The controller's own pacing rate in bytes/second; `0.0` means
    /// window-controlled (the caller falls back to the Linux window
    /// formula, C.7e e-1b).
    #[must_use]
    pub fn pacing_rate(&self) -> f64 {
        self.controller.pacing_rate()
    }

    /// The current slow-start threshold in bytes (owned by the selected
    /// controller, C.7a).
    #[must_use]
    pub fn ssthresh(&self) -> u32 {
        self.controller.ssthresh()
    }

    /// The selected congestion-control algorithm's name (diagnostics;
    /// the honest ENGINE-axis attribution of slice C.7a).
    #[must_use]
    pub fn cc_name(&self) -> &'static str {
        self.controller.name()
    }

    /// The controller's state-machine phase name (diagnostics).
    #[must_use]
    pub fn cc_state(&self) -> &'static str {
        self.controller.state_name()
    }

    /// True while recovery from a loss is in progress.
    #[must_use]
    pub fn recovering(&self) -> bool {
        self.recovering
    }

    /// The duplicate-ACK count since the last cumulative advance.
    #[must_use]
    pub fn dup_acks(&self) -> u32 {
        self.dup_acks
    }

    /// The sender-side SACK scoreboard.
    #[must_use]
    pub fn scoreboard(&self) -> &SackScoreboard {
        &self.scoreboard
    }

    /// The peer window last seen on a non-stale segment.
    #[must_use]
    pub fn snd_wnd(&self) -> u32 {
        self.snd_wnd
    }

    /// The retransmission cursor (how far the resend loop already
    /// re-sent during this recovery).
    #[must_use]
    pub fn resent(&self) -> Value {
        self.resent
    }

    /// The end of what is considered lost.
    #[must_use]
    pub fn lost(&self) -> Value {
        self.lost
    }

    /// True while an RTT measurement anchor is pending.
    #[must_use]
    pub fn measurement_armed(&self) -> bool {
        self.timed_at_ns.is_some()
    }

    /// The pending measurement anchor, when there is one. The engine
    /// folds the handshake RTT sample through it (reference input
    /// line 469-471: the SYN-ACK answers the anchor armed at dial);
    /// the anchor itself stays private so the folding order stays
    /// the engine's decision. Added with slice C.4c-5.
    #[must_use]
    pub fn timed_at_ns(&self) -> Option<u64> {
        self.timed_at_ns
    }

    /// When the head segment was last retransmitted during recovery
    /// (None when no head retransmission is pending).
    #[must_use]
    pub fn head_at_ns(&self) -> Option<u64> {
        self.head_at_ns
    }

    /// True while a tail-loss probe is armed and unanswered.
    #[must_use]
    pub fn tlp_active(&self) -> bool {
        self.tlp_active
    }

    /// True while the armed probe has gone out but not resolved (C.7e
    /// e-1a): only a fired probe carries loss evidence.
    #[must_use]
    pub fn tlp_fired(&self) -> bool {
        self.tlp_fired
    }

    /// Notes that the armed tail-loss probe went out at the current send
    /// edge (C.7e e-1a; mipstack emission 8838-8841): the probe target
    /// becomes the CURRENT `snd.nxt` (the tail may have moved since the
    /// plan armed), and the probe volume becomes the loss evidence the
    /// controller consumes when the probe resolves.
    pub fn note_tail_probe_fired(&mut self, snd_nxt: Value, probe_bytes: u32) {
        self.tlp_end = snd_nxt;
        self.tlp_fired = true;
        self.tlp_probe_bytes = probe_bytes;
    }

    /// Test-only controller injection (C.7e e-1a): lets the unit tests
    /// swap in a spy controller and observe the hooks [`TxControl`]
    /// calls. The item exists only in this crate's test builds - it is
    /// not part of the public API.
    #[cfg(test)]
    fn set_controller_for_test(&mut self, controller: Box<dyn CongestionControl + Send>) {
        self.controller = controller;
    }

    /// Starts the very first measurement anchor at connection birth
    /// (reference `newTCPConn` line 224 arms `timedAt` at construction;
    /// the first sample then spans from there).
    pub fn start_measurement(&mut self, now_ns: u64) {
        self.timed_at_ns = Some(now_ns);
    }

    /// Notes that the segment ending at `end` went out at `now_ns`:
    /// the FIRST unacknowledged segment starts the measurement clock
    /// (reference lines 1179-1181); later segments do not re-anchor.
    pub fn note_sent(&mut self, end: Value, now_ns: u64) {
        if self.timed_at_ns.is_none() {
            self.timed = end;
            self.timed_at_ns = Some(now_ns);
        }
    }

    /// C.7a: the FIRST transmission of `bytes` new data at `now_ns`,
    /// with `flight_before` bytes already on the wire. Feeds the
    /// controller's send hook (the BBR delivery sampler / the CUBIC
    /// idle-epoch bookkeeping). Retransmissions do NOT ride this path
    /// (they are not first transmissions).
    pub fn on_data_sent(&mut self, bytes: u32, flight_before: u32, now_ns: u64) {
        self.controller.on_send(&SendInfo {
            now_ns,
            bytes,
            flight_bytes: flight_before,
        });
    }

    /// Drops a pending measurement anchor without folding a sample
    /// (reference line 490/1003: a SYN retransmit clears `timedAt`).
    pub fn clear_measurement(&mut self) {
        self.timed_at_ns = None;
    }

    /// Marks the whole outstanding flight lost and arms recovery
    /// (reference `shrink` lines 941-945, C.7d2 PMTUD): the path could
    /// not carry the flight, so recovery starts at the send edge
    /// (`recover = lost = snd.nxt`), the resend cursor restarts at the
    /// first retransmit window's end (`resent` - the caller already
    /// sent that window), the head-of-line clock arms, and the pending
    /// measurement clears (Karn). The armed tail-loss probe clears too
    /// (the loss-event parity of [`TxControl::begin_recovery`]).
    ///
    /// The controller is NOT fed a loss event: a PMTUD shrink is not
    /// congestion - the reference shrink leaves `cwnd`/`ssthresh`
    /// untouched (line 941 comment: "as what is lost, without the way
    /// taking less for it").
    pub fn mark_flight_lost(&mut self, snd_nxt: Value, resend_end: Value, now_ns: u64) {
        self.recovering = true;
        self.recover = snd_nxt;
        self.lost = snd_nxt;
        self.resent = resend_end;
        self.head_at_ns = Some(now_ns);
        self.timed_at_ns = None;
        self.tlp_active = false;
        self.tlp_fired = false;
        self.tlp_probe_bytes = 0;
    }

    /// Bytes still outstanding on the wire (reference `flight` parity
    /// via [`SackScoreboard::flight_size`]).
    #[must_use]
    pub fn flight(&self, snd_una: Value, snd_nxt: Value) -> u32 {
        self.scoreboard
            .flight_size(snd_una, snd_nxt, self.recovering, self.resent, self.lost)
            .raw()
    }

    /// How much may be sent right now (reference `space` 747-753):
    /// the peer window and the congestion window both bound it, less
    /// what is already sent and in flight.
    #[must_use]
    pub fn space(&self, snd_una: Value, snd_nxt: Value) -> u32 {
        let window = std::cmp::min(self.snd_wnd, self.stack_window);
        let sent = snd_una.size(snd_nxt).raw();
        let flight = self.flight(snd_una, snd_nxt);
        // C.7a: the congestion bound is the controller's window; the
        // peer/stack side still applies `stack_window` on top of it.
        let cwnd = self.cwnd();
        if sent >= window || flight >= cwnd {
            return 0;
        }
        std::cmp::min(window - sent, cwnd - flight)
    }

    /// Processes one acknowledgement (reference `acknowledge` 534-626,
    /// step order preserved exactly):
    ///
    /// 1. stale acks (`ack` behind `snd.una` or past `snd.nxt`) change
    ///    nothing (536-538);
    /// 2. a cumulative advance resets the duplicate count, releases
    ///    scoreboard blocks, clamps the resend cursor, folds a pending
    ///    Karn sample, moves recovery (exit at `recover`, extend `lost`
    ///    short of it), and feeds the selected controller, which grows
    ///    `cwnd` per its algorithm (C.7a - the built-in slow-start /
    ///    congestion-avoidance growth rules are the controller's now);
    /// 3. an exact-duplicate pure ACK with an unchanged window counts
    ///    toward fast retransmit (582-584);
    /// 4. SACK blocks land on the scoreboard, validated against the
    ///    UPDATED `snd.una` (585-595);
    /// 5. fast retransmit fires outside recovery when the scoreboard
    ///    holds a block or three duplicates landed (596-601);
    /// 6. during recovery: the head-of-line retransmit check (603-611,
    ///    with the cursor divergence documented above) and the
    ///    cwnd-bounded resend loop (612, 722-744).
    pub fn on_ack(&mut self, input: &AckInput<'_>) -> AckOutcome {
        let mut out = AckOutcome::default();
        let acked = input.snd_una.size(input.ack);
        let sent = input.snd_una.size(input.snd_nxt);
        if acked.raw() > sent.raw() {
            out.stale_ack = true;
            return out;
        }
        let advanced = !acked.is_zero();
        let cur_una = if advanced { input.ack } else { input.snd_una };
        if advanced {
            self.dup_acks = 0;
            self.scoreboard.remove_acked(input.ack);
            if self.resent.less_than(input.ack) {
                self.resent = input.ack;
            }
            if let Some(timed_at) = self.timed_at_ns
                && !input.ack.less_than(self.timed)
            {
                self.timed_at_ns = None;
                out.measurement_ns = Some(input.now_ns.saturating_sub(timed_at));
            }
            let recovering = self.recovering;
            if recovering {
                if !input.ack.less_than(self.recover) {
                    self.recovering = false;
                } else {
                    // The retransmitted head arrived but `recover` did
                    // not: everything up to one MSS past the new head
                    // is lost too (reference 561-565).
                    let reach = std::cmp::min(input.mss, input.ack.size(self.recover).raw());
                    let end = input.ack.add(Size::from_raw(reach));
                    if end.greater_than(self.lost) {
                        self.lost = end;
                    }
                    self.head_at_ns = Some(input.now_ns);
                }
            }
            // C.7a: the controller owns the window. Feed it this ACK
            // and let the selected algorithm grow `cwnd` (CUBIC slow
            // start / congestion avoidance, BBR delivery-rate model, ...).
            // The pre-C.7a built-in growth rules (reference 568-581) are
            // GONE - the window dynamics are the algorithm's now.
            //
            // Delivery attribution is interval-level: `delivered` is the
            // newly acknowledged volume minus what was re-sent since the
            // last cumulative advance (the [`AckInfo`] contract wants
            // non-retransmission bytes). Per-transmission cookies remain
            // a refinement (crate::congestion module docs).
            let delivered = acked.raw().saturating_sub(self.retrans_since_ack);
            let flight_now = self.flight(cur_una, input.snd_nxt);
            self.controller.on_ack(&AckInfo {
                now_ns: input.now_ns,
                ack_seq: input.ack.raw(),
                send_next: input.snd_nxt.raw(),
                acked_bytes: acked.raw(),
                delivered_bytes: delivered,
                flight_bytes: flight_now,
                lost_bytes: 0,
                rtt_ns: out.measurement_ns,
                srtt_ns: input.rtt.srtt_ns(),
                in_recovery: recovering,
                app_limited: input.app_limited,
            });
            // The retransmits issued BELOW (resend / head-of-line) land
            // on the NEXT interval's attribution.
            self.retrans_since_ack = 0;
            if self.tlp_active && !input.ack.less_than(self.tlp_end) {
                self.tlp_active = false;
                out.tlp_cleared = true;
                // Linux `CA_EVENT_TLP_RECOVERY` (mipstack resolution
                // 7880-8062): a FIRED probe acknowledged past its target
                // proves the original tail was lost and the
                // retransmission repaired it - feed the evidence to the
                // controller. An armed-but-never-fired probe resolved by
                // an ACK carries no loss evidence.
                if self.tlp_fired {
                    self.controller
                        .on_tail_loss_probe_recovered(&TlpRecoveredInfo {
                            now_ns: input.now_ns,
                            probe_bytes: self.tlp_probe_bytes,
                            flight_bytes: self.flight(input.ack, input.snd_nxt),
                            app_limited: input.app_limited,
                        });
                }
                self.tlp_fired = false;
                self.tlp_probe_bytes = 0;
            }
        } else if !sent.is_zero()
            && input.peer_window == self.snd_wnd
            && input.payload_len == 0
            && !input.fin
        {
            self.dup_acks = self.dup_acks.saturating_add(1);
        }
        // SACK blocks, relative to the updated `snd.una`
        // (reference 585-595): a block touching `snd.una` is already
        // covered, a block past `snd.nxt` is a lie, an inverted block
        // is nonsense - all skipped (and the scoreboard itself would
        // reject an inverted interval).
        if self.peer_sacks {
            let span = cur_una.size(input.snd_nxt).raw();
            for block in input.sack_blocks {
                let rel_start = block.start.raw().wrapping_sub(cur_una.raw());
                let rel_end = block.end.raw().wrapping_sub(cur_una.raw());
                if rel_start != 0 && rel_start < rel_end && rel_end <= span {
                    self.scoreboard.add(
                        Value::from_raw(cur_una.raw().wrapping_add(rel_start)),
                        Value::from_raw(cur_una.raw().wrapping_add(rel_end)),
                    );
                }
            }
        }
        // Fast retransmit (reference 596-601): the peer says it has
        // something past `snd.una`, or says the same thing three times
        // when it cannot say what it has. C.7a: the recovery
        // bookkeeping stays here; the WINDOW reaction is the
        // controller's `on_loss` (each algorithm shrinks its own way -
        // CUBIC multiplicative decrease, BBR packet conservation).
        let cur_span = cur_una.size(input.snd_nxt);
        if !self.recovering
            && !cur_span.is_zero()
            && (!self.scoreboard.is_empty() || (!self.peer_sacks && self.dup_acks >= 3))
        {
            self.begin_recovery(cur_una, input.snd_nxt);
            let reach = std::cmp::min(input.mss, cur_span.raw());
            self.lost = cur_una.add(Size::from_raw(reach));
            let flight_now = self.flight(cur_una, input.snd_nxt);
            self.controller.on_loss(&LossInfo {
                now_ns: input.now_ns,
                lost_bytes: reach,
                flight_bytes: flight_now,
            });
            out.fast_retransmit = true;
        }
        if self.recovering {
            // Head-of-line retransmission (reference 603-611): the head
            // went out longer ago than an answer takes and the peer
            // still answers what comes after it - the head is lost too.
            if acked.is_zero() && input.rtt.has_sample() && self.head_at_ns.is_some() {
                let srtt = input.rtt.srtt_ns();
                let threshold = std::cmp::max(
                    srtt.saturating_add(std::cmp::max(
                        srtt / 4,
                        input.rtt.rttvar_ns().saturating_mul(4),
                    )),
                    TCP_TICK_NS / 4,
                );
                let elapsed = self
                    .head_at_ns
                    .is_some_and(|h| input.now_ns.saturating_sub(h) > threshold);
                if elapsed {
                    let (start, end) = self.scoreboard.first_hole(cur_una, self.lost);
                    if start.raw() == cur_una.raw() && start.less_than(end) {
                        let reach = std::cmp::min(start.size(end).raw(), input.mss);
                        let send_end = start.add(Size::from_raw(reach));
                        out.retransmits.push((start, send_end));
                        // C.7a: interval delivery attribution - this
                        // re-send counts against the next ACK interval.
                        self.retrans_since_ack = self.retrans_since_ack.saturating_add(reach);
                        // Documented divergence: advance the cursor so
                        // the resend below does not repeat the head.
                        if self.resent.less_than(send_end) {
                            self.resent = send_end;
                        }
                        self.head_at_ns = None;
                        out.head_reset_stall = true;
                    }
                }
            }
            self.resend(cur_una, input.snd_nxt, input.mss, input.now_ns, &mut out);
        }
        self.snd_wnd = input.peer_window;
        out
    }

    /// The timer said the head is lost (reference `tick` established
    /// branch 1004-1013): begin recovery, treat everything as lost,
    /// and resend from the head. C.7a: the WINDOW reaction is the
    /// controller's `on_timeout` - all three approved algorithms reset
    /// `cwnd` to one MSS there (RFC 6298/Linux parity) and manage their
    /// own threshold, so the pre-C.7a built-in "collapse to one MSS /
    /// keep the threshold when already recovering" specifics are the
    /// controller's concern now.
    #[must_use]
    pub fn on_timeout_loss(
        &mut self,
        snd_una: Value,
        snd_nxt: Value,
        mss: u32,
        now_ns: u64,
    ) -> Vec<(Value, Value)> {
        self.begin_recovery(snd_una, snd_nxt);
        self.lost = snd_nxt;
        // RTO: the controller resets its window (one MSS) and threshold.
        self.controller.on_timeout(&TimeoutInfo { now_ns });
        let mut out = AckOutcome::default();
        self.resend(snd_una, snd_nxt, mss, now_ns, &mut out);
        out.retransmits
    }

    /// Plans a tail-loss probe (mipstack `selectRetransmission` TLP
    /// branch 3060-3069, clean-room subset - see the module docs).
    /// Arms the probe state when the plan wins; returns `None` (and
    /// arms nothing) when a condition fails or the probe would not
    /// beat the RTO deadline.
    #[must_use]
    pub fn plan_tail_loss_probe(&mut self, input: &TlpInput<'_>) -> Option<TlpPlan> {
        if !self.peer_sacks
            || input.peer_window == 0
            || self.tlp_active
            || self.recovering
            || !self.scoreboard.is_empty()
            || !input.rtt.has_sample()
        {
            return None;
        }
        let single = input.outstanding == 1;
        let delay = tail_loss_probe_delay(input.rtt.srtt_ns(), input.rtt.rto_ns(), single);
        let deadline_ns = input.last_sent_ns.saturating_add(delay);
        if deadline_ns >= input.rto_deadline_ns {
            return None;
        }
        self.tlp_active = true;
        self.tlp_end = input.snd_nxt;
        Some(TlpPlan {
            deadline_ns,
            end: input.snd_nxt,
        })
    }

    /// Begin a loss-recovery episode (reference `congested` 671-676,
    /// the bookkeeping half): recovery starts at the current tail, the
    /// resend cursor restarts at `snd.una`, and the pending measurement
    /// and head-of-line clock clear (Karn; the reference clears
    /// `timedAt`/`headAt` at line 675). The armed tail-loss probe clears
    /// too (mipstack loss-event parity).
    ///
    /// C.7a: the window half of the old `congested` (threshold halving +
    /// `cwnd` collapse) is GONE - the controller owns the window and
    /// reacts through `on_loss`/`on_timeout` at the call sites, so the
    /// reduction is the algorithm's (CUBIC multiplicative decrease, BBR
    /// packet conservation, ...), not a fixed halving.
    fn begin_recovery(&mut self, snd_una: Value, snd_nxt: Value) {
        self.recovering = true;
        self.recover = snd_nxt;
        self.resent = snd_una;
        self.timed_at_ns = None;
        self.head_at_ns = None;
        self.tlp_active = false;
        self.tlp_fired = false;
        self.tlp_probe_bytes = 0;
    }

    /// The resend loop (reference 722-744): re-send the holes from the
    /// cursor up to `lost`; the head hole goes out regardless of the
    /// congestion window (its answer is awaited from now on), later
    /// holes stop when the window is full. Each emitted range lands on
    /// `out.retransmits`; a range starting at `snd.una` re-anchors the
    /// head-of-line clock and asks the caller to reset the stall
    /// counters.
    fn resend(
        &mut self,
        snd_una: Value,
        snd_nxt: Value,
        mss: u32,
        now_ns: u64,
        out: &mut AckOutcome,
    ) {
        if mss == 0 {
            // Fail-closed: no progress is possible with a zero MSS.
            return;
        }
        // C.7a: the congestion bound is the controller's window (stable
        // across this resend - no events fire inside the loop).
        let cwnd = self.cwnd();
        loop {
            let (start, mut end) = self.scoreboard.first_hole(self.resent, self.lost);
            if !start.less_than(end) {
                return;
            }
            let mut room = mss;
            if start.raw() != snd_una.raw() {
                let flight = self.flight(snd_una, snd_nxt);
                if flight.saturating_add(room) > cwnd {
                    return;
                }
                room = cwnd - flight;
            }
            let span = start.size(end).raw();
            end = start.add(Size::from_raw(std::cmp::min(span, room)));
            if start.raw() == snd_una.raw() {
                self.head_at_ns = Some(now_ns);
                out.head_reset_stall = true;
            }
            out.retransmits.push((start, end));
            // C.7a: interval delivery attribution - this re-send counts
            // against the next ACK interval's delivered volume.
            self.retrans_since_ack = self.retrans_since_ack.saturating_add(start.size(end).raw());
            self.resent = end;
        }
    }
}

/// The tail-loss-probe delay (mipstack `tailLossProbeDelay` 11317-11333
/// parity): two smooth round trips, one more when a single segment is
/// outstanding (the peer's answer may be a bare ACK we cannot time),
/// floored at [`TLP_MIN_DELAY_NS`], capped at the RTO. A missing
/// estimate falls back to the RTO itself.
///
/// Quirk kept from the reference: when the RTO is below the floor, the
/// cap wins and the delay ends up BELOW the floor (the reference
/// applies floor-then-cap in that order).
#[must_use]
pub fn tail_loss_probe_delay(srtt_ns: u64, rto_ns: u64, single_segment: bool) -> u64 {
    let mut delay = if srtt_ns == 0 {
        rto_ns
    } else {
        let doubled = srtt_ns.saturating_mul(2);
        if single_segment {
            doubled.saturating_add(TLP_SINGLE_SEGMENT_NS)
        } else {
            doubled
        }
    };
    delay = std::cmp::max(delay, TLP_MIN_DELAY_NS);
    std::cmp::min(delay, rto_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── SndQueue ──────────────────────────────────────────────────

    #[test]
    fn queue_starts_empty() {
        let q = SndQueue::new();
        assert_eq!(q.base().raw(), 0);
        assert_eq!(q.queued_bytes(), 0);
        assert_eq!(
            q.slice(Value::from_raw(0), Value::from_raw(0)),
            Some(vec![])
        );
    }

    #[test]
    fn push_appends_and_tracks_total() {
        let mut q = SndQueue::with_base(Value::from_raw(100));
        q.push(b"abcde");
        q.push(b"fg");
        assert_eq!(q.queued_bytes(), 7);
        assert_eq!(q.base().raw(), 100);
        // The span is contiguous: [100, 107).
        assert_eq!(
            q.slice(Value::from_raw(100), Value::from_raw(107)),
            Some(b"abcdefg".to_vec())
        );
    }

    #[test]
    fn push_ignores_empty() {
        let mut q = SndQueue::new();
        q.push(b"");
        assert_eq!(q.queued_bytes(), 0);
        // An empty push must not create a chunk that shifts offsets.
        q.push(b"x");
        assert_eq!(
            q.slice(Value::from_raw(0), Value::from_raw(1)),
            Some(vec![b'x'])
        );
    }

    #[test]
    fn set_base_reanchors_an_empty_queue() {
        // The engine anchors the first push of a burst at the current
        // send edge: a fresh queue starts at zero, re-anchor moves it.
        let mut q = SndQueue::new();
        assert_eq!(q.base().raw(), 0);
        q.set_base(Value::from_raw(1000));
        assert_eq!(q.base().raw(), 1000);
        // The queued bytes now carry the re-anchored sequences.
        q.push(b"abc");
        assert_eq!(q.queued_bytes(), 3);
        assert_eq!(
            q.slice(Value::from_raw(1000), Value::from_raw(1003)),
            Some(b"abc".to_vec())
        );
        // A slice below the new base is outside the queue (fail-closed).
        assert_eq!(q.slice(Value::from_raw(999), Value::from_raw(1002)), None);
    }

    #[test]
    #[should_panic(expected = "set_base on a non-empty queue")]
    fn set_base_on_non_empty_is_a_debug_assert() {
        let mut q = SndQueue::with_base(Value::from_raw(0));
        q.push(b"x");
        q.set_base(Value::from_raw(500));
    }

    #[test]
    fn release_drops_fully_covered_chunks() {
        let mut q = SndQueue::with_base(Value::from_raw(100));
        q.push(&[0u8; 10]); // [100, 110)
        q.push(&[1u8; 10]); // [110, 120)
        q.release_acked(Value::from_raw(110));
        assert_eq!(q.base().raw(), 110);
        assert_eq!(q.queued_bytes(), 10);
        // Partial cover stops the scan: the second chunk stays.
        q.release_acked(Value::from_raw(115));
        assert_eq!(q.base().raw(), 110);
        assert_eq!(q.queued_bytes(), 10);
        q.release_acked(Value::from_raw(120));
        assert_eq!(q.base().raw(), 120);
        assert_eq!(q.queued_bytes(), 0);
    }

    #[test]
    fn release_stops_at_first_uncovered_chunk() {
        let mut q = SndQueue::with_base(Value::from_raw(0));
        q.push(&[7u8; 10]); // [0, 10)
        q.push(&[8u8; 10]); // [10, 20)
        // 5 covers nothing fully: the first chunk ends at 10 > 5.
        q.release_acked(Value::from_raw(5));
        assert_eq!(q.base().raw(), 0);
        assert_eq!(q.queued_bytes(), 20);
    }

    #[test]
    fn slice_gathers_within_one_chunk() {
        let mut q = SndQueue::with_base(Value::from_raw(1000));
        q.push(&(0..20).collect::<Vec<u8>>());
        assert_eq!(
            q.slice(Value::from_raw(1005), Value::from_raw(1015)),
            Some((5..15).collect::<Vec<u8>>())
        );
    }

    #[test]
    fn slice_spans_chunks() {
        let mut q = SndQueue::with_base(Value::from_raw(0));
        q.push(b"abc"); // [0, 3)
        q.push(b"def"); // [3, 6)
        q.push(b"ghi"); // [6, 9)
        assert_eq!(
            q.slice(Value::from_raw(2), Value::from_raw(7)),
            Some(b"cdefg".to_vec())
        );
    }

    #[test]
    fn slice_out_of_queue_fails_closed() {
        let mut q = SndQueue::with_base(Value::from_raw(100));
        q.push(b"abc"); // [100, 103)
        // Before the base.
        assert_eq!(q.slice(Value::from_raw(99), Value::from_raw(101)), None);
        // Past the end.
        assert_eq!(q.slice(Value::from_raw(102), Value::from_raw(105)), None);
        // Straddling the end.
        assert_eq!(q.slice(Value::from_raw(100), Value::from_raw(200)), None);
    }

    #[test]
    fn slice_empty_and_inverted_ranges() {
        let mut q = SndQueue::with_base(Value::from_raw(50));
        q.push(b"abc");
        // Empty range: Some(empty).
        assert_eq!(
            q.slice(Value::from_raw(50), Value::from_raw(50)),
            Some(vec![])
        );
        // Inverted range: fail closed.
        assert_eq!(q.slice(Value::from_raw(52), Value::from_raw(51)), None);
    }

    #[test]
    fn slice_wraps_around_u32_max() {
        let mut q = SndQueue::with_base(Value::from_raw(0xFFFF_FFF0));
        q.push(&(0..20).collect::<Vec<u8>>()); // [FFF0, 0004) wrapping
        // [FFF8, 0002): 10 bytes, wrapping through zero.
        let got = q.slice(Value::from_raw(0xFFFF_FFF8), Value::from_raw(0x0000_0002));
        assert_eq!(got, Some((8..18).collect::<Vec<u8>>()));
    }

    #[test]
    fn release_wraps_base_forward() {
        let mut q = SndQueue::with_base(Value::from_raw(0xFFFF_FFF8));
        q.push(&[1u8; 10]); // [FFF8, 0002)
        q.release_acked(Value::from_raw(0x0000_0002));
        assert_eq!(q.base().raw(), 0x0000_0002);
        assert_eq!(q.queued_bytes(), 0);
    }

    // ── TxControl: setup and basics ───────────────────────────────

    /// TxControl under the Cubic controller and `mss`. The controller
    /// opens at the RFC 6928 initial window, so `cwnd` starts at
    /// `10 * mss` (C.7a: the controller owns the window).
    fn tx(window: u32, mss: u32) -> TxControl {
        TxControl::new(
            window,
            CongestionAlgorithm::Cubic,
            CongestionConfig::new(mss).expect("test mss is in the config domain"),
        )
    }

    /// TxControl under an explicit algorithm (the C.7a delegation tests).
    fn tx_alg(window: u32, mss: u32, algorithm: CongestionAlgorithm) -> TxControl {
        TxControl::new(
            window,
            algorithm,
            CongestionConfig::new(mss).expect("test mss is in the config domain"),
        )
    }

    fn established(mss: u32, window: u32) -> TxControl {
        let mut tx = tx(window, mss);
        tx.synchronize(window);
        tx
    }

    #[test]
    fn new_starts_at_the_controller_window_with_idle_bookkeeping() {
        // C.7a: the controller owns the window from birth - Cubic opens
        // at ten segments (10 * mss) with the wire-limit threshold.
        let tx = tx(65_536, 1000);
        assert_eq!(tx.cwnd(), 10_000);
        assert_eq!(tx.ssthresh(), crate::congestion::MAX_WINDOW);
        assert_eq!(tx.cc_name(), "cubic");
        assert!(!tx.recovering());
        assert_eq!(tx.dup_acks(), 0);
        assert!(!tx.measurement_armed());
        assert!(!tx.tlp_active());
    }

    #[test]
    fn synchronize_adopts_the_peer_window_and_keeps_the_controller_window() {
        let tx = established(1448, 65_536);
        // The controller opened at ten segments; synchronize does not
        // touch it (C.7a) - it only adopts the peer window.
        assert_eq!(tx.cwnd(), 14_480);
        assert_eq!(tx.snd_wnd(), 65_536);
    }

    #[test]
    fn cc_name_and_state_reflect_every_approved_algorithm() {
        // C.7a: the selection is real - each approved algorithm builds
        // and reports its own name/phase (the honest ENGINE-axis label).
        for (algorithm, name) in [
            (CongestionAlgorithm::Cubic, "cubic"),
            (CongestionAlgorithm::Bbr, "bbr"),
            (CongestionAlgorithm::Bbr3, "bbr3"),
        ] {
            let tx = tx_alg(65_536, 1460, algorithm);
            assert_eq!(tx.cc_name(), name);
            assert!(!tx.cc_state().is_empty());
            // The initial window is the RFC 6928 default for all three.
            assert_eq!(tx.cwnd(), 14_600);
        }
    }

    #[test]
    fn debug_reports_the_algorithm_and_the_live_window() {
        // The hand-rolled Debug stands in for the boxed controller
        // (the trait does not require Debug): the algorithm name and
        // the live window appear in the rendering.
        let tx = tx_alg(65_536, 1000, CongestionAlgorithm::Bbr3);
        let rendered = format!("{tx:?}");
        assert!(rendered.contains("TxControl"));
        assert!(rendered.contains("bbr3"));
        assert!(rendered.contains("10000"));
    }

    fn rtt_sampled(srtt_ns: u64) -> RttEstimator {
        let mut r = RttEstimator::new();
        r.sample(srtt_ns);
        r
    }

    fn ack_input<'a>(
        now_ns: u64,
        ack: Value,
        snd_una: Value,
        snd_nxt: Value,
        mss: u32,
        rtt: &'a RttEstimator,
    ) -> AckInput<'a> {
        AckInput {
            now_ns,
            ack,
            snd_una,
            snd_nxt,
            peer_window: 5000,
            mss,
            payload_len: 0,
            fin: false,
            // Bookkeeping tests drive the window through explicit ACK
            // scripts; the app-limited signal stays off (C.7a).
            app_limited: false,
            sack_blocks: &[],
            rtt,
        }
    }

    // ── Stale acks and duplicate counting ─────────────────────────

    #[test]
    fn stale_ack_changes_nothing() {
        let mut tx = established(1000, 65_536);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        // ack behind snd.una: the wrapped distance is huge.
        let mut inp = ack_input(
            100,
            Value::from_raw(900),
            una,
            Value::from_raw(2000),
            1000,
            &r,
        );
        inp.peer_window = 7777;
        let out = tx.on_ack(&inp);
        assert!(out.stale_ack);
        // The window did NOT update (reference returns before line 614):
        // the synchronized handshake window stands, not the stale 7777.
        assert_eq!(tx.snd_wnd(), 65_536);
        assert_eq!(tx.cwnd(), 10_000);
    }

    #[test]
    fn ack_past_nxt_is_stale() {
        let mut tx = established(1000, 65_536);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let out = tx.on_ack(&ack_input(
            100,
            Value::from_raw(3000),
            una,
            Value::from_raw(2000),
            1000,
            &r,
        ));
        assert!(out.stale_ack);
        // The stale ack changes nothing: the synchronized window stands.
        assert_eq!(tx.snd_wnd(), 65_536);
    }

    #[test]
    fn exact_dup_counts_only_with_unchanged_window() {
        let mut tx = established(1000, 65_536);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(2000);
        // First segment with window 5000: differs from the
        // synchronized handshake window (65_536), so it does not
        // count; the window records.
        tx.on_ack(&ack_input(200, una, una, nxt, 1000, &r));
        assert_eq!(tx.dup_acks(), 0);
        assert_eq!(tx.snd_wnd(), 5000);
        // Same window, pure ACK: counts.
        tx.on_ack(&ack_input(300, una, una, nxt, 1000, &r));
        assert_eq!(tx.dup_acks(), 1);
        // Window moved: no count.
        let mut inp = ack_input(400, una, una, nxt, 1000, &r);
        inp.peer_window = 5001;
        tx.on_ack(&inp);
        assert_eq!(tx.dup_acks(), 1);
        // Payload: no count.
        let mut inp = ack_input(500, una, una, nxt, 1000, &r);
        inp.peer_window = 5001;
        inp.payload_len = 10;
        tx.on_ack(&inp);
        assert_eq!(tx.dup_acks(), 1);
        // FIN: no count.
        let mut inp = ack_input(600, una, una, nxt, 1000, &r);
        inp.peer_window = 5001;
        inp.fin = true;
        tx.on_ack(&inp);
        assert_eq!(tx.dup_acks(), 1);
        // Empty flight: no count (sent == 0).
        tx.on_ack(&ack_input(700, una, una, una, 1000, &r));
        assert_eq!(tx.dup_acks(), 1);
    }

    // ── Cumulative ack: release, clamp, sample, counters ──────────

    #[test]
    fn cumulative_ack_samples_and_releases() {
        let mut tx = established(1000, 65_536);
        tx.note_sent(Value::from_raw(2000), 1000);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let mut inp = ack_input(
            6000,
            Value::from_raw(2000),
            una,
            Value::from_raw(2000),
            1000,
            &r,
        );
        inp.payload_len = 10;
        let out = tx.on_ack(&inp);
        // The measurement spanned 1000 -> 6000.
        assert_eq!(out.measurement_ns, Some(5000));
        assert!(!tx.measurement_armed());
        // sent < cwnd/2 was the OLD growth gate; C.7a: the controller
        // sees flight 0 against cwnd 10000 - app-limited, so Cubic
        // leaves the window alone.
        assert_eq!(tx.cwnd(), 10_000);
        assert_eq!(tx.snd_wnd(), 5000);
    }

    #[test]
    fn note_sent_anchors_only_the_first_segment() {
        let mut tx = established(1000, 65_536);
        tx.note_sent(Value::from_raw(2000), 100);
        tx.note_sent(Value::from_raw(3000), 200); // ignored
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        // Acking up to 2000 closes the FIRST anchor: sample from t=100.
        let out = tx.on_ack(&ack_input(
            500,
            Value::from_raw(2000),
            una,
            Value::from_raw(3000),
            1000,
            &r,
        ));
        assert_eq!(out.measurement_ns, Some(400));
        // A new anchor arms for the next unacked segment.
        tx.note_sent(Value::from_raw(3000), 600);
        assert!(tx.measurement_armed());
    }

    #[test]
    fn ack_short_of_timed_end_does_not_sample() {
        let mut tx = established(1000, 65_536);
        tx.note_sent(Value::from_raw(3000), 100);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        // Partial ack: 2000 < timed (3000): no sample, anchor stays.
        let out = tx.on_ack(&ack_input(
            500,
            Value::from_raw(2000),
            una,
            Value::from_raw(3000),
            1000,
            &r,
        ));
        assert_eq!(out.measurement_ns, None);
        assert!(tx.measurement_armed());
    }

    #[test]
    fn clear_measurement_drops_the_anchor() {
        let mut tx = established(1000, 65_536);
        tx.start_measurement(50);
        assert!(tx.measurement_armed());
        tx.clear_measurement();
        assert!(!tx.measurement_armed());
    }

    #[test]
    fn start_measurement_arms_without_an_end() {
        let mut tx = established(1000, 65_536);
        tx.start_measurement(100);
        let r = RttEstimator::new();
        // timed stays 0: any advancing ack covers it. The fold runs
        // in the cumulative branch only (reference line 541 gate).
        let out = tx.on_ack(&ack_input(
            600,
            Value::from_raw(1000),
            Value::from_raw(500),
            Value::from_raw(1000),
            1000,
            &r,
        ));
        assert_eq!(out.measurement_ns, Some(500));
    }

    // ── Recovery: exit and extend ─────────────────────────────────

    #[test]
    fn recovery_extends_lost_short_of_recover() {
        let mut tx = established(1000, 65_536);
        // Force a recovery state: recover ahead, lost behind.
        tx.recovering = true;
        tx.recover = Value::from_raw(500);
        tx.lost = Value::from_raw(300);
        tx.resent = Value::from_raw(100);
        tx.head_at_ns = None;
        let r = RttEstimator::new();
        let una = Value::from_raw(100);
        // Ack to 300: short of recover (500): lost extends to
        // 300 + min(mss 100, 200) = 400; the head clock re-anchors.
        tx.on_ack(&ack_input(
            700,
            Value::from_raw(300),
            una,
            Value::from_raw(900),
            100,
            &r,
        ));
        assert!(tx.recovering());
        assert_eq!(tx.lost().raw(), 400);
        assert_eq!(tx.head_at_ns(), Some(700));
    }

    #[test]
    fn recovery_exits_when_recover_acked() {
        let mut tx = established(1000, 65_536);
        tx.recovering = true;
        tx.recover = Value::from_raw(500);
        tx.lost = Value::from_raw(300);
        let r = RttEstimator::new();
        let una = Value::from_raw(100);
        // Ack exactly at recover: recovery ends.
        tx.on_ack(&ack_input(
            700,
            Value::from_raw(500),
            una,
            Value::from_raw(900),
            100,
            &r,
        ));
        assert!(!tx.recovering());
    }

    // ── Controller delegation (C.7a) ──────────────────────────────
    //
    // The pre-C.7a built-in window dynamics (slow-start / congestion-
    // avoidance growth, the `congested` halving) are GONE: the selected
    // controller owns the window, and its own dynamics are covered in
    // `crate::congestion` (the C.4b unit tests + the CC bench axis).
    // These tests verify the WIRING - that TxControl feeds the events
    // and the controller's window is what TxControl reports and bounds
    // its sends by.

    /// A clean-channel ACK script: `segments` cumulative ACKs of one MSS
    /// each against a DEEP flight (20 segments), on the injected virtual
    /// clock (D-54 deterministic). The deep flight keeps the ACKs
    /// WINDOW-LIMITED (Cubic grows only when the sender fills the pipe:
    /// flight within one MSS of cwnd), and the missing RTT samples keep
    /// HyStart++ out of CSS mode.
    fn clean_ack_script(tx: &mut TxControl, mss: u32, segments: u32, r: &RttEstimator) {
        let base = Value::from_raw(1000);
        let nxt = base.add(Size::from_raw(20 * mss));
        let mut ack = base;
        let mut now = 100u64;
        for _ in 0..segments {
            let next_ack = ack.add(Size::from_raw(mss));
            tx.on_ack(&ack_input(now, next_ack, ack, nxt, mss, r));
            ack = next_ack;
            now += 100;
        }
    }

    #[test]
    fn clean_channel_acks_grow_the_cubic_window_through_tx_control() {
        // TxControl feeds each cumulative ACK to the controller; Cubic
        // slow-starts, so the window grows past its initial value on a
        // clean channel.
        let mut tx = established(1000, 100_000);
        let r = rtt_sampled(10_000_000);
        let initial = tx.cwnd();
        clean_ack_script(&mut tx, 1000, 10, &r);
        assert!(
            tx.cwnd() > initial,
            "the controller must grow on a clean channel"
        );
        assert!(tx.cwnd() <= crate::congestion::MAX_WINDOW);
    }

    #[test]
    fn every_algorithm_survives_a_clean_script_within_the_wire_limit() {
        // Delegation sanity: each approved algorithm processes the same
        // ACK script through TxControl; the window stays within the RFC
        // 7323 limit and nothing panics (fail-closed, D-35). The growth
        // SHAPE differs per algorithm (BBR is rate-driven), so only the
        // bounds are asserted here - the dynamics live in congestion/.
        for algorithm in [
            CongestionAlgorithm::Cubic,
            CongestionAlgorithm::Bbr,
            CongestionAlgorithm::Bbr3,
        ] {
            let mut tx = tx_alg(100_000, 1000, algorithm);
            tx.synchronize(100_000);
            let r = rtt_sampled(10_000_000);
            clean_ack_script(&mut tx, 1000, 10, &r);
            assert!(tx.cwnd() <= crate::congestion::MAX_WINDOW);
            assert!(tx.cwnd() >= 1000, "the window stays positive");
        }
    }

    #[test]
    fn loss_reaction_is_the_controllers_not_a_fixed_halving() {
        // C.7a: a fast retransmit routes through `on_loss`, so the
        // window reduction is the algorithm's (CUBIC multiplicative
        // decrease), NOT the old fixed "half the flight" rule. Cubic at
        // the initial window reduces by its beta, landing above the
        // pre-C.7a halving floor for this script.
        let mut tx = established(1000, 65_536);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(1000 + 3 * 1000);
        // Three duplicate ACKs fire fast retransmit.
        for now in [200u64, 300, 400, 500] {
            tx.on_ack(&ack_input(now, una, una, nxt, 1000, &r));
        }
        assert!(tx.recovering());
        // Cubic reduced the window (beta * initial), not a fixed halving
        // of the flight: the exact value is the controller's, the
        // invariant is that it moved down from the initial window.
        assert!(tx.cwnd() < 10_000, "on_loss must reduce the window");
        assert!(tx.cwnd() >= 2000, "the reduction keeps a sane floor");
    }

    // ── Fast retransmit ───────────────────────────────────────────

    #[test]
    fn fast_retransmit_on_three_dup_acks() {
        let mut tx = established(1448, 65_536);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(1000 + 3 * 1448); // span 4344
        // First ack sets the window without counting (see the dup
        // rule); acks 2-4 count 1, 2, 3 - the third fires.
        for (i, now) in [200u64, 300, 400, 500].into_iter().enumerate() {
            tx.on_ack(&ack_input(now, una, una, nxt, 1448, &r));
            if i < 3 {
                assert_eq!(tx.dup_acks(), u32::try_from(i).unwrap());
            }
        }
        // C.7a: the controller owns the reaction - Cubic takes
        // beta * window (14480 * 7/10 = 10136, floor 2 MSS = 2896).
        assert_eq!(tx.ssthresh(), 10_136);
        assert_eq!(tx.cwnd(), 10_136);
        assert!(tx.recovering());
        // lost = una + min(mss, span) = 1000 + 1448 = 2448.
        assert_eq!(tx.lost().raw(), 2448);
        // The resend emitted the head hole [1000, 2448) only: the next
        // hole starts at 2448 == lost.
        assert_eq!(tx.scoreboard().len(), 0);
        // (range checked below via on_ack outcome on a fresh control)
    }

    #[test]
    fn fast_retransmit_emits_head_range_and_flags() {
        let mut tx = established(1448, 65_536);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(1000 + 3 * 1448);
        for now in [200u64, 300, 400] {
            tx.on_ack(&ack_input(now, una, una, nxt, 1448, &r));
        }
        let out = tx.on_ack(&ack_input(500, una, una, nxt, 1448, &r));
        assert!(out.fast_retransmit);
        assert!(out.head_reset_stall);
        // One range: the head hole, mss-bounded.
        assert_eq!(out.retransmits.len(), 1);
        assert_eq!(
            out.retransmits[0],
            (Value::from_raw(1000), Value::from_raw(2448))
        );
        assert_eq!(tx.resent().raw(), 2448);
        // Karn: the loss cleared any pending measurement.
        assert!(!tx.measurement_armed());
    }

    #[test]
    fn sack_block_triggers_fast_retransmit_and_bounds_resend() {
        let mut tx = established(1448, 65_536);
        tx.set_peer_sacks(true);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(1000 + 4344);
        // A SACK block [1500, 2000): relative start 500 != 0, end
        // 1000 <= span 4344 - it lands and triggers.
        let blocks = [SackBlock {
            start: Value::from_raw(1500),
            end: Value::from_raw(2000),
        }];
        let mut inp = ack_input(300, una, una, nxt, 1448, &r);
        inp.sack_blocks = &blocks;
        let out = tx.on_ack(&inp);
        assert!(out.fast_retransmit);
        // C.7a: the controller owns the reaction - Cubic takes
        // beta * window (14480 * 7/10 = 10136, floor 2 MSS = 2896).
        assert_eq!(tx.ssthresh(), 10_136);
        // lost = una + min(mss, span) = 2448.
        assert_eq!(tx.lost().raw(), 2448);
        // Resend: first hole [1000, 1500) (the block caps it); the
        // head goes out (room = mss). The next hole [2000, 2448)
        // starts past the head: at the decision point (cursor 1500)
        // flight_size = 4344 - 500 (block) - 448 (block end -> lost)
        // = 3396; 3396 + 1448 <= 10136, so the C.7a controller window
        // leaves room and the tail hole goes out too (the pre-C.7a
        // halving floor 2896 had stopped the loop here). Afterwards
        // the cursor sits AT lost, so the cursor-span and lost
        // deductions vanish: flight = 4344 - 500 (block) = 3844.
        assert_eq!(
            out.retransmits,
            vec![
                (Value::from_raw(1000), Value::from_raw(1500)),
                (Value::from_raw(2000), Value::from_raw(2448)),
            ]
        );
        assert_eq!(tx.flight(una, nxt), 3844);
    }

    #[test]
    fn dupack_path_disabled_when_peer_sacks() {
        let mut tx = established(1000, 65_536);
        tx.set_peer_sacks(true);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(2000);
        // Four identical-window pure acks: with SACK on, duplicates do
        // NOT trigger fast retransmit (reference line 596: the peer
        // can say what it has).
        for now in [100u64, 200, 300, 400] {
            let out = tx.on_ack(&ack_input(now, una, una, nxt, 1000, &r));
            assert!(!out.fast_retransmit);
        }
        assert_eq!(tx.dup_acks(), 3);
        assert!(!tx.recovering());
    }

    #[test]
    fn sack_block_validation_skips_bad_blocks() {
        let mut tx = established(1000, 65_536);
        tx.set_peer_sacks(true);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(2000); // span 1000
        // rel_start == 0 (block touches una): skipped.
        // rel_end > span: skipped. Inverted: skipped. Below una: skipped.
        let blocks = [
            SackBlock {
                start: Value::from_raw(1000),
                end: Value::from_raw(1100),
            },
            SackBlock {
                start: Value::from_raw(1100),
                end: Value::from_raw(2100),
            },
            SackBlock {
                start: Value::from_raw(1500),
                end: Value::from_raw(1200),
            },
            SackBlock {
                start: Value::from_raw(900),
                end: Value::from_raw(950),
            },
        ];
        let mut inp = ack_input(100, una, una, nxt, 1000, &r);
        inp.sack_blocks = &blocks;
        let out = tx.on_ack(&inp);
        assert!(tx.scoreboard().is_empty());
        // No trigger: the scoreboard stayed empty and dup counting
        // needs three acks.
        assert!(!out.fast_retransmit);
    }

    #[test]
    fn sack_blocks_are_relative_to_the_updated_una() {
        let mut tx = established(1000, 65_536);
        tx.set_peer_sacks(true);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(3000);
        // Ack advances una to 2000; the block [2200, 2400) is relative
        // to the NEW una (rel 200..400 <= span 1000): it lands at the
        // absolute values.
        let blocks = [SackBlock {
            start: Value::from_raw(2200),
            end: Value::from_raw(2400),
        }];
        let mut inp = ack_input(100, Value::from_raw(2000), una, nxt, 1000, &r);
        inp.sack_blocks = &blocks;
        tx.on_ack(&inp);
        assert_eq!(tx.scoreboard().len(), 1);
        let b = tx.scoreboard().blocks()[0];
        assert_eq!(b.start.raw(), 2200);
        assert_eq!(b.end.raw(), 2400);
    }

    // ── Head-of-line retransmission ───────────────────────────────

    #[test]
    fn hol_retransmits_head_and_advances_the_cursor() {
        // mss 500 => the controller opens at 5000; the resend loop
        // below needs room for 1800 bytes past the block, which fits.
        let mut tx = established(500, 65_536);
        // Recovery state: head hole [1000, 1200) bounded by a block,
        // lost at 3000, cursor at 1000, head clock at t=0.
        tx.recovering = true;
        tx.recover = Value::from_raw(10_000);
        tx.lost = Value::from_raw(3000);
        tx.resent = Value::from_raw(1000);
        tx.head_at_ns = Some(0);
        tx.scoreboard
            .add(Value::from_raw(1200), Value::from_raw(1400));
        // srtt 100ms, rttvar 50ms: threshold = max(100 + max(25, 200),
        // 25) = 300ms. Elapsed 400ms: the head is late.
        let r = rtt_sampled(100_000_000);
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(5000);
        let out = tx.on_ack(&ack_input(400_000_000, una, una, nxt, 500, &r));
        assert!(out.head_reset_stall);
        // HoL: [1000, 1000 + min(200, 500)) = [1000, 1200); the cursor
        // advances past it (divergence), then resend emits [1400, 3000)
        // (the block skipped 1200..1400).
        assert_eq!(
            out.retransmits,
            vec![
                (Value::from_raw(1000), Value::from_raw(1200)),
                (Value::from_raw(1400), Value::from_raw(3000)),
            ]
        );
        assert_eq!(tx.resent().raw(), 3000);
        // The HoL cleared the head clock; resend's head check does not
        // re-anchor it (the head range no longer starts at una).
        assert_eq!(tx.head_at_ns(), None);
    }

    #[test]
    fn hol_waits_for_the_rtt_threshold() {
        let mut tx = established(500, 65_536);
        tx.recovering = true;
        tx.recover = Value::from_raw(10_000);
        tx.lost = Value::from_raw(3000);
        tx.resent = Value::from_raw(1000);
        // Head clock at t=300ms; threshold 300ms; elapsed 100ms.
        tx.head_at_ns = Some(300_000_000);
        tx.scoreboard
            .add(Value::from_raw(1200), Value::from_raw(1400));
        let r = rtt_sampled(100_000_000);
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(5000);
        let out = tx.on_ack(&ack_input(400_000_000, una, una, nxt, 500, &r));
        // No HoL range: the resend loop emits the head hole [1000,
        // 1200) (re-anchoring the clock) and then [1400, 3000) past
        // the block (flight 2000 leaves room under the controller
        // window 5000).
        assert_eq!(
            out.retransmits,
            vec![
                (Value::from_raw(1000), Value::from_raw(1200)),
                (Value::from_raw(1400), Value::from_raw(3000)),
            ]
        );
        assert_eq!(tx.head_at_ns(), Some(400_000_000));
    }

    #[test]
    fn hol_needs_a_sample_and_a_head_clock() {
        let mut tx = established(500, 65_536);
        tx.recovering = true;
        tx.recover = Value::from_raw(10_000);
        tx.lost = Value::from_raw(3000);
        tx.resent = Value::from_raw(1000);
        tx.head_at_ns = Some(0);
        tx.scoreboard
            .add(Value::from_raw(1200), Value::from_raw(1400));
        // No RTT sample: the HoL check stays off.
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(5000);
        let out = tx.on_ack(&ack_input(900_000_000, una, una, nxt, 500, &r));
        // Only the resend loop ran: [1000, 1200) then [1400, 3000).
        assert_eq!(
            out.retransmits,
            vec![
                (Value::from_raw(1000), Value::from_raw(1200)),
                (Value::from_raw(1400), Value::from_raw(3000)),
            ]
        );
        // The head clock re-anchored via the resend head rule.
        assert_eq!(tx.head_at_ns(), Some(900_000_000));
    }

    // ── Timeout loss ──────────────────────────────────────────────

    #[test]
    fn timeout_loss_collapses_cwnd_and_resends_head() {
        let mut tx = established(500, 65_536);
        // C.7a: the controller owns the timeout reaction - Cubic takes
        // beta * window as the new threshold (5000 * 7/10 = 3500, floor
        // 2 MSS = 1000) and resets cwnd to one MSS (RFC 6298 parity).
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(3000); // span 2000
        let ranges = tx.on_timeout_loss(una, nxt, 500, 100);
        assert_eq!(tx.ssthresh(), 3500);
        // cwnd collapses to one MSS; everything past una is lost.
        assert_eq!(tx.cwnd(), 500);
        assert_eq!(tx.lost().raw(), 3000);
        assert!(tx.recovering());
        // Resend: head [1000, 1500) goes out (room = mss); the next
        // hole starts at 1500 != una: flight = 2000 - (3000-1500) =
        // 500; 500 + 500 > 500: the window is full.
        assert_eq!(ranges, vec![(Value::from_raw(1000), Value::from_raw(1500))]);
    }

    #[test]
    fn timeout_during_recovery_resets_through_the_controller() {
        // C.7a: the pre-C.7a "keep the threshold when already
        // recovering" specificity is gone - the controller owns the
        // threshold and resets its window on EVERY timeout, recovery
        // state or not (RFC 6298 parity).
        let mut tx = established(500, 65_536);
        tx.recovering = true;
        tx.recover = Value::from_raw(5000);
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(3000);
        // The head goes out again: [1000, 1500), then the window is
        // full (flight 500 + mss 500 > cwnd 500).
        assert_eq!(
            tx.on_timeout_loss(una, nxt, 500, 100),
            vec![(Value::from_raw(1000), Value::from_raw(1500))]
        );
        // The controller reset its window to one MSS even though the
        // episode was already in progress.
        assert_eq!(tx.cwnd(), 500);
    }

    #[test]
    fn timeout_loss_clears_the_measurement() {
        let mut tx = established(500, 65_536);
        tx.note_sent(Value::from_raw(3000), 100);
        let _ = tx.on_timeout_loss(Value::from_raw(1000), Value::from_raw(3000), 500, 200);
        assert!(!tx.measurement_armed());
    }

    // ── Flight and space ──────────────────────────────────────────

    #[test]
    fn flight_is_the_unacked_span_outside_recovery() {
        let tx = established(1000, 65_536);
        assert_eq!(
            tx.flight(Value::from_raw(1000), Value::from_raw(3000)),
            2000
        );
    }

    #[test]
    fn flight_excludes_sacked_and_resent_during_recovery() {
        let mut tx = established(1000, 65_536);
        tx.recovering = true;
        tx.resent = Value::from_raw(1500);
        tx.lost = Value::from_raw(2500);
        tx.scoreboard
            .add(Value::from_raw(1200), Value::from_raw(1400));
        // unacked 2000 - block 200 - cursor-to-lost (2500-1500 = 1000)
        // = 800.
        assert_eq!(tx.flight(Value::from_raw(1000), Value::from_raw(3000)), 800);
    }

    #[test]
    fn space_bounded_by_window_and_cwnd() {
        // mss 300 => the controller opens at 3000 (C.7a: the
        // controller owns the window; the initial value is ten
        // segments), and the resend/space bounds follow it.
        let mut tx = established(300, 10_000);
        tx.snd_wnd = 8000;
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(3000); // sent 2000, flight 2000
        // min(8000 - 2000, 3000 - 2000) = 1000.
        assert_eq!(tx.space(una, nxt), 1000);
        // Flight fills the congestion window (3000 == cwnd).
        let full = Value::from_raw(4000);
        assert_eq!(tx.space(una, full), 0);
        // Peer window exhausted.
        tx.snd_wnd = 1500;
        assert_eq!(tx.space(una, nxt), 0);
        // The stack window caps the peer window: with a huge peer
        // window the stack ceiling binds while the controller window
        // (10 * 1500 = 15000) stays above it.
        let mut tx2 = established(1500, 10_000);
        tx2.snd_wnd = 100_000;
        // min(10000, 10000) - 2000 = 8000 vs cwnd-flight = 13000.
        assert_eq!(tx2.space(una, nxt), 8000);
    }

    #[test]
    fn space_zero_with_zero_window() {
        // A peer advertising a zero window: synchronize adopts it
        // (reference line 240), and nothing may go out.
        let tx = established(1000, 0);
        assert_eq!(tx.cwnd(), 10_000);
        assert_eq!(tx.snd_wnd(), 0);
        assert_eq!(tx.space(Value::from_raw(1000), Value::from_raw(2000)), 0);
    }

    // ── Tail-loss probe ───────────────────────────────────────────

    #[test]
    fn tlp_delay_form() {
        // No sample: the RTO itself.
        assert_eq!(
            tail_loss_probe_delay(0, 1_000_000_000, false),
            1_000_000_000
        );
        // Two round trips.
        assert_eq!(
            tail_loss_probe_delay(200_000_000, 1_000_000_000, false),
            400_000_000
        );
        // Single segment adds the bare-ACK allowance.
        assert_eq!(
            tail_loss_probe_delay(200_000_000, 1_000_000_000, true),
            600_000_000
        );
        // Floor wins when the delay is tiny.
        assert_eq!(
            tail_loss_probe_delay(1_000_000, 1_000_000_000, false),
            10_000_000
        );
        // Cap wins when the delay overshoots the RTO.
        assert_eq!(
            tail_loss_probe_delay(600_000_000, 1_000_000_000, false),
            1_000_000_000
        );
        // Reference quirk: RTO below the floor - the cap applies last,
        // so the result stays below the floor.
        assert_eq!(tail_loss_probe_delay(0, 5_000_000, false), 5_000_000);
    }

    fn tlp_input<'a>(
        last_sent_ns: u64,
        rto_deadline_ns: u64,
        snd_nxt: Value,
        outstanding: usize,
        peer_window: u32,
        rtt: &'a RttEstimator,
    ) -> TlpInput<'a> {
        TlpInput {
            last_sent_ns,
            rto_deadline_ns,
            snd_nxt,
            outstanding,
            peer_window,
            rtt,
        }
    }

    #[test]
    fn tlp_arms_when_every_condition_holds() {
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        let r = rtt_sampled(100_000_000); // srtt 100ms, rto 300ms
        let nxt = Value::from_raw(5000);
        let plan = tx.plan_tail_loss_probe(&tlp_input(1_000_000, 2_000_000_000, nxt, 2, 5000, &r));
        // Delay 200ms (two round trips, not single): deadline 201ms.
        assert_eq!(
            plan,
            Some(TlpPlan {
                deadline_ns: 201_000_000,
                end: nxt,
            })
        );
        assert!(tx.tlp_active());
    }

    #[test]
    fn tlp_single_segment_gets_the_allowance() {
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        // srtt 250ms: rttvar 125ms, rto 750ms. Single-segment delay
        // = 500 + 200 = 700ms, under the RTO cap.
        let r = rtt_sampled(250_000_000);
        let plan = tx.plan_tail_loss_probe(&tlp_input(
            1_000_000,
            2_000_000_000,
            Value::from_raw(5000),
            1,
            5000,
            &r,
        ));
        assert_eq!(plan.map(|p| p.deadline_ns), Some(701_000_000));
    }

    #[test]
    fn tlp_blocked_by_every_negative_condition() {
        let r = rtt_sampled(100_000_000);
        // Peer without SACK.
        let mut tx = established(500, 65_536);
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(0, u64::MAX, Value::from_raw(10), 1, 5000, &r))
                .is_none()
        );
        // Zero peer window.
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(0, u64::MAX, Value::from_raw(10), 1, 0, &r))
                .is_none()
        );
        // Already armed.
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        tx.tlp_active = true;
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(0, u64::MAX, Value::from_raw(10), 1, 5000, &r))
                .is_none()
        );
        // Recovering.
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        tx.recovering = true;
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(0, u64::MAX, Value::from_raw(10), 1, 5000, &r))
                .is_none()
        );
        // Scoreboard holds a block.
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        tx.scoreboard
            .add(Value::from_raw(100), Value::from_raw(200));
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(0, u64::MAX, Value::from_raw(10), 1, 5000, &r))
                .is_none()
        );
        // No RTT sample.
        let plain = RttEstimator::new();
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(
                0,
                u64::MAX,
                Value::from_raw(10),
                1,
                5000,
                &plain
            ))
            .is_none()
        );
    }

    #[test]
    fn tlp_not_armed_when_it_would_not_beat_the_rto() {
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        let r = rtt_sampled(100_000_000); // delay 200ms
        // Last sent at t=0, RTO deadline at 100ms: the probe (200ms)
        // loses.
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(0, 100_000_000, Value::from_raw(10), 2, 5000, &r))
                .is_none()
        );
        assert!(!tx.tlp_active());
        // Equal deadlines: the probe does not win (strictly-before).
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(0, 200_000_000, Value::from_raw(10), 2, 5000, &r))
                .is_none()
        );
    }

    #[test]
    fn tlp_resolves_on_cumulative_ack() {
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        let r = rtt_sampled(100_000_000);
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(
                0,
                2_000_000_000,
                Value::from_raw(5000),
                2,
                5000,
                &r
            ))
            .is_some()
        );
        assert!(tx.tlp_active());
        let una = Value::from_raw(1000);
        // An ack short of the probe end does not resolve.
        let out = tx.on_ack(&ack_input(
            100,
            Value::from_raw(4000),
            una,
            Value::from_raw(5000),
            500,
            &r,
        ));
        assert!(!out.tlp_cleared);
        assert!(tx.tlp_active());
        // The ack reaches the probe end: resolved.
        let out = tx.on_ack(&ack_input(
            200,
            Value::from_raw(5000),
            Value::from_raw(4000),
            Value::from_raw(5000),
            500,
            &r,
        ));
        assert!(out.tlp_cleared);
        assert!(!tx.tlp_active());
    }

    #[test]
    fn tlp_clears_on_congestion() {
        let mut tx = established(1448, 65_536);
        tx.set_peer_sacks(true);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(1000 + 4344);
        // Arm via a SACK-block-free path: force the state directly.
        tx.tlp_active = true;
        tx.tlp_end = nxt;
        // Three dup acks would need SACK off; use a SACK block instead.
        let blocks = [SackBlock {
            start: Value::from_raw(1500),
            end: Value::from_raw(2000),
        }];
        let mut inp = ack_input(300, una, una, nxt, 1448, &r);
        inp.sack_blocks = &blocks;
        tx.on_ack(&inp);
        // The fast retransmit ran: congestion cleared the probe.
        assert!(!tx.tlp_active());
    }

    // ── Tail-loss-probe recovery evidence (C.7e e-1a) ─────────────

    /// A controller spy: delegates everything to [`crate::congestion::Cubic`]
    /// and records the tail-loss-probe recovery hooks with their full
    /// payloads (the recorded log is shared through an `Arc` so the test
    /// reads it while the control owns the spy).
    struct TlpSpy {
        inner: crate::congestion::Cubic,
        recoveries: std::sync::Arc<std::sync::Mutex<Vec<TlpRecoveredInfo>>>,
    }

    impl TlpSpy {
        fn new(
            mss: u32,
            recoveries: std::sync::Arc<std::sync::Mutex<Vec<TlpRecoveredInfo>>>,
        ) -> Self {
            Self {
                inner: crate::congestion::Cubic::new(
                    &CongestionConfig::new(mss).expect("test mss is in the config domain"),
                ),
                recoveries,
            }
        }
    }

    impl CongestionControl for TlpSpy {
        fn on_send(&mut self, info: &SendInfo) {
            self.inner.on_send(info);
        }
        fn on_ack(&mut self, info: &AckInfo) -> u32 {
            self.inner.on_ack(info)
        }
        fn on_loss(&mut self, info: &LossInfo) -> u32 {
            self.inner.on_loss(info)
        }
        fn on_ecn(&mut self, info: &crate::congestion::EcnInfo) -> u32 {
            self.inner.on_ecn(info)
        }
        fn on_timeout(&mut self, info: &TimeoutInfo) -> u32 {
            self.inner.on_timeout(info)
        }
        fn on_tail_loss_probe_recovered(&mut self, info: &TlpRecoveredInfo) -> u32 {
            self.recoveries
                .lock()
                .expect("spy log uncontended")
                .push(*info);
            self.inner.cwnd()
        }
        fn save_recovery(&mut self) {
            self.inner.save_recovery();
        }
        fn restore_recovery(&mut self) {
            self.inner.restore_recovery();
        }
        fn cwnd(&self) -> u32 {
            self.inner.cwnd()
        }
        fn ssthresh(&self) -> u32 {
            self.inner.ssthresh()
        }
        fn pacing_rate(&self) -> f64 {
            self.inner.pacing_rate()
        }
        fn app_limited_hint(&self) -> bool {
            self.inner.app_limited_hint()
        }
        fn name(&self) -> &'static str {
            "tlp-spy"
        }
        fn state_name(&self) -> &'static str {
            self.inner.state_name()
        }
    }

    /// A [`TxControl`] wired to the spy, SACK-capable and synchronized.
    fn spy_tx(recoveries: std::sync::Arc<std::sync::Mutex<Vec<TlpRecoveredInfo>>>) -> TxControl {
        let mut tx = established(500, 65_536);
        tx.set_peer_sacks(true);
        tx.set_controller_for_test(Box::new(TlpSpy::new(500, recoveries)));
        tx
    }

    #[test]
    fn tlp_fired_probe_feeds_the_controller_on_resolution() {
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut tx = spy_tx(std::sync::Arc::clone(&log));
        let r = rtt_sampled(100_000_000);
        // Arm at t=1ms: the 200ms delay lands at 201ms, under the RTO.
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(
                1_000_000,
                2_000_000_000,
                Value::from_raw(5000),
                2,
                5000,
                &r
            ))
            .is_some()
        );
        // The probe went out: target = the current edge, volume 1448.
        tx.note_tail_probe_fired(Value::from_raw(5000), 1448);
        assert!(tx.tlp_fired());
        // An ack short of the target resolves nothing.
        tx.on_ack(&ack_input(
            100,
            Value::from_raw(4000),
            Value::from_raw(1000),
            Value::from_raw(5000),
            500,
            &r,
        ));
        assert!(tx.tlp_active());
        assert!(log.lock().expect("spy log").is_empty());
        // The resolving ack: cleared, and EXACTLY one recovery event
        // carrying the probe's volume and the resolving timestamp.
        let out = tx.on_ack(&ack_input(
            200,
            Value::from_raw(5000),
            Value::from_raw(4000),
            Value::from_raw(5000),
            500,
            &r,
        ));
        assert!(out.tlp_cleared);
        assert!(!tx.tlp_active());
        assert!(!tx.tlp_fired());
        let seen = log.lock().expect("spy log");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].now_ns, 200);
        assert_eq!(seen[0].probe_bytes, 1448);
        assert!(!seen[0].app_limited);
    }

    #[test]
    fn tlp_unfired_probe_carries_no_loss_evidence() {
        // An armed-but-never-fired probe resolved by an ack proves
        // nothing: the controller hears no recovery event (mipstack:
        // the evidence rides the RETRANSMITTED probe, tailProbeRetransmit).
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut tx = spy_tx(std::sync::Arc::clone(&log));
        let r = rtt_sampled(100_000_000);
        assert!(
            tx.plan_tail_loss_probe(&tlp_input(
                0,
                2_000_000_000,
                Value::from_raw(5000),
                2,
                5000,
                &r
            ))
            .is_some()
        );
        assert!(!tx.tlp_fired());
        let out = tx.on_ack(&ack_input(
            300,
            Value::from_raw(5000),
            Value::from_raw(1000),
            Value::from_raw(5000),
            500,
            &r,
        ));
        assert!(out.tlp_cleared);
        assert!(log.lock().expect("spy log").is_empty());
    }

    #[test]
    fn tlp_fired_state_dies_with_the_probe_on_every_clear_path() {
        // Loss recovery (begin_recovery via fast retransmit) and the
        // PMTUD shrink clear the fired state together with the armed
        // flag: a later probe starts with a clean evidence slate.
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut tx = spy_tx(std::sync::Arc::clone(&log));
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(5344);
        // Fast-retransmit path: arm + fire, then a SACK block lands.
        tx.tlp_active = true;
        tx.note_tail_probe_fired(nxt, 1448);
        let blocks = [SackBlock {
            start: Value::from_raw(1500),
            end: Value::from_raw(2000),
        }];
        let mut inp = ack_input(300, una, una, nxt, 1448, &r);
        inp.sack_blocks = &blocks;
        tx.on_ack(&inp);
        assert!(!tx.tlp_active());
        assert!(!tx.tlp_fired());
        assert_eq!(tx.tlp_probe_bytes, 0);
        // PMTUD shrink path: the flight-loss mark clears too.
        tx.tlp_active = true;
        tx.note_tail_probe_fired(nxt, 1448);
        tx.mark_flight_lost(nxt, Value::from_raw(2000), 400);
        assert!(!tx.tlp_active());
        assert!(!tx.tlp_fired());
        assert_eq!(tx.tlp_probe_bytes, 0);
        // Neither path fed the controller an event.
        assert!(log.lock().expect("spy log").is_empty());
    }

    // ── Resend cursor clamping ────────────────────────────────────

    #[test]
    fn ack_clamps_the_resent_cursor() {
        let mut tx = TxControl::new(
            65_536,
            CongestionAlgorithm::Cubic,
            CongestionConfig::new(500).expect("test mss is in the config domain"),
        );
        tx.resent = Value::from_raw(500);
        let r = RttEstimator::new();
        let una = Value::from_raw(1000);
        tx.on_ack(&ack_input(
            100,
            Value::from_raw(2000),
            una,
            Value::from_raw(3000),
            500,
            &r,
        ));
        // The cursor jumped behind the new una: clamped up.
        assert_eq!(tx.resent().raw(), 2000);
    }

    // ── PMTUD loss marking (C.7d2) ────────────────────────────────

    #[test]
    fn mark_flight_lost_arms_recovery_without_touching_the_window() {
        // The reference shrink bookkeeping (941-945): the whole flight
        // is lost, recovery arms at the send edge, the resend cursor
        // restarts at the first window's end, the head clock arms and
        // the measurement clears. The controller window stays untouched
        // (PMTUD is not congestion).
        let mut tx = TxControl::new(
            65_536,
            CongestionAlgorithm::Cubic,
            CongestionConfig::new(500).expect("test mss is in the config domain"),
        );
        tx.start_measurement(1_000);
        let cwnd_before = tx.cwnd();
        tx.mark_flight_lost(Value::from_raw(3000), Value::from_raw(1501), 2_000);
        assert!(tx.recovering());
        assert_eq!(tx.lost().raw(), 3000);
        assert_eq!(tx.resent().raw(), 1501);
        assert_eq!(tx.head_at_ns(), Some(2_000));
        assert!(!tx.measurement_armed(), "the anchor cleared (Karn)");
        assert_eq!(tx.cwnd(), cwnd_before, "PMTUD is not congestion");
    }

    // ── Coverage-fill tests: implicit else branches and guards ────

    #[test]
    fn slice_stops_at_a_chunk_boundary_with_more_behind() {
        let mut q = SndQueue::new();
        q.push(b"abc");
        q.push(b"def");
        // Ends exactly at the first chunk's end: the loop breaks
        // before touching the second chunk.
        assert_eq!(
            q.slice(Value::from_raw(0), Value::from_raw(3)),
            Some(b"abc".to_vec())
        );
        // Starts exactly at the second chunk: the first chunk is
        // skipped by the before-cursor rule.
        assert_eq!(
            q.slice(Value::from_raw(3), Value::from_raw(6)),
            Some(b"def".to_vec())
        );
    }

    #[test]
    fn slice_from_mid_queue_skips_earlier_chunks() {
        let mut q = SndQueue::new();
        q.push(b"abc");
        q.push(b"def");
        q.push(b"ghi");
        // Offset 6 lands in the third chunk: the first two are
        // skipped entirely.
        assert_eq!(
            q.slice(Value::from_raw(6), Value::from_raw(8)),
            Some(b"gh".to_vec())
        );
    }

    #[test]
    fn resent_clamp_only_moves_forward() {
        let mut tx = TxControl::new(
            65_536,
            CongestionAlgorithm::Cubic,
            CongestionConfig::new(500).expect("test mss is in the config domain"),
        );
        // The cursor is AHEAD of the ack: the clamp leaves it.
        tx.resent = Value::from_raw(5000);
        let r = RttEstimator::new();
        tx.on_ack(&ack_input(
            100,
            Value::from_raw(2000),
            Value::from_raw(1000),
            Value::from_raw(3000),
            500,
            &r,
        ));
        assert_eq!(tx.resent().raw(), 5000);
    }

    #[test]
    fn recovery_extend_stops_at_an_ahead_lost() {
        let mut tx = established(1000, 65_536);
        tx.recovering = true;
        tx.recover = Value::from_raw(900);
        // lost already sits ahead of the extend target.
        tx.lost = Value::from_raw(500);
        let r = RttEstimator::new();
        // ack 300: extend target 300 + min(100, 600) = 400 <= 500:
        // lost does not move.
        tx.on_ack(&ack_input(
            700,
            Value::from_raw(300),
            Value::from_raw(100),
            Value::from_raw(1000),
            100,
            &r,
        ));
        assert_eq!(tx.lost().raw(), 500);
        assert!(tx.recovering());
    }

    #[test]
    fn hol_skips_when_the_hole_is_not_at_the_head() {
        let mut tx = established(500, 65_536);
        tx.recovering = true;
        tx.recover = Value::from_raw(10_000);
        tx.lost = Value::from_raw(3000);
        tx.resent = Value::from_raw(1000);
        tx.head_at_ns = Some(0);
        // A block COVERING the head: the hole starts past una, so the
        // head-of-line rule stays silent even though the clock is late.
        tx.scoreboard
            .add(Value::from_raw(1000), Value::from_raw(1200));
        let r = rtt_sampled(100_000_000);
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(5000);
        let out = tx.on_ack(&ack_input(400_000_000, una, una, nxt, 500, &r));
        // No HoL range; the resend emits [1200, 3000) (flight 1800
        // leaves room under the controller window 5000). The head
        // clock is untouched.
        assert_eq!(
            out.retransmits,
            vec![(Value::from_raw(1200), Value::from_raw(3000))]
        );
        assert_eq!(tx.head_at_ns(), Some(0));
    }

    #[test]
    fn hol_does_not_roll_back_an_ahead_cursor() {
        let mut tx = established(500, 65_536);
        tx.recovering = true;
        tx.recover = Value::from_raw(10_000);
        tx.lost = Value::from_raw(3000);
        // The cursor sits INSIDE the block region, ahead of the head
        // hole's end: the HoL advance guard leaves it.
        tx.resent = Value::from_raw(1300);
        tx.head_at_ns = Some(0);
        tx.scoreboard
            .add(Value::from_raw(1200), Value::from_raw(1400));
        let r = rtt_sampled(100_000_000);
        let una = Value::from_raw(1000);
        let nxt = Value::from_raw(5000);
        let out = tx.on_ack(&ack_input(400_000_000, una, una, nxt, 500, &r));
        // HoL emits [1000, 1200) without touching the cursor; resend
        // then emits [1400, 3000) from the cursor.
        assert_eq!(
            out.retransmits,
            vec![
                (Value::from_raw(1000), Value::from_raw(1200)),
                (Value::from_raw(1400), Value::from_raw(3000)),
            ]
        );
        assert_eq!(tx.resent().raw(), 3000);
        assert_eq!(tx.head_at_ns(), None);
    }

    #[test]
    fn zero_mss_makes_no_progress() {
        let mut tx = established(500, 65_536);
        // Degenerate zero MSS: the resend guard stops without a loop.
        let ranges = tx.on_timeout_loss(Value::from_raw(1000), Value::from_raw(3000), 0, 100);
        assert!(ranges.is_empty());
    }
}
