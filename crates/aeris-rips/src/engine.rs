//! The TCP connection engine (slice C.4c-5): the glue that drives the
//! pure C.4c modules into one working connection.
//!
//! The C.4c slices delivered the pure halves of a TCP connection - the
//! state machine ([`crate::state`]), the send-side control
//! ([`crate::xmit`]), the receive-side delivery ([`crate::rcv`]), the
//! RTT/retransmit timer ([`crate::timer`], [`crate::rto`]) and the
//! keepalive schedule ([`crate::keepalive`]). This module owns the
//! mutable connection and wires them together exactly the way the
//! reference `tcpConn` actor does (Xray `cb0b20e` MPL-2.0
//! `proxy/tun/tcp_lightweight.go`, clean-room semantics, no code
//! copied): the segment-arrives pipeline ([`crate::state::arrive`] 447-
//! 531 parity), the acknowledgement pipeline (534-626), the send path
//! (1116-1207), the retransmit path with the FIN special case
//! (883-903), the tick grid (971-1031) and the close path
//! (1218-1241).
//!
//! # Division of labour (what the engine owns vs delegates)
//!
//! - [`crate::state::arrive`] decides the state transition and the owed
//!   actions; the engine applies them (it owns the mutable counters).
//! - [`crate::xmit::TxControl`] owns the SACK scoreboard, the recovery
//!   bookkeeping and the Karn anchor, and routes the window events to
//!   the selected [`crate::congestion`] controller (C.7a: the chosen
//!   algorithm - `{cubic, bbr, bbr3}` via [`EngineConfig::
//!   with_congestion`], default Cubic - owns the congestion window);
//!   the engine feeds it every acknowledgement (including duplicates,
//!   so the duplicate-ACK count feeds fast retransmit) and slices the
//!   wire bytes from the [`crate::xmit::SndQueue`] for its retransmits.
//! - [`crate::rcv::RcvQueue`] owns the receive edge (RCV.NXT is its
//!   [`crate::rcv::RcvQueue::rcv_nxt`], the single source of truth the
//!   snapshot reads), the delivery queue, the hold shelf and the data-
//!   path acknowledgement decision; the engine feeds it every admitted
//!   segment and merges its answer with the state machine's.
//! - [`crate::timer::RetransmitTimer`] owns the stall/retransmit/lost-
//!   tick counters and the RTT estimate; the engine drives it once per
//!   tick and acts on its [`crate::timer::TickOutcome`].
//! - [`crate::keepalive::KeepAlive`] owns the probe schedule; the
//!   engine checks it on the tick grid behind the probe-eligibility
//!   gate (drained send queue, nothing outstanding - mipstack
//!   `keepAliveEligible` 2650-2659 parity).
//!
//! # Scope: segment-level, dial + passive open (C.7d1)
//!
//! - [`Engine::dial`] is the active open. The passive TUN-side accept
//!   joined with C.7d1: [`Engine::passive`] constructs the connection
//!   directly in SYN-RECEIVED from the received SYN (the listener
//!   machinery lives at the session-registry level - the mipstack
//!   architecture precedent; the [`crate::state`] machine stays
//!   per-connection and keeps its ten-state scope).
//! - The engine exchanges STRUCTURED segments ([`InSegment`] /
//!   [`OutSegment`]), not wire bytes: byte encoding (option layout,
//!   [`crate::tcp::encode`]) and the transport checksum (the pseudo-
//!   header needs the IP addresses the TUN layer owns) stay the
//!   caller's job - the C.7d1 TUN layer composes them from the rips
//!   primitives. The engine decides WHAT goes on the wire (the
//!   payload slice, the SACK blocks, the flags, the sequence/ack
//!   numbers); the caller serialises it.
//! - Window scaling joined with C.7d1 (contract decision 2): the
//!   negotiated shift rides the SYN options ([`EngineConfig::
//!   with_window_scale`]); inbound windows scale by the peer shift and
//!   outbound window fields carry the wire value (SYN/SYN-ACK raw per
//!   RFC 7323 section 2.1, the rest scaled). Timestamps stay OFF (the
//!   machine carries no PAWS state; documented divergence for the
//!   PARITY audit).
//!
//! # Determinism (D-54)
//!
//! Every entry point takes caller-injected monotonic nanoseconds; the
//! engine never reads a clock. The caller drives the tick grid (the
//! reference arms `tcpTick` = 100 ms while a wait is pending); long
//! deadlines (TIME-WAIT 2*MSL, the FIN linger) are deadline-checked so
//! a caller may jump the clock to them.
//!
//! # Deliberate divergences (documented)
//!
//! - Non-blocking write: [`Engine::write`] queues and flushes what fits
//!   now; the rest leaves on later acknowledgements (the reference
//!   blocks the writer on a full window - the engine reports the queued
//!   remainder instead, the TUN layer owns backpressure).
//! - The duplicate-ACK count feeds through [`crate::xmit::TxControl`]
//!   on EVERY acknowledgement-flagged segment of a synchronized
//!   connection (the reference calls `acknowledge` per segment too);
//!   the state machine's `apply_ack` only advances SND.UNA.
//! - One acknowledgement per ingest: the state machine's control ACK
//!   and the receive engine's data ACK merge into a single segment (the
//!   ack number is RCV.NXT either way; the SACK blocks come from the
//!   receive shelf).
//! - The FIN linger / reset backstop mirrors the reference tick's
//!   closed branch; the primary close flow is the state machine's.
//!   Where the reference aborts a fully acknowledged connection the
//!   moment both FINs are in (input 526-529), this engine keeps the
//!   RFC 9293 TIME-WAIT (2 * MSL) and closes on its expiry.
//! - The tail-loss probe ([`crate::xmit::TxControl::plan_tail_loss_probe`],
//!   a mipstack feature the reference does not carry) is wired here
//!   (C.7e e-1a): the engine stamps the last outstanding transmission
//!   and evaluates the probe on the tick grid. The probe fires ONCE per
//!   arm when `last send + tail_loss_probe_delay` passes and strictly
//!   beats the RTO deadline (mipstack `selectRetransmission` precedence);
//!   firing retransmits the tail segment, and the resolving ACK clears
//!   the probe through the control's existing grammar (ACK >= probe end)
//!   plus the controller's `on_tail_loss_probe_recovered` hook.
//!   Documented divergences: the deadline RE-COMPUTES from the newest
//!   send while armed (the probe base always tracks the last outstanding
//!   segment, mipstack 3063), the outstanding-segment count for the
//!   single-segment allowance is derived from bytes (`div_ceil` MSS),
//!   and a FIN-only outstanding flight gets no probe (the mipstack tail
//!   record carries `dataSize` zero there).
//! - The pacing gate (C.7e e-1b) binds at drain-point granularity: the
//!   schedule is a token bucket refilled at the pacing rate (the
//!   controller's own rate when it owns one, else the Linux window
//!   formula `max(cwnd, flight) x ratio / srtt`; the optional
//!   [`EngineConfig::with_max_pacing_rate`] ceiling caps every
//!   controller), and each flush may release whole segments up to the
//!   accrued credit - the remainder leaves on the tick-grid retry.
//!   The reference schedules per-segment deadline wakes with bounded
//!   catch-up debt (mipstack `pacingNext`/`pacingScheduleBase`); this
//!   engine keeps the same rate grammar and debt cap (initial burst
//!   worth) but no per-segment deadline. Retransmissions and probes
//!   ride their own paths, never the paced drain.
//! - A close before the handshake completed aborts with a reset
//!   instead of the reference's unconditional FIN (the dial-only
//!   machine has no transition for the FIN of a connection that never
//!   synchronized); see [`Engine::close`].

use crate::congestion::{CongestionAlgorithm, CongestionConfig};
use crate::error::RipsError;
use crate::keepalive::{KeepAlive, KeepAliveAction, KeepAliveConfig};
use crate::rcv::{Drain, RcvQueue, RcvSegment};
use crate::rto::TCP_TICK_NS;
use crate::seqnum::{Size, Value};
use crate::state::{self, ConnSnapshot, SegmentView, TCP_TIME_WAIT_NS, TcpState};
use crate::tcp::{DEFAULT_MSS, Flags, MAX_SACK_BLOCKS, SackBlock, SynOptions};
use crate::timer::{RetransmitTimer, TCP_LINGER_NS, TickOutcome, WaitState};
use crate::xmit::{AckInput, SndQueue, TlpInput, TxControl, tail_loss_probe_delay};

/// Data segments that ride free before the pacing gate binds
/// (mipstack `tcpPacingInitialBurst`, congestion.go:22). A short
/// flight is never paced; after the burst the token-bucket budget
/// governs the drain point.
const PACING_INITIAL_BURST_SEGMENTS: u64 = 10;

/// Why a connection stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineError {
    /// The retransmit budget ran out, or the keepalive declared the
    /// peer dead (the reference `errTCPTimeout`).
    Timeout,
    /// A validated reset ended the connection (the reference
    /// `errTCPReset`), or the close had unread data (abortive).
    Reset,
    /// The active open was refused (a reset in SYN-SENT with an
    /// acceptable ack - the reference `errTCPRefused`).
    Refused,
    /// The connection closed cleanly.
    Closed,
    /// The path declared the opening undeliverable (the reference
    /// `errTCPUnreachable`, C.7d2): an ICMP error quoted the still
    /// unacknowledged opening segment, so the wait for the handshake
    /// answer ends. No frame goes out (the reference abort emits no
    /// reset).
    Unreachable,
}

/// The immutable configuration of one connection.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Our send MSS in bytes (the peer's MSS bounds the peer's sends;
    /// this bounds ours).
    pub mss: u32,
    /// The receive window in bytes (advertised to the peer).
    pub recv_window: u32,
    /// The send-side stack window ceiling (the [`crate::xmit::TxControl`]
    /// `stack_window`). It bounds the send through the peer/stack side of
    /// the space rule; since C.7a the controller's own congestion window
    /// grows to the RFC 7323 wire limit independently (the stack window
    /// still caps what actually goes out).
    pub stack_window: u32,
    /// Our initial sequence number (ISS).
    pub iss: Value,
    /// Negotiate SACK with the peer (SYN option + receive shelf blocks).
    pub sack: bool,
    /// The keepalive schedule, or `None` to disable probing.
    pub keepalive: Option<KeepAliveConfig>,
    /// The selected congestion-control algorithm (C.7a; owner decision
    /// 25.12: `{cubic, bbr, bbr3}`, default cubic - PARITY §8). Set with
    /// [`EngineConfig::with_congestion`].
    pub congestion: CongestionAlgorithm,
    /// The congestion config derived (and validated) from `mss`; feeds
    /// the controller construction in [`Engine::dial`]. Private: an
    /// internal detail of the wiring.
    cc_config: CongestionConfig,
    /// Our advertised window-scale shift (C.7d1 decision 2; RFC 7323
    /// section 3.2). `None` keeps the scaling off (the window field
    /// carries the raw byte count). Set with
    /// [`EngineConfig::with_window_scale`]; clamped to
    /// [`crate::tcp::MAX_WND_SCALE`] (the wire field is 4 bits).
    /// Private: an internal detail of the wiring.
    ws: Option<u8>,
    /// The socket pacing ceiling in bytes/second (mipstack
    /// `MaximumPacingRate`, congestion_api.go:370): a profile-level cap
    /// on EVERY controller's pacing rate (mipstack
    /// `TestMaximumPacingRateLimitsEveryController`). `None` (default)
    /// = no ceiling; the gate also ignores non-positive/NaN values
    /// (mipstack: zero = unlimited). Set with
    /// [`EngineConfig::with_max_pacing_rate`]. Private: an internal
    /// detail of the wiring.
    max_pacing_rate: Option<f64>,
}

impl EngineConfig {
    /// Fail-closed construction: the MSS and the windows must be
    /// positive (D-35).
    pub fn try_new(
        mss: u32,
        recv_window: u32,
        stack_window: u32,
        iss: Value,
        sack: bool,
        keepalive: Option<KeepAliveConfig>,
    ) -> Result<Self, RipsError> {
        if mss == 0 {
            return Err(RipsError::CongestionConfigInvalid {
                reason: "engine mss must be >= 1",
            });
        }
        if recv_window == 0 {
            return Err(RipsError::CongestionConfigInvalid {
                reason: "engine recv_window must be >= 1",
            });
        }
        if stack_window == 0 {
            return Err(RipsError::CongestionConfigInvalid {
                reason: "engine stack_window must be >= 1",
            });
        }
        // C.7a: the congestion config validates the MSS domain (the
        // RFC 7323 wire limit and the initial window that must fit it);
        // fail closed HERE so the engine never carries an unusable
        // controller config into construction.
        let cc_config = CongestionConfig::new(mss)?;
        Ok(Self {
            mss,
            recv_window,
            stack_window,
            iss,
            sack,
            keepalive,
            congestion: CongestionAlgorithm::default(),
            cc_config,
            ws: None,
            max_pacing_rate: None,
        })
    }

    /// Select the congestion-control algorithm (C.7a). The default is
    /// [`CongestionAlgorithm::Cubic`] (the owner-approved set
    /// `{cubic, bbr, bbr3}`, PARITY §8). The algorithm is a closed enum,
    /// so this needs no validation; the controller is built at dial.
    #[must_use]
    pub fn with_congestion(mut self, algorithm: CongestionAlgorithm) -> Self {
        self.congestion = algorithm;
        self
    }

    /// Advertise window scaling with the given shift (C.7d1 decision
    /// 2; RFC 7323 section 3.2). The shift is clamped to
    /// [`crate::tcp::MAX_WND_SCALE`] (the wire field is 4 bits; the
    /// reference clamps the peer's value the same way - Xray
    /// `synchronize` line 247). Scaling activates only when BOTH sides
    /// advertise it (RFC 7323 section 2.1): the engine tracks the
    /// activation and scales the inbound/outbound window fields
    /// accordingly. The default (unset) keeps the scaling off.
    #[must_use]
    pub fn with_window_scale(mut self, shift: u8) -> Self {
        self.ws = Some(shift.min(crate::tcp::MAX_WND_SCALE));
        self
    }

    /// Cap the pacing rate at `rate_bps` bytes/second (C.7e e-1b;
    /// mipstack `MaximumPacingRate` parity). The cap bounds EVERY
    /// controller's pacing rate; non-positive/NaN values disable it
    /// (mipstack: zero = unlimited). The default (unset) carries no
    /// ceiling.
    #[must_use]
    pub fn with_max_pacing_rate(mut self, rate_bps: f64) -> Self {
        self.max_pacing_rate = Some(rate_bps);
        self
    }
}

/// One segment the engine consumes: the parsed wire segment the TUN
/// layer hands up (it parsed the header with [`crate::tcp::TcpHeader`]
/// and the options, and computed/verified the checksum).
#[derive(Clone, Copy)]
pub struct InSegment<'a> {
    /// SEG.SEQ.
    pub seq: Value,
    /// SEG.ACK (meaningful with the ACK flag).
    pub ack: Value,
    /// The flag byte.
    pub flags: Flags,
    /// The peer's advertised window as the RAW wire value (the 16-bit
    /// field unscaled; C.7d1). The engine scales it by the negotiated
    /// peer shift when window scaling is active.
    pub window: u32,
    /// The payload bytes (SYN/FIN sequence-space consumption is NOT
    /// included - the [`crate::state`] convention).
    pub payload: &'a [u8],
    /// The parsed SACK blocks of an established segment (empty when
    /// the peer lacks SACK or the option is absent).
    pub sack_blocks: &'a [SackBlock],
    /// The peer's SYN options (present on SYN / SYN-ACK).
    pub syn: Option<SynOptions>,
}

/// One segment the engine owes the wire. The caller serialises it
/// (options layout + checksum + IP wrapping) and transmits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutSegment {
    /// SEG.SEQ.
    pub seq: Value,
    /// SEG.ACK (= RCV.NXT at the time of the send).
    pub ack: Value,
    /// The flag byte.
    pub flags: Flags,
    /// The window field value for the WIRE (C.7d1 decision 2): the raw
    /// byte count for SYN/SYN-ACK segments (capped at 65535 - RFC 7323
    /// section 2.1 keeps the handshake window unscaled) and the scaled
    /// value (`bytes >> negotiated shift`) for the other segments when
    /// window scaling is active; the raw byte count capped at 65535
    /// otherwise. The caller writes it verbatim.
    pub window: u32,
    /// The payload bytes.
    pub payload: Vec<u8>,
    /// The SACK option blocks (empty = no SACK option).
    pub sack_blocks: Vec<SackBlock>,
    /// Our SYN options (present on SYN / SYN-ACK).
    pub syn: Option<SynOptions>,
}

impl OutSegment {
    /// True when the segment carries the PSH flag.
    #[must_use]
    pub fn psh(&self) -> bool {
        self.flags.contains(Flags::PSH)
    }
}

/// The connection engine: the mutable owner that drives the pure C.4c
/// modules into one TCP connection.
#[derive(Debug)]
pub struct Engine {
    cfg: EngineConfig,
    // --- the state machine's mutable counters ---
    state: TcpState,
    snd_una: Value,
    snd_nxt: Value,
    fin_sent: Option<Value>,
    passive_open: bool,
    // --- window scaling negotiation (C.7d1 decision 2) ---
    /// The peer's advertised window-scale shift (from its handshake
    /// SYN options; `None` when the peer did not advertise).
    peer_ws: Option<u8>,
    /// Scaling active: BOTH sides advertised a shift (RFC 7323 section
    /// 2.1). Computed at the earliest handshake information and at
    /// establishment; the window fields scale on this flag only.
    ws_active: bool,
    // --- flow flags ---
    established: bool,
    blocked: bool,
    closed: bool,
    // --- peer capabilities ---
    peer_mss: u32,
    peer_sacks: bool,
    /// The effective send MSS: our configured MSS bounded by the
    /// peer's advertised one (reference `synchronize` line 245/258-259:
    /// the peer's MSS option caps `c.mss`, which bounds every send).
    /// Zero until the handshake parses the peer's options.
    send_mss: u32,
    // --- the pure halves ---
    snd: SndQueue,
    tx: TxControl,
    rcv: RcvQueue,
    timer: RetransmitTimer,
    keepalive: KeepAlive,
    // --- activity clocks (keepalive input) ---
    last_ack_activity_ns: Option<u64>,
    last_data_ns: Option<u64>,
    /// When the LAST outstanding segment went out (the tail-loss-probe
    /// base, mipstack `transmittedAt` of the last outstanding record,
    /// 3063). Stamped at every data transmission and retransmission;
    /// cleared when the flight drains (SND.UNA catches SND.NXT).
    last_sent_ns: Option<u64>,
    // --- pacing gate state (C.7e e-1b) ---
    /// Data segments sent so far: the initial-burst exemption counts
    /// them (mipstack `pacingSegments`).
    pacing_segments: u64,
    /// The token-bucket credit in bytes (refilled at the pacing rate,
    /// capped at the initial-burst debt).
    pacing_credit: f64,
    /// When the credit last refilled (the drain-point anchor).
    pacing_last_ns: Option<u64>,
    /// The last flush was truncated by the pacing budget with data
    /// still queued: the tick grid retries the drain.
    pacing_limited: bool,
    // --- deadlines ---
    delayed_ack_due_ns: Option<u64>,
    time_wait_due_ns: Option<u64>,
    linger_due_ns: Option<u64>,
    // --- output and termination ---
    outbox: Vec<OutSegment>,
    err: Option<EngineError>,
}

impl Engine {
    /// The active open (dial): SYN-SENT, the SYN goes out immediately,
    /// the measurement clock arms at the send (the reference arms
    /// `timedAt` at construction, xmit parity).
    #[must_use]
    pub fn dial(cfg: EngineConfig, now_ns: u64) -> Self {
        let mut eng = Self::new_inner(cfg, TcpState::SynSent, false);
        // SND.UNA = ISS at birth; the SYN occupies ISS, so SND.NXT is
        // one past it.
        let iss = eng.cfg.iss;
        eng.snd_una = iss;
        eng.snd_nxt = iss.add(Size::from_raw(1));
        eng.tx.start_measurement(now_ns);
        eng.emit_syn(now_ns);
        eng
    }

    /// The passive open (C.7d1 decision 1): the TUN-side SYN already
    /// arrived and was parsed by the caller; the connection is born in
    /// SYN-RECEIVED with the handshake half-consumed and the SYN-ACK
    /// owes the wire. The listener machinery (which endpoint accepts,
    /// the session registry) lives ABOVE the engine - the mipstack
    /// architecture precedent (the [`crate::state`] machine stays
    /// per-connection, ten states).
    ///
    /// `syn` is the received SYN as an [`InSegment`] (the caller parsed
    /// the header, verified nothing - the trusted-local-TUN posture -
    /// and read the options). The SYN occupies one sequence space of
    /// the peer edge (`rcv.synchronize`), the peer capabilities parse
    /// AT CONSTRUCTION (the handshake's final ACK carries no options;
    /// [`Engine::on_established`] must not re-parse), and the
    /// measurement clock arms at the SYN-ACK send (the RTT anchor).
    #[must_use]
    pub fn passive(cfg: EngineConfig, syn: &InSegment<'_>, now_ns: u64) -> Self {
        let mut eng = Self::new_inner(cfg, TcpState::SynReceived, true);
        // SND.UNA = ISS at birth; the SYN-ACK occupies ISS.
        let iss = eng.cfg.iss;
        eng.snd_una = iss;
        eng.snd_nxt = iss.add(Size::from_raw(1));
        // The SYN binds the receive edge one past its sequence.
        eng.rcv.synchronize(syn.seq);
        // The peer capabilities from the SYN options (the same parse
        // the establishment path runs for a dial; the guard there keeps
        // this construction from being overwritten by the option-less
        // final ACK).
        if let Some(opts) = syn.syn {
            eng.peer_mss = opts.mss;
            eng.peer_ws = opts.ws;
            eng.peer_sacks = opts.sack_permitted && eng.cfg.sack;
        } else {
            // No options: a conservative MSS (the establishment path's
            // documented RFC reading).
            eng.peer_mss = DEFAULT_MSS.min(eng.cfg.mss);
            eng.peer_sacks = false;
        }
        eng.send_mss = eng
            .cfg
            .mss
            .min(eng.peer_mss)
            .max(crate::tcp::MIN_SEND_MSS as u32);
        eng.tx.set_peer_sacks(eng.peer_sacks);
        eng.rcv.set_peer_sack(eng.peer_sacks);
        // The measurement clock arms at the SYN-ACK send (the dial arms
        // it at the SYN send; the reference arms `timedAt` at
        // construction, xmit parity).
        eng.tx.start_measurement(now_ns);
        eng.emit_syn_ack(now_ns);
        eng
    }

    fn new_inner(cfg: EngineConfig, state: TcpState, passive_open: bool) -> Self {
        let mut rcv = RcvQueue::new(cfg.recv_window);
        rcv.set_peer_sack(cfg.sack);
        // C.7a: the selected algorithm owns the congestion window from
        // birth (the config was validated in `EngineConfig::try_new`).
        let tx = TxControl::new(cfg.stack_window, cfg.congestion, cfg.cc_config);
        Self {
            cfg,
            state,
            snd_una: Value::from_raw(0),
            snd_nxt: Value::from_raw(0),
            fin_sent: None,
            passive_open,
            peer_ws: None,
            ws_active: false,
            established: false,
            blocked: false,
            closed: false,
            peer_mss: 0,
            peer_sacks: false,
            send_mss: 0,
            snd: SndQueue::new(),
            tx,
            rcv,
            timer: RetransmitTimer::new(),
            keepalive: KeepAlive::new(),
            last_ack_activity_ns: None,
            last_data_ns: None,
            last_sent_ns: None,
            pacing_segments: 0,
            pacing_credit: 0.0,
            pacing_last_ns: None,
            pacing_limited: false,
            delayed_ack_due_ns: None,
            time_wait_due_ns: None,
            linger_due_ns: None,
            outbox: Vec::new(),
            err: None,
        }
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> TcpState {
        self.state
    }

    /// True once the handshake completed.
    #[must_use]
    pub fn established(&self) -> bool {
        self.established
    }

    /// Why the connection stopped, once it has.
    #[must_use]
    pub fn error(&self) -> Option<EngineError> {
        self.err
    }

    /// The name of the congestion-control algorithm this connection
    /// runs (C.7a; the honest ENGINE-axis attribution - the harness
    /// reports it next to the selected workload's `cc`).
    #[must_use]
    pub fn cc_name(&self) -> &'static str {
        self.tx.cc_name()
    }

    /// Bytes the caller wrote that have not left the stack yet: the
    /// unsent remainder of the queue, `[SND.NXT, pushed end)`. The
    /// sent-but-unacknowledged bytes are NOT part of it - they wait
    /// for their acknowledgements, and a close leaves them alone
    /// (the reference releases the queue only when everything in it
    /// is acknowledged).
    #[must_use]
    pub fn queued(&self) -> u64 {
        self.unsent_bytes()
    }

    /// The unsent remainder of the send queue in bytes. The pushed
    /// end is `base + queued`; the signed distance SND.NXT -> pushed
    /// end is the remainder while SND.NXT stays behind it (the flush
    /// invariant), and reads negative once the FIN of a close has
    /// carried SND.NXT past the drained queue.
    fn unsent_bytes(&self) -> u64 {
        let queued = self.snd.queued_bytes();
        if queued == 0 {
            return 0;
        }
        let queued_end = self.snd.base().add(Size::from_raw(queued as u32));
        let dist = self.snd_nxt.size(queued_end).raw() as i32;
        if dist <= 0 { 0 } else { dist as u64 }
    }

    /// The peer's advertised MSS (from its SYN options; a conservative
    /// default before the handshake).
    #[must_use]
    pub fn peer_mss(&self) -> u32 {
        self.peer_mss
    }

    /// True when the peer negotiated SACK (SYN option, both sides
    /// configured for it).
    #[must_use]
    pub fn peer_sacks(&self) -> bool {
        self.peer_sacks
    }

    /// The segments owed to the wire, drained.
    pub fn take_outbox(&mut self) -> Vec<OutSegment> {
        std::mem::take(&mut self.outbox)
    }

    // ==================== receive path ====================

    /// One segment arrives from the wire.
    pub fn ingest(&mut self, seg: &InSegment<'_>, now_ns: u64) {
        if self.err.is_some() {
            return;
        }
        let is_syn = seg.flags.contains(Flags::SYN);
        let is_rst = seg.flags.contains(Flags::RST);
        let is_ack = seg.flags.contains(Flags::ACK);
        let is_fin = seg.flags.contains(Flags::FIN);

        // The handshake SYN options carry the peer's window-scale
        // shift (C.7d1 decision 2): record it as early as the segment
        // is seen - the simultaneous-open SYN-ACK answer and the
        // establishment both read it (the passive open parses it at
        // construction instead).
        if is_syn && let Some(opts) = seg.syn {
            self.peer_ws = opts.ws;
        }

        // The SYN-RECEIVED origin of a pending handshake answer (C.7d1):
        // the machine answers a RETRANSMITTED peer SYN (its sequence one
        // below RCV.NXT) while staying in SYN-RECEIVED; the simultaneous-
        // open answer instead arrives FROM SYN-SENT. The distinction
        // drives the RTT-anchor rule below (Karn parity).
        let was_syn_received = self.state == TcpState::SynReceived;

        // The snapshot reads the receive edge from the receive engine
        // (the single source of truth for RCV.NXT / RCV.FIN).
        let snapshot = ConnSnapshot {
            state: self.state,
            snd_una: self.snd_una,
            snd_nxt: self.snd_nxt,
            iss: self.cfg.iss,
            rcv_nxt: self.rcv.rcv_nxt(),
            rcv_wnd: self.cfg.recv_window,
            rcv_fin: self.rcv.fin(),
            fin_sent: self.fin_sent,
            passive_open: self.passive_open,
        };
        let segview = SegmentView {
            seq: seg.seq,
            ack: seg.ack,
            len: seg.payload.len() as u32,
            flags: seg.flags,
        };
        let tr = state::arrive(&snapshot, &segview);
        self.state = tr.state;
        let actions = tr.actions;

        // The SYN edge binds the receive edge to the peer's sequence.
        if actions.consume_syn {
            self.rcv.synchronize(seg.seq);
        }

        // Establishment: parse the peer capabilities, open the window.
        if actions.established {
            self.on_established(seg, now_ns);
        }

        // The send-side acknowledgement runs on EVERY ack-flagged
        // segment of a synchronized connection (the duplicate count
        // feeds fast retransmit); it reads the PRE-update SND.UNA.
        // The handshake segment itself is exempt (reference input
        // 453-478/508-524: the SYN-ACK path sets the counters directly
        // and never calls `acknowledge`, so the scoreboard does not
        // grow the window on the handshake ack).
        let synchronized = self.is_synchronized();
        if is_ack && synchronized && !actions.established {
            self.process_ack(seg, now_ns);
        }

        // apply_ack advances SND.UNA and resets the wait counters.
        if actions.apply_ack {
            self.snd_una = seg.ack;
            self.snd.release_acked(self.snd_una);
            if self.snd_una == self.snd_nxt {
                // The flight drained: no outstanding segment remains,
                // so the tail-loss-probe base clears (C.7e e-1a).
                self.last_sent_ns = None;
            }
            self.timer.on_ack();
            if self.is_synchronized() {
                self.keepalive.on_current_ack();
            }
            self.last_ack_activity_ns = Some(now_ns);
        }

        // The receive plane: delivery + the data-path ack decision.
        let mut ack_wanted = actions.send_ack || actions.send_challenge_ack;
        if !is_syn && !is_rst {
            let rx = self.rcv.ingest(&RcvSegment {
                seq: seg.seq,
                payload: seg.payload,
                fin: is_fin,
            });
            if rx.send_ack {
                ack_wanted = true;
            }
            if rx.arm_delayed_ack {
                self.delayed_ack_due_ns = Some(now_ns.saturating_add(TCP_TICK_NS));
            }
            if rx.reset {
                self.emit_reset(now_ns);
            }
            if rx.delivered_bytes > 0 || rx.delivered_fin {
                self.last_data_ns = Some(now_ns);
            }
        }

        // The owed segments.
        if actions.send_syn_ack {
            // A retransmission answer (the machine stayed in
            // SYN-RECEIVED) clears the RTT anchor: the re-sent
            // handshake segment is not a valid sample (Karn; reference
            // `timedAt` reset, input line 490 - the same rule the
            // dial-side SYN retransmit rides).
            if was_syn_received {
                self.tx.clear_measurement();
            }
            self.emit_syn_ack(now_ns);
        }
        if actions.send_rst {
            self.emit_reset(now_ns);
        }
        if ack_wanted {
            self.emit_ack(now_ns);
        }

        // TIME-WAIT arming / refresh.
        if actions.start_time_wait || actions.restart_time_wait {
            self.time_wait_due_ns = Some(now_ns.saturating_add(TCP_TIME_WAIT_NS));
        }

        // Termination signals. A reset verdict (the strict admission)
        // ends the connection as a reset; every other closed transition
        // (the final ACK of LAST-ACK, the keepalive-free clean close)
        // ends it cleanly.
        if actions.refused {
            self.err = Some(EngineError::Refused);
            self.flush_queues();
        } else if actions.closed {
            self.established = false;
            self.flush_queues();
            self.err = Some(if is_rst {
                EngineError::Reset
            } else {
                EngineError::Closed
            });
        }

        // Space may have opened: flush the queued send data.
        if self.established && !self.closed {
            self.flush(now_ns);
        }
    }

    fn on_established(&mut self, seg: &InSegment<'_>, now_ns: u64) {
        self.established = true;
        // The option parse runs ONCE per connection (C.7d1 decision 1):
        // the passive open parsed the peer's SYN at construction (the
        // handshake's final ACK carries no options), the dial path
        // parses here. The guard is `peer_mss == 0` - never set before
        // a handshake parse (the SYN-option grammar clamps MSS to
        // MIN_SEND_MSS, so a parsed value is never zero).
        if self.peer_mss == 0 {
            if let Some(syn) = seg.syn {
                self.peer_mss = syn.mss;
                self.peer_sacks = syn.sack_permitted && self.cfg.sack;
            } else {
                // No options (a peer that sent none): a conservative MSS.
                // Divergence from the reference, which keeps its MTU-derived
                // MSS when the peer sends no option (line 230/245): the RFC
                // reading wins here - an unadvertised MSS bounds the send
                // side at the well-known minimum.
                self.peer_mss = DEFAULT_MSS.min(self.cfg.mss);
                self.peer_sacks = false;
            }
        }
        // The peer's MSS bounds our sends (reference line 245/258-259),
        // never below the smallest legal segment.
        self.send_mss = self
            .cfg
            .mss
            .min(self.peer_mss)
            .max(crate::tcp::MIN_SEND_MSS as u32);
        self.tx.set_peer_sacks(self.peer_sacks);
        self.rcv.set_peer_sack(self.peer_sacks);
        // Window scaling activates when BOTH sides advertised a shift
        // (RFC 7323 section 2.1; C.7d1 decision 2). The peer_ws
        // tracking runs in `ingest` (SYN segments) / at passive
        // construction; our own advertisement is the config.
        self.ws_active = self.cfg.ws.is_some() && self.peer_ws.is_some();
        self.tx.synchronize(self.scale_peer_window(seg.window));
        // The handshake RTT sample: the SYN-ACK answers the anchor
        // armed at dial (reference input 469-471 + `clocked` 631-641).
        // A retransmitted SYN cleared the anchor (xmit parity), and
        // then there is no untimed sample to fold.
        if self.tx.measurement_armed()
            && let Some(anchor) = self.tx.timed_at_ns()
        {
            self.timer.clocked(now_ns.saturating_sub(anchor));
            self.tx.clear_measurement();
        }
        self.timer.on_ack();
        self.last_ack_activity_ns = Some(now_ns);
        self.last_data_ns = Some(now_ns);
        if self.cfg.keepalive.is_some() {
            self.keepalive.enable(now_ns);
        }
    }

    fn process_ack(&mut self, seg: &InSegment<'_>, now_ns: u64) {
        // The RTT reference and the SACK blocks borrow independently of
        // the mutable TxControl (disjoint fields).
        let rtt = self.timer.rtt();
        let input = AckInput {
            now_ns,
            ack: seg.ack,
            snd_una: self.snd_una,
            snd_nxt: self.snd_nxt,
            // The raw wire window scaled by the negotiated peer shift
            // when active (C.7d1 decision 2); the raw value otherwise.
            peer_window: self.scale_peer_window(seg.window),
            mss: self.send_mss,
            payload_len: seg.payload.len() as u32,
            fin: seg.flags.contains(Flags::FIN),
            // C.7a: nothing queued to send => the sender is
            // application-limited this interval (the controller uses it
            // for rate sampling / the BBR ProbeRTT drain decision).
            app_limited: self.snd.queued_bytes() == 0,
            sack_blocks: seg.sack_blocks,
            rtt,
        };
        let outcome = self.tx.on_ack(&input);
        if outcome.head_reset_stall {
            self.timer.note_head_retransmit();
        }
        if let Some(sample) = outcome.measurement_ns {
            self.timer.clocked(sample);
        }
        for &(start, end) in &outcome.retransmits {
            self.retransmit(start, end, now_ns);
        }
    }

    // ==================== send path ====================

    /// Queue application data and flush what fits now (non-blocking:
    /// the remainder leaves on later acknowledgements).
    pub fn write(&mut self, data: &[u8], now_ns: u64) {
        if self.err.is_some() || self.closed {
            return;
        }
        // Anchor an empty queue at the current send edge so the queued
        // bytes carry the right sequences (the reference anchors
        // sndBase at establishment).
        if self.snd.queued_bytes() == 0 {
            self.snd.set_base(self.snd_nxt);
        }
        self.snd.push(data);
        self.flush(now_ns);
    }

    fn flush(&mut self, now_ns: u64) {
        // The pacing budget for this drain point (C.7e e-1b): the
        // bytes the schedule allows now (infinite while the gate is
        // inactive - burst exemption, no sample, no rate).
        let mut budget = self.pacing_budget(now_ns);
        loop {
            if self.snd.queued_bytes() == 0 {
                self.blocked = false;
                return;
            }
            let space = self.tx.space(self.snd_una, self.snd_nxt);
            if space == 0 {
                // Nothing may go now: the peer window is closed (the
                // persist probe will fire) or congestion is full.
                self.blocked = self.tx.snd_wnd() == 0;
                return;
            }
            // The unsent remainder of the queue: [SND.NXT, base+queued).
            let queued_end = self
                .snd
                .base()
                .add(Size::from_raw(self.snd.queued_bytes() as u32));
            let unsent = self.snd_nxt.size(queued_end).raw();
            if unsent == 0 {
                self.blocked = false;
                return;
            }
            let room = space.min(self.send_mss);
            let mut avail = unsent.min(room);
            // The pacing bound (documented drain-point granularity,
            // C.7e e-1b): the schedule allows `budget` bytes at this
            // drain point; a truncated flush leaves the remainder for
            // the tick-grid retry. The cut releases WHOLE segments
            // only (mipstack groups whole quanta): a partial cut
            // below one MSS stays queued.
            if budget.is_finite() {
                let allowed = budget.floor();
                if allowed < 1.0 {
                    // Pacing-limited: the peer window is NOT closed,
                    // the schedule simply has no credit yet.
                    self.blocked = false;
                    self.pacing_limited = true;
                    return;
                }
                let capped = avail.min(allowed as u32);
                if capped < avail {
                    let whole = (capped / self.send_mss) * self.send_mss;
                    if whole == 0 {
                        self.blocked = false;
                        self.pacing_limited = true;
                        return;
                    }
                    avail = whole;
                }
            }
            let start = self.snd_nxt;
            let end = start.add(Size::from_raw(avail));
            // The range stays within the queued span: SND.NXT never
            // passes the pushed end (the loop bounds `avail` by the
            // unsent remainder), and the base never passes SND.UNA.
            let part = self
                .snd
                .slice(start, end)
                .expect("flush range within the queued span");
            // PSH on the segment that carries the last queued byte:
            // queue-tail semantics. The reference anchors the flag per
            // write call (`end` fixed at the call entry, line 1169-
            // 1171): a concurrent append during a blocked flush would
            // move the earlier call's PSH onto the later segment here.
            // PSH is advisory (documented divergence, C.4c-5).
            let psh = end == queued_end;
            let mut flags = Flags::ACK;
            if psh {
                flags |= Flags::PSH;
            }
            // The first unacknowledged segment: the stall clock counts
            // from it (reference 1174-1177).
            if self.snd_una == start {
                self.timer.on_idle_send();
            }
            // C.7a: the FIRST transmission of new data feeds the
            // controller's send hook (BBR delivery sampler / CUBIC idle
            // epoch). `flight_before` is the network flight ahead of this
            // segment; retransmissions ride `retransmit`, not here.
            let flight_before = self.tx.flight(self.snd_una, start);
            self.tx.on_data_sent(avail, flight_before, now_ns);
            self.emit(start, flags, &part, &[], None, now_ns);
            self.tx.note_sent(end, now_ns);
            // TLP base (C.7e e-1a): this segment is the newest
            // outstanding send - the probe deadline measures from it.
            self.last_sent_ns = Some(now_ns);
            // Pacing accounting (C.7e e-1b): one segment consumed the
            // schedule; the credit pays for its bytes.
            self.pacing_segments = self.pacing_segments.saturating_add(1);
            if budget.is_finite() {
                budget -= avail as f64;
                self.pacing_credit = (self.pacing_credit - avail as f64).max(0.0);
            }
            self.snd_nxt = end;
            self.blocked = false;
        }
    }

    /// The retransmit path (reference `retransmit` 883-903): clamp a
    /// range that reaches SND.NXT back to the FIN boundary and re-send
    /// the FIN itself once the data up to it has gone.
    fn retransmit(&mut self, mut seq: Value, mut end: Value, now_ns: u64) {
        let mut send_fin = false;
        if !end.less_than(self.snd_nxt) {
            // The range reaches (or passes) SND.NXT: clamp to it, and
            // if a FIN was sent, back off one byte so the data stops
            // just before the FIN and the FIN rides separately.
            end = self.snd_nxt;
            if self.fin_sent.is_some() {
                send_fin = true;
                end = end.add(Size::from_raw(u32::MAX)); // end - 1
            }
        }
        while seq.less_than(end) {
            let room = self.send_mss.min(seq.size(end).raw());
            // The scoreboard only reports holes at or above SND.UNA,
            // and the queue holds every unacknowledged byte, so the
            // range stays within the queued span.
            let part = self
                .snd
                .slice(seq, seq.add(Size::from_raw(room)))
                .expect("retransmit range within the queued span");
            // A retransmission is a plain ACK segment (reference 897);
            // it does NOT re-anchor the Karn clock.
            self.emit(seq, Flags::ACK, &part, &[], None, now_ns);
            // The retransmission moves the TLP base too (mipstack 8786:
            // a retransmit refreshes the record's transmittedAt).
            self.last_sent_ns = Some(now_ns);
            seq = seq.add(Size::from_raw(part.len() as u32));
        }
        if send_fin
            && seq == end
            && let Some(fin_seq) = self.fin_sent
        {
            self.emit(fin_seq, Flags::FIN | Flags::ACK, &[], &[], None, now_ns);
        }
    }

    // ==================== timer grid ====================

    /// One tick of the grid. The caller drives this at the `tcpTick`
    /// cadence while a wait is pending; long deadlines are
    /// deadline-checked so the clock may jump to them.
    pub fn tick(&mut self, now_ns: u64) {
        if self.err.is_some() {
            return;
        }
        // TIME-WAIT expiration (the retained tuple is dropped).
        if let Some(due) = self.time_wait_due_ns
            && now_ns >= due
        {
            self.time_wait_due_ns = None;
            self.state = TcpState::Closed;
            self.err = Some(EngineError::Closed);
            return;
        }
        // Delayed-ACK expiry first (reference tick 979-981: the
        // outstanding receive acknowledgement flushes before the
        // wait-state switch).
        if let Some(due) = self.delayed_ack_due_ns
            && now_ns >= due
        {
            self.delayed_ack_due_ns = None;
            if self.rcv.ack_pending() {
                self.emit_ack(now_ns);
            }
        }
        // The wait-state grid (reference tick 982-1030). The FIN
        // linger branch is deadline-gated: while the armed linger
        // stands, the grid does not run (the reference arms a separate
        // tcpLinger timer, 1028-1029); at the expiry the grid runs
        // once more, the timer confirms the expired linger (its
        // `lingered` flag), and the engine answers with the wire reset
        // (reference `reset` 1034-1036).
        if self.linger_due_ns.is_none_or(|due| now_ns >= due)
            && let Some(wait) = self.wait_state()
        {
            let established = self.is_synchronized();
            // Tail-loss-probe evaluation (RFC 8985; C.7e e-1a) runs
            // BEFORE the RTO grid: a probe may fire only on a tick
            // where the RTO is not yet due (the mipstack
            // `selectRetransmission` precedence - the probe deadline
            // must strictly beat the RTO deadline). The RTO clock
            // keeps advancing regardless: a probe does not reset it.
            if wait == WaitState::InFlight && established {
                self.tlp_tick(now_ns);
            }
            match self.timer.on_tick(wait, established) {
                TickOutcome::Nothing => {}
                TickOutcome::RetransmitData => {
                    let retransmits = self.tx.on_timeout_loss(
                        self.snd_una,
                        self.snd_nxt,
                        self.send_mss.max(1),
                        now_ns,
                    );
                    for &(start, end) in &retransmits {
                        self.retransmit(start, end, now_ns);
                    }
                }
                TickOutcome::RetransmitSyn => {
                    self.tx.clear_measurement();
                    self.emit_syn(now_ns);
                }
                TickOutcome::GiveUp => {
                    self.state = TcpState::Closed;
                    self.err = Some(EngineError::Timeout);
                    self.flush_queues();
                }
                TickOutcome::WindowProbe => {
                    // A zero-window probe: a pure ACK at SND.UNA - 1
                    // (reference 1019-1021).
                    let probe_seq = self.snd_una.add(Size::from_raw(u32::MAX));
                    self.emit(probe_seq, Flags::ACK, &[], &[], None, now_ns);
                }
                TickOutcome::ArmLinger => {
                    self.linger_due_ns = Some(now_ns.saturating_add(TCP_LINGER_NS));
                }
                TickOutcome::LingerExpired => {
                    // The armed linger expired (the deadline gate let
                    // the grid run once more): the half-open peer gets
                    // the wire reset (reference `reset` 1034-1036).
                    self.emit_reset(now_ns);
                    self.state = TcpState::Closed;
                    self.err = Some(EngineError::Reset);
                }
            }
        }
        // Keepalive (synchronized, not closing).
        if self.cfg.keepalive.is_some() && self.is_synchronized() && !self.closed {
            self.check_keepalive(now_ns);
        }
        // Pacing drain retry (C.7e e-1b): a budget-truncated flush
        // leaves the remainder queued; the tick grid re-attempts the
        // drain as credit accrues (the drain-point granularity is the
        // documented divergence from mipstack's deadline schedule).
        if self.pacing_limited
            && self.is_synchronized()
            && !self.closed
            && self.snd.queued_bytes() > 0
        {
            self.flush(now_ns);
        }
    }

    // ==================== pacing gate (C.7e e-1b) ====================

    /// The pacing budget for one drain point: the token-bucket credit
    /// in bytes after the elapsed-time refill (C.7e e-1b). Infinite
    /// while the gate is inactive (burst exemption, no RTT sample, or
    /// no computable rate).
    fn pacing_budget(&mut self, now_ns: u64) -> f64 {
        self.pacing_limited = false;
        if !self.pacing_gate_active() {
            // The exemption phase carries no accounting (mipstack: the
            // first burst segments ride free; the schedule starts zero
            // at the first paced send).
            self.pacing_last_ns = None;
            return f64::INFINITY;
        }
        let rate = self.pacing_rate_bps();
        if !rate.is_finite() || rate <= 0.0 {
            self.pacing_last_ns = None;
            return f64::INFINITY;
        }
        if let Some(last_ns) = self.pacing_last_ns {
            let elapsed_ns = now_ns.saturating_sub(last_ns) as f64;
            self.pacing_credit += rate * elapsed_ns / 1_000_000_000.0;
        }
        // The debt cap (mipstack `maximumDebt` scales with the initial
        // burst): idle time never buys more than the burst worth.
        let cap = PACING_INITIAL_BURST_SEGMENTS as f64 * f64::from(self.send_mss.max(1));
        self.pacing_credit = self.pacing_credit.min(cap);
        self.pacing_last_ns = Some(now_ns);
        self.pacing_credit
    }

    /// Whether the pacing gate binds this connection: established,
    /// past the initial burst, with an RTT sample (the rate formula
    /// needs it).
    fn pacing_gate_active(&self) -> bool {
        self.established
            && self.pacing_segments >= PACING_INITIAL_BURST_SEGMENTS
            && self.timer.rtt().has_sample()
    }

    /// The pacing rate in bytes/second (mipstack grammar, C.7e e-1b):
    /// the controller's own rate when it owns one (`pacing_rate()` > 0,
    /// the BBR family), else the Linux window formula
    /// `max(cwnd, flight) × ratio / srtt` (ratio 2.0 in early slow
    /// start, 1.2 otherwise - `windowPacingRate` parity). The profile
    /// ceiling caps every controller (`limitPacingRate`).
    fn pacing_rate_bps(&self) -> f64 {
        let own = self.tx.pacing_rate();
        let model = if own.is_finite() && own > 0.0 {
            own
        } else {
            let srtt_ns = self.timer.rtt().srtt_ns();
            if srtt_ns == 0 {
                return 0.0;
            }
            let window = self.tx.cwnd();
            let flight = self.tx.flight(self.snd_una, self.snd_nxt);
            let rate_window = window.max(flight);
            let ratio = if window < self.tx.ssthresh() / 2 {
                2.0
            } else {
                1.2
            };
            f64::from(rate_window) * ratio / (srtt_ns as f64 / 1_000_000_000.0)
        };
        match self.cfg.max_pacing_rate {
            Some(cap) if cap.is_finite() && cap > 0.0 => model.min(cap),
            _ => model,
        }
    }

    // ==================== tail-loss probe (C.7e e-1a) ====================

    /// One tail-loss-probe evaluation step on the tick grid (RFC 8985;
    /// mipstack `selectRetransmission` 3060-3069 + emission 8838-8870 +
    /// resolution 7880-8062, the resolution grammar delegated to
    /// [`TxControl`]). Two phases: ARM (every condition and the
    /// beats-the-RTO precedence live in
    /// [`TxControl::plan_tail_loss_probe`]) and FIRE (once per arm, when
    /// `last send + delay` has passed).
    fn tlp_tick(&mut self, now_ns: u64) {
        if !self.tx.tlp_active() {
            self.arm_tail_loss_probe(now_ns);
        }
        if self.tx.tlp_active() && !self.tx.tlp_fired() {
            self.fire_tail_loss_probe(now_ns);
        }
    }

    /// The arm consideration: the control decides (peer SACK, nonzero
    /// window, empty scoreboard, RTT sample, not recovering, not already
    /// armed, deadline strictly before the RTO deadline); the engine
    /// supplies the probe base and the outstanding accounting.
    fn arm_tail_loss_probe(&mut self, now_ns: u64) {
        // A probe base exists only while data is outstanding.
        let Some(last_sent_ns) = self.last_sent_ns else {
            return;
        };
        let Some((_data_end, outstanding)) = self.unacked_data() else {
            // No unacknowledged data: a FIN-only flight gets no probe
            // (documented divergence - the mipstack tail record carries
            // zero `dataSize` there).
            return;
        };
        // The RTO deadline on the tick grid: the tick at which the
        // in-flight timer fires (the mirror is side-effect free).
        let ticks_until_rto = self.timer.ticks_until_retransmit(true);
        let rto_deadline_ns =
            now_ns.saturating_add(u64::from(ticks_until_rto).saturating_mul(TCP_TICK_NS));
        let rtt = self.timer.rtt();
        let input = TlpInput {
            last_sent_ns,
            rto_deadline_ns,
            snd_nxt: self.snd_nxt,
            outstanding: self.outstanding_segments(outstanding),
            peer_window: self.tx.snd_wnd(),
            rtt,
        };
        // The plan arms the control's probe state when it wins; the
        // fire phase recomputes the deadline from the newest base
        // (documented divergence from a fixed armed timer).
        let _plan = self.tx.plan_tail_loss_probe(&input);
    }

    /// The fire phase: retransmit the tail segment once, when the
    /// deadline computed from the NEWEST base passed. The control notes
    /// the emission (target = the current SND.NXT, volume = the probe
    /// size), so the resolving ACK carries the loss evidence to the
    /// controller (`on_tail_loss_probe_recovered`).
    fn fire_tail_loss_probe(&mut self, now_ns: u64) {
        // The base may have moved (a newer send or retransmission
        // restamped it): the deadline follows the newest outstanding
        // segment (the probe base is the last outstanding
        // `transmittedAt`, mipstack 3063).
        let Some(base_ns) = self.last_sent_ns else {
            return;
        };
        let Some((data_end, outstanding)) = self.unacked_data() else {
            return;
        };
        if self.tx.snd_wnd() == 0 {
            // The peer window closed: the persist probe / RTO own the
            // flight now, not the tail probe.
            return;
        }
        let rtt = self.timer.rtt();
        let single = self.outstanding_segments(outstanding) <= 1;
        let delay = tail_loss_probe_delay(rtt.srtt_ns(), rtt.rto_ns(), single);
        if now_ns < base_ns.saturating_add(delay) {
            return;
        }
        // The tail segment: the last `room` unacknowledged DATA bytes
        // ending at the unacked-data edge (a sent FIN rides past the
        // queued end and is never part of the data probe - mipstack
        // 8839: the probe retransmits the tail record's data).
        let room = self.send_mss.min(outstanding);
        let start = data_end.add(Size::from_raw(room.wrapping_neg()));
        self.tx.note_tail_probe_fired(self.snd_nxt, room);
        self.retransmit(start, data_end, now_ns);
    }

    /// The unacknowledged DATA span: its end (the earlier of the queued
    /// end and SND.NXT - a sent FIN sits past the queued end) and its
    /// byte count from SND.UNA. `None` when no data is outstanding.
    fn unacked_data(&self) -> Option<(Value, u32)> {
        let queued = self.snd.queued_bytes();
        if queued == 0 {
            return None;
        }
        let queued_end = self.snd.base().add(Size::from_raw(queued as u32));
        let end = if queued_end.less_than(self.snd_nxt) {
            queued_end
        } else {
            self.snd_nxt
        };
        // The signed-distance idiom (the `unsent_bytes` precedent):
        // the wrapped raw word reads negative once SND.UNA passes the
        // edge, and no such span is outstanding data.
        let dist = self.snd_una.size(end).raw() as i32;
        if dist <= 0 {
            return None;
        }
        Some((end, dist as u32))
    }

    /// The approximate outstanding-segment count for the single-segment
    /// allowance (mipstack counts outstanding RECORDS; the engine
    /// derives the count from bytes - documented divergence, module
    /// docs).
    fn outstanding_segments(&self, bytes: u32) -> usize {
        if bytes == 0 || self.send_mss == 0 {
            return 0;
        }
        usize::try_from(bytes.div_ceil(self.send_mss)).unwrap_or(usize::MAX)
    }

    fn wait_state(&self) -> Option<WaitState> {
        if self.snd_una != self.snd_nxt {
            Some(WaitState::InFlight)
        } else if self.blocked {
            Some(WaitState::Blocked)
        } else if self.closed
            && self.fin_sent.is_some()
            // TIME-WAIT owns its own deadline: the FIN linger is the
            // half-open backstop (reference tick closed branch
            // 1023-1029), not a timer over a retained tuple.
            && self.time_wait_due_ns.is_none()
        {
            Some(WaitState::Closed)
        } else {
            None
        }
    }

    fn check_keepalive(&mut self, now_ns: u64) {
        let cfg = self.cfg.keepalive.expect("checked");
        let activity = self
            .last_ack_activity_ns
            .unwrap_or(0)
            .max(self.last_data_ns.unwrap_or(0));
        match self.keepalive.check(activity, now_ns, &cfg) {
            KeepAliveAction::Nothing => {}
            KeepAliveAction::Probe => {
                // The eligibility gate: nothing outstanding, the send
                // queue drained (mipstack keepAliveEligible 2650-2659).
                if self.tx.flight(self.snd_una, self.snd_nxt) == 0 && self.snd.queued_bytes() == 0 {
                    let probe_seq = self.snd_nxt.add(Size::from_raw(u32::MAX));
                    self.emit(probe_seq, Flags::ACK, &[], &[], None, now_ns);
                    self.keepalive.on_probe_sent(now_ns);
                }
            }
            KeepAliveAction::Fail => {
                self.state = TcpState::Closed;
                self.err = Some(EngineError::Timeout);
                self.flush_queues();
            }
        }
    }

    // ==================== app API ====================

    /// Drain up to `max_bytes` of received data. The `taken` rule of
    /// the drain may owe an acknowledgement, which the engine emits.
    pub fn read(&mut self, max_bytes: usize, now_ns: u64) -> Option<Vec<u8>> {
        let drain: Drain = self.rcv.take(max_bytes)?;
        if drain.ack_wanted {
            self.emit_ack(now_ns);
        }
        Some(drain.bytes)
    }

    /// Close the local side: a clean FIN when nothing waits unread or
    /// unsent, an abortive reset otherwise (reference Close
    /// 1218-1241: `unread || writing` answers with the reset - the
    /// system has to know). The state follows the close ORDER
    /// (mipstack line 8668-8670 parity): closing first reaches
    /// FIN-WAIT-1, closing after the peer's FIN reaches LAST-ACK, and
    /// a close while the machine already closes leaves the state to
    /// the pending acknowledgement.
    ///
    /// A close before the handshake completed aborts without a FIN:
    /// the dial-only machine has no transition for an acknowledged
    /// FIN of a connection that never synchronized, so the wire
    /// answer is the reset (documented divergence from the reference,
    /// which sends the FIN regardless, line 1236).
    pub fn close(&mut self, now_ns: u64) {
        if self.closed || self.err.is_some() {
            return;
        }
        self.closed = true;
        let unread = self.rcv.delivery_len() > 0;
        // The unsent remainder of the queue (the reference `writing`
        // analogue): in-flight-but-unacknowledged bytes are NOT an
        // abort trigger - they finish on their own acknowledgements.
        let unsent = self.unsent_bytes() > 0;
        // Drop any undelivered receive data (the reference releases it).
        self.rcv.set_closed(true);
        if unread || unsent {
            // Something was not read or not sent: the system must know.
            self.emit_reset(now_ns);
            self.flush_queues();
            self.state = TcpState::Closed;
            self.err = Some(EngineError::Reset);
            return;
        }
        if !self.established {
            // Not synchronized: nothing to FIN cleanly - abort.
            self.emit_reset(now_ns);
            self.state = TcpState::Closed;
            self.err = Some(EngineError::Closed);
            return;
        }
        // Send the FIN at SND.NXT; it occupies one sequence number.
        let fin_seq = self.snd_nxt;
        self.emit(fin_seq, Flags::FIN | Flags::ACK, &[], &[], None, now_ns);
        self.fin_sent = Some(fin_seq);
        self.snd_nxt = fin_seq.add(Size::from_raw(1));
        // The two open states are the only ones reachable here: every
        // close-related state carries a sent FIN, and a sent FIN
        // implies an earlier close(), which the guard above rejected.
        // Closing first reaches FIN-WAIT-1; closing after the peer's
        // FIN reaches LAST-ACK (mipstack line 8668-8670 parity).
        self.state = if self.state == TcpState::Established {
            TcpState::FinWait1
        } else {
            TcpState::LastAck
        };
        // The tick grid retransmits the FIN until it is acknowledged
        // (the InFlight branch covers the sequence span).
    }

    // ==================== PMTUD (C.7d2) ====================

    /// Shrink the send MSS so the segments fit a path that takes
    /// `mtu` bytes (reference `shrink` 926-947, clean-room): the ICMP
    /// "fragmentation needed" quoted the segment at `seq`, which did
    /// not fit. The new send MSS is `mtu - ip_size - 20` floored at
    /// [`crate::tcp::MIN_SEND_MSS`] (the reference formula; timestamps
    /// are OFF in this machine - no stamp subtraction, documented).
    ///
    /// Belief rule (reference comment 928): only what is said about a
    /// segment that was SENT and is NOT acknowledged is believed - the
    /// quoted sequence must sit inside the unacknowledged span, the
    /// machine must be established and error-free, and the new MSS
    /// must actually shrink.
    ///
    /// On acceptance: the whole flight is marked lost (the path could
    /// not carry it - NOT a congestion event, the controller keeps its
    /// window), the pending measurement clears (Karn), the first
    /// retransmit window `[SND.UNA, SND.UNA + min(mss, flight))` goes
    /// out at once with the new MSS; the rest of the flight retransmits
    /// through the existing recovery machinery (SACK holes / duplicate
    /// acks / timeout) at the new size.
    pub fn shrink(&mut self, seq: Value, mtu: u32, ip_size: u32, now_ns: u64) {
        if self.err.is_some() || !self.established {
            return;
        }
        let flight = self.snd_una.size(self.snd_nxt).raw();
        // The quoted sequence must sit inside [SND.UNA, SND.NXT):
        // the wrapping span comparison is the reference's
        // `seq-c.sndUna >= c.sndNxt-c.sndUna` guard (line 937) - the
        // distance from SND.UNA to the quoted sequence. An empty
        // flight makes the comparison true for every sequence (the
        // distance is zero), so no separate empty-arm exists.
        let quoted = self.snd_una.size(seq).raw();
        if quoted >= flight {
            return;
        }
        // The reference formula (line 932-936): mtu less the IP header
        // less the TCP header, floored at the smallest believable MSS.
        // TS is OFF in this machine: no `tcpStamps` subtraction (the
        // reference subtracts it only when stamps negotiated - line
        // 933-935; documented divergence).
        let header_room = mtu.saturating_sub(ip_size).saturating_sub(20);
        let mss = header_room.max(crate::tcp::MIN_SEND_MSS as u32);
        if mss >= self.send_mss {
            return;
        }
        self.send_mss = mss;
        // The first retransmit window at the new MSS (reference line
        // 944-946): the resend cursor restarts at its end, the
        // head-of-line clock arms, the measurement clears.
        let resent = self.snd_una.add(Size::from_raw(mss.min(flight)));
        self.tx.mark_flight_lost(self.snd_nxt, resent, now_ns);
        self.retransmit(self.snd_una, resent, now_ns);
    }

    /// End the wait for the handshake answer at `seq` (reference
    /// `unreachable` 949-956, clean-room): an ICMP error declared the
    /// opening undeliverable. Only while the machine is opening (not
    /// established) and the quoted sequence IS the unacknowledged head
    /// (the opening segment itself) does the abort fire.
    ///
    /// The abort (reference 1041-1064): the error stands
    /// ([`EngineError::Unreachable`]), the queues drop, and NO frame
    /// goes out - the reference abort emits no reset (the system side
    /// learns through the connection error, not the wire). No clock
    /// parameter: the abort touches no deadline (the tick grid goes
    /// inert on the error; a dead parameter would be dead code, AGENTS
    /// section 3 - the d1 `sweep()` precedent).
    pub fn unreachable(&mut self, seq: Value) {
        // The reference guard (line 953): `c.err == nil &&
        // c.opened != nil && seq == c.sndUna` - `opened` stands for
        // the handshake still running (cleared at establishment, line
        // 474), i.e. `!established` here.
        if self.err.is_some() || self.established || seq != self.snd_una {
            return;
        }
        self.err = Some(EngineError::Unreachable);
        self.state = TcpState::Closed;
        // The terminal-state shape of the GiveUp/LingerExpired paths
        // (lines 939-943/953-960): the queues drop; the receive shelf
        // dies with the reclaimed session.
        self.flush_queues();
    }

    // ==================== emit helpers ====================

    /// Build one outgoing segment: the ack number is RCV.NXT and the
    /// window the advertised one; every send records the receive-side
    /// ack/advertised state (reference `header` 349-350).
    fn emit(
        &mut self,
        seq: Value,
        flags: Flags,
        payload: &[u8],
        sack_blocks: &[SackBlock],
        syn: Option<SynOptions>,
        _now_ns: u64,
    ) {
        self.rcv.note_sent();
        let mut window = self.rcv.advertised_window();
        if flags.contains(Flags::SYN) {
            // The SYN advertises the full initial window.
            window = self.cfg.recv_window;
        }
        // The wire value (C.7d1 decision 2): the handshake segments
        // keep the window UNSCALED (RFC 7323 section 2.1 - the shift
        // is not in effect until the handshake completes), capped at
        // the 16-bit field; the other segments carry the scaled value
        // when scaling is active, the raw capped value otherwise.
        let wire_window = if flags.contains(Flags::SYN) || !self.ws_active {
            window.min(u32::from(u16::MAX))
        } else {
            (window >> self.cfg.ws.unwrap_or(0)).min(u32::from(u16::MAX))
        };
        self.outbox.push(OutSegment {
            seq,
            ack: self.rcv.rcv_nxt(),
            flags,
            window: wire_window,
            payload: payload.to_vec(),
            sack_blocks: sack_blocks.to_vec(),
            syn,
        });
    }

    fn syn_options(&self, advertise_ws: bool) -> SynOptions {
        SynOptions {
            mss: self.cfg.mss,
            sack_permitted: self.cfg.sack,
            // C.7d1 decision 2: the shift rides the handshake options
            // when configured AND the caller allows advertising it
            // (the SYN-ACK answer echoes only a peer-advertised shift -
            // RFC 7323 section 2.1 activation is symmetric).
            ws: if advertise_ws { self.cfg.ws } else { None },
            ..Default::default()
        }
    }

    fn emit_syn(&mut self, now_ns: u64) {
        // Our SYN advertises the configured shift unconditionally: the
        // peer's support is still unknown (Xray `DialTCP` parity - the
        // shift rides our SYN; activation needs the peer's too).
        let opts = self.syn_options(true);
        self.emit(self.snd_una, Flags::SYN, &[], &[], Some(opts), now_ns);
    }

    fn emit_syn_ack(&mut self, now_ns: u64) {
        // The SYN-ACK echoes the window scale only when the peer's SYN
        // advertised it (Xray `synchronize` parity: the shift is set
        // from the peer options before the answer goes out).
        let advertise_ws = self.peer_ws.is_some();
        let opts = self.syn_options(advertise_ws);
        self.emit(
            self.snd_una,
            Flags::SYN | Flags::ACK,
            &[],
            &[],
            Some(opts),
            now_ns,
        );
    }

    /// The peer's raw wire window scaled by the negotiated shift when
    /// active (C.7d1 decision 2; RFC 7323 section 2.1). The inactive
    /// path passes the value through unchanged (the pre-C.7d1
    /// behaviour, byte-for-byte). The active path clamps an
    /// adversarial value to the 16-bit wire field before shifting -
    /// D-35: malformed input never panics - and the shift stays
    /// within `u32` (65535 << 14 < 2^31; both advertisement paths
    /// clamp the shift to [`crate::tcp::MAX_WND_SCALE`]).
    fn scale_peer_window(&self, raw: u32) -> u32 {
        if self.ws_active {
            raw.min(u32::from(u16::MAX)) << self.peer_ws.unwrap_or(0)
        } else {
            raw
        }
    }

    fn emit_ack(&mut self, now_ns: u64) {
        // The SACK blocks (if the peer understands SACK and the shelf
        // is non-empty) ride the acknowledgement.
        let mut blocks = [const {
            SackBlock {
                start: Value::from_raw(0),
                end: Value::from_raw(0),
            }
        }; MAX_SACK_BLOCKS];
        let n = self.rcv.ack_blocks(&mut blocks);
        if n > 0 {
            self.emit(self.snd_nxt, Flags::ACK, &[], &blocks[..n], None, now_ns);
        } else {
            self.emit(self.snd_nxt, Flags::ACK, &[], &[], None, now_ns);
        }
    }

    fn emit_reset(&mut self, now_ns: u64) {
        self.emit(
            self.snd_nxt,
            Flags::RST | Flags::ACK,
            &[],
            &[],
            None,
            now_ns,
        );
    }

    fn flush_queues(&mut self) {
        // A terminal connection drops its queues (the reference abort).
        self.snd = SndQueue::new();
    }

    // ==================== predicates ====================

    fn is_synchronized(&self) -> bool {
        matches!(
            self.state,
            TcpState::Established
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::CloseWait
                | TcpState::Closing
                | TcpState::LastAck
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timer::TCP_PROBE_TICKS;

    // ==================== scripted peer fixtures ====================

    const ISS: u32 = 1000;
    /// The peer's SYN sequence number.
    const PEER_SEQ: u32 = 5000;
    /// The peer's SND.NXT after its SYN: pure peer ACKs carry it, and
    /// the peer's first data byte sits at PEER_SEQ + 1.
    const PEER_NXT: u32 = 5001;

    fn v(x: u32) -> Value {
        Value::from_raw(x)
    }

    fn config(mss: u32, sack: bool, ka: Option<KeepAliveConfig>) -> EngineConfig {
        EngineConfig::try_new(mss, 4096, 65_535, v(ISS), sack, ka).expect("valid config")
    }

    fn syn_opts(mss: u32, sack: bool) -> SynOptions {
        SynOptions {
            mss,
            sack_permitted: sack,
            ..Default::default()
        }
    }

    /// A pure peer ACK at the peer's send edge (no payload): the
    /// sequence stays at PEER_NXT, so the receive engine does not
    /// answer it (reference receive 764-769 answers only segments
    /// behind RCV.NXT).
    fn peer_ack(ack: u32, window: u32) -> InSegment<'static> {
        InSegment {
            seq: v(PEER_NXT),
            ack: v(ack),
            flags: Flags::ACK,
            window,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        }
    }

    /// The active handshake against the scripted peer: dial at t=0,
    /// the SYN-ACK arrives at t=0, the third ACK drains. The peer
    /// advertises MSS 1460 and the 4096-byte window.
    fn connected(mss: u32, sack: bool, ka: Option<KeepAliveConfig>) -> Engine {
        let mut eng = Engine::dial(config(mss, sack, ka), 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, sack)),
        };
        eng.ingest(&syn_ack, 0);
        eng.take_outbox();
        eng
    }

    // ==================== configuration ====================

    #[test]
    fn config_rejects_zero_fields() {
        // Fail-closed construction (D-35): every size field positive.
        assert!(EngineConfig::try_new(0, 4096, 65_535, v(ISS), false, None).is_err());
        assert!(EngineConfig::try_new(1460, 0, 65_535, v(ISS), false, None).is_err());
        assert!(EngineConfig::try_new(1460, 4096, 0, v(ISS), false, None).is_err());
        assert!(
            EngineConfig::try_new(1460, 4096, 65_535, v(ISS), false, None).is_ok(),
            "the valid configuration constructs"
        );
    }

    #[test]
    fn config_rejects_mss_outside_the_controller_domain() {
        // C.7a fail-closed: the congestion config validates the MSS
        // domain - one MSS past the RFC 7323 wire limit cannot feed a
        // controller, and neither can an initial window that cannot
        // fit the limit (D-35).
        let err = EngineConfig::try_new(
            crate::congestion::MAX_WINDOW + 1,
            4096,
            65_535,
            v(ISS),
            false,
            None,
        )
        .expect_err("MSS past the wire limit");
        assert!(matches!(err, RipsError::CongestionConfigInvalid { .. }));
        let err = EngineConfig::try_new(
            crate::congestion::MAX_WINDOW, // 10 * mss cannot fit the limit
            4096,
            65_535,
            v(ISS),
            false,
            None,
        )
        .expect_err("initial window past the wire limit");
        assert!(matches!(err, RipsError::CongestionConfigInvalid { .. }));
    }

    #[test]
    fn with_congestion_selects_and_reports_every_algorithm() {
        // C.7a: the default is Cubic (the owner-approved set,
        // PARITY §8), and every approved algorithm builds through the
        // engine and reports its own name (the honest ENGINE-axis
        // attribution).
        let eng = Engine::dial(config(1460, false, None), 0);
        assert_eq!(eng.cc_name(), "cubic");
        for (algorithm, name) in [
            (CongestionAlgorithm::Cubic, "cubic"),
            (CongestionAlgorithm::Bbr, "bbr"),
            (CongestionAlgorithm::Bbr3, "bbr3"),
        ] {
            let eng = Engine::dial(config(1460, false, None).with_congestion(algorithm), 0);
            assert_eq!(eng.cc_name(), name);
        }
    }

    // ==================== handshake ====================

    #[test]
    fn dial_emits_syn_at_iss() {
        let mut eng = Engine::dial(config(1460, false, None), 0);
        assert_eq!(eng.state(), TcpState::SynSent);
        assert!(!eng.established());
        assert_eq!(eng.error(), None);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        let syn = &out[0];
        assert_eq!(syn.seq, v(ISS));
        assert_eq!(syn.flags, Flags::SYN);
        assert!(syn.payload.is_empty());
        let opts = syn.syn.as_ref().expect("SYN carries the options");
        assert_eq!(opts.mss, 1460);
        assert!(!opts.sack_permitted);
    }

    #[test]
    fn handshake_completes_on_syn_ack() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, false)),
        };
        eng.ingest(&syn_ack, 0);
        assert_eq!(eng.state(), TcpState::Established);
        assert!(eng.established());
        assert_eq!(eng.peer_mss(), 1460);
        // The third ACK: our SND.NXT (the SYN consumed ISS), the
        // peer's SYN plus one.
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].ack, v(PEER_SEQ + 1));
        assert_eq!(out[0].flags, Flags::ACK);
        // The send queue opened at ten segments of the negotiated
        // MSS: a 250-byte write leaves three segments (100/100/50).
        eng.write(&[b'A'; 250], 1_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].payload.len(), 100);
        assert_eq!(out[1].payload.len(), 100);
        assert_eq!(out[2].payload.len(), 50);
    }

    #[test]
    fn blind_ack_in_syn_sent_draws_reset() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        // SEG.ACK <= ISS: a blind ack - the connection is told.
        let bad = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS),
            flags: Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&bad, 1);
        assert_eq!(eng.state(), TcpState::SynSent);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::RST | Flags::ACK);
    }

    #[test]
    fn reset_with_good_ack_refuses() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        let rst = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::RST | Flags::ACK,
            window: 0,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&rst, 1);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Refused));
        // Nothing further is owed, and late segments are ignored.
        assert!(eng.take_outbox().is_empty());
        eng.ingest(&rst, 2);
        assert!(eng.take_outbox().is_empty());
        eng.tick(3);
        assert!(eng.take_outbox().is_empty());
    }

    #[test]
    fn bare_syn_answers_syn_ack_simultaneous_open() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        // A bare SYN (no ack) in SYN-SENT: the simultaneous open.
        let syn = InSegment {
            seq: v(PEER_SEQ),
            ack: v(0),
            flags: Flags::SYN,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, false)),
        };
        eng.ingest(&syn, 1_000_000);
        assert_eq!(eng.state(), TcpState::SynReceived);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::SYN | Flags::ACK);
        assert_eq!(out[0].seq, v(ISS));
        assert_eq!(out[0].ack, v(PEER_SEQ + 1));
        // The peer's final ACK completes the handshake.
        let ack = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&ack, 2_000_000);
        assert_eq!(eng.state(), TcpState::Established);
        assert!(eng.established());
        // No options on the final ACK: the conservative default MSS
        // bounds the send side (documented divergence).
        assert_eq!(eng.peer_mss(), crate::tcp::DEFAULT_MSS.min(100));
    }

    // ==================== send path ====================

    #[test]
    fn write_flushes_segments_with_psh_on_last() {
        let mut eng = connected(100, false, None);
        eng.write(&[b'A'; 250], 2_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 3);
        // Sequences contiguous from SND.NXT, sizes bounded by the MSS.
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[1].seq, v(ISS + 101));
        assert_eq!(out[2].seq, v(ISS + 201));
        assert_eq!(out[0].payload.len(), 100);
        assert_eq!(out[1].payload.len(), 100);
        assert_eq!(out[2].payload.len(), 50);
        // PSH rides the segment carrying the last queued byte only.
        assert!(!out[0].psh());
        assert!(!out[1].psh());
        assert!(out[2].psh());
        for seg in &out {
            assert!(seg.flags.contains(Flags::ACK));
            assert_eq!(seg.window, 4096); // the advertised window (nothing received)
        }
        assert_eq!(eng.queued(), 0);
    }

    #[test]
    fn write_respects_peer_window_and_flushes_on_ack() {
        // A peer that advertises only 150 bytes.
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 150,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, false)),
        };
        eng.ingest(&syn_ack, 0);
        eng.take_outbox();
        eng.write(&[b'B'; 250], 2_000_000);
        let out = eng.take_outbox();
        // space = min(150, cwnd 1000): 100 + 50 leave, 100 stay queued.
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].payload.len(), 100);
        assert_eq!(out[1].payload.len(), 50);
        assert_eq!(eng.queued(), 100);
        // The peer acknowledges everything sent: the remainder leaves.
        eng.ingest(&peer_ack(ISS + 151, 150), 3_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, v(ISS + 151));
        assert_eq!(out[0].payload.len(), 100);
        assert!(out[0].psh());
        assert_eq!(eng.queued(), 0);
    }

    #[test]
    fn delivery_wires_every_approved_algorithm_end_to_end() {
        // C.7a: the selected controller drives the real pipeline -
        // flush feeds on_send, cumulative ACKs feed on_ack with the
        // app-limited signal, and the delivery contract is identical
        // for every approved algorithm (the dynamics differ, the
        // delivery does not).
        for algorithm in [
            CongestionAlgorithm::Cubic,
            CongestionAlgorithm::Bbr,
            CongestionAlgorithm::Bbr3,
        ] {
            let mut eng = Engine::dial(config(100, false, None).with_congestion(algorithm), 0);
            eng.take_outbox();
            let syn_ack = InSegment {
                seq: v(PEER_SEQ),
                ack: v(ISS + 1),
                flags: Flags::SYN | Flags::ACK,
                window: 4096,
                payload: &[],
                sack_blocks: &[],
                syn: Some(syn_opts(1460, false)),
            };
            eng.ingest(&syn_ack, 1_000_000);
            eng.take_outbox();
            eng.write(&[b'C'; 250], 2_000_000);
            let out = eng.take_outbox();
            // The initial window (ten segments) and the 4096-byte peer
            // window admit all three segments at once.
            assert_eq!(out.len(), 3, "{algorithm}");
            assert_eq!(eng.queued(), 0, "{algorithm}");
            // Everything acknowledged: the queue stays drained and the
            // connection stays clean.
            eng.ingest(&peer_ack(ISS + 251, 4096), 3_000_000);
            assert_eq!(eng.queued(), 0, "{algorithm}");
            assert_eq!(eng.error(), None, "{algorithm}");
        }
    }

    // ==================== receive path ====================

    #[test]
    fn in_order_data_delivers_and_acks_on_delayed_timer() {
        let mut eng = connected(100, false, None);
        let data = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::PSH | Flags::ACK,
            window: 4096,
            payload: b"hello",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&data, 2_000_000);
        // A small in-order delivery owes a DELAYED acknowledgement.
        assert!(eng.take_outbox().is_empty());
        // The tick grid expiry flushes it at RCV.NXT.
        eng.tick(2_000_000 + TCP_TICK_NS);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].ack, v(PEER_NXT + 5));
        // The data reads out; the acknowledgement is already sent.
        assert_eq!(eng.read(64, 2_500_000), Some(b"hello".to_vec()));
        assert!(eng.take_outbox().is_empty());
    }

    #[test]
    fn out_of_order_holds_then_merges_in_order() {
        let mut eng = connected(100, false, None);
        // The second piece first: held, answered at RCV.NXT.
        let second = InSegment {
            seq: v(PEER_NXT + 5),
            ack: v(ISS + 1),
            flags: Flags::ACK,
            window: 4096,
            payload: b"world",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&second, 2_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].ack, v(PEER_NXT)); // the duplicate at RCV.NXT
        // The first piece arrives: delivery merges the held tail.
        let first = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::ACK,
            window: 4096,
            payload: b"hello",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&first, 2_500_000);
        // The merge owes an acknowledgement (the shelf was non-empty).
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ack, v(PEER_NXT + 10));
        // Both pieces read out in order.
        assert_eq!(eng.read(64, 3_000_000), Some(b"helloworld".to_vec()));
    }

    #[test]
    fn read_on_empty_returns_none() {
        let mut eng = connected(100, false, None);
        assert_eq!(eng.read(64, 0), None);
    }

    // ==================== retransmission ====================

    #[test]
    fn timeout_retransmits_head_segment() {
        let mut eng = connected(100, false, None);
        eng.write(&[b'C'; 100], 2_000_000);
        eng.take_outbox(); // the data segment
        // Three grid ticks without an acknowledgement: the third due.
        eng.tick(2_000_000 + TCP_TICK_NS);
        eng.tick(2_000_000 + 2 * TCP_TICK_NS);
        assert!(eng.take_outbox().is_empty());
        eng.tick(2_000_000 + 3 * TCP_TICK_NS);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].payload, vec![b'C'; 100]);
        assert_eq!(out[0].flags, Flags::ACK);
    }

    #[test]
    fn syn_retransmits_on_the_tick_grid() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox(); // the first SYN
        eng.tick(TCP_TICK_NS);
        eng.tick(2 * TCP_TICK_NS);
        assert!(eng.take_outbox().is_empty());
        eng.tick(3 * TCP_TICK_NS);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::SYN);
        assert_eq!(out[0].seq, v(ISS));
    }

    #[test]
    fn syn_give_up_after_five_retransmits() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        // The doubling schedule puts the due events at ticks
        // 3, 9, 21, 45, 93 (five SYNs) and the sixth at 189 gives up.
        let mut syns = 0;
        for i in 1..=189u64 {
            eng.tick(i * TCP_TICK_NS);
            syns += eng.take_outbox().len() as u64;
        }
        assert_eq!(syns, 5);
        assert_eq!(eng.error(), Some(EngineError::Timeout));
        assert_eq!(eng.state(), TcpState::Closed);
    }

    #[test]
    fn sack_blocks_drive_fast_retransmit() {
        let mut eng = connected(100, true, None);
        let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        eng.write(&data, 2_000_000);
        eng.take_outbox(); // three data segments
        // The peer has segments 1 [1001,1101) and 3 [1201,1301);
        // segment 2 [1101,1201) is lost. Its answer: the cumulative
        // ack of segment 1 plus the SACK block of segment 3.
        let dup = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 101),
            flags: Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[SackBlock {
                start: v(ISS + 201),
                end: v(ISS + 301),
            }],
            syn: None,
        };
        eng.ingest(&dup, 3_000_000);
        let out = eng.take_outbox();
        // The hole [1101, 1201) retransmits without waiting for RTO.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, v(ISS + 101));
        assert_eq!(out[0].payload, data[100..200]);
        assert_eq!(out[0].flags, Flags::ACK);
    }

    #[test]
    fn blocked_writer_probes_the_closed_window() {
        // A peer that advertises a zero window from the start.
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 0,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, false)),
        };
        eng.ingest(&syn_ack, 0);
        eng.take_outbox();
        eng.write(&[b'D'; 5], 1_000_000);
        // Nothing could leave: the writer's data stays queued.
        assert_eq!(eng.queued(), 5);
        // The probe cadence: every TCP_PROBE_TICKS grid ticks.
        for i in 1..TCP_PROBE_TICKS as u64 {
            eng.tick(1_000_000 + i * TCP_TICK_NS);
        }
        assert!(eng.take_outbox().is_empty());
        eng.tick(1_000_000 + TCP_PROBE_TICKS as u64 * TCP_TICK_NS);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        // The zero-window probe: a pure ACK at SND.UNA - 1.
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].seq, v(ISS));
        assert!(out[0].payload.is_empty());
    }

    // ==================== tail-loss probe (C.7e e-1a) ====================

    /// A connected engine with a known handshake RTT sample: dial at
    /// t=0, the SYN-ACK arrives at `handshake_ns` (the dial side
    /// establishes on its arrival, so no third ACK is scripted). The
    /// sample seeds the estimator (first-sample rule: SRTT = R,
    /// RTTVAR = R/2), which the probe delay derives from.
    fn connected_with_rtt(mss: u32, sack: bool, handshake_ns: u64) -> Engine {
        let mut eng = Engine::dial(config(mss, sack, None), 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, sack)),
        };
        eng.ingest(&syn_ack, handshake_ns);
        eng.take_outbox();
        eng
    }

    #[test]
    fn tlp_fires_on_its_deadline_and_retransmits_the_tail() {
        // Handshake sample 100ms: SRTT 100ms, RTO 300ms (answer 5
        // ticks). Two segments (1460 + 540) go out at t=1ms; the probe
        // deadline is last send + 2*SRTT = 201ms - strictly under the
        // RTO tick at 501ms, so the probe wins the grid.
        let mut eng = connected_with_rtt(1460, true, 100_000_000);
        let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        eng.write(&data, 1_000_000);
        assert_eq!(eng.take_outbox().len(), 2, "the flight segments");
        // A tick before the deadline: nothing goes out.
        eng.tick(101_000_000);
        assert!(eng.take_outbox().is_empty());
        // The deadline tick: the tail probe retransmits the last MSS
        // bytes of the flight ([ISS+541, ISS+2001)).
        eng.tick(201_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1, "the tail probe");
        assert_eq!(out[0].seq, v(ISS + 541));
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].payload, data[540..2000]);
        // The resolving ack clears the probe; the base clears with the
        // drained flight, so later ticks stay quiet.
        eng.ingest(&peer_ack(ISS + 2001, 4096), 250_000_000);
        assert!(eng.take_outbox().is_empty());
        eng.tick(301_000_000);
        assert!(eng.take_outbox().is_empty());
    }

    #[test]
    fn tlp_never_fires_without_peer_sack() {
        // The mipstack selection requires the peer's SACK capability
        // (3060): without it the plan never wins, the grid runs
        // untouched, and the RTO retransmits from the head instead.
        let mut eng = connected_with_rtt(1460, false, 100_000_000);
        let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        eng.write(&data, 1_000_000);
        eng.take_outbox();
        for t in [101u64, 201, 301, 401] {
            eng.tick(t * 1_000_000);
            assert!(eng.take_outbox().is_empty(), "no probe at {t}ms");
        }
        // The RTO grid fires at the fifth tick (answer 5): the HEAD
        // retransmission goes out, not a tail probe.
        eng.tick(501_000_000);
        let out = eng.take_outbox();
        assert!(!out.is_empty());
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].payload, data[0..1460]);
    }

    #[test]
    fn tlp_is_cancelled_by_loss_recovery() {
        // Arm at the first tick, then a SACK block lands: the fast
        // retransmit begins recovery, which clears the armed probe
        // (mipstack loss-event parity). The deadline passing later
        // must NOT fire a probe anymore.
        let mut eng = connected_with_rtt(1460, true, 100_000_000);
        let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        eng.write(&data, 1_000_000);
        eng.take_outbox();
        eng.tick(101_000_000); // arms the probe
        assert!(eng.take_outbox().is_empty());
        // The peer acks nothing new and SACKs the second segment:
        // the first is lost.
        let dup = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[SackBlock {
                start: v(ISS + 1461),
                end: v(ISS + 2001),
            }],
            syn: None,
        };
        eng.ingest(&dup, 150_000_000);
        let out = eng.take_outbox();
        // The fast retransmit went out for the head hole, not a probe.
        assert!(!out.is_empty());
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].payload, data[0..1460]);
        // Past the (now cancelled) probe deadline: still no probe.
        eng.tick(201_000_000);
        eng.tick(301_000_000);
        eng.tick(401_000_000);
        assert!(eng.take_outbox().is_empty());
    }

    #[test]
    fn tlp_deadline_follows_the_newest_send() {
        // Documented divergence: the probe base is the LAST outstanding
        // transmission, so a newer send moves the deadline. The flight
        // sends at t=1ms; a third segment joins at t=150ms. With the
        // stale base the probe would fire at 201ms; with the newest it
        // waits until 350ms - the 201ms/301ms ticks stay quiet.
        let mut eng = connected_with_rtt(1460, true, 100_000_000);
        let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        eng.write(&data, 1_000_000);
        eng.take_outbox();
        eng.tick(101_000_000); // arms against the t=1ms base
        let more: Vec<u8> = (2000..2500u32).map(|i| i as u8).collect();
        eng.write(&more, 150_000_000);
        assert_eq!(eng.take_outbox().len(), 1, "the appended segment");
        // 201ms: the STALE deadline passed, the newest one has not.
        eng.tick(201_000_000);
        assert!(eng.take_outbox().is_empty());
        eng.tick(301_000_000);
        assert!(eng.take_outbox().is_empty());
        // 401ms: 150ms + 200ms = 350ms passed - the probe fires on the
        // newest tail ([ISS+1041, ISS+2501)).
        eng.tick(401_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, v(ISS + 1041));
        let mut expected = data[1040..2000].to_vec();
        expected.extend_from_slice(&more);
        assert_eq!(out[0].payload, expected);
    }

    #[test]
    fn tlp_fires_once_per_arm_until_resolution() {
        // mipstack selects a probe only while none is armed
        // (!tailProbeActive): after the fire, newer sends do NOT
        // trigger a second probe; the resolving ack ends the episode.
        let mut eng = connected_with_rtt(1460, true, 100_000_000);
        let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        eng.write(&data, 1_000_000);
        eng.take_outbox();
        eng.tick(201_000_000); // the probe fires (deadline 201ms)
        assert_eq!(eng.take_outbox().len(), 1);
        // A newer send at 210ms must not re-arm a probe.
        let more: Vec<u8> = (2000..2100u32).map(|i| i as u8).collect();
        eng.write(&more, 210_000_000);
        assert_eq!(eng.take_outbox().len(), 1, "the appended segment only");
        // Past every deadline the newer base could produce: quiet.
        eng.tick(301_000_000);
        eng.tick(401_000_000);
        eng.tick(501_000_000);
        assert!(eng.take_outbox().is_empty());
        // The resolving ack (everything) ends the episode; the base
        // clears with the drained flight.
        eng.ingest(&peer_ack(ISS + 2101, 4096), 550_000_000);
        eng.tick(601_000_000);
        assert!(eng.take_outbox().is_empty());
    }

    // ==================== pacing gate (C.7e e-1b) ====================

    /// A connected engine with the handshake RTT sample and a socket
    /// pacing ceiling, advertising a wide receive window so the
    /// congestion window - not the peer - bounds the flight.
    fn connected_capped(mss: u32, handshake_ns: u64, cap_bps: f64) -> Engine {
        let cfg = config(mss, true, None).with_max_pacing_rate(cap_bps);
        let mut eng = Engine::dial(cfg, 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 65_535,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(mss, true)),
        };
        eng.ingest(&syn_ack, handshake_ns);
        eng.take_outbox();
        eng
    }

    #[test]
    fn pacing_ceiling_bounds_the_paced_flight() {
        // A 10 KB/s ceiling: the initial burst (10 segments) rides
        // free, then the schedule releases exactly one whole MSS per
        // 100 ms of accrued credit - the tick grid carries the
        // remainder (drain-point granularity, documented divergence).
        let mut eng = connected_capped(1000, 100_000_000, 10_000.0);
        let first: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        eng.write(&first, 1_000_000);
        // The burst exemption: all ten segments go out at once (the
        // initial cwnd is exactly ten MSS).
        assert_eq!(eng.take_outbox().len(), 10, "the initial burst");
        // The flight resolves; the schedule keeps running.
        eng.ingest(&peer_ack(ISS + 10_001, 65_535), 50_000_000);
        eng.take_outbox();
        // A second write at t=60ms: only 10 ms of credit accrued
        // (100 bytes) - below one MSS, so nothing goes out and the
        // flush marks itself pacing-limited.
        let more: Vec<u8> = (10_000..12_000u32).map(|i| i as u8).collect();
        eng.write(&more, 60_000_000);
        assert!(eng.take_outbox().is_empty(), "the schedule has no credit");
        // The 160ms tick: 100 ms more accrued (1000 bytes) - exactly
        // one whole segment releases.
        eng.tick(160_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1, "one paced segment");
        assert_eq!(out[0].seq, v(ISS + 10_001));
        assert_eq!(out[0].payload, more[..1000]);
        // The remainder stays queued until the next credit.
        eng.tick(260_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1, "the next paced segment");
        assert_eq!(out[0].seq, v(ISS + 11_001));
        assert_eq!(out[0].payload, more[1000..]);
    }

    #[test]
    fn pacing_budget_is_exempt_during_the_initial_burst() {
        // The gate binds only past the burst with a live sample:
        // before that the budget is unbounded and carries no
        // accounting (mipstack: the first segments ride free).
        let mut eng = connected_with_rtt(1000, true, 100_000_000);
        assert!(
            eng.pacing_budget(1_000_000).is_infinite(),
            "the burst phase"
        );
        // Past the burst the budget is finite (no credit yet).
        eng.pacing_segments = PACING_INITIAL_BURST_SEGMENTS;
        assert!(eng.pacing_budget(2_000_000).is_finite());
        // Idle time never buys more than the burst worth: ten seconds
        // of idle at any rate above the cap saturate at 10 MSS.
        eng.pacing_last_ns = Some(0);
        let budget = eng.pacing_budget(10_000_000_000);
        assert_eq!(budget, 10_000.0, "the debt cap holds");
    }

    #[test]
    fn pacing_rate_applies_the_ceiling_to_the_window_formula() {
        // The window-formula rate (cwnd owns no pacing rate under
        // CUBIC) far exceeds the ceiling; the ceiling caps it.
        let plain = connected_with_rtt(1000, true, 100_000_000);
        let uncapped = plain.pacing_rate_bps();
        assert!(
            uncapped > 50_000.0,
            "the raw window formula, got {uncapped}"
        );
        let capped = connected_capped(1000, 100_000_000, 50_000.0);
        assert_eq!(capped.pacing_rate_bps(), 50_000.0);
        // A non-positive ceiling disables the cap (mipstack: zero is
        // unlimited), leaving the raw formula.
        let off = connected_capped(1000, 100_000_000, 0.0);
        assert_eq!(off.pacing_rate_bps(), uncapped);
    }

    // ==================== PMTUD (C.7d2) ====================

    #[test]
    fn shrink_retransmits_the_head_window_at_the_new_mss() {
        // The reference shrink (926-947): the quoted segment did not
        // fit the path; the first retransmit window goes out at the
        // new MSS at once, the rest of the flight recovers through the
        // existing machinery at the new size.
        let mut eng = connected(1460, false, None);
        let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        eng.write(&data, 2_000_000);
        eng.take_outbox(); // two segments (1460 + 540), flight 2000
        // The path takes 600: the new send MSS = 600 - 20 - 20 = 560.
        eng.shrink(v(ISS + 1), 600, 20, 3_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1, "one immediate retransmit window");
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].payload, data[..560]);
        assert_eq!(out[0].flags, Flags::ACK);
        // The recovery rides the timeout grid: the remaining flight
        // retransmits at the NEW size (never the old 1460).
        for i in 1..=6u64 {
            eng.tick(3_000_000 + i * TCP_TICK_NS);
        }
        let out = eng.take_outbox();
        assert!(!out.is_empty(), "the timeout grid retransmits");
        for seg in &out {
            assert!(
                seg.payload.len() <= 560,
                "retransmit segments respect the shrunk MSS"
            );
        }
        assert_eq!(out[0].payload, data[..560]);
    }

    #[test]
    fn shrink_floors_at_the_smallest_mss() {
        // The reference floor (line 936): an absurdly small MTU cannot
        // push the send MSS below MIN_SEND_MSS (48).
        let mut eng = connected(1460, false, None);
        eng.write(&[b'E'; 100], 2_000_000);
        eng.take_outbox();
        // mtu 50 - 20 - 20 = 10 < 48: the floor binds.
        eng.shrink(v(ISS + 1), 50, 20, 3_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.len(), 48, "the floor caps the window");
    }

    #[test]
    fn shrink_guards_are_no_ops() {
        // Guard matrix (reference line 937): error / not established /
        // sequence outside the unacknowledged span / MSS not smaller.
        let mut eng = connected(1460, false, None);
        eng.write(&[b'F'; 100], 2_000_000);
        eng.take_outbox();
        // The quoted sequence sits BEHIND SND.UNA: not believed.
        eng.shrink(v(ISS), 600, 20, 3_000_000);
        assert!(eng.take_outbox().is_empty());
        // The quoted sequence sits AT/PAST SND.NXT: not believed.
        eng.shrink(v(ISS + 1000), 600, 20, 3_000_000);
        assert!(eng.take_outbox().is_empty());
        // The new MSS is not smaller than the current one (1460): no-op.
        eng.shrink(v(ISS + 1), 1500, 20, 3_000_000);
        assert!(eng.take_outbox().is_empty());
        // Not established: the opening machine ignores the shrink.
        let mut opening = Engine::dial(config(1460, false, None), 0);
        opening.take_outbox();
        opening.shrink(v(ISS + 1), 600, 20, 1_000_000);
        assert!(opening.take_outbox().is_empty());
        assert_eq!(opening.state(), TcpState::SynSent);
    }

    #[test]
    fn unreachable_aborts_the_opening_without_a_frame() {
        // The reference unreachable (949-956) + abort (1041-1064): the
        // opening wait ends with the error; NO frame goes out.
        let mut eng = Engine::dial(config(1460, false, None), 0);
        eng.take_outbox(); // the first SYN
        // A sequence other than SND.UNA: not believed.
        eng.unreachable(v(ISS + 5));
        assert_eq!(eng.error(), None);
        // The quoted sequence IS the unacknowledged head: abort.
        eng.unreachable(v(ISS));
        assert_eq!(eng.error(), Some(EngineError::Unreachable));
        assert_eq!(eng.state(), TcpState::Closed);
        assert!(eng.take_outbox().is_empty(), "the abort emits nothing");
    }

    #[test]
    fn unreachable_ignores_established_and_errored() {
        // The guard matrix: an established machine (the answer already
        // came) and an errored one ignore the report.
        let mut eng = connected(1460, false, None);
        eng.take_outbox();
        eng.unreachable(v(ISS + 1));
        assert_eq!(eng.error(), None, "established: not the opening");
        let mut dead = Engine::dial(config(1460, false, None), 0);
        dead.take_outbox();
        // Drive it to the give-up timeout first.
        for i in 1..=189u64 {
            dead.tick(i * TCP_TICK_NS);
        }
        assert_eq!(dead.error(), Some(EngineError::Timeout));
        dead.unreachable(v(ISS));
        assert_eq!(
            dead.error(),
            Some(EngineError::Timeout),
            "first error stands"
        );
    }

    // ==================== close ====================

    #[test]
    fn close_walks_fin_wait_and_time_wait() {
        let mut eng = connected(100, false, None);
        eng.close(2_000_000);
        let out = eng.take_outbox();
        // The FIN rides SND.NXT and occupies one sequence number.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::FIN | Flags::ACK);
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(eng.state(), TcpState::FinWait1);
        // The peer acknowledges our FIN: FIN-WAIT-2, nothing owed.
        eng.ingest(&peer_ack(ISS + 2, 4096), 3_000_000);
        assert_eq!(eng.state(), TcpState::FinWait2);
        assert!(eng.take_outbox().is_empty());
        // The peer closes its side: TIME-WAIT, the FIN acknowledged.
        let peer_fin = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 2),
            flags: Flags::FIN | Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&peer_fin, 4_000_000);
        assert_eq!(eng.state(), TcpState::TimeWait);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        // The peer's FIN consumed one sequence number.
        assert_eq!(out[0].ack, v(PEER_NXT + 1));
        // TIME-WAIT owns the clock: a tick before the expiry runs no
        // grid (the FIN linger does not fire over a retained tuple).
        eng.tick(4_500_000);
        assert!(eng.take_outbox().is_empty());
        // TIME-WAIT expires on the injected clock.
        eng.tick(4_000_000 + TCP_TIME_WAIT_NS);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Closed));
    }

    #[test]
    fn close_with_unread_data_resets() {
        let mut eng = connected(100, false, None);
        let data = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::PSH | Flags::ACK,
            window: 4096,
            payload: b"unread",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&data, 2_000_000);
        eng.close(3_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::RST | Flags::ACK);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Reset));
    }

    #[test]
    fn close_with_unsent_data_resets() {
        // A narrow peer window leaves data queued; closing with the
        // unsent remainder is abortive (the reference `writing`).
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 50,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, false)),
        };
        eng.ingest(&syn_ack, 0);
        eng.take_outbox();
        eng.write(&[b'E'; 250], 2_000_000);
        eng.take_outbox();
        assert_eq!(eng.queued(), 200);
        eng.close(3_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::RST | Flags::ACK);
        assert_eq!(eng.error(), Some(EngineError::Reset));
    }

    #[test]
    fn close_before_establishment_aborts() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox(); // the SYN
        eng.close(1);
        let out = eng.take_outbox();
        // The dial-only machine aborts a never-synchronized close.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::RST | Flags::ACK);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Closed));
    }

    #[test]
    fn validated_reset_ends_connection() {
        let mut eng = connected(100, false, None);
        // RST exactly at RCV.NXT: the strict verdict resets.
        let rst = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::RST | Flags::ACK,
            window: 0,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&rst, 2_000_000);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Reset));
        assert!(eng.take_outbox().is_empty());
    }

    // ==================== keepalive ====================

    #[test]
    fn keepalive_probes_then_fails() {
        let ka = KeepAliveConfig::try_new(1000, 1000, 2, None).expect("valid");
        let mut eng = connected(100, false, Some(ka));
        // Before the idle deadline: nothing.
        eng.tick(999);
        assert!(eng.take_outbox().is_empty());
        // At the deadline: the first probe, a pure ACK at SND.NXT - 1.
        eng.tick(1000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].seq, v(ISS));
        assert!(out[0].payload.is_empty());
        // The second probe chains past the probe interval.
        eng.tick(2000);
        assert_eq!(eng.take_outbox().len(), 1);
        // The count is exhausted: the third due check fails.
        eng.tick(3000);
        assert_eq!(eng.error(), Some(EngineError::Timeout));
        assert_eq!(eng.state(), TcpState::Closed);
        assert!(eng.take_outbox().is_empty());
    }

    // ==================== misc ====================

    #[test]
    fn write_after_close_is_ignored() {
        let mut eng = connected(100, false, None);
        eng.write(b"x", 1_000_000);
        assert_eq!(eng.queued(), 0); // flushed: the window is open
        eng.close(2_000_000);
        eng.take_outbox();
        eng.write(b"y", 3_000_000);
        assert_eq!(eng.queued(), 0);
        assert!(eng.take_outbox().is_empty());
    }

    // ==================== coverage of the remaining branches ====================

    #[test]
    fn fin_retransmits_on_timeout() {
        let mut eng = connected(100, false, None);
        eng.close(2_000_000);
        eng.take_outbox(); // the FIN
        // Three ticks without the FIN's acknowledgement: the retransmit
        // path clamps the range back to the FIN and re-sends it.
        eng.tick(2_000_000 + TCP_TICK_NS);
        eng.tick(2_000_000 + 2 * TCP_TICK_NS);
        assert!(eng.take_outbox().is_empty());
        eng.tick(2_000_000 + 3 * TCP_TICK_NS);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::FIN | Flags::ACK);
        assert_eq!(out[0].seq, v(ISS + 1));
    }

    #[test]
    fn half_open_close_lingers_then_resets() {
        let mut eng = connected(100, false, None);
        eng.close(2_000_000);
        eng.take_outbox(); // the FIN
        // The peer acknowledges our FIN but never closes its side.
        eng.ingest(&peer_ack(ISS + 2, 4096), 3_000_000);
        assert_eq!(eng.state(), TcpState::FinWait2);
        // The first grid tick arms the 30-second linger.
        eng.tick(4_000_000);
        assert!(eng.take_outbox().is_empty());
        // Ticks before the expiry own nothing: the linger stands.
        eng.tick(4_000_000 + TCP_TICK_NS);
        assert!(eng.take_outbox().is_empty());
        // At the expiry the half-open peer gets the wire reset.
        eng.tick(4_000_000 + TCP_LINGER_NS);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::RST | Flags::ACK);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Reset));
    }

    #[test]
    fn simultaneous_close_reaches_time_wait() {
        let mut eng = connected(100, false, None);
        eng.close(2_000_000);
        eng.take_outbox(); // our FIN
        // The peer's FIN acknowledges our FIN in the same segment:
        // the machine moves FIN-WAIT-1 -> FIN-WAIT-2 -> TIME-WAIT.
        let peer_fin = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 2),
            flags: Flags::FIN | Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&peer_fin, 3_000_000);
        assert_eq!(eng.state(), TcpState::TimeWait);
        // The peer's FIN is acknowledged; TIME-WAIT is armed.
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].ack, v(PEER_NXT + 1));
        // TIME-WAIT expires cleanly.
        eng.tick(3_000_000 + TCP_TIME_WAIT_NS);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Closed));
    }

    #[test]
    fn close_after_peer_fin_reaches_last_ack() {
        let mut eng = connected(100, false, None);
        // The peer closes first: CLOSE-WAIT.
        let peer_fin = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::FIN | Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&peer_fin, 2_000_000);
        assert_eq!(eng.state(), TcpState::CloseWait);
        eng.take_outbox();
        // Our close answers the peer's FIN: LAST-ACK.
        eng.close(3_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::FIN | Flags::ACK);
        assert_eq!(eng.state(), TcpState::LastAck);
        // The peer's acknowledgement ends it cleanly. The peer's FIN
        // consumed its send edge: the pure ACK rides SEQ = 5002 (the
        // peer's SND.NXT after its FIN), NOT the stale 5001 - a
        // sequence-unacceptable segment draws a plain ACK only.
        let final_ack = InSegment {
            seq: v(PEER_NXT + 1),
            ack: v(ISS + 2),
            flags: Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&final_ack, 4_000_000);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Closed));
    }

    #[test]
    fn second_write_appends_to_the_unacked_queue() {
        let mut eng = connected(100, false, None);
        eng.write(&[b'F'; 100], 1_000_000);
        // The first write's bytes are still queued (sent, unacked):
        // the second write must NOT re-anchor the base.
        eng.write(&[b'G'; 50], 2_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].payload, vec![b'F'; 100]);
        assert_eq!(out[1].seq, v(ISS + 101));
        assert_eq!(out[1].payload, vec![b'G'; 50]);
        // Each write's tail segment carries PSH (reference 1169-1171:
        // the flag rides the segment reaching the call's own end).
        assert!(out[0].psh());
        assert!(out[1].psh());
    }

    #[test]
    fn delayed_ack_suppressed_when_another_ack_left() {
        let mut eng = connected(100, false, None);
        // Small in-order delivery: the acknowledgement is delayed.
        let data = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::PSH | Flags::ACK,
            window: 4096,
            payload: b"hello",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&data, 2_000_000);
        // An empty segment behind RCV.NXT draws the immediate answer,
        // which records the acknowledgement as sent.
        let probe = InSegment {
            seq: v(PEER_NXT - 1),
            ack: v(ISS + 1),
            flags: Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&probe, 2_050_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ack, v(PEER_NXT + 5));
        // The delayed expiry finds nothing pending: no second ACK.
        eng.tick(2_000_000 + TCP_TICK_NS);
        assert!(eng.take_outbox().is_empty());
    }

    #[test]
    fn keepalive_probe_waits_for_a_drained_flight() {
        let ka = KeepAliveConfig::try_new(1000, 1000, 100, None).expect("valid");
        let mut eng = connected(100, false, Some(ka));
        // Data in flight at the deadline: the probe stays queued out.
        eng.write(&[b'H'; 100], 0);
        eng.take_outbox();
        eng.tick(1000);
        assert!(eng.take_outbox().is_empty());
        // The peer acknowledges the data: the flight drains.
        eng.ingest(&peer_ack(ISS + 101, 4096), 1500);
        eng.take_outbox();
        // The next deadline fires the probe (activity moved to 1500;
        // the probe rides SND.NXT - 1 past the acknowledged data).
        eng.tick(2500);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].seq, v(ISS + 100));
    }

    #[test]
    fn read_answers_a_pending_acknowledgement() {
        let mut eng = connected(100, false, None);
        let data = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::PSH | Flags::ACK,
            window: 4096,
            payload: b"hello",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&data, 2_000_000);
        assert!(eng.take_outbox().is_empty()); // the ACK is delayed
        // The drain owes the acknowledgement before the tick fires.
        assert_eq!(eng.read(64, 2_500_000), Some(b"hello".to_vec()));
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].ack, v(PEER_NXT + 5));
    }

    #[test]
    fn double_close_is_idempotent() {
        let mut eng = connected(100, false, None);
        eng.close(2_000_000);
        assert_eq!(eng.take_outbox().len(), 1); // the FIN
        eng.close(3_000_000);
        assert!(eng.take_outbox().is_empty()); // the second close does nothing
    }

    #[test]
    fn data_after_close_resets() {
        let mut eng = connected(100, false, None);
        eng.close(2_000_000);
        eng.take_outbox(); // the FIN
        // The peer, unaware of our close, pushes data at its stale
        // send edge: the read side is closed, so the wire answer is
        // the reset (reference receive: RST for payload at a closed
        // read side). The ack stays at ISS + 1 - the peer has not
        // seen our FIN yet.
        let data = InSegment {
            seq: v(PEER_NXT),
            ack: v(ISS + 1),
            flags: Flags::PSH | Flags::ACK,
            window: 4096,
            payload: b"late",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&data, 3_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::RST | Flags::ACK);
    }

    #[test]
    fn ack_carries_the_sack_blocks_of_the_shelf() {
        let mut eng = connected(100, true, None);
        assert!(eng.peer_sacks());
        // An out-of-order segment parks on the shelf; the answer is
        // the duplicate ACK carrying the SACK block.
        let held = InSegment {
            seq: v(PEER_NXT + 5),
            ack: v(ISS + 1),
            flags: Flags::ACK,
            window: 4096,
            payload: b"x",
            sack_blocks: &[],
            syn: None,
        };
        eng.ingest(&held, 2_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].ack, v(PEER_NXT));
        assert_eq!(
            out[0].sack_blocks,
            vec![SackBlock {
                start: v(PEER_NXT + 5),
                end: v(PEER_NXT + 6),
            }]
        );
    }

    #[test]
    fn syn_retransmit_clears_the_handshake_sample() {
        let mut eng = Engine::dial(config(100, false, None), 0);
        eng.take_outbox();
        // The SYN retransmits: the measurement anchor clears.
        for i in 1..=3u64 {
            eng.tick(i * TCP_TICK_NS);
        }
        assert_eq!(eng.take_outbox().len(), 1); // the retransmitted SYN
        // The SYN-ACK arrives with no anchor left: no sample folds.
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: Some(syn_opts(1460, false)),
        };
        eng.ingest(&syn_ack, 5_000_000);
        assert_eq!(eng.state(), TcpState::Established);
        assert!(eng.established());
    }

    // ==================== passive open (C.7d1 decision 1) ====================

    /// The peer's SYN for a passive open (the TUN layer parsed it).
    fn peer_syn(mss: u32, sack: bool, ws: Option<u8>) -> InSegment<'static> {
        InSegment {
            seq: v(PEER_SEQ),
            ack: v(0),
            flags: Flags::SYN,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: Some(SynOptions {
                mss,
                sack_permitted: sack,
                ws,
                ..Default::default()
            }),
        }
    }

    /// The handshake's final ACK: no options (the parse-once guard).
    fn final_ack(ack: u32, window: u32) -> InSegment<'static> {
        InSegment {
            seq: v(PEER_NXT),
            ack: v(ack),
            flags: Flags::ACK,
            window,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        }
    }

    #[test]
    fn passive_opens_syn_received_and_emits_syn_ack() {
        let mut eng = Engine::passive(config(1460, false, None), &peer_syn(1460, false, None), 0);
        assert_eq!(eng.state(), TcpState::SynReceived);
        assert!(!eng.established());
        assert_eq!(eng.error(), None);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        let syn_ack = &out[0];
        assert_eq!(syn_ack.seq, v(ISS));
        assert_eq!(syn_ack.ack, v(PEER_SEQ + 1));
        assert_eq!(syn_ack.flags, Flags::SYN | Flags::ACK);
        assert!(syn_ack.payload.is_empty());
        // The handshake window stays RAW (RFC 7323 section 2.1).
        assert_eq!(syn_ack.window, 4096);
        let opts = syn_ack.syn.as_ref().expect("SYN-ACK carries the options");
        assert_eq!(opts.mss, 1460);
        assert!(!opts.sack_permitted);
        assert_eq!(opts.ws, None);
    }

    #[test]
    fn passive_syn_without_options_uses_conservative_mss() {
        // A bare SYN with NO options at all (an options-less peer):
        // the conservative-MSS path (the establishment path's
        // documented RFC reading) - peer_mss caps DEFAULT_MSS at our
        // own MSS, and the SYN-ACK answer still rides (the handshake
        // proceeds on the conservative capability).
        let bare_syn = InSegment {
            seq: v(PEER_SEQ),
            ack: v(0),
            flags: Flags::SYN,
            window: 4096,
            payload: &[],
            sack_blocks: &[],
            syn: None,
        };
        let mut eng = Engine::passive(config(1460, true, None), &bare_syn, 0);
        assert_eq!(eng.state(), TcpState::SynReceived);
        // DEFAULT_MSS (536) caps below our 1460: the conservative
        // reading wins.
        assert_eq!(eng.peer_mss(), DEFAULT_MSS.min(1460));
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        let syn_ack = &out[0];
        assert_eq!(syn_ack.flags, Flags::SYN | Flags::ACK);
        assert_eq!(syn_ack.ack, v(PEER_SEQ + 1));
    }

    #[test]
    fn passive_handshake_completes_on_final_ack() {
        let mut eng = Engine::passive(config(1460, false, None), &peer_syn(1460, false, None), 0);
        eng.take_outbox();
        eng.ingest(&final_ack(ISS + 1, 4096), 1_000_000);
        assert_eq!(eng.state(), TcpState::Established);
        assert!(eng.established());
        assert_eq!(eng.peer_mss(), 1460);
        // The passive side owes NO answer to the final ACK (the peer
        // acknowledged our SYN-ACK; nothing waits): the outbox stays
        // empty and a write flows from SND.NXT.
        assert!(eng.take_outbox().is_empty());
        eng.write(&[b'P'; 100], 2_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, v(ISS + 1));
        assert_eq!(out[0].payload.len(), 100);
    }

    #[test]
    fn passive_keeps_syn_options_against_optionless_final_ack() {
        // The parse-once guard (C.7d1 decision 1): the construction
        // parsed MSS 1460; the option-less final ACK must NOT reset
        // the peer capabilities to the no-option defaults.
        let mut eng = Engine::passive(config(5000, false, None), &peer_syn(1460, false, None), 0);
        assert_eq!(eng.peer_mss(), 1460);
        eng.take_outbox();
        eng.ingest(&final_ack(ISS + 1, 4096), 1_000_000);
        assert_eq!(eng.state(), TcpState::Established);
        assert_eq!(eng.peer_mss(), 1460);
        // The send side stays bounded by the peer's MSS.
        eng.write(&[b'Q'; 2000], 2_000_000);
        let out = eng.take_outbox();
        assert!(!out.is_empty());
        for seg in &out {
            assert!(seg.payload.len() <= 1460);
        }
    }

    #[test]
    fn passive_sack_negotiates_when_both_support() {
        let mut eng = Engine::passive(config(1460, true, None), &peer_syn(1460, true, None), 0);
        assert!(eng.peer_sacks());
        let out = eng.take_outbox();
        assert!(out[0].syn.as_ref().expect("opts").sack_permitted);
    }

    #[test]
    fn passive_stray_new_syn_closes() {
        // A SYN whose sequence is NOT the consumed one (rcv_nxt - 1):
        // the passive connection is gone (no LISTEN to return to).
        let mut eng = Engine::passive(config(1460, false, None), &peer_syn(1460, false, None), 0);
        eng.take_outbox();
        let stray = InSegment {
            seq: v(PEER_SEQ + 500),
            ..peer_syn(1460, false, None)
        };
        eng.ingest(&stray, 1_000_000);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Closed));
    }

    #[test]
    fn passive_validated_rst_closes_without_refusal() {
        // RST exactly at RCV.NXT (the strict verdict's Reset arm):
        // passive origin -> Closed, NOT Refused (the refusal is the
        // active-open verdict).
        let mut eng = Engine::passive(config(1460, false, None), &peer_syn(1460, false, None), 0);
        eng.take_outbox();
        let rst = InSegment {
            seq: v(PEER_SEQ + 1),
            flags: Flags::RST,
            ..peer_syn(1460, false, None)
        };
        eng.ingest(&rst, 1_000_000);
        assert_eq!(eng.state(), TcpState::Closed);
        assert_eq!(eng.error(), Some(EngineError::Reset));
    }

    #[test]
    fn passive_retransmitted_syn_answers_again() {
        // The peer missed our SYN-ACK and re-sends its SYN (sequence
        // exactly one below RCV.NXT): answer again, stay
        // SYN-RECEIVED (Xray line-488 parity, C.7d1). The RTT anchor
        // clears (Karn) - internal bookkeeping; the state machine
        // tests pin the transition.
        let mut eng = Engine::passive(config(1460, false, None), &peer_syn(1460, false, None), 0);
        eng.take_outbox();
        eng.ingest(&peer_syn(1460, false, None), 2_000_000);
        assert_eq!(eng.state(), TcpState::SynReceived);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::SYN | Flags::ACK);
        assert_eq!(out[0].seq, v(ISS));
        assert_eq!(out[0].ack, v(PEER_SEQ + 1));
        // The handshake still completes afterwards.
        eng.ingest(&final_ack(ISS + 1, 4096), 3_000_000);
        assert_eq!(eng.state(), TcpState::Established);
    }

    // ==================== window scaling (C.7d1 decision 2) ====================

    #[test]
    fn dial_syn_advertises_configured_window_scale() {
        let mut eng = Engine::dial(config(1460, false, None).with_window_scale(7), 0);
        let out = eng.take_outbox();
        let opts = out[0].syn.as_ref().expect("SYN options");
        assert_eq!(opts.ws, Some(7));
    }

    #[test]
    fn window_scale_clamps_to_the_wire_limit() {
        let mut eng = Engine::dial(config(1460, false, None).with_window_scale(20), 0);
        let out = eng.take_outbox();
        let opts = out[0].syn.as_ref().expect("SYN options");
        assert_eq!(opts.ws, Some(crate::tcp::MAX_WND_SCALE));
    }

    #[test]
    fn syn_ack_echoes_ws_only_when_peer_advertises() {
        // Peer advertised the shift: the SYN-ACK echoes it.
        let mut eng = Engine::passive(
            config(1460, false, None).with_window_scale(5),
            &peer_syn(1460, false, Some(5)),
            0,
        );
        let out = eng.take_outbox();
        assert_eq!(out[0].syn.as_ref().expect("opts").ws, Some(5));
        // Peer did NOT: the SYN-ACK stays silent about scaling.
        let mut eng = Engine::passive(
            config(1460, false, None).with_window_scale(5),
            &peer_syn(1460, false, None),
            0,
        );
        let out = eng.take_outbox();
        assert_eq!(out[0].syn.as_ref().expect("opts").ws, None);
    }

    #[test]
    fn ws_active_scales_inbound_and_outbound_windows() {
        // Both sides advertise shift 7: the SYN-ACK window stays RAW
        // (handshake), the post-establishment fields scale.
        let mut eng = Engine::passive(
            config(100, false, None).with_window_scale(7),
            &peer_syn(1460, false, Some(7)),
            0,
        );
        let out = eng.take_outbox();
        assert_eq!(out[0].window, 4096); // raw handshake window
        // The final ACK carries the peer's raw window 100: the send
        // side sees 100 << 7 = 12800.
        eng.ingest(&final_ack(ISS + 1, 100), 1_000_000);
        // The outbound window field scales: the advertised window
        // (4096 bytes, nothing received) rides as 4096 >> 7 = 32.
        eng.write(&[b'W'; 200], 2_000_000);
        let out = eng.take_outbox();
        // space = min(12800 peer window, cwnd 1000): both segments fit.
        assert_eq!(out.len(), 2);
        for seg in &out {
            assert_eq!(seg.window, 32);
        }
    }

    #[test]
    fn ws_inactive_without_peer_advertisement() {
        // We advertise, the peer does not: scaling stays off (RFC 7323
        // section 2.1 - both sides required). The peer window 100 stays
        // raw: only the first segment fits.
        let mut eng = Engine::passive(
            config(100, false, None).with_window_scale(7),
            &peer_syn(1460, false, None),
            0,
        );
        eng.take_outbox();
        eng.ingest(&final_ack(ISS + 1, 100), 1_000_000);
        eng.write(&[b'W'; 200], 2_000_000);
        let out = eng.take_outbox();
        // space = min(100, cwnd 1000): ONE segment of 100 leaves.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.len(), 100);
        assert_eq!(out[0].window, 4096); // raw capped window
    }

    #[test]
    fn dial_ws_activates_only_with_peer_syn_ack() {
        // The dial side: our SYN advertises; the peer's SYN-ACK decides
        // activation. With the peer shift: the establishment window
        // scales and later fields ride scaled.
        let mut eng = Engine::dial(config(100, false, None).with_window_scale(7), 0);
        eng.take_outbox();
        let syn_ack = InSegment {
            seq: v(PEER_SEQ),
            ack: v(ISS + 1),
            flags: Flags::SYN | Flags::ACK,
            window: 100,
            payload: &[],
            sack_blocks: &[],
            syn: Some(SynOptions {
                mss: 1460,
                ws: Some(7),
                ..Default::default()
            }),
        };
        eng.ingest(&syn_ack, 0);
        // The third ACK rides the scaled window field: advertised 4096
        // >> 7 = 32.
        let out = eng.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flags, Flags::ACK);
        assert_eq!(out[0].window, 32);
        // space = min(100 << 7, cwnd): the write flows in two segments.
        eng.write(&[b'W'; 200], 1_000_000);
        let out = eng.take_outbox();
        assert_eq!(out.len(), 2);
    }
}
