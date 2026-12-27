//! BBR v3 congestion control (Linux BBRv3 / mipstack `congestion_bbr3.go`
//! parity, draft-cardwell-ccwg-bbr-00 semantics, clean-room).
//!
//! State machine: STARTUP → DRAIN → PROBE_BW{UP, DOWN, CRUISE, REFILL} →
//! PROBE_RTT. The v3 model differs from v1 by design: a two-round
//! bandwidth maximum instead of the ten-round filter, learned `inflight_hi`
//! /`inflight_lo` bounds with a 38/256 cruise headroom, dual-time-scale
//! probing (2–3 s wall clock or target-round count), loss-avoidance lower
//! bounds retained at 180/256, and NO long-term policer.
//!
//! # Documented deviations (C.4b scope)
//!
//! - No per-transmission packet-state cookies: loss attribution uses
//!   round-aggregate loss evidence with the ACK-time flight as the
//!   transmission-flight proxy (mipstack `tx.in_flight` snapshots);
//!   per-transmission attribution is a C.4c refinement.
//! - No userspace pacing scheduler internals: [`Bbr3::pacing_rate`]
//!   exposes the model rate; the C.4c pacer owns send scheduling, so
//!   `packets_in_network` omits the pacer-deadline discount (conservative
//!   drain/probe exits).
//! - No scheduler-limited sample class and no `ack_delayed` runt-sample
//!   gate (userspace-pacer / TCP-layer artifacts; the min-RTT filter
//!   accepts every measurable sample).
//! - No tail-loss-probe ACK distinction (round-local delivery signals are
//!   always refreshed at the loss-round boundary).
//! - The RTO window reset to one SMSS happens inside the controller
//!   (the reference places it in the TCP layer; this trait consolidates
//!   ownership so the returned window is authoritative).
//! - Delivery counters are plain `u64` (no 32-bit wrap semantics).

use crate::congestion::rate::{DeliveryRate, RateSample};
use crate::congestion::{
    AckInfo, CongestionConfig, CongestionControl, CycleRandom, EcnInfo, LossInfo, MAX_WINDOW,
    SendInfo, TimeoutInfo, TlpRecoveredInfo, congestion_window_limited, grow_congestion_window,
    send_quantum,
};

/// Fixed-point denominator of the Linux BBRv3 defaults.
const SCALE: f64 = 256.0;
/// Integer form of the fixed-point denominator.
const SCALE_U: u64 = 256;
/// Startup pacing gain (Linux fixed-point 710/256).
const STARTUP_PACING_GAIN: f64 = 710.0 / 256.0;
/// Drain pacing gain (Linux 88/256).
const DRAIN_PACING_GAIN: f64 = 88.0 / 256.0;
/// ProbeBW_DOWN pacing gain (Linux 232/256 ≈ 0.90).
const PROBE_DOWN_PACING_GAIN: f64 = 232.0 / 256.0;
/// ProbeBW_UP pacing gain.
const PROBE_UP_PACING_GAIN: f64 = 1.25;
/// Ordinary model-window gain.
const CWND_GAIN: f64 = 2.0;
/// Model-window gain during ProbeBW UP.
const PROBE_UP_WINDOW_GAIN: f64 = 2.25;
/// Model-window gain during ProbeRTT.
const PROBE_RTT_WINDOW_GAIN: f64 = 0.5;
/// Fixed-point loss percentage marking inflight as excessive (5/256).
const LOSS_THRESHOLD: u64 = 5;
/// Fixed-point inflight retention after excessive loss (180/256).
const LOSS_RETAINED: u64 = 180;
/// Fixed-point headroom below inflight_hi (38/256).
const INFLOW_HEADROOM: u64 = 38;
/// Startup loss-round exit threshold.
const FULL_LOSS_EVENTS: u8 = 6;
/// Per-round loss-event counter cap.
const LOSS_EVENT_CAP: u8 = 15;
/// Round-count bound of the upward probe slope.
const PROBE_MAXIMUM_ROUNDS: u32 = 63;
/// Minimum wall-clock interval between bandwidth probes.
const PROBE_BASE_NS: u64 = 2_000_000_000;
/// Randomized addition to the probe interval.
const PROBE_RANDOM_NS: u64 = 1_000_000_000;
/// Shortened minimum-RTT window feeding ProbeRTT entry.
const PROBE_RTT_WINDOW_NS: u64 = 5_000_000_000;
/// Lifetime of a propagation-delay sample.
const MIN_RTT_WINDOW_NS: u64 = 10_000_000_000;
/// Minimum time spent with a reduced flight size.
const PROBE_RTT_DURATION_NS: u64 = 200_000_000;
/// Average pacing stays one percent below the estimated bandwidth.
const PACING_MARGIN: f64 = 0.99;
/// Model-window and ProbeRTT floor (segments).
const MINIMUM_CWND_MSS: u32 = 4;
/// Stagnant rounds that end Startup.
const FULL_BANDWIDTH_ROUNDS: u8 = 3;
/// Minimum meaningful round-to-round growth.
const FULL_BANDWIDTH_GROWTH: f64 = 1.25;
/// ACK-aggregation maxima rotate every five rounds once full.
const EXTRA_ACKED_WINDOW: u8 = 5;
/// Aggregation allowance cap: 100 ms of bandwidth.
const EXTRA_ACKED_MAX_INTERVAL_S: f64 = 0.1;
/// Linux stores init_cwnd in seven bits.
const INITIAL_WINDOW_MSS_CAP: u32 = 127;

/// One mode of the BBRv3 state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bbr3Mode {
    /// Exponentially discovers available bottleneck bandwidth.
    Startup,
    /// Removes the queue accumulated during Startup.
    Drain,
    /// Cycles the UP/DOWN/CRUISE/REFILL probe phases.
    ProbeBw,
    /// Briefly reduces flight size to refresh the propagation delay.
    ProbeRtt,
}

impl Bbr3Mode {
    /// Conventional Linux diagnostic name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "STARTUP",
            Self::Drain => "DRAIN",
            Self::ProbeBw => "PROBE_BW",
            Self::ProbeRtt => "PROBE_RTT",
        }
    }
}

/// One PROBE_BW pacing phase (Linux BBRv3 parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbePhase {
    /// Grows inflight to search for additional bandwidth.
    Up,
    /// Drains the queue created by UP.
    Down,
    /// Holds inflight below the learned upper bound.
    Cruise,
    /// Restores inflight before the next UP.
    Refill,
}

impl ProbePhase {
    /// Conventional Linux diagnostic name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "PROBE_BW_UP",
            Self::Down => "PROBE_BW_DOWN",
            Self::Cruise => "PROBE_BW_CRUISE",
            Self::Refill => "PROBE_BW_REFILL",
        }
    }
}

/// Which ACKs carry bandwidth-probe feedback (Linux BBRv3 parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckPhase {
    /// Neutral probe-feedback state.
    Initial,
    /// Observes packets sent while refilling inflight.
    Refilling,
    /// Waits for the first UP transmission feedback.
    ProbeStarting,
    /// Observes delivery from UP transmissions.
    ProbeFeedback,
    /// Waits for pre-stop probe feedback to drain.
    ProbeStopping,
}

/// Loss-induced exit from probing, pending undo (draft §5.5.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UndoState {
    /// No loss-induced probing exit is pending.
    None,
    /// Loss-induced Startup completion.
    Startup,
    /// Loss-induced Probe UP exit.
    ProbeUp,
}

/// One BBR v3 connection controller.
#[derive(Clone, Debug)]
pub struct Bbr3 {
    window: u32,
    ssthresh: u32,
    config: CongestionConfig,
    mode: Bbr3Mode,
    probe_phase: ProbePhase,
    ack_phase: AckPhase,
    rate: DeliveryRate,
    rng: CycleRandom,
    /// Timestamp of the newest processed event (undo phase timers).
    last_event_ns: u64,
    // Round tracking.
    round_start: bool,
    round_count: u32,
    next_round_delivered: u64,
    loss_round_delivered: u64,
    loss_round_start: bool,
    rounds_since_probe: u32,
    // Bandwidth model.
    bandwidth_high: [f64; 2],
    bandwidth_low: f64,
    latest_bandwidth: f64,
    full_bandwidth: f64,
    // Inflight model.
    inflight_low: u32,
    inflight_high: u32,
    latest_inflight: u32,
    // Startup detection.
    full_rounds: u8,
    full_bandwidth_now: bool,
    full_bandwidth_reached: bool,
    loss_in_round: bool,
    loss_events_in_round: u8,
    // Probe state.
    probe_round: bool,
    probe_up_rounds: u8,
    probe_up_count: u32,
    probe_up_acked: u64,
    probe_samples: bool,
    stopped_risky_probe: bool,
    previous_probe_too_high: bool,
    probe_started_ns: u64,
    probe_wait_ns: u64,
    // RTT model.
    minimum_rtt_ns: u64,
    minimum_rtt_stamp_ns: u64,
    probe_rtt_minimum_ns: u64,
    probe_rtt_stamp_ns: u64,
    probe_done_ns: u64,
    // Application/idle state.
    application_limited: bool,
    idle_restart: bool,
    has_seen_rtt: bool,
    request_app_limited: bool,
    // Recovery.
    prior_window: u32,
    recovery: bool,
    loss_recovery: bool,
    packet_conservation: bool,
    // Undo checkpoint (draft §5.5.11).
    undo_bounds: bool,
    undo_state: UndoState,
    undo_bandwidth_low: f64,
    undo_inflight_low: u32,
    undo_inflight_high: u32,
    // ACK aggregation.
    extra_acked: [u32; 2],
    extra_acked_index: usize,
    extra_acked_rounds: u8,
    ack_epoch_stamp_ns: u64,
    ack_epoch_bytes: u64,
    // Pacing model.
    pacing_rate: f64,
    initial_window_mss: u32,
}

impl Bbr3 {
    /// Construct one independent BBR v3 controller. The initial ProbeBW
    /// phase is DOWN (the reference constructor default) with a neutral
    /// ACK phase; Startup owns the early connection.
    pub fn new(config: &CongestionConfig) -> Self {
        Self {
            window: config.initial_cwnd(),
            ssthresh: config.initial_cwnd(),
            config: *config,
            mode: Bbr3Mode::Startup,
            probe_phase: ProbePhase::Down,
            ack_phase: AckPhase::Initial,
            rate: DeliveryRate::new(),
            rng: CycleRandom::new(0),
            last_event_ns: 0,
            round_start: false,
            round_count: 0,
            next_round_delivered: 0,
            loss_round_delivered: 0,
            loss_round_start: false,
            rounds_since_probe: 0,
            bandwidth_high: [0.0; 2],
            bandwidth_low: 0.0,
            latest_bandwidth: 0.0,
            full_bandwidth: 0.0,
            inflight_low: 0,
            inflight_high: 0,
            latest_inflight: 0,
            full_rounds: 0,
            full_bandwidth_now: false,
            full_bandwidth_reached: false,
            loss_in_round: false,
            loss_events_in_round: 0,
            probe_round: false,
            probe_up_rounds: 0,
            probe_up_count: u32::MAX,
            probe_up_acked: 0,
            probe_samples: false,
            stopped_risky_probe: false,
            previous_probe_too_high: false,
            probe_started_ns: 0,
            probe_wait_ns: 0,
            minimum_rtt_ns: 0,
            minimum_rtt_stamp_ns: 0,
            probe_rtt_minimum_ns: 0,
            probe_rtt_stamp_ns: 0,
            probe_done_ns: 0,
            application_limited: false,
            idle_restart: false,
            has_seen_rtt: false,
            request_app_limited: false,
            prior_window: config.initial_cwnd(),
            recovery: false,
            loss_recovery: false,
            packet_conservation: false,
            undo_bounds: false,
            undo_state: UndoState::None,
            undo_bandwidth_low: 0.0,
            undo_inflight_low: 0,
            undo_inflight_high: 0,
            extra_acked: [0; 2],
            extra_acked_index: 0,
            extra_acked_rounds: 0,
            ack_epoch_stamp_ns: 0,
            ack_epoch_bytes: 0,
            pacing_rate: 0.0,
            initial_window_mss: config.initial_cwnd_mss.clamp(1, INITIAL_WINDOW_MSS_CAP),
        }
    }

    /// Current mode.
    pub fn mode(&self) -> Bbr3Mode {
        self.mode
    }

    /// Current PROBE_BW phase (valid in ProbeBW mode).
    pub fn probe_phase(&self) -> ProbePhase {
        self.probe_phase
    }

    /// Mode/phase pacing multiplier (Linux BBRv3 parity).
    fn pacing_gain(&self) -> f64 {
        match self.mode {
            Bbr3Mode::Startup => STARTUP_PACING_GAIN,
            Bbr3Mode::Drain => DRAIN_PACING_GAIN,
            Bbr3Mode::ProbeBw => match self.probe_phase {
                ProbePhase::Up => PROBE_UP_PACING_GAIN,
                ProbePhase::Down => PROBE_DOWN_PACING_GAIN,
                ProbePhase::Cruise | ProbePhase::Refill => 1.0,
            },
            Bbr3Mode::ProbeRtt => 1.0,
        }
    }

    /// Mode/phase cwnd multiplier (Linux BBRv3 parity).
    fn congestion_window_gain(&self) -> f64 {
        if self.mode == Bbr3Mode::ProbeRtt {
            return PROBE_RTT_WINDOW_GAIN;
        }
        if self.mode == Bbr3Mode::ProbeBw && self.probe_phase == ProbePhase::Up {
            return PROBE_UP_WINDOW_GAIN;
        }
        CWND_GAIN
    }

    /// Two-round delivery-rate maximum.
    fn maximum_bandwidth(&self) -> f64 {
        self.bandwidth_high[0].max(self.bandwidth_high[1])
    }

    /// Effective bandwidth with the finite loss-avoidance lower bound.
    fn effective_bandwidth(&self) -> f64 {
        let bandwidth = self.maximum_bandwidth();
        if self.bandwidth_low != 0.0 && self.bandwidth_low < bandwidth {
            return self.bandwidth_low;
        }
        bandwidth
    }

    /// MSS-scaled initial window (seven-bit Linux cap).
    fn initial_window(&self) -> u64 {
        u64::from(self.initial_window_mss) * u64::from(self.config.mss)
    }

    /// Gain-scaled BDP at the effective model bandwidth.
    fn model_window(&self, gain: f64) -> u64 {
        self.model_window_for_bandwidth(self.effective_bandwidth(), gain)
    }

    /// Linux BBRv3 `bbr_bdp` parity, including the no-RTT initial-window
    /// fallback.
    fn model_window_for_bandwidth(&self, bandwidth: f64, gain: f64) -> u64 {
        let mss = self.config.mss;
        if mss < 1 {
            return 0;
        }
        if self.minimum_rtt_ns == 0 {
            return self.initial_window();
        }
        if bandwidth <= 0.0 || gain <= 0.0 {
            return 0;
        }
        let value = (bandwidth * ((self.minimum_rtt_ns as f64) / 1e9) * gain).ceil();
        if value >= f64::from(MAX_WINDOW) {
            return u64::from(MAX_WINDOW);
        }
        value as u64
    }

    /// Linux-style offload/delayed-ACK allowances with the phase-specific
    /// probe-up bonus (no even-segment rounding in v3).
    fn quantize_window_at(&self, target: u64, probe_up: bool) -> u64 {
        let mss = self.config.mss;
        if mss < 1 {
            return 0;
        }
        let mut quantum = send_quantum(self.pacing_rate, mss);
        if quantum < mss {
            quantum = mss;
        }
        let mut target = target.max(3 * u64::from(quantum));
        let minimum = u64::from(MINIMUM_CWND_MSS.saturating_mul(mss));
        target = target.max(minimum);
        if probe_up {
            target += 2 * u64::from(mss);
        }
        target.min(u64::from(MAX_WINDOW))
    }

    fn quantize_window(&self, target: u64) -> u64 {
        let probe_up = self.mode == Bbr3Mode::ProbeBw && self.probe_phase == ProbePhase::Up;
        self.quantize_window_at(target, probe_up)
    }

    /// Bytes still in the network at a pacing instant (pacer discount
    /// omitted — see module docs).
    fn packets_in_network(&self, inflight: u32, gain: f64) -> u32 {
        let mut value = u64::from(inflight);
        if gain > 1.0 {
            value += u64::from(send_quantum(self.pacing_rate, self.config.mss));
        }
        value.min(u64::from(u32::MAX)) as u32
    }

    /// Reserve model headroom below a finite inflight_hi.
    fn inflight_with_headroom(&self) -> u64 {
        if self.inflight_high == 0 {
            return u64::from(MAX_WINDOW);
        }
        let upper = u64::from(self.inflight_high);
        let mut headroom = upper * INFLOW_HEADROOM / SCALE_U;
        if headroom < u64::from(self.config.mss) {
            headroom = u64::from(self.config.mss);
        }
        let mut upper = upper.saturating_sub(headroom);
        let minimum = u64::from(MINIMUM_CWND_MSS.saturating_mul(self.config.mss));
        if upper < minimum {
            upper = minimum;
        }
        upper
    }

    /// Mode-specific inflight_hi/inflight_lo/ProbeRTT limits.
    fn bound_window(&self, window: u64) -> u64 {
        let mut cap = u64::from(MAX_WINDOW);
        if self.mode == Bbr3Mode::ProbeBw && self.probe_phase != ProbePhase::Cruise {
            if self.inflight_high != 0 {
                cap = u64::from(self.inflight_high);
            }
        } else if self.mode == Bbr3Mode::ProbeRtt
            || (self.mode == Bbr3Mode::ProbeBw && self.probe_phase == ProbePhase::Cruise)
        {
            cap = self.inflight_with_headroom();
        }
        if self.inflight_low != 0 && u64::from(self.inflight_low) < cap {
            cap = u64::from(self.inflight_low);
        }
        let minimum = u64::from(MINIMUM_CWND_MSS.saturating_mul(self.config.mss));
        if cap < minimum {
            cap = minimum;
        }
        window.min(cap)
    }

    /// Bounded extra cwnd for compressed ACK bursts.
    fn ack_aggregation_window(&self) -> u64 {
        let mut extra = u64::from(self.extra_acked[0]);
        if u64::from(self.extra_acked[1]) > extra {
            extra = u64::from(self.extra_acked[1]);
        }
        let maximum = (self.effective_bandwidth() * EXTRA_ACKED_MAX_INTERVAL_S) as u64;
        extra.min(maximum)
    }

    /// Advance packet-timed rounds and the two-round maximum.
    fn update_bandwidth(&mut self, sample: &RateSample) -> f64 {
        self.round_start = false;
        if !sample.valid || sample.interval_ns == 0 {
            return 0.0;
        }
        if sample.delivered_at_send >= self.next_round_delivered {
            self.next_round_delivered = self.rate.delivered_total();
            self.round_count = self.round_count.saturating_add(1);
            self.round_start = true;
            self.packet_conservation = false;
            if self.rounds_since_probe != u32::MAX {
                self.rounds_since_probe = self.rounds_since_probe.saturating_add(1);
            }
        }
        let rate = (sample.delivered as f64) / ((sample.interval_ns as f64) / 1e9);
        // `locallyLimited` parity without the scheduler-limited class.
        if (!sample.app_limited || rate >= self.maximum_bandwidth())
            && rate > self.bandwidth_high[1]
        {
            self.bandwidth_high[1] = rate;
        }
        rate
    }

    /// Accumulate delivery and loss evidence within one packet round.
    fn update_latest_delivery_signals(&mut self, sample: &RateSample, rate: f64) {
        self.loss_round_start = false;
        if !sample.valid || sample.acked == 0 {
            return;
        }
        if rate > self.latest_bandwidth {
            self.latest_bandwidth = rate;
        }
        if sample.delivered > u64::from(self.latest_inflight) {
            self.latest_inflight = sample.delivered.min(u64::from(u32::MAX)) as u32;
        }
        self.loss_round_start = sample.delivered_at_send >= self.loss_round_delivered;
        if self.loss_round_start {
            self.loss_round_delivered = self.rate.delivered_total();
        }
    }

    /// Start a new loss round with the current evidence (no TLP
    /// distinction — documented deviation).
    fn advance_latest_delivery_signals(&mut self, sample: &RateSample, rate: f64) {
        if !self.loss_round_start {
            return;
        }
        self.latest_bandwidth = rate;
        self.latest_inflight = sample.delivered.min(u64::from(u32::MAX)) as u32;
    }

    /// Advance loss-avoidance lower bounds on loss-round starts.
    fn update_congestion_signals(&mut self, sample: &RateSample, rate: f64, window: u32) {
        if sample.losses != 0 {
            self.note_loss_round();
        }
        if !self.loss_round_start {
            return;
        }
        if self.loss_in_round && !self.is_probing_bandwidth() {
            if self.bandwidth_low == 0.0 {
                self.bandwidth_low = self.maximum_bandwidth();
            }
            if self.inflight_low == 0 {
                self.inflight_low = window;
            }
            let mut retained = self.bandwidth_low * (LOSS_RETAINED as f64) / SCALE;
            if self.latest_bandwidth > retained {
                retained = self.latest_bandwidth;
            }
            if retained <= 0.0 && rate > 0.0 {
                retained = rate;
            }
            self.bandwidth_low = retained;
            let mut retained_inflight =
                (u64::from(self.inflight_low) * LOSS_RETAINED / SCALE_U) as u32;
            if self.latest_inflight > retained_inflight {
                retained_inflight = self.latest_inflight;
            }
            self.inflight_low = retained_inflight;
        }
        self.loss_in_round = false;
    }

    /// Mark the current round as loss-bearing.
    fn note_loss_round(&mut self) {
        if !self.loss_in_round {
            self.loss_round_delivered = self.rate.delivered_total();
        }
        self.loss_in_round = true;
    }

    /// Exit Startup after persistent excessive-loss rounds (draft §5.5.11
    /// keeps the completion undoable).
    fn check_startup_loss(&mut self, sample: &RateSample, info: &AckInfo) {
        if self.full_bandwidth_reached {
            return;
        }
        if sample.losses != 0 && self.loss_events_in_round < LOSS_EVENT_CAP {
            self.loss_events_in_round = self.loss_events_in_round.saturating_add(1);
        }
        if self.loss_round_start
            && info.in_recovery
            && self.loss_events_in_round >= FULL_LOSS_EVENTS
            && self.inflight_too_high(sample.losses, sample.prior_in_flight)
        {
            if self.undo_bounds && self.undo_state == UndoState::None {
                self.undo_state = UndoState::Startup;
            }
            self.full_bandwidth_reached = true;
            let mut upper = self.quantize_window_at(
                self.model_window_for_bandwidth(self.maximum_bandwidth(), 1.0),
                false,
            );
            if u64::from(self.latest_inflight) > upper {
                upper = u64::from(self.latest_inflight);
            }
            self.inflight_high = clamp_u32(upper);
        }
        if self.loss_round_start {
            self.loss_events_in_round = 0;
        }
    }

    /// Detect the end of Startup's exponential growth.
    fn check_full_bandwidth(&mut self, sample: &RateSample, rate: f64) {
        if self.full_bandwidth_now || sample.app_limited || !sample.valid {
            return;
        }
        if self.full_bandwidth_reached
            && (self.mode != Bbr3Mode::ProbeBw || self.probe_phase != ProbePhase::Up)
        {
            return;
        }
        if rate >= self.full_bandwidth * FULL_BANDWIDTH_GROWTH {
            self.full_bandwidth = rate;
            self.full_rounds = 0;
            return;
        }
        if !self.round_start {
            return;
        }
        if self.full_rounds < u8::MAX {
            self.full_rounds = self.full_rounds.saturating_add(1);
        }
        if self.full_rounds >= FULL_BANDWIDTH_ROUNDS {
            self.full_bandwidth_now = true;
            self.full_bandwidth_reached = true;
        }
    }

    /// Restart Startup growth detection after an idle restart or probe
    /// re-entry (Linux `bbr_reset_full_bandwidth` parity).
    fn reset_full_bandwidth(&mut self) {
        self.full_bandwidth = 0.0;
        self.full_rounds = 0;
        self.full_bandwidth_now = false;
    }

    /// Leave Drain when inflight reaches the modeled path pipe.
    fn check_drain(&mut self, sample: &RateSample) -> u32 {
        let mut entered_drain = false;
        let gain;
        if self.mode == Bbr3Mode::Startup && self.full_bandwidth_reached {
            gain = self.pacing_gain();
            self.mode = Bbr3Mode::Drain;
            self.reset_congestion_signals();
            entered_drain = true;
        } else if self.mode != Bbr3Mode::Drain {
            return 0;
        } else {
            gain = self.pacing_gain();
        }
        let drain_target = self.quantize_window_at(
            self.model_window_for_bandwidth(self.maximum_bandwidth(), 1.0),
            false,
        );
        let mut threshold = 0;
        if entered_drain {
            threshold = clamp_u32(drain_target);
        }
        let inflight = self.packets_in_network(sample.in_flight, gain);
        if self.mode == Bbr3Mode::Drain && u64::from(inflight) <= drain_target {
            self.mode = Bbr3Mode::ProbeBw;
            self.enter_probe_phase(ProbePhase::Down);
        }
        threshold
    }

    /// Advance PROBE_BW phases and their learned upper bounds.
    fn update_probe_bandwidth(&mut self, sample: &RateSample, rate: f64, window: u32) {
        if self.adapt_upper_bounds(sample, window) {
            return;
        }
        if self.mode != Bbr3Mode::ProbeBw || self.minimum_rtt_ns == 0 {
            return;
        }
        match self.probe_phase {
            ProbePhase::Cruise => {
                if self.probe_due(window) {
                    self.enter_probe_phase(ProbePhase::Refill);
                }
            }
            ProbePhase::Refill => {
                if self.round_start {
                    self.enter_probe_phase(ProbePhase::Up);
                    self.ack_phase = AckPhase::ProbeStarting;
                    self.probe_samples = true;
                    self.reset_full_bandwidth();
                    self.full_bandwidth = rate;
                    self.raise_probe_slope(window);
                }
            }
            ProbePhase::Up => {
                let mut done = false;
                if self.previous_probe_too_high
                    && self.inflight_high != 0
                    && u64::from(
                        self.packets_in_network(sample.prior_in_flight, self.pacing_gain()),
                    ) >= u64::from(self.inflight_high)
                {
                    self.stopped_risky_probe = true;
                    done = true;
                } else if self.inflight_high != 0
                    && congestion_window_limited(window, sample.prior_in_flight, self.config.mss)
                    && window >= self.inflight_high
                {
                    self.reset_full_bandwidth();
                    self.full_bandwidth = rate;
                } else if self.full_bandwidth_now {
                    done = true;
                }
                if done {
                    self.previous_probe_too_high = false;
                    self.enter_probe_phase(ProbePhase::Down);
                }
            }
            ProbePhase::Down => {
                if self.probe_due(window) {
                    self.enter_probe_phase(ProbePhase::Refill);
                    return;
                }
                let inflight =
                    u64::from(self.packets_in_network(sample.prior_in_flight, self.pacing_gain()));
                let cruise_target = self.quantize_window_at(
                    self.model_window_for_bandwidth(self.maximum_bandwidth(), 1.0),
                    false,
                );
                if inflight <= cruise_target && inflight <= self.inflight_with_headroom() {
                    self.enter_probe_phase(ProbePhase::Cruise);
                }
            }
        }
    }

    /// Update bandwidth_hi/inflight_hi from probe feedback; returns true
    /// when a risky-probe stop forced a REFILL transition.
    fn adapt_upper_bounds(&mut self, sample: &RateSample, window: u32) -> bool {
        if !self.full_bandwidth_reached {
            return false;
        }
        if self.ack_phase == AckPhase::ProbeStarting && self.round_start {
            self.ack_phase = AckPhase::ProbeFeedback;
        }
        if self.ack_phase == AckPhase::ProbeStopping && self.round_start {
            self.probe_samples = false;
            self.ack_phase = AckPhase::Initial;
            if self.mode == Bbr3Mode::ProbeBw
                && !sample.app_limited
                && self.bandwidth_high[1] != 0.0
            {
                // Commit the second round of the two-round maximum.
                self.bandwidth_high[0] = self.bandwidth_high[1];
                self.bandwidth_high[1] = 0.0;
            }
            if self.mode == Bbr3Mode::ProbeBw
                && self.stopped_risky_probe
                && !self.previous_probe_too_high
            {
                self.enter_probe_phase(ProbePhase::Refill);
                return true;
            }
        }
        // Documented deviation: no per-transmission cookie; the
        // round-aggregate loss evidence uses the ACK-time flight as the
        // transmission-flight proxy.
        if self.inflight_too_high(sample.losses, sample.prior_in_flight) {
            if self.probe_samples {
                self.handle_inflight_too_high(sample.prior_in_flight, sample.app_limited, window);
            }
            return false;
        }
        if self.inflight_high != 0
            && u64::from(sample.prior_in_flight) > u64::from(self.inflight_high)
        {
            self.inflight_high = sample.prior_in_flight;
        }
        if self.mode == Bbr3Mode::ProbeBw && self.probe_phase == ProbePhase::Up {
            self.probe_inflight_high_upward(sample, window);
        }
        false
    }

    /// Dual-time-scale probe schedule: wall clock OR round count.
    fn probe_due(&self, window: u32) -> bool {
        let mss = self.config.mss;
        if mss < 1 {
            return false;
        }
        let mut target = self.quantize_window_at(
            self.model_window_for_bandwidth(self.effective_bandwidth(), 1.0),
            false,
        );
        if window != 0 && target > u64::from(window) {
            target = u64::from(window);
        }
        let mut rounds = target / u64::from(mss);
        if rounds == 0 {
            rounds = 1;
        }
        if rounds > u64::from(PROBE_MAXIMUM_ROUNDS) {
            rounds = u64::from(PROBE_MAXIMUM_ROUNDS);
        }
        (self.probe_started_ns != 0
            && self.last_event_ns.saturating_sub(self.probe_started_ns) > self.probe_wait_ns)
            || self.rounds_since_probe >= rounds as u32
    }

    /// Reset phase-local state; DOWN re-arms the randomized probe timer.
    fn enter_probe_phase(&mut self, phase: ProbePhase) {
        let now_ns = self.last_event_ns;
        self.probe_phase = phase;
        match phase {
            ProbePhase::Down => {
                self.reset_congestion_signals();
                self.probe_up_count = u32::MAX;
                self.pick_probe_wait(now_ns);
                self.ack_phase = AckPhase::ProbeStopping;
                self.next_round_delivered = self.rate.delivered_total();
                self.full_bandwidth_now = false;
            }
            ProbePhase::Cruise => {
                if self.inflight_low != 0
                    && self.inflight_high != 0
                    && self.inflight_low > self.inflight_high
                {
                    self.inflight_low = self.inflight_high;
                }
            }
            ProbePhase::Refill => {
                self.bandwidth_low = 0.0;
                self.inflight_low = 0;
                self.probe_up_rounds = 0;
                self.probe_up_acked = 0;
                self.stopped_risky_probe = false;
                self.ack_phase = AckPhase::Refilling;
                self.next_round_delivered = self.rate.delivered_total();
            }
            ProbePhase::Up => {
                self.probe_up_acked = 0;
            }
        }
    }

    /// Select the randomized time and round interval to Probe Up.
    fn pick_probe_wait(&mut self, now_ns: u64) {
        // `below(2)` yields 0..1, exact in u32.
        self.rounds_since_probe = self.rng.below(2, now_ns) as u32;
        self.probe_started_ns = now_ns;
        self.probe_wait_ns =
            PROBE_BASE_NS + self.rng.below(PROBE_RANDOM_NS, now_ns.saturating_add(1));
    }

    /// Increase the per-round inflight_hi growth slope.
    fn raise_probe_slope(&mut self, window: u32) {
        let mss = self.config.mss;
        if mss < 1 {
            return;
        }
        let growth = 1u64 << self.probe_up_rounds.min(30);
        if self.probe_up_rounds < 30 {
            self.probe_up_rounds += 1;
        }
        let mut count = u64::from(window) / growth;
        if count < u64::from(mss) {
            count = u64::from(mss);
        }
        self.probe_up_count = clamp_u32(count);
    }

    /// Spend ACK credit to grow inflight_hi during Probe UP.
    fn probe_inflight_high_upward(&mut self, sample: &RateSample, window: u32) {
        let mss = self.config.mss;
        if self.inflight_high == 0
            || !congestion_window_limited(window, sample.prior_in_flight, mss)
            || window < self.inflight_high
        {
            return;
        }
        if self.probe_up_count == 0 {
            self.raise_probe_slope(window);
        }
        self.probe_up_acked = self.probe_up_acked.saturating_add(u64::from(sample.acked));
        if self.probe_up_count != 0 && self.probe_up_acked >= u64::from(self.probe_up_count) {
            let groups = self.probe_up_acked / u64::from(self.probe_up_count);
            self.probe_up_acked -= groups * u64::from(self.probe_up_count);
            self.inflight_high = clamp_u32(u64::from(self.inflight_high) + groups * u64::from(mss));
        }
        if self.round_start {
            self.raise_probe_slope(window);
        }
    }

    /// Excessive-loss test: more than 5/256 of the flight lost.
    fn inflight_too_high(&self, lost: u32, inflight: u32) -> bool {
        lost != 0
            && inflight != 0
            && u64::from(lost) > u64::from(inflight) * LOSS_THRESHOLD / SCALE_U
    }

    /// Lower the model bounds after non-application-limited loss.
    fn handle_inflight_too_high(&mut self, inflight: u32, application_limited: bool, window: u32) {
        self.previous_probe_too_high = true;
        self.stopped_risky_probe = false;
        self.probe_samples = false;
        if !application_limited {
            let mut upper = u64::from(inflight);
            let mut target = self.quantize_window_at(
                self.model_window_for_bandwidth(self.effective_bandwidth(), 1.0),
                false,
            );
            if window != 0 && target > u64::from(window) {
                target = u64::from(window);
            }
            let retained_target = target * LOSS_RETAINED / SCALE_U;
            if upper < retained_target {
                upper = retained_target;
            }
            self.inflight_high = clamp_u32(upper);
        }
        if self.mode == Bbr3Mode::ProbeBw && self.probe_phase == ProbePhase::Up {
            if self.undo_bounds && self.undo_state == UndoState::None {
                self.undo_state = UndoState::ProbeUp;
            }
            self.enter_probe_phase(ProbePhase::Down);
        }
    }

    /// Whether current ACKs can raise model upper bounds.
    fn is_probing_bandwidth(&self) -> bool {
        self.mode == Bbr3Mode::Startup
            || (self.mode == Bbr3Mode::ProbeBw
                && (self.probe_phase == ProbePhase::Refill || self.probe_phase == ProbePhase::Up))
    }

    /// Start a fresh lower-bound adaptation interval.
    fn reset_congestion_signals(&mut self) {
        self.loss_in_round = false;
        self.latest_bandwidth = 0.0;
        self.latest_inflight = 0;
    }

    /// Maintain the two minimum-RTT filters and the ProbeRTT lifecycle.
    fn update_minimum_rtt(&mut self, mut window: u32, info: &AckInfo) -> u32 {
        let now_ns = info.now_ns;
        let probe_expired = self.probe_rtt_minimum_ns != 0
            && now_ns.saturating_sub(self.probe_rtt_stamp_ns) > PROBE_RTT_WINDOW_NS;
        let minimum_expired = self.minimum_rtt_ns != 0
            && now_ns.saturating_sub(self.minimum_rtt_stamp_ns) > MIN_RTT_WINDOW_NS;
        // Documented deviation: no `ack_delayed` flag reaches the
        // controller yet; the runt-sample gate is inert (C.4c refinement).
        if let Some(rtt) = info.rtt_ns.filter(|rtt| *rtt > 0)
            && (self.probe_rtt_minimum_ns == 0 || rtt < self.probe_rtt_minimum_ns || probe_expired)
        {
            self.probe_rtt_minimum_ns = rtt;
            self.probe_rtt_stamp_ns = now_ns;
        }
        if self.probe_rtt_minimum_ns > 0
            && (self.minimum_rtt_ns == 0
                || self.probe_rtt_minimum_ns <= self.minimum_rtt_ns
                || minimum_expired)
        {
            self.minimum_rtt_ns = self.probe_rtt_minimum_ns;
            self.minimum_rtt_stamp_ns = self.probe_rtt_stamp_ns;
        }
        if probe_expired && !self.idle_restart && self.mode != Bbr3Mode::ProbeRtt {
            self.mode = Bbr3Mode::ProbeRtt;
            self.save_window(window);
            self.probe_done_ns = 0;
            self.probe_round = false;
            self.ack_phase = AckPhase::ProbeStopping;
            self.next_round_delivered = self.rate.delivered_total();
        }
        if self.mode != Bbr3Mode::ProbeRtt {
            return window;
        }
        self.request_app_limited = true;
        let minimum = MINIMUM_CWND_MSS.saturating_mul(self.config.mss);
        let mut probe_target = clamp_u32(
            self.model_window_for_bandwidth(self.effective_bandwidth(), PROBE_RTT_WINDOW_GAIN),
        );
        if probe_target < minimum {
            probe_target = minimum;
        }
        if self.probe_done_ns == 0 && info.flight_bytes <= probe_target {
            self.probe_done_ns = now_ns + PROBE_RTT_DURATION_NS;
            self.probe_round = false;
            self.next_round_delivered = self.rate.delivered_total();
        } else if self.probe_done_ns != 0 && self.round_start {
            self.probe_round = true;
        }
        if self.probe_done_ns != 0 && self.probe_round && now_ns >= self.probe_done_ns {
            self.probe_rtt_stamp_ns = now_ns;
            if window < self.prior_window {
                window = self.prior_window;
            }
            self.exit_probe_rtt();
        }
        window
    }

    /// Restore Startup or ProbeBW after the measurement interval.
    fn exit_probe_rtt(&mut self) {
        self.bandwidth_low = 0.0;
        self.inflight_low = 0;
        if self.full_bandwidth_reached {
            self.mode = Bbr3Mode::ProbeBw;
            self.enter_probe_phase(ProbePhase::Down);
            self.enter_probe_phase(ProbePhase::Cruise);
            return;
        }
        self.mode = Bbr3Mode::Startup;
    }

    /// ACK growth, recovery conservation, and model bounds.
    fn set_congestion_window(
        &mut self,
        mut window: u32,
        sample: &RateSample,
        info: &AckInfo,
    ) -> u32 {
        let mss = self.config.mss;
        let minimum = MINIMUM_CWND_MSS.saturating_mul(mss);
        if sample.acked != 0 {
            if sample.losses != 0 {
                let losses = u64::from(sample.losses);
                if losses >= u64::from(window) {
                    window = mss;
                } else {
                    window -= sample.losses;
                }
            }
            if self.loss_recovery && !info.in_recovery {
                self.loss_recovery = false;
                if window < self.prior_window {
                    window = self.prior_window;
                }
            }
            if info.in_recovery && !self.recovery {
                self.recovery = true;
                self.packet_conservation = true;
                self.next_round_delivered = self.rate.delivered_total();
                window = grow_congestion_window(sample.in_flight, sample.acked);
            } else if !info.in_recovery && self.recovery {
                self.recovery = false;
                self.packet_conservation = false;
                if window < self.prior_window {
                    window = self.prior_window;
                }
            }
            if self.packet_conservation {
                let conserved = grow_congestion_window(sample.in_flight, sample.acked);
                if window < conserved {
                    window = conserved;
                }
            } else if self.mode != Bbr3Mode::ProbeRtt {
                let mut target = self.model_window(self.congestion_window_gain());
                target = target.saturating_add(self.ack_aggregation_window());
                target = self.quantize_window(target);
                if self.full_bandwidth_reached {
                    let grown = grow_congestion_window(window, sample.acked);
                    window = if u64::from(grown) > target {
                        clamp_u32(target)
                    } else {
                        grown
                    };
                } else if u64::from(window) < target
                    || u64::from(window) < 2 * self.initial_window()
                {
                    window = grow_congestion_window(window, sample.acked);
                }
            }
        }
        if window < minimum {
            window = minimum;
        }
        window = clamp_u32(self.bound_window(u64::from(window)));
        if self.mode == Bbr3Mode::ProbeRtt {
            let mut probe_target = clamp_u32(
                self.model_window_for_bandwidth(self.effective_bandwidth(), PROBE_RTT_WINDOW_GAIN),
            );
            if probe_target < minimum {
                probe_target = minimum;
            }
            if window > probe_target {
                window = probe_target;
            }
        }
        window
    }

    /// Seed the high-gain initial-window pacing estimate.
    fn initialize_pacing_rate(&mut self, window: u32, srtt_ns: u64) {
        let round_trip = if srtt_ns == 0 {
            1e-3
        } else {
            self.has_seen_rtt = true;
            (srtt_ns as f64) / 1e9
        };
        self.pacing_rate = f64::from(window) / round_trip * STARTUP_PACING_GAIN * PACING_MARGIN;
    }

    /// Apply the mode gain and the one-percent pacing margin.
    fn set_pacing_rate(&mut self, window: u32, srtt_ns: u64) {
        if !self.has_seen_rtt && srtt_ns > 0 {
            self.initialize_pacing_rate(window, srtt_ns);
        }
        let bandwidth = self.effective_bandwidth();
        if bandwidth <= 0.0 {
            return;
        }
        let rate = bandwidth * self.pacing_gain() * PACING_MARGIN;
        if self.pacing_rate == 0.0 || self.full_bandwidth_reached || rate > self.pacing_rate {
            self.pacing_rate = rate;
        }
    }

    /// Remember a usable cwnd before recovery or ProbeRTT reduction.
    fn save_window(&mut self, window: u32) {
        // Outside a protected episode the checkpoint always overwrites;
        // inside one it only grows (Linux saveWindow parity).
        let protected = self.recovery || self.loss_recovery || self.mode == Bbr3Mode::ProbeRtt;
        if !protected || window > self.prior_window {
            self.prior_window = window;
        }
    }

    /// BBR draft §5.5.11 checkpoint: model bounds before recoverable loss.
    fn checkpoint_bounds(&mut self) {
        self.undo_bounds = true;
        self.undo_state = UndoState::None;
        self.undo_bandwidth_low = self.bandwidth_low;
        self.undo_inflight_low = self.inflight_low;
        self.undo_inflight_high = self.inflight_high;
    }

    /// Full ACK pipeline on one rate sample.
    fn on_rate_sample(&mut self, mut window: u32, sample: &RateSample, info: &AckInfo) -> u32 {
        let rate = self.update_bandwidth(sample);
        self.update_latest_delivery_signals(sample, rate);
        self.update_congestion_signals(sample, rate, window);
        self.update_ack_aggregation(sample, window);
        self.check_startup_loss(sample, info);
        self.check_full_bandwidth(sample, rate);
        let threshold = self.check_drain(sample);
        self.update_probe_bandwidth(sample, rate, window);
        window = self.update_minimum_rtt(window, info);
        if sample.delivered > 0 {
            self.idle_restart = false;
        }
        self.set_pacing_rate(window, info.srtt_ns);
        window = self.set_congestion_window(window, sample, info);
        self.advance_latest_delivery_signals(sample, rate);
        if threshold != 0 {
            self.ssthresh = threshold;
        }
        window
    }

    /// Track excess ACKed bytes over the expected delivery rate.
    fn update_ack_aggregation(&mut self, sample: &RateSample, window: u32) {
        if !sample.valid || sample.acked == 0 || self.config.mss < 1 {
            return;
        }
        if self.round_start {
            let age = if self.full_bandwidth_reached {
                EXTRA_ACKED_WINDOW
            } else {
                1
            };
            self.extra_acked_rounds = self.extra_acked_rounds.saturating_add(1);
            if self.extra_acked_rounds >= age {
                self.extra_acked_rounds = 0;
                self.extra_acked_index ^= 1;
                self.extra_acked[self.extra_acked_index] = 0;
            }
        }
        if self.ack_epoch_stamp_ns == 0 {
            self.ack_epoch_stamp_ns = sample.ack_time_ns;
        }
        let elapsed = ((sample.ack_time_ns.saturating_sub(self.ack_epoch_stamp_ns)) as f64) / 1e9;
        let mut expected = (self.effective_bandwidth() * elapsed) as u64;
        let maximum_epoch_bytes = (1u64 << 20) * u64::from(self.config.mss);
        if self.ack_epoch_bytes <= expected
            || self.ack_epoch_bytes + u64::from(sample.acked) >= maximum_epoch_bytes
        {
            self.ack_epoch_bytes = 0;
            self.ack_epoch_stamp_ns = sample.ack_time_ns;
            expected = 0;
        }
        self.ack_epoch_bytes += u64::from(sample.acked);
        if self.ack_epoch_bytes >= maximum_epoch_bytes {
            self.ack_epoch_bytes = maximum_epoch_bytes - 1;
        }
        // The window clamp keeps `extra` within the u32 range.
        let mut extra = self.ack_epoch_bytes - expected;
        if extra > u64::from(window) {
            extra = u64::from(window);
        }
        if extra as u32 > self.extra_acked[self.extra_acked_index] {
            self.extra_acked[self.extra_acked_index] = extra as u32;
        }
    }
}

impl CongestionControl for Bbr3 {
    fn on_send(&mut self, info: &SendInfo) {
        self.last_event_ns = info.now_ns;
        self.rate.on_send(info.now_ns, info.flight_bytes);
        if info.flight_bytes == 0 {
            // Empty pipe: idle-restart handling (Linux CA_EVENT_TX_START
            // parity); the ACK-aggregation epoch always resets here.
            if self.application_limited {
                self.idle_restart = true;
                if self.mode == Bbr3Mode::ProbeBw && self.maximum_bandwidth() > 0.0 {
                    self.pacing_rate = self.effective_bandwidth() * PACING_MARGIN;
                }
            }
            self.ack_epoch_stamp_ns = info.now_ns;
            self.ack_epoch_bytes = 0;
            if self.idle_restart
                && self.mode == Bbr3Mode::ProbeRtt
                && self.probe_done_ns != 0
                && info.now_ns >= self.probe_done_ns
            {
                self.probe_rtt_stamp_ns = info.now_ns;
                if self.window < self.prior_window {
                    self.window = self.prior_window;
                }
                self.exit_probe_rtt();
            }
        }
    }

    fn on_ack(&mut self, info: &AckInfo) -> u32 {
        self.last_event_ns = info.now_ns;
        self.request_app_limited = false;
        self.application_limited = info.app_limited;
        if !congestion_window_limited(self.window, info.flight_bytes, self.config.mss) {
            self.rate.mark_app_limited(info.flight_bytes);
        }
        self.rate.note_loss(info.lost_bytes);
        let mut sample = self.rate.on_ack(
            info.now_ns,
            info.delivered_bytes,
            info.acked_bytes,
            info.flight_bytes,
            self.minimum_rtt_ns,
        );
        // mipstack `priorInFlight` is the flight before ACK processing;
        // AckInfo.flight_bytes carries exactly that quantity.
        sample.prior_in_flight = info.flight_bytes;
        let window = self.window;
        let window = self.on_rate_sample(window, &sample, info);
        self.window = window;
        window
    }

    fn on_loss(&mut self, info: &LossInfo) -> u32 {
        self.last_event_ns = info.now_ns;
        self.save_window(self.window);
        // Startup loss-round evidence for the v3 loss-exit rule.
        self.note_loss_round();
        self.rate.note_loss(info.lost_bytes);
        // Timer-declared loss must not repeat in the next ACK sample.
        self.rate.consume_losses_now();
        self.window
    }

    fn on_ecn(&mut self, _info: &EcnInfo) -> u32 {
        // Classic ECE enters transport recovery; the BBRv3 low-latency
        // ECN alpha model is deliberately not implemented.
        self.save_window(self.window);
        self.window
    }

    fn on_timeout(&mut self, info: &TimeoutInfo) -> u32 {
        self.last_event_ns = info.now_ns;
        self.save_window(self.window);
        self.recovery = false;
        self.loss_recovery = true;
        self.packet_conservation = false;
        self.reset_full_bandwidth();
        // RTO: cwnd resets to one SMSS (consolidated ownership — see the
        // module deviation list).
        self.window = self.config.mss;
        self.window
    }

    /// Linux `CA_EVENT_TLP_RECOVERY` (mipstack `bbr3 onTailLossProbeRecovered`
    /// parity, C.7e e-1a): the acknowledged tail probe proves the original
    /// tail was lost. The delivery state is already synced - the resolving
    /// ACK rode `on_ack` before the probe cleared - so what remains is the
    /// loss-round evidence and the excessive-loss test on the probe bytes.
    fn on_tail_loss_probe_recovered(&mut self, info: &TlpRecoveredInfo) -> u32 {
        self.last_event_ns = info.now_ns;
        // Loss-round evidence for the v3 loss-exit rule (mipstack
        // `noteLossRound`).
        self.note_loss_round();
        if !self.probe_samples || info.probe_bytes == 0 {
            return self.window;
        }
        // Excessive-loss test on the probe volume (mipstack
        // `inflightTooHigh(event.PacketBytes, latestInflight + bytes)`).
        let inflight = self.latest_inflight.saturating_add(info.probe_bytes);
        if self.inflight_too_high(info.probe_bytes, inflight) {
            self.handle_inflight_too_high(inflight, info.app_limited, self.window);
        }
        self.window
    }

    fn save_recovery(&mut self) {
        self.checkpoint_bounds();
        self.save_window(self.window);
    }

    fn restore_recovery(&mut self) {
        if !self.undo_bounds {
            return;
        }
        // Draft §5.5.11: restart loss-terminated probing without rolling
        // back delivery filters. Phase timers key on the newest event
        // timestamp (enter_probe_phase reads last_event_ns).
        self.reset_full_bandwidth();
        self.recovery = false;
        self.loss_recovery = false;
        self.packet_conservation = false;
        self.loss_in_round = false;
        self.loss_events_in_round = 0;
        self.bandwidth_low = wider_float(self.bandwidth_low, self.undo_bandwidth_low);
        self.inflight_low = wider_u32(self.inflight_low, self.undo_inflight_low);
        self.inflight_high = wider_u32(self.inflight_high, self.undo_inflight_high);
        self.undo_bounds = false;
        match self.undo_state {
            UndoState::Startup => {
                self.full_bandwidth_reached = false;
                if self.mode != Bbr3Mode::ProbeRtt {
                    self.mode = Bbr3Mode::Startup;
                }
            }
            UndoState::ProbeUp => {
                self.previous_probe_too_high = false;
                if self.mode != Bbr3Mode::ProbeRtt
                    && (self.mode != Bbr3Mode::ProbeBw || self.probe_phase != ProbePhase::Up)
                {
                    self.mode = Bbr3Mode::ProbeBw;
                    self.enter_probe_phase(ProbePhase::Refill);
                }
            }
            UndoState::None => {}
        }
        self.undo_state = UndoState::None;
        if self.window < self.prior_window {
            self.window = self.prior_window;
        }
        // Draft §5.6.4.4/.7: bound the restored cwnd by the model.
        let mut window = self.bound_window(u64::from(self.window));
        if self.mode == Bbr3Mode::ProbeRtt {
            let minimum = MINIMUM_CWND_MSS.saturating_mul(self.config.mss);
            let mut probe_target = clamp_u32(
                self.model_window_for_bandwidth(self.effective_bandwidth(), PROBE_RTT_WINDOW_GAIN),
            );
            if probe_target < minimum {
                probe_target = minimum;
            }
            if window > u64::from(probe_target) {
                window = u64::from(probe_target);
            }
        }
        self.window = clamp_u32(window);
        self.set_pacing_rate(self.window, 0);
    }

    fn cwnd(&self) -> u32 {
        self.window
    }

    fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    fn pacing_rate(&self) -> f64 {
        self.pacing_rate
    }

    fn app_limited_hint(&self) -> bool {
        self.request_app_limited
    }

    fn name(&self) -> &'static str {
        "bbr3"
    }

    fn state_name(&self) -> &'static str {
        if self.mode == Bbr3Mode::ProbeBw {
            self.probe_phase.as_str()
        } else {
            self.mode.as_str()
        }
    }
}

/// Combine optional integer bounds by choosing the less restrictive.
fn wider_u32(left: u32, right: u32) -> u32 {
    if left == 0 || right == 0 {
        return 0;
    }
    left.max(right)
}

/// Combine optional floating bounds by choosing the larger.
fn wider_float(left: f64, right: f64) -> f64 {
    if left == 0.0 || right == 0.0 {
        return 0.0;
    }
    left.max(right)
}

/// Saturate a byte count at the controller API width.
fn clamp_u32(value: u64) -> u32 {
    value.min(u64::from(MAX_WINDOW)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::congestion::CongestionControl;

    const MSS: u32 = 1000;

    fn config() -> CongestionConfig {
        CongestionConfig::try_new(MSS, 10).expect("valid config")
    }

    fn bbr3() -> Bbr3 {
        Bbr3::new(&config())
    }

    fn send(now_ns: u64, flight: u32) -> SendInfo {
        SendInfo {
            now_ns,
            bytes: MSS,
            flight_bytes: flight,
        }
    }

    // ── Tail-loss-probe recovery (C.7e e-1a) ──────────────────────

    #[test]
    fn tlp_recovery_feeds_the_loss_round_and_the_inflight_test() {
        // mipstack `bbr3 onTailLossProbeRecovered` parity: the
        // acknowledged tail probe is loss-round evidence; with probe
        // samples on, the probe volume runs the excessive-loss test
        // against the latest inflight.
        let mut b = bbr3();
        let window = b.window;
        b.probe_samples = true;
        b.latest_inflight = 100;
        let out = b.on_tail_loss_probe_recovered(&TlpRecoveredInfo {
            now_ns: 1_000_000,
            probe_bytes: 1000,
            flight_bytes: 100,
            app_limited: false,
        });
        // 1000 lost of 1100 inflight: far above the 5/256 threshold -
        // the bounds lower, the window itself stays (recovery evidence
        // is not a window event).
        assert_eq!(out, window);
        assert!(b.previous_probe_too_high);
        assert!(!b.probe_samples);
    }

    #[test]
    fn tlp_recovery_without_probe_samples_only_notes_the_round() {
        // Fresh controller (probe_samples false): the inflight test is
        // skipped, the window stands (mipstack 8863-8865 guard).
        let mut b = bbr3();
        let window = b.window;
        let out = b.on_tail_loss_probe_recovered(&TlpRecoveredInfo {
            now_ns: 1_000_000,
            probe_bytes: 1000,
            flight_bytes: 100,
            app_limited: false,
        });
        assert_eq!(out, window);
        assert!(!b.previous_probe_too_high);
    }

    #[test]
    fn tlp_recovery_with_zero_bytes_is_inert() {
        // A zero-volume probe carries nothing to test (mipstack guard
        // `event.PacketBytes <= 0`).
        let mut b = bbr3();
        let window = b.window;
        b.probe_samples = true;
        b.latest_inflight = 10;
        let out = b.on_tail_loss_probe_recovered(&TlpRecoveredInfo {
            now_ns: 1_000_000,
            probe_bytes: 0,
            flight_bytes: 10,
            app_limited: false,
        });
        assert_eq!(out, window);
        assert!(!b.previous_probe_too_high);
    }

    // Full-flight ACK (congestion-limited), optional RTT sample.
    fn ack(now_ns: u64, acked: u32, delivered: u32, rtt_ns: Option<u64>) -> AckInfo {
        AckInfo {
            now_ns,
            ack_seq: 0,
            send_next: 0,
            acked_bytes: acked,
            delivered_bytes: delivered,
            flight_bytes: u32::MAX,
            lost_bytes: 0,
            rtt_ns,
            srtt_ns: rtt_ns.unwrap_or(0),
            in_recovery: false,
            app_limited: false,
        }
    }

    #[test]
    fn starts_in_startup_with_down_phase_default() {
        let b = bbr3();
        assert_eq!(b.mode(), Bbr3Mode::Startup);
        assert_eq!(b.probe_phase(), ProbePhase::Down);
        assert_eq!(b.cwnd(), 10 * MSS);
        assert_eq!(b.state_name(), "STARTUP");
        assert_eq!(b.name(), "bbr3");
        assert_eq!(b.pacing_rate(), 0.0);
        // The initial probe slope sentinel matches the reference.
        assert_eq!(b.probe_up_count, u32::MAX);
    }

    #[test]
    fn pacing_gain_follows_mode_and_phase() {
        let mut b = bbr3();
        assert!((b.pacing_gain() - 710.0 / 256.0).abs() < 1e-12);
        b.mode = Bbr3Mode::Drain;
        assert!((b.pacing_gain() - 88.0 / 256.0).abs() < 1e-12);
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        assert!((b.pacing_gain() - 1.25).abs() < 1e-12);
        b.probe_phase = ProbePhase::Down;
        assert!((b.pacing_gain() - 232.0 / 256.0).abs() < 1e-12);
        b.probe_phase = ProbePhase::Cruise;
        assert_eq!(b.pacing_gain(), 1.0);
        b.mode = Bbr3Mode::ProbeRtt;
        assert_eq!(b.pacing_gain(), 1.0);
    }

    #[test]
    fn window_gain_follows_mode_and_phase() {
        let mut b = bbr3();
        assert_eq!(b.congestion_window_gain(), 2.0);
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        assert_eq!(b.congestion_window_gain(), 2.25);
        b.probe_phase = ProbePhase::Cruise;
        assert_eq!(b.congestion_window_gain(), 2.0);
        b.mode = Bbr3Mode::ProbeRtt;
        assert_eq!(b.congestion_window_gain(), 0.5);
    }

    #[test]
    fn model_window_uses_initial_window_without_rtt() {
        let b = bbr3();
        // No RTT sample: the BDP fallback is the MSS-scaled initial window.
        assert_eq!(b.model_window(2.0), 10 * u64::from(MSS));
        // The seven-bit Linux cap holds.
        let wide = CongestionConfig::try_new(MSS, 200).expect("valid");
        let b2 = Bbr3::new(&wide);
        assert_eq!(b2.initial_window_mss, 127);
        assert_eq!(b2.model_window(1.0), 127 * u64::from(MSS));
    }

    #[test]
    fn model_window_scales_bdp() {
        let mut b = bbr3();
        b.minimum_rtt_ns = 50_000_000;
        b.bandwidth_high = [10_000_000.0, 0.0];
        // 10 MB/s × 50ms × 2 = 1 MB.
        assert_eq!(b.model_window(2.0), 1_000_000);
        // Zero bandwidth is inert.
        b.bandwidth_high = [0.0, 0.0];
        assert_eq!(b.model_window(2.0), 0);
    }

    #[test]
    fn quantize_window_applies_allowances_and_floor() {
        let b = bbr3();
        // pacing_rate = 0 -> quantum = mss; the three-quantum host budget
        // is a FLOOR: target 0 lifts to max(3 MSS, 4 MSS) = 4 MSS.
        assert_eq!(b.quantize_window_at(0, false), 4 * u64::from(MSS));
        // Probe UP adds two MSS after the floor.
        let up = b.quantize_window_at(4 * u64::from(MSS), true);
        assert_eq!(up, 6 * u64::from(MSS));
        // A large target keeps its value (the budget never adds).
        assert_eq!(b.quantize_window_at(100_000, false), 100_000);
    }

    #[test]
    fn bound_window_caps_per_phase() {
        let mut b = bbr3();
        b.inflight_high = 20 * MSS;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        // UP/DOWN cap at inflight_hi.
        assert_eq!(b.bound_window(30 * u64::from(MSS)), 20 * u64::from(MSS));
        b.probe_phase = ProbePhase::Cruise;
        // CRUISE caps at inflight_hi minus the 38/256 headroom.
        let headroom = 20 * u64::from(MSS) * INFLOW_HEADROOM / 256;
        assert_eq!(
            b.bound_window(30 * u64::from(MSS)),
            20 * u64::from(MSS) - headroom
        );
        // inflight_lo tightens further.
        b.inflight_low = 12 * MSS;
        assert_eq!(b.bound_window(30 * u64::from(MSS)), 12 * u64::from(MSS));
        // The cap floors at four MSS even when every bound is open.
        b.inflight_low = 2 * MSS;
        b.inflight_high = 0;
        assert_eq!(b.bound_window(u64::from(MAX_WINDOW)), 4 * u64::from(MSS));
    }

    #[test]
    fn inflight_with_headroom_floors_at_one_mss() {
        let mut b = bbr3();
        // Unknown upper bound: no cap.
        assert_eq!(b.inflight_with_headroom(), u64::from(MAX_WINDOW));
        // A tiny inflight_hi would yield a sub-MSS headroom; the floor
        // keeps it at one MSS, and the result never drops below 4 MSS.
        b.inflight_high = 5 * MSS;
        // headroom = max(5·38/256, 1 MSS) = 1 MSS -> upper = 4 MSS.
        assert_eq!(b.inflight_with_headroom(), 4 * u64::from(MSS));
    }

    #[test]
    fn bandwidth_model_takes_two_round_maximum() {
        let mut b = bbr3();
        // Valid samples feed bandwidth_high[1]; app-limited samples only
        // raise it when they beat the current maximum.
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: u32::MAX,
            prior_in_flight: u32::MAX,
        };
        b.update_bandwidth(&sample);
        assert_eq!(b.bandwidth_high[1], 100_000.0);
        assert_eq!(b.maximum_bandwidth(), 100_000.0);
        // A lower non-app-limited sample does not lower the slot.
        let lower = RateSample {
            rate: 50_000.0,
            delivered: 500,
            ..sample
        };
        b.update_bandwidth(&lower);
        assert_eq!(b.bandwidth_high[1], 100_000.0);
        // An app-limited lower sample is ignored entirely.
        let mut limited = lower;
        limited.app_limited = true;
        b.update_bandwidth(&limited);
        assert_eq!(b.bandwidth_high[1], 100_000.0);
        // The second slot commits only at the probe-stop boundary.
        b.bandwidth_high[0] = b.bandwidth_high[1];
        b.bandwidth_high[1] = 0.0;
        assert_eq!(b.maximum_bandwidth(), 100_000.0);
    }

    #[test]
    fn round_tracking_keys_on_delivery_marker() {
        let mut b = bbr3();
        // The marker below the round anchor does not rotate.
        b.next_round_delivered = 100;
        let sample = RateSample {
            valid: true,
            delivered: 100,
            interval_ns: 10_000_000,
            rate: 10_000.0,
            acked: 100,
            ack_time_ns: 10_000_000,
            delivered_at_send: 50,
            app_limited: false,
            losses: 0,
            in_flight: u32::MAX,
            prior_in_flight: u32::MAX,
        };
        b.update_bandwidth(&sample);
        assert!(!b.round_start);
        // A marker past the anchor rotates the round.
        b.next_round_delivered = 10;
        let rotating = RateSample {
            delivered_at_send: 500,
            ..sample
        };
        b.update_bandwidth(&rotating);
        assert!(b.round_start);
        assert_eq!(b.round_count, 1);
        // The anchor advances to the estimator's cumulative delivery.
        assert_eq!(b.next_round_delivered, b.rate.delivered_total());
    }

    #[test]
    fn loss_avoidance_retains_lower_bounds() {
        let mut b = bbr3();
        // Established model outside probing.
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Cruise;
        b.bandwidth_high = [1_000_000.0, 0.0];
        b.loss_in_round = true;
        b.loss_round_start = true;
        b.latest_bandwidth = 600_000.0;
        b.latest_inflight = 9_000;
        let sample = RateSample {
            valid: true,
            delivered: 100,
            interval_ns: 10_000_000,
            rate: 900_000.0,
            acked: 100,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: u32::MAX,
            prior_in_flight: u32::MAX,
        };
        b.update_congestion_signals(&sample, 900_000.0, 10_000);
        // bandwidth_low = max(1M·180/256 = 703_125, latest 600k).
        assert!((b.bandwidth_low - 703_125.0).abs() < 1.0);
        // inflight_low = max(10000·180/256, latest 9000) = 9000.
        assert_eq!(b.inflight_low, 9_000);
        assert!(!b.loss_in_round);
        // Effective bandwidth honors the lower bound.
        assert!((b.effective_bandwidth() - 703_125.0).abs() < 1.0);
    }

    #[test]
    fn startup_loss_exit_after_six_events() {
        let mut b = bbr3();
        b.full_bandwidth_reached = false;
        // Reference sequence (checkStartupLoss parity): the first sample
        // of a loss round opens it (the counter resets after the check);
        // the samples inside the round accumulate loss events; the NEXT
        // round start carrying the recovery exit fires the six-event
        // threshold.
        for round in 0..8u64 {
            let mut info = ack(10_000_000 + 100_000_000 * round, MSS, MSS, None);
            info.in_recovery = round == 7;
            let sample = RateSample {
                valid: true,
                delivered: 1000,
                interval_ns: 10_000_000,
                rate: 100_000.0,
                acked: 1000,
                ack_time_ns: info.now_ns,
                delivered_at_send: 0,
                app_limited: false,
                losses: 500,
                in_flight: 1000,
                prior_in_flight: 1000,
            };
            // losses 500 > 1000·5/256 = 19: excessive.
            b.loss_round_start = round == 0 || round == 7;
            b.check_startup_loss(&sample, &info);
        }
        // The recovery flag on the eighth sample completes Startup.
        assert!(b.full_bandwidth_reached);
        // No bandwidth model: inflight_hi takes the quantized initial
        // window (latest_inflight stays zero in the direct call).
        assert_eq!(b.inflight_high, 10 * MSS);
    }

    #[test]
    fn excessive_loss_lowers_inflight_high_and_exits_up() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        b.inflight_high = 20 * MSS;
        b.probe_samples = true;
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 500,
            in_flight: 1000,
            prior_in_flight: 1000,
        };
        // 500 > 1000·5/256: excessive loss during the probe.
        b.adapt_upper_bounds(&sample, 10_000);
        assert!(b.previous_probe_too_high);
        assert!(!b.probe_samples);
        // inflight_hi = max(1000, target·180/256).
        assert!(b.inflight_high >= 1000);
        // UP exits to DOWN.
        assert_eq!(b.probe_phase, ProbePhase::Down);
    }

    #[test]
    fn probe_up_grows_inflight_high_with_credit() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        b.inflight_high = 10 * MSS;
        b.probe_up_count = MSS; // one MSS of ACK credit per group
        // Window-limited at a flight one MSS below cwnd: the observation
        // path first lifts inflight_hi to the ACK-time flight (12 MSS),
        // then the credit path adds two groups (2500 acked / 1000).
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 2500,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: u32::MAX,
            prior_in_flight: 12 * MSS,
        };
        b.adapt_upper_bounds(&sample, 12 * MSS);
        assert_eq!(b.inflight_high, 14 * MSS);
        // Window below the upper bound does not grow it further.
        b.probe_up_acked = 0;
        b.window = 5 * MSS;
        b.probe_up_count = MSS;
        let below = RateSample {
            prior_in_flight: 5 * MSS,
            ..sample
        };
        b.adapt_upper_bounds(&below, 5_000);
        assert_eq!(b.inflight_high, 14 * MSS);
    }

    #[test]
    fn probe_slope_doubles_per_round() {
        let mut b = bbr3();
        b.raise_probe_slope(8000);
        // growth = 1 << 0 -> count = 8000, slope now 1.
        assert_eq!(b.probe_up_count, 8000);
        assert_eq!(b.probe_up_rounds, 1);
        b.raise_probe_slope(8000);
        assert_eq!(b.probe_up_count, 4000);
        b.raise_probe_slope(1000);
        // Floor of one MSS holds.
        assert_eq!(b.probe_up_count, MSS);
    }

    #[test]
    fn probe_due_uses_dual_time_scale() {
        let mut b = bbr3();
        b.minimum_rtt_ns = 10_000_000;
        b.bandwidth_high = [1_000_000.0, 0.0];
        // target = 1 MB/s × 10ms = 10 KB -> rounds = 10.
        b.probe_started_ns = 1_000_000_000;
        b.probe_wait_ns = PROBE_BASE_NS;
        b.last_event_ns = 1_500_000_000;
        b.rounds_since_probe = 3;
        // Wall clock not due, rounds not due.
        assert!(!b.probe_due(10_000));
        // Wall clock due.
        b.last_event_ns = 3_500_000_000;
        assert!(b.probe_due(10_000));
        // Round count due without wall clock.
        b.last_event_ns = 1_500_000_000;
        b.rounds_since_probe = 10;
        assert!(b.probe_due(10_000));
    }

    #[test]
    fn pick_probe_wait_randomizes_within_bounds() {
        let mut b = bbr3();
        for seed in 1..8u64 {
            b.rng = CycleRandom::new(seed * 7919);
            b.pick_probe_wait(1_000_000_000);
            assert!(b.rounds_since_probe < 2);
            assert!(b.probe_wait_ns >= PROBE_BASE_NS);
            assert!(b.probe_wait_ns < PROBE_BASE_NS + PROBE_RANDOM_NS);
        }
    }

    #[test]
    fn probe_rtt_lifecycle_caps_and_restores() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Cruise;
        b.window = 30 * MSS;
        // Seed the five-second filter.
        b.probe_rtt_minimum_ns = 20_000_000;
        b.probe_rtt_stamp_ns = 1_000_000_000;
        b.minimum_rtt_ns = 20_000_000;
        b.minimum_rtt_stamp_ns = 1_000_000_000;
        // Six seconds later without a sample: ProbeRTT entry.
        let info = ack(7_000_000_000, 0, 0, None);
        let window = b.update_minimum_rtt(30 * MSS, &info);
        assert_eq!(b.mode, Bbr3Mode::ProbeRtt);
        assert_eq!(b.prior_window, 30 * MSS);
        // The entry keeps the window; set_congestion_window applies the
        // 0.5·BDP target with the floor (no bandwidth model: 4 MSS).
        assert_eq!(window, 30 * MSS);
        let zero = RateSample {
            valid: false,
            delivered: 0,
            interval_ns: 0,
            rate: 0.0,
            acked: 0,
            ack_time_ns: info.now_ns,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: u32::MAX,
            prior_in_flight: u32::MAX,
        };
        let capped = b.set_congestion_window(30 * MSS, &zero, &info);
        assert_eq!(capped, 4 * MSS);
        assert!(b.app_limited_hint());
        // Drain to the target, then complete after 200ms + a round.
        let mut drained = ack(7_100_000_000, 0, 0, None);
        drained.flight_bytes = 4 * MSS;
        b.update_minimum_rtt(4 * MSS, &drained);
        assert_ne!(b.probe_done_ns, 0);
        // A round boundary after the duration exits ProbeRTT.
        let exit = ack(7_400_000_000, MSS, MSS, Some(20_000_000));
        b.round_start = true;
        let window = b.update_minimum_rtt(4 * MSS, &exit);
        assert_eq!(b.mode, Bbr3Mode::ProbeBw);
        assert_eq!(b.probe_phase, ProbePhase::Cruise);
        assert_eq!(window, 30 * MSS);
    }

    #[test]
    fn timeout_resets_window_and_arms_loss_recovery() {
        let mut b = bbr3();
        b.window = 20 * MSS;
        let after = b.on_timeout(&TimeoutInfo { now_ns: 1_000_000 });
        assert_eq!(after, MSS);
        assert!(b.loss_recovery);
        assert!(!b.recovery);
        assert!(!b.packet_conservation);
        assert_eq!(b.prior_window, 20 * MSS);
    }

    #[test]
    fn recovery_entry_uses_packet_conservation() {
        let mut b = bbr3();
        b.window = 20 * MSS;
        let mut info = ack(1_000_000, 2 * MSS, 2 * MSS, None);
        info.in_recovery = true;
        info.flight_bytes = 5 * MSS;
        // Seed a rate sample so the pipeline runs on valid data.
        b.rate.on_send(500_000, 5 * MSS);
        b.rate.on_ack(900_000, 2 * MSS, 2 * MSS, 5 * MSS, 0);
        let window = b.on_ack(&info);
        assert!(b.recovery);
        assert!(b.packet_conservation);
        // conserved = flight(5 MSS) + acked(2 MSS) = 7 MSS at minimum.
        assert!(window >= 7 * MSS);
    }

    #[test]
    fn undo_checkpoint_round_trips_bounds() {
        let mut b = bbr3();
        b.bandwidth_low = 500_000.0;
        // An unlearned lower bound (0 = no cap) keeps the checkpoint
        // window unbounded through the restore.
        b.inflight_low = 0;
        b.inflight_high = 20 * MSS;
        // save_window checkpoints the CURRENT window as prior_window.
        b.window = 19 * MSS;
        b.save_recovery();
        // Loss damages the window and the upper bound.
        b.window = 10 * MSS;
        b.inflight_high = 12 * MSS;
        b.bandwidth_low = 300_000.0;
        // Spurious recovery: the wider checkpoint wins.
        b.restore_recovery();
        assert!((b.bandwidth_low - 500_000.0).abs() < 1e-9);
        assert_eq!(b.inflight_low, 0);
        assert_eq!(b.inflight_high, 20 * MSS);
        assert_eq!(b.window, 19 * MSS);
        // A second restore without a checkpoint is a no-op.
        b.inflight_high = 1;
        b.restore_recovery();
        assert_eq!(b.inflight_high, 1);
    }

    #[test]
    fn undo_combines_bounds_by_choosing_the_wider() {
        let mut b = bbr3();
        b.bandwidth_low = 900_000.0;
        b.inflight_low = 9 * MSS;
        b.inflight_high = 21 * MSS;
        b.save_recovery();
        // Damage tightens every bound.
        b.bandwidth_low = 100_000.0;
        b.inflight_low = 4 * MSS;
        b.inflight_high = 10 * MSS;
        b.restore_recovery();
        // The checkpoint bounds are less restrictive and win.
        assert!((b.bandwidth_low - 900_000.0).abs() < 1e-9);
        assert_eq!(b.inflight_low, 9 * MSS);
        assert_eq!(b.inflight_high, 21 * MSS);
    }

    #[test]
    fn undo_startup_reverts_full_bandwidth() {
        let mut b = bbr3();
        b.save_recovery();
        b.undo_state = UndoState::Startup;
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::Drain;
        b.restore_recovery();
        assert!(!b.full_bandwidth_reached);
        assert_eq!(b.mode, Bbr3Mode::Startup);
    }

    #[test]
    fn undo_probe_up_reenters_refill() {
        let mut b = bbr3();
        b.save_recovery();
        b.undo_state = UndoState::ProbeUp;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Down;
        b.previous_probe_too_high = true;
        b.restore_recovery();
        assert!(!b.previous_probe_too_high);
        assert_eq!(b.probe_phase, ProbePhase::Refill);
    }

    #[test]
    fn app_limited_marking_protects_the_model() {
        let mut b = bbr3();
        b.bandwidth_high = [1_000_000.0, 0.0];
        let mut info = ack(1_000_000, MSS, MSS, Some(10_000_000));
        info.flight_bytes = MSS;
        info.app_limited = true;
        b.on_ack(&info);
        // The model never drops below the established maximum.
        assert!(b.maximum_bandwidth() >= 1_000_000.0);
    }

    #[test]
    fn idle_restart_with_empty_pipe_resets_epoch() {
        let mut b = bbr3();
        b.application_limited = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.bandwidth_high = [1_000_000.0, 0.0];
        b.pacing_rate = 5_000_000.0;
        b.ack_epoch_bytes = 999;
        b.on_send(&send(1_000_000, 0));
        assert!(b.idle_restart);
        assert!((b.pacing_rate - 1_000_000.0 * 0.99).abs() < 1.0);
        assert_eq!(b.ack_epoch_stamp_ns, 1_000_000);
        assert_eq!(b.ack_epoch_bytes, 0);
    }

    #[test]
    fn ack_aggregation_bounds_the_extra_window() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.bandwidth_high = [1_000_000.0, 0.0];
        b.extra_acked = [50_000, 60_000];
        // Capped at 100 ms of bandwidth: 100 KB; the pair max is 60 KB.
        assert_eq!(b.ack_aggregation_window(), 60_000);
        b.extra_acked = [30_000, 40_000];
        assert_eq!(b.ack_aggregation_window(), 40_000);
        // The cap bites above 100 ms of bandwidth.
        b.extra_acked = [150_000, 200_000];
        assert_eq!(b.ack_aggregation_window(), 100_000);
    }

    #[test]
    fn startup_reaches_full_bandwidth_on_stagnation() {
        let mut b = bbr3();
        // Feed three stagnant rounds: the growth test never fires once
        // the rate plateaus below 1.25×.
        for round in 0..4u64 {
            let sample = RateSample {
                valid: true,
                delivered: 1000,
                interval_ns: 10_000_000,
                // Constant rate: never beats 1.25× the stored maximum.
                rate: 100_000.0,
                acked: 1000,
                ack_time_ns: 10_000_000 + 100_000_000 * round,
                delivered_at_send: round * 10_000,
                app_limited: false,
                losses: 0,
                in_flight: u32::MAX,
                prior_in_flight: u32::MAX,
            };
            b.update_bandwidth(&sample);
            b.check_full_bandwidth(&sample, sample.rate);
        }
        // Round 1 sets fullBandwidth = 100k; rounds 2-4 stagnate -> exit.
        assert!(b.full_bandwidth_reached);
        assert!(b.full_bandwidth_now);
    }

    #[test]
    fn drain_exit_arms_probe_bandwidth() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::Startup;
        b.minimum_rtt_ns = 10_000_000;
        b.bandwidth_high = [1_000_000.0, 0.0];
        // drainTarget = 1 MB/s × 10ms = 10 KB (quantized up).
        let mut sample = RateSample {
            valid: true,
            delivered: u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 20 * MSS,
            prior_in_flight: 20 * MSS,
        };
        let threshold = b.check_drain(&sample);
        // Startup -> Drain happened; the threshold is the drain target.
        // The flight sits above the target, so Drain persists.
        assert_eq!(b.mode, Bbr3Mode::Drain);
        assert!(threshold > 0);
        // Flight below the target exits Drain into ProbeBW immediately.
        sample.in_flight = 4 * MSS;
        sample.prior_in_flight = 4 * MSS;
        let threshold2 = b.check_drain(&sample);
        assert_eq!(threshold2, 0);
        assert_eq!(b.mode, Bbr3Mode::ProbeBw);
        assert_eq!(b.probe_phase, ProbePhase::Down);
    }

    #[test]
    fn mode_and_phase_names_cover_every_arm() {
        assert_eq!(Bbr3Mode::Startup.as_str(), "STARTUP");
        assert_eq!(Bbr3Mode::Drain.as_str(), "DRAIN");
        assert_eq!(Bbr3Mode::ProbeBw.as_str(), "PROBE_BW");
        assert_eq!(Bbr3Mode::ProbeRtt.as_str(), "PROBE_RTT");
        assert_eq!(ProbePhase::Up.as_str(), "PROBE_BW_UP");
        assert_eq!(ProbePhase::Down.as_str(), "PROBE_BW_DOWN");
        assert_eq!(ProbePhase::Cruise.as_str(), "PROBE_BW_CRUISE");
        assert_eq!(ProbePhase::Refill.as_str(), "PROBE_BW_REFILL");
        // The controller exposes the phase name while probing bandwidth.
        let mut b = bbr3();
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        assert_eq!(b.state_name(), "PROBE_BW_UP");
        b.mode = Bbr3Mode::ProbeRtt;
        assert_eq!(b.state_name(), "PROBE_RTT");
        // The ssthresh accessor mirrors the stored threshold.
        b.ssthresh = 7 * MSS;
        assert_eq!(b.ssthresh(), 7 * MSS);
    }

    #[test]
    fn model_and_quantization_guards_and_caps() {
        let mut b = bbr3();
        // Defensive zero-MSS guards (config validation keeps them inert).
        b.config.mss = 0;
        b.minimum_rtt_ns = 20_000_000;
        assert_eq!(b.model_window_for_bandwidth(1_000_000.0, 1.0), 0);
        assert_eq!(b.quantize_window_at(10_000, false), 0);
        b.config.mss = MSS;
        // The wire limit caps the model window.
        assert_eq!(
            b.model_window_for_bandwidth(f64::from(MAX_WINDOW) * 100.0, 1.0),
            u64::from(MAX_WINDOW)
        );
        // A headroom-clamped upper bound still floors at four MSS.
        b.inflight_high = 4 * MSS;
        assert_eq!(b.inflight_with_headroom(), 4 * u64::from(MSS));
    }

    #[test]
    fn round_tracking_advances_probe_counter() {
        let mut b = bbr3();
        let sample = RateSample {
            valid: true,
            delivered: 100,
            interval_ns: 10_000_000,
            rate: 10_000.0,
            acked: 100,
            ack_time_ns: 10_000_000,
            delivered_at_send: 500,
            app_limited: false,
            losses: 0,
            in_flight: u32::MAX,
            prior_in_flight: u32::MAX,
        };
        // The sentinel never increments.
        b.rounds_since_probe = u32::MAX;
        b.update_bandwidth(&sample);
        assert!(b.round_start);
        assert_eq!(b.rounds_since_probe, u32::MAX);
        // A normal counter advances with each round.
        b.rounds_since_probe = 5;
        let rotating = RateSample {
            delivered_at_send: 900,
            ..sample
        };
        b.update_bandwidth(&rotating);
        assert!(b.round_start);
        assert_eq!(b.rounds_since_probe, 6);
    }

    #[test]
    fn latest_delivery_signals_track_round_evidence() {
        let mut b = bbr3();
        // Seed cumulative delivery so the loss-round anchor is nonzero.
        b.rate.on_send(1_000_000, MSS);
        b.rate.on_ack(2_000_000, MSS, MSS, MSS, 0);
        b.latest_bandwidth = 50_000.0;
        b.latest_inflight = 500;
        b.loss_round_delivered = 1000;
        let sample = RateSample {
            valid: true,
            delivered: 2000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: 2000,
            ack_time_ns: 2_000_000,
            // Marker past the anchor opens a new loss round.
            delivered_at_send: 1500,
            app_limited: false,
            losses: 0,
            in_flight: 2000,
            prior_in_flight: 2000,
        };
        b.update_latest_delivery_signals(&sample, 200_000.0);
        // The higher rate raises latest_bandwidth.
        assert_eq!(b.latest_bandwidth, 200_000.0);
        // Delivery above the tracked inflight raises it.
        assert_eq!(b.latest_inflight, 2000);
        // The round anchor advances to cumulative delivery.
        assert!(b.loss_round_start);
        assert_eq!(b.loss_round_delivered, b.rate.delivered_total());
        // An invalid sample is inert.
        b.loss_round_start = false;
        let invalid = RateSample {
            valid: false,
            ..sample
        };
        b.update_latest_delivery_signals(&invalid, 0.0);
        assert!(!b.loss_round_start);
    }

    #[test]
    fn congestion_signals_note_and_retain_loss() {
        let mut b = bbr3();
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Cruise;
        let sample = RateSample {
            valid: true,
            delivered: 100,
            interval_ns: 10_000_000,
            rate: 10_000.0,
            acked: 100,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: MSS,
            in_flight: u32::MAX,
            prior_in_flight: u32::MAX,
        };
        b.loss_round_start = true;
        b.update_congestion_signals(&sample, 10_000.0, 10_000);
        // note_loss_round anchored the loss round at current delivery.
        assert_eq!(b.loss_round_delivered, b.rate.delivered_total());
        // No model yet: the zero-retained fallback seeds from the rate.
        assert!((b.bandwidth_low - 10_000.0).abs() < 1e-9);
        // inflight_low = max(window·180/256, latest 0) = 7031.
        assert_eq!(b.inflight_low, 7031);
        // The round end consumes the loss flag.
        assert!(!b.loss_in_round);
        // A second loss round keeps the original anchor.
        b.loss_round_delivered = 777;
        b.loss_in_round = true;
        b.loss_round_start = true;
        b.update_congestion_signals(&sample, 10_000.0, 10_000);
        assert_eq!(b.loss_round_delivered, 777);
    }

    #[test]
    fn startup_loss_exit_arms_undo_and_raises_upper() {
        let mut b = bbr3();
        // Full bandwidth already reached: the check is inert.
        b.full_bandwidth_reached = true;
        let inert = RateSample {
            valid: true,
            delivered: u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 0.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: MSS,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        let mut info = ack(1_000_000, MSS, MSS, None);
        info.in_recovery = true;
        b.check_startup_loss(&inert, &info);
        assert_eq!(b.loss_events_in_round, 0);

        // Undo arming + the latest_inflight raise on the exit path.
        let mut armed = bbr3();
        armed.undo_bounds = true;
        armed.latest_inflight = 30 * MSS;
        armed.loss_round_start = true;
        armed.loss_events_in_round = FULL_LOSS_EVENTS - 1;
        // losses 500 > 1000·5/256 = 19: excessive.
        let sample = RateSample {
            valid: true,
            delivered: u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 0.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 500,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        let mut info = ack(1_000_000, MSS, MSS, None);
        info.in_recovery = true;
        armed.check_startup_loss(&sample, &info);
        assert!(armed.full_bandwidth_reached);
        assert_eq!(armed.undo_state, UndoState::Startup);
        // upper = max(quantized model, latest_inflight) = latest_inflight.
        assert_eq!(armed.inflight_high, 30 * MSS);
        // The round anchor resets the event counter.
        assert_eq!(armed.loss_events_in_round, 0);
    }

    #[test]
    fn full_bandwidth_check_branches() {
        let mut b = bbr3();
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: u32::MAX,
            prior_in_flight: u32::MAX,
        };
        // Established outside Probe UP: the check is inert.
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::Drain;
        b.check_full_bandwidth(&sample, 100_000.0);
        assert_eq!(b.full_rounds, 0);
        // Established inside Probe UP: the check stays live, but a
        // stagnant round without a round boundary does not count.
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        b.round_start = false;
        b.full_bandwidth = 200_000.0;
        b.check_full_bandwidth(&sample, 100_000.0);
        assert_eq!(b.full_rounds, 0);
        // Round boundaries count toward the stagnation exit.
        b.round_start = true;
        b.check_full_bandwidth(&sample, 100_000.0);
        assert_eq!(b.full_rounds, 1);
        b.check_full_bandwidth(&sample, 100_000.0);
        assert_eq!(b.full_rounds, 2);
        b.check_full_bandwidth(&sample, 100_000.0);
        assert_eq!(b.full_rounds, 3);
        assert!(b.full_bandwidth_now);
        // App-limited samples are inert.
        let mut limited = bbr3();
        let app_limited = RateSample {
            app_limited: true,
            ..sample
        };
        limited.check_full_bandwidth(&app_limited, 100_000.0);
        assert_eq!(limited.full_rounds, 0);
    }

    #[test]
    fn cruise_refills_when_probe_due() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Cruise;
        b.minimum_rtt_ns = 10_000_000;
        b.bandwidth_high = [1_000_000.0, 0.0];
        b.rounds_since_probe = 10;
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 10_000,
            prior_in_flight: 10_000,
        };
        b.update_probe_bandwidth(&sample, 100_000.0, 10_000);
        // probe_due by round count: Cruise -> Refill.
        assert_eq!(b.probe_phase, ProbePhase::Refill);
        assert_eq!(b.ack_phase, AckPhase::Refilling);
        // The refill resets the lower bounds.
        assert_eq!(b.bandwidth_low, 0.0);
        assert_eq!(b.inflight_low, 0);
    }

    #[test]
    fn refill_enters_up_with_slope_and_model() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Refill;
        b.ack_phase = AckPhase::Refilling;
        b.minimum_rtt_ns = 10_000_000;
        b.bandwidth_high = [1_000_000.0, 0.0];
        b.round_start = true;
        b.window = 10_000;
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 10_000,
            prior_in_flight: 10_000,
        };
        b.update_probe_bandwidth(&sample, 100_000.0, 10_000);
        assert_eq!(b.probe_phase, ProbePhase::Up);
        assert_eq!(b.ack_phase, AckPhase::ProbeStarting);
        assert!(b.probe_samples);
        assert!((b.full_bandwidth - 100_000.0).abs() < 1e-9);
        // The slope re-arms: growth 2^0 over the 10 KB window.
        assert_eq!(b.probe_up_rounds, 1);
        assert_eq!(b.probe_up_count, 10_000);
    }

    #[test]
    fn up_phase_exit_paths() {
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: 1000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 10_000,
            prior_in_flight: 10_000,
        };
        // (a) Risky-probe stop: the flight reached the learned upper.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Up;
            b.previous_probe_too_high = true;
            b.inflight_high = 10 * MSS;
            b.minimum_rtt_ns = 10_000_000;
            b.bandwidth_high = [1_000_000.0, 0.0];
            // pacing gain 1.25 > 1: packets_in_network adds the quantum.
            b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Down);
            assert!(b.stopped_risky_probe);
            assert!(!b.previous_probe_too_high);
        }
        // (b) Window-limited at the upper bound refreshes the model.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Up;
            b.inflight_high = 8 * MSS;
            b.probe_up_count = 100_000; // no credit consumption
            b.minimum_rtt_ns = 10_000_000;
            b.bandwidth_high = [1_000_000.0, 0.0];
            // adapt raises inflight_hi to the ACK-time flight (9500);
            // the window sits one MSS above the transmission flight.
            let raised = RateSample {
                prior_in_flight: 9500,
                in_flight: 10_000,
                ..sample
            };
            b.update_probe_bandwidth(&raised, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Up);
            assert!((b.full_bandwidth - 200_000.0).abs() < 1e-9);
            assert!(!b.full_bandwidth_now);
        }
        // (c) Full-bandwidth-now ends the probe.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Up;
            b.full_bandwidth_now = true;
            b.minimum_rtt_ns = 10_000_000;
            let windowed = RateSample {
                prior_in_flight: 5000,
                in_flight: 5000,
                ..sample
            };
            b.update_probe_bandwidth(&windowed, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Down);
        }
        // Outside ProbeBW the machine is inert; so is a zero min RTT.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::Startup;
            b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Down);
            b.mode = Bbr3Mode::ProbeBw;
            b.minimum_rtt_ns = 0;
            b.rounds_since_probe = 100;
            b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Down);
        }
    }

    #[test]
    fn down_phase_exit_paths() {
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 8000,
            prior_in_flight: 8000,
        };
        // (a) probe_due ends DOWN early.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Down;
            b.minimum_rtt_ns = 10_000_000;
            b.bandwidth_high = [1_000_000.0, 0.0];
            b.rounds_since_probe = 10;
            b.update_probe_bandwidth(&sample, 100_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Refill);
        }
        // (b) Flight below the cruise target and headroom enters CRUISE.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Down;
            b.minimum_rtt_ns = 10_000_000;
            b.bandwidth_high = [1_000_000.0, 0.0];
            b.rounds_since_probe = 0; // wall clock inert (probe_started 0)
            b.update_probe_bandwidth(&sample, 100_000.0, 10_000);
            // cruise target = 1 MB/s × 10ms = 10 KB; flight 8 KB <= it.
            assert_eq!(b.probe_phase, ProbePhase::Cruise);
        }
    }

    #[test]
    fn adapt_upper_bounds_phase_transitions() {
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 10_000,
            prior_in_flight: 10_000,
        };
        // ProbeStarting observes the first round boundary.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.ack_phase = AckPhase::ProbeStarting;
            b.round_start = true;
            b.adapt_upper_bounds(&sample, 10_000);
            assert_eq!(b.ack_phase, AckPhase::ProbeFeedback);
        }
        // ProbeStopping commits the two-round maximum and forces REFILL
        // after a risky-probe stop.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Up;
            b.ack_phase = AckPhase::ProbeStopping;
            b.round_start = true;
            b.bandwidth_high = [0.0, 500_000.0];
            b.probe_samples = true;
            b.stopped_risky_probe = true;
            b.previous_probe_too_high = false;
            assert!(b.adapt_upper_bounds(&sample, 10_000));
            // The Refill re-entry re-arms the ACK phase to Refilling.
            assert_eq!(b.ack_phase, AckPhase::Refilling);
            assert!(!b.probe_samples);
            assert_eq!(b.bandwidth_high, [500_000.0, 0.0]);
            assert_eq!(b.probe_phase, ProbePhase::Refill);
        }
        // An application-limited stop does not commit the slot.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Down;
            b.ack_phase = AckPhase::ProbeStopping;
            b.round_start = true;
            b.bandwidth_high = [0.0, 500_000.0];
            b.stopped_risky_probe = false;
            let limited = RateSample {
                app_limited: true,
                ..sample
            };
            assert!(!b.adapt_upper_bounds(&limited, 10_000));
            assert_eq!(b.bandwidth_high, [0.0, 500_000.0]);
        }
        // Excessive loss without probe samples is observed only.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.probe_samples = false;
            let lossy = RateSample {
                losses: 500,
                prior_in_flight: 1000,
                in_flight: 1000,
                ..sample
            };
            assert!(!b.adapt_upper_bounds(&lossy, 10_000));
            assert!(!b.previous_probe_too_high);
        }
    }

    #[test]
    fn probe_due_guards_and_clamps() {
        let mut b = bbr3();
        // Zero MSS never schedules a probe.
        b.config.mss = 0;
        assert!(!b.probe_due(10_000));
        b.config.mss = MSS;
        b.minimum_rtt_ns = 10_000_000;
        b.bandwidth_high = [1_000_000.0, 0.0];
        // Wall clock inert (probe_started 0).
        // Target 10 KB above window 5 KB: rounds follow the window (5).
        b.rounds_since_probe = 4;
        assert!(!b.probe_due(5_000));
        b.rounds_since_probe = 5;
        assert!(b.probe_due(5_000));
        // A deep BDP caps the round count at 63.
        b.bandwidth_high = [10_000_000.0, 0.0];
        b.rounds_since_probe = 62;
        assert!(!b.probe_due(200_000));
        b.rounds_since_probe = 63;
        assert!(b.probe_due(200_000));
    }

    #[test]
    fn enter_probe_phase_clamps_and_resets() {
        let mut b = bbr3();
        // CRUISE clamps a lower bound that outruns the upper bound.
        b.inflight_low = 12 * MSS;
        b.inflight_high = 10 * MSS;
        b.enter_probe_phase(ProbePhase::Cruise);
        assert_eq!(b.inflight_low, 10 * MSS);
        // UP clears the ACK credit.
        b.probe_up_acked = 500;
        b.enter_probe_phase(ProbePhase::Up);
        assert_eq!(b.probe_up_acked, 0);
        // REFILL resets bounds, slope, and the probe-stop flag.
        b.inflight_low = 3 * MSS;
        b.bandwidth_low = 100_000.0;
        b.probe_up_rounds = 4;
        b.probe_up_acked = 700;
        b.stopped_risky_probe = true;
        b.enter_probe_phase(ProbePhase::Refill);
        assert_eq!(b.bandwidth_low, 0.0);
        assert_eq!(b.inflight_low, 0);
        assert_eq!(b.probe_up_rounds, 0);
        assert_eq!(b.probe_up_acked, 0);
        assert!(!b.stopped_risky_probe);
        assert_eq!(b.ack_phase, AckPhase::Refilling);
    }

    #[test]
    fn probe_slope_guard_and_credit_paths() {
        let mut b = bbr3();
        // Zero MSS is inert.
        b.config.mss = 0;
        b.raise_probe_slope(10_000);
        assert_eq!(b.probe_up_count, u32::MAX);
        b.config.mss = MSS;
        // An unknown upper bound blocks the credit path entirely.
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        b.inflight_high = 0;
        let sample = RateSample {
            valid: true,
            delivered: 2000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: 2000,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 12_000,
            prior_in_flight: 11_000,
        };
        b.probe_inflight_high_upward(&sample, 12_000);
        assert_eq!(b.probe_up_acked, 0);
        // Zero credit re-arms the slope first, then the ACK credit accrues.
        b.inflight_high = 10 * MSS;
        b.probe_up_count = 0;
        b.probe_up_rounds = 0;
        b.probe_inflight_high_upward(&sample, 12_000);
        assert_eq!(b.probe_up_count, 12_000);
        assert_eq!(b.probe_up_acked, 2000);
        // 2000 < 12000: no group consumed yet.
        assert_eq!(b.inflight_high, 10 * MSS);
        // A round boundary raises the slope again (growth 2^1).
        b.round_start = true;
        b.probe_inflight_high_upward(&sample, 12_000);
        assert_eq!(b.probe_up_rounds, 2);
        assert_eq!(b.probe_up_count, 6000);
        assert_eq!(b.probe_up_acked, 4000);
    }

    #[test]
    fn excessive_loss_arms_undo_and_clamps_target() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        b.inflight_high = 20 * MSS;
        b.probe_samples = true;
        b.undo_bounds = true;
        b.undo_state = UndoState::None;
        b.minimum_rtt_ns = 10_000_000;
        b.bandwidth_high = [1_000_000.0, 0.0];
        // Window (5 KB) below the model target (10 KB): the retained
        // target clamps to the window before the 180/256 haircut.
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 500,
            in_flight: 5000,
            prior_in_flight: 5000,
        };
        b.adapt_upper_bounds(&sample, 5_000);
        // Undo arming for the Probe UP exit.
        assert_eq!(b.undo_state, UndoState::ProbeUp);
        assert_eq!(b.probe_phase, ProbePhase::Down);
        assert!(b.previous_probe_too_high);
        // upper = max(flight 5000, clamped target·180/256 = 3515).
        assert_eq!(b.inflight_high, 5_000);
        // An application-limited loss keeps the upper bound.
        let mut limited = bbr3();
        limited.full_bandwidth_reached = true;
        limited.mode = Bbr3Mode::ProbeBw;
        limited.probe_phase = ProbePhase::Cruise;
        limited.inflight_high = 20 * MSS;
        limited.probe_samples = true;
        let app_limited = RateSample {
            app_limited: true,
            ..sample
        };
        limited.adapt_upper_bounds(&app_limited, 5_000);
        assert_eq!(limited.inflight_high, 20 * MSS);
        assert!(limited.previous_probe_too_high);
    }

    #[test]
    fn minimum_rtt_promotes_after_window_expiry() {
        let mut b = bbr3();
        // The long filter holds a better sample than the short one; only
        // the expiry rule can promote the worse (older-window) sample.
        b.minimum_rtt_ns = 10_000_000;
        b.minimum_rtt_stamp_ns = 1;
        b.probe_rtt_minimum_ns = 20_000_000;
        b.probe_rtt_stamp_ns = 6_500_000_000;
        // 11 s: the long window expired, the short window did not.
        let info = ack(11_000_000_000, 0, 0, None);
        b.update_minimum_rtt(10 * MSS, &info);
        assert_eq!(b.minimum_rtt_ns, 20_000_000);
        assert_eq!(b.minimum_rtt_stamp_ns, 6_500_000_000);
        // The mode stays outside ProbeRTT (the short window is alive).
        assert_eq!(b.mode, Bbr3Mode::Startup);
    }

    #[test]
    fn exit_probe_rtt_without_full_bandwidth_restarts_startup() {
        let mut b = bbr3();
        b.full_bandwidth_reached = false;
        b.mode = Bbr3Mode::ProbeRtt;
        b.bandwidth_low = 100_000.0;
        b.inflight_low = 5 * MSS;
        b.exit_probe_rtt();
        assert_eq!(b.mode, Bbr3Mode::Startup);
        assert_eq!(b.bandwidth_low, 0.0);
        assert_eq!(b.inflight_low, 0);
    }

    #[test]
    fn window_loss_subtraction_and_recovery_exits() {
        let sample = RateSample {
            valid: true,
            delivered: 2000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: 2000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 500,
            in_flight: 10_000,
            prior_in_flight: 10_000,
        };
        let info = ack(1_000_000, 2000, 2000, None);
        // Loss subtraction below the window; startup growth does not
        // trigger above twice the initial window.
        {
            let mut b = bbr3();
            b.window = 30 * MSS;
            let window = b.set_congestion_window(30 * MSS, &sample, &info);
            assert_eq!(window, 29_500);
        }
        // Losses at least the window collapse to one MSS, then the
        // startup growth and the four-MSS floor apply.
        {
            let mut b = bbr3();
            let collapse = RateSample {
                losses: 30 * MSS,
                in_flight: 30 * MSS,
                prior_in_flight: 30 * MSS,
                ..sample
            };
            b.window = 30 * MSS;
            let window = b.set_congestion_window(30 * MSS, &collapse, &info);
            assert_eq!(window, 4 * MSS);
        }
        // Loss recovery exit raises to the checkpoint.
        {
            let mut b = bbr3();
            b.loss_recovery = true;
            b.prior_window = 25 * MSS;
            let window = b.set_congestion_window(10 * MSS, &sample, &info);
            assert!(!b.loss_recovery);
            assert_eq!(window, 25 * MSS);
        }
        // Packet conservation floors the window at flight + acked.
        {
            let mut b = bbr3();
            b.recovery = true;
            b.packet_conservation = true;
            let mut in_recovery = ack(1_000_000, 2000, 2000, None);
            in_recovery.in_recovery = true;
            let window = b.set_congestion_window(5 * MSS, &sample, &in_recovery);
            assert_eq!(window, 12 * MSS);
        }
        // Recovery exit clears the flags and raises to the checkpoint.
        {
            let mut b = bbr3();
            b.recovery = true;
            b.packet_conservation = true;
            b.prior_window = 25 * MSS;
            let quiet = RateSample {
                losses: 0,
                in_flight: 5000,
                prior_in_flight: 5000,
                ..sample
            };
            let window = b.set_congestion_window(10 * MSS, &quiet, &info);
            assert!(!b.recovery);
            assert!(!b.packet_conservation);
            assert_eq!(window, 25 * MSS);
        }
    }

    #[test]
    fn window_growth_targets_and_probe_rtt_cap() {
        let sample = RateSample {
            valid: true,
            delivered: 2000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: 2000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 10_000,
            prior_in_flight: 10_000,
        };
        let info = ack(1_000_000, 2000, 2000, None);
        // Full bandwidth: growth clamps at the model target (2·BDP).
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.minimum_rtt_ns = 10_000_000;
            b.bandwidth_high = [1_000_000.0, 0.0];
            let window = b.set_congestion_window(25 * MSS, &sample, &info);
            assert_eq!(window, 20_000);
        }
        // Full bandwidth below the target: additive growth.
        {
            let mut b = bbr3();
            b.full_bandwidth_reached = true;
            b.minimum_rtt_ns = 10_000_000;
            b.bandwidth_high = [1_000_000.0, 0.0];
            let window = b.set_congestion_window(5 * MSS, &sample, &info);
            assert_eq!(window, 7_000);
        }
        // Startup growth below twice the initial window.
        {
            let mut b = bbr3();
            let window = b.set_congestion_window(5 * MSS, &sample, &info);
            assert_eq!(window, 7_000);
        }
        // ProbeRTT caps the restored window at the reduced target.
        {
            let mut b = bbr3();
            b.mode = Bbr3Mode::ProbeRtt;
            b.prior_window = 30 * MSS;
            b.window = 30 * MSS;
            b.undo_bounds = true;
            // With an RTT sample but no bandwidth model the reduced
            // target floors at four MSS (the no-RTT fallback would
            // instead return the initial window).
            b.minimum_rtt_ns = 10_000_000;
            b.restore_recovery();
            assert_eq!(b.window, 4 * MSS);
        }
    }

    #[test]
    fn pacing_initialization_handles_missing_rtt() {
        let mut b = bbr3();
        // No SRTT yet: the 1 ms placeholder seeds the rate.
        b.initialize_pacing_rate(10 * MSS, 0);
        assert!(b.pacing_rate > 0.0);
        assert!(!b.has_seen_rtt);
        // With SRTT the flag arms and the rate follows the real RTT.
        b.initialize_pacing_rate(10 * MSS, 20_000_000);
        assert!(b.has_seen_rtt);
        assert!(b.pacing_rate > 0.0);
    }

    #[test]
    fn save_window_respects_protected_episodes() {
        let mut b = bbr3();
        // Unprotected: the checkpoint always overwrites.
        b.prior_window = 5 * MSS;
        b.save_window(10 * MSS);
        assert_eq!(b.prior_window, 10 * MSS);
        // Protected with a larger window: grows.
        b.recovery = true;
        b.save_window(15 * MSS);
        assert_eq!(b.prior_window, 15 * MSS);
        // Protected with a smaller window: holds (the skip path).
        b.save_window(12 * MSS);
        assert_eq!(b.prior_window, 15 * MSS);
    }

    #[test]
    fn ack_aggregation_rotation_and_epoch_caps() {
        // Age-1 rotation before full bandwidth: every round flips.
        let mut b = bbr3();
        b.bandwidth_high = [1_000_000.0, 0.0];
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: 1000,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 1000,
            prior_in_flight: 1000,
        };
        b.extra_acked = [111, 222];
        b.round_start = true;
        b.update_ack_aggregation(&sample, 10_000);
        assert_eq!(b.extra_acked_index, 1);
        assert_eq!(b.extra_acked_rounds, 0);
        // Age-5 rotation once full: four rounds keep the slot.
        let mut full = bbr3();
        full.full_bandwidth_reached = true;
        full.bandwidth_high = [1_000_000.0, 0.0];
        for round in 0..4 {
            full.round_start = true;
            full.extra_acked = [1000 + round, 2000 + round];
            full.update_ack_aggregation(&sample, 10_000);
        }
        assert_eq!(full.extra_acked_index, 0);
        assert_eq!(full.extra_acked_rounds, 4);
        // The fifth round flips the slot.
        full.round_start = true;
        full.update_ack_aggregation(&sample, 10_000);
        assert_eq!(full.extra_acked_index, 1);
        // Invalid samples and zero ACKs are inert.
        let mut inert_b = bbr3();
        inert_b.bandwidth_high = [1_000_000.0, 0.0];
        let invalid = RateSample {
            valid: false,
            ..sample
        };
        inert_b.update_ack_aggregation(&invalid, 10_000);
        let zero = RateSample {
            acked: 0,
            valid: true,
            ..sample
        };
        inert_b.update_ack_aggregation(&zero, 10_000);
        assert_eq!(inert_b.ack_epoch_stamp_ns, 0);
        // Epoch saturation: one maximal ACK fills the epoch to its cap.
        let mut sat = bbr3();
        sat.bandwidth_high = [1_000_000.0, 0.0];
        sat.ack_epoch_stamp_ns = 1_000_000;
        let huge = RateSample {
            acked: u32::MAX,
            ack_time_ns: 1_000_000,
            ..sample
        };
        sat.update_ack_aggregation(&huge, u32::MAX);
        // expected = 0 (epoch fresh), acked >= 1 MiB ceiling: the epoch
        // resets and the accumulation saturates one below the ceiling.
        let ceiling = (1u64 << 20) * u64::from(MSS);
        assert_eq!(sat.ack_epoch_bytes, ceiling - 1);
    }

    #[test]
    fn pipeline_clears_idle_and_arms_ssthresh() {
        let mut b = bbr3();
        b.idle_restart = true;
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::Startup;
        b.minimum_rtt_ns = 10_000_000;
        // A foreign threshold proves the drain entry re-arms it.
        b.ssthresh = 999_999;
        // Seed the rate estimator: the first ACK only anchors the
        // boundary; the send before the pipeline ACK keeps the sample
        // valid.
        b.rate.on_send(900_000_000, 10 * MSS);
        b.rate.on_ack(950_000_000, MSS, MSS, 10 * MSS, 0);
        b.rate.on_send(960_000_000, 20 * MSS);
        b.rate.on_ack(1_000_000_000, MSS, MSS, 20 * MSS, 0);
        b.rate.on_send(990_000_000, 20 * MSS);
        let mut info = ack(1_000_000_000, MSS, MSS, Some(10_000_000));
        info.flight_bytes = 20 * MSS;
        // Startup with full bandwidth already reached enters Drain. The
        // learned rate (33.3 KB/s) keeps both the drain target and the
        // growth target at the four-MSS quantization floor.
        let window = b.on_ack(&info);
        assert!(!b.idle_restart);
        assert_eq!(b.mode, Bbr3Mode::Drain);
        assert_eq!(b.ssthresh(), 4 * MSS);
        assert_eq!(window, 4 * MSS);
    }

    #[test]
    fn probe_rtt_idle_restart_completes_in_send() {
        let mut b = bbr3();
        b.mode = Bbr3Mode::ProbeRtt;
        b.idle_restart = true;
        b.probe_done_ns = 500_000;
        b.prior_window = 15 * MSS;
        b.window = 10 * MSS;
        b.on_send(&send(1_000_000, 0));
        // The window restored and the mode reset (no full bandwidth:
        // Startup).
        assert_eq!(b.window, 15 * MSS);
        assert_eq!(b.mode, Bbr3Mode::Startup);
    }

    #[test]
    fn loss_and_ecn_notifications_preserve_the_window() {
        let mut b = bbr3();
        b.window = 20 * MSS;
        // Loss: the checkpoint saves, the loss accounting consumes.
        let window = b.on_loss(&LossInfo {
            now_ns: 1_000_000,
            lost_bytes: 2 * MSS,
            flight_bytes: 20 * MSS,
        });
        assert_eq!(window, 20 * MSS);
        assert_eq!(b.prior_window, 20 * MSS);
        assert!(b.loss_in_round);
        // ECN: the window is preserved.
        let window = b.on_ecn(&EcnInfo { now_ns: 2_000_000 });
        assert_eq!(window, 20 * MSS);
    }

    #[test]
    fn undo_startup_respects_probe_rtt_mode() {
        let mut b = bbr3();
        b.save_recovery();
        b.undo_state = UndoState::Startup;
        b.mode = Bbr3Mode::ProbeRtt;
        b.restore_recovery();
        // ProbeRTT owns the mode: the undo leaves it untouched.
        assert_eq!(b.mode, Bbr3Mode::ProbeRtt);
        assert!(!b.full_bandwidth_reached);
    }

    #[test]
    fn latest_delivery_signals_skip_non_advancing_evidence() {
        let mut b = bbr3();
        // Preset evidence above the incoming sample: both raises stay
        // inert and the loss-round boundary does not advance.
        b.latest_bandwidth = 5_000.0;
        b.latest_inflight = 10 * MSS;
        b.loss_round_delivered = 1000;
        let sample = RateSample {
            valid: true,
            delivered: 500,
            interval_ns: 10_000_000,
            rate: 1_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 500,
            app_limited: false,
            losses: 0,
            in_flight: 500,
            prior_in_flight: 500,
        };
        b.update_latest_delivery_signals(&sample, 1_000.0);
        assert_eq!(b.latest_bandwidth, 5_000.0);
        assert_eq!(b.latest_inflight, 10 * MSS);
        assert!(!b.loss_round_start);
    }

    #[test]
    fn congestion_signals_retain_the_wider_latest_evidence() {
        let mut b = bbr3();
        // Cruise is not a probing phase: the lower bounds adapt.
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Cruise;
        b.loss_round_start = true;
        b.loss_in_round = true;
        b.bandwidth_low = 1_000.0;
        b.latest_bandwidth = 900.0;
        b.inflight_low = 1_000;
        b.latest_inflight = 800;
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        b.update_congestion_signals(&sample, 100_000.0, 10 * MSS);
        // The retained floors rise to the wider latest evidence.
        assert!((b.bandwidth_low - 900.0).abs() < 1e-9);
        assert_eq!(b.inflight_low, 800);
        assert!(!b.loss_in_round);
    }

    #[test]
    fn full_round_counter_stops_at_the_byte_ceiling() {
        let mut b = bbr3();
        b.full_bandwidth = 1000.0;
        b.full_rounds = u8::MAX;
        b.round_start = true;
        let sample = RateSample {
            valid: true,
            delivered: 500,
            interval_ns: 10_000_000,
            rate: 50_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        // The rate stays below the growth threshold: the stagnation
        // counter cannot grow past the byte ceiling, yet the stagnation
        // exit still fires.
        b.check_full_bandwidth(&sample, 50.0);
        assert_eq!(b.full_rounds, u8::MAX);
        assert!(b.full_bandwidth_reached);
        assert!(b.full_bandwidth_now);
    }

    #[test]
    fn probe_bandwidth_returns_after_a_forced_refill() {
        let mut b = bbr3();
        b.full_bandwidth_reached = true;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Down;
        b.ack_phase = AckPhase::ProbeStopping;
        b.round_start = true;
        b.bandwidth_high = [0.0, 500_000.0];
        b.stopped_risky_probe = true;
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        // The risky-probe stop forces the Refill transition inside
        // adapt_upper_bounds: update_probe_bandwidth returns at once.
        b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
        assert_eq!(b.probe_phase, ProbePhase::Refill);
        assert_eq!(b.ack_phase, AckPhase::Refilling);
        assert_eq!(b.bandwidth_high, [500_000.0, 0.0]);
    }

    #[test]
    fn probe_phase_transitions_respect_their_guards() {
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 5000,
            prior_in_flight: 5000,
        };
        // (a) Cruise without a due probe: the phase holds.
        {
            let mut b = bbr3();
            b.minimum_rtt_ns = 10_000_000;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Cruise;
            b.probe_started_ns = 0;
            b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Cruise);
        }
        // (b) Refill mid-round: the Up transition waits for the boundary.
        {
            let mut b = bbr3();
            b.minimum_rtt_ns = 10_000_000;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Refill;
            b.round_start = false;
            b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Refill);
        }
        // (c) Up without too-high evidence and without an upper bound:
        // no branch fires.
        {
            let mut b = bbr3();
            b.minimum_rtt_ns = 10_000_000;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Up;
            b.previous_probe_too_high = false;
            b.inflight_high = 0;
            b.full_bandwidth_now = false;
            b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Up);
        }
        // (d) Down with inflight above the (floored) cruise target: the
        // phase holds.
        {
            let mut b = bbr3();
            b.minimum_rtt_ns = 10_000_000;
            b.mode = Bbr3Mode::ProbeBw;
            b.probe_phase = ProbePhase::Down;
            b.probe_started_ns = 0;
            b.update_probe_bandwidth(&sample, 200_000.0, 10_000);
            assert_eq!(b.probe_phase, ProbePhase::Down);
        }
    }

    #[test]
    fn probe_due_floors_the_round_count_for_degenerate_windows() {
        let mut b = bbr3();
        b.minimum_rtt_ns = 10_000_000;
        // A window below one MSS quantizes the target down to a single
        // segment: the round count floors at one (defensive path).
        assert!(!b.probe_due(1));
    }

    #[test]
    fn raise_probe_slope_stops_counting_at_thirty() {
        let mut b = bbr3();
        b.probe_up_rounds = 30;
        b.raise_probe_slope(10_000);
        // The slope counter holds at the cap; the count derives from
        // the doubled growth term and floors at one MSS.
        assert_eq!(b.probe_up_rounds, 30);
        assert_eq!(b.probe_up_count, MSS);
    }

    #[test]
    fn probe_rtt_targets_above_the_floor_skip_the_quantization() {
        // (a) A bandwidth model lifts the reduced target above the
        // four-MSS floor: the flight gate uses the lifted target.
        let mut b = bbr3();
        b.mode = Bbr3Mode::ProbeRtt;
        b.bandwidth_high = [1_000_000.0, 0.0];
        b.minimum_rtt_ns = 10_000_000;
        let mut info = ack(2_000_000, MSS, MSS, None);
        info.flight_bytes = 5000;
        // Reduced target = 1 MB/s * 10 ms * 0.5 = 5000 bytes: the flight
        // fits, so the probe timer arms. A floored target (4000) would
        // leave it unarmed.
        b.update_minimum_rtt(10 * MSS, &info);
        assert_ne!(b.probe_done_ns, 0);
        assert!(!b.probe_round);
        // (b) Completion with the window already at the checkpoint: the
        // raise stays inert.
        let mut completion = bbr3();
        completion.mode = Bbr3Mode::ProbeRtt;
        completion.probe_done_ns = 1_000_000;
        completion.probe_round = true;
        completion.prior_window = 5 * MSS;
        let window = completion.update_minimum_rtt(10 * MSS, &ack(2_000_000, MSS, MSS, None));
        assert_eq!(window, 10 * MSS);
        assert_eq!(completion.mode, Bbr3Mode::Startup);
    }

    #[test]
    fn recovery_exits_with_a_full_checkpoint_stay_inert() {
        // The startup growth floor (two initial windows) keeps the window
        // at the checkpoint: the exits raise nothing and the growth block
        // stays skipped.
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 100_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        // (a) Loss-recovery exit at the checkpoint.
        {
            let mut b = bbr3();
            b.minimum_rtt_ns = 20_000_000;
            b.loss_recovery = true;
            b.prior_window = 20 * MSS;
            let window =
                b.set_congestion_window(20 * MSS, &sample, &ack(1_000_000, MSS, MSS, None));
            assert!(!b.loss_recovery);
            assert_eq!(window, 20 * MSS);
        }
        // (b) Packet-timed recovery exit at the checkpoint.
        {
            let mut b = bbr3();
            b.minimum_rtt_ns = 20_000_000;
            b.recovery = true;
            b.packet_conservation = true;
            b.prior_window = 20 * MSS;
            let window =
                b.set_congestion_window(20 * MSS, &sample, &ack(1_000_000, MSS, MSS, None));
            assert!(!b.recovery);
            assert!(!b.packet_conservation);
            assert_eq!(window, 20 * MSS);
        }
    }

    #[test]
    fn probe_rtt_mode_skips_growth_and_keeps_the_reduced_cap() {
        let mut b = bbr3();
        b.mode = Bbr3Mode::ProbeRtt;
        b.bandwidth_high = [1_000_000.0, 0.0];
        b.minimum_rtt_ns = 10_000_000;
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        let info = ack(1_000_000, MSS, MSS, None);
        // ProbeRTT skips the growth block entirely; the reduced target
        // (5000 bytes) sits above the floor and above the small window.
        let window = b.set_congestion_window(4 * MSS, &sample, &info);
        assert_eq!(window, 4 * MSS);
    }

    #[test]
    fn pipeline_keeps_the_idle_marker_without_delivery() {
        let mut b = bbr3();
        b.idle_restart = true;
        b.mode = Bbr3Mode::Startup;
        // A delivery-less sample: the idle marker survives the pipeline.
        let sample = RateSample {
            valid: true,
            delivered: 0,
            interval_ns: 10_000_000,
            rate: 0.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        let info = ack(1_000_000, MSS, MSS, None);
        b.on_rate_sample(10 * MSS, &sample, &info);
        assert!(b.idle_restart);
        assert_eq!(b.mode, Bbr3Mode::Startup);
    }

    #[test]
    fn ack_aggregation_clamps_the_extra_to_the_window() {
        let mut b = bbr3();
        b.minimum_rtt_ns = 10_000_000;
        // Fresh epoch: the expectation collapses to zero and the ACK
        // burst exceeds the one-MSS window: the extra clamps to it.
        let sample = RateSample {
            valid: true,
            delivered: 2000,
            interval_ns: 10_000_000,
            rate: 200_000.0,
            acked: 2000,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 2000,
            prior_in_flight: 2000,
        };
        b.update_ack_aggregation(&sample, MSS);
        assert_eq!(b.extra_acked[b.extra_acked_index], MSS);
    }

    #[test]
    fn probe_rtt_idle_completion_respects_an_unchanged_checkpoint() {
        let mut b = bbr3();
        b.mode = Bbr3Mode::ProbeRtt;
        b.idle_restart = true;
        b.probe_done_ns = 500_000;
        b.prior_window = 5 * MSS;
        b.window = 10 * MSS;
        b.on_send(&send(1_000_000, 0));
        // The window already covers the checkpoint: no raise, and the
        // idle path completes the probe into Startup.
        assert_eq!(b.window, 10 * MSS);
        assert_eq!(b.mode, Bbr3Mode::Startup);
    }

    #[test]
    fn send_paths_cover_non_idle_and_non_probe_bw() {
        // (a) A non-empty pipe skips the whole idle block.
        let mut b = bbr3();
        b.application_limited = true;
        b.idle_restart = true;
        b.on_send(&send(1_000_000, 10 * MSS));
        assert!(b.idle_restart);
        // (b) App-limited idle outside ProbeBW: pacing stays untouched.
        let mut other = bbr3();
        other.application_limited = true;
        other.mode = Bbr3Mode::Startup;
        other.pacing_rate = 7.0;
        other.on_send(&send(1_000_000, 0));
        assert!(other.idle_restart);
        assert_eq!(other.pacing_rate, 7.0);
    }

    #[test]
    fn undo_probe_up_keeps_an_active_probe_phase() {
        let mut b = bbr3();
        b.save_recovery();
        b.undo_state = UndoState::ProbeUp;
        b.mode = Bbr3Mode::ProbeBw;
        b.probe_phase = ProbePhase::Up;
        b.previous_probe_too_high = true;
        b.restore_recovery();
        // The arm ran (the detection flag cleared) but ProbeBw/Up owns
        // the phase: the Refill re-entry stays skipped.
        assert!(!b.previous_probe_too_high);
        assert_eq!(b.mode, Bbr3Mode::ProbeBw);
        assert_eq!(b.probe_phase, ProbePhase::Up);
    }
}
