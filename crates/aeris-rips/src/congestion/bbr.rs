//! BBR v1 congestion control (Linux BBRv1 / mipstack `congestion_bbr.go`
//! parity, clean-room).
//!
//! State machine: STARTUP → DRAIN → PROBE_BW → PROBE_RTT. The path model
//! keeps a ten-round windowed-maximum bottleneck-bandwidth filter, a
//! ten-second minimum-RTT filter, ACK-aggregation compensation, the
//! long-term token-bucket policer for loss-based coexistence, and packet
//! conservation during recovery. Windows are bytes; rates are bytes/s.
//!
//! # Documented deviations (C.4b scope)
//!
//! - No userspace pacing scheduler internals: [`Bbr::pacing_rate`]
//!   exposes the model rate; the C.4c pacer owns send scheduling.
//!   `packets_in_network` therefore omits the pacer-deadline discount
//!   (conservative drain/probe exits).
//! - No scheduler-limited sample class (userspace-pacer artifact).
//! - A single `in_recovery` ACK flag stands in for the reference's
//!   fast-recovery/recovery pair (C.4c may refine).
//! - The model-window no-RTT fallback uses the configured initial window
//!   instead of a hardcoded ten MSS.

use crate::congestion::rate::{DeliveryRate, RateSample};
use crate::congestion::{
    AckInfo, CongestionConfig, CongestionControl, CycleRandom, EcnInfo, LossInfo, MAX_WINDOW,
    SendInfo, TimeoutInfo, TlpRecoveredInfo, congestion_window_limited, grow_congestion_window,
    send_quantum,
};

/// Rounds retained by the windowed-maximum bandwidth filter.
const BANDWIDTH_WINDOW: u32 = 10;
/// Stagnant rounds that end Startup.
const FULL_BANDWIDTH_ROUNDS: u8 = 3;
/// Minimum meaningful round-to-round growth.
const FULL_BANDWIDTH_GROWTH: f64 = 1.25;
/// Lifetime of a propagation-delay sample (ns).
const MIN_RTT_WINDOW_NS: u64 = 10_000_000_000;
/// Minimum time spent with a reduced flight size (ns).
const PROBE_RTT_DURATION_NS: u64 = 200_000_000;
/// Startup pacing gain (Linux fixed-point 739/256).
const STARTUP_PACING_GAIN: f64 = 739.0 / 256.0;
/// Drain pacing gain (Linux 88/256).
const DRAIN_PACING_GAIN: f64 = 88.0 / 256.0;
/// Ordinary model-window gain.
const CWND_GAIN: f64 = 2.0;
/// ProbeRTT and model-target window floor (segments).
const MINIMUM_CWND_MSS: u32 = 4;
/// Average pacing stays one percent below the estimated bandwidth.
const PACING_MARGIN: f64 = 0.99;
/// Policer: minimum sampling interval (rounds).
const LONG_TERM_MIN_ROUNDS: u32 = 4;
/// Policer: maximum sampling interval (rounds).
const LONG_TERM_MAX_ROUNDS: u32 = 16;
/// Policer: rounds in use-mode before re-probing.
const LONG_TERM_USE_ROUNDS: u32 = 48;
/// Policer: fixed-point loss threshold (Linux 50/256 ≈ 19.5%).
const LONG_TERM_LOSS_RATIO: f64 = 50.0 / 256.0;
/// Policer: relative estimate agreement allowance.
const LONG_TERM_BW_RATIO: f64 = 1.0 / 8.0;
/// Policer: absolute 4 Kbit/s allowance after the pacing margin.
const LONG_TERM_BW_DIFFERENCE: f64 = (4000.0 / 8.0) / PACING_MARGIN;
/// ACK-aggregation maxima rotate every five rounds.
const EXTRA_ACKED_WINDOW: u8 = 5;
/// Aggregation allowance cap: 100 ms of bandwidth.
const EXTRA_ACKED_MAX_INTERVAL_S: f64 = 0.1;
/// ProbeBW pacing-gain cycle (above, below, and at the bottleneck rate).
const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

/// One phase of the BBRv1 state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbrMode {
    /// Exponentially discovers available bottleneck bandwidth.
    Startup,
    /// Removes the queue accumulated during Startup.
    Drain,
    /// Cycles pacing gains around the estimated bandwidth.
    ProbeBw,
    /// Briefly reduces flight size to refresh the propagation delay.
    ProbeRtt,
}

impl BbrMode {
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

/// One candidate in the constant-space windowed maximum filter (Linux
/// `win_minmax` parity): the three best well-spaced samples of the last
/// `BANDWIDTH_WINDOW` packet-timed rounds. Round subtraction uses u32
/// wrap semantics.
#[derive(Clone, Copy, Debug)]
struct BandwidthFilter {
    samples: [(f64, u32); 3],
}

impl BandwidthFilter {
    fn new() -> Self {
        Self {
            samples: [(0.0, 0); 3],
        }
    }

    /// Replace every candidate with one newly accepted measurement.
    fn reset(&mut self, round: u32, rate: f64) -> f64 {
        self.samples = [(rate, round); 3];
        rate
    }

    /// Apply Linux `minmax_running_max` and return the current maximum.
    fn update(&mut self, window: u32, round: u32, rate: f64) -> f64 {
        if rate >= self.samples[0].0 || round.wrapping_sub(self.samples[2].1) > window {
            return self.reset(round, rate);
        }
        if rate >= self.samples[1].0 {
            self.samples[1] = (rate, round);
            self.samples[2] = (rate, round);
        } else if rate >= self.samples[2].0 {
            self.samples[2] = (rate, round);
        }
        let delta = round.wrapping_sub(self.samples[0].1);
        if delta > window {
            self.samples[0] = self.samples[1];
            self.samples[1] = self.samples[2];
            self.samples[2] = (rate, round);
            if round.wrapping_sub(self.samples[0].1) > window {
                self.samples[0] = self.samples[1];
                self.samples[1] = self.samples[2];
                self.samples[2] = (rate, round);
            }
        } else if self.samples[1].1 == self.samples[0].1 && delta > window / 4 {
            self.samples[1] = (rate, round);
            self.samples[2] = (rate, round);
        } else if self.samples[2].1 == self.samples[1].1 && delta > window / 2 {
            self.samples[2] = (rate, round);
        }
        self.samples[0].0
    }
}

/// One BBR v1 connection controller.
#[derive(Clone, Debug)]
pub struct Bbr {
    window: u32,
    ssthresh: u32,
    config: CongestionConfig,
    mode: BbrMode,
    rate: DeliveryRate,
    rng: CycleRandom,
    // Round tracking.
    round_start: bool,
    round_count: u32,
    next_round_delivered: u64,
    // Bandwidth model.
    bandwidth_filter: BandwidthFilter,
    bandwidth: f64,
    full_bandwidth: f64,
    full_rounds: u8,
    full_bandwidth_reached: bool,
    // RTT model.
    minimum_rtt_ns: u64,
    minimum_rtt_stamp_ns: u64,
    // ProbeBW cycle.
    cycle_index: usize,
    cycle_stamp_ns: u64,
    delivered_stamp_ns: u64,
    delivered_at_ns: u64,
    // ProbeRTT.
    probe_done_ns: u64,
    probe_round: bool,
    // Recovery.
    prior_window: u32,
    recovery: bool,
    loss_recovery: bool,
    packet_conservation: bool,
    // Application/idle state.
    application_limited: bool,
    idle_restart: bool,
    has_seen_rtt: bool,
    request_app_limited: bool,
    // ACK aggregation.
    extra_acked: [u32; 2],
    extra_acked_index: usize,
    extra_acked_rounds: u8,
    ack_epoch_stamp_ns: u64,
    ack_epoch_bytes: u64,
    // Long-term policer.
    long_term_bandwidth: f64,
    long_term_use: bool,
    long_term_sampling: bool,
    long_term_rounds: u32,
    long_term_last_delivered: u64,
    long_term_last_lost: u64,
    long_term_last_stamp_ns: u64,
    // Pacing model.
    pacing_rate: f64,
}

impl Bbr {
    /// Construct one independent BBR v1 controller.
    pub fn new(config: &CongestionConfig) -> Self {
        let window = config.initial_cwnd();
        Self {
            window,
            ssthresh: window,
            config: *config,
            mode: BbrMode::Startup,
            rate: DeliveryRate::new(),
            rng: CycleRandom::new(0),
            round_start: false,
            round_count: 0,
            next_round_delivered: 0,
            bandwidth_filter: BandwidthFilter::new(),
            bandwidth: 0.0,
            full_bandwidth: 0.0,
            full_rounds: 0,
            full_bandwidth_reached: false,
            minimum_rtt_ns: 0,
            minimum_rtt_stamp_ns: 0,
            cycle_index: 0,
            cycle_stamp_ns: 0,
            delivered_stamp_ns: 0,
            delivered_at_ns: 0,
            probe_done_ns: 0,
            probe_round: false,
            prior_window: window,
            recovery: false,
            loss_recovery: false,
            packet_conservation: false,
            application_limited: false,
            idle_restart: false,
            has_seen_rtt: false,
            request_app_limited: false,
            extra_acked: [0; 2],
            extra_acked_index: 0,
            extra_acked_rounds: 0,
            ack_epoch_stamp_ns: 0,
            ack_epoch_bytes: 0,
            long_term_bandwidth: 0.0,
            long_term_use: false,
            long_term_sampling: false,
            long_term_rounds: 0,
            long_term_last_delivered: 0,
            long_term_last_lost: 0,
            long_term_last_stamp_ns: 0,
            pacing_rate: 0.0,
        }
    }

    /// Current mode.
    pub fn mode(&self) -> BbrMode {
        self.mode
    }

    /// Current ProbeBW cycle gain.
    fn pacing_gain(&self) -> f64 {
        match self.mode {
            BbrMode::Startup => STARTUP_PACING_GAIN,
            BbrMode::Drain => DRAIN_PACING_GAIN,
            BbrMode::ProbeBw => {
                if self.long_term_use {
                    1.0
                } else {
                    PROBE_BW_GAINS[self.cycle_index]
                }
            }
            BbrMode::ProbeRtt => 1.0,
        }
    }

    /// Mode-specific cwnd gain (Linux BBRv1 parity).
    fn congestion_window_gain(&self) -> f64 {
        match self.mode {
            BbrMode::Startup | BbrMode::Drain => STARTUP_PACING_GAIN,
            BbrMode::ProbeRtt => 1.0,
            BbrMode::ProbeBw => CWND_GAIN,
        }
    }

    /// Policer estimate while long-term mode is active.
    fn effective_bandwidth(&self) -> f64 {
        if self.long_term_use {
            self.long_term_bandwidth
        } else {
            self.bandwidth
        }
    }

    /// Gain-scaled BDP at the effective model bandwidth.
    fn model_window(&self, gain: f64) -> u64 {
        self.model_window_for_bandwidth(self.effective_bandwidth(), gain)
    }

    /// Linux `bbr_bdp` parity, including the no-RTT initial-window fallback.
    fn model_window_for_bandwidth(&self, bandwidth: f64, gain: f64) -> u64 {
        let mss = self.config.mss;
        if mss < 1 {
            return 0;
        }
        if self.minimum_rtt_ns == 0 {
            return u64::from(self.config.initial_cwnd());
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

    /// Linux end-system and delayed-ACK allowances with the explicit
    /// ProbeBW high-gain flag.
    fn quantize_window_at(&self, target: u64, probe_high: bool) -> u64 {
        let mss = self.config.mss;
        if mss < 1 {
            return 0;
        }
        let mut quantum = send_quantum(self.pacing_rate, mss);
        if quantum < mss {
            quantum = mss;
        }
        let mut target = target + 3 * u64::from(quantum);
        let mut segments = target.div_ceil(u64::from(mss));
        if segments % 2 != 0 {
            segments += 1;
        }
        target = segments * u64::from(mss);
        if probe_high {
            target += 2 * u64::from(mss);
        }
        let minimum = u64::from(MINIMUM_CWND_MSS.saturating_mul(mss));
        target = target.max(minimum);
        if target > u64::from(MAX_WINDOW) {
            return u64::from(MAX_WINDOW);
        }
        target
    }

    fn quantize_window(&self, target: u64) -> u64 {
        let probe_high = self.mode == BbrMode::ProbeBw && self.cycle_index == 0;
        self.quantize_window_at(target, probe_high)
    }

    /// Bytes still in the network at a pacing instant (gain captured
    /// before a state transition; pacer discount omitted — see module
    /// docs).
    fn packets_in_network(&self, inflight: u32, gain: f64) -> u32 {
        let mut value = u64::from(inflight);
        if gain > 1.0 {
            value += u64::from(send_quantum(self.pacing_rate, self.config.mss));
        }
        value.min(u64::from(u32::MAX)) as u32
    }

    /// Quantized inflight target for a gain.
    fn inflight_target(&self, gain: f64) -> u64 {
        self.quantize_window(self.model_window(gain))
    }

    /// Advance packet-timed rounds and the ten-round max filter.
    fn update_bandwidth(&mut self, sample: &RateSample) {
        self.round_start = false;
        if !sample.valid {
            return;
        }
        if sample.delivered_at_send >= self.next_round_delivered {
            self.next_round_delivered = self.rate.delivered_total();
            self.round_count += 1;
            self.round_start = true;
            self.packet_conservation = false;
        }
        let rate = sample.rate;
        if sample.app_limited && rate < self.bandwidth {
            return;
        }
        self.bandwidth = self
            .bandwidth_filter
            .update(BANDWIDTH_WINDOW, self.round_count, rate);
    }

    /// Track excess ACKed bytes over the expected delivery rate in an
    /// approximate five-to-ten-round window.
    fn update_ack_aggregation(&mut self, sample: &RateSample, window: u32) {
        if !sample.valid || sample.acked == 0 || self.config.mss < 1 {
            return;
        }
        if self.round_start {
            self.extra_acked_rounds = self.extra_acked_rounds.saturating_add(1);
            if self.extra_acked_rounds >= EXTRA_ACKED_WINDOW {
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
            // Linux stores ack_epoch_acked in a saturated 20-bit field.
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

    /// Linux BBRv1 time/inflight/loss conditions per ProbeBW phase.
    fn update_cycle(&mut self, sample: &RateSample) {
        if self.mode != BbrMode::ProbeBw
            || self.minimum_rtt_ns == 0
            || self.cycle_stamp_ns == 0
            || self.delivered_stamp_ns == 0
        {
            return;
        }
        let full_length =
            self.delivered_stamp_ns.saturating_sub(self.cycle_stamp_ns) > self.minimum_rtt_ns;
        let gain = self.pacing_gain();
        let mut advance = full_length;
        if gain > 1.0 {
            advance = full_length
                && (sample.losses > 0
                    || u64::from(self.packets_in_network(sample.prior_in_flight, gain))
                        >= self.inflight_target(gain));
        } else if gain < 1.0 {
            advance = full_length
                || u64::from(self.packets_in_network(sample.prior_in_flight, gain))
                    <= self.inflight_target(1.0);
        }
        if advance {
            self.cycle_index = (self.cycle_index + 1) % PROBE_BW_GAINS.len();
            self.cycle_stamp_ns = self.delivered_stamp_ns;
        }
    }

    /// Linux's 25-percent growth test over three consecutive
    /// packet-timed rounds that the application does not limit.
    fn check_full_bandwidth(&mut self, sample: &RateSample) {
        if self.full_bandwidth_reached || !self.round_start || sample.app_limited {
            return;
        }
        if self.bandwidth >= self.full_bandwidth * FULL_BANDWIDTH_GROWTH {
            self.full_bandwidth = self.bandwidth;
            self.full_rounds = 0;
            return;
        }
        self.full_rounds = self.full_rounds.saturating_add(1);
        self.full_bandwidth_reached = self.full_rounds >= FULL_BANDWIDTH_ROUNDS;
    }

    /// Enter Drain after Startup and start ProbeBW once the excess queue
    /// has left the network; returns the ssthresh update on Drain entry.
    fn check_drain(&mut self, sample: &RateSample, now_ns: u64) -> u32 {
        let mut entered_drain = false;
        if self.mode == BbrMode::Startup && self.full_bandwidth_reached {
            // The gain is captured before the transition: Linux updates
            // its stored gain only after finishing the model update.
            let _gain = self.pacing_gain();
            self.mode = BbrMode::Drain;
            entered_drain = true;
        } else if self.mode != BbrMode::Drain {
            return 0;
        }
        // Linux drains against the bandwidth estimate even while the
        // long-term policer controls pacing and the model window.
        let drain_target =
            self.quantize_window_at(self.model_window_for_bandwidth(self.bandwidth, 1.0), false);
        let gain = if entered_drain {
            STARTUP_PACING_GAIN
        } else {
            self.pacing_gain()
        };
        let inflight = self.packets_in_network(sample.in_flight, gain);
        if self.mode == BbrMode::Drain && u64::from(inflight) <= drain_target {
            self.reset_probe_bandwidth(now_ns);
        }
        if entered_drain {
            drain_target.min(u64::from(u32::MAX)) as u32
        } else {
            0
        }
    }

    /// Maintain the ten-second propagation filter and the ProbeRTT
    /// lifecycle; returns the window (restored from the checkpoint on
    /// ProbeRTT exit). The RTT sample comes straight from the ACK event
    /// (the delivery estimator never sees RTT).
    fn update_minimum_rtt(&mut self, mut window: u32, info: &AckInfo) -> u32 {
        let now_ns = info.now_ns;
        let expired = self.minimum_rtt_ns != 0
            && now_ns.saturating_sub(self.minimum_rtt_stamp_ns) > MIN_RTT_WINDOW_NS;
        if let Some(rtt) = info.rtt_ns.filter(|rtt| *rtt > 0)
            && (self.minimum_rtt_ns == 0 || rtt < self.minimum_rtt_ns || expired)
        {
            self.minimum_rtt_ns = rtt;
            self.minimum_rtt_stamp_ns = now_ns;
        }
        if expired && !self.idle_restart && self.mode != BbrMode::ProbeRtt {
            self.mode = BbrMode::ProbeRtt;
            if info.in_recovery {
                if window > self.prior_window {
                    self.prior_window = window;
                }
            } else {
                self.prior_window = window;
            }
            self.probe_done_ns = 0;
            self.probe_round = false;
        }
        if self.mode != BbrMode::ProbeRtt {
            return window;
        }
        self.request_app_limited = true;
        let minimum_flight = MINIMUM_CWND_MSS.saturating_mul(self.config.mss);
        if self.probe_done_ns == 0 && info.flight_bytes <= minimum_flight {
            self.probe_done_ns = now_ns + PROBE_RTT_DURATION_NS;
            self.probe_round = false;
            self.next_round_delivered = self.rate.delivered_total();
        } else if self.probe_done_ns != 0 && self.round_start {
            self.probe_round = true;
        }
        if self.probe_done_ns != 0 && self.probe_round && now_ns >= self.probe_done_ns {
            self.minimum_rtt_stamp_ns = now_ns;
            if window < self.prior_window {
                window = self.prior_window;
            }
            self.reset_mode(now_ns);
        }
        window
    }

    /// Linux BBR recovery, growth, and target-capping rules.
    fn set_congestion_window(
        &mut self,
        mut window: u32,
        sample: &RateSample,
        info: &AckInfo,
    ) -> u32 {
        let mss = self.config.mss;
        let minimum = MINIMUM_CWND_MSS.saturating_mul(mss);
        if sample.acked == 0 {
            // Linux skips recovery and growth without a newly (S)ACKed
            // packet but still applies the ProbeRTT cap.
            if self.mode == BbrMode::ProbeRtt && window > minimum {
                return minimum;
            }
            return window;
        }
        if sample.losses > 0 {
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
            // Linux starts the first packet-timed recovery round by
            // releasing one packet for each newly delivered packet.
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
            if window < minimum {
                window = minimum;
            }
            if self.mode == BbrMode::ProbeRtt && window > minimum {
                window = minimum;
            }
            return window;
        }
        if self.mode == BbrMode::ProbeRtt {
            return window.min(minimum);
        }
        let mut target = self.model_window(self.congestion_window_gain());
        if self.full_bandwidth_reached {
            let extra = self.extra_acked[0].max(self.extra_acked[1]);
            let maximum_extra = (self.effective_bandwidth() * EXTRA_ACKED_MAX_INTERVAL_S) as u64;
            target += u64::from(extra).min(maximum_extra);
        }
        target = self.quantize_window(target);
        if self.full_bandwidth_reached {
            let grown = grow_congestion_window(window, sample.acked);
            window = if u64::from(grown) > target {
                target.min(u64::from(u32::MAX)) as u32
            } else {
                grown
            };
        } else if u64::from(window) < target
            || self.rate.delivered_total() < u64::from(self.config.initial_cwnd())
        {
            window = grow_congestion_window(window, sample.acked);
        }
        if window < minimum {
            window = minimum;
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

    /// Apply the mode gain and the one-percent pacing margin; before
    /// Startup fills the pipe BBR never lowers an established rate.
    fn set_pacing_rate(&mut self, window: u32, srtt_ns: u64) {
        if !self.has_seen_rtt && srtt_ns > 0 {
            self.initialize_pacing_rate(window, srtt_ns);
        }
        let bw = self.effective_bandwidth();
        if bw <= 0.0 {
            return;
        }
        let rate = bw * self.pacing_gain() * PACING_MARGIN;
        if self.pacing_rate == 0.0 || self.full_bandwidth_reached || rate > self.pacing_rate {
            self.pacing_rate = rate;
        }
    }

    /// Linux BBRv1 token-bucket policer model.
    fn update_long_term_bandwidth(&mut self, sample: &RateSample, now_ns: u64) {
        if self.long_term_use {
            if self.mode == BbrMode::ProbeBw && self.round_start {
                self.long_term_rounds += 1;
                if self.long_term_rounds >= LONG_TERM_USE_ROUNDS {
                    self.reset_long_term_bandwidth();
                    self.reset_probe_bandwidth(now_ns);
                }
            }
            return;
        }
        if !self.long_term_sampling {
            if sample.losses == 0 {
                return;
            }
            self.reset_long_term_interval(now_ns);
            self.long_term_sampling = true;
        }
        if sample.app_limited {
            self.reset_long_term_bandwidth();
            return;
        }
        if self.round_start {
            self.long_term_rounds += 1;
        }
        if self.long_term_rounds < LONG_TERM_MIN_ROUNDS {
            return;
        }
        if self.long_term_rounds > LONG_TERM_MAX_ROUNDS {
            self.reset_long_term_bandwidth();
            return;
        }
        if sample.losses == 0 {
            return;
        }
        let delivered = self.rate.delivered_total() - self.long_term_last_delivered;
        let lost = self.rate.total_lost() - self.long_term_last_lost;
        if delivered == 0 || (lost as f64) / (delivered as f64) < LONG_TERM_LOSS_RATIO {
            return;
        }
        // Linux measures policer intervals between delivery timestamps.
        let interval = ((self
            .delivered_at_ns
            .saturating_sub(self.long_term_last_stamp_ns)) as f64)
            / 1e9;
        if interval < 1e-3 {
            return;
        }
        let rate = (delivered as f64) / interval;
        if self.long_term_bandwidth != 0.0 {
            let difference = (rate - self.long_term_bandwidth).abs();
            if difference <= self.long_term_bandwidth * LONG_TERM_BW_RATIO
                || difference <= LONG_TERM_BW_DIFFERENCE
            {
                self.long_term_bandwidth = (self.long_term_bandwidth + rate) / 2.0;
                self.long_term_use = true;
                self.long_term_rounds = 0;
                return;
            }
        }
        self.long_term_bandwidth = rate;
        self.reset_long_term_interval(now_ns);
    }

    fn reset_long_term_interval(&mut self, now_ns: u64) {
        self.long_term_last_stamp_ns = self.delivered_at_ns;
        self.long_term_last_delivered = self.rate.delivered_total();
        self.long_term_last_lost = self.rate.total_lost();
        self.long_term_rounds = 0;
        let _ = now_ns;
    }

    fn reset_long_term_bandwidth(&mut self) {
        self.long_term_bandwidth = 0.0;
        self.long_term_use = false;
        self.long_term_sampling = false;
        self.reset_long_term_interval(self.delivered_at_ns);
    }

    /// Remember a usable cwnd before recovery or ProbeRTT reduction.
    fn save_window(&mut self, window: u32) {
        // Outside a protected episode the checkpoint always overwrites;
        // inside one it only grows (Linux saveWindow parity).
        let protected = self.recovery || self.loss_recovery || self.mode == BbrMode::ProbeRtt;
        if !protected || window > self.prior_window {
            self.prior_window = window;
        }
    }

    /// Return from ProbeRTT according to whether Startup filled the pipe.
    fn reset_mode(&mut self, now_ns: u64) {
        if self.full_bandwidth_reached {
            self.reset_probe_bandwidth(now_ns);
        } else {
            self.mode = BbrMode::Startup;
        }
    }

    /// Start the randomized steady-state gain cycle.
    fn reset_probe_bandwidth(&mut self, now_ns: u64) {
        self.mode = BbrMode::ProbeBw;
        self.cycle_index = self.initial_cycle(now_ns);
        self.cycle_stamp_ns = self.delivered_stamp_ns;
    }

    /// Randomized initial ProbeBW phase (uniform over the seven
    /// non-drain positions, reference mapping parity).
    fn initial_cycle(&mut self, now_ns: u64) -> usize {
        let choices = (PROBE_BW_GAINS.len() as u64) - 1;
        let choice = self.rng.below(choices, now_ns);
        ((PROBE_BW_GAINS.len() as u64 - choice) % PROBE_BW_GAINS.len() as u64) as usize
    }

    /// Full ACK pipeline on one rate sample.
    fn on_rate_sample(&mut self, mut window: u32, sample: &RateSample, info: &AckInfo) -> u32 {
        self.update_bandwidth(sample);
        self.update_ack_aggregation(sample, window);
        self.update_cycle(sample);
        self.check_full_bandwidth(sample);
        let threshold = self.check_drain(sample, info.now_ns);
        window = self.update_minimum_rtt(window, info);
        if sample.delivered > 0 {
            self.idle_restart = false;
        }
        self.set_pacing_rate(window, info.srtt_ns);
        window = self.set_congestion_window(window, sample, info);
        if threshold != 0 {
            self.ssthresh = threshold;
        }
        window
    }
}

impl CongestionControl for Bbr {
    fn on_send(&mut self, info: &SendInfo) {
        self.rate.on_send(info.now_ns, info.flight_bytes);
        if info.flight_bytes == 0 {
            // Empty pipe: Linux CA_EVENT_TX_START idle-restart handling.
            self.delivered_at_ns = info.now_ns;
            if self.application_limited {
                self.idle_restart = true;
                if self.mode == BbrMode::ProbeBw && self.bandwidth > 0.0 {
                    self.pacing_rate = self.effective_bandwidth() * PACING_MARGIN;
                }
            }
            if self.idle_restart {
                // Mirror CA_EVENT_TX_START: the first returning ACK may
                // rotate this epoch under the normal rule.
                self.ack_epoch_stamp_ns = info.now_ns;
                self.ack_epoch_bytes = 0;
            }
            if self.idle_restart
                && self.mode == BbrMode::ProbeRtt
                && self.probe_done_ns != 0
                && info.now_ns >= self.probe_done_ns
            {
                self.minimum_rtt_stamp_ns = info.now_ns;
                if self.window < self.prior_window {
                    self.window = self.prior_window;
                }
                self.reset_mode(info.now_ns);
            }
        }
    }

    fn on_ack(&mut self, info: &AckInfo) -> u32 {
        self.request_app_limited = false;
        self.application_limited = info.app_limited;
        // Below cwnd by more than one MSS: mark the delivery boundary so
        // samples across the bubble do not lower the path model.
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
        if info.acked_bytes > 0 {
            self.delivered_at_ns = info.now_ns;
        }
        if info.delivered_bytes > 0 {
            self.delivered_stamp_ns = info.now_ns;
        }
        let window = self.window;
        let window = self.on_rate_sample(window, &sample, info);
        self.window = window;
        window
    }

    fn on_loss(&mut self, info: &LossInfo) -> u32 {
        // Linux BBR preserves ssthresh and manages recovery with packet
        // conservation rather than a loss-based multiplicative decrease.
        self.save_window(self.window);
        self.rate.note_loss(info.lost_bytes);
        // Timer-declared loss must not repeat in the next ACK sample.
        self.rate.consume_losses_now();
        self.window
    }

    fn on_ecn(&mut self, _info: &EcnInfo) -> u32 {
        // Classic ECE enters transport recovery; BBR keeps the window and
        // lets packet conservation govern (the low-latency ECN alpha
        // model is deliberately not implemented).
        self.save_window(self.window);
        self.window
    }

    fn on_timeout(&mut self, info: &TimeoutInfo) -> u32 {
        self.save_window(self.window);
        self.recovery = false;
        self.loss_recovery = true;
        self.packet_conservation = false;
        self.full_bandwidth = 0.0;
        self.round_start = true;
        // A synthetic loss round feeds the policer sampler.
        let sample = RateSample {
            valid: false,
            delivered: 0,
            interval_ns: 0,
            rate: 0.0,
            acked: 0,
            ack_time_ns: info.now_ns,
            delivered_at_send: 0,
            app_limited: false,
            losses: 1,
            in_flight: 0,
            prior_in_flight: 0,
        };
        self.update_long_term_bandwidth(&sample, info.now_ns);
        // RTO: cwnd resets to one SMSS (RFC 6298/Linux parity).
        self.window = self.config.mss;
        self.window
    }

    /// Tail-loss-probe recovery (Linux `CA_EVENT_TLP_RECOVERY`; C.7e
    /// e-1a). BBRv1 keeps the window under packet conservation; the
    /// acknowledged probe is loss evidence for the delivery rate only
    /// (the mipstack base controller routes the event through the generic
    /// loss-event path). `save_window` deliberately does NOT run: recovery
    /// entry is not what resolved here.
    fn on_tail_loss_probe_recovered(&mut self, info: &TlpRecoveredInfo) -> u32 {
        self.rate.note_loss(info.probe_bytes);
        // The loss must not repeat in the next ACK sample (same discipline
        // as `on_loss`).
        self.rate.consume_losses_now();
        self.window
    }

    fn save_recovery(&mut self) {
        self.save_window(self.window);
    }

    fn restore_recovery(&mut self) {
        // Linux bbr_undo_cwnd parity.
        self.full_bandwidth = 0.0;
        self.full_rounds = 0;
        self.recovery = false;
        self.loss_recovery = false;
        self.packet_conservation = false;
        self.reset_long_term_bandwidth();
        if self.window < self.prior_window {
            self.window = self.prior_window;
        }
        if self.mode == BbrMode::ProbeRtt {
            let minimum = MINIMUM_CWND_MSS.saturating_mul(self.config.mss);
            if self.window > minimum {
                self.window = minimum;
            }
        }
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
        "bbr"
    }

    fn state_name(&self) -> &'static str {
        self.mode.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::congestion::CongestionControl;

    const MSS: u32 = 1000;

    fn config() -> CongestionConfig {
        CongestionConfig::try_new(MSS, 10).expect("valid config")
    }

    fn bbr() -> Bbr {
        Bbr::new(&config())
    }

    fn send(now_ns: u64, flight: u32) -> SendInfo {
        SendInfo {
            now_ns,
            bytes: MSS,
            flight_bytes: flight,
        }
    }

    #[test]
    fn tlp_recovery_keeps_the_window_and_records_loss_evidence() {
        // C.7e e-1a: BBRv1 keeps the window under packet conservation;
        // the recovered probe is delivery-rate evidence only (the
        // mipstack base controller routes CA_EVENT_TLP_RECOVERY
        // through the generic loss-event path).
        let mut b = bbr();
        let window = b.window;
        let out = b.on_tail_loss_probe_recovered(&TlpRecoveredInfo {
            now_ns: 1_000_000,
            probe_bytes: MSS,
            flight_bytes: 2 * MSS,
            app_limited: false,
        });
        assert_eq!(out, window);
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

    // Drive one full round trip through the public API: send `bytes`
    // with `send_flight` already in the network, then ACK the delivery
    // after `rtt_ns` of propagation with `ack_flight` still in flight.
    // Returns the window after the ACK.
    fn round_trip(
        controller: &mut Bbr,
        now_ns: &mut u64,
        send_flight: u32,
        ack_flight: u32,
        bytes: u32,
        rtt_ns: u64,
    ) -> u32 {
        controller.on_send(&send(*now_ns, send_flight));
        *now_ns += rtt_ns;
        let mut info = ack(*now_ns, bytes, bytes, Some(rtt_ns));
        info.flight_bytes = ack_flight;
        controller.on_ack(&info)
    }

    #[test]
    fn lifecycle_startup_drain_probebw_through_public_api() {
        let mut bbr = bbr();
        let mut now = 1_000_000_000u64;
        const RTT: u64 = 20_000_000; // 20 ms propagation delay
        const BYTES: u32 = 100_000; // constant delivery per round

        // Phase 1 — Startup: constant delivery never beats the 25%
        // growth test, so three stagnant rounds complete Startup. The
        // ACK-time flight stays at the window so samples are
        // congestion-limited (no app-limited marking).
        for _ in 0..5 {
            let flight = bbr.cwnd();
            round_trip(&mut bbr, &mut now, flight, u32::MAX, BYTES, RTT);
        }
        assert!(bbr.full_bandwidth_reached);
        assert_eq!(bbr.mode, BbrMode::Drain);
        // Drain entry checkpoints ssthresh at the drain target.
        assert!(bbr.ssthresh() > 0);

        // Phase 2 — Drain: the queue empties; the ACK-time flight falls
        // below the drain target and ProbeBW takes over.
        let flight = bbr.cwnd();
        round_trip(&mut bbr, &mut now, flight, 0, BYTES, RTT);
        assert_eq!(bbr.mode, BbrMode::ProbeBw);
        assert!(bbr.pacing_rate() > 0.0);

        // Phase 3 — ProbeBW: with a neutral (1.0) gain the cycle
        // advances on round boundaries; two more round trips span the
        // minimum RTT and rotate the gain cycle once.
        bbr.cycle_index = 2; // gain 1.0
        bbr.cycle_stamp_ns = bbr.delivered_stamp_ns;
        for _ in 0..2 {
            let flight = bbr.cwnd();
            round_trip(&mut bbr, &mut now, flight, u32::MAX, BYTES, RTT);
        }
        assert_eq!(bbr.mode, BbrMode::ProbeBw);
        assert_eq!(bbr.cycle_index, 3);
    }

    #[test]
    fn starts_in_startup_with_initial_window() {
        let bbr = bbr();
        assert_eq!(bbr.mode(), BbrMode::Startup);
        assert_eq!(bbr.cwnd(), 10 * MSS);
        assert_eq!(bbr.state_name(), "STARTUP");
        assert_eq!(bbr.name(), "bbr");
        assert_eq!(bbr.pacing_rate(), 0.0);
    }

    #[test]
    fn pacing_seeds_from_first_rtt_sample() {
        let mut bbr = bbr();
        let mut now = 1_000_000_000u64;
        // First delivery ACK with a 20ms RTT seeds the pacing rate.
        bbr.on_send(&send(now, 0));
        now += 20_000_000;
        bbr.on_ack(&ack(now, MSS, MSS, Some(20_000_000)));
        // window/rtt · startup gain · margin, with the initial window.
        let expected = 10_000.0 / 0.02 * (739.0 / 256.0) * 0.99;
        assert!((bbr.pacing_rate() - expected).abs() < expected * 0.01);
    }

    #[test]
    fn startup_exits_after_three_stagnant_rounds() {
        let mut bbr = bbr();
        let mut now = 1_000_000_000u64;
        // Establish a 10 MB/s path: every round delivers 100 KB in 10ms.
        let rate_bytes_per_round = 100_000u32;
        let rtt = 10_000_000u64;
        // Feed enough rounds for the max filter to plateau: growth stops
        // once delivered/interval stops beating 1.25×.
        for _ in 0..8 {
            // Send fills the window; ACK delivers a fixed volume.
            bbr.on_send(&send(now, 0));
            now += rtt;
            bbr.on_ack(&ack(
                now,
                rate_bytes_per_round,
                rate_bytes_per_round,
                Some(rtt),
            ));
            now += rtt;
        }
        // With a constant delivery rate the bandwidth plateaus: three
        // stagnant rounds end Startup.
        assert!(
            bbr.full_bandwidth_reached,
            "startup must detect the plateau"
        );
        assert_eq!(bbr.mode(), BbrMode::Drain);
    }

    #[test]
    fn bandwidth_filter_takes_windowed_max() {
        let mut filter = BandwidthFilter::new();
        // Rising then falling rates: the maximum holds until the round
        // window ages the peak out.
        assert_eq!(filter.update(10, 1, 100.0), 100.0);
        assert_eq!(filter.update(10, 2, 50.0), 100.0);
        assert_eq!(filter.update(10, 3, 200.0), 200.0);
        // A higher rate resets all candidates.
        assert_eq!(filter.update(10, 4, 300.0), 300.0);
        // Aging past the window resets.
        assert_eq!(filter.update(10, 15, 10.0), 10.0);
    }

    #[test]
    fn loss_preserves_window_and_ssthresh() {
        let mut bbr = bbr();
        let window_before = bbr.cwnd();
        let ssthresh_before = bbr.ssthresh();
        let after = bbr.on_loss(&LossInfo {
            now_ns: 1_000_000,
            lost_bytes: MSS,
            flight_bytes: window_before,
        });
        // BBR v1 applies no loss-based multiplicative decrease.
        assert_eq!(after, window_before);
        assert_eq!(bbr.ssthresh(), ssthresh_before);
        // The prior window is checkpointed for undo.
        assert_eq!(bbr.prior_window, window_before);
    }

    #[test]
    fn timeout_resets_window_and_arms_loss_recovery() {
        let mut bbr = bbr();
        bbr.window = 20 * MSS;
        let after = bbr.on_timeout(&TimeoutInfo { now_ns: 1_000_000 });
        assert_eq!(after, MSS);
        assert!(bbr.loss_recovery);
        assert!(!bbr.recovery);
        assert!(!bbr.packet_conservation);
        // The first non-recovery ACK restores the checkpointed window.
        let restored = bbr.on_ack(&ack(2_000_000, MSS, MSS, None));
        assert!(restored >= MSS);
        assert!(!bbr.loss_recovery);
    }

    #[test]
    fn recovery_entry_uses_packet_conservation() {
        let mut bbr = bbr();
        bbr.window = 20 * MSS;
        // First in-recovery ACK: cwnd = flight + acked (one released per
        // delivered).
        let mut info = ack(1_000_000, 2 * MSS, 2 * MSS, None);
        info.in_recovery = true;
        info.flight_bytes = 5 * MSS;
        let window = bbr.on_ack(&info);
        assert!(bbr.recovery);
        assert!(bbr.packet_conservation);
        // conserved = flight(5 MSS) + acked(2 MSS) = 7 MSS; the model
        // path may raise it further, never lower.
        assert!(window >= 7 * MSS);
    }

    #[test]
    fn recovery_exit_restores_prior_window() {
        let mut bbr = bbr();
        bbr.window = 20 * MSS;
        bbr.prior_window = 18 * MSS;
        // Enter recovery.
        let mut info = ack(1_000_000, MSS, MSS, None);
        info.in_recovery = true;
        info.flight_bytes = 3 * MSS;
        bbr.on_ack(&info);
        assert!(bbr.recovery);
        // Exit recovery: the window returns to the checkpoint.
        let window = bbr.on_ack(&ack(2_000_000, MSS, MSS, None));
        assert!(!bbr.recovery);
        assert!(!bbr.packet_conservation);
        assert!(window >= 18 * MSS);
    }

    #[test]
    fn undo_recovery_clears_detection_state() {
        let mut bbr = bbr();
        // The recovery reduction damaged the window below the checkpoint.
        bbr.window = 18 * MSS;
        bbr.prior_window = 19 * MSS;
        bbr.full_bandwidth = 5_000_000.0;
        bbr.full_rounds = 2;
        bbr.recovery = true;
        bbr.packet_conservation = true;
        bbr.restore_recovery();
        assert_eq!(bbr.full_bandwidth, 0.0);
        assert_eq!(bbr.full_rounds, 0);
        assert!(!bbr.recovery);
        assert!(!bbr.packet_conservation);
        // The checkpoint window is restored. Undo is raise-only: it rolls
        // the recovery reduction back but never lowers a grown window.
        assert_eq!(bbr.window, 19 * MSS);
        bbr.window = 20 * MSS;
        bbr.restore_recovery();
        assert_eq!(bbr.window, 20 * MSS);
    }

    #[test]
    fn probe_rtt_caps_window_at_four_mss() {
        let mut bbr = bbr();
        bbr.window = 30 * MSS;
        bbr.mode = BbrMode::ProbeRtt;
        // Zero-ack ACK still applies the ProbeRTT cap.
        let window = bbr.on_ack(&ack(1_000_000, 0, 0, None));
        assert_eq!(window, 4 * MSS);
        assert!(bbr.app_limited_hint() || bbr.mode == BbrMode::ProbeRtt);
    }

    #[test]
    fn model_window_uses_initial_window_without_rtt() {
        let mut bbr = bbr();
        // No RTT sample: the BDP fallback is the configured initial window.
        assert_eq!(bbr.model_window(2.0), u64::from(10 * MSS));
        bbr.minimum_rtt_ns = 50_000_000;
        // 10 MB/s × 50ms × 2 = 1 MB.
        bbr.bandwidth = 10_000_000.0;
        assert_eq!(bbr.model_window(2.0), 1_000_000);
    }

    #[test]
    fn quantize_window_applies_allowances_and_floor() {
        let bbr = bbr();
        // pacing_rate = 0 -> quantum = mss; target 0 + 3 MSS, even-segment
        // rounding, floor 4 MSS.
        let q = bbr.quantize_window_at(0, false);
        assert_eq!(q, u64::from(4 * MSS));
        // A large target grows by 3 quanta and rounds to even segments.
        let q = bbr.quantize_window_at(10_000, false);
        assert_eq!(q % u64::from(MSS), 0);
        assert!(q >= 10_000 + 3 * u64::from(MSS));
    }

    #[test]
    fn send_quantum_matches_linux_policy() {
        // Shared helper covered in mod.rs tests; BBR uses it for quanta.
        assert_eq!(send_quantum(0.0, MSS), 0);
        assert_eq!(send_quantum(1_000_000.0, MSS), 2 * MSS);
    }

    #[test]
    fn app_limited_marking_protects_the_model() {
        let mut bbr = bbr();
        // Establish a bandwidth model.
        bbr.bandwidth = 1_000_000.0;
        bbr.bandwidth_filter = BandwidthFilter::new();
        let mut info = ack(1_000_000, MSS, MSS, Some(10_000_000));
        // Flight far below cwnd: app-limited marking engages.
        info.flight_bytes = MSS;
        info.app_limited = true;
        bbr.on_ack(&info);
        // A lower app-limited rate must not lower the established model.
        assert!(bbr.bandwidth >= 1_000_000.0);
    }

    #[test]
    fn delivered_stamp_tracks_delivery() {
        let mut bbr = bbr();
        bbr.on_send(&send(1_000_000, 0));
        bbr.on_ack(&ack(2_000_000, MSS, MSS, None));
        assert_eq!(bbr.delivered_stamp_ns, 2_000_000);
        // A zero-delivery ACK does not move it.
        bbr.on_ack(&ack(3_000_000, 0, 0, None));
        assert_eq!(bbr.delivered_stamp_ns, 2_000_000);
    }

    #[test]
    fn idle_restart_with_empty_pipe_resets_epoch() {
        let mut bbr = bbr();
        bbr.application_limited = true;
        bbr.mode = BbrMode::ProbeBw;
        bbr.bandwidth = 1_000_000.0;
        bbr.pacing_rate = 5_000_000.0;
        // Empty-pipe send while app-limited: idle restart engages and the
        // pacing rate neutralizes to bw·margin.
        bbr.on_send(&send(1_000_000, 0));
        assert!(bbr.idle_restart);
        assert!((bbr.pacing_rate - 1_000_000.0 * 0.99).abs() < 1.0);
        assert_eq!(bbr.ack_epoch_stamp_ns, 1_000_000);
    }

    #[test]
    fn losses_in_ack_shrink_the_window() {
        let mut bbr = bbr();
        bbr.window = 20 * MSS;
        bbr.full_bandwidth_reached = true;
        // A developed model keeps the target far above the post-loss
        // window so the additive growth does not mask the subtraction.
        bbr.minimum_rtt_ns = 20_000_000;
        bbr.bandwidth = 5_000_000.0;
        let mut info = ack(1_000_000, 5 * MSS, 5 * MSS, None);
        info.lost_bytes = 2 * MSS;
        // The window sheds the lost bytes before model growth.
        let window = bbr.on_ack(&info);
        // 20 MSS − 2 MSS lost = 18 MSS, then additive growth to 23 MSS;
        // the model target (2·BDP = 200 KB) never caps it.
        assert_eq!(window, 23 * MSS);
    }

    #[test]
    fn mode_names_cover_every_arm() {
        assert_eq!(BbrMode::Startup.as_str(), "STARTUP");
        assert_eq!(BbrMode::Drain.as_str(), "DRAIN");
        assert_eq!(BbrMode::ProbeBw.as_str(), "PROBE_BW");
        assert_eq!(BbrMode::ProbeRtt.as_str(), "PROBE_RTT");
    }

    #[test]
    fn bandwidth_filter_tracks_linux_minmax_transitions() {
        let mut filter = BandwidthFilter::new();
        filter.reset(0, 100.0);
        // A higher rate resets every candidate.
        assert_eq!(filter.update(10, 1, 150.0), 150.0);
        // A lower rate within the window leaves the maximum untouched.
        assert_eq!(filter.update(10, 2, 140.0), 150.0);
        // Tie branch 1: samples[1]/[2] advance together when they share
        // the oldest round and the delta passes window/4.
        filter.reset(0, 100.0);
        assert_eq!(filter.update(10, 3, 99.0), 100.0);
        // Tie branch 2: samples[2] advances alone once its round matches
        // samples[1] and the delta passes window/2.
        assert_eq!(filter.update(10, 6, 98.0), 100.0);
        // Nested shift: the round delta passes the window twice (the
        // intermediate samples[0] is still too old after the first shift).
        assert_eq!(filter.update(10, 14, 50.0), 98.0);
        // samples[1]/[2] replacement by a mid-rate sample.
        assert_eq!(filter.update(10, 15, 60.0), 98.0);
        // Tie branch 2 diverges samples[2] again, enabling the
        // samples[2]-only replacement on the next sample.
        assert_eq!(filter.update(10, 16, 59.0), 98.0);
        // The plain shift path returns the shifted maximum.
        assert_eq!(filter.update(10, 17, 59.5), 60.0);
        // Round staleness beyond the window resets the filter.
        assert_eq!(filter.update(10, 100, 1.0), 1.0);
    }

    #[test]
    fn gains_and_policer_estimate_follow_state() {
        let mut bbr = bbr();
        // Long-term mode neutralizes the ProbeBW gain to 1.0 and the
        // policer estimate drives the effective bandwidth.
        bbr.mode = BbrMode::ProbeBw;
        bbr.cycle_index = 0;
        bbr.long_term_use = true;
        bbr.long_term_bandwidth = 2_000_000.0;
        assert_eq!(bbr.pacing_gain(), 1.0);
        assert_eq!(bbr.effective_bandwidth(), 2_000_000.0);
        // ProbeRTT neutralizes both gains.
        bbr.mode = BbrMode::ProbeRtt;
        assert_eq!(bbr.pacing_gain(), 1.0);
        assert_eq!(bbr.congestion_window_gain(), 1.0);
        // Without long-term mode the cycle gain table drives pacing.
        bbr.long_term_use = false;
        bbr.mode = BbrMode::ProbeBw;
        bbr.cycle_index = 1;
        assert!(bbr.pacing_gain() < 1.0);
        bbr.cycle_index = 0;
        assert!(bbr.pacing_gain() > 1.0);
        assert_eq!(bbr.congestion_window_gain(), 2.0);
    }

    #[test]
    fn model_and_quantization_guards_and_caps() {
        let mut bbr = bbr();
        // Defensive zero-MSS guards (config validation keeps them inert).
        bbr.config.mss = 0;
        assert_eq!(bbr.model_window_for_bandwidth(1_000_000.0, 1.0), 0);
        assert_eq!(bbr.quantize_window_at(10_000, false), 0);
        bbr.config.mss = MSS;
        // No-RTT fallback: the configured initial window.
        bbr.minimum_rtt_ns = 0;
        assert_eq!(
            bbr.model_window_for_bandwidth(1_000_000.0, 1.0),
            u64::from(bbr.config.initial_cwnd())
        );
        // Non-positive model inputs collapse to zero.
        bbr.minimum_rtt_ns = 20_000_000;
        assert_eq!(bbr.model_window_for_bandwidth(0.0, 1.0), 0);
        assert_eq!(bbr.model_window_for_bandwidth(1_000_000.0, 0.0), 0);
        // The wire limit caps the model and the quantized window.
        assert_eq!(
            bbr.model_window_for_bandwidth(f64::from(MAX_WINDOW) * 100.0, 1.0),
            u64::from(MAX_WINDOW)
        );
        assert_eq!(
            bbr.quantize_window_at(u64::from(MAX_WINDOW), false),
            u64::from(MAX_WINDOW)
        );
        // The ProbeBW high-gain bonus adds two segments.
        bbr.mode = BbrMode::ProbeBw;
        bbr.cycle_index = 0;
        let plain = bbr.quantize_window_at(50 * u64::from(MSS), false);
        let high = bbr.quantize_window_at(50 * u64::from(MSS), true);
        assert_eq!(high - plain, 2 * u64::from(MSS));
    }

    #[test]
    fn inflight_target_quantizes_the_model() {
        let mut bbr = bbr();
        bbr.minimum_rtt_ns = 20_000_000;
        bbr.bandwidth = 5_000_000.0;
        // 2.0-gain target: 2·BDP = 200 KB, quantized to whole segments.
        let target = bbr.inflight_target(2.0);
        assert!(target >= 200_000);
        assert_eq!(target % u64::from(MSS), 0);
        // packets_in_network adds the send quantum above unity gain.
        bbr.pacing_rate = 10_000_000.0;
        let quantum = send_quantum(10_000_000.0, MSS);
        assert_eq!(bbr.packets_in_network(5000, 1.0), 5000);
        assert_eq!(bbr.packets_in_network(5000, 1.25), 5000 + quantum);
        // The u32 saturation holds on both gain sides.
        assert_eq!(bbr.packets_in_network(u32::MAX, 1.0), u32::MAX);
        assert_eq!(bbr.packets_in_network(u32::MAX, 1.25), u32::MAX);
    }

    #[test]
    fn app_limited_samples_do_not_lower_the_bandwidth() {
        let mut bbr = bbr();
        bbr.bandwidth = 5_000_000.0;
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            // Below the stored model.
            rate: 1_000_000.0,
            acked: 1000,
            ack_time_ns: 10_000_000,
            delivered_at_send: 0,
            app_limited: true,
            losses: 0,
            in_flight: 1000,
            prior_in_flight: 1000,
        };
        bbr.update_bandwidth(&sample);
        assert_eq!(bbr.bandwidth, 5_000_000.0);
        // The same sample without the app-limited flag feeds the filter.
        let mut sample = sample;
        sample.app_limited = false;
        bbr.update_bandwidth(&sample);
        assert_eq!(bbr.bandwidth, 1_000_000.0);
    }

    #[test]
    fn ack_aggregation_epoch_caps_and_saturation() {
        // mss 4095 puts the epoch ceiling within a single maximal ACK.
        let config = CongestionConfig::try_new(4095, 1).expect("valid config");
        let mut bbr = Bbr::new(&config);
        let ceiling = (1u64 << 20) * 4095u64;
        let huge = RateSample {
            valid: true,
            delivered: 0,
            interval_ns: 0,
            rate: 0.0,
            acked: u32::MAX,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 0,
            prior_in_flight: 0,
        };
        // epoch + acked >= ceiling: the epoch resets, the accumulated
        // bytes saturate one below the ceiling, and the extra tracks it.
        bbr.update_ack_aggregation(&huge, u32::MAX);
        assert_eq!(bbr.ack_epoch_bytes, ceiling - 1);
        assert_eq!(bbr.extra_acked[0], ceiling as u32 - 1);
        // The window cap bounds the stored extra.
        let mut capped = Bbr::new(&config);
        capped.ack_epoch_stamp_ns = 1_000_000;
        capped.ack_epoch_bytes = 4_000_000_000;
        let small = RateSample {
            acked: 1000,
            ack_time_ns: 1_000_000,
            ..huge
        };
        capped.update_ack_aggregation(&small, 100);
        assert_eq!(capped.extra_acked[0], 100);
    }

    #[test]
    fn probe_cycle_advances_per_gain_and_round_length() {
        let mut bbr = bbr();
        bbr.mode = BbrMode::ProbeBw;
        bbr.minimum_rtt_ns = 20_000_000;
        bbr.cycle_stamp_ns = 1_000_000_000;
        // Full length: 30ms > 20ms min RTT.
        bbr.delivered_stamp_ns = 1_030_000_000;
        bbr.cycle_index = 0; // gain 1.25
        let sample = RateSample {
            valid: true,
            delivered: 1000,
            interval_ns: 10_000_000,
            rate: 0.0,
            acked: 1000,
            ack_time_ns: 1_030_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 1000,
            prior_in_flight: 1000,
        };
        // High gain with the flight below the inflight target: no advance.
        bbr.update_cycle(&sample);
        assert_eq!(bbr.cycle_index, 0);
        // High gain with loss evidence: advance.
        let mut lossy = sample;
        lossy.losses = 1;
        bbr.update_cycle(&lossy);
        assert_eq!(bbr.cycle_index, 1);
        // Low gain (0.75) with a short round: the drain side decides.
        bbr.cycle_stamp_ns = 1_020_000_000; // 10ms <= 20ms: not full length
        bbr.update_cycle(&sample);
        assert_eq!(bbr.cycle_index, 2);
        // Long-term mode: the round length alone decides.
        bbr.cycle_stamp_ns = 1_000_000_000;
        bbr.long_term_use = true;
        bbr.update_cycle(&sample);
        assert_eq!(bbr.cycle_index, 3);
    }

    #[test]
    fn probe_rtt_entry_completion_and_reset() {
        let mut bbr = bbr();
        bbr.minimum_rtt_ns = 20_000_000;
        bbr.minimum_rtt_stamp_ns = 1;
        bbr.window = 20 * MSS;
        bbr.prior_window = 10 * MSS;
        // Expired min-RTT window inside recovery: ProbeRTT engages and the
        // checkpoint raises to the current window.
        let mut info = ack(11_000_000_000, MSS, MSS, None);
        info.flight_bytes = 20 * MSS; // above the 4-MSS minimum flight
        info.in_recovery = true;
        let window = bbr.update_minimum_rtt(20 * MSS, &info);
        assert_eq!(bbr.mode, BbrMode::ProbeRtt);
        assert_eq!(bbr.prior_window, 20 * MSS);
        assert_eq!(window, 20 * MSS);
        // Flight below the minimum: the measurement timer arms.
        info.flight_bytes = 4 * MSS;
        bbr.update_minimum_rtt(20 * MSS, &info);
        assert_eq!(bbr.probe_done_ns, 11_000_000_000 + PROBE_RTT_DURATION_NS);
        assert!(!bbr.probe_round);
        // A packet round completes after the timer: the window restores
        // and the mode resets to Startup (full bandwidth not reached).
        bbr.round_start = true;
        let mut info = ack(11_500_000_000, MSS, MSS, None);
        info.flight_bytes = 4 * MSS;
        let window = bbr.update_minimum_rtt(8 * MSS, &info);
        assert_eq!(window, 20 * MSS);
        assert_eq!(bbr.mode, BbrMode::Startup);
    }

    #[test]
    fn probe_rtt_exit_with_full_bandwidth_arms_probe_bw() {
        let mut bbr = bbr();
        bbr.full_bandwidth_reached = true;
        bbr.minimum_rtt_ns = 20_000_000;
        bbr.minimum_rtt_stamp_ns = 1;
        // Non-recovery expiry: the checkpoint overwrites directly.
        let mut info = ack(11_000_000_000, MSS, MSS, None);
        info.flight_bytes = 20 * MSS;
        bbr.update_minimum_rtt(20 * MSS, &info);
        assert_eq!(bbr.mode, BbrMode::ProbeRtt);
        info.flight_bytes = 4 * MSS;
        bbr.update_minimum_rtt(20 * MSS, &info);
        bbr.round_start = true;
        let mut info = ack(11_500_000_000, MSS, MSS, None);
        info.flight_bytes = 4 * MSS;
        bbr.update_minimum_rtt(20 * MSS, &info);
        // Full bandwidth: the exit lands in ProbeBW with a randomized cycle.
        assert_eq!(bbr.mode, BbrMode::ProbeBw);
    }

    #[test]
    fn losses_at_least_the_window_collapse_to_the_floor() {
        let mut bbr = bbr();
        bbr.window = 5 * MSS;
        let sample = RateSample {
            valid: true,
            delivered: 2 * u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 0.0,
            acked: 2 * MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            // Losses at least the window: collapse to one MSS before the
            // growth and floor rules apply.
            losses: 5 * MSS,
            in_flight: 5 * MSS,
            prior_in_flight: 5 * MSS,
        };
        let info = ack(1_000_000, 2 * MSS, 2 * MSS, None);
        let window = bbr.set_congestion_window(5 * MSS, &sample, &info);
        // 1 MSS collapse then additive growth; the 4-MSS floor holds.
        assert_eq!(window, 4 * MSS);
    }

    #[test]
    fn recovery_exits_raise_to_the_checkpoint() {
        // Loss recovery: the first non-recovery ACK restores the window.
        let mut recovered = bbr();
        recovered.loss_recovery = true;
        recovered.prior_window = 15 * MSS;
        let sample = RateSample {
            valid: true,
            delivered: MSS as u64,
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
        let window = recovered.set_congestion_window(10 * MSS, &sample, &info);
        assert!(!recovered.loss_recovery);
        assert!(window >= 15 * MSS);

        // Packet conservation: the recovery exit clears the flags and
        // raises to the checkpoint.
        {
            let mut conserved = bbr();
            conserved.recovery = true;
            conserved.packet_conservation = true;
            conserved.prior_window = 18 * MSS;
            let window = conserved.set_congestion_window(12 * MSS, &sample, &info);
            assert!(!conserved.recovery);
            assert!(!conserved.packet_conservation);
            assert!(window >= 18 * MSS);
        }
    }

    #[test]
    fn packet_conservation_governs_the_recovery_window() {
        let mut bbr = bbr();
        bbr.recovery = true;
        bbr.packet_conservation = true;
        // In-recovery ACK: the conservation flags stay armed.
        let mut info = ack(1_000_000, 2 * MSS, 2 * MSS, None);
        info.in_recovery = true;
        let conserved = RateSample {
            valid: true,
            delivered: 2 * u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 0.0,
            acked: 2 * MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 20 * MSS,
            prior_in_flight: 20 * MSS,
        };
        // Conservation floor: the window never drops below flight + acked.
        let window = bbr.set_congestion_window(10 * MSS, &conserved, &info);
        assert!(window >= 22 * MSS);
        // The minimum floor still applies under conservation.
        let tiny = RateSample {
            acked: MSS,
            in_flight: MSS,
            prior_in_flight: MSS,
            delivered: MSS as u64,
            ..conserved
        };
        let window = bbr.set_congestion_window(MSS, &tiny, &info);
        assert_eq!(window, 4 * MSS);
        // Conservation during ProbeRTT pins the window to the minimum.
        bbr.mode = BbrMode::ProbeRtt;
        let window = bbr.set_congestion_window(20 * MSS, &conserved, &info);
        assert_eq!(window, 4 * MSS);
        // Without conservation the ProbeRTT cap still applies.
        bbr.packet_conservation = false;
        bbr.recovery = false;
        let mut info = ack(1_000_000, 2 * MSS, 2 * MSS, None);
        info.in_recovery = false;
        let window = bbr.set_congestion_window(20 * MSS, &conserved, &info);
        assert_eq!(window, 4 * MSS);
        // Zero ack: the ProbeRTT cap still applies.
        let zero = RateSample {
            acked: 0,
            ..conserved
        };
        let window = bbr.set_congestion_window(20 * MSS, &zero, &info);
        assert_eq!(window, 4 * MSS);
    }

    #[test]
    fn growth_below_the_minimum_floor_raises_to_it() {
        let mut bbr = bbr();
        let sample = RateSample {
            valid: true,
            delivered: 100,
            interval_ns: 10_000_000,
            rate: 0.0,
            acked: 100,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: 100,
            prior_in_flight: 100,
        };
        let info = ack(1_000_000, 100, 100, None);
        let window = bbr.set_congestion_window(1000, &sample, &info);
        assert_eq!(window, 4 * MSS);
    }

    #[test]
    fn pacing_initialization_handles_missing_rtt() {
        let mut bbr = bbr();
        // No SRTT yet: the 1 ms placeholder seeds the rate.
        bbr.initialize_pacing_rate(10 * MSS, 0);
        assert!(bbr.pacing_rate > 0.0);
        assert!(!bbr.has_seen_rtt);
        // With SRTT the flag arms and the rate follows the real RTT.
        bbr.initialize_pacing_rate(10 * MSS, 20_000_000);
        assert!(bbr.has_seen_rtt);
        assert!(bbr.pacing_rate > 0.0);
    }

    #[test]
    fn save_window_respects_protected_episodes() {
        let mut bbr = bbr();
        // Unprotected: the checkpoint always overwrites.
        bbr.prior_window = 5 * MSS;
        bbr.save_window(10 * MSS);
        assert_eq!(bbr.prior_window, 10 * MSS);
        // Protected with a larger window: grows.
        bbr.recovery = true;
        bbr.save_window(15 * MSS);
        assert_eq!(bbr.prior_window, 15 * MSS);
        // Protected with a smaller window: holds (the skip path).
        bbr.save_window(12 * MSS);
        assert_eq!(bbr.prior_window, 15 * MSS);
    }

    #[test]
    fn long_term_policer_sampling_and_use() {
        let mut bbr = bbr();
        // Seed delivery accounting: 10 KB delivered, 4 KB lost.
        bbr.rate.on_send(1_000_000_000, 10 * MSS);
        bbr.rate
            .on_ack(1_010_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
        bbr.rate.note_loss(4 * MSS);
        bbr.delivered_at_ns = 1_010_000_000;
        let sample = RateSample {
            valid: true,
            delivered: 10 * u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 1_000_000.0,
            acked: 10 * MSS,
            ack_time_ns: 1_010_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 4 * MSS,
            in_flight: 10 * MSS,
            prior_in_flight: 10 * MSS,
        };
        // Sampling starts on the first loss-bearing sample.
        bbr.update_long_term_bandwidth(&sample, 1_010_000_000);
        assert!(bbr.long_term_sampling);
        // Three packet-timed rounds accumulate without an estimate.
        for _ in 0..3 {
            bbr.round_start = true;
            bbr.update_long_term_bandwidth(&sample, 1_050_000_000);
        }
        assert_eq!(bbr.long_term_bandwidth, 0.0);
        // Another 10 KB delivered and 4 KB lost within the sampling
        // interval: the fourth round lands the first estimate.
        bbr.rate.on_send(1_100_000_000, 10 * MSS);
        bbr.rate
            .on_ack(1_200_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
        bbr.rate.note_loss(4 * MSS);
        bbr.delivered_at_ns = 1_200_000_000;
        bbr.round_start = true;
        bbr.update_long_term_bandwidth(&sample, 1_200_000_000);
        assert!(bbr.long_term_bandwidth > 0.0);
        // An agreeing second estimate (10 KB / 200 ms) averages and
        // switches to use mode.
        bbr.rate.on_send(1_300_000_000, 10 * MSS);
        bbr.rate
            .on_ack(1_400_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
        bbr.rate.note_loss(4 * MSS);
        bbr.delivered_at_ns = 1_400_000_000;
        for _ in 0..4 {
            bbr.round_start = true;
            bbr.update_long_term_bandwidth(&sample, 1_400_000_000);
        }
        assert!(bbr.long_term_use);
        // Use mode with ProbeBW rounds: the round budget expires.
        bbr.mode = BbrMode::ProbeBw;
        bbr.round_start = true;
        for _ in 0..LONG_TERM_USE_ROUNDS {
            bbr.update_long_term_bandwidth(&sample, 1_600_000_000);
        }
        assert!(!bbr.long_term_use);
        assert_eq!(bbr.long_term_bandwidth, 0.0);
    }

    #[test]
    fn long_term_policer_gates_and_resets() {
        let mut bbr = bbr();
        bbr.rate.on_send(1_000_000_000, 10 * MSS);
        bbr.rate
            .on_ack(1_010_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
        bbr.rate.note_loss(4 * MSS);
        bbr.delivered_at_ns = 1_010_000_000;
        // App-limited sample resets the sampler before any estimate.
        let app_limited = RateSample {
            valid: true,
            delivered: 10 * u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 1_000_000.0,
            acked: 10 * MSS,
            ack_time_ns: 1_010_000_000,
            delivered_at_send: 0,
            app_limited: true,
            losses: 4 * MSS,
            in_flight: 10 * MSS,
            prior_in_flight: 10 * MSS,
        };
        bbr.update_long_term_bandwidth(&app_limited, 1_010_000_000);
        assert!(!bbr.long_term_sampling);
        // Start sampling, then exceed the maximum round count: reset.
        let sample = RateSample {
            app_limited: false,
            ..app_limited
        };
        bbr.update_long_term_bandwidth(&sample, 1_010_000_000);
        assert!(bbr.long_term_sampling);
        for round in 0..=LONG_TERM_MAX_ROUNDS {
            bbr.round_start = true;
            bbr.delivered_at_ns = 1_000_000_000 + u64::from(round) * 100_000_000;
            bbr.update_long_term_bandwidth(&sample, bbr.delivered_at_ns);
        }
        assert!(!bbr.long_term_sampling);
        // Zero delivery within the sampling window: no estimate.
        bbr.rate.on_send(2_000_000_000, 0);
        bbr.delivered_at_ns = 2_000_000_000;
        bbr.update_long_term_bandwidth(&sample, 2_000_000_000);
        assert_eq!(bbr.long_term_bandwidth, 0.0);
    }

    #[test]
    fn idle_restart_paths_in_send() {
        let mut probing = bbr();
        // ProbeBW idle restart: the pacing rate neutralizes to bw·margin.
        probing.mode = BbrMode::ProbeBw;
        probing.bandwidth = 1_000_000.0;
        probing.application_limited = true;
        probing.on_send(&send(1_000_000, 0));
        assert!(probing.idle_restart);
        assert!((probing.pacing_rate - 1_000_000.0 * PACING_MARGIN).abs() < 1.0);
        // ProbeRTT completion through the idle-restart send path.
        {
            let mut rtt = bbr();
            rtt.mode = BbrMode::ProbeRtt;
            rtt.idle_restart = true;
            rtt.probe_done_ns = 500_000;
            rtt.prior_window = 15 * MSS;
            rtt.window = 10 * MSS;
            rtt.on_send(&send(1_000_000, 0));
            // The window restored and the mode reset (full bandwidth
            // unset: Startup).
            assert_eq!(rtt.window, 15 * MSS);
            assert_eq!(rtt.mode, BbrMode::Startup);
        }
    }

    #[test]
    fn loss_and_ecn_notifications_preserve_the_window() {
        let mut bbr = bbr();
        bbr.window = 20 * MSS;
        // Loss: the checkpoint saves, the loss accounting consumes.
        let window = bbr.on_loss(&LossInfo {
            now_ns: 1_000_000,
            lost_bytes: 2 * MSS,
            flight_bytes: 20 * MSS,
        });
        assert_eq!(window, 20 * MSS);
        assert_eq!(bbr.prior_window, 20 * MSS);
        // ECN: the window is preserved (packet conservation governs).
        let window = bbr.on_ecn(&EcnInfo { now_ns: 2_000_000 });
        assert_eq!(window, 20 * MSS);
        // The recovery snapshot pair round-trips through the trait: the
        // checkpoint saves the current window, undo raises back to it.
        bbr.window = 18 * MSS;
        bbr.prior_window = 5 * MSS;
        bbr.save_recovery();
        assert_eq!(bbr.prior_window, 18 * MSS);
        bbr.window = 12 * MSS;
        bbr.restore_recovery();
        assert_eq!(bbr.window, 18 * MSS);
    }

    #[test]
    fn restore_recovery_caps_probe_rtt_window() {
        let mut bbr = bbr();
        bbr.mode = BbrMode::ProbeRtt;
        bbr.prior_window = 20 * MSS;
        bbr.window = 20 * MSS;
        bbr.restore_recovery();
        // ProbeRTT exit caps the restored window at the minimum.
        assert_eq!(bbr.window, 4 * MSS);
    }

    #[test]
    fn probe_rtt_entry_during_recovery_keeps_the_larger_window() {
        // A recovery-grown window above the checkpoint becomes the new
        // checkpoint on ProbeRTT entry (expired ten-second filter,
        // non-idle, non-ProbeRTT mode).
        {
            let mut grown = bbr();
            grown.minimum_rtt_ns = 10_000_000;
            grown.minimum_rtt_stamp_ns = 0;
            grown.prior_window = 5 * MSS;
            let mut info = ack(20_000_000_000, MSS, MSS, Some(10_000_000));
            info.in_recovery = true;
            let window = grown.update_minimum_rtt(10 * MSS, &info);
            assert_eq!(grown.mode, BbrMode::ProbeRtt);
            assert_eq!(grown.prior_window, 10 * MSS);
            assert_eq!(window, 10 * MSS);
        }
        // The complement: a window at or below the checkpoint leaves it
        // untouched.
        {
            let mut smaller = bbr();
            smaller.minimum_rtt_ns = 10_000_000;
            smaller.minimum_rtt_stamp_ns = 0;
            smaller.prior_window = 10 * MSS;
            let mut info = ack(20_000_000_000, MSS, MSS, Some(10_000_000));
            info.in_recovery = true;
            let window = smaller.update_minimum_rtt(5 * MSS, &info);
            assert_eq!(smaller.mode, BbrMode::ProbeRtt);
            assert_eq!(smaller.prior_window, 10 * MSS);
            assert_eq!(window, 5 * MSS);
        }
    }

    #[test]
    fn recovery_exits_raise_the_window_to_the_checkpoint() {
        // The rate seed lifts delivered_total to the initial window so
        // the startup growth floor stays inert; the zero-bandwidth model
        // with a known RTT keeps the growth target at the quantization
        // floor below the checkpoint.
        let sample = RateSample {
            valid: true,
            delivered: u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 800_000.0,
            acked: MSS,
            ack_time_ns: 1_010_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        // Loss-recovery exit: the window rises to the checkpoint.
        {
            let mut controller = bbr();
            controller.minimum_rtt_ns = 20_000_000;
            controller.rate.on_send(1_000_000_000, 10 * MSS);
            controller
                .rate
                .on_ack(1_010_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
            controller.loss_recovery = true;
            controller.prior_window = 20 * MSS;
            let info = ack(1_010_000_000, MSS, MSS, None);
            let window = controller.set_congestion_window(5 * MSS, &sample, &info);
            assert!(!controller.loss_recovery);
            assert_eq!(window, 20 * MSS);
        }
        // Packet-timed recovery exit: the same raise applies.
        {
            let mut controller = bbr();
            controller.minimum_rtt_ns = 20_000_000;
            controller.rate.on_send(1_000_000_000, 10 * MSS);
            controller
                .rate
                .on_ack(1_010_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
            controller.recovery = true;
            controller.packet_conservation = true;
            controller.prior_window = 20 * MSS;
            let info = ack(1_010_000_000, MSS, MSS, None);
            let window = controller.set_congestion_window(5 * MSS, &sample, &info);
            assert!(!controller.recovery);
            assert!(!controller.packet_conservation);
            assert_eq!(window, 20 * MSS);
        }
    }

    #[test]
    fn recovery_exits_with_an_unchanged_checkpoint_stay_inert() {
        // The complement of the raise: a window already covering the
        // checkpoint exits without raising, and the seeded delivery
        // total plus the floored growth target keep the window verbatim.
        let sample = RateSample {
            valid: true,
            delivered: u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 800_000.0,
            acked: MSS,
            ack_time_ns: 1_010_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        // (a) Loss-recovery exit above the checkpoint.
        {
            let mut controller = bbr();
            controller.minimum_rtt_ns = 20_000_000;
            controller.rate.on_send(1_000_000_000, 10 * MSS);
            controller
                .rate
                .on_ack(1_010_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
            controller.loss_recovery = true;
            controller.prior_window = 5 * MSS;
            let info = ack(1_010_000_000, MSS, MSS, None);
            let window = controller.set_congestion_window(10 * MSS, &sample, &info);
            assert!(!controller.loss_recovery);
            assert_eq!(window, 10 * MSS);
        }
        // (b) Packet-timed recovery exit above the checkpoint.
        {
            let mut controller = bbr();
            controller.minimum_rtt_ns = 20_000_000;
            controller.rate.on_send(1_000_000_000, 10 * MSS);
            controller
                .rate
                .on_ack(1_010_000_000, 10 * MSS, 10 * MSS, 10 * MSS, 0);
            controller.recovery = true;
            controller.packet_conservation = true;
            controller.prior_window = 5 * MSS;
            let info = ack(1_010_000_000, MSS, MSS, None);
            let window = controller.set_congestion_window(10 * MSS, &sample, &info);
            assert!(!controller.recovery);
            assert_eq!(window, 10 * MSS);
        }
    }

    #[test]
    fn long_term_policer_remaining_gates() {
        let lossless = RateSample {
            valid: true,
            delivered: u64::from(MSS),
            interval_ns: 10_000_000,
            rate: 800_000.0,
            acked: MSS,
            ack_time_ns: 1_000_000,
            delivered_at_send: 0,
            app_limited: false,
            losses: 0,
            in_flight: MSS,
            prior_in_flight: MSS,
        };
        // (a) Not sampling and loss-free: the sampler stays inert.
        let mut sampler = bbr();
        sampler.update_long_term_bandwidth(&lossless, 1_000_000_000);
        assert!(!sampler.long_term_sampling);
        // (b) Use mode outside ProbeBW rounds: the round counter holds.
        sampler.long_term_use = true;
        sampler.mode = BbrMode::Startup;
        sampler.round_start = true;
        sampler.update_long_term_bandwidth(&lossless, 1_000_000_000);
        assert!(sampler.long_term_use);
        assert_eq!(sampler.long_term_rounds, 0);
        // (c) Sampling with rounds inside the budget but no losses: no
        // evaluation happens.
        sampler.long_term_use = false;
        sampler.long_term_sampling = true;
        sampler.long_term_rounds = LONG_TERM_MIN_ROUNDS;
        sampler.round_start = false;
        sampler.update_long_term_bandwidth(&lossless, 1_000_000_000);
        assert_eq!(sampler.long_term_bandwidth, 0.0);
        // (d) A sub-millisecond delivery interval: the guard returns
        // before computing a rate.
        sampler.rate.on_send(1_000_000_000, MSS);
        sampler.rate.on_ack(1_000_500_000, MSS, MSS, MSS, 0);
        sampler.rate.note_loss(200);
        sampler.delivered_at_ns = 1_000_500_000;
        sampler.long_term_last_delivered = 0;
        sampler.long_term_last_lost = 0;
        sampler.long_term_last_stamp_ns = 1_000_000_000;
        let lossy = RateSample {
            losses: 200,
            ..lossless
        };
        sampler.update_long_term_bandwidth(&lossy, 1_000_500_000);
        assert_eq!(sampler.long_term_bandwidth, 0.0);
        // (e) A second estimate within the fixed difference bound
        // averages into use mode.
        {
            let mut averaging = bbr();
            averaging.long_term_sampling = true;
            averaging.long_term_bandwidth = 1000.0;
            averaging.long_term_rounds = LONG_TERM_MIN_ROUNDS;
            averaging.round_start = false;
            averaging.rate.on_send(1_000_000_000, 1400);
            averaging.rate.on_ack(2_000_000_000, 1400, 1400, 1400, 0);
            averaging.rate.note_loss(300);
            averaging.delivered_at_ns = 2_000_000_000;
            averaging.long_term_last_delivered = 0;
            averaging.long_term_last_lost = 0;
            averaging.long_term_last_stamp_ns = 1_000_000_000;
            let sample = RateSample {
                losses: 300,
                ..lossless
            };
            averaging.update_long_term_bandwidth(&sample, 2_000_000_000);
            // rate = 1400 B/s; the 400 B/s difference exceeds the eighth
            // of the estimate but stays within the fixed bound.
            assert!(averaging.long_term_use);
            assert!((averaging.long_term_bandwidth - 1200.0).abs() < 1e-9);
        }
        // (f) A difference beyond both bounds replaces the estimate.
        {
            let mut replacing = bbr();
            replacing.long_term_sampling = true;
            replacing.long_term_bandwidth = 10_000.0;
            replacing.long_term_rounds = LONG_TERM_MIN_ROUNDS;
            replacing.round_start = false;
            replacing.rate.on_send(1_000_000_000, 100_000);
            replacing
                .rate
                .on_ack(2_000_000_000, 100_000, 100_000, 100_000, 0);
            replacing.rate.note_loss(20_000);
            replacing.delivered_at_ns = 2_000_000_000;
            replacing.long_term_last_delivered = 0;
            replacing.long_term_last_lost = 0;
            replacing.long_term_last_stamp_ns = 1_000_000_000;
            let sample = RateSample {
                losses: 20_000,
                ..lossless
            };
            replacing.update_long_term_bandwidth(&sample, 2_000_000_000);
            // rate = 100_000 B/s; the difference exceeds both bounds.
            assert!(!replacing.long_term_use);
            assert!((replacing.long_term_bandwidth - 100_000.0).abs() < 1e-9);
        }
    }

    #[test]
    fn idle_send_paths_leave_the_window_and_pacing_alone() {
        // (a) App-limited idle outside ProbeBW: no pacing neutralization.
        let mut limited = bbr();
        limited.application_limited = true;
        limited.mode = BbrMode::Startup;
        limited.bandwidth = 1_000_000.0;
        limited.pacing_rate = 7.0;
        limited.on_send(&send(1_000_000, 0));
        assert!(limited.idle_restart);
        assert_eq!(limited.pacing_rate, 7.0);
        // (b) ProbeRTT idle completion with the window already at the
        // checkpoint: the raise branch stays inert.
        let mut rtt = bbr();
        rtt.mode = BbrMode::ProbeRtt;
        rtt.idle_restart = true;
        rtt.probe_done_ns = 500_000;
        rtt.prior_window = 10 * MSS;
        rtt.window = 10 * MSS;
        rtt.on_send(&send(1_000_000, 0));
        assert_eq!(rtt.window, 10 * MSS);
        assert_eq!(rtt.mode, BbrMode::Startup);
    }

    #[test]
    fn restore_recovery_probe_rtt_cap_respects_a_small_checkpoint() {
        let mut bbr = bbr();
        bbr.mode = BbrMode::ProbeRtt;
        bbr.prior_window = 4 * MSS;
        bbr.window = 4 * MSS;
        bbr.restore_recovery();
        // The restored window never exceeds the minimum: the cap stays
        // inert.
        assert_eq!(bbr.window, 4 * MSS);
    }
}
