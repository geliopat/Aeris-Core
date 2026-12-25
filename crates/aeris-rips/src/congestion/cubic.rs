//! CUBIC congestion control (RFC 9438) with the RFC 9406 HyStart++
//! startup modifier.
//!
//! Clean-room port of the verified semantics (RFC 9438 + mipstack
//! `congestion_cubic.go` parity):
//! - W_max tracking with the 0.85 decay when the current window sits
//!   below the previous maximum at a congestion event;
//! - K = cbrt((W_max − W_c)/C) with C = 0.4 fixed, epoch reset per event;
//! - the α = 9/17 recovery blend until W_est recovers cwnd_prior, then
//!   α = 1 (RFC 9438 §4.3);
//! - the growth target clamped into `[current, 1.5·current]` and the
//!   one-RTT-ahead target curve point;
//! - β = 0.7 multiplicative decrease with the RFC 5682 two-segment floor
//!   on loss and the one-segment ECN floor;
//! - the timeout rule: the window at the following congestion-avoidance
//!   entry becomes both W_max and W_est with K = 0;
//! - idle-epoch freezing across application-limited gaps (Linux
//!   `CA_EVENT_TX_START` parity);
//! - a recovery checkpoint for spurious-episode undo (Eifel/F-RTO/DSACK,
//!   driven by the C.4c layer);
//! - credit-based fractional growth so a large window never grows once
//!   per ACK through integer rounding.
//!
//! Windows are stored in bytes; the curve arithmetic runs in segment
//! (MSS) units exactly like the reference, converted at the boundary.

use crate::congestion::hystart::HyStart;
use crate::congestion::{
    AckInfo, CongestionConfig, CongestionControl, EcnInfo, LossInfo, MAX_WINDOW, SendInfo,
    TimeoutInfo, apply_congestion_increase, apply_slow_start, congestion_threshold_with_floor,
    congestion_window_limited,
};

/// C growth constant (RFC 9438 §4.1 fixed value).
const C: f64 = 0.4;
/// RFC 9438 §4.3 recovery blend: α = 3(1−β)/(1+β) for β = 0.7.
const ALPHA: f64 = 9.0 / 17.0;
/// W_max decay when the window at an event sits below the previous max.
const W_MAX_DECAY: f64 = 0.85;
/// Upper clamp of the growth target relative to the current window.
const TARGET_MAX_FACTOR: f64 = 1.5;
/// β = 0.7 as the reference fixed-point pair.
const BETA_NUMERATOR: u32 = 7;
const BETA_DENOMINATOR: u32 = 10;
/// Loss floor: two segments (RFC 5682/6582).
const LOSS_FLOOR_SEGMENTS: u32 = 2;
/// ECN floor: one segment.
const ECN_FLOOR_SEGMENTS: u32 = 1;

/// Algorithm-private snapshot taken before a possibly spurious recovery.
#[derive(Clone, Copy, Debug)]
struct Recovery {
    epoch_start_ns: u64,
    last_send_ns: u64,
    app_limited_since_ns: u64,
    last_maximum: f64,
    prior_window: f64,
    estimate: f64,
    origin: f64,
    k: f64,
    credit: f64,
    after_timeout: bool,
}

/// One CUBIC connection controller.
#[derive(Clone, Debug)]
pub struct Cubic {
    window: u32,
    ssthresh: u32,
    config: CongestionConfig,
    epoch_start_ns: u64,
    last_send_ns: u64,
    app_limited_since_ns: u64,
    last_maximum: f64,
    prior_window: f64,
    estimate: f64,
    origin: f64,
    k: f64,
    credit: f64,
    after_timeout: bool,
    hystart: HyStart,
    hystart_armed: bool,
    recovery: Option<Recovery>,
}

impl Cubic {
    /// Construct one independent CUBIC controller. The initial slow-start
    /// threshold sits at the wire limit: classic behaviour grows until
    /// the first congestion event, and HyStart++ provides the early exit.
    pub fn new(config: &CongestionConfig) -> Self {
        Self {
            window: config.initial_cwnd(),
            ssthresh: MAX_WINDOW,
            config: *config,
            epoch_start_ns: 0,
            last_send_ns: 0,
            app_limited_since_ns: 0,
            last_maximum: 0.0,
            prior_window: 0.0,
            estimate: 0.0,
            origin: 0.0,
            k: 0.0,
            credit: 0.0,
            after_timeout: false,
            hystart: HyStart::new(0),
            hystart_armed: true,
            recovery: None,
        }
    }

    /// One congestion event: β decrease, epoch reset, W_max bookkeeping.
    fn reduce(&mut self, window: u32, minimum_segments: u32) -> u32 {
        let mss = f64::from(self.config.mss);
        let current = f64::from(window) / mss;
        if self.last_maximum != 0.0 && current < self.last_maximum {
            self.last_maximum = current * W_MAX_DECAY;
        } else {
            self.last_maximum = current;
        }
        self.epoch_start_ns = 0;
        self.app_limited_since_ns = 0;
        self.prior_window = current;
        self.estimate = 0.0;
        self.credit = 0.0;
        self.after_timeout = false;
        congestion_threshold_with_floor(
            window,
            self.config.mss,
            BETA_NUMERATOR,
            BETA_DENOMINATOR,
            minimum_segments,
        )
    }

    /// Advance the cubic curve by one congestion-avoidance ACK.
    fn congestion_avoidance(&mut self, window: u32, acknowledged: u32, info: &AckInfo) -> u32 {
        let mss = self.config.mss;
        if window == 0 || acknowledged == 0 || mss < 1 {
            return window;
        }
        let current = f64::from(window) / f64::from(mss);
        if self.epoch_start_ns == 0 {
            self.epoch_start_ns = info.now_ns;
            self.estimate = current;
            // RFC 9438 §4.10: cwnd_prior at the first loss-free slow-start
            // exit; later epochs retain the last congestion value.
            if self.prior_window == 0.0 {
                self.prior_window = current;
            }
            if self.after_timeout {
                self.last_maximum = current;
                self.origin = current;
                self.k = 0.0;
                self.after_timeout = false;
            } else if self.last_maximum > current {
                self.origin = self.last_maximum;
                self.k = ((self.last_maximum - current) / C).cbrt();
            } else {
                self.origin = current;
                self.k = 0.0;
            }
        }
        let mut alpha = ALPHA;
        if self.prior_window > 0.0 && self.estimate >= self.prior_window {
            alpha = 1.0;
        }
        self.estimate += alpha * f64::from(acknowledged) / f64::from(window);
        // A queued ACK can postdate the send that resumed the epoch; the
        // elapsed CA time never goes negative (RFC 9438 §4.2 parity).
        let elapsed = ((info.now_ns.saturating_sub(self.epoch_start_ns)) as f64) / 1e9;
        // RFC 9438 §4.2 fixes the exponent at three: evaluate directly.
        let curve_offset = elapsed - self.k;
        let target_offset = elapsed + (info.srtt_ns as f64) / 1e9 - self.k;
        let curve = C * curve_offset * curve_offset * curve_offset + self.origin;
        let mut target = C * target_offset * target_offset * target_offset + self.origin;
        if target < current {
            target = current;
        } else if target > TARGET_MAX_FACTOR * current {
            target = TARGET_MAX_FACTOR * current;
        }
        let increment = if curve < self.estimate {
            (self.estimate - current) * f64::from(mss)
        } else if target > current {
            f64::from(acknowledged) * (target - current) / current
        } else {
            0.0
        };
        apply_congestion_increase(window, &mut self.credit, increment)
    }
}

impl CongestionControl for Cubic {
    fn on_send(&mut self, info: &SendInfo) {
        // Freeze the epoch across application-idle periods (Linux
        // CA_EVENT_TX_START parity): wall-clock idle time must not move
        // the resumed flow ahead on the growth curve.
        if self.epoch_start_ns != 0 {
            let mut idle_since = self.app_limited_since_ns;
            if idle_since == 0 && info.flight_bytes == 0 {
                idle_since = self.last_send_ns;
            }
            if idle_since != 0 && info.now_ns > idle_since {
                self.epoch_start_ns += info.now_ns - idle_since;
                // Linux clamps the shifted epoch to the returning
                // transmission: the ACK that opened the epoch can postdate
                // the last send.
                if self.epoch_start_ns > info.now_ns {
                    self.epoch_start_ns = info.now_ns;
                }
            }
        }
        if self.app_limited_since_ns != 0 {
            self.app_limited_since_ns = 0;
        }
        self.last_send_ns = info.now_ns;
    }

    fn on_ack(&mut self, info: &AckInfo) -> u32 {
        let mss = self.config.mss;
        // Below cwnd by more than one MSS: the sender is not filling the
        // pipe; record the app-limited start and leave the window alone.
        if !congestion_window_limited(self.window, info.flight_bytes, mss) {
            if self.app_limited_since_ns == 0 {
                self.app_limited_since_ns = info.now_ns;
            }
            return self.window;
        }
        let mut acknowledged = info.acked_bytes;
        // HyStart++ gates slow-start growth (RFC 9406); once disabled it
        // never restarts for the connection lifetime.
        if self.window < self.ssthresh && self.hystart_armed {
            let (growth, completed) =
                self.hystart
                    .on_ack(info.ack_seq, info.send_next, acknowledged, info.rtt_ns);
            if completed {
                self.ssthresh = self.window;
                self.hystart_armed = false;
            }
            acknowledged = growth;
        }
        let (window, rest) = apply_slow_start(self.window, acknowledged, self.ssthresh);
        self.window = window;
        if rest > 0 {
            self.window = self.congestion_avoidance(window, rest, info);
        }
        self.window
    }

    fn on_loss(&mut self, _info: &LossInfo) -> u32 {
        self.hystart.disable();
        self.hystart_armed = false;
        let threshold = self.reduce(self.window, LOSS_FLOOR_SEGMENTS);
        self.ssthresh = threshold;
        // Recovery entry: cwnd = ssthresh (RFC 5682 parity; the C.4c layer
        // may refine with fast-retransmit accounting and undo).
        self.window = self.window.min(threshold);
        self.window
    }

    fn on_ecn(&mut self, _info: &EcnInfo) -> u32 {
        self.hystart.disable();
        self.hystart_armed = false;
        let threshold = self.reduce(self.window, ECN_FLOOR_SEGMENTS);
        self.ssthresh = threshold;
        // Classic ECE drops the window to the decreased threshold.
        self.window = threshold;
        self.window
    }

    fn on_timeout(&mut self, _info: &TimeoutInfo) -> u32 {
        self.hystart.disable();
        self.hystart_armed = false;
        self.epoch_start_ns = 0;
        self.last_send_ns = 0;
        self.app_limited_since_ns = 0;
        self.last_maximum = 0.0;
        // cwnd_prior is the window at the timeout even though W_max for
        // the next epoch resets at the later CA entry point; keeping the
        // two distinct prevents α = 1 before the pre-timeout window is
        // recovered (RFC 9438 §4.3).
        let current = f64::from(self.window) / f64::from(self.config.mss);
        self.prior_window = current;
        self.estimate = 0.0;
        self.origin = 0.0;
        self.k = 0.0;
        self.credit = 0.0;
        self.after_timeout = true;
        self.ssthresh = congestion_threshold_with_floor(
            self.window,
            self.config.mss,
            BETA_NUMERATOR,
            BETA_DENOMINATOR,
            LOSS_FLOOR_SEGMENTS,
        );
        // RTO: cwnd resets to one SMSS (RFC 6298/Linux parity).
        self.window = self.config.mss;
        self.window
    }

    fn save_recovery(&mut self) {
        self.recovery = Some(Recovery {
            epoch_start_ns: self.epoch_start_ns,
            last_send_ns: self.last_send_ns,
            app_limited_since_ns: self.app_limited_since_ns,
            last_maximum: self.last_maximum,
            prior_window: self.prior_window,
            estimate: self.estimate,
            origin: self.origin,
            k: self.k,
            credit: self.credit,
            after_timeout: self.after_timeout,
        });
    }

    fn restore_recovery(&mut self) {
        if let Some(checkpoint) = self.recovery.take() {
            self.epoch_start_ns = checkpoint.epoch_start_ns;
            self.last_send_ns = checkpoint.last_send_ns;
            self.app_limited_since_ns = checkpoint.app_limited_since_ns;
            self.last_maximum = checkpoint.last_maximum;
            self.prior_window = checkpoint.prior_window;
            self.estimate = checkpoint.estimate;
            self.origin = checkpoint.origin;
            self.k = checkpoint.k;
            self.credit = checkpoint.credit;
            self.after_timeout = checkpoint.after_timeout;
        }
    }

    fn cwnd(&self) -> u32 {
        self.window
    }

    fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    fn pacing_rate(&self) -> f64 {
        // Window-controlled: the C.4c layer falls back to cwnd/RTT pacing.
        0.0
    }

    fn app_limited_hint(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "cubic"
    }

    fn state_name(&self) -> &'static str {
        if self.window < self.ssthresh {
            "SLOW_START"
        } else {
            "CONGESTION_AVOIDANCE"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::congestion::{
        AckInfo, CongestionConfig, CongestionControl, EcnInfo, LossInfo, SendInfo, TimeoutInfo,
    };

    const MSS: u32 = 1000;

    fn config() -> CongestionConfig {
        CongestionConfig::try_new(MSS, 2).expect("valid config")
    }

    fn send(now_ns: u64, flight: u32) -> SendInfo {
        SendInfo {
            now_ns,
            bytes: MSS,
            flight_bytes: flight,
        }
    }

    // ACK with full flight (congestion-limited), no loss, fixed SRTT.
    // The sequence fields keep HyStart++ inert: window_end pins at 0 and
    // the sample floor is never reached, so tests of pure curve/slow-start
    // behaviour are not perturbed by round tracking.
    fn ack(now_ns: u64, acked: u32, srtt_ns: u64) -> AckInfo {
        AckInfo {
            now_ns,
            ack_seq: 0,
            send_next: 0,
            acked_bytes: acked,
            delivered_bytes: acked,
            flight_bytes: u32::MAX,
            lost_bytes: 0,
            rtt_ns: Some(srtt_ns),
            srtt_ns,
            in_recovery: false,
            app_limited: false,
        }
    }

    // One HyStart++-tracking ACK: `seq` acknowledges 100 bytes, the flight
    // lead keeps rounds at exactly 8 ACKs.
    fn hs_ack(seq: u32, now_ns: u64, rtt_ns: u64) -> AckInfo {
        AckInfo {
            now_ns,
            ack_seq: seq,
            send_next: seq + 800,
            acked_bytes: 100,
            delivered_bytes: 100,
            flight_bytes: u32::MAX,
            lost_bytes: 0,
            rtt_ns: Some(rtt_ns),
            srtt_ns: rtt_ns,
            in_recovery: false,
            app_limited: false,
        }
    }

    #[test]
    fn starts_at_initial_window_in_slow_start() {
        let cubic = Cubic::new(&config());
        assert_eq!(cubic.cwnd(), 2000);
        assert_eq!(cubic.ssthresh(), MAX_WINDOW);
        assert_eq!(cubic.state_name(), "SLOW_START");
        assert_eq!(cubic.name(), "cubic");
        assert_eq!(cubic.pacing_rate(), 0.0);
        assert!(!cubic.app_limited_hint());
    }

    #[test]
    fn slow_start_grows_by_acked_bytes() {
        let mut cubic = Cubic::new(&config());
        // HyStart++ passes the full credit outside CSS.
        let window = cubic.on_ack(&ack(1_000_000, 500, 10_000_000));
        assert_eq!(window, 2500);
        let window = cubic.on_ack(&ack(2_000_000, 500, 10_000_000));
        assert_eq!(window, 3000);
    }

    #[test]
    fn app_limited_ack_leaves_window_alone() {
        let mut cubic = Cubic::new(&config());
        let mut info = ack(1_000_000, 500, 10_000_000);
        info.flight_bytes = 100; // far below cwnd 2000
        let window = cubic.on_ack(&info);
        assert_eq!(window, 2000);
        // The app-limited interval is recorded for the idle freeze.
        assert_eq!(cubic.app_limited_since_ns, 1_000_000);
    }

    #[test]
    fn loss_applies_beta_with_two_segment_floor() {
        let mut cubic = Cubic::new(&config());
        // Grow to 12 MSS (20 ACKs × 500 bytes on top of the 2 MSS start).
        for i in 0..20u64 {
            cubic.on_ack(&ack(1_000_000 + 100_000 * i, 500, 10_000_000));
        }
        let window_before = cubic.cwnd();
        assert_eq!(window_before, 12_000);
        let after = cubic.on_loss(&LossInfo {
            now_ns: 5_000_000,
            lost_bytes: MSS,
            flight_bytes: window_before,
        });
        // ssthresh = 0.7·12 MSS = 8.4 MSS (floor 2 MSS), cwnd = ssthresh.
        assert_eq!(after, 8400);
        assert_eq!(cubic.ssthresh(), 8400);
        assert_eq!(cubic.state_name(), "CONGESTION_AVOIDANCE");
        // HyStart++ never restarts after loss.
        assert!(!cubic.hystart_armed);
    }

    #[test]
    fn loss_floor_holds_at_two_mss() {
        let mut cubic = Cubic::new(&config());
        // Small window: 0.7·3 MSS = 2.1 MSS -> above floor; use 2 MSS.
        let after = cubic.on_loss(&LossInfo {
            now_ns: 1_000_000,
            lost_bytes: MSS,
            flight_bytes: 2000,
        });
        // 0.7·2000 = 1400 < floor 2000 -> floor wins.
        assert_eq!(after, 2000);
    }

    #[test]
    fn ecn_uses_one_segment_floor_and_drops_to_threshold() {
        let mut cubic = Cubic::new(&config());
        let after = cubic.on_ecn(&EcnInfo { now_ns: 1_000_000 });
        // 0.7·2000 = 1400 >= floor 1000 -> threshold, and cwnd = threshold.
        assert_eq!(after, 1400);
        assert_eq!(cubic.ssthresh(), 1400);
        assert_eq!(cubic.cwnd(), 1400);
    }

    #[test]
    fn w_max_decays_when_window_fell_below_it() {
        let mut cubic = Cubic::new(&config());
        // Establish W_max = 10 MSS through a loss event.
        cubic.window = 10_000;
        cubic.on_loss(&LossInfo {
            now_ns: 1_000_000,
            lost_bytes: MSS,
            flight_bytes: 10_000,
        });
        // last_maximum = 10 (current 10 was not below it).
        assert_eq!(cubic.last_maximum, 10.0);
        // Next event with a smaller window decays W_max by 0.85.
        cubic.window = 5_000;
        cubic.on_loss(&LossInfo {
            now_ns: 2_000_000,
            lost_bytes: MSS,
            flight_bytes: 5_000,
        });
        assert!((cubic.last_maximum - 5.0 * 0.85).abs() < 1e-9);
    }

    #[test]
    fn timeout_resets_to_one_mss_with_k_zero_epoch() {
        let mut cubic = Cubic::new(&config());
        cubic.window = 10_000;
        let after = cubic.on_timeout(&TimeoutInfo { now_ns: 1_000_000 });
        assert_eq!(after, MSS);
        assert_eq!(cubic.cwnd(), MSS);
        assert!(cubic.after_timeout);
        // ssthresh = 0.7·10 MSS = 7 MSS.
        assert_eq!(cubic.ssthresh(), 7000);
        // First CA ACK: W_max = W_est = current, K = 0 (the after-timeout
        // entry point), α stays 9/17 until W_est recovers cwnd_prior.
        // Drive out of slow start (window 1 MSS < ssthresh 7 MSS is still
        // slow start; grow past it first).
        cubic.window = 8000;
        let window = cubic.on_ack(&ack(2_000_000, 100, 10_000_000));
        // 8 MSS with K=0: target(t=1ms, srtt=10ms) clamped to [8, 12];
        // curve(1ms) = 8 + 0.4·(0.001)³ ≈ 8 -> curve < estimate(8) is
        // false (estimate starts at current=8, curve≈8.0000000004 > 8?
        // actually curve = 0.4·1e-9 + 8 > 8 = estimate? estimate was set
        // to current=8 at epoch start, then α·acked/window added:
        // estimate = 8 + (9/17)·100/8000 ≈ 8.0066; curve ≈ 8.0000000004
        // < estimate -> increment = (estimate − current)·mss ≈ 6.6 -> 7
        // bytes via credit.
        assert!(window >= 8000);
        assert!(!cubic.after_timeout);
        assert_eq!(cubic.last_maximum, 8.0);
        assert_eq!(cubic.k, 0.0);
    }

    #[test]
    fn cubic_curve_grows_over_time() {
        let mut cubic = Cubic::new(&config());
        // Force congestion avoidance at 10 MSS with no W_max above the
        // current window (origin = current, K = 0).
        cubic.window = 10_000;
        cubic.ssthresh = 5000;
        cubic.last_maximum = 0.0;
        cubic.prior_window = 0.0;
        // First CA ACK at t0 = 1s opens the epoch: prior_window becomes
        // the current window, so α = 1 immediately; the curve sits at
        // the origin and the increment is the α-blended Reno-equivalent
        // fraction: 1·100/10000·1000 = 10 bytes. The IEEE binary64 value
        // of (10.0 + 0.01) − 10.0 is slightly below 0.01, so the
        // reference-exact arithmetic truncates to 9 bytes (the mipstack
        // operation order reproduces this bit-for-bit).
        let w1 = cubic.on_ack(&ack(1_000_000_000, 100, 0));
        assert_eq!(w1, 10_009);
        // At t0 + 10s the cubic curve reaches 410 MSS; the target clamp
        // [current, 1.5·current] holds it at 1.5·current, and the
        // proportional increment is 100·(1.5c − c)/c = 50 bytes plus the
        // carried fractional credit.
        let w2 = cubic.on_ack(&ack(11_000_000_000, 100, 0));
        assert!(w2 >= w1 + 50 && w2 <= w1 + 51);
    }

    #[test]
    fn alpha_switches_to_one_after_recovering_prior() {
        let mut cubic = Cubic::new(&config());
        cubic.window = 10_000;
        cubic.ssthresh = 5000;
        cubic.epoch_start_ns = 1_000_000_000;
        cubic.prior_window = 10.0;
        cubic.origin = 10.0;
        // Below cwnd_prior: α = 9/17.
        cubic.estimate = 9.0;
        cubic.on_ack(&ack(1_000_000_000, 100, 0));
        let expected = 9.0 + (9.0 / 17.0) * 100.0 / 10_000.0;
        assert!((cubic.estimate - expected).abs() < 1e-12);
        // At/above cwnd_prior: α = 1.
        cubic.estimate = 10.0;
        cubic.on_ack(&ack(1_000_001_000, 100, 0));
        assert!((cubic.estimate - (10.0 + 100.0 / 10_000.0)).abs() < 1e-12);
    }

    #[test]
    fn idle_freeze_shifts_epoch_on_returning_send() {
        let mut cubic = Cubic::new(&config());
        // Open an epoch via CA.
        cubic.window = 10_000;
        cubic.ssthresh = 5000;
        cubic.on_ack(&ack(1_000_000_000, 100, 0));
        assert_eq!(cubic.epoch_start_ns, 1_000_000_000);
        // App-limited observation at t=2s, then a returning send at t=10s
        // with an empty pipe: the epoch shifts by the idle span (8s).
        cubic.app_limited_since_ns = 2_000_000_000;
        cubic.on_send(&send(10_000_000_000, 0));
        assert_eq!(cubic.epoch_start_ns, 1_000_000_000 + 8_000_000_000);
        assert_eq!(cubic.app_limited_since_ns, 0);
        assert_eq!(cubic.last_send_ns, 10_000_000_000);
    }

    #[test]
    fn idle_freeze_uses_last_send_when_pipe_was_empty() {
        let mut cubic = Cubic::new(&config());
        cubic.window = 10_000;
        cubic.ssthresh = 5000;
        cubic.on_ack(&ack(1_000_000_000, 100, 0));
        // No app-limited marker: flight == 0 falls back to last_send.
        cubic.last_send_ns = 3_000_000_000;
        cubic.on_send(&send(5_000_000_000, 0));
        assert_eq!(cubic.epoch_start_ns, 1_000_000_000 + 2_000_000_000);
    }

    #[test]
    fn idle_freeze_clamps_epoch_to_returning_send() {
        let mut cubic = Cubic::new(&config());
        // Epoch ahead of the app-limited marker (a queued ACK can postdate
        // the last send): the shift would push the epoch past `now`, so
        // Linux clamps it to the returning transmission time.
        cubic.epoch_start_ns = 5_000_000_000;
        cubic.app_limited_since_ns = 1_000_000_000;
        cubic.on_send(&send(2_000_000_000, 0));
        // 5s + (2s − 1s) = 6s > 2s -> clamped to 2s.
        assert_eq!(cubic.epoch_start_ns, 2_000_000_000);
    }

    #[test]
    fn recovery_checkpoint_round_trips() {
        let mut cubic = Cubic::new(&config());
        cubic.window = 10_000;
        cubic.ssthresh = 5000;
        cubic.on_ack(&ack(1_000_000_000, 100, 0));
        cubic.save_recovery();
        // Diverge.
        cubic.on_loss(&LossInfo {
            now_ns: 2_000_000_000,
            lost_bytes: MSS,
            flight_bytes: 10_000,
        });
        assert_ne!(cubic.epoch_start_ns, 1_000_000_000);
        // Undo restores the private epoch state (the TCP layer restores
        // the public window separately).
        cubic.restore_recovery();
        assert_eq!(cubic.epoch_start_ns, 1_000_000_000);
        // A second restore without a snapshot is a no-op.
        let epoch = cubic.epoch_start_ns;
        cubic.restore_recovery();
        assert_eq!(cubic.epoch_start_ns, epoch);
    }

    #[test]
    fn hystart_css_throttles_slow_start_growth() {
        let mut cubic = Cubic::new(&config());
        // Rounds of 8 ACKs (flight lead 800): round 1 seeds lastMin at
        // 10ms, round 2 enters CSS at 50ms (threshold clamps to 4ms).
        let mut seq = 0u32;
        let mut entered = false;
        for round in 0..2 {
            let rtt = if round == 0 { 10_000_000 } else { 50_000_000 };
            for _ in 0..8 {
                seq += 100;
                let before = cubic.cwnd();
                let after = cubic.on_ack(&hs_ack(seq, 1_000_000_000, rtt));
                if cubic.hystart.is_css() {
                    entered = true;
                    // CSS growth is quartered: 100 acked -> at most 25
                    // bytes (plus any slow-start carry, never more).
                    assert!(after - before <= 25, "CSS growth {after}-{before}");
                }
            }
        }
        assert!(entered, "CSS must engage under growing RTT");
    }

    #[test]
    fn hystart_completion_sets_ssthresh_to_cwnd() {
        let mut cubic = Cubic::new(&config());
        // Entry in round 2 (8 samples at 50ms over lastMin 10ms), then
        // five boundary rotations complete CSS: completion lands inside
        // round 7 (ACK 49 overall).
        let mut seq = 0u32;
        let mut completed = false;
        'outer: for round in 0..10 {
            let rtt = if round == 0 { 10_000_000 } else { 50_000_000 };
            for _ in 0..8 {
                seq += 100;
                cubic.on_ack(&hs_ack(seq, 1_000_000_000, rtt));
                if !cubic.hystart_armed {
                    completed = true;
                    break 'outer;
                }
            }
        }
        assert!(completed, "HyStart++ must complete within bounded rounds");
        // Completion collapses ssthresh onto the cwnd at that moment.
        assert!(cubic.ssthresh() <= cubic.cwnd());
        assert_eq!(cubic.state_name(), "CONGESTION_AVOIDANCE");
    }

    #[test]
    fn loss_disables_hystart_permanently() {
        let mut cubic = Cubic::new(&config());
        cubic.on_loss(&LossInfo {
            now_ns: 1_000_000,
            lost_bytes: MSS,
            flight_bytes: 2000,
        });
        assert!(!cubic.hystart_armed);
        assert!(cubic.hystart.is_done());
    }

    #[test]
    fn zero_ack_and_zero_window_are_inert() {
        let mut cubic = Cubic::new(&config());
        assert_eq!(cubic.on_ack(&ack(1_000_000, 0, 10_000_000)), 2000);
        cubic.window = 0;
        cubic.ssthresh = 0;
        // window == 0: apply_slow_start passes through, CA refuses.
        let window = cubic.on_ack(&ack(2_000_000, 100, 10_000_000));
        assert_eq!(window, 0);
    }

    #[test]
    fn epoch_restart_uses_last_maximum_origin() {
        let mut cubic = Cubic::new(&config());
        // Enter CA with a W_max above the current window: the epoch origin
        // becomes W_max and K spans the gap (RFC 9438 §4.1).
        cubic.window = 20 * MSS;
        cubic.ssthresh = 10 * MSS;
        cubic.last_maximum = 30.0; // segments
        cubic.epoch_start_ns = 0;
        let window = cubic.on_ack(&ack(1_000_000, MSS, 10_000_000));
        assert!((cubic.origin - 30.0).abs() < 1e-9);
        assert!((cubic.k - f64::cbrt((30.0 - 20.0) / 0.4)).abs() < 1e-9);
        // Epoch start: the estimate seeds at the current window, the curve
        // point sits just below it, so the estimate-side increment adds
        // ~50 bytes (alpha·acked/window·mss).
        assert_eq!(window, 20 * MSS + 50);
    }

    #[test]
    fn growth_target_floors_at_current_window() {
        let mut cubic = Cubic::new(&config());
        // Simulate a window that outgrew the curve, then an idle shift
        // that pulls the elapsed time back: the one-RTT target falls below
        // the current window and clamps to it (RFC 9438 §4.2 floor).
        cubic.window = 40 * MSS;
        cubic.ssthresh = 10 * MSS;
        cubic.epoch_start_ns = 1_000_000_000;
        cubic.origin = 30.0;
        cubic.k = f64::cbrt((30.0 - 20.0) / 0.4);
        cubic.estimate = 20.0;
        cubic.prior_window = 10.0;
        cubic.app_limited_since_ns = 2_000_000_000;
        cubic.last_send_ns = 2_000_000_000;
        cubic.on_send(&send(8_000_000_000, 0));
        // The epoch shifted by the 6s idle gap.
        assert_eq!(cubic.epoch_start_ns, 7_000_000_000);
        // ACK at +0.5s: the curve point (24.3 segments) sits below the
        // window; the clamped target yields no increment.
        let window = cubic.on_ack(&ack(7_500_000_000, MSS, 0));
        assert_eq!(window, 40 * MSS);
    }

    #[test]
    fn idle_gap_shifts_the_epoch_forward() {
        let mut cubic = Cubic::new(&config());
        cubic.window = 20 * MSS;
        cubic.ssthresh = 10 * MSS;
        // Open a CA epoch at t=1s.
        cubic.on_ack(&ack(1_000_000_000, MSS, 10_000_000));
        assert_eq!(cubic.epoch_start_ns, 1_000_000_000);
        // Record the idle boundary, then resume after a 5s gap.
        cubic.app_limited_since_ns = 2_000_000_000;
        cubic.last_send_ns = 2_000_000_000;
        cubic.on_send(&send(7_000_000_000, 0));
        // The epoch shifts by the idle duration (5s).
        assert_eq!(cubic.epoch_start_ns, 6_000_000_000);
        assert_eq!(cubic.app_limited_since_ns, 0);
        // A fresh controller has no epoch to shift.
        let mut fresh = Cubic::new(&config());
        fresh.on_send(&send(1_000_000, 0));
        assert_eq!(fresh.epoch_start_ns, 0);
    }

    #[test]
    fn epoch_shift_clamps_to_the_resuming_send() {
        let mut cubic = Cubic::new(&config());
        cubic.epoch_start_ns = 9_000_000_000;
        // No app-limited boundary and an empty flight: the idle anchor is
        // the last send; a shift past the resuming transmission clamps.
        cubic.last_send_ns = 8_000_000_000;
        cubic.on_send(&send(8_500_000_000, 0));
        assert_eq!(cubic.epoch_start_ns, 8_500_000_000);
    }

    #[test]
    fn repeated_app_limited_acks_keep_the_first_boundary() {
        let mut cubic = Cubic::new(&config());
        // Flight far below cwnd: the sender is app-limited.
        let mut info = ack(1_000_000, MSS, 10_000_000);
        info.flight_bytes = 0;
        assert_eq!(cubic.on_ack(&info), cubic.window);
        assert_eq!(cubic.app_limited_since_ns, 1_000_000);
        // A second app-limited ACK keeps the original boundary.
        let mut info = ack(2_000_000, MSS, 10_000_000);
        info.flight_bytes = 0;
        assert_eq!(cubic.on_ack(&info), cubic.window);
        assert_eq!(cubic.app_limited_since_ns, 1_000_000);
    }

    #[test]
    fn epoch_shift_needs_an_idle_anchor() {
        // (a) No app-limited boundary and a non-empty flight: there is
        // no idle anchor, the epoch keeps its origin.
        let mut cubic = Cubic::new(&config());
        cubic.epoch_start_ns = 1_000;
        cubic.last_send_ns = 0;
        cubic.on_send(&send(2_000, MSS));
        assert_eq!(cubic.epoch_start_ns, 1_000);
        // (b) An idle anchor newer than the resuming transmission: the
        // shift condition stays false.
        let mut anchored = Cubic::new(&config());
        anchored.epoch_start_ns = 1_000;
        anchored.app_limited_since_ns = 5_000;
        anchored.on_send(&send(3_000, MSS));
        assert_eq!(anchored.epoch_start_ns, 1_000);
    }
}
