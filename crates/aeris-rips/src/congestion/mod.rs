//! Congestion control (slice C.4b, TUN-01/TUN-02, ROADMAP stage 9).
//!
//! The approved algorithm set is `{Cubic, Bbr, Bbr3}` (owner decision
//! 25.12, recorded in PARITY §8): CUBIC (RFC 9438) with the RFC 9406
//! HyStart++ startup modifier, BBR v1, and BBR v3
//! (draft-cardwell-ccwg-bbr-00). Reno is NOT a selectable algorithm;
//! a `reno` config spelling maps to CUBIC with an explicit diagnostic
//! in the aeris-tun resolve layer. BBR v1 is the internal base of the
//! v3 implementation.
//!
//! # Ownership model
//!
//! Each controller owns the congestion window, the slow-start threshold,
//! and the pacing rate of one TCP connection. The TCP layer (slice C.4c)
//! feeds transport events ([`SendInfo`], [`AckInfo`], [`LossInfo`],
//! [`EcnInfo`], [`TimeoutInfo`]) and queries the resulting bounds
//! ([`CongestionControl::cwnd`] and friends). Mutating events return the
//! updated window so the caller can act on it immediately.
//!
//! # Determinism (D-54)
//!
//! Every event carries a caller-injected monotonic nanosecond timestamp;
//! controllers never read a clock themselves. The two randomized spots
//! (BBR ProbeBW phase selection) use a controller-local SplitMix64 stream
//! seeded from the first event timestamp, so tests fully control the
//! schedule. These choices are not a security boundary (mipstack parity).
//!
//! # Reference basis (clean-room semantics research)
//!
//! Pinned revisions, semantics/RFC behaviour only, NO code copied:
//! - mipstack `9a80a07` (MPL-2.0): `congestion_cubic.go`, `congestion.go`
//!   (HyStart++ + shared primitives), `congestion_bbr.go`,
//!   `congestion_bbr3.go`, `congestion_rate.go`.
//! - RFC 9438 (CUBIC), RFC 9406 (HyStart++), RFC 5681/6582 (slow start,
//!   recovery floors), RFC 6298 (RTO), RFC 7323 (window scale/wire limit),
//!   RFC 6928 (initial window), draft-cardwell-ccwg-bbr-00 (BBR v3).
//!
//! # Documented deviations from the mipstack reference
//!
//! - No per-transmission packet-state cookies (BBRv3 loss attribution
//!   uses round-aggregate loss evidence instead of `tx.in_flight`
//!   snapshots); per-transmission attribution is a C.4c refinement.
//! - No userspace pacing scheduler internals (`nextSend`/burst/wake):
//!   [`CongestionControl::pacing_rate`] exposes the model rate; the C.4c
//!   pacer owns send scheduling. `packets_in_network` therefore omits the
//!   pacer-deadline discount (conservative drain/probe exits).
//! - No scheduler-limited sample class (a userspace-pacer artifact).
//! - Delivery counters are plain `u64` (no 32-bit wrap semantics; a
//!   connection cannot realistically wrap them).

pub mod bbr;
pub mod bbr3;
pub mod cubic;
pub mod hystart;
pub mod rate;

use crate::error::RipsError;

pub use bbr::Bbr;
pub use bbr3::Bbr3;
pub use cubic::Cubic;
pub use rate::{DeliveryRate, RateSample};

/// RFC 7323 wire limit on the scaled receive window; every window
/// computation in this module saturates here (mipstack
/// `tcpMaximumScaledWindow` parity: `65535 << 14`).
pub const MAX_WINDOW: u32 = 65_535u32 << 14;

/// The approved congestion-control set (owner decision 25.12).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CongestionAlgorithm {
    /// CUBIC (RFC 9438) with HyStart++ (RFC 9406); the default.
    #[default]
    Cubic,
    /// BBR v1.
    Bbr,
    /// BBR v3 (draft-cardwell-ccwg-bbr-00).
    Bbr3,
}

impl CongestionAlgorithm {
    /// Canonical spelling (round-trips the aeris-tun config parser).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::Bbr3 => "bbr3",
        }
    }
}

impl std::fmt::Display for CongestionAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Immutable per-connection configuration shared by all controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CongestionConfig {
    /// Maximum segment size in bytes (fail-closed validated).
    pub mss: u32,
    /// Initial congestion window in MSS units (Linux `TCP_INIT_CWND`).
    pub initial_cwnd_mss: u32,
}

impl CongestionConfig {
    /// Linux `TCP_INIT_CWND` / RFC 6928 initial window.
    pub const DEFAULT_INITIAL_CWND_MSS: u32 = 10;

    /// Fail-closed construction (D-35): rejects zero/oversized MSS, a
    /// zero initial window, and an initial window that cannot fit the
    /// wire limit.
    pub fn try_new(mss: u32, initial_cwnd_mss: u32) -> Result<Self, RipsError> {
        if mss == 0 {
            return Err(RipsError::CongestionConfigInvalid {
                reason: "mss must be >= 1",
            });
        }
        if u64::from(mss) > u64::from(MAX_WINDOW) {
            return Err(RipsError::CongestionConfigInvalid {
                reason: "mss exceeds the RFC 7323 wire limit",
            });
        }
        if initial_cwnd_mss == 0 {
            return Err(RipsError::CongestionConfigInvalid {
                reason: "initial_cwnd_mss must be >= 1",
            });
        }
        if u64::from(initial_cwnd_mss)
            .saturating_mul(u64::from(mss))
            .gt(&u64::from(MAX_WINDOW))
        {
            return Err(RipsError::CongestionConfigInvalid {
                reason: "initial window exceeds the RFC 7323 wire limit",
            });
        }
        Ok(Self {
            mss,
            initial_cwnd_mss,
        })
    }

    /// Construction with the RFC 6928 initial window.
    pub fn new(mss: u32) -> Result<Self, RipsError> {
        Self::try_new(mss, Self::DEFAULT_INITIAL_CWND_MSS)
    }

    /// Initial congestion window in bytes (saturated at the wire limit).
    pub fn initial_cwnd(self) -> u32 {
        self.initial_cwnd_mss
            .saturating_mul(self.mss)
            .min(MAX_WINDOW)
    }
}

/// First transmission of new data (Linux `CA_EVENT_TX_START` / the BBR
/// delivery-send hook). `flight_bytes` is the network flight BEFORE this
/// transmission; `bytes` is the first-transmitted volume of this event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendInfo {
    /// Monotonic timestamp of the transmission (ns).
    pub now_ns: u64,
    /// Bytes first transmitted in this event.
    pub bytes: u32,
    /// Bytes in the network before this transmission.
    pub flight_bytes: u32,
}

/// One ACK processing event. `delivered_bytes` counts newly delivered
/// (non-retransmission) data only; `acked_bytes` counts everything this
/// ACK confirms. Sequence fields use RFC 1982 serial arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckInfo {
    /// Monotonic timestamp of the ACK (ns).
    pub now_ns: u64,
    /// Cumulative ACK sequence value (SND.UNA target).
    pub ack_seq: u32,
    /// SND.NXT after this ACK (HyStart++ round tracking).
    pub send_next: u32,
    /// Newly acknowledged data bytes.
    pub acked_bytes: u32,
    /// Newly delivered bytes (delta since the previous ACK).
    pub delivered_bytes: u32,
    /// Bytes in the network at ACK processing time.
    pub flight_bytes: u32,
    /// Bytes newly declared lost during this ACK interval.
    pub lost_bytes: u32,
    /// RTT sample for this ACK (`None` when not measurable, e.g. for a
    /// retransmission whose original send time is unknown).
    pub rtt_ns: Option<u64>,
    /// Smoothed RTT in ns (0 when no sample exists yet).
    pub srtt_ns: u64,
    /// The ACK was processed during loss recovery (fast retransmit or
    /// RTO recovery); the C.4c layer derives this from its RACK state.
    pub in_recovery: bool,
    /// The sender was application-limited during this interval.
    pub app_limited: bool,
}

/// Loss notification (fast retransmit or recovery entry). `flight_bytes`
/// is the network flight at loss time (BBRv3 loss-avoidance evidence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LossInfo {
    /// Monotonic timestamp of the loss event (ns).
    pub now_ns: u64,
    /// Bytes newly declared lost.
    pub lost_bytes: u32,
    /// Bytes in the network at loss time.
    pub flight_bytes: u32,
}

/// ECN echo notification (classic ECE; the BBRv3 low-latency ECN alpha
/// model is deliberately not implemented — mipstack parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcnInfo {
    /// Monotonic timestamp of the ECN event (ns).
    pub now_ns: u64,
}

/// RTO timeout notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeoutInfo {
    /// Monotonic timestamp of the timeout (ns).
    pub now_ns: u64,
}

/// Tail-loss-probe recovery notification (Linux `CA_EVENT_TLP_RECOVERY`,
/// mipstack `onTailLossProbeRecovered`): a retransmitted tail probe was
/// acknowledged, which PROVES the original tail segment was lost and the
/// retransmission repaired it - loss evidence for the algorithm without a
/// full loss event (C.7e e-1a).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlpRecoveredInfo {
    /// Monotonic timestamp of the resolving acknowledgement (ns).
    pub now_ns: u64,
    /// Size of the probe segment in bytes (the retransmitted tail).
    pub probe_bytes: u32,
    /// Bytes in the network at the resolving acknowledgement.
    pub flight_bytes: u32,
    /// The sender was application-limited during the acknowledgement
    /// interval (the inflight-high test skews application-limited
    /// flights, mipstack parity).
    pub app_limited: bool,
}

/// One congestion-control algorithm instance bound to one TCP connection.
///
/// See the [module documentation](self) for the ownership model and the
/// determinism contract. Implementations: [`Cubic`], [`Bbr`], [`Bbr3`].
pub trait CongestionControl {
    /// First transmission of new data; updates idle-epoch bookkeeping
    /// (CUBIC) and the delivery sampler (BBR).
    fn on_send(&mut self, info: &SendInfo);

    /// ACK processing; returns the updated congestion window in bytes.
    fn on_ack(&mut self, info: &AckInfo) -> u32;

    /// Loss notification; returns the updated congestion window.
    fn on_loss(&mut self, info: &LossInfo) -> u32;

    /// ECN echo notification; returns the updated congestion window.
    fn on_ecn(&mut self, info: &EcnInfo) -> u32;

    /// RTO timeout notification; returns the updated congestion window.
    fn on_timeout(&mut self, info: &TimeoutInfo) -> u32;

    /// The retransmitted tail-loss probe was acknowledged: the original
    /// tail was lost and the retransmission repaired it (Linux
    /// `CA_EVENT_TLP_RECOVERY`; mipstack `onTailLossProbeRecovered`).
    /// Returns the updated congestion window. The default is a no-op:
    /// algorithms without a loss-round / inflight-high model (CUBIC) keep
    /// their window; BBRv3 consumes the evidence (C.7e e-1a).
    fn on_tail_loss_probe_recovered(&mut self, _info: &TlpRecoveredInfo) -> u32 {
        self.cwnd()
    }

    /// Snapshot the algorithm-private state before a possibly spurious
    /// recovery episode (Eifel/F-RTO/DSACK undo; driven by C.4c).
    fn save_recovery(&mut self);

    /// Restore the snapshot taken by [`CongestionControl::save_recovery`]
    /// (no-op when no snapshot exists).
    fn restore_recovery(&mut self);

    /// Current congestion window in bytes.
    fn cwnd(&self) -> u32;

    /// Current slow-start threshold in bytes.
    fn ssthresh(&self) -> u32;

    /// Current pacing rate in bytes/second; `0.0` means window-controlled
    /// (the C.4c layer falls back to cwnd/RTT pacing).
    fn pacing_rate(&self) -> f64;

    /// The controller asks the TCP layer to treat the connection as
    /// application-limited (BBR ProbeRTT drains the queue deliberately).
    fn app_limited_hint(&self) -> bool;

    /// Algorithm name for diagnostics.
    fn name(&self) -> &'static str;

    /// State-machine phase name for diagnostics (BBR: STARTUP/DRAIN/
    /// PROBE_BW/PROBE_RTT plus the v3 ProbeBW phase; CUBIC:
    /// SLOW_START/CONGESTION_AVOIDANCE).
    fn state_name(&self) -> &'static str;
}

/// Construct the controller for `algorithm` under `config`. The Send
/// bound rides the C.7d4 threaded-runtime amendment (the session
/// layer crosses the runtime thread boundary).
pub fn create(
    algorithm: CongestionAlgorithm,
    config: &CongestionConfig,
) -> Box<dyn CongestionControl + Send> {
    match algorithm {
        CongestionAlgorithm::Cubic => Box::new(Cubic::new(config)),
        CongestionAlgorithm::Bbr => Box::new(Bbr::new(config)),
        CongestionAlgorithm::Bbr3 => Box::new(Bbr3::new(config)),
    }
}

/// Linux `before()` packet-granularity allowance: a sender less than one
/// MSS below cwnd is still congestion-limited (mipstack
/// `congestionWindowLimited` parity).
pub fn congestion_window_limited(window: u32, flight: u32, mss: u32) -> bool {
    if flight >= window {
        return true;
    }
    window - flight <= mss
}

/// One multiplicative decrease with a caller-selected segment floor
/// (mipstack `congestionThresholdWithFloor` parity).
pub fn congestion_threshold_with_floor(
    window: u32,
    mss: u32,
    numerator: u32,
    denominator: u32,
    minimum_segments: u32,
) -> u32 {
    let threshold = (u64::from(window) * u64::from(numerator) / u64::from(denominator)) as u32;
    let minimum = minimum_segments.saturating_mul(mss).min(MAX_WINDOW);
    threshold.max(minimum)
}

/// Grow a window by `delta`, saturating at the RFC 7323 wire limit.
pub fn grow_congestion_window(window: u32, delta: u32) -> u32 {
    window.saturating_add(delta).min(MAX_WINDOW)
}

/// Linux `tcp_slow_start`: grow at most to ssthresh; returns the new
/// window and the ACK credit left for congestion avoidance.
pub fn apply_slow_start(window: u32, acknowledged: u32, ssthresh: u32) -> (u32, u32) {
    if window >= ssthresh {
        return (window, acknowledged);
    }
    let growth = acknowledged.min(ssthresh - window);
    (
        grow_congestion_window(window, growth),
        acknowledged - growth,
    )
}

/// Commit whole bytes from a fractional growth credit while preserving
/// the remainder (mipstack `applyCongestionIncrease` parity). NaN and
/// non-positive increments are inert.
pub fn apply_congestion_increase(window: u32, credit: &mut f64, increment: f64) -> u32 {
    if increment <= 0.0 || increment.is_nan() {
        return window;
    }
    *credit += increment;
    let whole = (*credit) as u64;
    if whole == 0 {
        return window;
    }
    *credit -= whole as f64;
    let whole = whole.min(u64::from(MAX_WINDOW));
    grow_congestion_window(window, whole as u32)
}

/// Linux BBR send-quantum policy (mipstack `bbrSendQuantum` parity): one
/// MSS below 1.2 Mbit/s, two MSS above it, otherwise the whole-MSS
/// portion of 1/1024 s of the pacing rate, capped at 127 segments.
pub fn send_quantum(rate: f64, mss: u32) -> u32 {
    const LOW_RATE_THRESHOLD: f64 = 1_200_000.0 / 8.0;
    const BYTE_TARGET: f64 = 65_535.0;
    const MAX_SEGMENTS: u32 = 127;
    if rate <= 0.0 || rate.is_nan() || mss < 1 {
        return 0;
    }
    let minimum_segments = if rate >= LOW_RATE_THRESHOLD { 2 } else { 1 };
    let target_bytes = (rate / 1024.0).min(BYTE_TARGET);
    let segments = (target_bytes / f64::from(mss)) as u32;
    let segments = segments.max(minimum_segments).min(MAX_SEGMENTS);
    segments.saturating_mul(mss)
}

/// Controller-local SplitMix64 stream (mipstack parity): seeds from the
/// first event timestamp plus a Weyl-sequence increment. Not a security
/// boundary; ProbeBW phase selection only.
#[derive(Clone, Debug)]
pub struct CycleRandom {
    state: u64,
}

impl CycleRandom {
    const INCREMENT: u64 = 0x9e37_79b9_7f4a_7c15;

    /// Seed the stream from the first observed timestamp.
    pub fn new(seed_ns: u64) -> Self {
        Self { state: seed_ns }
    }

    /// Advance and return the next well-mixed 64-bit value.
    pub fn next_u64(&mut self, now_ns: u64) -> u64 {
        if self.state == 0 {
            self.state = now_ns.wrapping_add(Self::INCREMENT);
        }
        self.state = self.state.wrapping_add(Self::INCREMENT);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    /// Uniform value in `0..limit` (rejection sampling keeps the mapping
    /// exact, mipstack `randomBelow` parity).
    pub fn below(&mut self, limit: u64, now_ns: u64) -> u64 {
        if limit <= 1 {
            return 0;
        }
        let threshold = limit.wrapping_neg() % limit;
        loop {
            let value = self.next_u64(now_ns);
            // Go `bits.Mul64` parity: result = high half, remainder = low
            // half of the 128-bit product.
            let product = (u128::from(value)) * (u128::from(limit));
            let result = (product >> 64) as u64;
            let remainder = product as u64;
            if remainder >= threshold {
                return result;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_as_str_round_trips() {
        for (alg, spelling) in [
            (CongestionAlgorithm::Cubic, "cubic"),
            (CongestionAlgorithm::Bbr, "bbr"),
            (CongestionAlgorithm::Bbr3, "bbr3"),
        ] {
            assert_eq!(alg.as_str(), spelling);
            assert_eq!(alg.to_string(), spelling);
            assert_eq!(CongestionAlgorithm::default(), CongestionAlgorithm::Cubic);
        }
    }

    #[test]
    fn config_rejects_invalid_shapes() {
        assert!(matches!(
            CongestionConfig::try_new(0, 10),
            Err(RipsError::CongestionConfigInvalid {
                reason: "mss must be >= 1"
            })
        ));
        assert!(matches!(
            CongestionConfig::try_new(MAX_WINDOW + 1, 10),
            Err(RipsError::CongestionConfigInvalid {
                reason: "mss exceeds the RFC 7323 wire limit"
            })
        ));
        assert!(matches!(
            CongestionConfig::try_new(1460, 0),
            Err(RipsError::CongestionConfigInvalid {
                reason: "initial_cwnd_mss must be >= 1"
            })
        ));
        assert!(matches!(
            CongestionConfig::try_new(MAX_WINDOW, 2),
            Err(RipsError::CongestionConfigInvalid {
                reason: "initial window exceeds the RFC 7323 wire limit"
            })
        ));
        let cfg = CongestionConfig::try_new(MAX_WINDOW, 1).expect("1*MSS fits");
        assert_eq!(cfg.initial_cwnd(), MAX_WINDOW);
    }

    #[test]
    fn config_defaults_to_rfc6928_initial_window() {
        let cfg = CongestionConfig::new(1460).expect("valid mss");
        assert_eq!(cfg.initial_cwnd_mss, 10);
        assert_eq!(cfg.initial_cwnd(), 14_600);
    }

    #[test]
    fn window_limited_uses_one_mss_allowance() {
        assert!(congestion_window_limited(1000, 1000, 100));
        assert!(congestion_window_limited(1000, 999, 100));
        assert!(congestion_window_limited(1000, 900, 100));
        assert!(!congestion_window_limited(1000, 899, 100));
        assert!(congestion_window_limited(1000, 2000, 100));
    }

    #[test]
    fn threshold_applies_beta_and_floor() {
        assert_eq!(congestion_threshold_with_floor(1000, 100, 7, 10, 2), 700);
        assert_eq!(congestion_threshold_with_floor(100, 100, 7, 10, 2), 200);
        assert_eq!(congestion_threshold_with_floor(100, 100, 7, 10, 1), 100);
    }

    #[test]
    fn growth_saturates_at_wire_limit() {
        assert_eq!(grow_congestion_window(1000, 500), 1500);
        assert_eq!(grow_congestion_window(MAX_WINDOW, 500), MAX_WINDOW);
        assert_eq!(grow_congestion_window(MAX_WINDOW - 10, 10), MAX_WINDOW);
    }

    #[test]
    fn slow_start_caps_at_ssthresh_and_returns_credit() {
        assert_eq!(apply_slow_start(100, 50, 120), (120, 30));
        assert_eq!(apply_slow_start(100, 10, 120), (110, 0));
        assert_eq!(apply_slow_start(150, 50, 120), (150, 50));
        assert_eq!(apply_slow_start(100, 0, 120), (100, 0));
    }

    #[test]
    fn credit_accumulates_fractional_increments() {
        let mut credit = 0.0;
        assert_eq!(apply_congestion_increase(1000, &mut credit, 0.4), 1000);
        assert_eq!(apply_congestion_increase(1000, &mut credit, 0.7), 1001);
        // The carried 0.1 plus 0.9 converts to exactly one whole byte
        // (IEEE binary64 rounds the halfway sum to even).
        assert_eq!(apply_congestion_increase(1001, &mut credit, 0.9), 1002);
        // A fresh fractional carry survives the inert increments.
        credit = 0.0;
        assert_eq!(apply_congestion_increase(1002, &mut credit, 0.25), 1002);
        assert_eq!(apply_congestion_increase(1002, &mut credit, 0.0), 1002);
        assert_eq!(apply_congestion_increase(1002, &mut credit, f64::NAN), 1002);
        assert_eq!(apply_congestion_increase(1002, &mut credit, -1.0), 1002);
        assert!((credit - 0.25).abs() < 1e-12);
    }

    #[test]
    fn send_quantum_follows_linux_policy() {
        assert_eq!(send_quantum(0.0, 1460), 0);
        assert_eq!(send_quantum(1000.0, 0), 0);
        // Below 1.2 Mbit/s: one-MSS minimum.
        assert_eq!(send_quantum(100_000.0, 1460), 1460);
        // Above 1.2 Mbit/s: two-MSS minimum.
        assert_eq!(send_quantum(200_000.0, 1460), 2920);
        // 1/1024 s of the rate dominates: rate/1024 bytes.
        assert_eq!(send_quantum(10_240_000.0, 1460), (10_000 / 1460) * 1460);
        // The 65535-byte target cap holds.
        assert_eq!(
            send_quantum(f64::from(u32::MAX), 1460),
            65_535 / 1460 * 1460
        );
        // 127-segment cap holds.
        assert_eq!(send_quantum(1_048_576.0 * 1024.0, 1), 127);
    }

    #[test]
    fn cycle_random_is_deterministic_and_bounded() {
        let mut rng = CycleRandom::new(12345);
        let first = rng.next_u64(999);
        let mut again = CycleRandom::new(12345);
        assert_eq!(first, again.next_u64(999));
        for _ in 0..64 {
            let value = rng.below(7, 1000);
            assert!(value < 7);
        }
        assert_eq!(rng.below(1, 1000), 0);
        assert_eq!(rng.below(0, 1000), 0);
    }

    #[test]
    fn below_retries_on_rejection() {
        // Force the first draw to zero: state + INCREMENT wraps to 0 and
        // the SplitMix64 finalizer is a bijection, so the mixed value is
        // exactly 0. With limit 3 the rejection threshold is 1 and a zero
        // remainder is rejected once before the stream advances.
        let mut rng = CycleRandom {
            state: CycleRandom::INCREMENT.wrapping_neg(),
        };
        let value = rng.below(3, 0);
        assert!(value < 3);
        // The stream advanced past the forced-zero seed.
        assert_ne!(rng.state, CycleRandom::INCREMENT.wrapping_neg());
    }

    #[test]
    fn create_builds_each_algorithm() {
        let config = CongestionConfig::try_new(1460, 10).expect("valid config");
        for algorithm in [
            CongestionAlgorithm::Cubic,
            CongestionAlgorithm::Bbr,
            CongestionAlgorithm::Bbr3,
        ] {
            let controller = create(algorithm, &config);
            assert_eq!(controller.name(), algorithm.as_str());
            assert!(!controller.state_name().is_empty());
            assert_eq!(controller.cwnd(), 14_600);
            // CUBIC starts with the wire-limit threshold; the BBR family
            // starts with the initial window.
            let expected_ssthresh = match algorithm {
                CongestionAlgorithm::Cubic => MAX_WINDOW,
                CongestionAlgorithm::Bbr | CongestionAlgorithm::Bbr3 => 14_600,
            };
            assert_eq!(controller.ssthresh(), expected_ssthresh);
        }
    }
}
