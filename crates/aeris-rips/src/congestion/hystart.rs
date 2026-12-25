//! HyStart++ (RFC 9406): round tracking and Conservative Slow Start.
//!
//! Used only for the CUBIC initial slow start; BBR owns its Startup
//! transition, and post-loss slow starts use ordinary RFC 5681 behaviour
//! (mipstack parity). The state machine is a clean-room port of the RFC
//! semantics: packet-timed rounds keyed by sequence space, a per-round
//! minimum-RTT sample floor of eight, a delay threshold clamped into
//! `[4 ms, 16 ms]` scaled by `lastMin/8`, and CSS growth throttled to
//! one quarter of the ACK credit with a five-round bound.
//!
//! Once disabled (loss, ECN, timeout, or completion) HyStart++ never
//! restarts for the connection lifetime.

use crate::seqnum::Value;

/// RFC 9406 lower delay threshold.
pub const MIN_RTT_THRESHOLD_NS: u64 = 4_000_000;
/// RFC 9406 upper delay threshold.
pub const MAX_RTT_THRESHOLD_NS: u64 = 16_000_000;
/// Scales the measured minimum RTT into the delay threshold.
pub const RTT_DIVISOR: u64 = 8;
/// Sample floor for a round decision.
pub const MIN_SAMPLES: u32 = 8;
/// Reduces growth during Conservative Slow Start.
pub const CSS_GROWTH_DIVISOR: u32 = 4;
/// Bounds consecutive Conservative Slow Start rounds.
pub const CSS_ROUNDS: u32 = 5;

/// One connection's HyStart++ state machine.
#[derive(Clone, Copy, Debug)]
pub struct HyStart {
    window_end: u32,
    last_round_min_rtt_ns: u64,
    current_min_rtt_ns: u64,
    samples: u32,
    css: bool,
    css_baseline_rtt_ns: u64,
    css_rounds: u32,
    css_credit: u32,
    done: bool,
}

impl HyStart {
    /// Start round measurement at the given sequence value (the TCP layer
    /// passes SND.NXT at establishment; a zero start makes the first ACK
    /// open the first round naturally).
    pub fn new(window_end: u32) -> Self {
        Self {
            window_end,
            last_round_min_rtt_ns: 0,
            current_min_rtt_ns: 0,
            samples: 0,
            css: false,
            css_baseline_rtt_ns: 0,
            css_rounds: 0,
            css_credit: 0,
            done: false,
        }
    }

    /// Discard measurements that span an application-idle restart.
    pub fn restart_round(&mut self, send_next: u32) {
        if self.done {
            return;
        }
        self.window_end = send_next;
        self.last_round_min_rtt_ns = 0;
        self.current_min_rtt_ns = 0;
        self.samples = 0;
        self.css = false;
        self.css_baseline_rtt_ns = 0;
        self.css_rounds = 0;
        self.css_credit = 0;
    }

    /// Prevent HyStart++ from restarting after loss, ECN, or completion.
    pub fn disable(&mut self) {
        self.done = true;
        self.css = false;
        self.css_credit = 0;
    }

    /// Whether the state machine is finished (completion or disable).
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Whether Conservative Slow Start is currently active.
    pub fn is_css(&self) -> bool {
        self.css
    }

    /// Process one ACK; returns the byte credit that slow start may apply
    /// and whether CSS has completed (the caller sets ssthresh to the
    /// current cwnd on completion). `ack_seq` is the cumulative ACK value,
    /// `send_next` the current SND.NXT (RFC 1982 serial arithmetic keys
    /// the rounds).
    pub fn on_ack(
        &mut self,
        ack_seq: u32,
        send_next: u32,
        acknowledged: u32,
        rtt_ns: Option<u64>,
    ) -> (u32, bool) {
        if self.done || acknowledged == 0 {
            return (acknowledged, false);
        }
        if Value::from_raw(ack_seq).greater_than_or_equal(Value::from_raw(self.window_end)) {
            if self.css {
                if self.css_rounds >= CSS_ROUNDS {
                    self.disable();
                    return (acknowledged, true);
                }
                self.css_rounds += 1;
            }
            self.last_round_min_rtt_ns = self.current_min_rtt_ns;
            self.current_min_rtt_ns = 0;
            self.samples = 0;
            self.window_end = send_next;
        }
        if let Some(rtt) = rtt_ns.filter(|rtt| *rtt > 0) {
            if self.current_min_rtt_ns == 0 || rtt < self.current_min_rtt_ns {
                self.current_min_rtt_ns = rtt;
            }
            self.samples += 1;
        }
        if self.samples >= MIN_SAMPLES {
            if self.css {
                if self.current_min_rtt_ns < self.css_baseline_rtt_ns {
                    self.css = false;
                    self.css_baseline_rtt_ns = 0;
                    self.css_rounds = 0;
                    self.css_credit = 0;
                }
            } else if self.last_round_min_rtt_ns > 0 && self.current_min_rtt_ns > 0 {
                let threshold = (self.last_round_min_rtt_ns / RTT_DIVISOR)
                    .clamp(MIN_RTT_THRESHOLD_NS, MAX_RTT_THRESHOLD_NS);
                if self.current_min_rtt_ns >= self.last_round_min_rtt_ns + threshold {
                    self.css = true;
                    self.css_baseline_rtt_ns = self.current_min_rtt_ns;
                    // A partial transition round counts per RFC 9406.
                    self.css_rounds = 1;
                }
            }
        }
        if !self.css {
            return (acknowledged, false);
        }
        let credit = u64::from(self.css_credit) + u64::from(acknowledged);
        let growth = (credit / u64::from(CSS_GROWTH_DIVISOR)) as u32;
        self.css_credit = (credit % u64::from(CSS_GROWTH_DIVISOR)) as u32;
        (growth, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Round mechanics recap (mipstack parity): a round closes when the
    // cumulative ACK reaches the SND.NXT recorded at round start; the
    // boundary check runs BEFORE the RTT sample of that ACK is recorded.
    // A decision needs `MIN_SAMPLES` samples inside the CURRENT round and
    // a known `lastRoundMinRTT`.

    // Open a machine and fill round 1 with `samples` equal RTT values,
    // keeping the ACK below a fixed flight lead so no boundary rotates.
    fn fill_round1(hs: &mut HyStart, samples: u32, rtt_ns: u64) {
        for i in 1..=samples {
            // window_end starts at 0: the first ACK opens round 1 with
            // window_end = 10_000 (flight lead), so ACKs below it never
            // rotate inside the loop.
            hs.on_ack(i * 100, 10_000, 100, Some(rtt_ns));
        }
    }

    #[test]
    fn new_starts_open_round() {
        let hs = HyStart::new(1000);
        assert!(!hs.is_done());
        assert!(!hs.is_css());
        // A zero-start machine treats the first ACK as a round boundary.
        let mut zero = HyStart::new(0);
        let (growth, completed) = zero.on_ack(500, 900, 100, Some(10_000_000));
        assert_eq!(growth, 100);
        assert!(!completed);
    }

    #[test]
    fn done_passes_full_credit_without_tracking() {
        let mut hs = HyStart::new(0);
        hs.disable();
        assert!(hs.is_done());
        assert_eq!(hs.on_ack(100, 200, 50, Some(5_000_000)), (50, false));
        // restart_round is inert once done.
        hs.restart_round(500);
        assert!(hs.is_done());
    }

    #[test]
    fn zero_acknowledgement_is_passthrough() {
        let mut hs = HyStart::new(0);
        assert_eq!(hs.on_ack(100, 200, 0, Some(5_000_000)), (0, false));
    }

    #[test]
    fn decision_waits_for_last_round_min() {
        let mut hs = HyStart::new(0);
        // Round 1 fills with 10ms samples; lastRoundMinRTT stays 0 until
        // the first boundary rotates, so no decision can fire yet.
        fill_round1(&mut hs, 8, 10_000_000);
        assert!(!hs.is_css());
        // Rotate: ACK 10_000 reaches window_end=10_000 -> round 2 opens,
        // lastMin=10ms; this ACK's 50ms sample lands in round 2 but round
        // 2 has only one sample (< 8): still no decision.
        let (growth, _) = hs.on_ack(10_000, 20_000, 100, Some(50_000_000));
        assert_eq!(growth, 100);
        assert!(!hs.is_css());
    }

    #[test]
    fn css_entry_on_eighth_round2_sample() {
        let mut hs = HyStart::new(0);
        fill_round1(&mut hs, 8, 10_000_000);
        // Round 2 opens at the boundary; threshold = clamp(10ms/8, 4, 16)
        // = 4ms, so any sample >= 14ms decides once 8 samples exist.
        hs.on_ack(10_000, 20_000, 100, Some(50_000_000));
        for i in 1..8 {
            hs.on_ack(10_000 + 100 * i, 20_000, 100, Some(50_000_000));
        }
        // Eight samples in round 2: 50ms >= 10ms + 4ms -> CSS entry.
        assert!(hs.is_css());
    }

    #[test]
    fn css_entry_below_threshold_does_not_fire() {
        let mut hs = HyStart::new(0);
        fill_round1(&mut hs, 8, 100_000_000);
        // lastMin = 100ms -> threshold = 12.5ms; the round-2 minimum at
        // 110ms stays below 100 + 12.5 = 112.5ms.
        hs.on_ack(10_000, 20_000, 100, Some(110_000_000));
        for i in 1..8 {
            hs.on_ack(10_000 + 100 * i, 20_000, 100, Some(110_000_000));
        }
        assert!(!hs.is_css());
    }

    #[test]
    fn css_growth_is_quartered_with_credit() {
        let mut hs = HyStart::new(0);
        fill_round1(&mut hs, 8, 10_000_000);
        hs.on_ack(10_000, 20_000, 100, Some(50_000_000));
        for i in 1..8 {
            hs.on_ack(10_000 + 100 * i, 20_000, 100, Some(50_000_000));
        }
        assert!(hs.is_css());
        // The entering ACK itself already applied CSS growth: the eighth
        // sample returned growth = 100/4 = 25 with credit 0.
        // Subsequent growth keeps quartering with remainder carry.
        let (g1, _) = hs.on_ack(10_800, 20_000, 10, None);
        assert_eq!(g1, 2); // 10/4 = 2, credit 2
        let (g2, _) = hs.on_ack(10_900, 20_000, 10, None);
        assert_eq!(g2, 3); // (2+10)/4 = 3, credit 0
    }

    #[test]
    fn css_exits_when_min_rtt_improves() {
        let mut hs = HyStart::new(0);
        fill_round1(&mut hs, 8, 10_000_000);
        hs.on_ack(10_000, 20_000, 100, Some(50_000_000));
        for i in 1..8 {
            hs.on_ack(10_000 + 100 * i, 20_000, 100, Some(50_000_000));
        }
        assert!(hs.is_css());
        // Baseline is 50ms; samples below it clear CSS once 8 accumulate.
        for i in 0..8 {
            hs.on_ack(11_000 + 100 * i, 20_000, 100, Some(9_000_000));
        }
        assert!(!hs.is_css());
    }

    #[test]
    fn css_completes_after_bounded_rounds() {
        let mut hs = HyStart::new(0);
        fill_round1(&mut hs, 8, 10_000_000);
        // Enter CSS in round 2 (css_rounds = 1).
        hs.on_ack(10_000, 20_000, 100, Some(50_000_000));
        for i in 1..8 {
            hs.on_ack(10_000 + 100 * i, 20_000, 100, Some(50_000_000));
        }
        assert!(hs.is_css());
        // Rotate exactly one boundary per ACK: each ACK reaches the
        // recorded SND.NXT and re-arms window_end at it. The delay stays
        // at the baseline, so the eight-sample exit never fires and the
        // five-round bound decides: entries 2..5 raise the counter, the
        // fifth rotation completes.
        let mut completed = false;
        let mut seq = 20_000u32;
        for _ in 0..10 {
            seq += 100;
            let (_, done) = hs.on_ack(seq, seq, 100, Some(50_000_000));
            completed = done;
            if done {
                break;
            }
        }
        assert!(completed, "CSS must complete after bounded rounds");
        assert!(hs.is_done());
    }

    #[test]
    fn restart_round_discards_spanning_measurements() {
        let mut hs = HyStart::new(0);
        fill_round1(&mut hs, 8, 10_000_000);
        hs.restart_round(5000);
        // After the restart the round min starts empty: a single high
        // sample cannot trigger CSS (lastRoundMinRTT == 0).
        let (growth, _) = hs.on_ack(5100, 5200, 100, Some(90_000_000));
        assert_eq!(growth, 100);
        assert!(!hs.is_css());
    }
}
