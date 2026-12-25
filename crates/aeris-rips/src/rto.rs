//! Round-trip time estimation and the retransmission interval (slice
//! C.4c-2).
//!
//! [`RttEstimator`] folds RTT samples into SRTT/RTTVAR with the Xray
//! `clocked` parity (pinned `cb0b20e`, MPL-2.0, clean-room) and RFC
//! 6298 section 2 semantics, and exposes what the retransmit timer
//! needs: the RTO in nanoseconds and the answer interval in ticks.
//! [`crate::timer::RetransmitTimer`] owns the tick-side bookkeeping.
//!
//! # Deliberate divergences from RFC 6298 (parity wins, documented)
//!
//! - No clock granularity G: Xray computes `srtt + 4*rttvar` raw,
//!   while RFC 6298 sections 2.2-2.3 mandate `max(G, K*RTTVAR)` and
//!   section 4 discusses the granularity. The 100 ms tick grid of
//!   [`crate::timer`] supplies the effective granularity instead.
//! - No one-second floor: RFC 6298 section 2.4 rounds the RTO up to
//!   one second and section 2.1 starts at one second; Xray starts at
//!   three ticks (300 ms) and floors the answer interval there. The
//!   TUN stack serves datacenter peers where a low floor keeps
//!   recovery latency down.
//! - Incremental Jacobson form with truncating division, exactly as
//!   the reference writes it: `rttvar += (|srtt - d| - rttvar) / 4`,
//!   `srtt += (d - srtt) / 8`. Go truncates toward zero and Rust
//!   integer division does the same, so the two forms agree bit for
//!   bit; the RFC's `(1 - beta)` weighted form can differ by one
//!   nanosecond under truncation. The reference form wins for wire
//!   parity.
//! - A zero-duration sample leaves the estimator unseeded: the
//!   reference tests `srtt == 0` for "no sample yet", so a d = 0
//!   sample re-seeds on the next one (parity quirk).
//!
//! # Karn's algorithm (RFC 6298 section 3)
//!
//! RTT samples must only come from segments that were never
//! retransmitted. The reference enforces this at the connection layer
//! (`timedAt`/`timed` tracking, cleared on every retransmit and on
//! SYN retransmits); this slice provides the estimator only - the
//! connection engine (C.4c-3/4) owns the tracking and decides WHICH
//! acknowledgments feed [`RttEstimator::sample`].

/// The retransmit timer grid: 100 ms per tick (reference `tcpTick`).
/// Also the granularity stand-in for the absent clock G (see docs).
pub const TCP_TICK_NS: u64 = 100 * 1_000_000;

/// Initial and floor retransmit interval in ticks (reference
/// `tcpRetransmitTicks`). RFC 6298 section 2.1 would start at one
/// second; the reference floors at three ticks instead (see docs).
/// Shared with [`crate::timer::RetransmitTimer`], which starts its
/// interval here and doubles it on every retransmit.
pub const TCP_RETRANSMIT_TICKS: u32 = 3;

/// Smoothed round-trip time and its variation (RFC 6298 SRTT/RTTVAR).
///
/// Stored as signed nanoseconds mirroring the reference's Go
/// `time.Duration` arithmetic: the variance update can take negative
/// intermediate values, and Go division truncates toward zero exactly
/// like Rust. Both fields stay non-negative for any non-negative
/// sample sequence (the update is a contraction toward the sample
/// spread), and `srtt == 0` doubles as the "no sample yet" marker,
/// parity with the reference.
#[derive(Debug, Clone, Default)]
pub struct RttEstimator {
    srtt_ns: i64,
    rttvar_ns: i64,
}

impl RttEstimator {
    /// An estimator without samples.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True once at least one non-zero sample was folded in.
    #[must_use]
    pub fn has_sample(&self) -> bool {
        self.srtt_ns != 0
    }

    /// Fold one RTT sample `d_ns` in (reference `clocked` parity,
    /// RFC 6298 sections 2.2-2.3). The caller guarantees the sample
    /// is untimed-retransmitted (Karn's algorithm, RFC 6298 section
    /// 3); absurd durations clamp to the signed maximum instead of
    /// wrapping into negative time (fail-closed, D-35).
    pub fn sample(&mut self, d_ns: u64) {
        let d = i64::try_from(d_ns).unwrap_or(i64::MAX);
        if self.srtt_ns == 0 {
            // First sample seeds: SRTT = R, RTTVAR = R/2 (truncating).
            self.srtt_ns = d;
            self.rttvar_ns = d / 2;
        } else {
            // RFC 6298 section 2.3 order: RTTVAR updates first, using
            // the SRTT value from BEFORE the SRTT update itself.
            let diff = (self.srtt_ns - d).abs();
            self.rttvar_ns += (diff - self.rttvar_ns) / 4;
            self.srtt_ns += (d - self.srtt_ns) / 8;
        }
    }

    /// The smoothed RTT in nanoseconds (zero without samples).
    #[must_use]
    pub fn srtt_ns(&self) -> u64 {
        u64::try_from(self.srtt_ns).unwrap_or(u64::MAX)
    }

    /// The RTT variation proxy in nanoseconds (zero without samples).
    #[must_use]
    pub fn rttvar_ns(&self) -> u64 {
        u64::try_from(self.rttvar_ns).unwrap_or(u64::MAX)
    }

    /// The retransmission timeout in nanoseconds: `srtt + 4*rttvar`
    /// (RFC 6298 K = 4, no G - see the module docs), saturating.
    #[must_use]
    pub fn rto_ns(&self) -> u64 {
        let srtt = self.srtt_ns();
        let rttvar = self.rttvar_ns();
        srtt.saturating_add(rttvar.saturating_mul(4))
    }

    /// How many ticks an acknowledgment is waited for while nothing
    /// was sent again (reference `answerTicks` parity):
    /// `max(3, floor(RTO / tick)) + 2`. The two ticks of slack sit
    /// inside the max, so the no-sample answer floors at three.
    #[must_use]
    pub fn answer_ticks(&self) -> u32 {
        let with_slack = (self.rto_ns() / TCP_TICK_NS).saturating_add(2);
        u32::try_from(with_slack.max(u64::from(TCP_RETRANSMIT_TICKS))).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_estimator_has_no_sample() {
        let r = RttEstimator::new();
        assert!(!r.has_sample());
        assert_eq!(r.srtt_ns(), 0);
        assert_eq!(r.rttvar_ns(), 0);
        assert_eq!(r.rto_ns(), 0);
        // max(3, floor(0/tick) + 2) = max(3, 2) = 3.
        assert_eq!(r.answer_ticks(), 3);
    }

    #[test]
    fn first_sample_seeds_srtt_and_rttvar() {
        // RFC 6298 section 2.2: SRTT = R, RTTVAR = R/2.
        let mut r = RttEstimator::new();
        r.sample(1_000);
        assert!(r.has_sample());
        assert_eq!(r.srtt_ns(), 1_000);
        assert_eq!(r.rttvar_ns(), 500);
        // Truncating half: an odd sample floors the variance.
        let mut odd = RttEstimator::new();
        odd.sample(1_001);
        assert_eq!(odd.srtt_ns(), 1_001);
        assert_eq!(odd.rttvar_ns(), 500);
    }

    #[test]
    fn zero_duration_sample_leaves_no_sample() {
        // Parity quirk: the reference tests srtt == 0 for "no sample",
        // so a zero-duration sample does not seed.
        let mut r = RttEstimator::new();
        r.sample(0);
        assert!(!r.has_sample());
        assert_eq!(r.srtt_ns(), 0);
        // The next sample seeds as the first one.
        r.sample(800);
        assert_eq!(r.srtt_ns(), 800);
        assert_eq!(r.rttvar_ns(), 400);
    }

    #[test]
    fn subsequent_sample_updates_rfc6298() {
        // Section 2.3: RTTVAR <- RTTVAR + (|SRTT - R| - RTTVAR)/4,
        // then SRTT <- SRTT + (R - SRTT)/8, using the pre-update SRTT.
        let mut r = RttEstimator::new();
        r.sample(1_000); // srtt = 1000, rttvar = 500
        r.sample(2_000);
        // diff = 1000; rttvar += (1000 - 500)/4 = 125 -> 625
        // srtt += (2000 - 1000)/8 = 125 -> 1125
        assert_eq!(r.srtt_ns(), 1_125);
        assert_eq!(r.rttvar_ns(), 625);
    }

    #[test]
    fn decreasing_sample_moves_srtt_down_with_truncation() {
        let mut r = RttEstimator::new();
        r.sample(1_000); // srtt = 1000, rttvar = 500
        r.sample(100);
        // diff = 900; rttvar += (900 - 500)/4 = 100 -> 600
        // srtt += (100 - 1000)/8 = -112 (truncation toward zero,
        // NOT floor -113) -> 888
        assert_eq!(r.srtt_ns(), 888);
        assert_eq!(r.rttvar_ns(), 600);
    }

    #[test]
    fn negative_variance_delta_truncates_toward_zero() {
        // The variance delta can go negative when the sample sits
        // close to SRTT; Go truncates toward zero, Rust agrees.
        let mut r = RttEstimator::new();
        r.sample(100); // srtt = 100, rttvar = 50
        r.sample(99);
        // diff = 1; (1 - 50)/4 = -12 (trunc, floor would be -13)
        assert_eq!(r.rttvar_ns(), 38);
        // (99 - 100)/8 = 0 truncating: SRTT holds.
        assert_eq!(r.srtt_ns(), 100);
    }

    #[test]
    fn variance_contracts_never_goes_negative() {
        // Repeated in-window samples shrink RTTVAR toward a small
        // positive residue: the update is a contraction, never below
        // zero (the residue floors because truncation hits -0).
        let mut r = RttEstimator::new();
        r.sample(1_000); // srtt = 1000, rttvar = 500
        for _ in 0..30 {
            r.sample(1_000);
            assert!(r.rttvar_ns() >= 1);
            // diff = 0 every time: rttvar only shrinks.
            assert!(r.rttvar_ns() <= 500);
        }
        // 500 -> 375 -> 282 -> ... -> 3 -> 3 (fixed point of
        // trunc((0 - x)/4) = 0 for x < 4).
        assert_eq!(r.rttvar_ns(), 3);
    }

    #[test]
    fn rto_is_srtt_plus_four_rttvar() {
        let mut r = RttEstimator::new();
        r.sample(1_000);
        assert_eq!(r.rto_ns(), 3_000); // 1000 + 4*500
        r.sample(2_000); // srtt = 1125, rttvar = 625
        assert_eq!(r.rto_ns(), 1_125 + 2_500);
    }

    #[test]
    fn answer_ticks_floors_at_three_with_two_ticks_slack() {
        let mut r = RttEstimator::new();
        // No sample: max(3, 0 + 2) = 3.
        assert_eq!(r.answer_ticks(), 3);
        // One tick RTO-ish: rto = 3 ticks -> floor 3 + 2 = 5.
        r.sample(TCP_TICK_NS);
        assert_eq!(r.answer_ticks(), 5);
        // Ten ticks: rto = 30 ticks -> 30 + 2 = 32.
        let mut big = RttEstimator::new();
        big.sample(10 * TCP_TICK_NS);
        assert_eq!(big.answer_ticks(), 32);
    }

    #[test]
    fn absurd_sample_clamps_and_saturates() {
        // Fail-closed: u64::MAX clamps to the signed maximum instead
        // of wrapping into negative time.
        let mut r = RttEstimator::new();
        r.sample(u64::MAX);
        assert!(r.has_sample());
        assert_eq!(r.srtt_ns(), i64::MAX as u64);
        // A follow-up sample still behaves: no overflow anywhere.
        r.sample(1_000);
        assert!(r.srtt_ns() < i64::MAX as u64);
        // The huge RTO saturates the tick conversion instead of
        // wrapping.
        assert_eq!(r.answer_ticks(), u32::MAX);
    }
}
