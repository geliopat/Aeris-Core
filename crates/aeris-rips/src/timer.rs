//! Retransmit tick engine bookkeeping (slice C.4c-2).
//!
//! [`RetransmitTimer`] reproduces the counting side of the Xray
//! `arm`/`tick` pair (pinned `cb0b20e`, MPL-2.0, clean-room): how
//! long to wait before a retransmit, when to double the interval,
//! when to give up, when to probe a closed window, and the linger
//! after FIN. The engine never reads the system clock - the caller
//! injects time by driving [`RetransmitTimer::on_tick`] once per
//! elapsed tick and folding RTT samples through
//! [`RetransmitTimer::clocked`].
//!
//! What the reference `tick` does AROUND the switch (flush a delayed
//! ACK while `rcvAcked != rcvNxt`, bail out on connection error, the
//! actual `resend`/`sendSyn`/`congested`/`abort` actions, the `arm`
//! scheduling itself) belongs to the connection engine
//! (C.4c-3/4): this module decides WHEN, the caller decides WHAT.
//!
//! # Parity constants (reference lines 56-74)
//!
//! | constant | value | meaning |
//! |---|---|---|
//! | `TCP_TICK_NS` (rto) | 100 ms | the tick grid |
//! | `TCP_RETRANSMIT_TICKS` (rto) | 3 | initial/floor interval |
//! | `TCP_RETRANSMIT_TICKS_OPEN` | 20 | established floor: at most every 2 s once retransmitting |
//! | `TCP_RETRANSMIT_TICKS_MOST` | 600 | doubling ceiling: one minute |
//! | `TCP_GIVE_UP_TICKS` | 2400 | established give-up: 4 minutes of lost ticks |
//! | `TCP_SYN_RETRANSMITS` | 5 | SYN retransmits before give-up |
//! | `TCP_PROBE_TICKS` | 10 | window-probe cadence of a blocked writer |
//! | `TCP_LINGER_NS` | 30 s | FIN linger before the reset |
//!
//! # Divergences from RFC 6298 (parity wins, documented)
//!
//! - The give-up rules (4 minutes of lost ticks established, 5 SYN
//!   retransmits otherwise) are Xray-specific; RFC 6298 leaves
//!   abandonment to the implementation.
//! - The open-connection backoff - at most every 2 s (or as often as
//!   an answer takes) once retransmitting, doubling every minute
//!   since the timer first retransmitted after the last ack - is
//!   Xray-specific; RFC 6298 section 5.5 only mandates the doubling
//!   itself, which the timer does keep (ceiling one minute, RFC
//!   6298 section 2.5 compliant).
//! - Window probes go out every 10 ticks (1 s) while the writer is
//!   blocked, instead of a flow-persist style backoff.
//! - Lost ticks count GRID ticks, not wall time: the time a computer
//!   sleeps does not count toward the give-up horizon (reference
//!   comment, lines 66-69).

use crate::rto::{RttEstimator, TCP_RETRANSMIT_TICKS};

/// Interval floor for an established connection that already
/// retransmitted (reference `tcpRetransmitTicksOpen`: "sends again
/// every two seconds at most or as often as an answer takes").
pub const TCP_RETRANSMIT_TICKS_OPEN: u32 = 20;

/// Doubling ceiling: one minute (reference `tcpRetransmitTicksMost`;
/// RFC 6298 section 2.5 allows a maximum of at least 60 seconds).
pub const TCP_RETRANSMIT_TICKS_MOST: u32 = 600;

/// Ticks per minute on the grid (reference `tcpMinuteTicks`).
pub const TCP_MINUTE_TICKS: u32 = 600;

/// Give-up horizon for an established connection (reference
/// `tcpGiveUpTicks`): four minutes of ticks without an acknowledgment
/// since the timer first sent again.
pub const TCP_GIVE_UP_TICKS: u32 = 2400;

/// SYN retransmits before give-up (reference `tcpSynRetransmits`):
/// the sixth due event aborts, five SYNs go out.
pub const TCP_SYN_RETRANSMITS: u32 = 5;

/// Ticks between the probes of a send window that stays closed
/// (reference `tcpProbeTicks`).
pub const TCP_PROBE_TICKS: u32 = 10;

/// How long a closed connection waits for the system to close its
/// side before the reset (reference `tcpLinger`). The caller arms the
/// tick grid with this delay after [`TickOutcome::ArmLinger`].
pub const TCP_LINGER_NS: u64 = 30 * 1_000_000_000;

/// What the connection waits for, from the caller's state (the
/// reference `tick` switch parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitState {
    /// Unacknowledged data in flight (`sndUna != sndNxt`).
    InFlight,
    /// The send window is closed and the writer is blocked
    /// (`blocked`).
    Blocked,
    /// FIN sent, waiting for the system to close its side (`closed`).
    Closed,
}

/// What one tick owes the connection (the reference actions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickOutcome {
    /// Nothing due; the caller re-arms the tick grid.
    Nothing,
    /// Retransmit due on the established path: the caller runs the
    /// congestion reaction and resends (reference lines 1004-1013).
    RetransmitData,
    /// SYN retransmit due: the caller re-sends the SYN and drops the
    /// pending RTT measurement (reference lines 1001-1003).
    RetransmitSyn,
    /// Give up: abort with a timeout error (reference line 996). The
    /// caller stops the timer; no further ticks are due.
    GiveUp,
    /// A probe of the closed window is due (reference lines
    /// 1019-1021): the caller sends a zero-newbyte ACK at `sndUna-1`.
    WindowProbe,
    /// First tick of the closed state: the caller arms the 30-second
    /// linger (reference lines 1028-1029).
    ArmLinger,
    /// The linger expired: the caller resets the connection
    /// (reference lines 1024-1026). No further ticks are due.
    LingerExpired,
}

/// The retransmit timer bookkeeping behind one connection's tick
/// grid (reference `arm`/`tick` parity).
///
/// Counter semantics (reference lines 209-212):
/// - `stalled`: ticks without an acknowledgment of what waits for
///   one; reset at every due event and on ack/establish/idle-send.
/// - `retransmits`: retransmissions since the last cumulative ack
///   (or since the SYN was first sent); drives the open-connection
///   backoff gate and the SYN give-up rule.
/// - `lostTicks`: ticks since the timer FIRST retransmitted after the
///   last ack; survives acks, resets at the first retransmit that
///   follows one; drives the established give-up horizon and the
///   backoff minute scaling.
#[derive(Debug, Clone)]
pub struct RetransmitTimer {
    rtt: RttEstimator,
    /// Current retransmit interval in ticks.
    retransmit_ticks: u32,
    /// Ticks without an acknowledgment of the awaited head.
    stalled: u32,
    /// Retransmissions since the last acknowledgment.
    retransmits: u32,
    /// Ticks since the timer first retransmitted after the last ack.
    lost_ticks: u32,
    /// The FIN linger was armed.
    lingered: bool,
}

impl Default for RetransmitTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl RetransmitTimer {
    /// A fresh timer: the three-tick floor interval, nothing stalled.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rtt: RttEstimator::new(),
            retransmit_ticks: TCP_RETRANSMIT_TICKS,
            stalled: 0,
            retransmits: 0,
            lost_ticks: 0,
            lingered: false,
        }
    }

    /// The RTT estimator behind the interval.
    #[must_use]
    pub fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Mutable access to the estimator for seeding samples outside
    /// [`RetransmitTimer::clocked`] (diagnostics, tests).
    pub fn rtt_mut(&mut self) -> &mut RttEstimator {
        &mut self.rtt
    }

    /// The current retransmit interval in ticks.
    #[must_use]
    pub fn retransmit_ticks(&self) -> u32 {
        self.retransmit_ticks
    }

    /// Ticks without an acknowledgment of the awaited head.
    #[must_use]
    pub fn stalled(&self) -> u32 {
        self.stalled
    }

    /// Retransmissions since the last acknowledgment.
    #[must_use]
    pub fn retransmits(&self) -> u32 {
        self.retransmits
    }

    /// Ticks since the timer first retransmitted after the last ack.
    #[must_use]
    pub fn lost_ticks(&self) -> u32 {
        self.lost_ticks
    }

    /// True once the FIN linger was armed.
    #[must_use]
    pub fn lingered(&self) -> bool {
        self.lingered
    }

    /// Reference `clocked` coupling: fold one RTT sample in and
    /// refresh the interval to what an answer takes. The caller
    /// guarantees the sample is untimed-retransmitted (Karn's
    /// algorithm, RFC 6298 section 3); the timedAt tracking joins
    /// with the connection engine (C.4c-3/4).
    pub fn clocked(&mut self, d_ns: u64) {
        self.rtt.sample(d_ns);
        self.retransmit_ticks = self.rtt.answer_ticks();
    }

    /// A cumulative ACK advanced (reference line 543) or the
    /// connection established (lines 468/516): the stall counters
    /// start fresh. `lostTicks` deliberately survives - it measures
    /// from the next retransmit that follows the ack.
    pub fn on_ack(&mut self) {
        self.stalled = 0;
        self.retransmits = 0;
    }

    /// A segment was sent while nothing was in flight (reference
    /// lines 1174-1177): the ticks without an acknowledgment count
    /// from the first segment that waits for one.
    pub fn on_idle_send(&mut self) {
        self.stalled = 0;
    }

    /// A retransmission of the HEAD segment went out on an
    /// acknowledgement event (the head-of-line retransmit, reference
    /// line 609, or the resend loop's head rule, reference line 739):
    /// the ticks without an acknowledgment of the awaited head start
    /// fresh. Added with slice C.4c-4a for [`crate::xmit`] - the
    /// engine decides WHEN the head retransmitted, the timer owns the
    /// counter.
    pub fn note_head_retransmit(&mut self) {
        self.stalled = 0;
    }

    /// One tick of the grid in `wait` (the reference `tick` switch
    /// parity). `established` selects the SYN vs data rules. The
    /// caller drives this once per elapsed tick and acts on the
    /// outcome; after [`TickOutcome::GiveUp`] or
    /// [`TickOutcome::LingerExpired`] no further ticks are due.
    pub fn on_tick(&mut self, wait: WaitState, established: bool) -> TickOutcome {
        match wait {
            WaitState::InFlight => self.tick_in_flight(established),
            WaitState::Blocked => self.tick_blocked(),
            WaitState::Closed => self.tick_closed(),
        }
    }

    /// The effective grid-tick threshold at which the in-flight
    /// retransmission fires: the doubling threshold, or the
    /// open-connection backoff threshold when it is the smaller (the
    /// reference ORs the two `>=` tests, which is a `min` of
    /// thresholds). Pure - [`RetransmitTimer::ticks_until_retransmit`]
    /// and `tick_in_flight` share this single computation.
    fn retransmit_threshold(&self, established: bool) -> u32 {
        let mut threshold = self.retransmit_ticks;
        if established && self.retransmits > 0 {
            // Open-connection backoff: at most every 2 s (or as often
            // as an answer takes), doubling every minute since the
            // timer first retransmitted after the last ack. The shift
            // saturates defensively; the give-up horizon bounds
            // lostTicks at four minutes first.
            let minutes = self.lost_ticks / TCP_MINUTE_TICKS;
            let backoff = TCP_RETRANSMIT_TICKS_OPEN
                .max(self.rtt.answer_ticks())
                .checked_shl(minutes)
                .unwrap_or(u32::MAX);
            threshold = threshold.min(backoff);
        }
        threshold
    }

    /// Grid ticks until the in-flight retransmission fires in this
    /// connection state (`0` = it fires on the next grid tick). A
    /// side-effect-free mirror of the due computation in
    /// `tick_in_flight`: the engine's tail-loss-probe evaluation
    /// (C.7e e-1a) needs the RTO deadline to keep the mipstack
    /// precedence - a probe fires only when its deadline STRICTLY beats
    /// the RTO deadline (`selectRetransmission` 3060-3069).
    #[must_use]
    pub fn ticks_until_retransmit(&self, established: bool) -> u32 {
        self.retransmit_threshold(established)
            .saturating_sub(self.stalled + 1)
    }

    /// The `sndUna != sndNxt` branch: wait, then retransmit with
    /// doubling, backoff, and give-up rules (reference lines
    /// 983-1016).
    fn tick_in_flight(&mut self, established: bool) -> TickOutcome {
        self.stalled += 1;
        if self.stalled < self.retransmit_threshold(established) {
            return TickOutcome::Nothing;
        }
        self.retransmits += 1;
        if self.retransmits == 1 {
            // The first retransmit since the last ack starts the
            // lost-tick horizon (reference lines 990-991).
            self.lost_ticks = 0;
        } else {
            self.lost_ticks += self.stalled;
        }
        let give_up = (established && self.lost_ticks > TCP_GIVE_UP_TICKS)
            || (!established && self.retransmits > TCP_SYN_RETRANSMITS);
        if give_up {
            return TickOutcome::GiveUp;
        }
        self.stalled = 0;
        // RFC 6298 section 5.5 backoff, ceiling one minute.
        self.retransmit_ticks = self
            .retransmit_ticks
            .saturating_mul(2)
            .min(TCP_RETRANSMIT_TICKS_MOST);
        if established {
            TickOutcome::RetransmitData
        } else {
            TickOutcome::RetransmitSyn
        }
    }

    /// The `blocked` branch: the segment that opens the window may
    /// have been lost, so answer with the window itself every probe
    /// interval (reference lines 1017-1022). `stalled` is NOT reset
    /// here - the probe cadence is absolute.
    fn tick_blocked(&mut self) -> TickOutcome {
        self.stalled += 1;
        if self.stalled.is_multiple_of(TCP_PROBE_TICKS) {
            TickOutcome::WindowProbe
        } else {
            TickOutcome::Nothing
        }
    }

    /// The `closed` branch: arm the linger once, then expire into
    /// the reset (reference lines 1023-1029).
    fn tick_closed(&mut self) -> TickOutcome {
        if self.lingered {
            TickOutcome::LingerExpired
        } else {
            self.lingered = true;
            TickOutcome::ArmLinger
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_timer_state() {
        let t = RetransmitTimer::new();
        assert_eq!(t.retransmit_ticks(), TCP_RETRANSMIT_TICKS);
        assert_eq!(t.stalled(), 0);
        assert_eq!(t.retransmits(), 0);
        assert_eq!(t.lost_ticks(), 0);
        assert!(!t.lingered());
        assert!(!t.rtt().has_sample());
        // Default mirrors new.
        let d = RetransmitTimer::default();
        assert_eq!(d.retransmit_ticks(), TCP_RETRANSMIT_TICKS);
        assert!(!d.lingered());
    }

    #[test]
    fn ticks_until_retransmit_mirrors_the_due_grid() {
        // C.7e e-1a: the engine's probe evaluation reads the RTO
        // deadline through this mirror; it must agree with the grid
        // tick for tick (srtt 50ms -> rto 150ms -> answer 3 ticks).
        let mut t = RetransmitTimer::new();
        t.clocked(50_000_000);
        let mut remaining = t.ticks_until_retransmit(true);
        assert_eq!(remaining, 2); // threshold 3, the next tick makes stalled 1
        loop {
            match t.on_tick(WaitState::InFlight, true) {
                TickOutcome::Nothing => {
                    assert!(remaining > 0);
                    remaining -= 1;
                    assert_eq!(remaining, t.ticks_until_retransmit(true));
                }
                TickOutcome::RetransmitData => {
                    assert_eq!(remaining, 0);
                    break;
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        // After the fire: the doubled interval (6), stall reset.
        assert_eq!(t.ticks_until_retransmit(true), 5);
    }

    #[test]
    fn ticks_until_retransmit_applies_the_open_backoff() {
        // The mirror shares the threshold computation with the grid:
        // once the doubling interval passes the 2 s open floor, the
        // backoff governs - established only.
        let mut t = RetransmitTimer::new();
        t.retransmit_ticks = 100;
        t.retransmits = 1;
        t.stalled = 0;
        assert_eq!(t.ticks_until_retransmit(true), 19); // min(100, 20) - 1
        assert_eq!(t.ticks_until_retransmit(false), 99); // no backoff pre-handshake
    }

    #[test]
    fn clocked_seeds_and_refreshes_interval() {
        let mut t = RetransmitTimer::new();
        // 500 ms sample: srtt = 5e8, rttvar = 2.5e8, rto = 1.5e9 ->
        // floor(15) + 2 = 17 ticks.
        t.clocked(500_000_000);
        assert!(t.rtt().has_sample());
        assert_eq!(t.retransmit_ticks(), 17);
        // A second identical sample: diff = 0, so rttvar +=
        // (0 - 250_000_000)/4 = -62_500_000 -> 187_500_000; srtt
        // holds at 5e8. rto = 5e8 + 7.5e8 = 1.25e9 -> floor(12) + 2
        // = 14 ticks.
        t.clocked(500_000_000);
        assert_eq!(t.retransmit_ticks(), 14);
    }

    #[test]
    fn in_flight_ticks_before_due_are_nothing() {
        let mut t = RetransmitTimer::new();
        for _ in 0..2 {
            assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        }
        assert_eq!(t.stalled(), 2);
        assert_eq!(t.retransmits(), 0);
    }

    #[test]
    fn first_retransmit_at_three_ticks_doubles_interval() {
        let mut t = RetransmitTimer::new();
        assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        assert_eq!(
            t.on_tick(WaitState::InFlight, true),
            TickOutcome::RetransmitData
        );
        // Reference bookkeeping at the due event (lines 990-1000).
        assert_eq!(t.retransmits(), 1);
        // The first retransmit since the ack resets lostTicks.
        assert_eq!(t.lost_ticks(), 0);
        assert_eq!(t.stalled(), 0);
        // RFC 6298 section 5.5 doubling: 3 -> 6.
        assert_eq!(t.retransmit_ticks(), 6);
    }

    #[test]
    fn second_retransmit_accumulates_lost_ticks() {
        let mut t = RetransmitTimer::new();
        // Due 1 at stalled 3.
        t.on_tick(WaitState::InFlight, true);
        t.on_tick(WaitState::InFlight, true);
        t.on_tick(WaitState::InFlight, true);
        // Interval doubled to 6; the open-connection backoff (20)
        // stays below it, so the doubling decides the next due.
        for _ in 0..5 {
            assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        }
        assert_eq!(
            t.on_tick(WaitState::InFlight, true),
            TickOutcome::RetransmitData
        );
        assert_eq!(t.retransmits(), 2);
        // lostTicks += stalled on the second and later retransmits.
        assert_eq!(t.lost_ticks(), 6);
        assert_eq!(t.retransmit_ticks(), 12);
    }

    #[test]
    fn syn_path_gives_up_after_five_retransmits() {
        let mut t = RetransmitTimer::new();
        let mut syns = 0;
        let mut ticks = 0;
        loop {
            ticks += 1;
            let outcome = t.on_tick(WaitState::InFlight, false);
            if outcome == TickOutcome::GiveUp {
                break;
            }
            if outcome == TickOutcome::RetransmitSyn {
                syns += 1;
            }
            // A wrong outcome would simply never increment and the
            // bound fires: no unreachable panic arm needed.
            assert!(ticks < 1_000, "give-up never came");
        }
        // Five SYNs go out; the sixth due event aborts (reference
        // line 995: retransmits > 5).
        assert_eq!(syns, 5);
        // Doubling without the backoff gate (not established):
        // intervals 3, 6, 12, 24, 48, 96 -> 189 ticks to the abort.
        assert_eq!(ticks, 189);
        assert_eq!(t.retransmits(), 6);
    }

    #[test]
    fn established_gives_up_on_four_minutes_of_lost_ticks() {
        let mut t = RetransmitTimer::new();
        let mut retransmits = 0;
        let mut ticks = 0;
        loop {
            ticks += 1;
            let outcome = t.on_tick(WaitState::InFlight, true);
            if outcome == TickOutcome::GiveUp {
                break;
            }
            if outcome == TickOutcome::RetransmitData {
                retransmits += 1;
            }
            // A wrong outcome would simply never increment and the
            // bound fires.
            assert!(ticks < 100_000, "give-up never came");
        }
        // The give-up horizon is lostTicks > 2400 (four minutes),
        // reached only through repeated retransmits.
        assert!(t.lost_ticks() > TCP_GIVE_UP_TICKS);
        assert!(retransmits >= 5);
    }

    #[test]
    fn ack_resets_stall_counters_but_keeps_lost_ticks() {
        let mut t = RetransmitTimer::new();
        // Drive to two retransmits: due 1 at 3, due 2 six ticks on.
        for _ in 0..3 {
            t.on_tick(WaitState::InFlight, true);
        }
        for _ in 0..6 {
            t.on_tick(WaitState::InFlight, true);
        }
        assert_eq!(t.retransmits(), 2);
        assert_eq!(t.lost_ticks(), 6);
        // Cumulative ACK advance (reference line 543).
        t.on_ack();
        assert_eq!(t.stalled(), 0);
        assert_eq!(t.retransmits(), 0);
        // lostTicks deliberately survives the ack.
        assert_eq!(t.lost_ticks(), 6);
        // The next due event is the FIRST since the ack (interval 12
        // after the last doubling, no backoff gate at retransmits 0):
        // it resets lostTicks to zero.
        for _ in 0..11 {
            assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        }
        assert_eq!(
            t.on_tick(WaitState::InFlight, true),
            TickOutcome::RetransmitData
        );
        assert_eq!(t.retransmits(), 1);
        assert_eq!(t.lost_ticks(), 0);
    }

    #[test]
    fn idle_send_resets_stalled_only() {
        let mut t = RetransmitTimer::new();
        // One due event so retransmits is live.
        for _ in 0..3 {
            t.on_tick(WaitState::InFlight, true);
        }
        assert_eq!(t.retransmits(), 1);
        // Blocked-branch stalls accumulate...
        for _ in 0..4 {
            t.on_tick(WaitState::Blocked, true);
        }
        assert_eq!(t.stalled(), 4);
        // ...and the first segment sent with nothing in flight
        // restarts the count (reference lines 1174-1177).
        t.on_idle_send();
        assert_eq!(t.stalled(), 0);
        // The other counters are untouched.
        assert_eq!(t.retransmits(), 1);
        assert_eq!(t.lost_ticks(), 0);
    }

    #[test]
    fn head_retransmit_resets_stalled_only() {
        let mut t = RetransmitTimer::new();
        // Accumulate stalls below the due threshold, then a head
        // retransmit goes out on an ack event (reference lines 609
        // and 739): the head count restarts, everything else holds.
        for _ in 0..2 {
            t.on_tick(WaitState::InFlight, true);
        }
        assert_eq!(t.stalled(), 2);
        t.note_head_retransmit();
        assert_eq!(t.stalled(), 0);
        assert_eq!(t.retransmits(), 0);
        assert_eq!(t.lost_ticks(), 0);
        // The grid keeps counting from zero afterwards.
        t.on_tick(WaitState::InFlight, true);
        assert_eq!(t.stalled(), 1);
    }

    #[test]
    fn blocked_probes_every_ten_ticks() {
        let mut t = RetransmitTimer::new();
        for i in 1..=9 {
            assert_eq!(
                t.on_tick(WaitState::Blocked, true),
                TickOutcome::Nothing,
                "tick {i}"
            );
        }
        assert_eq!(
            t.on_tick(WaitState::Blocked, true),
            TickOutcome::WindowProbe
        );
        // stalled is NOT reset on the blocked branch (parity).
        assert_eq!(t.stalled(), 10);
        for i in 11..=19 {
            assert_eq!(
                t.on_tick(WaitState::Blocked, true),
                TickOutcome::Nothing,
                "tick {i}"
            );
        }
        assert_eq!(
            t.on_tick(WaitState::Blocked, true),
            TickOutcome::WindowProbe
        );
        assert_eq!(t.stalled(), 20);
    }

    #[test]
    fn closed_arms_linger_then_expires() {
        let mut t = RetransmitTimer::new();
        assert_eq!(t.on_tick(WaitState::Closed, true), TickOutcome::ArmLinger);
        assert!(t.lingered());
        assert_eq!(
            t.on_tick(WaitState::Closed, true),
            TickOutcome::LingerExpired
        );
        // The caller stops driving after the expiry; a stray tick
        // keeps reporting the expired linger (the reference would
        // reset again, but the connection is dead by then).
        assert_eq!(
            t.on_tick(WaitState::Closed, true),
            TickOutcome::LingerExpired
        );
    }

    #[test]
    fn open_backoff_beats_the_capped_interval() {
        let mut t = RetransmitTimer::new();
        // A 10 s sample: rto = 30 s -> answer 302 ticks. The interval
        // starts there and caps at 600 after doubling, while the
        // open-connection backoff (max(20, 302) << 0 = 302) fires
        // first for the second due.
        t.clocked(10_000_000_000);
        assert_eq!(t.retransmit_ticks(), 302);
        for _ in 0..301 {
            assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        }
        assert_eq!(
            t.on_tick(WaitState::InFlight, true),
            TickOutcome::RetransmitData
        );
        assert_eq!(t.retransmits(), 1);
        // Interval capped to 600; the backoff now wins the race.
        assert_eq!(t.retransmit_ticks(), TCP_RETRANSMIT_TICKS_MOST);
        for _ in 0..301 {
            assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        }
        assert_eq!(
            t.on_tick(WaitState::InFlight, true),
            TickOutcome::RetransmitData
        );
        assert_eq!(t.retransmits(), 2);
        // The second and later retransmits accumulate the stalled span.
        assert_eq!(t.lost_ticks(), 302);
    }

    #[test]
    fn backoff_doubles_every_lost_minute() {
        let mut t = RetransmitTimer::new();
        t.clocked(10_000_000_000);
        // Due 1 at 302 (interval), due 2 at 302 (backoff).
        for _ in 0..302 {
            t.on_tick(WaitState::InFlight, true);
        }
        for _ in 0..302 {
            t.on_tick(WaitState::InFlight, true);
        }
        assert_eq!(t.retransmits(), 2);
        // lostTicks = 302 < 600: still minute 0, backoff 302.
        assert_eq!(t.lost_ticks(), 302);
        // Due 3 at 302 pushes lostTicks to 604 >= 600: minute 1,
        // backoff doubles to 604 - just above the 600 interval cap,
        // so the INTERVAL decides due 4.
        for _ in 0..302 {
            t.on_tick(WaitState::InFlight, true);
        }
        assert_eq!(t.lost_ticks(), 604);
        for _ in 0..599 {
            assert_eq!(t.on_tick(WaitState::InFlight, true), TickOutcome::Nothing);
        }
        assert_eq!(
            t.on_tick(WaitState::InFlight, true),
            TickOutcome::RetransmitData
        );
        assert_eq!(t.retransmits(), 4);
        assert_eq!(t.lost_ticks(), 604 + 600);
    }

    #[test]
    fn rtt_mut_access_seeds_outside_clocked() {
        let mut t = RetransmitTimer::new();
        t.rtt_mut().sample(1_000);
        // clocked was never called: the interval still holds the floor.
        assert!(t.rtt().has_sample());
        assert_eq!(t.retransmit_ticks(), TCP_RETRANSMIT_TICKS);
    }
}
