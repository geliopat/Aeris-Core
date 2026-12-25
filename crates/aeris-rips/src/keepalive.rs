//! Liveness probing (slice C.4c-4c).
//!
//! The keepalive grammar of an idle TCP connection: when the first
//! unanswered probe is due after a period of silence, how the probe
//! interval chains while the peer stays silent, when the unanswered
//! probe count (or the user timeout) declares the peer dead, and how
//! fresh activity postpones the whole schedule.
//!
//! Reference basis (clean-room semantics, pinned revisions, no code
//! copied):
//! - mipstack `9a80a07` (MPL-2.0) `tcp.go`: `KeepAliveConfig` (648-657:
//!   Idle/Interval/Count, every field positive), the liveness record
//!   (1943-1955: probe count, last probe time, enable timestamp),
//!   `receiveActivityTime` (2803-2814: the later of the current-ACK
//!   activity and the last data received - RFC 9293 section 3.8.4
//!   forbids probing after recent data), `keepAliveDeadline`
//!   (2817-2836: the idle deadline, the enable-override branch, the
//!   probe-interval chaining), the probe drain (8900-8952: the terminal
//!   policy before each due probe - Linux `tcp_keepalive_timer` shape,
//!   the probe itself at `sendNext - 1`), the current-ACK reset
//!   (9554-9560), the enable stamp (9382), and the config validation
//!   (6405-6406, `socket_options.go` 376). The README (1104-1125)
//!   fixes the user-timeout interplay: it replaces the probe-count
//!   close policy when keepalive is enabled, and new receive data
//!   postpones the checks even over an old ACK.
//! - Xray `cb0b20e` (MPL-2.0): the lightweight TUN stack carries NO
//!   keepalive probes - only the answer side (the keepalive/probe
//!   answers live in [`crate::rcv`] 764-777 and the FIN/ACK rules of
//!   [`crate::state`]). The probe side is a mipstack-lineage addition
//!   for the TUN forwarder profile.
//! - RFC 1122 section 4.2.2.17 (the keepalive segment shape: a
//!   retransmission of the previous sequence byte, answered by the
//!   peer), RFC 9293 section 3.8.4 (keepalive guidance).
//! - The gvisor-forwarder lineage (recorded in the P3-C research
//!   journal): the TUN profile keeps 15s idle / 15s interval / 1024
//!   probes.
//!
//! # Division of labour
//!
//! This module is the pure schedule: the engine owns the activity
//! clock (the later of the last current-ACK activity and the last data
//! received - the reference computes exactly this maximum, 2803-2814,
//! and data postpones the checks even when it rides an old ACK), the
//! probe eligibility gate (the reference probes only with the send
//! queue drained and nothing outstanding, 2650-2659; on our side that
//! is [`crate::xmit::TxControl::flight`] zero over a drained
//! [`crate::xmit::SndQueue`]), the wire probe itself (a pure ACK at
//! `snd.nxt - 1`, reference 8928-8934), and the reaction to
//! [`KeepAliveAction::Fail`] (the connection is gone). The engine
//! feeds [`KeepAlive::check`] on its tick grid and acts on the result.
//!
//! # Scope split (documented)
//!
//! - The user timeout on the DATA side (the reference
//!   `userTimeoutDeadline` 2661-2682 and `zeroWindowDeadline`
//!   2684-2699: absolute deadlines over outstanding ranges and the
//!   pure-persist episode) belongs to the retransmission engine and
//!   joins with the integration slice C.4c-5; this module carries only
//!   the keepalive-side terminal check (8914) where the timeout
//!   replaces the probe count.
//! - The answer side of a keepalive (what this stack replies when the
//!   PEER probes) already lives in [`crate::rcv`] (the empty-segment
//!   answer) and [`crate::state`] (the RST/ACK rules); nothing here
//!   duplicates it.
//!
//! # Deliberate divergences from the reference (documented)
//!
//! - The user timeout rides [`KeepAliveConfig`] as an `Option` field;
//!   the reference keeps `TCP_USER_TIMEOUT` as a separate socket
//!   option and reads it beside the config (8914-8915). One config
//!   object per connection keeps the engine wiring single-handed;
//!   `Some(0)` is REJECTED at construction (the disabled spelling is
//!   `None`) - fail-closed against an ambiguous zero (D-35).
//! - Probe eligibility is the engine's gate, not a module question:
//!   the reference tests it inside the actor drain loop; our pure
//!   module assumes the caller probes only when eligible.
//! - No per-stack probe statistic (the reference bumps
//!   `tcpKeepAliveProbes` at 8949): [`KeepAlive::probes`] is the
//!   per-connection counter the diagnostics read.
//! - Timestamps saturate instead of wrapping (`saturating_add`): a
//!   monotonic nanosecond clock cannot realistically reach the u64
//!   ceiling (292 years), and saturation keeps the comparison grammar
//!   total at the absurd edge instead of wrapping a deadline into the
//!   past.
//!
//! # Determinism (D-54)
//!
//! Every method takes caller-injected monotonic nanoseconds; the
//! module never reads a clock. The activity input is the engine's
//! maximum (current-ACK activity, last data received), matching the
//! reference `receiveActivityTime` contract.

use crate::error::RipsError;

/// TUN-profile keepalive idle interval: 15 seconds of silence before
/// the first probe (gvisor-forwarder lineage, recorded in the P3-C
/// research journal).
pub const TUN_KEEPALIVE_IDLE_NS: u64 = 15 * 1_000_000_000;
/// TUN-profile keepalive probe interval: 15 seconds between unanswered
/// probes (same lineage).
pub const TUN_KEEPALIVE_INTERVAL_NS: u64 = 15 * 1_000_000_000;
/// TUN-profile unanswered-probe budget: 1024 (same lineage: the
/// gvisor forwarder caps the probe count at 1024).
pub const TUN_KEEPALIVE_COUNT: u32 = 1024;

/// The keepalive configuration of one connection.
///
/// The reference requires every field positive at
/// `SetKeepAliveConfig` (mipstack 6405-6406); [`Self::try_new`] is the
/// fail-closed boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveConfig {
    /// Inactivity interval before the first probe (ns, >= 1).
    pub idle_ns: u64,
    /// Delay between unanswered probes (ns, >= 1).
    pub interval_ns: u64,
    /// Unanswered probes allowed before failure (>= 1).
    pub count: u32,
    /// The user timeout (ns): when set, it REPLACES the probe-count
    /// close policy at the terminal check (reference 8914-8915,
    /// README 1121-1123); `None` disables it. The reference keeps this
    /// as a separate socket option (documented divergence above).
    pub user_timeout_ns: Option<u64>,
}

impl KeepAliveConfig {
    /// Fail-closed construction (D-35; reference 6405-6406 parity):
    /// the idle interval, the probe interval, and the probe count must
    /// be positive; the user timeout is `None` or strictly positive.
    pub fn try_new(
        idle_ns: u64,
        interval_ns: u64,
        count: u32,
        user_timeout_ns: Option<u64>,
    ) -> Result<Self, RipsError> {
        if idle_ns == 0 {
            return Err(RipsError::KeepAliveConfigInvalid {
                reason: "idle must be >= 1ns",
            });
        }
        if interval_ns == 0 {
            return Err(RipsError::KeepAliveConfigInvalid {
                reason: "interval must be >= 1ns",
            });
        }
        if count == 0 {
            return Err(RipsError::KeepAliveConfigInvalid {
                reason: "count must be >= 1",
            });
        }
        if user_timeout_ns == Some(0) {
            return Err(RipsError::KeepAliveConfigInvalid {
                reason: "user timeout must be None or >= 1ns",
            });
        }
        Ok(Self {
            idle_ns,
            interval_ns,
            count,
            user_timeout_ns,
        })
    }

    /// The TUN-profile defaults (15s / 15s / 1024, no user timeout):
    /// the gvisor-forwarder lineage recorded in the research journal.
    #[must_use]
    pub fn tun_defaults() -> Self {
        Self {
            idle_ns: TUN_KEEPALIVE_IDLE_NS,
            interval_ns: TUN_KEEPALIVE_INTERVAL_NS,
            count: TUN_KEEPALIVE_COUNT,
            user_timeout_ns: None,
        }
    }
}

/// What the schedule owes the engine at one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAliveAction {
    /// The deadline has not arrived: nothing to do.
    Nothing,
    /// A probe is due (and the terminal policy has not fired): send
    /// the keepalive segment (a pure ACK at `snd.nxt - 1`, reference
    /// 8928-8934) and record it with [`KeepAlive::on_probe_sent`].
    Probe,
    /// The terminal policy fired: the peer is declared dead (the
    /// reference returns `ETIMEDOUT`, 8919) and the engine ends the
    /// connection.
    Fail,
}

/// The liveness state machine of one connection: the unanswered-probe
/// count, the last probe time, and the enable stamp.
///
/// The reference keeps these in a lazily-allocated liveness record
/// (mipstack 1943-1955, 2145-2148); this module instantiates the state
/// only for connections that run keepalive, so "record exists" is
/// implicit.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeepAlive {
    /// Unanswered probes sent since the last current acknowledgement.
    probes: u32,
    /// When the last probe went out (reference `lastKeepAlive`).
    last_probe_ns: Option<u64>,
    /// When keepalive was (re-)enabled (reference `keepAliveEnabledAt`):
    /// a fresh idle delay that does NOT reset the probe count, and
    /// while it stands the probe interval does not own the next check
    /// (2821-2828). Publishing the next probe clears it (8948).
    enabled_at_ns: Option<u64>,
}

impl KeepAlive {
    /// A fresh liveness state: no probes, no enable stamp.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// (Re-)enables keepalive at `now_ns` (reference 9382 + README
    /// 1120): a new idle delay starts from the enable stamp, the probe
    /// count SURVIVES.
    pub fn enable(&mut self, now_ns: u64) {
        self.enabled_at_ns = Some(now_ns);
    }

    /// Records a current acknowledgement (reference 9554-9560): the
    /// unanswered-probe count and the last-probe time reset. The engine
    /// calls this ONLY for current ACKs - an accepted old ACK does not
    /// reset the probes (README 1116-1117, Linux `tcp_ack` old_ack
    /// parity); the data side of an old-ACK segment still postpones
    /// the checks through the activity input.
    pub fn on_current_ack(&mut self) {
        self.probes = 0;
        self.last_probe_ns = None;
    }

    /// The number of unanswered probes sent since the last current
    /// acknowledgement (the per-connection counter the diagnostics
    /// read; the reference's stack-wide statistic has no analogue
    /// here).
    #[must_use]
    pub fn probes(&self) -> u32 {
        self.probes
    }

    /// The deadline of the next check (reference `keepAliveDeadline`
    /// 2817-2836): the idle deadline from the activity, overridden by
    /// the enable stamp when it stands (the probe interval then does
    /// not own the next check), otherwise chained past the probe
    /// interval while probes are unanswered.
    #[must_use]
    pub fn deadline(&self, activity_ns: u64, config: &KeepAliveConfig) -> u64 {
        let mut deadline = activity_ns.saturating_add(config.idle_ns);
        if let Some(enabled_at) = self.enabled_at_ns {
            // The enable override: a fresh idle delay from the enable
            // stamp when it lies after the activity; the probe branch
            // never applies while the stamp stands.
            if enabled_at > activity_ns {
                deadline = enabled_at.saturating_add(config.idle_ns);
            }
            return deadline;
        }
        if self.probes != 0
            && let Some(last) = self.last_probe_ns
        {
            let probe_deadline = last.saturating_add(config.interval_ns);
            if probe_deadline > deadline {
                deadline = probe_deadline;
            }
        }
        deadline
    }

    /// One check on the engine's tick grid (reference drain 8900-8920):
    /// before the deadline nothing happens; at the deadline the
    /// terminal policy runs FIRST (Linux `tcp_keepalive_timer` shape:
    /// a queue wait must not restart an expired inactivity timeout,
    /// and one unanswered probe alone does not establish peer failure -
    /// RFC 9293 section 3.8.4), then the probe fires.
    ///
    /// `activity_ns` is the engine's activity maximum (the later of the
    /// last current-ACK activity and the last data received - reference
    /// `receiveActivityTime` 2803-2814): data postpones the checks even
    /// when it rides an old ACK.
    #[must_use]
    pub fn check(
        &self,
        activity_ns: u64,
        now_ns: u64,
        config: &KeepAliveConfig,
    ) -> KeepAliveAction {
        if now_ns < self.deadline(activity_ns, config) {
            return KeepAliveAction::Nothing;
        }
        // The terminal policy before each due probe (8909-8921).
        let user_expired = config.user_timeout_ns.is_some_and(|timeout| {
            self.probes != 0 && now_ns >= activity_ns.saturating_add(timeout)
        });
        let count_expired = config.user_timeout_ns.is_none() && self.probes >= config.count;
        if user_expired || count_expired {
            return KeepAliveAction::Fail;
        }
        KeepAliveAction::Probe
    }

    /// Records that a probe went out at `now_ns` (reference 8946-8948):
    /// the count grows, the last-probe time anchors the interval chain,
    /// and the enable override clears (the next check belongs to the
    /// schedule again).
    pub fn on_probe_sent(&mut self, now_ns: u64) {
        self.probes = self.probes.saturating_add(1);
        self.last_probe_ns = Some(now_ns);
        self.enabled_at_ns = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(idle: u64, interval: u64, count: u32) -> KeepAliveConfig {
        KeepAliveConfig::try_new(idle, interval, count, None).expect("valid")
    }

    // ==================== config validation ====================

    #[test]
    fn config_accepts_positive_fields() {
        let c = KeepAliveConfig::try_new(1000, 2000, 3, Some(5000)).expect("valid");
        assert_eq!(c.idle_ns, 1000);
        assert_eq!(c.interval_ns, 2000);
        assert_eq!(c.count, 3);
        assert_eq!(c.user_timeout_ns, Some(5000));
        // None is the disabled spelling.
        let c = KeepAliveConfig::try_new(1, 1, 1, None).expect("valid");
        assert_eq!(c.user_timeout_ns, None);
    }

    #[test]
    fn config_rejects_zero_fields() {
        assert!(KeepAliveConfig::try_new(0, 100, 1, None).is_err());
        assert!(KeepAliveConfig::try_new(100, 0, 1, None).is_err());
        assert!(KeepAliveConfig::try_new(100, 100, 0, None).is_err());
        // Some(0) is the ambiguous spelling: rejected (D-35).
        assert!(KeepAliveConfig::try_new(100, 100, 1, Some(0)).is_err());
    }

    #[test]
    fn tun_defaults_are_valid_and_recorded() {
        let c = KeepAliveConfig::tun_defaults();
        assert_eq!(c.idle_ns, 15_000_000_000);
        assert_eq!(c.interval_ns, 15_000_000_000);
        assert_eq!(c.count, 1024);
        assert_eq!(c.user_timeout_ns, None);
        // The defaults pass the validation boundary.
        assert!(
            KeepAliveConfig::try_new(c.idle_ns, c.interval_ns, c.count, c.user_timeout_ns).is_ok()
        );
    }

    // ==================== deadline grammar ====================

    #[test]
    fn deadline_is_idle_from_activity() {
        let ka = KeepAlive::new();
        let c = config(500, 300, 5);
        // No probes, no enable stamp: activity + idle.
        assert_eq!(ka.deadline(1000, &c), 1500);
        assert_eq!(ka.probes(), 0);
    }

    #[test]
    fn deadline_chains_past_the_probe_interval() {
        let mut ka = KeepAlive::new();
        let c = config(500, 300, 5);
        ka.on_probe_sent(800);
        // max(activity + idle, last + interval) = max(500, 1100) = 1100.
        assert_eq!(ka.deadline(0, &c), 1100);
        assert_eq!(ka.probes(), 1);
    }

    #[test]
    fn deadline_activity_dominates_when_recent() {
        let mut ka = KeepAlive::new();
        let c = config(500, 100, 5);
        ka.on_probe_sent(200);
        // Activity 1000 dominates the stale probe chain: 1500 vs 300.
        assert_eq!(ka.deadline(1000, &c), 1500);
    }

    #[test]
    fn enable_override_ignores_the_probe_chain() {
        let mut ka = KeepAlive::new();
        let c = config(500, 100, 5);
        ka.on_probe_sent(100);
        ka.on_probe_sent(200);
        ka.enable(2000);
        // The enable stamp stands: idle from the stamp, probe branch
        // skipped even though probes are unanswered.
        assert_eq!(ka.probes(), 2);
        assert_eq!(ka.deadline(0, &c), 2500);
    }

    #[test]
    fn enable_at_or_behind_activity_falls_back_to_idle() {
        let mut ka = KeepAlive::new();
        let c = config(500, 100, 5);
        ka.enable(100);
        // The stamp is NOT after the activity: the deadline stays
        // activity + idle (2824-2826), and the probe branch still
        // never applies.
        assert_eq!(ka.deadline(500, &c), 1000);
    }

    #[test]
    fn probe_sent_clears_the_enable_override() {
        let mut ka = KeepAlive::new();
        let c = config(500, 300, 5);
        ka.enable(2000);
        assert_eq!(ka.deadline(0, &c), 2500);
        // Publishing the probe clears the stamp: the schedule owns the
        // next check again.
        ka.on_probe_sent(2100);
        assert_eq!(ka.deadline(0, &c), 2400);
        assert_eq!(ka.probes(), 1);
    }

    // ==================== enable / reset ====================

    #[test]
    fn enable_keeps_the_probe_count() {
        let mut ka = KeepAlive::new();
        ka.on_probe_sent(100);
        ka.on_probe_sent(200);
        ka.on_probe_sent(300);
        // Re-enabling starts a new idle delay WITHOUT resetting the
        // count (README 1120).
        ka.enable(5000);
        assert_eq!(ka.probes(), 3);
    }

    #[test]
    fn current_ack_resets_the_count() {
        let mut ka = KeepAlive::new();
        let c = config(500, 300, 5);
        ka.on_probe_sent(100);
        ka.on_probe_sent(200);
        ka.on_current_ack();
        assert_eq!(ka.probes(), 0);
        // The probe chain is gone: the deadline is idle-only.
        assert_eq!(ka.deadline(0, &c), 500);
    }

    // ==================== check grammar ====================

    #[test]
    fn check_silent_before_the_deadline() {
        let ka = KeepAlive::new();
        let c = config(500, 300, 5);
        assert_eq!(ka.check(1000, 1499, &c), KeepAliveAction::Nothing);
        // The deadline instant itself is a check.
        assert_eq!(ka.check(1000, 1500, &c), KeepAliveAction::Probe);
    }

    #[test]
    fn first_probe_fires_without_terminal_policy() {
        let ka = KeepAlive::new();
        let c = config(500, 300, 1);
        // probes == 0: neither the count (0 >= 1 false) nor the user
        // timeout (probes != 0 required) fires.
        assert_eq!(ka.check(0, 500, &c), KeepAliveAction::Probe);
    }

    #[test]
    fn count_policy_fires_at_the_budget() {
        let mut ka = KeepAlive::new();
        let c = config(500, 300, 2);
        ka.on_probe_sent(100);
        // One below the budget: probe.
        assert_eq!(ka.check(0, 500, &c), KeepAliveAction::Probe);
        ka.on_probe_sent(400);
        // At the budget: the terminal policy fires BEFORE the probe
        // (8909-8920).
        assert_eq!(ka.check(0, 800, &c), KeepAliveAction::Fail);
    }

    #[test]
    fn user_timeout_replaces_the_count_policy() {
        let mut ka = KeepAlive::new();
        let c = KeepAliveConfig::try_new(500, 300, 2, Some(1000)).expect("valid");
        // Four probes - past the count budget of 2 - but the user
        // timeout governs (README 1121-1122).
        ka.on_probe_sent(100);
        ka.on_probe_sent(200);
        ka.on_probe_sent(300);
        ka.on_probe_sent(400);
        // Activity 0 + timeout 1000 not reached yet: probe.
        assert_eq!(ka.check(0, 900, &c), KeepAliveAction::Probe);
        // The boundary instant (now == activity + timeout): Fail.
        assert_eq!(ka.check(0, 1000, &c), KeepAliveAction::Fail);
    }

    #[test]
    fn user_timeout_needs_a_probe_first() {
        let ka = KeepAlive::new();
        let c = KeepAliveConfig::try_new(500, 300, 2, Some(100)).expect("valid");
        // probes == 0: the timeout check requires probes != 0
        // (8914), so even a long-past activity only probes.
        assert_eq!(ka.check(0, 50_000, &c), KeepAliveAction::Probe);
    }

    #[test]
    fn check_before_deadline_beats_terminal_policy() {
        let mut ka = KeepAlive::new();
        let c = KeepAliveConfig::try_new(10_000, 100, 1, Some(100)).expect("valid");
        ka.on_probe_sent(0);
        // The timeout span is long past, but the deadline (activity +
        // idle) has not arrived: nothing happens yet - the terminal
        // policy runs only at a due check (8902-8908 before 8913).
        assert_eq!(ka.check(0, 5000, &c), KeepAliveAction::Nothing);
    }

    // ==================== saturation edge ====================

    #[test]
    fn deadlines_saturate_at_the_clock_ceiling() {
        let ka = KeepAlive::new();
        let c = config(100, 100, 1);
        // The saturating arithmetic keeps the comparison total.
        assert_eq!(ka.deadline(u64::MAX - 10, &c), u64::MAX);
        // At the ceiling the check still resolves.
        assert_eq!(
            ka.check(u64::MAX - 10, u64::MAX, &c),
            KeepAliveAction::Probe
        );
    }
}
