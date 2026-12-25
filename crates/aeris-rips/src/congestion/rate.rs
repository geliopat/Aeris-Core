//! Delivery-rate estimation (Linux `tcp_rate` parity, mipstack
//! `congestion_rate.go` semantics): cumulative delivery accounting,
//! interval validation, application-limited marking, and the
//! send-time delivery marker that keys packet-timed rounds.
//!
//! The TCP layer (C.4c) feeds send/ack events; BBR consumes the resulting
//! [`RateSample`]. Interval semantics follow the reference exactly:
//! `interval = max(last_send − first_sent, now − prev_ack)` where
//! `first_sent` anchors at the newest send selected by the PREVIOUS
//! sample (so a send preceding the previous ACK still stretches the send
//! span), with a minimum-RTT validity floor so retransmission bursts
//! cannot mint inflated rate samples.

/// One delivery-rate sample produced by [`DeliveryRate::on_ack`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateSample {
    /// Whether `delivered / interval` is a usable rate.
    pub valid: bool,
    /// Bytes delivered during the sampling interval.
    pub delivered: u64,
    /// Sampling interval length (ns).
    pub interval_ns: u64,
    /// Delivery rate in bytes/second (0.0 when `!valid`).
    pub rate: f64,
    /// Bytes acknowledged by this ACK (including retransmissions).
    pub acked: u32,
    /// ACK timestamp (ns) the sample was produced at.
    pub ack_time_ns: u64,
    /// Cumulative delivered at the newest send of this interval; BBR keys
    /// its packet-timed rounds on this marker.
    pub delivered_at_send: u64,
    /// The sender was application-limited across this interval.
    pub app_limited: bool,
    /// Bytes newly declared lost since the previous sample.
    pub losses: u32,
    /// Bytes in the network at ACK time.
    pub in_flight: u32,
    /// Bytes in the network at the newest send of this interval.
    pub prior_in_flight: u32,
}

/// Connection delivery accounting owned by one BBR controller.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeliveryRate {
    delivered: u64,
    delivered_ns: u64,
    sample_delivered: u64,
    sample_ns: u64,
    first_sent_ns: u64,
    last_sent_ns: u64,
    delivered_at_send: u64,
    prior_in_flight: u32,
    app_limited_until: u64,
    total_lost: u64,
    sampled_lost: u64,
}

impl DeliveryRate {
    /// Construct an empty estimator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one new-data transmission: refreshes the newest-send marker
    /// and the flight snapshot BBR keys round transitions on.
    pub fn on_send(&mut self, now_ns: u64, flight_bytes: u32) {
        self.last_sent_ns = now_ns;
        self.delivered_at_send = self.delivered;
        self.prior_in_flight = flight_bytes;
    }

    /// Mark the connection application-limited: samples stay app-limited
    /// until delivery passes `delivered + flight` (the boundary drains the
    /// sender bubble).
    pub fn mark_app_limited(&mut self, flight: u32) {
        let limit = self.delivered + u64::from(flight);
        self.app_limited_until = if limit == 0 { 1 } else { limit };
    }

    /// Accumulate newly declared lost bytes for the next sample.
    pub fn note_loss(&mut self, bytes: u32) {
        self.total_lost += u64::from(bytes);
    }

    /// Consume timer-declared loss immediately so a late ACK sample does
    /// not repeat it (mipstack `recordLoss(duringACK=false)` parity).
    pub fn consume_losses_now(&mut self) {
        self.sampled_lost = self.total_lost;
    }

    /// Cumulative delivered bytes.
    pub fn delivered_total(&self) -> u64 {
        self.delivered
    }

    /// Cumulative lost bytes (policer accounting).
    pub fn total_lost(&self) -> u64 {
        self.total_lost
    }

    /// Timestamp of the last ACK carrying delivery (ns).
    pub fn delivered_ns(&self) -> u64 {
        self.delivered_ns
    }

    /// Advance delivery accounting and produce one sample. `min_rtt_ns`
    /// is the controller's current propagation-delay floor (0 disables
    /// the validity check).
    pub fn on_ack(
        &mut self,
        now_ns: u64,
        delivered_bytes: u32,
        acked_bytes: u32,
        in_flight: u32,
        min_rtt_ns: u64,
    ) -> RateSample {
        let losses = (self.total_lost - self.sampled_lost).min(u64::from(u32::MAX)) as u32;
        self.sampled_lost = self.total_lost;
        if delivered_bytes > 0 {
            self.delivered += u64::from(delivered_bytes);
            self.delivered_ns = now_ns;
        }
        if self.app_limited_until != 0 && self.delivered > self.app_limited_until {
            self.app_limited_until = 0;
        }
        let app_limited = self.app_limited_until != 0;
        // interval = max(send_span, ack_span) with reference parity; a
        // sample needs a previous ACK boundary to compare against.
        let mut interval_ns = 0u64;
        let mut valid = false;
        if self.sample_ns != 0 {
            let send_span = if self.first_sent_ns != 0 && self.last_sent_ns != 0 {
                self.last_sent_ns.saturating_sub(self.first_sent_ns)
            } else {
                0
            };
            let ack_span = now_ns.saturating_sub(self.sample_ns);
            interval_ns = send_span.max(ack_span);
            valid = interval_ns > 0 && (min_rtt_ns == 0 || interval_ns >= min_rtt_ns);
        }
        let delivered_delta = self.delivered - self.sample_delivered;
        let rate = if valid && interval_ns > 0 {
            (delivered_delta as f64) / ((interval_ns as f64) / 1e9)
        } else {
            0.0
        };
        let sample = RateSample {
            valid,
            delivered: delivered_delta,
            interval_ns,
            rate,
            acked: acked_bytes,
            ack_time_ns: now_ns,
            delivered_at_send: self.delivered_at_send,
            app_limited,
            losses,
            in_flight,
            prior_in_flight: self.prior_in_flight,
        };
        // Advance the boundaries: first_sent moves to the newest send of
        // this sample (reference `d.firstSent = compactSent` parity), the
        // delivery counters snap to the sample.
        self.first_sent_ns = self.last_sent_ns;
        self.last_sent_ns = 0;
        self.sample_delivered = self.delivered;
        self.sample_ns = now_ns;
        sample
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_sample_is_invalid_without_prior_boundary() {
        let mut rate = DeliveryRate::new();
        rate.on_send(1_000_000, 1000);
        // No previous ACK boundary: the sample cannot be validated.
        let sample = rate.on_ack(2_000_000, 500, 500, 500, 0);
        assert!(!sample.valid);
        assert_eq!(sample.rate, 0.0);
        assert_eq!(sample.delivered, 500);
        assert_eq!(sample.interval_ns, 0);
    }

    #[test]
    fn send_span_reaches_across_the_previous_ack() {
        let mut rate = DeliveryRate::new();
        // Seed: send@1ms, ACK@5ms -> first_sent advances to 1ms.
        rate.on_send(1_000_000, 1000);
        rate.on_ack(5_000_000, 100, 100, 100, 0);
        // Send@6ms in the next interval: the send span measures from the
        // anchored 1ms send, stretching past the ack span.
        rate.on_send(6_000_000, 500);
        let sample = rate.on_ack(7_000_000, 400, 400, 500, 0);
        assert!(sample.valid);
        // send_span = 6ms − 1ms = 5ms > ack_span = 2ms.
        assert_eq!(sample.interval_ns, 5_000_000);
        assert_eq!(sample.delivered, 400);
        assert!((sample.rate - 400.0 / 0.005).abs() < 1.0);
    }

    #[test]
    fn ack_span_dominates_when_send_span_shorter() {
        let mut rate = DeliveryRate::new();
        rate.on_send(1_000_000, 1000);
        rate.on_ack(5_000_000, 100, 100, 100, 0);
        // first_sent now anchors at 1ms; a late ACK with no new send keeps
        // the send span at 0 and the ack span carries.
        let sample = rate.on_ack(9_000_000, 300, 300, 100, 0);
        assert!(sample.valid);
        assert_eq!(sample.interval_ns, 4_000_000);
    }

    #[test]
    fn min_rtt_floor_rejects_short_intervals() {
        // Seed a boundary, then keep every span inside the floor.
        let mut rate = DeliveryRate::new();
        rate.on_send(1_000_000, 1000);
        rate.on_ack(2_000_000, 100, 100, 100, 0);
        // first_sent = 1ms; send@2.5ms, ACK@2.6ms: send_span = 1.5ms,
        // ack_span = 0.6ms -> interval 1.5ms < 10ms floor.
        rate.on_send(2_500_000, 100);
        let sample = rate.on_ack(2_600_000, 100, 100, 100, 10_000_000);
        assert!(!sample.valid);
        assert_eq!(sample.rate, 0.0);
        // The same shape with the floor disabled is valid.
        let mut rate2 = DeliveryRate::new();
        rate2.on_send(1_000_000, 1000);
        rate2.on_ack(2_000_000, 100, 100, 100, 0);
        rate2.on_send(2_500_000, 100);
        let sample2 = rate2.on_ack(2_600_000, 100, 100, 100, 0);
        assert!(sample2.valid);
    }

    #[test]
    fn delivered_accumulates_and_stamps() {
        let mut rate = DeliveryRate::new();
        rate.on_send(1_000_000, 1000);
        rate.on_ack(2_000_000, 500, 500, 500, 0);
        assert_eq!(rate.delivered_total(), 500);
        assert_eq!(rate.delivered_ns(), 2_000_000);
        // A zero-delivery ACK does not move the stamp.
        rate.on_send(3_000_000, 0);
        rate.on_ack(4_000_000, 0, 0, 0, 0);
        assert_eq!(rate.delivered_ns(), 2_000_000);
        assert_eq!(rate.delivered_total(), 500);
    }

    #[test]
    fn app_limited_marks_until_boundary_drains() {
        let mut rate = DeliveryRate::new();
        rate.on_send(1_000_000, 1000);
        rate.on_ack(2_000_000, 100, 100, 100, 0);
        // delivered = 100; mark app-limited with flight 500 -> boundary 600.
        rate.mark_app_limited(500);
        rate.on_send(3_000_000, 1000);
        let sample = rate.on_ack(4_000_000, 200, 200, 500, 0);
        // delivered 300 < boundary 600: still app-limited.
        assert!(sample.app_limited);
        // Delivery past the boundary clears the marking.
        rate.on_send(5_000_000, 1000);
        let sample = rate.on_ack(6_000_000, 400, 400, 500, 0);
        assert!(!sample.app_limited);
    }

    #[test]
    fn app_limited_zero_flight_boundary_is_one() {
        let mut rate = DeliveryRate::new();
        // delivered = 0, flight = 0 -> boundary clamped to 1.
        rate.mark_app_limited(0);
        assert_eq!(rate.app_limited_until, 1);
        rate.on_send(1_000_000, 1000);
        // delivered 1 == boundary: the strict `>` keeps the marking.
        let sample = rate.on_ack(2_000_000, 1, 1, 1, 0);
        assert!(sample.app_limited);
        rate.on_send(3_000_000, 1000);
        // delivered 2 > boundary 1: cleared.
        let sample = rate.on_ack(4_000_000, 1, 1, 1, 0);
        assert!(!sample.app_limited);
    }

    #[test]
    fn losses_accumulate_between_samples() {
        let mut rate = DeliveryRate::new();
        rate.note_loss(100);
        rate.note_loss(50);
        rate.on_send(1_000_000, 1000);
        // Seeding sample consumes both loss notes.
        let seeded = rate.on_ack(2_000_000, 100, 100, 100, 0);
        assert!(!seeded.valid);
        rate.on_send(3_000_000, 1000);
        let sample = rate.on_ack(4_000_000, 100, 100, 100, 0);
        assert_eq!(sample.losses, 0);
        // consume_losses_now prevents timer loss from repeating.
        rate.note_loss(300);
        rate.consume_losses_now();
        rate.on_send(5_000_000, 1000);
        let sample = rate.on_ack(6_000_000, 100, 100, 100, 0);
        assert_eq!(sample.losses, 0);
        // Without the immediate consume, the next sample carries them.
        rate.note_loss(70);
        rate.on_send(7_000_000, 1000);
        let sample = rate.on_ack(8_000_000, 100, 100, 100, 0);
        assert_eq!(sample.losses, 70);
    }

    #[test]
    fn delivered_at_send_keys_rounds() {
        let mut rate = DeliveryRate::new();
        rate.on_send(1_000_000, 1000);
        rate.on_ack(2_000_000, 100, 100, 100, 0);
        // delivered = 100 at the next send: the marker advances.
        rate.on_send(3_000_000, 1000);
        let sample = rate.on_ack(4_000_000, 50, 50, 100, 0);
        assert_eq!(sample.delivered_at_send, 100);
        assert_eq!(sample.prior_in_flight, 1000);
    }
}
