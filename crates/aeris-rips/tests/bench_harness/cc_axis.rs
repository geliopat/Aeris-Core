//! The CC axis driver (C.6a design finding: two axes; updated C.7a).
//!
//! Since C.7a the pluggable controllers of C.4b ([`aeris_rips::
//! congestion`]) ARE wired into the engine (the selected algorithm
//! owns the congestion window). This axis still drives the PURE
//! controllers with identical deterministic event scripts - the
//! same scripts the Go-side harness runs against the mipstack/
//! gvisor controllers (C.6b) - so the controller arithmetic stays
//! directly comparable across stacks, independent of the engine
//! wiring. It reports:
//!
//! - the per-event processing cost (virtual-clock events, wall-sampled
//!   by the caller through the same pattern as the engine axis);
//! - the cwnd trajectory sanity: the window never exceeds the RFC
//!   7323 wire limit ([`aeris_rips::congestion::MAX_WINDOW`]), the
//!   controllers never panic on the script, and on a clean channel
//!   every algorithm ends above its initial window.
//!
//! # The script (clean channel, zero RTT scale)
//!
//! A send loop bounded by the current congestion window: send one
//! segment whenever `flight < cwnd`, otherwise acknowledge one
//! in-flight segment (fully delivered, constant 1 ms RTT samples, no
//! loss, no ECN, no recovery). Every event advances the injected
//! clock by [`EVENT_STEP_NS`](crate::bench_harness::driver::EVENT_STEP_NS).
//! The script is deliberately simple: it measures the controllers'
//! arithmetic cost and window behaviour under a saturated clean
//! pipe - the loss/RTT-variation scenarios land in C.6d.

use aeris_rips::congestion::{
    self, AckInfo, CongestionAlgorithm, CongestionConfig, LossInfo, MAX_WINDOW, SendInfo,
};

use crate::bench_harness::driver::{Clock, EVENT_STEP_NS};

/// The script's base sequence number (arbitrary, deterministic).
const BASE_SEQ: u32 = 1000;

/// The outcome of one CC-axis run.
#[derive(Debug)]
pub struct CcRun {
    /// The algorithm driven.
    pub algorithm: CongestionAlgorithm,
    /// Events processed (sends + acks).
    pub events: u64,
    /// The initial window in bytes (config-derived).
    pub initial_cwnd: u32,
    /// The window after the last event.
    pub final_cwnd: u32,
    /// The largest window seen at any event.
    pub cwnd_max_seen: u32,
    /// True when the window ever exceeded [`MAX_WINDOW`] (must stay
    /// false).
    pub window_violation: bool,
    /// Per-event wall samples in ns (the harness cost pattern).
    pub per_event_ns: Vec<f64>,
}

/// One script failure (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CcError {
    /// The event budget ran out before the workload drained (the
    /// controllers would have to stall the script - impossible with
    /// a positive window, a harness bug otherwise).
    Stuck {
        /// Events consumed.
        events: u64,
        /// Bytes sent so far.
        sent: u64,
        /// Bytes the workload pushes.
        total: u64,
    },
}

impl std::fmt::Display for CcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stuck {
                events,
                sent,
                total,
            } => {
                write!(
                    f,
                    "cc script stuck after {events} events ({sent}/{total} bytes)"
                )
            }
        }
    }
}

impl std::error::Error for CcError {}

/// Drives `algorithm` over the clean-channel script for `segments`
/// segments of `mss` bytes.
pub fn run(algorithm: CongestionAlgorithm, mss: u32, segments: u32) -> Result<CcRun, CcError> {
    let config = CongestionConfig::new(mss).expect("the workload domains satisfy the config");
    let mut controller = congestion::create(algorithm, &config);
    let initial_cwnd = config.initial_cwnd();
    let target = u64::from(segments) * u64::from(mss);

    let mut clock = Clock::new();
    let mut flight: u32 = 0;
    let mut sent_total: u64 = 0;
    let mut acked_total: u64 = 0;
    let mut events: u64 = 0;
    let mut per_event_ns: Vec<f64> = Vec::new();
    let mut cwnd_max_seen = initial_cwnd;
    let mut window_violation = false;
    // The budget: two events per segment is the theoretical floor
    // (one send + one ack); 4x keeps harness bugs from hanging while
    // never biting a healthy script.
    let budget = u64::from(segments) * 4 + 100;

    while sent_total < target {
        events += 1;
        if events > budget {
            return Err(CcError::Stuck {
                events,
                sent: sent_total,
                total: target,
            });
        }
        let start = std::time::Instant::now();
        let window = controller.cwnd();
        if window > MAX_WINDOW {
            window_violation = true;
        }
        cwnd_max_seen = cwnd_max_seen.max(window);

        if flight < window && sent_total < target {
            // Send one segment (or the remainder).
            let room = window - flight;
            let remaining = (target - sent_total).min(u64::from(mss));
            let bytes =
                u32::try_from(remaining.min(u64::from(room))).expect("segments bounded by mss");
            controller.on_send(&SendInfo {
                now_ns: clock.now_ns,
                bytes,
                flight_bytes: flight,
            });
            flight += bytes;
            sent_total += u64::from(bytes);
        } else {
            // Acknowledge one in-flight segment: fully delivered,
            // constant 1 ms samples, no loss (clean channel).
            let acked = flight.min(mss);
            let info = AckInfo {
                now_ns: clock.now_ns,
                ack_seq: BASE_SEQ.wrapping_add(acked_total as u32),
                send_next: BASE_SEQ.wrapping_add((acked_total + u64::from(acked)) as u32),
                acked_bytes: acked,
                delivered_bytes: acked,
                flight_bytes: flight - acked,
                lost_bytes: 0,
                rtt_ns: Some(EVENT_STEP_NS),
                srtt_ns: EVENT_STEP_NS,
                in_recovery: false,
                app_limited: false,
            };
            let window = controller.on_ack(&info);
            if window > MAX_WINDOW {
                window_violation = true;
            }
            cwnd_max_seen = cwnd_max_seen.max(window);
            flight -= acked;
            acked_total += u64::from(acked);
        }
        clock.advance_event();
        per_event_ns.push(start.elapsed().as_nanos() as f64);
    }

    // The final window is read BEFORE the loss sanity step (the loss
    // legitimately shrinks it - the trajectory assertion is about
    // the clean-channel script itself).
    let final_cwnd = controller.cwnd();

    // Loss-path sanity is exercised once (the clean-channel script
    // never loses): the window must stay within the wire limit after
    // a loss event too, and no controller may panic on it.
    let post_loss = controller.on_loss(&LossInfo {
        now_ns: clock.now_ns,
        lost_bytes: mss,
        flight_bytes: flight,
    });
    if post_loss > MAX_WINDOW {
        window_violation = true;
    }

    Ok(CcRun {
        algorithm,
        events,
        initial_cwnd,
        final_cwnd,
        cwnd_max_seen,
        window_violation,
        per_event_ns,
    })
}
