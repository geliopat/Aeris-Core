//! The C.6d loss scenarios (TUN-01, P3-C slice C.6, STABILITY - the
//! behaviour axis).
//!
//! Contract (journal `plan_p3c.md`, C.6d CONTRACT, D3): deterministic
//! loss through the full pipeline (wire adapter + engine + scripted
//! loss peer) with byte-for-byte integrity (pattern `i % 251`) and
//! observable recovery:
//!
//! 1. single loss -> SACK-driven fast retransmit -> completion;
//! 2. burst loss -> the RTO timer on the idle tick grid retransmits;
//! 3. SYN loss -> the SYN retransmits on the tick grid;
//! 4. FIN loss -> the close retransmits and completes.
//!
//! These are CORRECTNESS tests (regular CI suite, not `#[ignore]`):
//! the speed axis of the comparison stays on the clean channel
//! (C.6a-c); no number here enters PARITY/STATUS. The clean-channel
//! baseline scenario pins that the loss scripting is additive: with
//! zero drops the runner reproduces the clean outcome exactly.

mod bench_harness;

use aeris_rips::state::TcpState;
use bench_harness::loss::{self, DropPolicy, ScenarioConfig};

/// The scenario MSS (the workload domain ceiling the peer advertises).
const MSS: u32 = 1460;

/// A scenario config: `segments` data segments of [`MSS`] bytes, the
/// given drop policy, no peer-to-engine drops.
fn config(segments: u64, policy: DropPolicy) -> ScenarioConfig {
    ScenarioConfig {
        mss: MSS,
        payload_len: segments * MSS as u64,
        drop_policy: policy,
        drop_peer_first: 0,
        drop_fin_responses: 0,
    }
}

#[test]
fn clean_channel_baseline_is_unchanged() {
    // The loss runner with a zero-drop schedule must reproduce the
    // clean outcome exactly: the scripting is additive, not a
    // behaviour change for the no-loss case.
    let result = loss::run(&config(4, DropPolicy::None)).expect("clean scenario completes");
    assert!(result.established);
    assert_eq!(result.bytes_delivered, 4 * MSS as u64);
    assert_eq!(
        result.data_segments_out, 4,
        "no retransmissions on a clean channel"
    );
    assert_eq!(result.duplicate_segments, 0);
    assert_eq!(result.syn_count, 1);
    assert_eq!(result.fin_count, 1);
    assert_eq!(result.dropped_data, 0);
    assert_eq!(result.dropped_peer_to_engine, 0);
    assert!(result.mismatches.is_empty(), "{:?}", result.mismatches);
    assert_eq!(result.final_state, TcpState::Closed);
}

#[test]
fn single_loss_recovers_with_retransmission() {
    // A 5-segment flight; the 2nd first arrival is dropped: segments
    // 3-5 arrive out-of-order (duplicate ACKs with the SACK board),
    // the engine retransmits the lost segment, the hole bridges and
    // the delivery completes. Recovery is observable as data segments
    // exceeding the initial flight (the retransmission).
    let result = loss::run(&config(5, DropPolicy::DataNth { every: 2, count: 1 }))
        .expect("loss scenario completes");
    assert!(result.established);
    assert_eq!(
        result.bytes_delivered,
        5 * MSS as u64,
        "integrity: all bytes verified"
    );
    assert_eq!(result.dropped_data, 1, "exactly the scheduled drop");
    assert!(
        result.data_segments_out > 5,
        "no retransmission observed: {}",
        result.data_segments_out
    );
    assert!(result.mismatches.is_empty(), "{:?}", result.mismatches);
    assert_eq!(result.final_state, TcpState::Closed);
}

#[test]
fn burst_loss_recovers_via_the_rto_timer() {
    // A 5-segment flight; the first 4 first arrivals are dropped:
    // only segment 5 arrives (ONE hole, one duplicate ACK - below any
    // fast-retransmit threshold), so recovery rides the RTO timer on
    // the idle tick grid (100 ms steps).
    let result = loss::run(&config(5, DropPolicy::DataNth { every: 1, count: 4 }))
        .expect("loss scenario completes");
    assert!(result.established);
    assert_eq!(
        result.bytes_delivered,
        5 * MSS as u64,
        "integrity: all bytes verified"
    );
    assert_eq!(result.dropped_data, 4);
    assert!(
        result.data_segments_out > 5,
        "no retransmission flight observed: {}",
        result.data_segments_out
    );
    assert!(result.mismatches.is_empty(), "{:?}", result.mismatches);
    assert_eq!(result.final_state, TcpState::Closed);
}

#[test]
fn syn_loss_retransmits_on_the_tick_grid() {
    // The first peer-to-engine response (the SYN-ACK) is lost: the
    // engine retransmits the SYN on the tick grid and the peer sees
    // two SYNs; the handshake then completes normally.
    let mut cfg = config(3, DropPolicy::None);
    cfg.drop_peer_first = 1;
    let result = loss::run(&cfg).expect("loss scenario completes");
    assert!(result.established);
    assert_eq!(result.bytes_delivered, 3 * MSS as u64);
    assert!(
        result.syn_count >= 2,
        "SYN retransmission not observed: {}",
        result.syn_count
    );
    assert_eq!(result.dropped_peer_to_engine, 1);
    assert!(result.mismatches.is_empty(), "{:?}", result.mismatches);
    assert_eq!(result.final_state, TcpState::Closed);
}

#[test]
fn fin_loss_retransmits_and_closes() {
    // The first FIN-class peer response is lost: the engine
    // retransmits the FIN (timeout on the idle grid), the peer sees
    // two FINs and the close completes through TIME-WAIT.
    let mut cfg = config(3, DropPolicy::None);
    cfg.drop_fin_responses = 1;
    let result = loss::run(&cfg).expect("loss scenario completes");
    assert_eq!(result.bytes_delivered, 3 * MSS as u64);
    assert!(
        result.fin_count >= 2,
        "FIN retransmission not observed: {}",
        result.fin_count
    );
    assert_eq!(result.dropped_peer_to_engine, 1);
    assert!(result.mismatches.is_empty(), "{:?}", result.mismatches);
    assert_eq!(result.final_state, TcpState::Closed);
}
