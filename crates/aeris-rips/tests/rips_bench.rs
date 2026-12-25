//! The C.6a integration gate (TUN-01, P3-C slice C.6).
//!
//! # Run protocol (pinned by the C.6 contract, D-54)
//!
//! - Smoke (normal `cargo test` run): the committed workload files
//!   parse; small and multi-round TCP/send scenarios run end to end
//!   with the integrity assertions (pattern verification, cumulative
//!   ACKs, clean close through TIME-WAIT); every CC controller runs
//!   the clean-channel script without window violations.
//! - Measurements (manual, on a quiet host): the gate below is
//!   `#[ignore]`d AND env-gated:
//!
//! ```text
//! $env:AERIS_RIPS_BENCH = "1"
//! cargo test --release -p aeris-rips --test rips_bench -- --ignored --nocapture
//! ```
//!
//!   Per workload file: iterations run until the cumulative wall time
//!   reaches the 1 s time-box (minimum 3, maximum 500); the first
//!   `max(1, n/10)` iterations are the warmup and are discarded from
//!   BOTH the wall population and the pooled event-latency samples;
//!   the report line carries median wall, pooled p50/p99 event
//!   latency, Mpps and MiB/s derived from the median wall, and the
//!   spread `(max - min) / median` over the iteration walls. The
//!   numbers enter PARITY/STATUS only after three repeated runs per
//!   the contract (the operator repeats the command; the spread
//!   across runs is recorded there).
//!
//! # Report line format (shared with the Go side, C.6b)
//!
//! ```text
//! name | protocol | cc | direction | segments | mss | iters | wall_ms | p50_us/event | p99_us/event | Mpps | MiB/s | spread
//! ```

mod bench_harness;

use bench_harness::cc_axis;
use bench_harness::driver;
use bench_harness::stats;
use bench_harness::workload::{self, Direction, Protocol, Workload};

/// The committed workload files (relative to the crate root; the Go
/// harness reads the same directory).
const WORKLOAD_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/bench/workloads");

/// The measurement time-box per workload (contract Q5).
const TIMEBOX_NS: u128 = 1_000_000_000;
/// The minimum iterations per workload.
const MIN_ITERS: usize = 3;
/// The maximum iterations per workload.
const MAX_ITERS: usize = 500;

fn protocol_str(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
    }
}

fn direction_str(direction: Direction) -> &'static str {
    match direction {
        Direction::Send => "send",
    }
}

fn committed_workloads() -> Vec<Workload> {
    let entries = std::fs::read_dir(WORKLOAD_DIR)
        .unwrap_or_else(|err| panic!("workload directory {WORKLOAD_DIR}: {err}"));
    let mut workloads = Vec::new();
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.extension().is_none_or(|ext| ext != "bench") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let parsed =
            workload::parse(&text).unwrap_or_else(|err| panic!("parse {}: {err}", path.display()));
        workloads.push(parsed);
    }
    workloads.sort_by(|a, b| a.name.cmp(&b.name));
    workloads
}

#[test]
fn committed_workloads_parse() {
    let workloads = committed_workloads();
    assert!(
        workloads.len() >= 3,
        "the owner CC set needs cubic+bbr+bbr3 workloads, found {}",
        workloads.len()
    );
    // Every committed workload covers the owner CC set exactly once.
    let mut names: Vec<&str> = Vec::new();
    for w in &workloads {
        assert!(
            !names.contains(&w.name.as_str()),
            "duplicate name {}",
            w.name
        );
        names.push(&w.name);
        assert_eq!(w.protocol, Protocol::Tcp);
        assert_eq!(w.direction, Direction::Send);
        assert!(w.segments >= 1 && w.mss >= 1);
    }
    let cc_spelling: Vec<String> = workloads
        .iter()
        .map(|w| w.cc.as_str().to_string())
        .collect();
    for needed in ["cubic", "bbr", "bbr3"] {
        assert!(
            cc_spelling.iter().any(|c| c == needed),
            "missing workload for {needed}"
        );
    }
}

#[test]
fn smoke_tcp_send_clean_channel() {
    // The smallest meaningful scenario: 4 segments of 100 bytes.
    let text = "\
name = smoke_send
protocol = tcp
cc = cubic
segments = 4
mss = 100
direction = send
";
    let w = workload::parse(text).expect("smoke workload");
    let result = driver::run(&w, false).expect("smoke run");
    assert!(result.established);
    assert!(result.mismatches.is_empty(), "{:?}", result.mismatches);
    // C.7a honest ENGINE axis: the workload picked cubic, the engine
    // reports cubic.
    assert_eq!(result.cc_name, w.cc.as_str());
    assert_eq!(result.bytes_delivered, 400);
    // mss >= the engine's minimum send MSS: one segment per chunk.
    assert_eq!(result.data_segments_out, 4);
    assert!(result.events > 0);
    assert_eq!(result.final_state, aeris_rips::state::TcpState::Closed);
    assert_eq!(
        result.engine_error,
        Some(aeris_rips::engine::EngineError::Closed)
    );
}

#[test]
fn smoke_tcp_send_multi_round() {
    // A larger scenario: 200 segments of 1460 bytes (~292 KiB) force
    // several flush rounds under the initial window and the growth
    // phases.
    let text = "\
name = smoke_multi
protocol = tcp
cc = bbr
segments = 200
mss = 1460
direction = send
";
    let w = workload::parse(text).expect("multi workload");
    let payload = w.payload_bytes();
    let result = driver::run(&w, false).expect("multi run");
    assert!(result.established);
    assert!(result.mismatches.is_empty(), "{:?}", result.mismatches);
    // C.7a honest ENGINE axis: the workload picked bbr, the engine
    // reports bbr.
    assert_eq!(result.cc_name, w.cc.as_str());
    assert_eq!(result.bytes_delivered, payload);
    // Lower bound: every segment carries at most MSS bytes, so 200
    // segments is the floor. The engine may ALSO emit sub-MSS
    // segments when the remaining space is not an MSS multiple
    // (reference parity: `room = space.min(mss)` fills the peer's
    // 65535-byte window exactly - 65535 = 44*1460 + 1295), so the
    // exact count is a measurement output, not an assertion. The
    // byte-level checks above are the correctness guarantee.
    assert!(result.data_segments_out >= 200);
    assert_eq!(result.final_state, aeris_rips::state::TcpState::Closed);
    assert_eq!(
        result.engine_error,
        Some(aeris_rips::engine::EngineError::Closed)
    );
}

#[test]
fn cc_axis_smoke_all_algorithms() {
    // The clean-channel script over the owner set: no window
    // violation, events processed, and on a clean saturated pipe the
    // window ends at or above the initial one.
    for algorithm in [
        aeris_rips::congestion::CongestionAlgorithm::Cubic,
        aeris_rips::congestion::CongestionAlgorithm::Bbr,
        aeris_rips::congestion::CongestionAlgorithm::Bbr3,
    ] {
        let run = cc_axis::run(algorithm, 1460, 50).expect("cc axis run");
        assert_eq!(run.algorithm, algorithm);
        assert!(!run.window_violation, "{algorithm} violated MAX_WINDOW");
        assert!(run.events >= 50, "{algorithm}: too few events");
        // The seen maximum starts at the initial window and never
        // dips below it on the clean channel.
        assert!(run.cwnd_max_seen >= run.initial_cwnd);
        // Sanity floor: the window never collapses below one segment.
        // The trajectory GROWTH comparison (CUBIC slow-start, BBR
        // probe cycles) is the C.4b unit-test territory and the C.6b
        // cross-stack report - the model-based controllers legitimately
        // settle differently on a constant-RTT synthetic script.
        assert!(
            run.final_cwnd >= 1460,
            "{algorithm}: window collapsed ({} -> {})",
            run.initial_cwnd,
            run.final_cwnd
        );
        assert!(!run.per_event_ns.is_empty());
    }
}

#[test]
#[ignore]
fn measured_rips_bench() {
    // The measurement gate: env-gated ON TOP of #[ignore] (the
    // contract requires both the flag and the environment).
    if std::env::var_os("AERIS_RIPS_BENCH").is_none() {
        eprintln!(
            "skip: set AERIS_RIPS_BENCH=1 to run the measurements \
             (cargo test --release -p aeris-rips --test rips_bench -- --ignored --nocapture)"
        );
        return;
    }
    let workloads = committed_workloads();
    println!(
        "# C.6a measured protocol: time-box {} ns/iteration-set, warmup \
         max(1, n/10) discarded, nearest-rank p99, spread over iteration walls",
        TIMEBOX_NS
    );
    println!(
        "# line format: name | protocol | cc | direction | segments | mss | \
         iters | wall_ms | p50_us/event | p99_us/event | Mpps | MiB/s | spread"
    );
    for w in &workloads {
        // One entry per iteration: (wall ns, per-event samples, data
        // segments out). The workload is identical across iterations,
        // so the segment count is taken from the first measured one.
        let mut runs: Vec<(f64, Vec<f64>, u64)> = Vec::new();
        let mut cumulative_ns: u128 = 0;
        while runs.len() < MAX_ITERS && (runs.len() < MIN_ITERS || cumulative_ns < TIMEBOX_NS) {
            let result =
                driver::run(w, true).unwrap_or_else(|err| panic!("{}: run: {err}", w.name));
            // C.7a honest ENGINE axis: no report line may drift away
            // from the selection.
            assert_eq!(result.cc_name, w.cc.as_str(), "{}: cc drift", w.name);
            assert!(
                result.mismatches.is_empty(),
                "{}: peer mismatches: {:?}",
                w.name,
                result.mismatches
            );
            assert_eq!(result.bytes_delivered, w.payload_bytes());
            cumulative_ns += result.wall_ns;
            runs.push((
                result.wall_ns as f64,
                result.latency_ns,
                result.data_segments_out,
            ));
        }
        // The warmup discard (contract Q5): the first max(1, n/10)
        // iterations leave BOTH populations.
        let warmup = (runs.len() / 10).max(1).min(runs.len().saturating_sub(1));
        let measured = &runs[warmup..];
        let walls: Vec<f64> = measured.iter().map(|(wall, _, _)| *wall).collect();
        let pooled: Vec<f64> = measured
            .iter()
            .flat_map(|(_, samples, _)| samples.iter().copied())
            .collect();
        let data_segments = measured[0].2;
        let wall_summary = stats::summarize(&walls).expect("measured walls");
        let latency_summary = stats::summarize(&pooled);
        let spread = stats::spread(&walls).unwrap_or(0.0);
        let mpps = stats::mpps(data_segments, wall_summary.median as u128);
        let mib = stats::mib_per_s(w.payload_bytes(), wall_summary.median as u128);
        println!(
            "{} | {} | {} | {} | {} | {} | {} | {:.3} | {:.1} | {:.1} | {:.3} | {:.3} | {:.4}",
            w.name,
            protocol_str(w.protocol),
            w.cc.as_str(),
            direction_str(w.direction),
            w.segments,
            w.mss,
            walls.len(),
            wall_summary.median / 1e6,
            latency_summary.map_or(0.0, |s| s.median / 1e3),
            latency_summary.map_or(0.0, |s| s.p99 / 1e3),
            mpps,
            mib,
            spread,
        );
    }
}
