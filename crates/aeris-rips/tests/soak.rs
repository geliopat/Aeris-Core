//! The C.6d soak gate (TUN-01, P3-C slice C.6, STABILITY).
//!
//! Contract (journal `plan_p3c.md`, C.6d CONTRACT, D4): long-running
//! stability sessions behind an env gate + `#[ignore]` (the naming
//! precedent: `AERIS_WINTUN_DLL`, `AERIS_WFP_LIVE`). The regular CI
//! suite keeps the exhaustive mutation corpus and the bounded stress
//! tests; the soak adds SUSTAINED sessions on top:
//!
//! 1. engine session churn (fixed large N: handshake -> delivery ->
//!    close through the clean driver; deterministic final state);
//! 2. an adversarial input sweep at scale: deterministic LCG-generated
//!    byte strings (fixed seed - no randomness across runs) through
//!    every parser and the engine boundary (breadth complementing the
//!    exhaustive corpus of `mutation_corpus.rs`);
//! 3. a sustained fragment-flood session (memory ceiling held under
//!    continuous pressure, convergence afterwards).
//!
//! # Run protocol (manual, documented)
//!
//! ```text
//! $env:AERIS_RIPS_SOAK = "1"
//! cargo test -p aeris-rips --test soak -- --ignored --nocapture
//! ```
//!
//! Without the env gate the tests skip with a message (the second
//! layer: `#[ignore]` already keeps them out of the normal run).
//! Assertions: no panic, deterministic final state, memory bounded by
//! the table ceilings. Wall time is NOT asserted (the soak measures
//! stability, not speed).

mod bench_harness;

use aeris_rips::congestion::CongestionAlgorithm;
use aeris_rips::engine::{Engine, EngineConfig, InSegment};
use aeris_rips::fragment::{FragmentKey, FragmentSpan, Fragmentation};
use aeris_rips::seqnum::Value;
use aeris_rips::state::TcpState;
use aeris_rips::tcp::{Flags, SynOptions};

use bench_harness::driver;
use bench_harness::workload::{Direction, Protocol, Workload};

/// The env gate name (contract D4).
const SOAK_ENV: &str = "AERIS_RIPS_SOAK";

/// The churn session count (fixed: the soak is reproducible, not
/// time-boxed by wall clock).
const CHURN_SESSIONS: usize = 200;

/// The adversarial sweep rounds (fixed).
const SWEEP_ROUNDS: usize = 5_000;

/// The fragment-flood session: rounds of fragment feeds (fixed).
const FLOOD_ROUNDS: usize = 20_000;

/// The env gate: `Some(())` when armed with "1", `None` (+ skip
/// message) otherwise - the wintun_live_gates precedent.
fn gate() -> Option<()> {
    match std::env::var(SOAK_ENV) {
        Ok(value) if value == "1" => Some(()),
        _ => {
            eprintln!("skip: {SOAK_ENV} not set to 1 (the soak gate is manual)");
            None
        }
    }
}

// ===================== a deterministic LCG =====================

/// A fixed-seed linear congruential generator: deterministic across
/// runs and platforms (the soak must be reproducible - D-54).
struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }

    fn next_byte(&mut self) -> u8 {
        self.next_u32() as u8
    }
}

// ===================== 1. engine session churn =====================

#[test]
#[ignore = "soak gate: run manually with $env:AERIS_RIPS_SOAK=1 (see the module docs)"]
fn soak_engine_session_churn() {
    let Some(()) = gate() else { return };
    let workload = Workload {
        name: "soak-churn".to_string(),
        protocol: Protocol::Tcp,
        cc: CongestionAlgorithm::Cubic,
        segments: 4,
        mss: 1460,
        direction: Direction::Send,
    };
    let expected_bytes = workload.payload_bytes();
    // The first run pins the deterministic fingerprint (virtual
    // clock: the pipeline outcome is reproducible session to
    // session).
    let first = driver::run(&workload, false).expect("first churn session");
    assert_eq!(first.bytes_delivered, expected_bytes);
    assert!(first.mismatches.is_empty(), "{:?}", first.mismatches);
    assert_eq!(first.final_state, TcpState::Closed);
    // C.7a honest ENGINE axis: the engine ran the workload's pick.
    assert_eq!(first.cc_name, workload.cc.as_str());
    for session in 1..CHURN_SESSIONS {
        let result = driver::run(&workload, false)
            .unwrap_or_else(|err| panic!("churn session {session} failed: {err}"));
        assert_eq!(result.bytes_delivered, expected_bytes, "session {session}");
        assert!(
            result.mismatches.is_empty(),
            "session {session}: {:?}",
            result.mismatches
        );
        assert_eq!(result.final_state, TcpState::Closed, "session {session}");
        // Determinism: the clean pipeline is clock-injected, so the
        // outcome fingerprint is identical session to session.
        assert_eq!(
            (result.data_segments_out, result.events),
            (first.data_segments_out, first.events),
            "session {session}: pipeline fingerprint drifted"
        );
    }
    println!(
        "soak churn: {CHURN_SESSIONS} sessions, {expected_bytes} bytes each, fingerprint stable"
    );
}

// ===================== 2. adversarial input sweep =====================

#[test]
#[ignore = "soak gate: run manually with $env:AERIS_RIPS_SOAK=1 (see the module docs)"]
fn soak_adversarial_input_sweep() {
    let Some(()) = gate() else { return };
    let mut lcg = Lcg::new(0x0A17_C0DE_2026_1225);
    let mut engines_built = 0u64;
    let mut errors_seen = 0u64;
    for round in 0..SWEEP_ROUNDS {
        // Random-length byte strings through every parser: the
        // assertion is panic-freedom (the type system pins the Ok/Err
        // shape; the exhaustive consistency checks live in
        // mutation_corpus.rs - this sweep adds INPUT BREADTH).
        let len = (lcg.next_u32() % 80) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| lcg.next_byte()).collect();
        let _ = aeris_rips::ipv4::Ipv4Header::parse(&bytes);
        let _ = aeris_rips::ipv6::Ipv6Header::parse(&bytes);
        let _ = aeris_rips::tcp::TcpHeader::parse(&bytes);
        let _ = aeris_rips::udp::UdpHeader::parse(&bytes);
        let _ = aeris_rips::icmp4::Icmp4Header::parse(&bytes);
        let _ = aeris_rips::icmp6::Icmpv6Header::parse(&bytes);

        // Every third round also drives the engine boundary with the
        // random values: a fresh engine, one adversarial segment, the
        // frozen-after-error invariant.
        if round % 3 == 0 {
            let cfg =
                EngineConfig::try_new(1460, 65_535, 4096, Value::from_raw(0x1234_5678), true, None)
                    .expect("valid config");
            let mut engine = Engine::dial(cfg, 1_000_000);
            engines_built += 1;
            let payload: Vec<u8> = (0..(lcg.next_u32() % 64) as usize)
                .map(|_| lcg.next_byte())
                .collect();
            let seg = InSegment {
                seq: Value::from_raw(lcg.next_u32()),
                ack: Value::from_raw(lcg.next_u32()),
                flags: Flags::from_bits(lcg.next_byte()),
                window: lcg.next_u32(),
                payload: &payload,
                sack_blocks: &[],
                syn: lcg.next_byte().is_multiple_of(2).then(SynOptions::default),
            };
            engine.ingest(&seg, 2_000_000);
            engine.tick(3_000_000);
            if engine.error().is_some() {
                errors_seen += 1;
                let frozen = engine.state();
                // A second feed must not revive or move the state.
                engine.ingest(&seg, 4_000_000);
                engine.tick(5_000_000);
                assert_eq!(
                    engine.state(),
                    frozen,
                    "round {round}: state moved after error"
                );
                assert!(engine.error().is_some(), "round {round}: error cleared");
            }
            // Accessors and the outbox drain never panic.
            let _ = engine.take_outbox();
            let _ = engine.queued();
            let _ = engine.state().as_str();
        }
    }
    println!(
        "soak sweep: {SWEEP_ROUNDS} rounds through 6 parsers, {engines_built} engines driven, {errors_seen} errors (all frozen)"
    );
}

// ===================== 3. fragment flood session =====================

#[test]
#[ignore = "soak gate: run manually with $env:AERIS_RIPS_SOAK=1 (see the module docs)"]
fn soak_fragment_flood_session() {
    let Some(()) = gate() else { return };
    let mut table = Fragmentation::with_defaults();
    let mut now_ms = 1_000u64;
    let size = 1024usize;
    let span = FragmentSpan {
        first: 0,
        last: (size - 1) as u16,
    };
    let data = vec![0xa5u8; size];
    // A sustained flood across rotating keys (never completing: More
    // stays set) under the default ceilings.
    for round in 0..FLOOD_ROUNDS {
        let id = (round % 256) as u32;
        let key = FragmentKey::V4 {
            src: [192, 0, 2, 1],
            dst: [192, 0, 2, 2],
            id,
            proto: 6,
        };
        let outcome = table
            .process(now_ms, key, span, true, 6, &data)
            .expect("well-formed fragment processes");
        let _ = outcome;
        now_ms += 1;
        // The ceiling holds at every round boundary (eviction runs
        // inside process()).
        assert!(
            table.mem_size() <= table.config().high_mem_limit,
            "ceiling exceeded at round {round}: {}",
            table.mem_size()
        );
    }
    // Convergence: past both timeouts the table empties.
    let evicted = table.evict_expired(now_ms + 120_000);
    assert!(evicted > 0, "incomplete reassemblers must expire");
    assert_eq!(table.len(), 0);
    assert_eq!(table.mem_size(), 0);
    // And the table still serves: a valid datagram completes after
    // the flood.
    let key = FragmentKey::V4 {
        src: [10, 0, 2, 20],
        dst: [10, 0, 2, 10],
        id: 1,
        proto: 17,
    };
    let full = FragmentSpan {
        first: 0,
        last: 511,
    };
    let full_data = vec![0x44u8; 512];
    use aeris_rips::fragment::ProcessOutcome;
    assert_eq!(
        table.process(now_ms, key, full, false, 17, &full_data),
        Ok(ProcessOutcome::Complete {
            proto: 17,
            data: full_data
        }),
    );
    println!(
        "soak flood: {FLOOD_ROUNDS} fragments, ceiling held, converged to empty, post-flood completion ok"
    );
}
