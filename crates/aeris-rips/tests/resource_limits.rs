//! The C.6d resource-limit stress (TUN-01, P3-C slice C.6, STABILITY).
//!
//! Contract (journal `plan_p3c.md`, C.6d CONTRACT, D2): the
//! reassembly table must hold its memory ceiling under a hostile
//! fragment flood (overlaps/duplicates/out-of-order/max-size), the
//! timeout eviction must converge to an empty table, and the engine
//! send path must survive window-exhaustion dynamics with consistent
//! queue accounting. "Ни один невалидный/враждебный пакет не роняет
//! процесс" under SUSTAINED load, not just single packets (the
//! mutation corpus covers the single-packet surface).
//!
//! Buffer clamping (1..20 KiB) is already pinned by the `rcv.rs` unit
//! tests and is NOT duplicated here (contract boundary).

use aeris_rips::engine::{Engine, EngineConfig};
use aeris_rips::fragment::{
    FragmentKey, FragmentSpan, Fragmentation, FragmentationConfig, ProcessOutcome,
};
use aeris_rips::seqnum::Value;
use aeris_rips::state::TcpState;
use aeris_rips::tcp::Flags;

// ===================== fragment flood =====================

fn v4_key(id: u32) -> FragmentKey {
    FragmentKey::V4 {
        src: [192, 0, 2, 1],
        dst: [192, 0, 2, 2],
        id,
        proto: 6,
    }
}

/// A fragment of `size` bytes (block-sized, never completing: the
/// More flag stays set), payload filled deterministically.
fn flood_fragment(size: usize) -> (FragmentSpan, Vec<u8>) {
    let span = FragmentSpan {
        first: 0,
        last: (size - 1) as u16,
    };
    (span, vec![0xa5u8; size])
}

#[test]
fn fragment_flood_holds_the_memory_ceiling() {
    // A tight ceiling so the eviction path is exercised early; the
    // fragment stream never completes a datagram (More set), which is
    // the hostile pattern: memory-holding without delivery.
    let cfg = FragmentationConfig {
        high_mem_limit: 64 * 1024,
        low_mem_limit: 32 * 1024,
        timeout_v4_ms: 30_000,
        timeout_v6_ms: 60_000,
    };
    let mut table = Fragmentation::new(cfg);
    let (span, data) = flood_fragment(8192);
    let mut now_ms = 1_000u64;
    let mut fed = 0usize;
    for id in 0..64u32 {
        let outcome = table.process(now_ms, v4_key(id), span, true, 6, &data);
        assert!(
            outcome.is_ok(),
            "well-formed fragment must process: {outcome:?}"
        );
        fed += 1;
        // THE ceiling invariant: memory never exceeds the high limit
        // after any feed (eviction runs inside process()).
        assert!(
            table.mem_size() <= table.config().high_mem_limit,
            "memory ceiling exceeded after feed {fed}: {}",
            table.mem_size()
        );
        now_ms += 1;
    }
    assert!(fed > 0);
    // Eviction actually happened (64 x 8 KiB = 512 KiB pushed through
    // a 64 KiB ceiling): the table stayed functional, not exhausted.
    // (The exact oscillation phase of the ceiling is an eviction
    // policy detail - pin the EFFECT: fewer live reassemblers than
    // feeds, memory still within the ceiling.)
    assert!(
        table.len() < fed,
        "eviction must drop reassemblers: len {} vs fed {fed}",
        table.len()
    );
    assert!(table.mem_size() > 0, "the table must stay functional");
    // Timeout convergence: past both timeouts the table empties.
    let evicted = table.evict_expired(now_ms + 120_000);
    assert!(evicted > 0, "incomplete reassemblers must expire");
    assert_eq!(table.len(), 0, "table must converge to empty");
    assert_eq!(table.mem_size(), 0, "memory must converge to zero");
}

#[test]
fn fragment_flood_max_size_under_default_limits() {
    // Maximum legitimate fragment size (65536 bytes = MAX_PAYLOAD_V4
    // domain) under the DEFAULT 4 MiB ceiling: the flood must still
    // hold the line and converge.
    let mut table = Fragmentation::with_defaults();
    let size = 65_536usize;
    let (span, data) = flood_fragment(size);
    let mut now_ms = 1_000u64;
    for id in 0..100u32 {
        let outcome = table.process(now_ms, v4_key(id), span, true, 6, &data);
        assert!(
            outcome.is_ok(),
            "max-size fragment must process: {outcome:?}"
        );
        assert!(
            table.mem_size() <= table.config().high_mem_limit,
            "default ceiling exceeded at id {id}: {}",
            table.mem_size()
        );
        now_ms += 1;
    }
    // IPv6 keys share the table: the v6 timeout family must converge
    // too (fed after the v4 storm so both families expire together).
    let v6_key = FragmentKey::V6 {
        src: [0x20; 16],
        dst: [0x20; 16],
        id: 1,
    };
    let (span6, data6) = flood_fragment(1024);
    table
        .process(now_ms, v6_key, span6, true, 6, &data6)
        .expect("v6 fragment processes");
    let evicted = table.evict_expired(now_ms + 120_000);
    assert!(evicted > 0);
    assert_eq!(table.len(), 0);
    assert_eq!(table.mem_size(), 0);
}

#[test]
fn fragment_adversarial_sequence_stays_functional() {
    // A sustained hostile sequence: duplicates, partial overlaps,
    // final-fragment conflicts, malformed arguments, out-of-order
    // pieces - none may panic or corrupt the table; a VALID datagram
    // fed afterwards must still complete.
    let mut table = Fragmentation::with_defaults();
    let mut now_ms = 1_000u64;
    let key = v4_key(7);

    // Two block-aligned pieces of a 2048-byte datagram; the head is
    // fed first (the tail scenario below overlaps it).
    let head = FragmentSpan {
        first: 0,
        last: 1023,
    };
    let head_data = vec![0x11u8; 1024];
    assert_eq!(
        table.process(now_ms, key, head, true, 6, &head_data),
        Ok(ProcessOutcome::Incomplete),
    );
    now_ms += 1;
    // Exact duplicate: ignored, not dropped (unit-test pin, re-exercised).
    assert!(
        table
            .process(now_ms, key, head, true, 6, &head_data)
            .is_ok()
    );
    now_ms += 1;
    // Partial overlap of the tail with the filled head: whole
    // reassembler dropped (fail-closed).
    let overlap = FragmentSpan {
        first: 1016,
        last: 2039,
    };
    let overlap_data = vec![0x33u8; 1024];
    assert_eq!(
        table.process(now_ms, key, overlap, false, 6, &overlap_data),
        Ok(ProcessOutcome::Dropped(
            aeris_rips::fragment::FragmentDrop::Overlap
        )),
    );
    now_ms += 1;
    // Malformed arguments: state untouched, typed error.
    let misaligned = FragmentSpan {
        first: 3,
        last: 100,
    };
    assert!(
        table
            .process(now_ms, key, misaligned, true, 6, &[0u8; 98])
            .is_err()
    );
    let size_mismatch = FragmentSpan {
        first: 0,
        last: 100,
    };
    assert!(
        table
            .process(now_ms, key, size_mismatch, true, 6, &[0u8; 50])
            .is_err()
    );
    now_ms += 1;

    // The table still works: a fresh datagram completes.
    let key2 = v4_key(8);
    let full = FragmentSpan {
        first: 0,
        last: 511,
    };
    let full_data = vec![0x44u8; 512];
    assert_eq!(
        table.process(now_ms, key2, full, false, 17, &full_data),
        Ok(ProcessOutcome::Complete {
            proto: 17,
            data: full_data
        }),
    );
    // And the hostile leftovers expire cleanly.
    table.evict_expired(now_ms + 120_000);
    assert!(table.mem_size() <= table.config().high_mem_limit);
}

// ===================== engine window dynamics =====================

const T0_NS: u64 = 1_000_000;
const STEP_NS: u64 = 1_000_000;
const ENGINE_ISS: u32 = 0x1234_5678;
const PEER_ISS: u32 = 0x9abc_def0;

fn config() -> EngineConfig {
    EngineConfig::try_new(1460, 65_535, 4096, Value::from_raw(ENGINE_ISS), true, None)
        .expect("valid engine config")
}

fn established_engine() -> (Engine, u64) {
    let mut now = T0_NS;
    let mut eng = Engine::dial(config(), now);
    now += STEP_NS;
    eng.ingest(
        &aeris_rips::engine::InSegment {
            seq: Value::from_raw(PEER_ISS),
            ack: Value::from_raw(ENGINE_ISS + 1),
            flags: Flags::SYN.union(Flags::ACK),
            window: 65_535,
            payload: &[],
            sack_blocks: &[],
            syn: Some(aeris_rips::tcp::SynOptions::default()),
        },
        now,
    );
    eng.tick(now);
    for _ in 0..3 {
        if eng.established() {
            break;
        }
        now += STEP_NS;
        eng.ingest(
            &aeris_rips::engine::InSegment {
                seq: Value::from_raw(PEER_ISS + 1),
                ack: Value::from_raw(ENGINE_ISS + 1),
                flags: Flags::ACK,
                window: 65_535,
                payload: &[],
                sack_blocks: &[],
                syn: None,
            },
            now,
        );
        eng.tick(now);
    }
    assert!(eng.established());
    (eng, now)
}

fn peer_ack(seq: u32, ack: u32, window: u32) -> aeris_rips::engine::InSegment<'static> {
    aeris_rips::engine::InSegment {
        seq: Value::from_raw(seq),
        ack: Value::from_raw(ack),
        flags: Flags::ACK,
        window,
        payload: &[],
        sack_blocks: &[],
        syn: None,
    }
}

#[test]
fn engine_window_exhaustion_and_reopen() {
    let (mut eng, mut now) = established_engine();
    let pushed = 8192usize;
    let data: Vec<u8> = (0..pushed).map(|i| (i % 251) as u8).collect();

    // Close the peer window: an ACK advertising zero.
    now += STEP_NS;
    eng.ingest(&peer_ack(PEER_ISS + 1, ENGINE_ISS + 1, 0), now);
    eng.tick(now);

    // Write beyond any possible send: the queue accounting must stay
    // consistent (never negative, never beyond the pushed data).
    eng.write(&data, now);
    assert!(eng.queued() <= pushed as u64, "queued beyond pushed");
    for _ in 0..30 {
        now += STEP_NS;
        eng.tick(now);
        let _ = eng.take_outbox();
        // Contract-level invariants only (window-probe semantics are
        // the engine's business, not a pinned assertion here): queue
        // accounting, state, error-freedom.
        assert!(
            eng.queued() <= pushed as u64,
            "queued beyond pushed (tick loop)"
        );
        assert_eq!(eng.state(), TcpState::Established, "state moved");
        assert!(eng.error().is_none(), "error appeared under window stress");
    }

    // Reopen the window and ACK-feedback every emitted data segment:
    // the queue must drain completely within a bounded budget.
    let mut iterations = 0usize;
    while eng.queued() > 0 && iterations < 500 {
        now += STEP_NS;
        eng.ingest(&peer_ack(PEER_ISS + 1, ENGINE_ISS + 1, 65_535), now);
        eng.tick(now);
        let outbox = eng.take_outbox();
        for seg in outbox {
            if !seg.payload.is_empty() {
                // Cumulative ACK covering the segment (peer space:
                // empty ACK at rcv.nxt is acceptable).
                let cover = seg.seq.raw() + seg.payload.len() as u32;
                eng.ingest(&peer_ack(PEER_ISS + 1, cover, 65_535), now);
            }
        }
        iterations += 1;
    }
    assert_eq!(eng.queued(), 0, "queue must drain once the window reopens");
    assert_eq!(
        eng.state(),
        TcpState::Established,
        "state must stay established"
    );
    assert!(eng.error().is_none(), "no error under the reopen dynamics");
    assert!(iterations < 500, "drain budget exhausted");
}

#[test]
fn engine_extreme_windows_stay_consistent() {
    // The ingest-side window extremes (zero, ceiling, u32 max raw)
    // paired with a write storm: consistent state, no panic, queue
    // accounting intact. (The mutation corpus feeds these once; here
    // they interleave with send-side dynamics.)
    for window in [0u32, 1, 65_535, u32::MAX] {
        let (mut eng, mut now) = established_engine();
        now += STEP_NS;
        eng.ingest(&peer_ack(PEER_ISS + 1, ENGINE_ISS + 1, window), now);
        eng.write(&vec![0x5au8; 4096], now);
        for _ in 0..20 {
            now += STEP_NS;
            eng.tick(now);
            let _ = eng.take_outbox();
            assert!(
                eng.queued() <= 4096,
                "queued beyond pushed (window {window})"
            );
            assert!(eng.error().is_none(), "error under window {window}");
        }
        // Close cleanly from our side: the close path must survive
        // every window regime.
        now += STEP_NS;
        eng.close(now);
        now += 10_000 * STEP_NS;
        eng.tick(now);
        assert!(eng.error().is_some() || eng.state() != TcpState::Established);
    }
}
