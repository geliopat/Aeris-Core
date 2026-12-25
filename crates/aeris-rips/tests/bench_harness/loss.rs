//! The C.6d loss-scenario peer and runner (TUN-01, P3-C slice C.6).
//!
//! # What this module is
//!
//! The behaviour axis of the stability slice: scripted loss scenarios
//! that drive the engine through retransmission recovery (SACK-driven
//! fast retransmit, RTO retransmission on the tick grid, SYN and FIN
//! retransmissions) while the peer verifies the payload pattern
//! byte-for-byte (D-54). This is CORRECTNESS scripting, not a
//! measurement axis: the numbers of the comparison stay on the clean
//! channel (C.6a-c); nothing here enters PARITY/STATUS as speed data.
//!
//! The clean-channel [`crate::bench_harness::peer::Peer`] stays
//! untouched (its module doc pins the loss scenarios to C.6d); the
//! loss peer is a separate script with its own semantics:
//!
//! - [`DropPolicy`]: which engine-to-peer data segments are lost
//!   (deterministic counter schedule - NO randomness); retransmissions
//!   are never dropped (a scenario must always be recoverable);
//! - peer-to-engine drops: the runner drops the first k responses
//!   (handshake loss) and/or the first k FIN-class responses (close
//!   loss) before feeding them to the engine;
//! - out-of-order arrivals answer with duplicate ACKs carrying SACK
//!   blocks (the wire adapter parses them since C.6d); the peer keeps
//!   a small hole board (sorted, overlap-merged) and bridges holes
//!   when the contiguous edge advances;
//! - the virtual clock gains an IDLE step (100 ms - the Xray-parity
//!   tick grid) whenever a pump cycle processes no datagram, so RTO
//!   and retransmit timers actually fire inside the scenario.
//!
//! Fail-closed: every budget is bounded (a stuck scenario FAILS, it
//! never hangs); protocol surprises are recorded in `mismatches` and
//! the run continues so one pass surfaces every violation.

use aeris_rips::engine::{Engine, EngineConfig, EngineError, OutSegment};
use aeris_rips::seqnum::{Size, Value};
use aeris_rips::state::{TCP_TIME_WAIT_NS, TcpState};
use aeris_rips::tcp::{Flags, SackBlock, SynOptions};

use crate::bench_harness::driver::{Clock, EVENT_STEP_NS};
use crate::bench_harness::peer::{PEER_ISS_RAW, PEER_WINDOW, PeerState};
use crate::bench_harness::wire::{
    self, DatagramBuilder, LOCAL_IP, LOCAL_PORT, PEER_IP, PEER_PORT, WireError,
};
use crate::bench_harness::workload::pattern_byte;

/// The idle clock step when a pump cycle carries no datagram: 100 ms
/// (the Xray-parity tick grid the retransmit timers run on).
pub const IDLE_STEP_NS: u64 = 100_000_000;

/// The engine-side budget for the handshake phase (iterations).
pub const HANDSHAKE_BUDGET: usize = 200;

/// The maximum number of SACK blocks the peer reports per answer
/// (RFC 2018 section 3 ceiling; scenarios stay below it).
const MAX_SACK_BLOCKS: usize = 4;

// ===================== drop policy =====================

/// Which engine-to-peer data segments are lost (deterministic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropPolicy {
    /// Clean channel: nothing is dropped.
    None,
    /// Drop every `every`-th FIRST-arrival data segment, up to
    /// `count` drops in total. Retransmissions (arrivals below the
    /// contiguous edge) are never dropped - a scenario must always be
    /// recoverable.
    DataNth {
        /// Drop cadence (1 = every first arrival until `count`).
        every: usize,
        /// Drop ceiling for the whole scenario.
        count: usize,
    },
}

// ===================== the loss peer =====================

/// The scripted peer for one loss scenario.
#[derive(Debug)]
pub struct LossPeer {
    /// The lifecycle position (shared enum with the clean peer).
    pub state: PeerState,
    /// The peer's initial sequence number.
    pub peer_iss: Value,
    /// The expected next sequence from the engine (contiguous edge).
    pub rcv_nxt: Value,
    /// The engine's first data byte (ISS + 1).
    pub engine_base: Value,
    /// Contiguously verified payload bytes (bridged holes included).
    pub acked_bytes: u64,
    /// Data segments integrated (first arrivals and edge retransmits).
    pub verified_segments: u64,
    /// Retransmissions observed BELOW the contiguous edge.
    pub duplicate_segments: u64,
    /// SYNs received (handshake retransmissions are observable).
    pub syn_count: u64,
    /// FINs received (close retransmissions are observable).
    pub fin_count: u64,
    /// Data segments dropped by the policy (engine-to-peer side).
    pub dropped_data: usize,
    /// Recorded integrity/protocol violations (must stay empty).
    pub mismatches: Vec<String>,
    local_mss: u32,
    builder: DatagramBuilder,
    /// Out-of-order byte ranges received (raw seq space, start
    /// inclusive, end exclusive), sorted, overlap-merged.
    holes: Vec<(u32, u32)>,
    policy: DropPolicy,
    /// First-arrival data segments seen so far (drop cadence input).
    first_arrivals: usize,
    /// The sequence of the previous FIN (retransmission detection).
    last_fin_seq: Option<Value>,
}

impl LossPeer {
    /// A fresh loss peer facing the engine's `engine_iss`, advertising
    /// `local_mss` and applying `policy` to first-arrival data.
    pub fn new(engine_iss: Value, local_mss: u32, policy: DropPolicy) -> Self {
        Self {
            state: PeerState::Initial,
            peer_iss: Value::from_raw(PEER_ISS_RAW),
            rcv_nxt: Value::from_raw(0),
            engine_base: engine_iss.add(Size::from_raw(1)),
            acked_bytes: 0,
            verified_segments: 0,
            duplicate_segments: 0,
            syn_count: 0,
            fin_count: 0,
            dropped_data: 0,
            mismatches: Vec::new(),
            local_mss,
            builder: DatagramBuilder::new(),
            holes: Vec::new(),
            policy,
            first_arrivals: 0,
            last_fin_seq: None,
        }
    }

    /// Ingests one engine-originated datagram; returns the datagrams
    /// owed back (empty when lost by the policy or when no answer is
    /// owed).
    pub fn ingest_wire(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
        let parsed = wire::parse_datagram(bytes, LOCAL_IP, PEER_IP)?;
        let is_syn = parsed.flags.contains(Flags::SYN);
        let is_fin = parsed.flags.contains(Flags::FIN);
        let is_rst = parsed.flags.contains(Flags::RST);

        if is_rst {
            self.mismatches
                .push(format!("unexpected RST in state {:?}", self.state));
            return Ok(Vec::new());
        }
        if is_syn {
            return self.on_syn(&parsed);
        }
        if is_fin {
            return self.on_fin(&parsed);
        }
        if parsed.payload.is_empty() {
            // A bare ACK: nothing owed.
            return Ok(Vec::new());
        }
        self.on_data(&parsed)
    }

    fn on_syn(&mut self, parsed: &wire::Parsed<'_>) -> Result<Vec<Vec<u8>>, WireError> {
        self.syn_count += 1;
        // Integrity: the SYN must carry the engine's ISS.
        let expected_iss = self.engine_base.add(Size::from_raw(u32::MAX));
        match self.state {
            PeerState::Initial => {
                if parsed.seq != expected_iss {
                    self.mismatches.push(format!(
                        "SYN seq {} expected {}",
                        parsed.seq.raw(),
                        expected_iss.raw()
                    ));
                }
                self.rcv_nxt = self.engine_base;
                self.state = PeerState::SynReceived;
            }
            PeerState::SynReceived => {
                // A SYN retransmission (the loss scenario dropped the
                // SYN-ACK): re-answer, do NOT record a mismatch (the
                // clean peer's strictness belongs to the clean
                // channel; here the retransmission is the expected
                // recovery behaviour).
                if parsed.seq != expected_iss {
                    self.mismatches.push(format!(
                        "SYN retransmit seq {} expected {}",
                        parsed.seq.raw(),
                        expected_iss.raw()
                    ));
                }
            }
            other => {
                self.mismatches
                    .push(format!("SYN in state {other:?}, expected INITIAL"));
                return Ok(Vec::new());
            }
        }
        let response = OutSegment {
            seq: self.peer_iss,
            ack: self.engine_base,
            flags: Flags::SYN.union(Flags::ACK),
            window: PEER_WINDOW,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: Some(SynOptions {
                mss: self.local_mss,
                ..SynOptions::default()
            }),
        };
        Ok(vec![self.emit(&response)?])
    }

    fn on_data(&mut self, parsed: &wire::Parsed<'_>) -> Result<Vec<Vec<u8>>, WireError> {
        if !matches!(self.state, PeerState::SynReceived | PeerState::Established) {
            self.mismatches.push(format!(
                "data in state {:?}, expected SYN-RECEIVED/ESTABLISHED",
                self.state
            ));
            return Ok(Vec::new());
        }
        // ONE space throughout: the raw sequence domain (the Value
        // comparisons keep the wrap-around semantics of the engine;
        // the pattern offset below converts to the base-relative
        // offset separately).
        let seq_raw = parsed.seq.raw();
        let rcv_raw = self.rcv_nxt.raw();
        if parsed.seq.greater_than_or_equal(self.rcv_nxt) {
            // First arrival (in-order or out-of-order): the drop
            // cadence applies.
            self.first_arrivals += 1;
            if let DropPolicy::DataNth { every, count } = self.policy {
                // every.max(1): a zero cadence would be a division
                // by zero; the policy domain requires every >= 1.
                if self.first_arrivals.is_multiple_of(every.max(1)) && self.dropped_data < count {
                    self.dropped_data += 1;
                    return Ok(Vec::new()); // LOST: no answer at all
                }
            }
        } else {
            // A retransmission below the edge: never dropped.
            self.duplicate_segments += 1;
        }

        // Integrity: the positional pattern by offset from the engine
        // base (D-54 byte-for-byte), on EVERY arrival (the
        // retransmitted bytes must be intact too).
        let len = parsed.payload.len();
        let end_raw = seq_raw.wrapping_add(len as u32);
        let offset = self.engine_base.size(parsed.seq).raw();
        for (i, byte) in parsed.payload.iter().enumerate() {
            let expected = pattern_byte(offset as u64 + i as u64);
            if *byte != expected {
                self.mismatches.push(format!(
                    "payload mismatch at offset {}: expected {}, got {}",
                    offset as u64 + i as u64,
                    expected,
                    byte
                ));
                break; // one record per segment suffices
            }
        }

        if end_raw <= rcv_raw {
            // Fully covered retransmission: nothing new to integrate.
            self.verified_segments += 1;
            return self.answer();
        }
        self.state = PeerState::Established;
        if seq_raw <= rcv_raw {
            // The segment covers (or starts at) the contiguous edge:
            // integrate and bridge holes the new edge reaches.
            self.acked_bytes += (end_raw - rcv_raw) as u64;
            self.rcv_nxt = Value::from_raw(end_raw);
            self.verified_segments += 1;
            self.bridge_holes();
        } else {
            // Purely out-of-order: record the hole, answer with a
            // duplicate ACK carrying the SACK board.
            self.record_hole(seq_raw, end_raw);
            self.verified_segments += 1;
        }
        self.answer()
    }

    fn on_fin(&mut self, parsed: &wire::Parsed<'_>) -> Result<Vec<Vec<u8>>, WireError> {
        self.fin_count += 1;
        // A FIN at the same sequence as the previous one is a
        // retransmission (the loss scenario dropped the FIN-ACK):
        // re-answer WITHOUT a mismatch. A FIN at a different sequence
        // after the close exchange is a protocol surprise.
        let is_retransmit = self.last_fin_seq == Some(parsed.seq);
        if self.state == PeerState::Closed && !is_retransmit {
            self.mismatches
                .push("FIN after the close exchange".to_string());
            return Ok(Vec::new());
        }
        // The FIN consumes one sequence byte; the peer closes with a
        // combined FIN-ACK from its own sequence space (PEER_ISS+1:
        // the SYN consumed PEER_ISS).
        let ack = parsed.seq.add(Size::from_raw(1));
        self.state = PeerState::Closed;
        self.last_fin_seq = Some(parsed.seq);
        let response = OutSegment {
            seq: self.peer_iss.add(Size::from_raw(1)),
            ack,
            flags: Flags::FIN.union(Flags::ACK),
            window: PEER_WINDOW,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        Ok(vec![self.emit(&response)?])
    }

    /// The cumulative ACK at the contiguous edge + the SACK board for
    /// the remaining holes (duplicate-ACK semantics when holes remain;
    /// the clean cumulative ACK when they do not).
    fn answer(&mut self) -> Result<Vec<Vec<u8>>, WireError> {
        let blocks: Vec<SackBlock> = self
            .holes
            .iter()
            .take(MAX_SACK_BLOCKS)
            .map(|&(s, e)| SackBlock {
                start: Value::from_raw(s),
                end: Value::from_raw(e),
            })
            .collect();
        let response = OutSegment {
            seq: self.peer_iss.add(Size::from_raw(1)),
            ack: self.rcv_nxt,
            flags: Flags::ACK,
            window: PEER_WINDOW,
            payload: Vec::new(),
            sack_blocks: blocks,
            syn: None,
        };
        Ok(vec![self.emit(&response)?])
    }

    /// Records an out-of-order range, merging it with overlapping
    /// holes (the board stays sorted).
    fn record_hole(&mut self, start: u32, end: u32) {
        let mut s = start;
        let mut e = end;
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(self.holes.len() + 1);
        for &(hs, he) in &self.holes {
            if he < s || hs > e {
                merged.push((hs, he));
            } else {
                s = s.min(hs);
                e = e.max(he);
            }
        }
        merged.push((s, e));
        merged.sort();
        self.holes = merged;
    }

    /// Bridges holes the contiguous edge reached and drops holes fully
    /// covered by the advance.
    fn bridge_holes(&mut self) {
        loop {
            let rcv = self.rcv_nxt.raw();
            let pos = self.holes.iter().position(|&(s, _)| s == rcv);
            let Some(pos) = pos else { break };
            let (_, e) = self.holes.remove(pos);
            self.acked_bytes += (e - rcv) as u64;
            self.rcv_nxt = Value::from_raw(e);
        }
        let rcv = self.rcv_nxt.raw();
        self.holes.retain(|&(_, e)| e > rcv);
    }

    fn emit(&mut self, seg: &OutSegment) -> Result<Vec<u8>, WireError> {
        wire::build_segment(
            seg,
            PEER_IP,
            LOCAL_IP,
            PEER_PORT,
            LOCAL_PORT,
            &mut self.builder,
        )
    }
}

// ===================== the scenario runner =====================

/// One loss-scenario failure (fail-closed; the run never hangs).
#[derive(Debug)]
pub enum ScenarioError {
    /// The handshake did not complete within the budget.
    HandshakeStuck {
        /// Iterations consumed.
        iterations: usize,
    },
    /// The engine stopped before the close phase with a non-clean
    /// error.
    EngineStopped {
        /// The engine's termination reason.
        reason: EngineError,
    },
    /// A wire datagram failed to build or parse mid-run.
    Wire(WireError),
    /// The delivery phase did not drain within the budget.
    DeliveryStuck {
        /// Iterations consumed.
        iterations: usize,
        /// Bytes the peer acknowledged.
        acked: u64,
        /// Bytes the scenario pushes.
        total: u64,
    },
    /// The close phase did not reach TIME-WAIT/CLOSED within budget.
    CloseStuck {
        /// The state observed when the budget ran out.
        state: TcpState,
    },
}

impl std::fmt::Display for ScenarioError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HandshakeStuck { iterations } => {
                write!(f, "handshake stuck after {iterations} iterations")
            }
            Self::EngineStopped { reason } => {
                write!(f, "engine stopped: {reason:?}")
            }
            Self::Wire(err) => write!(f, "wire failure: {err}"),
            Self::DeliveryStuck {
                iterations,
                acked,
                total,
            } => write!(
                f,
                "delivery stuck after {iterations} iterations ({acked}/{total} bytes)"
            ),
            Self::CloseStuck { state } => {
                write!(f, "close stuck in state {:?}", state.as_str())
            }
        }
    }
}

impl std::error::Error for ScenarioError {}

/// The configuration of one loss scenario.
#[derive(Debug, Clone)]
pub struct ScenarioConfig {
    /// The workload MSS (the peer advertises it in the SYN-ACK).
    pub mss: u32,
    /// The payload bytes pushed after the handshake.
    pub payload_len: u64,
    /// The engine-to-peer drop policy.
    pub drop_policy: DropPolicy,
    /// Drop the first k non-FIN peer-to-engine responses (handshake
    /// loss when k covers the SYN-ACK).
    pub drop_peer_first: usize,
    /// Drop the first k FIN-class peer-to-engine responses (close
    /// loss).
    pub drop_fin_responses: usize,
}

/// The outcome of one loss-scenario run.
#[derive(Debug)]
pub struct ScenarioResult {
    /// The handshake completed.
    pub established: bool,
    /// Payload bytes the peer verified against the pattern.
    pub bytes_delivered: u64,
    /// Data segments the peer integrated.
    pub verified_segments: u64,
    /// Retransmissions observed below the contiguous edge.
    pub duplicate_segments: u64,
    /// SYNs the peer received (>= 2 proves SYN retransmission).
    pub syn_count: u64,
    /// FINs the peer received (>= 2 proves FIN retransmission).
    pub fin_count: u64,
    /// Data segments the engine emitted (exceeding the initial flight
    /// proves retransmissions).
    pub data_segments_out: u64,
    /// Data segments lost on the engine-to-peer side.
    pub dropped_data: usize,
    /// Responses lost on the peer-to-engine side.
    pub dropped_peer_to_engine: usize,
    /// Scenario iterations consumed.
    pub iterations: usize,
    /// The engine state after the TIME-WAIT expiry.
    pub final_state: TcpState,
    /// The engine's termination reason.
    pub engine_error: Option<EngineError>,
    /// Peer-recorded integrity/protocol violations (must be empty).
    pub mismatches: Vec<String>,
}

/// Peer-to-engine drop counters (two independent budgets).
#[derive(Debug, Default)]
struct DropCounters {
    non_fin: usize,
    fin: usize,
    dropped_total: usize,
}

/// Runs one loss scenario end to end: handshake, delivery under the
/// drop policies, close. Every phase is budget-bounded (a stuck
/// scenario fails, never hangs); the clock gains the 100 ms idle step
/// whenever a pump cycle carries no datagram, so the retransmit
/// timers fire.
pub fn run(cfg: &ScenarioConfig) -> Result<ScenarioResult, ScenarioError> {
    let iss = Value::from_raw(crate::bench_harness::driver::ENGINE_ISS_RAW);
    let payload_len = cfg.payload_len;
    let stack_window = u32::try_from(payload_len).expect("the scenario payload stays below 2^32");
    // sack=true: the fast-retransmit path needs the scoreboard.
    let engine_cfg = EngineConfig::try_new(cfg.mss, PEER_WINDOW, stack_window, iss, true, None)
        .expect("the scenario domains satisfy the engine config");

    let mut clock = Clock::new();
    let mut engine = Engine::dial(engine_cfg, clock.now_ns);
    let mut peer = LossPeer::new(iss, cfg.mss, cfg.drop_policy);
    let mut builder = DatagramBuilder::new();
    let mut counters = DropCounters::default();
    let mut data_segments_out: u64 = 0;
    let mut iterations: usize = 0;

    // ---- Phase 1: the handshake (SYN loss is possible) ----
    while !engine.established() {
        if let Some(reason) = engine.error() {
            return Err(ScenarioError::EngineStopped { reason });
        }
        iterations += 1;
        if iterations > HANDSHAKE_BUDGET {
            return Err(ScenarioError::HandshakeStuck { iterations });
        }
        let events = pump(
            &mut engine,
            &mut peer,
            &mut builder,
            &mut clock,
            cfg,
            &mut counters,
            &mut data_segments_out,
        )?;
        engine.tick(clock.now_ns);
        if events == 0 {
            clock.advance_ns(IDLE_STEP_NS);
        }
    }
    // Drain the handshake's final ACK (mirrors the clean driver: it
    // must not leak into the delivery phase).
    pump(
        &mut engine,
        &mut peer,
        &mut builder,
        &mut clock,
        cfg,
        &mut counters,
        &mut data_segments_out,
    )?;

    // ---- Phase 2: the delivery (under the drop policies) ----
    let payload: Vec<u8> = (0..payload_len).map(pattern_byte).collect();
    engine.write(&payload, clock.now_ns);
    let flight = payload_len.div_ceil(cfg.mss.max(1) as u64);
    // Generous budget: RTO waits consume idle iterations (100 ms each).
    let delivery_budget = (flight as usize + 8) * 100 + 5_000;
    let mut iters = 0usize;
    while peer.acked_bytes < payload_len {
        iters += 1;
        iterations += 1;
        if iters > delivery_budget {
            return Err(ScenarioError::DeliveryStuck {
                iterations: iters,
                acked: peer.acked_bytes,
                total: payload_len,
            });
        }
        let events = pump(
            &mut engine,
            &mut peer,
            &mut builder,
            &mut clock,
            cfg,
            &mut counters,
            &mut data_segments_out,
        )?;
        engine.tick(clock.now_ns);
        if events == 0 {
            clock.advance_ns(IDLE_STEP_NS);
        }
    }

    // ---- Phase 3: the close (FIN loss is possible) ----
    engine.close(clock.now_ns);
    let mut close_iters = 0usize;
    while !matches!(engine.state(), TcpState::TimeWait | TcpState::Closed) {
        close_iters += 1;
        iterations += 1;
        if close_iters > HANDSHAKE_BUDGET {
            return Err(ScenarioError::CloseStuck {
                state: engine.state(),
            });
        }
        let events = pump(
            &mut engine,
            &mut peer,
            &mut builder,
            &mut clock,
            cfg,
            &mut counters,
            &mut data_segments_out,
        )?;
        engine.tick(clock.now_ns);
        if events == 0 {
            clock.advance_ns(IDLE_STEP_NS);
        }
    }
    // The TIME-WAIT expiry: jump past the deadline, one tick closes.
    clock.advance_ns(TCP_TIME_WAIT_NS + EVENT_STEP_NS);
    engine.tick(clock.now_ns);

    Ok(ScenarioResult {
        established: true,
        bytes_delivered: peer.acked_bytes,
        verified_segments: peer.verified_segments,
        duplicate_segments: peer.duplicate_segments,
        syn_count: peer.syn_count,
        fin_count: peer.fin_count,
        data_segments_out,
        dropped_data: peer.dropped_data,
        dropped_peer_to_engine: counters.dropped_total,
        iterations,
        final_state: engine.state(),
        engine_error: engine.error(),
        mismatches: peer.mismatches,
    })
}

/// One pump cycle under the loss policies: drain the outbox, send
/// every segment to the peer (the peer applies its own drop policy),
/// feed every peer response into the engine subject to the
/// peer-to-engine drop budgets. Returns the number of wire datagrams
/// processed in this cycle (0 => the caller advances the idle clock).
fn pump(
    engine: &mut Engine,
    peer: &mut LossPeer,
    builder: &mut DatagramBuilder,
    clock: &mut Clock,
    cfg: &ScenarioConfig,
    counters: &mut DropCounters,
    data_segments_out: &mut u64,
) -> Result<usize, ScenarioError> {
    let mut events = 0usize;
    let outbox = engine.take_outbox();
    for seg in outbox {
        if !seg.payload.is_empty() {
            *data_segments_out += 1;
        }
        let wire = wire::build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, builder)
            .map_err(ScenarioError::Wire)?;
        let responses = peer.ingest_wire(&wire).map_err(ScenarioError::Wire)?;
        clock.advance_ns(EVENT_STEP_NS);
        events += 1;
        for response in responses {
            let parsed =
                wire::parse_datagram(&response, PEER_IP, LOCAL_IP).map_err(ScenarioError::Wire)?;
            let is_fin = parsed.flags.contains(Flags::FIN);
            let drop = if is_fin {
                counters.fin < cfg.drop_fin_responses
            } else {
                counters.non_fin < cfg.drop_peer_first
            };
            if drop {
                if is_fin {
                    counters.fin += 1;
                } else {
                    counters.non_fin += 1;
                }
                counters.dropped_total += 1;
                // The datagram happened on the wire (it was lost):
                // the cycle still counts as active.
                clock.advance_ns(EVENT_STEP_NS);
                events += 1;
                continue;
            }
            let in_seg = wire::to_in_segment(&parsed);
            engine.ingest(&in_seg, clock.now_ns);
            clock.advance_ns(EVENT_STEP_NS);
            events += 1;
        }
    }
    Ok(events)
}
