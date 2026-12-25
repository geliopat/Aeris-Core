//! The event-loop driver (C.6a contract: determinism + measurement
//! window).
//!
//! # Virtual clock (D-54)
//!
//! Every timestamp the engine consumes is caller-injected virtual
//! nanoseconds: the clock advances by a fixed step ([`EVENT_STEP_NS`],
//! 1 ms per the C.6 contract) per wire event (one datagram processed
//! at either side). No OS clock enters the stack's decisions; the RTO
//! never fires on the clean channel (every segment is answered with a
//! cumulative ACK inside its own cycle). Wall time is read ONLY
//! around the measurement window - it measures the harness pipeline
//! cost (engine + wire adapter + scripted peer), which is exactly the
//! quantity the cross-stack comparison normalises.
//!
//! # Phases
//!
//! 1. **Handshake** (excluded from the numbers, per the reference
//!    methodology: "excludes the handshake"): dial -> SYN -> SYN-ACK
//!    -> established.
//! 2. **Measurement window**: the workload payload is pushed once;
//!    the loop runs until the peer has acknowledged every byte. Each
//!    iteration samples the event-processing cost (ingest + outbox
//!    drain + encode, per the contract).
//! 3. **Close** (in the scenario, outside the window): FIN -> peer
//!    FIN-ACK -> TIME-WAIT armed -> the clock jumps past TIME-WAIT ->
//!    the tick expires it -> CLOSED.
//!
//! # black_box placement
//!
//! Wire bytes and inbound segments pass through
//! [`std::hint::black_box`] at their consumption boundaries so the
//! optimiser cannot fold the pipeline away - the measured work is the
//! real work.

use std::hint::black_box;
use std::time::Instant;

use aeris_rips::engine::{Engine, EngineConfig, EngineError};
use aeris_rips::seqnum::Value;
use aeris_rips::state::{TCP_TIME_WAIT_NS, TcpState};

use crate::bench_harness::peer::Peer;
use crate::bench_harness::wire::{
    self, DatagramBuilder, LOCAL_IP, LOCAL_PORT, PEER_IP, PEER_PORT, WireError,
};
use crate::bench_harness::workload::{self, Workload};

/// The clock origin: 1 ms in (a non-zero origin keeps every derived
/// deadline away from underflow questions).
pub const T0_NS: u64 = 1_000_000;

/// The virtual-clock step per wire event (C.6 contract: +1 ms).
pub const EVENT_STEP_NS: u64 = 1_000_000;

/// The engine's fixed initial sequence number (deterministic ISS).
pub const ENGINE_ISS_RAW: u32 = 0x1234_5678;

/// The advertised receive window: the u16 field ceiling; window
/// scaling is off in C.6a (contract).
pub const RECV_WINDOW: u32 = 65_535;

/// The handshake/close iteration budget (a clean channel needs two
/// events; anything beyond is a harness/product bug).
const PHASE_BUDGET: usize = 50;

/// The virtual clock: injected nanoseconds, advanced per event.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    /// The current virtual time (ns).
    pub now_ns: u64,
}

impl Clock {
    /// A fresh clock at [`T0_NS`].
    pub fn new() -> Self {
        Self { now_ns: T0_NS }
    }

    /// Advances by `ns` (saturating; the harness never wraps).
    pub fn advance_ns(&mut self, ns: u64) {
        self.now_ns = self.now_ns.saturating_add(ns);
    }

    /// Advances by one wire event step.
    pub fn advance_event(&mut self) {
        self.advance_ns(EVENT_STEP_NS);
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

/// One harness failure (fail-closed; the run never hangs).
#[derive(Debug)]
pub enum DriverError {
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
    /// A wire datagram failed to build or parse mid-run (harness
    /// bug: the engine's own segments always fit the adapter).
    Wire(WireError),
    /// The delivery phase did not drain within the budget.
    DeliveryStuck {
        /// Iterations consumed.
        iterations: usize,
        /// Bytes the peer acknowledged.
        acked: u64,
        /// Bytes the workload pushes.
        total: u64,
    },
    /// The close phase did not reach TIME-WAIT/CLOSED within the
    /// budget.
    CloseStuck {
        /// The state observed when the budget ran out.
        state: TcpState,
    },
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HandshakeStuck { iterations } => {
                write!(f, "handshake stuck after {iterations} iterations")
            }
            Self::EngineStopped { reason } => write!(f, "engine stopped: {reason:?}"),
            Self::Wire(err) => write!(f, "wire failure: {err}"),
            Self::DeliveryStuck {
                iterations,
                acked,
                total,
            } => {
                write!(
                    f,
                    "delivery stuck after {iterations} iterations ({acked}/{total} bytes)"
                )
            }
            Self::CloseStuck { state } => {
                write!(f, "close stuck in state {:?}", state.as_str())
            }
        }
    }
}

impl std::error::Error for DriverError {}

/// The outcome of one full scenario run.
#[derive(Debug)]
pub struct RunResult {
    /// The handshake completed.
    pub established: bool,
    /// The congestion-control algorithm the engine ran (C.7a honest
    /// ENGINE-axis attribution; equals the workload's `cc`).
    pub cc_name: &'static str,
    /// Payload bytes the peer verified against the pattern.
    pub bytes_delivered: u64,
    /// Data segments emitted inside the measurement window.
    pub data_segments_out: u64,
    /// Wire datagrams processed (both sides).
    pub events: u64,
    /// The engine state after the TIME-WAIT expiry.
    pub final_state: TcpState,
    /// The engine's termination reason.
    pub engine_error: Option<EngineError>,
    /// Peer-recorded integrity/protocol violations (must be empty).
    pub mismatches: Vec<String>,
    /// The measurement-window wall time in ns (0 when not measured).
    pub wall_ns: u128,
    /// Per-iteration event-processing samples in ns (empty when not
    /// measured).
    pub latency_ns: Vec<f64>,
}

/// Runs one workload scenario end to end. `measured` arms the wall
/// clock and the latency sampling (the measurement gate owns the
/// iteration protocol; a smoke run passes `false`).
pub fn run(workload: &Workload, measured: bool) -> Result<RunResult, DriverError> {
    let iss = Value::from_raw(ENGINE_ISS_RAW);
    let payload_len = workload.payload_bytes();
    let stack_window =
        u32::try_from(payload_len).expect("the workload guardrail bounds the payload below 2^32");
    let cfg = EngineConfig::try_new(workload.mss, RECV_WINDOW, stack_window, iss, false, None)
        .expect("the workload domains satisfy the engine config")
        .with_congestion(workload.cc);

    let mut clock = Clock::new();
    let mut engine = Engine::dial(cfg, clock.now_ns);
    // The honest ENGINE-axis attribution (C.7a): the engine runs the
    // workload's selected controller; record its name so the report
    // cannot drift away from the selection.
    let cc_name = engine.cc_name();
    let mut peer = Peer::new(iss, workload.mss);
    let mut builder = DatagramBuilder::new();
    let mut events: u64 = 0;

    // ---- Phase 1: the handshake (outside the numbers) ----
    let mut phase_iters = 0;
    while !engine.established() {
        if let Some(reason) = engine.error() {
            return Err(DriverError::EngineStopped { reason });
        }
        phase_iters += 1;
        if phase_iters > PHASE_BUDGET {
            return Err(DriverError::HandshakeStuck {
                iterations: phase_iters,
            });
        }
        pump(
            &mut engine,
            &mut peer,
            &mut builder,
            &mut clock,
            &mut events,
        )?;
    }
    // The handshake's final ACK (RFC 9293 fourth step: the SYN-ACK
    // sets send_ack) rides the outbox; drain it HERE so it never
    // leaks into the measurement window. The scripted peer ignores
    // bare ACKs.
    pump(
        &mut engine,
        &mut peer,
        &mut builder,
        &mut clock,
        &mut events,
    )?;

    // ---- Phase 2: the delivery (always runs; `measured` only arms
    // the wall clock and the latency sampling, so a smoke run
    // exercises the full pipeline without timing it) ----
    let mut wall_ns: u128 = 0;
    let mut latency_ns: Vec<f64> = Vec::new();
    let mut data_segments_out: u64 = 0;
    let payload: Vec<u8> = (0..payload_len).map(workload::pattern_byte).collect();
    let wall_start = measured.then(Instant::now);
    engine.write(&payload, clock.now_ns);
    let budget = usize::try_from(workload.segments).expect("segments fit usize") * 2 + 200;
    let mut iters = 0;
    while peer.acked_bytes < payload_len {
        iters += 1;
        if iters > budget {
            return Err(DriverError::DeliveryStuck {
                iterations: iters,
                acked: peer.acked_bytes,
                total: payload_len,
            });
        }
        let iter_start = measured.then(Instant::now);
        data_segments_out += pump(
            &mut engine,
            &mut peer,
            &mut builder,
            &mut clock,
            &mut events,
        )?;
        engine.tick(clock.now_ns);
        if let Some(start) = iter_start {
            latency_ns.push(start.elapsed().as_nanos() as f64);
        }
    }
    if let Some(start) = wall_start {
        wall_ns = start.elapsed().as_nanos();
    }

    // ---- Phase 3: the close (in the scenario, outside the window) --
    engine.close(clock.now_ns);
    let mut phase_iters = 0;
    while !matches!(engine.state(), TcpState::TimeWait | TcpState::Closed) {
        phase_iters += 1;
        if phase_iters > PHASE_BUDGET {
            return Err(DriverError::CloseStuck {
                state: engine.state(),
            });
        }
        pump(
            &mut engine,
            &mut peer,
            &mut builder,
            &mut clock,
            &mut events,
        )?;
    }
    // The TIME-WAIT expiry: jump past the deadline, one tick closes.
    clock.advance_ns(TCP_TIME_WAIT_NS + EVENT_STEP_NS);
    engine.tick(clock.now_ns);

    Ok(RunResult {
        established: true,
        cc_name,
        bytes_delivered: peer.acked_bytes,
        data_segments_out,
        events,
        final_state: engine.state(),
        engine_error: engine.error(),
        mismatches: peer.mismatches,
        wall_ns,
        latency_ns,
    })
}

/// One pump cycle: drain the outbox, send every segment to the peer,
/// feed every peer response into the engine, tick the virtual clock
/// per datagram processed. Returns the number of DATA segments sent
/// in this cycle (the caller accumulates inside the measurement
/// window only).
fn pump(
    engine: &mut Engine,
    peer: &mut Peer,
    builder: &mut DatagramBuilder,
    clock: &mut Clock,
    events: &mut u64,
) -> Result<u64, DriverError> {
    let mut data_out: u64 = 0;
    let outbox = engine.take_outbox();
    for seg in outbox {
        let is_data = !seg.payload.is_empty();
        let wire = black_box(
            wire::build_segment(&seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, builder)
                .map_err(DriverError::Wire)?,
        );
        let responses = peer.ingest_wire(&wire).map_err(DriverError::Wire)?;
        clock.advance_event();
        *events += 1;
        if is_data {
            data_out += 1;
        }
        for response in responses {
            let response = black_box(response);
            let parsed =
                wire::parse_datagram(&response, PEER_IP, LOCAL_IP).map_err(DriverError::Wire)?;
            let in_seg = wire::to_in_segment(&parsed);
            engine.ingest(&black_box(in_seg), clock.now_ns);
            clock.advance_event();
            *events += 1;
        }
    }
    Ok(data_out)
}
