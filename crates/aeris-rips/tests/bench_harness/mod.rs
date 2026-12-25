//! The C.6a benchmark harness (TUN-01, P3-C slice C.6).
//!
//! # What this harness is
//!
//! Test-scripting infrastructure for the MIPS-comparison measurements
//! (owner mandate: "Rips не должен быть ни в чём хуже, чем mips и
//! остальные стеки" - parity on FUNCTIONS + SPEED + STABILITY). It
//! composes the EXISTING `aeris-rips` public primitives wire-to-wire -
//! no product code is modified and no new dependency is introduced
//! (std + `black_box` only; the criterion/divan harnesses are absent
//! from the workspace by the DEPENDENCY-POLICY).
//!
//! # The two CC axes (C.6a design finding, journal 25.12; updated
//! C.7a)
//!
//! Since C.7a the pluggable controllers of C.4b ([`aeris_rips::
//! congestion`]: Cubic/Bbr/Bbr3) ARE wired into the engine: the
//! selected algorithm owns the congestion window (the engine's
//! `EngineConfig::with_congestion` selects it, the default is Cubic).
//! The harness therefore measures two axes:
//!
//! 1. **ENGINE axis** ([`driver`]): the delivered engine pipeline end
//!    to end (wire bytes in, wire bytes out, scripted peer verifying
//!    the payload pattern) with the workload's selected controller -
//!    the run records the engine's own `cc_name` so the report
//!    cannot drift away from the selection.
//! 2. **CC axis** ([`cc_axis`]): the pure controllers driven by
//!    identical deterministic event scripts (virtual clock injection,
//!    D-54), directly comparable with the Go-side controller runs.
//!
//! # Determinism (D-54)
//!
//! Every timestamp is caller-injected virtual nanoseconds (the clock
//! advances by a fixed step per wire event); the payload pattern is
//! positional (`i % 251`), verified byte-for-byte by the scripted
//! peer. No OS clock enters the stack's decisions; wall time is read
//! only around the measurement window (the harness's own cost).
//!
//! # Layout
//!
//! - [`workload`] - the `.bench` file grammar parser (fail-closed);
//! - [`stats`] - median/p99/mean/std-dev/spread + throughput math;
//! - [`wire`] - the wire adapter (OutSegment -> bytes, bytes ->
//!   InSegment) over the crate primitives;
//! - [`peer`] - the scripted peer (handshake, pattern verification,
//!   cumulative ACKs, close echo);
//! - [`driver`] - the event-loop driver (virtual clock, measurement
//!   window, close through TIME-WAIT);
//! - [`loss`] - the C.6d loss-scenario peer and runner (deterministic
//!   drop policies, SACK duplicate ACKs, idle tick grid for the
//!   retransmit timers);
//! - [`cc_axis`] - the pure-controller axis driver.

// The harness is shared by several integration-test binaries (each
// compiles the whole module and uses a subset: the measurement binary
// drives driver/stats/cc_axis, the loss binary drives loss/wire, the
// soak binary drives driver only). Per-binary dead_code warnings for
// the unused subset are structural, not code smells - every item is
// exercised by SOME binary's tests; the allowance is scoped to this
// module and documented here (AGENTS §3: no warning suppression for
// green CI - this is not that: the items are live, just not in every
// compilation unit).
#![allow(dead_code)]

pub mod cc_axis;
pub mod driver;
pub mod loss;
pub mod peer;
pub mod stats;
pub mod wire;
pub mod workload;
