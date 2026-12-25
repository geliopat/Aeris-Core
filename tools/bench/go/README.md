# aerisbench — C.6b Go benchmark harness

The Go side of the C.6 measurement program: it drives a Go network
stack through the committed workload files with the SAME protocol,
the SAME report format, and the SAME statistics as the Rust harness
(`crates/aeris-rips/tests/bench_harness/`, C.6a). The axis of this
slice is **RIPS vs MIPS**: RIPS is measured natively by the Rust
harness; MIPS (github.com/metacubex/mipstack) is measured here.

## Running

From this directory (`tools/bench/go`):

```
go test ./...          # the unit suite (grammar/stats/peer/codec mirrors)
go run . -mode=smoke   # full pipeline, unmeasured (integrity assertions)
```

Measurement is DOUBLE-GATED (the Rust mirror: `#[ignore]` + env):

```
$env:AERIS_GO_BENCH = "1"; go run . -mode=measure
```

`-stack=gvisor` is an explicit refusal: the gvisor line (proxy pin
`e2cbcd6`) and the system-stack line land in C.6c.

## Protocol (pinned BEFORE the runs, D-54)

Per workload file (`../workloads/*.bench`, shared with the Rust
harness):

1. iterations run until the cumulative wall time reaches the 1 s
   time-box (minimum 3, maximum 500);
2. the first `max(1, n/10)` iterations are warmup and leave BOTH the
   wall population and the pooled event-latency samples;
3. reduction: median wall, pooled p50/p99 (nearest-rank) event
   latency, Mpps and MiB/s from the median wall, spread
   `(max - min) / median` over the iteration walls;
4. the numbers enter PARITY/STATUS only after THREE repeated runs
   per command (the operator repeats; the cross-run spread is
   recorded in the journal).

Report line (the shared Rust/Go format):

```
name | protocol | cc | direction | segments | mss | iters | wall_ms | p50_us/event | p99_us/event | Mpps | MiB/s | spread
```

## Method

The harness peer is SCRIPTED, not a second stack copy: the stack
under test is driven natively through its public device API
(`Stack.Read` / `Stack.Write`) with wire packets the harness encodes
and decodes itself. The peer mirrors the Rust peer semantically
(peer.go): SYN-ACK answering with the workload MSS, positional
pattern verification per data segment (offset from the learned stack
base), one cumulative ACK per segment, combined FIN-ACK close. Every
protocol surprise is recorded and asserted absent at the end
(fail-closed, D-39/D-42).

Completion of the delivery window is
`TCPConnInfo.BytesAcknowledged == payload` with a bounded guard
(ackGuard): the stack processes inbound packets on its own
goroutines, so the observation never assumes inline processing.
Phase watchdogs close the stack on budget overrun (`Stack.Read`
blocks without a deadline; `Close` unblocks it with `os.ErrClosed`),
the fail-closed mirror of the Rust iteration budgets.

## Documented divergences from the Rust harness

1. **Clock model.** The Rust engine consumes injected virtual
   nanoseconds; mipstack runs real goroutines/timers. On the clean
   channel no timer decides, and the completion observation is
   bounded, so no clock granularity leaks into the numbers - but the
   wall time measures each stack under its NATIVE execution model
   (this matches the upstream mipstack benchmark methodology: wall
   time per operation, no per-event sampling).
2. **p50/p99 event columns.** In the synchronous Rust engine a cycle
   sample IS stack processing time. In mipstack the stack's internal
   goroutines produce packets concurrently; the harness cycle drains
   the device queue, so a p50 sample reflects backlog drain and a p99
   sample a blocking wait for production. The comparable cross-stack
   metrics are the wall-derived ones (Mpps, MiB/s, spread); the
   latency columns stay in the shared format for interface parity
   and are interpreted per stack.
3. **Terminal state.** The Rust harness jumps the virtual clock past
   TIME-WAIT and records CLOSED; the Go side records the observed
   terminal state (TIME-WAIT, or CLOSED when the stack purges it).
4. **Sequence base.** The Rust engine dials with a FIXED iss the peer
   verifies; the stack under test generates a random iss, so the peer
   LEARNS the base from the SYN. Everything else is identical.

## Provenance (DEPENDENCY-POLICY: locked pins only)

- `github.com/metacubex/mipstack v0.0.0-20261019124225-9a80a07eaeb9`
  (go.mod, go.sum; resolved through the corporate proxy);
- workload files: `tools/bench/workloads/*.bench` (shared, committed
  with C.6a, commit `bbc9938`);
- mirrors: `crates/aeris-rips/tests/bench_harness/{workload,stats,
  peer}.rs` (C.6a, same commit).

The harness is TEST SCRIPTING, not product code: it lives under
`tools/`, never enters the dependency graph of the crates, and the
stack pins above are benchmark-only dependencies of this module.