# aerisbench — C.6 Go benchmark harness

The Go side of the C.6 measurement program: it drives Go network
stacks through the committed workload files with the SAME protocol,
the SAME report format, and the SAME statistics as the Rust harness
(`crates/aeris-rips/tests/bench_harness/`, C.6a). Three lines share
the protocol:

- **mipstack** (C.6b): the MIPS stack
  (`github.com/metacubex/mipstack`) - the primary RIPS-vs-MIPS axis
  of the owner mandate;
- **gvisor** (C.6c): the second userspace line
  (`github.com/metacubex/gvisor`, proxy pin `e2cbcd6`). The fork's
  congestion-control set is {reno, cubic}, so the owner-set bbr/bbr3
  workloads are an explicit refusal/skip - the CC axis lives on the
  RIPS/mipstack lines, never a silent substitution;
- **system** (C.6c): the OS kernel TCP stack over loopback (Q6
  methodology) - a reference context outside the packet axis.

RIPS itself is measured natively by the Rust harness (C.6a).

## Running

From this directory (`tools/bench/go`):

```
go test ./...          # the unit suite (grammar/stats/peer/codec mirrors)
go run . -mode=smoke   # full pipeline, unmeasured (integrity assertions)
```

Measurement is DOUBLE-GATED (the Rust mirror: `#[ignore]` + env):

```
$env:AERIS_GO_BENCH = "1"; go run . -mode=measure [-stack=mipstack|gvisor|system]
```

`-stack` selects the line (default `mipstack`). The gvisor line runs
the cubic workload only; the bbr/bbr3 workloads are skipped with a
protocol note (the fork has no BBR). The system line runs all three
workloads (its `cc` column is the workload label - the kernel CC is
the OS's, so the rows are statistically identical).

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

### Packet lines (mipstack, gvisor)

The harness peer is SCRIPTED, not a second stack copy: the stack
under test is driven natively through its public device API with wire
packets the harness encodes and decodes itself. The peer (peer.go,
shared by both packet lines - the state machine is stack-agnostic)
mirrors the Rust peer semantically: SYN-ACK answering with the
workload MSS, positional pattern verification per data segment
(offset from the learned stack base), one cumulative ACK per segment,
combined FIN-ACK close. Every protocol surprise is recorded and
asserted absent at the end (fail-closed, D-39/D-42).

The lines differ in the device API and the completion observation:

- **mipstack**: `Stack.Read` / `Stack.Write`; completion of the
  delivery window is `TCPConnInfo.BytesAcknowledged == payload` with
  a bounded guard (ackGuard): the stack processes inbound packets on
  its own goroutines, so the observation never assumes inline
  processing. Phase watchdogs close the stack on budget overrun
  (`Stack.Read` blocks without a deadline; `Close` unblocks it with
  `os.ErrClosed`) - the fail-closed mirror of the Rust iteration
  budgets.
- **gvisor**: the channel endpoint (`ReadContext` / `InjectInbound`)
  with the hand-rolled IPv4 codec (ipv4wire.go - harness
  self-containment; the fork's header package is not used). The fork
  does not export BytesAcknowledged, so the stack-side hop is observed
  through `tcp.Stats.SegmentsReceived`: a counter stable across
  quiescentReads samples (100 us interval, ackGuard bound) means every
  injected segment - including the final ACK - has been processed (the
  mirror of observeAcknowledged). The phase watchdog is a per-phase
  context (`ReadContext` unblocks on cancellation).

### System line (loopback, Q6)

The system line is OUTSIDE the packet axis: the OS kernel TCP stack
over 127.0.0.1. The client writes the workload payload; the harness
receiver side verifies the positional pattern byte-for-byte (the
mirror of the scripted peer's verification role). The same
measurement protocol (time-box, warmup, reduction, report line)
applies. The kernel's segmentation and state are not observable
through net.Conn, so the Mpps column is 0 and the terminal-state
field is empty (documented; the system line's axes are wall / MiB/s /
spread). The kernel autotuning is part of the measured stack (the
packet lines pin the send buffer for determinism - the system line
measures the stack as it runs).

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

### Line-specific divergences (C.6c)

**gvisor line:**

- **CC set.** The fork provides {reno, cubic}; the owner set
  {cubic, bbr, bbr3} maps onto cubic only. The bbr/bbr3 workloads are
  an explicit driver refusal plus a protocol skip-note - never a
  silent substitution. The CC axis lives on the RIPS/mipstack lines.
- **Completion observation.** The fork does not export
  BytesAcknowledged/TCPInfo, so the stack-side hop is observed through
  `tcp.Stats.SegmentsReceived` (an atomic StatCounter) instead: on the
  clean channel the only inbound segments are the peer's, so a counter
  stable across quiescentReads samples means every injected segment
  has been processed. This is a documented replacement of the
  mipstack line's BytesAcknowledged guard.
- **Phase watchdog.** A per-phase context bounds every blocking read
  (`ReadContext` unblocks on cancellation) - cleaner than the mipstack
  line's stack.Close() mechanism; the semantics (fail-closed on budget
  overrun) are identical.
- **Wire codec.** Hand-rolled IPv4 (ipv4wire.go) for harness
  self-containment; the fork's header package is not used. The
  mipstack line keeps its own primitives (C.6b contract).

**system line:**

- **Methodology.** Loopback (127.0.0.1) over the OS kernel stack -
  outside the packet axis (Q6). The `cc` column is the workload label
  (the kernel CC algorithm is the OS's, not selectable without admin
  rights), so the three committed workloads produce statistically
  identical rows.
- **Mpps column = 0.** The kernel's segmentation is not observable
  through net.Conn; the system line's axes are wall / MiB/s / spread.
- **No stack-side completion guard.** The quiescence observation has
  no kernel counterpart; the window closes on receiver verification +
  writer completion (the full transfer is inside the number).
- **Buffer sizes.** The kernel autotuning is part of the measured
  stack (the packet lines pin the send buffer for determinism).
- **Stand part deferred.** The Q6 "+ stand" portion is deliberately
  deferred: the stand services are stopped and changing infrastructure
  requires the owner's permission (AGENTS §3.7); the loopback portion
  is within the C.6c boundary.

## Provenance (DEPENDENCY-POLICY: locked pins only)

- `github.com/metacubex/mipstack v0.0.0-20261019124225-9a80a07eaeb9`
  (C.6b; go.mod, go.sum; resolved through the corporate proxy);
- `github.com/metacubex/gvisor v0.0.0-20260922041103-e2cbcd6e7400`
  (C.6c; go.mod, go.sum; proxy pin), with transitive
  `google/btree v1.1.2`, `golang.org/x/sys v0.30.0`,
  `golang.org/x/time v0.10.0`;
- workload files: `tools/bench/workloads/*.bench` (shared, committed
  with C.6a, commit `bbc9938`);
- mirrors: `crates/aeris-rips/tests/bench_harness/{workload,stats,
  peer}.rs` (C.6a, same commit).

The harness is TEST SCRIPTING, not product code: it lives under
`tools/`, never enters the dependency graph of the crates, and the
stack pins above are benchmark-only dependencies of this module.