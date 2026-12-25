// The measurement protocol and report format (C.6b contract: the Go
// side mirrors the Rust gate in crates/aeris-rips/tests/rips_bench.rs
// EXACTLY - same time-box, same warmup rule, same statistics, same
// report line, same Mpps math). The cross-stack comparison is only
// meaningful if both sides reduce their samples identically.
//
// Protocol (pinned before the runs, D-54):
//
//   - iterations per workload: run until the cumulative wall time
//     reaches the 1 s time-box (minimum 3, maximum 500);
//   - the first max(1, n/10) iterations are the warmup and are
//     discarded from BOTH the wall population and the pooled
//     event-latency samples;
//   - the report line carries median wall, pooled p50/p99 event
//     latency, Mpps and MiB/s derived from the median wall, and the
//     spread (max - min) / median over the iteration walls;
//   - the numbers enter PARITY/STATUS only after three repeated runs
//     per the contract (the operator repeats the command; the spread
//     across runs is recorded there).
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The measurement constants (the Rust mirror).
const (
	// timeboxNs is the measurement time-box per workload (contract Q5).
	timeboxNs = 1_000_000_000
	// minIters is the minimum iterations per workload.
	minIters = 3
	// maxIters is the maximum iterations per workload.
	maxIters = 500
)

// workloadDirDefault is the committed workload directory relative to
// the harness working directory (tools/bench/go -> tools/bench/workloads).
const workloadDirDefault = "../workloads"

// StackReport is one workload's measurement summary.
type StackReport struct {
	// Workload is the scenario.
	Workload *Workload
	// Iters is the measured iteration count (after warmup discard).
	Iters int
	// WallSummary is the median/p99/... over iteration walls (ns).
	WallSummary *Summary
	// LatencySummary is the pooled per-event latency summary (ns).
	LatencySummary *Summary
	// DataSegments is the data segment count of the first measured
	// iteration (identical across iterations: the workload and the
	// stack are deterministic).
	DataSegments uint64
	// Spread is (max - min) / median over iteration walls (0 when the
	// median is zero - undefined ratio).
	Spread float64
	// Mpps is million packets per second from the median wall.
	Mpps float64
	// MiBS is MiB per second from the median wall.
	MiBS float64
}

// Line renders the report line (the shared Rust/Go format).
func (r *StackReport) Line() string {
	w := r.Workload
	return fmt.Sprintf(
		"%s | %s | %s | %s | %d | %d | %d | %.3f | %.1f | %.1f | %.3f | %.3f | %.4f",
		w.Name,
		w.Protocol.String(),
		w.CC.String(),
		w.Direction.String(),
		w.Segments,
		w.MSS,
		r.Iters,
		r.WallSummary.Median/1e6,
		r.LatencySummary.Median/1e3,
		r.LatencySummary.P99/1e3,
		r.Mpps,
		r.MiBS,
		r.Spread,
	)
}

// measureStack runs one workload through the measurement protocol.
// `run` mirrors driver::run (measured=true); the protocol owns the
// iteration loop, the warmup discard, and the reduction.
func measureStack(w *Workload, run func(*Workload, bool) (*RunResult, error)) (*StackReport, error) {
	type iteration struct {
		wallNs  uint64
		latency []float64
		dataSeg uint64
	}
	var runs []iteration
	var cumulativeNs uint64
	for len(runs) < maxIters && (len(runs) < minIters || cumulativeNs < timeboxNs) {
		result, err := run(w, true)
		if err != nil {
			return nil, fmt.Errorf("%s: run: %w", w.Name, err)
		}
		if len(result.Mismatches) > 0 {
			return nil, fmt.Errorf("%s: peer mismatches: %s", w.Name,
				strings.Join(result.Mismatches, "; "))
		}
		if result.BytesDelivered != w.PayloadBytes() {
			return nil, fmt.Errorf("%s: delivered %d bytes, expected %d",
				w.Name, result.BytesDelivered, w.PayloadBytes())
		}
		cumulativeNs += result.WallNs
		runs = append(runs, iteration{
			wallNs:  result.WallNs,
			latency: result.LatencyNs,
			dataSeg: result.DataSegmentsOut,
		})
	}
	// The warmup discard (contract Q5): the first max(1, n/10)
	// iterations leave BOTH populations.
	warmup := len(runs) / 10
	if warmup < 1 {
		warmup = 1
	}
	if warmup > len(runs)-1 {
		warmup = len(runs) - 1
	}
	measured := runs[warmup:]
	walls := make([]float64, len(measured))
	var pooled []float64
	for i, it := range measured {
		walls[i] = float64(it.wallNs)
		pooled = append(pooled, it.latency...)
	}
	wallSummary := Summarize(walls)
	if wallSummary == nil {
		return nil, fmt.Errorf("%s: no measured iterations", w.Name)
	}
	latencySummary := Summarize(pooled)
	if latencySummary == nil {
		return nil, fmt.Errorf("%s: no pooled latency samples", w.Name)
	}
	spread, ok := Spread(walls)
	if !ok {
		spread = 0.0
	}
	medianNs := uint64(wallSummary.Median)
	return &StackReport{
		Workload:       w,
		Iters:          len(measured),
		WallSummary:    wallSummary,
		LatencySummary: latencySummary,
		DataSegments:   measured[0].dataSeg,
		Spread:         spread,
		Mpps:           Mpps(measured[0].dataSeg, medianNs),
		MiBS:           MiBPerS(w.PayloadBytes(), medianNs),
	}, nil
}

// loadWorkloads reads and parses every .bench file of the directory
// (sorted by name; the Rust gate does the same).
func loadWorkloads(dir string) ([]*Workload, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("workload directory %s: %w", dir, err)
	}
	var workloads []*Workload
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".bench" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		text, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		w, err := ParseWorkload(string(text))
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		workloads = append(workloads, w)
	}
	sort.Slice(workloads, func(i, j int) bool {
		return workloads[i].Name < workloads[j].Name
	})
	if len(workloads) < 3 {
		return nil, fmt.Errorf("the owner CC set needs cubic+bbr+bbr3 workloads, found %d",
			len(workloads))
	}
	// Every committed workload covers the owner CC set exactly once
	// (the Rust gate assertion).
	needed := map[string]bool{"cubic": false, "bbr": false, "bbr3": false}
	names := map[string]bool{}
	for _, w := range workloads {
		if names[w.Name] {
			return nil, fmt.Errorf("duplicate name %s", w.Name)
		}
		names[w.Name] = true
		if _, ok := needed[w.CC.String()]; ok {
			needed[w.CC.String()] = true
		}
		if w.Protocol != ProtocolTCP || w.Direction != DirectionSend {
			return nil, fmt.Errorf("%s: unexpected domain", w.Name)
		}
	}
	for cc, found := range needed {
		if !found {
			return nil, fmt.Errorf("missing workload for %s", cc)
		}
	}
	return workloads, nil
}

// measureAll runs the full measurement protocol over the workload
// directory and prints the report lines (the shared format). The line
// carries its methodology notes (the C.6c contract): the gvisor line
// skips the fork-unsupported CC workloads explicitly; the system line
// documents the Mpps-zero divergence.
func measureAll(stack string, run func(*Workload, bool) (*RunResult, error), dir string) error {
	workloads, err := loadWorkloads(dir)
	if err != nil {
		return err
	}
	fmt.Printf("# C.6 measured protocol (%s): time-box %d ns/iteration-set, warmup max(1, n/10) discarded, nearest-rank p99, spread over iteration walls\n",
		stack, timeboxNs)
	fmt.Println("# line format: name | protocol | cc | direction | segments | mss | iters | wall_ms | p50_us/event | p99_us/event | Mpps | MiB/s | spread")
	if stack == "gvisor" {
		// The C.6c boundary: the fork's CC set is {reno, cubic}; the
		// owner-set bbr/bbr3 workloads are skipped EXPLICITLY (never a
		// silent substitution - the axis lives on the RIPS/mipstack
		// lines).
		fmt.Println("# gvisor line: the fork's CC set is {reno, cubic}; bbr/bbr3 workloads skipped (the axis lives on the RIPS/mipstack lines)")
		filtered := make([]*Workload, 0, len(workloads))
		for _, w := range workloads {
			if w.CC == CCCubic {
				filtered = append(filtered, w)
			}
		}
		workloads = filtered
	}
	if stack == "system" {
		// The Q6 methodology notes (documented divergences).
		fmt.Println("# system line: loopback methodology (Q6), outside the packet axis; Mpps column is 0 (kernel segmentation not observable via net.Conn); the cc column is the workload label (the kernel CC is the OS's)")
	}
	for _, w := range workloads {
		report, err := measureStack(w, run)
		if err != nil {
			return err
		}
		fmt.Println(report.Line())
	}
	return nil
}
