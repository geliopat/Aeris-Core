// aerisbench: the C.6 benchmark harness binary (journal 25.12: one
// binary drives both sides; the committed workload files and the
// report format are the shared interface).
//
// Modes:
//
//	-mode=smoke (default): parse the committed workload files and run
//	  the small + multi-round TCP/send scenarios end to end WITHOUT
//	  timing (the mirror of the Rust smoke gate).
//	-mode=measure: the measurement protocol (time-box, warmup,
//	  reduction). DOUBLE GATE like the Rust side (#[ignore] + env):
//	  the environment variable AERIS_GO_BENCH=1 must also be set.
//
// Stacks:
//
//	-stack=mipstack (default; the primary RIPS-vs-MIPS axis of the
//	  owner mandate).
//	-stack=gvisor: the second userspace line (C.6c); the fork's CC set
//	  is {reno, cubic}, so the owner-set bbr/bbr3 workloads are an
//	  explicit refusal/skip (never a silent substitution).
//	-stack=system: the OS kernel stack over loopback (C.6c, Q6
//	  methodology - outside the packet axis; the Mpps column is 0).
//
// Run from tools/bench/go:
//
//	go run . -mode=smoke
//	$env:AERIS_GO_BENCH = "1"; go run . -mode=measure
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	mode := flag.String("mode", "smoke", "smoke | measure")
	stack := flag.String("stack", "mipstack", "mipstack | gvisor | system")
	dir := flag.String("dir", workloadDirDefault, "workload directory (*.bench files)")
	flag.Parse()

	if err := run(*mode, *stack, *dir); err != nil {
		fmt.Fprintf(os.Stderr, "aerisbench: %v\n", err)
		os.Exit(1)
	}
}

func run(mode, stack, dir string) error {
	switch stack {
	case "mipstack", "gvisor", "system":
	default:
		return fmt.Errorf("stack %q: unknown stack (mipstack | gvisor | system)", stack)
	}

	switch mode {
	case "smoke":
		return smoke(stack, dir)
	case "measure":
		// The double gate (the Rust mirror: #[ignore] + env).
		if os.Getenv("AERIS_GO_BENCH") == "" {
			return fmt.Errorf("measure mode requires AERIS_GO_BENCH=1 " +
				"(the measurement gate is env-gated on top of the mode flag)")
		}
		var driver func(*Workload, bool) (*RunResult, error)
		switch stack {
		case "mipstack":
			driver = runMipstack
		case "gvisor":
			driver = runGvisor
		case "system":
			driver = runSystem
		}
		return measureAll(stack, driver, dir)
	default:
		return fmt.Errorf("mode %q: unknown mode (smoke | measure)", mode)
	}
}

// smoke exercises the full pipeline without timing (the mirror of
// the Rust smoke tests): committed workload parsing + the small and
// multi-round scenarios with the integrity assertions.
func smoke(stack, dir string) error {
	// 1. The committed workload files parse (the owner CC set covered
	//    exactly once - loadWorkloads owns the assertions).
	workloads, err := loadWorkloads(dir)
	if err != nil {
		return err
	}
	fmt.Printf("smoke: %d committed workloads parsed (%s)\n", len(workloads), stack)
	for _, w := range workloads {
		fmt.Printf("  %s: cc=%s segments=%d mss=%d payload=%d\n",
			w.Name, w.CC, w.Segments, w.MSS, w.PayloadBytes())
	}

	// 2. The small scenario (the Rust mirror: 4 segments of 100).
	small, err := ParseWorkload(strings.Join([]string{
		"name = smoke_send",
		"protocol = tcp",
		"cc = cubic",
		"segments = 4",
		"mss = 100",
		"direction = send",
		"",
	}, "\n"))
	if err != nil {
		return fmt.Errorf("smoke workload: %w", err)
	}
	if err = smokeScenario(stack, small, "smoke_small"); err != nil {
		return err
	}

	// 3. The multi-round scenario (the Rust mirror: 200 x 1460). The
	//    cc of the multi scenario follows the line: mipstack mirrors
	//    the Rust smoke (bbr); the gvisor line is cubic-only (the
	//    fork's CC set); the system line's cc is a label (the kernel
	//    algorithm is the OS's) - cubic keeps the file parsable by
	//    every line.
	multiCC := "bbr"
	if stack != "mipstack" {
		multiCC = "cubic"
	}
	multi, err := ParseWorkload(strings.Join([]string{
		"name = smoke_multi",
		"protocol = tcp",
		"cc = " + multiCC,
		"segments = 200",
		"mss = 1460",
		"direction = send",
		"",
	}, "\n"))
	if err != nil {
		return fmt.Errorf("smoke workload: %w", err)
	}
	if err = smokeScenario(stack, multi, "smoke_multi"); err != nil {
		return err
	}

	fmt.Println("smoke: OK")
	return nil
}

// smokeScenario runs one workload end to end (unmeasured) on the given
// line and asserts the integrity contract. The common assertions hold
// for every line; the packet-axis assertions (segment/event counts,
// terminal state) and the system-line divergence pins (zeros) follow
// the C.6c contract.
func smokeScenario(stack string, w *Workload, label string) error {
	var (
		result *RunResult
		err    error
	)
	switch stack {
	case "mipstack":
		result, err = runMipstack(w, false)
	case "gvisor":
		result, err = runGvisor(w, false)
	case "system":
		result, err = runSystem(w, false)
	default:
		return fmt.Errorf("smoke: stack %q unreachable (run validates first)", stack)
	}
	if err != nil {
		return fmt.Errorf("%s: run: %w", label, err)
	}
	if !result.Established {
		return fmt.Errorf("%s: handshake did not complete", label)
	}
	if len(result.Mismatches) > 0 {
		return fmt.Errorf("%s: peer mismatches: %s", label,
			strings.Join(result.Mismatches, "; "))
	}
	if result.BytesDelivered != w.PayloadBytes() {
		return fmt.Errorf("%s: delivered %d bytes, expected %d",
			label, result.BytesDelivered, w.PayloadBytes())
	}
	if stack == "system" {
		// The system line's documented divergences (Q6): the kernel
		// segmentation and the kernel state are not observable
		// through net.Conn - the fields stay zero. A non-zero value
		// here indicts the harness wiring.
		if result.DataSegmentsOut != 0 || result.Events != 0 || result.FinalState != "" {
			return fmt.Errorf("%s: system line must report zero segments/events/state "+
				"(got %d/%d/%q)", label, result.DataSegmentsOut, result.Events,
				result.FinalState)
		}
		fmt.Printf("smoke: %s OK (system line: payload=%d verified)\n",
			label, result.BytesDelivered)
		return nil
	}
	// Lower bound: every segment carries at most MSS bytes. The exact
	// count is a measurement output, not a contract (sub-MSS window
	// fills are legitimate - the C.6a lesson).
	if result.DataSegmentsOut < uint64(w.Segments) {
		return fmt.Errorf("%s: %d data segments, expected at least %d",
			label, result.DataSegmentsOut, w.Segments)
	}
	if result.Events == 0 {
		return fmt.Errorf("%s: no wire events processed", label)
	}
	// The close phase reached the stack's terminal state (the Rust
	// mirror asserts CLOSED after its virtual-clock jump; both Go
	// lines record TIME-WAIT or CLOSED - documented divergence).
	if result.FinalState != "TIME-WAIT" && result.FinalState != "CLOSED" {
		return fmt.Errorf("%s: final state %q, expected TIME-WAIT or CLOSED",
			label, result.FinalState)
	}
	fmt.Printf("smoke: %s OK (segments=%d events=%d final=%s)\n",
		label, result.DataSegmentsOut, result.Events, result.FinalState)
	return nil
}
