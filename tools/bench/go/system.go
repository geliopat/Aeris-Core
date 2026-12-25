// The system-stack driver (C.6c, Q6 methodology): the OS kernel TCP
// stack over loopback, OUTSIDE the packet axis. The kernel stack is
// not wire-interceptable like a userspace stack, so the measurement
// is end-to-end over 127.0.0.1: the client side writes the workload
// payload, the harness receiver side verifies the positional pattern
// byte-for-byte (the mirror of the scripted peer's verification role -
// direction=send: the receiver observes, the sender drives).
//
// Protocol parity with the packet lines (report.go): same time-box,
// warmup discard, reduction, and report line; the close phase runs
// after the window (resource cleanup - the kernel close handshake is
// neither observable nor required for the numbers).
//
// Documented divergences (the C.6c contract):
//
//   - Mpps column = 0: the kernel's segmentation is NOT observable
//     through net.Conn; the system line's axes are wall/MiB/s/spread;
//   - no stack-side completion guard: the quiescence observation has
//     no kernel counterpart - the window closes on receiver
//     verification + writer completion (the full transfer is inside
//     the number);
//   - buffer sizes: the kernel autotuning is part of the measured
//     stack (the packet lines pin the send buffer for determinism -
//     the system line measures the stack AS IT RUNS);
//   - the cc column is the workload LABEL: the kernel congestion
//     algorithm is the OS's (not selectable without admin rights);
//     the three committed workloads therefore produce statistically
//     identical rows - a divergence between them indicts the harness,
//     not the stack;
//   - addresses: loopback requires 127.0.0.1 (the 192.0.2.x addressing
//     belongs to the packet axis);
//   - latency samples: per receiver-side read cycle (the kernel does
//     the segmentation internally; the harness-observable cycle is the
//     receiver's read - there is no wire pump to sample).
package main

import (
	"fmt"
	"io"
	"net"
	"time"
)

// systemLoopback is the measurement interface (Q6: loopback-based).
const systemLoopback = "127.0.0.1"

// The receiver's read chunk size: large enough to keep the syscall
// rate low, small enough to keep the latency samples responsive.
const systemChunkSize = 64 * 1024

// systemTransferStats carries one delivery phase's observations.
type systemTransferStats struct {
	// Read is the payload bytes verified by the receiver.
	Read uint64
	// Mismatches records integrity violations (must stay empty; the
	// callers assert - the mirror of the peer's rule).
	Mismatches []string
	// LatencyNs holds the per-read-cycle samples (empty when not
	// measured).
	LatencyNs []float64
}

// systemDelivery carries the transfer observations plus the measured
// window wall.
type systemDelivery struct {
	stats  systemTransferStats
	WallNs uint64
}

// runSystem drives one workload scenario end to end over loopback.
// `measured` arms the wall clock and the latency sampling (a smoke run
// passes false and exercises the full pipeline without timing it).
func runSystem(w *Workload, measured bool) (result *RunResult, err error) {
	payloadLen := w.PayloadBytes()
	if payloadLen > uint64(int(^uint(0)>>1)) {
		return nil, &DriverError{Kind: "wire", Detail: "payload exceeds the addressable range"}
	}

	// ---- Setup: listener + dial + accept (the handshake is excluded
	// from the numbers, the mirror of the packet lines) ----
	listener, err := net.Listen("tcp", systemLoopback+":0")
	if err != nil {
		return nil, &DriverError{Kind: "dial", Detail: "listen", Err: err}
	}
	defer func() { _ = listener.Close() }()

	type acceptOutcome struct {
		conn net.Conn
		err  error
	}
	acceptDone := make(chan acceptOutcome, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		acceptDone <- acceptOutcome{conn: conn, err: acceptErr}
	}()

	client, err := net.DialTimeout("tcp", listener.Addr().String(), handshakeWatchdog)
	if err != nil {
		return nil, &DriverError{Kind: "dial", Err: err}
	}
	defer func() { _ = client.Close() }()

	var serverConn net.Conn
	select {
	case res := <-acceptDone:
		if res.err != nil {
			return nil, &DriverError{Kind: "dial", Detail: "accept", Err: res.err}
		}
		serverConn = res.conn
		defer func() { _ = serverConn.Close() }()
	case <-time.After(handshakeWatchdog):
		return nil, &DriverError{Kind: "handshake-stuck",
			Detail: "Accept did not complete"}
	}

	// NoDelay on both sides (the C.6b contract parity: the clean-
	// channel dynamics must not pick up Nagle batching).
	clientTCP, ok := client.(*net.TCPConn)
	if !ok {
		return nil, &DriverError{Kind: "dial",
			Detail: fmt.Sprintf("client conn %T is not *net.TCPConn", client)}
	}
	serverTCP, ok := serverConn.(*net.TCPConn)
	if !ok {
		return nil, &DriverError{Kind: "dial",
			Detail: fmt.Sprintf("server conn %T is not *net.TCPConn", serverConn)}
	}
	if err = clientTCP.SetNoDelay(true); err != nil {
		return nil, &DriverError{Kind: "dial", Detail: "client NoDelay", Err: err}
	}
	if err = serverTCP.SetNoDelay(true); err != nil {
		return nil, &DriverError{Kind: "dial", Detail: "server NoDelay", Err: err}
	}

	// ---- Phase 2: the delivery (the measured window) ----
	payload := w.PatternPayload()
	delivery, transferErr := systemTransfer(client, serverConn, payload, measured, deliveryWatchdog)
	if transferErr != nil {
		return nil, transferErr
	}
	stats := delivery.stats

	// ---- Phase 3: the close (in the scenario, outside the window):
	// resource cleanup - the FIN exchange is not observable and not
	// required for the numbers (documented divergence) ----
	if err = clientTCP.CloseWrite(); err != nil {
		return nil, &DriverError{Kind: "close-stuck", Detail: "CloseWrite", Err: err}
	}
	// The receiver has verified everything; the server side ends with
	// the deferred closes. A bounded drain read confirms the EOF path
	// (fail-closed: a stuck close is a harness bug).
	_ = serverTCP.SetReadDeadline(time.Now().Add(closeWatchdog))
	eofBuf := make([]byte, 16)
	if _, readErr := serverTCP.Read(eofBuf); readErr != nil && readErr != io.EOF {
		// A timeout or a protocol surprise after a verified transfer:
		// the numbers stand, the cleanup anomaly is recorded as a
		// mismatch (the callers assert the list empty).
		stats.Mismatches = append(stats.Mismatches,
			fmt.Sprintf("post-transfer read: %v", readErr))
	}

	return &RunResult{
		Established: true,
		// The kernel segmentation is not observable: the Mpps input
		// stays zero (documented; the report header carries the note).
		DataSegmentsOut: 0,
		Events:          0,
		// No kernel state is observable through net.Conn (documented).
		FinalState: "",
		// BytesDelivered: the receiver verified every byte.
		BytesDelivered: stats.Read,
		Mismatches:     stats.Mismatches,
		WallNs:         delivery.WallNs,
		LatencyNs:      stats.LatencyNs,
	}, nil
}

// systemTransfer runs the delivery phase: the writer side pushes the
// payload in a goroutine (the kernel buffers; Write blocks until the
// receiver consumes - the measured dynamics), the main goroutine reads
// and verifies on the receiver side (the mirror of the scripted peer's
// verification role). `guard` bounds the receiver loop (fail-closed:
// a stalled transfer is an error, never a silent pass). The writer's
// completion is checked after the receiver finishes (the full
// transfer is inside the window).
func systemTransfer(writeConn, readConn net.Conn, payload []byte, measured bool,
	guard time.Duration) (systemDelivery, error) {
	type writeOutcome struct{ err error }
	writeDone := make(chan writeOutcome, 1)
	go func() {
		_, writeErr := writeConn.Write(payload)
		writeDone <- writeOutcome{err: writeErr}
	}()

	// The receiver-side read deadline: the phase-watchdog semantics of
	// the packet lines (a stalled writer must fail the run, never hang
	// it - fail-closed). Production wiring: the close phase re-arms
	// the deadline with its own guard.
	if err := readConn.SetReadDeadline(time.Now().Add(guard)); err != nil {
		return systemDelivery{}, &DriverError{Kind: "wire",
			Detail: "set receiver read deadline", Err: err}
	}

	var wallNs uint64
	wallStart := time.Time{}
	if measured {
		wallStart = time.Now()
	}

	// The budget backstop: every iteration must advance at least one
	// byte (the zero-byte rule below), so the loop cannot spin without
	// progress; the guard is the real fail-closed mechanism.
	budget := len(payload) + 1000
	buf := make([]byte, systemChunkSize)
	read := uint64(0)
	var mismatches []string
	var latency []float64
	iters := 0
	for read < uint64(len(payload)) {
		iters++
		if iters > budget {
			return systemDelivery{}, &DriverError{
				Kind: "delivery-stuck", Iterations: iters,
				Acked: read, Total: uint64(len(payload)),
			}
		}
		iterStart := time.Time{}
		if measured {
			iterStart = time.Now()
		}
		n, readErr := readConn.Read(buf)
		if readErr != nil {
			// A reader-side error: the writer's outcome is the prompt
			// root cause when it failed, so WAIT (bounded by the guard)
			// for it instead of racing a non-blocking peek. The writer
			// goroutine always reports its outcome; blocking here lets
			// the scheduler run it, which makes the propagation
			// deterministic. A stalled writer (never reports) hits the
			// guard and the read error stands - fail-closed.
			select {
			case res := <-writeDone:
				if res.err != nil {
					return systemDelivery{}, &DriverError{
						Kind: "write", Iterations: int(read),
						Total: uint64(len(payload)), Err: res.err,
					}
				}
				// The writer completed cleanly; the read error is the
				// real cause (a transport anomaly) - fall through.
			case <-time.After(guard):
				// The writer stalled; the read error stands.
			}
			return systemDelivery{}, &DriverError{
				Kind: "wire", Iterations: iters,
				Detail: fmt.Sprintf("receiver read: %v", readErr),
			}
		}
		if n == 0 {
			return systemDelivery{}, &DriverError{
				Kind: "wire", Iterations: iters,
				Detail: "zero-byte read on the receiver side",
			}
		}
		if measured {
			latency = append(latency, float64(time.Since(iterStart).Nanoseconds()))
		}
		// Integrity: the positional pattern by stream offset (D-54:
		// byte-for-byte verification; the mirror of the peer's rule -
		// one record per chunk suffices).
		for i := 0; i < n; i++ {
			expected := PatternByte(read + uint64(i))
			if buf[i] != expected {
				mismatches = append(mismatches, fmt.Sprintf(
					"payload mismatch at offset %d: expected %d, got %d",
					read+uint64(i), expected, buf[i]))
				break
			}
		}
		read += uint64(n)
	}
	// The writer-side completion (bounded): Write returned = the kernel
	// accepted the whole payload; with the receiver verified, the full
	// transfer is inside the window.
	select {
	case res := <-writeDone:
		if res.err != nil {
			return systemDelivery{}, &DriverError{
				Kind: "write", Iterations: int(read),
				Total: uint64(len(payload)), Err: res.err,
			}
		}
	case <-time.After(guard):
		return systemDelivery{}, &DriverError{
			Kind: "write", Iterations: int(read), Total: uint64(len(payload)),
			Err: fmt.Errorf("writer did not complete within %s", guard),
		}
	}
	if measured {
		wallNs = uint64(time.Since(wallStart).Nanoseconds())
	}
	return systemDelivery{
		stats: systemTransferStats{
			Read:       read,
			Mismatches: mismatches,
			LatencyNs:  latency,
		},
		WallNs: wallNs,
	}, nil
}
