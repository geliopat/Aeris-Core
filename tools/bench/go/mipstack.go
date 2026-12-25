// The mipstack driver (C.6b: the primary RIPS-vs-MIPS axis). It
// mirrors the Rust driver in
// crates/aeris-rips/tests/bench_harness/driver.rs PHASE-FOR-PHASE
// (handshake excluded, delivery measured, close in the scenario but
// outside the window; iteration budgets; latency sampling per pump
// cycle), with the platform asymmetries the journal documents:
//
//   - the stack runs real goroutines/timers (the Rust engine consumes
//     injected virtual nanoseconds); on the clean channel the stack's
//     timers never decide, and the completion observation is bounded
//     (ackGuard) so no clock granularity leaks into the numbers;
//   - Stack.Read blocks without a deadline (Close unblocks it), so a
//     per-phase watchdog closes the stack on budget overrun - the
//     fail-closed mirror of the Rust iteration budgets;
//   - the wire mapping rides the stack's exported codec primitives
//     (IPPacket/ParseIPPacket/IPTransportChecksum); the TCP header
//     codec is hand-rolled in tcpwire.go (the stack keeps TCP wire
//     internal).
//
// Sequence semantics live in peer.go (the mirror of the Rust peer).
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"time"

	"github.com/metacubex/mipstack"
)

// The benchmark addressing (the journal contract: stack 192.0.2.101,
// peer 192.0.2.102:8080; the stack port is automatic).
var (
	stackAddr = netip.MustParseAddr("192.0.2.101")
	peerAddr  = netip.MustParseAddr("192.0.2.102")
)

// peerPort is the scripted peer's port (the SYN destination).
const peerPort = 8080

// The phase iteration budgets (the Rust mirror: PHASE_BUDGET).
const phaseBudget = 50

// The real-time watchdog per phase (Stack.Read has no deadline; the
// watchdog closes the stack so every blocked call fails closed).
const (
	handshakeWatchdog = 30 * time.Second
	deliveryWatchdog  = 60 * time.Second
	closeWatchdog     = 30 * time.Second
)

// The write guard: conn.Write buffers into the send buffer sized to
// the payload; blocking beyond this is a harness/product bug.
const writeGuard = 30 * time.Second

// The ack observation guard: after the peer verified every byte and
// wrote the final ACK, the stack's internal processing is observed
// with a bounded spin (one immediate check first - if the inbound
// path processes inline, the spin never runs and no clock granularity
// leaks into the window).
const ackGuard = 2 * time.Second

// The read batch size (the stack caps batches at its internal
// deviceBatchSize; 32 keeps the pump cycle comparable to the Rust
// whole-outbox drain).
const readBatch = 32

// RunResult mirrors the Rust RunResult.
type RunResult struct {
	// Established: the handshake completed.
	Established bool
	// BytesDelivered: payload bytes the peer verified.
	BytesDelivered uint64
	// DataSegmentsOut: data segments emitted inside the delivery
	// window (the Mpps input; the workload column shows the parameter,
	// the count reflects the wire - sub-MSS window fills included).
	DataSegmentsOut uint64
	// Events: wire datagrams processed (both sides).
	Events uint64
	// FinalState: the stack's RFC 9293 state after the close phase.
	// DIVERGENCE (documented): the Rust harness jumps the virtual
	// clock past TIME-WAIT and records CLOSED; the Go side runs real
	// timers and records the observed terminal state (TIME-WAIT or
	// CLOSED when the stack purges it).
	FinalState string
	// Mismatches: peer-recorded integrity/protocol violations (must
	// stay empty; the callers assert).
	Mismatches []string
	// WallNs: the measurement-window wall time in ns (0 when not
	// measured).
	WallNs uint64
	// LatencyNs: per-cycle event-processing samples in ns (empty
	// when not measured).
	LatencyNs []float64
}

// DriverError mirrors the Rust DriverError (fail-closed; the run
// never hangs).
type DriverError struct {
	// Kind names the failure: watchdog, cc, dial, wire, write,
	// handshake-stuck, delivery-stuck, close-stuck, ack-observed.
	Kind string
	// Detail carries the message.
	Detail string
	// Iterations carries the budget consumed (stuck kinds).
	Iterations int
	// Acked/Total carry the delivery progress (delivery-stuck).
	Acked uint64
	Total uint64
	State string
	Err   error
}

func (e *DriverError) Error() string {
	switch e.Kind {
	case "watchdog":
		return "phase watchdog fired (stack closed): " + e.Detail
	case "cc":
		return "stack CC boundary: " + e.Detail
	case "dial":
		return fmt.Sprintf("dial failed: %v", e.Err)
	case "wire":
		return "wire failure: " + e.Detail
	case "write":
		return fmt.Sprintf("payload write failed (%d/%d): %v", e.Iterations, e.Total, e.Err)
	case "handshake-stuck":
		return fmt.Sprintf("handshake stuck after %d iterations", e.Iterations)
	case "delivery-stuck":
		return fmt.Sprintf("delivery stuck after %d iterations (%d/%d bytes)",
			e.Iterations, e.Acked, e.Total)
	case "close-stuck":
		return "close stuck: " + e.Detail
	case "ack-observed":
		return fmt.Sprintf("final ACK not observed within %s (%d/%d bytes acknowledged)",
			ackGuard, e.Acked, e.Total)
	}
	return "driver error: " + e.Kind + ": " + e.Detail
}

// Unwrap exposes the wrapped cause.
func (e *DriverError) Unwrap() error { return e.Err }

// mipDriver owns one scenario run's stack/peer/wire state.
type mipDriver struct {
	stack *mipstack.Stack
	peer  *Peer
	conn  *mipstack.TCPConn

	// mss is the workload MSS (the SYN-ACK option payload).
	mss uint32

	bufs  [][]byte
	sizes []int

	events          uint64
	dataSegmentsOut uint64

	// finalState records the stack's terminal state (close phase).
	finalState string

	watchdog *time.Timer
}

// runMipstack drives one workload scenario end to end. `measured`
// arms the wall clock and the latency sampling (a smoke run passes
// false and exercises the full pipeline without timing it).
func runMipstack(w *Workload, measured bool) (result *RunResult, err error) {
	payloadLen := w.PayloadBytes()
	if payloadLen > uint64(int(^uint(0)>>1)) {
		return nil, &DriverError{Kind: "wire", Detail: "payload exceeds the addressable range"}
	}

	mtu := uint32(w.MSS) + 40 // one unfragmented datagram per segment
	stack, err := mipstack.New(mipstack.Config{
		LocalAddresses: []netip.Prefix{netip.PrefixFrom(stackAddr, 32)},
		MTU:            mtu,
		TCP: mipstack.TCPSocketDefaults{
			CongestionControl: w.CC.String(),
			SendBuffer:        int(payloadLen),
			MaximumSendBuffer: int(payloadLen),
		},
	})
	if err != nil {
		return nil, &DriverError{Kind: "dial", Detail: "stack creation", Err: err}
	}
	if err = stack.Start(); err != nil {
		_ = stack.Close()
		return nil, &DriverError{Kind: "dial", Detail: "stack start", Err: err}
	}

	d := &mipDriver{
		stack: stack,
		peer:  NewPeer(peerPort, w.MSS),
		mss:   w.MSS,
		bufs:  make([][]byte, readBatch),
		sizes: make([]int, readBatch),
	}
	for i := range d.bufs {
		d.bufs[i] = make([]byte, mtu)
		d.sizes[i] = int(mtu)
	}
	d.watchdog = time.AfterFunc(handshakeWatchdog, func() { _ = stack.Close() })
	defer func() {
		d.watchdog.Stop()
		_ = stack.Close()
	}()

	// ---- Phase 1: the handshake (outside the numbers) ----
	if err = d.handshake(); err != nil {
		return nil, err
	}

	// ---- Phase 2: the delivery (always runs; `measured` only arms
	// the wall clock and the latency sampling, so a smoke run
	// exercises the full pipeline without timing it) ----
	var wallNs uint64
	var latency []float64
	wallStart := time.Time{}
	if measured {
		wallStart = time.Now()
	}
	payload := w.PatternPayload()
	conn := d.conn
	if err = conn.SetWriteDeadline(time.Now().Add(writeGuard)); err != nil {
		return nil, &DriverError{Kind: "write", Err: err}
	}
	written, writeErr := conn.Write(payload)
	if writeErr != nil || written != len(payload) {
		return nil, &DriverError{
			Kind: "write", Iterations: written, Total: uint64(len(payload)), Err: writeErr,
		}
	}
	d.watchdog.Reset(deliveryWatchdog)
	budget := int(w.Segments)*2 + 200
	iters := 0
	for d.peer.AckedBytes < payloadLen {
		iters++
		if iters > budget {
			return nil, &DriverError{
				Kind: "delivery-stuck", Iterations: iters,
				Acked: d.peer.AckedBytes, Total: payloadLen,
			}
		}
		iterStart := time.Time{}
		if measured {
			iterStart = time.Now()
		}
		if _, cycleErr := d.cycle(); cycleErr != nil {
			return nil, cycleErr
		}
		if measured {
			latency = append(latency, float64(time.Since(iterStart).Nanoseconds()))
		}
	}
	// The stack-side completion: one immediate check first (the
	// inbound path may process inline), then the bounded spin.
	if err = d.observeAcknowledged(payloadLen); err != nil {
		return nil, err
	}
	if measured {
		wallNs = uint64(time.Since(wallStart).Nanoseconds())
	}

	// ---- Phase 3: the close (in the scenario, outside the window) --
	d.watchdog.Reset(closeWatchdog)
	if err = d.closePhase(conn); err != nil {
		return nil, err
	}

	return &RunResult{
		Established:     true,
		BytesDelivered:  d.peer.AckedBytes,
		DataSegmentsOut: d.dataSegmentsOut,
		Events:          d.events,
		FinalState:      d.finalState,
		Mismatches:      d.peer.Mismatches,
		WallNs:          wallNs,
		LatencyNs:       latency,
	}, nil
}

// handshake performs phase 1: DialTCP in a goroutine (it blocks
// until the handshake completes), the pump cycle answers the SYN.
func (d *mipDriver) handshake() error {
	type outcome struct {
		conn *mipstack.TCPConn
		err  error
	}
	dialDone := make(chan outcome, 1)
	ctx, cancel := context.WithTimeout(context.Background(), handshakeWatchdog)
	defer cancel()
	go func() {
		conn, err := d.stack.DialTCP(ctx, "tcp4", netip.AddrPort{},
			netip.AddrPortFrom(peerAddr, peerPort))
		if err != nil {
			dialDone <- outcome{err: err}
			return
		}
		tcpConn, ok := conn.(*mipstack.TCPConn)
		if !ok {
			dialDone <- outcome{err: fmt.Errorf("dial returned %T, not *mipstack.TCPConn", conn)}
			return
		}
		dialDone <- outcome{conn: tcpConn}
	}()

	for iters := 0; iters < phaseBudget; iters++ {
		if _, err := d.cycle(); err != nil {
			return err
		}
		if d.peer.State == PeerInitial {
			continue // the SYN has not arrived yet; Read blocks until it does
		}
		// The SYN was answered; wait for DialTCP to return.
		select {
		case res := <-dialDone:
			if res.err != nil {
				return &DriverError{Kind: "dial", Err: res.err}
			}
			d.conn = res.conn
			return nil
		case <-time.After(handshakeWatchdog):
			return &DriverError{Kind: "handshake-stuck", Iterations: phaseBudget,
				Detail: "DialTCP did not complete"}
		}
	}
	return &DriverError{Kind: "handshake-stuck", Iterations: phaseBudget}
}

// closePhase performs phase 3: close the connection, pump the FIN
// exchange, observe the terminal stack state.
func (d *mipDriver) closePhase(conn *mipstack.TCPConn) error {
	if err := conn.Close(); err != nil {
		return &DriverError{Kind: "close-stuck", Detail: "conn close", Err: err}
	}
	for iters := 0; iters < phaseBudget; iters++ {
		if d.peer.State == PeerClosed {
			break
		}
		if _, err := d.cycle(); err != nil {
			return err
		}
	}
	if d.peer.State != PeerClosed {
		return &DriverError{Kind: "close-stuck", Iterations: phaseBudget,
			Detail: "the FIN exchange did not complete"}
	}
	// Observe the stack's terminal state (bounded; real timers). The
	// active closer walks FIN-WAIT-1 -> TIME-WAIT on our FIN-ACK; the
	// stack may purge the state to CLOSED - both are accepted and
	// recorded (the Rust mirror jumps the virtual clock to CLOSED).
	// Info() on a closed connection panics or returns the purged
	// state depending on the stack internals - the bounded loop with
	// a recover guard keeps the harness fail-closed either way.
	deadline := time.Now().Add(2 * time.Second)
	for {
		// Info() on a purged connection may panic depending on the
		// stack internals; the recover guard records the terminal
		// state as CLOSED (the Rust mirror's post-expiry value).
		state := func() (s mipstack.TCPState) {
			defer func() {
				if recover() != nil {
					s = mipstack.TCPStateClosed
				}
			}()
			return d.conn.Info().State
		}()
		if state == mipstack.TCPStateTimeWait || state == mipstack.TCPStateClosed {
			d.finalState = state.String()
			return nil
		}
		if time.Now().After(deadline) {
			d.finalState = state.String()
			return nil // bounded observation; the state is recorded as-is
		}
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
}

// observeAcknowledged waits (bounded) for the stack to process the
// final ACK: one immediate check, then the spin.
func (d *mipDriver) observeAcknowledged(payloadLen uint64) error {
	deadline := time.Now().Add(ackGuard)
	for {
		acked := d.conn.Info().BytesAcknowledged
		if acked >= payloadLen {
			return nil
		}
		if time.Now().After(deadline) {
			return &DriverError{
				Kind: "ack-observed", Acked: acked, Total: payloadLen,
			}
		}
		runtime.Gosched()
		time.Sleep(50 * time.Microsecond)
	}
}

// cycle is one pump cycle: read one batch from the stack, feed every
// packet to the peer, write every owed response back. Counts events
// (datagrams processed, both sides) and data segments emitted by the
// stack inside the window.
func (d *mipDriver) cycle() (int, error) {
	count, err := d.stack.Read(d.bufs, d.sizes, 0)
	if err != nil {
		if errors.Is(err, os.ErrClosed) {
			return 0, &DriverError{Kind: "watchdog", Detail: "stack read after close"}
		}
		return 0, &DriverError{Kind: "wire", Detail: fmt.Sprintf("read: %v", err)}
	}
	dataSegs := 0
	for i := 0; i < count; i++ {
		d.events++
		seg, err := decodeInbound(d.bufs[i][:d.sizes[i]])
		if err != nil {
			return 0, &DriverError{Kind: "wire", Detail: err.Error()}
		}
		if len(seg.Payload) > 0 {
			dataSegs++
			d.dataSegmentsOut++
		}
		for _, response := range d.peer.OnSegment(seg) {
			wireBytes, err := d.encodeOutbound(response)
			if err != nil {
				return 0, &DriverError{Kind: "wire", Detail: err.Error()}
			}
			if _, err = d.stack.Write([][]byte{wireBytes}, 0); err != nil {
				if errors.Is(err, os.ErrClosed) {
					return 0, &DriverError{Kind: "watchdog", Detail: "stack write after close"}
				}
				return 0, &DriverError{Kind: "wire", Detail: fmt.Sprintf("write: %v", err)}
			}
			d.events++
		}
	}
	return dataSegs, nil
}

// decodeInbound maps one wire datagram (stack -> peer) onto a
// TCPSegment: the stack's ParseIPPacket validates the IPv4 framing
// and header checksum; the TCP checksum is verified with the
// stack's pseudo-header primitive (the fold over the complete valid
// segment returns zero).
func decodeInbound(wire []byte) (TCPSegment, error) {
	packet, err := mipstack.ParseIPPacket(wire)
	if err != nil {
		return TCPSegment{}, fmt.Errorf("ip parse: %w", err)
	}
	if packet.Protocol != 6 {
		return TCPSegment{}, fmt.Errorf("ip protocol %d, expected tcp", packet.Protocol)
	}
	seg, err := ParseTCPSegment(packet.Payload)
	if err != nil {
		return TCPSegment{}, err
	}
	// The segment flows stack -> peer: the pseudo-header addresses
	// are (source=stack, destination=peer).
	checksum, err := mipstack.IPTransportChecksum(stackAddr, peerAddr, 6, packet.Payload)
	if err != nil {
		return TCPSegment{}, fmt.Errorf("tcp checksum: %w", err)
	}
	if checksum != 0 {
		return TCPSegment{}, fmt.Errorf("tcp checksum invalid (fold %d)", checksum)
	}
	return seg, nil
}

// encodeOutbound maps one peer response (peer -> stack) onto a wire
// datagram: the TCP header codec fills the fixed header (checksum
// field zero), the stack's pseudo-header primitive completes the TCP
// checksum, and IPPacket.MarshalBinary frames the IPv4 header (its
// own checksum included). A SYN|ACK answer carries the workload MSS
// option (the peer is option-agnostic; peer.go documents the split).
func (d *mipDriver) encodeOutbound(response TCPSegment) ([]byte, error) {
	var options []byte
	if response.Flags&FlagSYN != 0 && response.Flags&FlagACK != 0 {
		options = EncodeMSSOption(d.mss)
	}
	segment, err := EncodeTCPSegment(response, options)
	if err != nil {
		return nil, err
	}
	checksum, err := mipstack.IPTransportChecksum(peerAddr, stackAddr, 6, segment)
	if err != nil {
		return nil, fmt.Errorf("tcp checksum: %w", err)
	}
	binary.BigEndian.PutUint16(segment[ChecksumOffset:ChecksumOffset+2], checksum)
	packet := mipstack.IPPacket{
		Source:      peerAddr,
		Destination: stackAddr,
		Protocol:    6,
		HopLimit:    64,
		Payload:     segment,
	}
	return packet.MarshalBinary()
}
