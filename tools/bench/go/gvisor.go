// The gvisor driver (C.6c: the second userspace-stack line). It mirrors
// the mipstack driver in mipstack.go PHASE-FOR-PHASE (handshake excluded
// from the numbers, delivery measured, close in the scenario but outside
// the window; iteration budgets; latency sampling per pump cycle), with
// the platform asymmetries the C.6c contract documents:
//
//   - the stack runs real goroutines/timers (like the mipstack line;
//     the Rust engine consumes injected virtual nanoseconds). On the
//     clean channel the stack's timers never decide, and the completion
//     observation is bounded (awaitQuiescence) so no clock granularity
//     leaks into the numbers;
//   - the phase watchdog is a per-phase context: channel.ReadContext
//     unblocks on cancellation, so every blocked read fails closed on
//     budget overrun (the mipstack line closes the stack instead - the
//     mechanism differs, the semantics do not);
//   - completion observation: the fork does not export
//     BytesAcknowledged/TCPInfo, so the stack-side hop is observed
//     through tcp.Stats.SegmentsReceived (the atomic counter of parsed
//     RX segments): on the clean channel the ONLY inbound segments are
//     the peer's, so a counter stable across quiescentReads samples
//     means every injected segment - including the final ACK - has
//     been processed (the mirror of observeAcknowledged);
//   - the wire mapping is hand-rolled in ipv4wire.go (harness
//     self-containment: the fork's header package is not used); the
//     TCP header codec is shared with the mipstack line (tcpwire.go).
//
// CC boundary (the C.6c contract): the fork's congestion-control set is
// {reno, cubic}; the owner set {cubic, bbr, bbr3} maps onto the gvisor
// line as cubic only - bbr/bbr3 are an explicit refusal (never a silent
// substitution), the axis lives on the RIPS/mipstack lines.
//
// Sequence semantics live in peer.go (the shared, stack-agnostic
// state machine); the addressing/budgets/guard constants are shared
// with mipstack.go (one harness, two stacks).
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	"github.com/metacubex/gvisor/pkg/waiter"
)

// gvisorNIC is the harness NIC id (the interop precedent uses 1).
const gvisorNIC tcpip.NICID = 1

// gvisorAddress converts a harness netip.Addr to the fork's
// tcpip.Address (the 4-byte wire form). The harness addressing is
// IPv4-only on the packet axis (192.0.2.x); this is the boundary
// conversion (the interop precedent names the same helper).
func gvisorAddress(addr netip.Addr) tcpip.Address {
	return tcpip.AddrFrom4Slice(addr.AsSlice())
}

// The handshake pump reads with a bounded poll: between the SYN-ACK
// answer and the established transition the stack is idle, and the
// loop must reach the connect-outcome select between packets.
const handshakePoll = 10 * time.Millisecond

// The quiescence guard parameters (the mirror of the ackGuard
// semantics): stable-reads threshold and poll interval.
const (
	quiescentReads = 3
	quiescentPoll  = 100 * time.Microsecond
)

// gvisorDriver owns one scenario run's stack/peer/wire state.
type gvisorDriver struct {
	stk      *stack.Stack
	endpoint *channel.Endpoint
	wq       waiter.Queue
	ep       tcpip.Endpoint
	gep      *tcp.Endpoint
	peer     *Peer

	// mss is the workload MSS (the SYN-ACK option payload).
	mss uint32

	events          uint64
	dataSegmentsOut uint64

	// finalState records the stack's terminal state (close phase).
	finalState string

	// phaseCtx bounds every blocking read of the CURRENT phase (the
	// per-phase watchdog); phaseCancel is re-armed at each phase
	// boundary and cancelled by the run's cleanup.
	phaseCtx    context.Context
	phaseCancel context.CancelFunc
}

// runGvisor drives one workload scenario end to end. `measured` arms
// the wall clock and the latency sampling (a smoke run passes false and
// exercises the full pipeline without timing it).
func runGvisor(w *Workload, measured bool) (result *RunResult, err error) {
	// The CC boundary (the C.6c contract): the fork provides {reno,
	// cubic}; the owner set maps onto cubic only. An explicit refusal
	// - never a silent substitution.
	if w.CC != CCCubic {
		return nil, &DriverError{Kind: "cc",
			Detail: fmt.Sprintf("gvisor line: the fork's CC set is {reno, cubic}; "+
				"cc %q lives on the RIPS/mipstack lines", w.CC)}
	}
	payloadLen := w.PayloadBytes()
	if payloadLen > uint64(int(^uint(0)>>1)) {
		return nil, &DriverError{Kind: "wire", Detail: "payload exceeds the addressable range"}
	}

	mtu := uint32(w.MSS) + 40 // one unfragmented datagram per segment
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC},
		HandleLocal:        true,
	})
	endpoint := channel.New(1024, mtu, "")
	if tcpErr := stk.CreateNIC(gvisorNIC, endpoint); tcpErr != nil {
		return nil, &DriverError{Kind: "dial", Detail: "create NIC: " + tcpErr.String()}
	}
	stackAddr4 := gvisorAddress(stackAddr)
	if tcpErr := stk.AddProtocolAddress(gvisorNIC, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   stackAddr4,
			PrefixLen: 32,
		},
	}, stack.AddressProperties{}); tcpErr != nil {
		return nil, &DriverError{Kind: "dial", Detail: "add address: " + tcpErr.String()}
	}
	// The default route via the NIC (the hand-built empty subnet: the
	// harness stays self-contained, the fork's header package is not
	// used).
	defaultRoute, routeErr := tcpip.NewSubnet(
		tcpip.AddrFrom4Slice([]byte{0, 0, 0, 0}),
		tcpip.MaskFrom("\x00\x00\x00\x00"))
	if routeErr != nil {
		return nil, &DriverError{Kind: "dial", Detail: "default route: " + routeErr.Error()}
	}
	stk.SetRouteTable([]tcpip.Route{{Destination: defaultRoute, NIC: gvisorNIC}})

	d := &gvisorDriver{
		stk:      stk,
		endpoint: endpoint,
		peer:     NewPeer(peerPort, w.MSS),
		mss:      w.MSS,
	}
	// Cleanup order: cancel the phase context (every blocked read
	// unblocks), close the endpoint, destroy the stack. The channel
	// endpoint's close is idempotent (the fork guards re-close).
	d.newPhase(handshakeWatchdog)
	defer func() {
		d.phaseCancel()
		endpoint.Close()
		stk.Destroy()
	}()

	ep, tcpErr := stk.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &d.wq)
	if tcpErr != nil {
		return nil, &DriverError{Kind: "dial", Detail: "new endpoint: " + tcpErr.String()}
	}
	d.ep = ep
	gep, ok := ep.(*tcp.Endpoint)
	if !ok {
		return nil, &DriverError{Kind: "dial",
			Detail: fmt.Sprintf("endpoint %T is not *tcp.Endpoint", ep)}
	}
	d.gep = gep
	// Pin the send buffer (the C.6b parity: SendBuffer = len(payload);
	// notify=true runs the fork's OnSetSendBufferSize, which disables
	// the autotuning - determinism across iterations). The payload then
	// queues in full without blocking (the congestion window, not
	// buffer backpressure, drives the wire - the measured dynamics).
	gep.SocketOptions().SetSendBufferSize(int64(payloadLen), true)

	// ---- Phase 1: the handshake (outside the numbers) ----
	d.newPhase(handshakeWatchdog)
	if err = d.handshake(); err != nil {
		return nil, err
	}

	// ---- Phase 2: the delivery (always runs; `measured` only arms
	// the wall clock and the latency sampling, so a smoke run exercises
	// the full pipeline without timing it) ----
	var wallNs uint64
	var latency []float64
	wallStart := time.Time{}
	if measured {
		wallStart = time.Now()
	}
	payload := w.PatternPayload()
	// The pinned send buffer equals the payload: Write queues
	// everything without blocking. A WouldBlock or a short write here
	// is a harness bug - fail closed, never paper over (the wire pump
	// below drives the congestion dynamics).
	var reader bytes.Reader
	reader.Reset(payload)
	written, writeErr := d.ep.Write(&reader, tcpip.WriteOptions{})
	if writeErr != nil || written != int64(len(payload)) {
		return nil, &DriverError{
			Kind: "write", Iterations: int(written), Total: uint64(len(payload)),
			Err: tcpError(writeErr),
		}
	}
	d.newPhase(deliveryWatchdog)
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
		if _, cycleErr := d.pump(0); cycleErr != nil {
			return nil, cycleErr
		}
		if measured {
			latency = append(latency, float64(time.Since(iterStart).Nanoseconds()))
		}
	}
	// The stack-side completion: the quiescence guard (the mirror of
	// observeAcknowledged - the fork's observable for "the final ACK
	// has been processed").
	if err = d.observeQuiescent(payloadLen); err != nil {
		return nil, err
	}
	if measured {
		wallNs = uint64(time.Since(wallStart).Nanoseconds())
	}

	// ---- Phase 3: the close (in the scenario, outside the window) --
	d.newPhase(closeWatchdog)
	if err = d.closePhase(); err != nil {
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

// newPhase re-arms the phase context (the per-phase watchdog): the
// previous context is cancelled - no listener survives a phase
// boundary - and every blocking read of the new phase is bounded.
func (d *gvisorDriver) newPhase(timeout time.Duration) {
	if d.phaseCancel != nil {
		d.phaseCancel()
	}
	d.phaseCtx, d.phaseCancel = context.WithTimeout(context.Background(), timeout)
}

// handshake performs phase 1: Connect in a goroutine (the gonet dial
// pattern: register the writable entry, Connect, wait for the
// transition, read LastError), the pump answers the SYN.
func (d *gvisorDriver) handshake() error {
	type outcome struct{ err error }
	connectDone := make(chan outcome, 1)
	peerFull := tcpip.FullAddress{
		Addr: gvisorAddress(peerAddr),
		Port: peerPort,
	}
	go func() {
		// The gonet.DialTCPWithBind pattern (precedent): register
		// BEFORE Connect (the entry is a buffered channel notifier -
		// no notification is lost between the calls).
		waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
		d.wq.EventRegister(&waitEntry)
		defer d.wq.EventUnregister(&waitEntry)

		var connectErr tcpip.Error
		connectErr = d.ep.Connect(peerFull)
		if _, started := connectErr.(*tcpip.ErrConnectStarted); started {
			select {
			case <-notifyCh:
			case <-time.After(handshakeWatchdog):
				connectDone <- outcome{err: errors.New("connect notification timeout")}
				return
			}
			connectErr = d.ep.LastError()
		}
		connectDone <- outcome{err: tcpError(connectErr)}
	}()

	for iters := 0; iters < phaseBudget; iters++ {
		if _, err := d.pump(handshakePoll); err != nil {
			return err
		}
		if d.peer.State == PeerInitial {
			continue // the SYN has not arrived yet
		}
		// The SYN was answered; wait for Connect to complete.
		select {
		case res := <-connectDone:
			if res.err != nil {
				return &DriverError{Kind: "dial", Err: res.err}
			}
			return nil
		case <-time.After(handshakeWatchdog):
			return &DriverError{Kind: "handshake-stuck", Iterations: phaseBudget,
				Detail: "Connect did not complete"}
		}
	}
	return &DriverError{Kind: "handshake-stuck", Iterations: phaseBudget}
}

// closePhase performs phase 3: close the connection (the graceful FIN;
// the fork's linger default is disabled - no RST path), pump the FIN
// exchange, observe the terminal stack state.
func (d *gvisorDriver) closePhase() error {
	d.ep.Close()
	for iters := 0; iters < phaseBudget; iters++ {
		if d.peer.State == PeerClosed {
			break
		}
		if _, err := d.pump(0); err != nil {
			return err
		}
	}
	if d.peer.State != PeerClosed {
		return &DriverError{Kind: "close-stuck", Iterations: phaseBudget,
			Detail: "the FIN exchange did not complete"}
	}
	// Observe the stack's terminal state (bounded; real timers). The
	// active closer walks FIN-WAIT-1 -> TIME-WAIT on the peer's
	// FIN-ACK; the stack may purge the state to CLOSED - both are
	// accepted and recorded (the Rust mirror jumps the virtual clock
	// to CLOSED; a state that never converges is recorded as-is and
	// the smoke assertions surface it).
	deadline := time.Now().Add(2 * time.Second)
	for {
		state := tcp.EndpointState(d.ep.State()).String()
		if state == "TIME-WAIT" || state == "CLOSED" {
			d.finalState = state
			return nil
		}
		if time.Now().After(deadline) {
			d.finalState = state
			return nil // bounded observation; the state is recorded as-is
		}
		time.Sleep(time.Millisecond)
	}
}

// observeQuiescent waits (bounded) for the stack to process the final
// ACK: the RX-segment counter must be stable across quiescentReads
// samples (the clean channel admits no other inbound segments).
func (d *gvisorDriver) observeQuiescent(payloadLen uint64) error {
	stats, ok := d.gep.Stats().(*tcp.Stats)
	if !ok {
		return &DriverError{Kind: "ack-observed",
			Detail: fmt.Sprintf("endpoint stats %T are not *tcp.Stats", d.gep.Stats())}
	}
	counter := func() uint64 { return stats.SegmentsReceived.Value() }
	value, err := awaitQuiescence(counter, quiescentReads, time.Sleep, ackGuard)
	if err != nil {
		return &DriverError{
			Kind: "ack-observed", Detail: err.Error(),
			Acked: d.peer.AckedBytes, Total: payloadLen, State: fmt.Sprintf("segments=%d", value),
		}
	}
	return nil
}

// awaitQuiescence samples the counter until it is stable across
// stableReads consecutive samples. sleep runs between samples (the
// production wiring passes time.Sleep; the tests inject a no-op);
// guard bounds the wait (fail-closed: a counter that never settles is
// an error, never a silent pass). Extracted from the driver so the
// stability logic is testable without a live stack.
func awaitQuiescence(counter func() uint64, stableReads int,
	sleep func(time.Duration), guard time.Duration) (uint64, error) {
	deadline := time.Now().Add(guard)
	last := counter()
	stable := 0
	for {
		sleep(quiescentPoll)
		current := counter()
		if current == last {
			stable++
			if stable >= stableReads {
				return current, nil
			}
		} else {
			stable = 0
			last = current
		}
		if time.Now().After(deadline) {
			return current, fmt.Errorf("counter not stable within %s (last value %d)",
				guard, current)
		}
	}
}

// pump is one pump cycle: read one packet from the outbound queue,
// feed it to the peer, write every owed response back. A readTimeout >
// 0 bounds the read (the handshake polls between packets: a nil packet
// on timeout is NOT an error); readTimeout == 0 blocks until the stack
// emits (the delivery/close phases: progress is guaranteed by the
// injected responses, the phase context is the backstop). Counts
// events (datagrams processed, both sides) and data segments emitted
// by the stack inside the window.
func (d *gvisorDriver) pump(readTimeout time.Duration) (int, error) {
	ctx := d.phaseCtx
	if readTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(d.phaseCtx, readTimeout)
		defer cancel()
	}
	pkt := d.endpoint.ReadContext(ctx)
	if pkt == nil {
		switch {
		case d.phaseCtx.Err() != nil:
			return 0, &DriverError{Kind: "watchdog",
				Detail: "phase context expired (the stack emitted nothing)"}
		case readTimeout > 0:
			return 0, nil // idle poll round (the handshake loop checks the connect outcome)
		default:
			return 0, &DriverError{Kind: "wire", Detail: "endpoint closed unexpectedly"}
		}
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	wire := view.AsSlice()
	defer view.Release()

	d.events++
	seg, err := d.decodeInbound(wire)
	if err != nil {
		return 0, &DriverError{Kind: "wire", Detail: err.Error()}
	}
	dataSegs := 0
	if len(seg.Payload) > 0 {
		dataSegs++
		d.dataSegmentsOut++
	}
	for _, response := range d.peer.OnSegment(seg) {
		wireBytes, err := d.encodeOutbound(response)
		if err != nil {
			return 0, &DriverError{Kind: "wire", Detail: err.Error()}
		}
		if injectErr := d.inject(wireBytes); injectErr != nil {
			return 0, injectErr
		}
		d.events++
	}
	return dataSegs, nil
}

// inject delivers one complete wire datagram into the stack's NIC. The
// interop precedent: InjectInbound is synchronous with respect to
// queueing; the caller drops its reference afterwards (the dispatcher
// processes the packet on the stack's own goroutine).
func (d *gvisorDriver) inject(wire []byte) error {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(wire),
	})
	d.endpoint.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	return nil
}

// decodeInbound maps one wire datagram (stack -> peer) onto a
// TCPSegment: the hand-rolled IPv4 codec validates the framing and the
// header checksum; the TCP checksum is verified over the pseudo-header
// (the mirror of the mipstack line's validation rule).
func (d *gvisorDriver) decodeInbound(wire []byte) (TCPSegment, error) {
	dg, err := ParseIPv4Datagram(wire)
	if err != nil {
		return TCPSegment{}, fmt.Errorf("ip parse: %w", err)
	}
	if dg.Protocol != 6 {
		return TCPSegment{}, fmt.Errorf("ip protocol %d, expected tcp", dg.Protocol)
	}
	seg, err := ParseTCPSegment(dg.Payload)
	if err != nil {
		return TCPSegment{}, err
	}
	if err = VerifyTCPChecksum(dg.Src, dg.Dst, dg.Payload); err != nil {
		return TCPSegment{}, fmt.Errorf("tcp checksum: %w", err)
	}
	return seg, nil
}

// encodeOutbound maps one peer response (peer -> stack) onto a wire
// datagram: the TCP header codec fills the fixed header (checksum
// field zero), the hand-rolled pseudo-header math completes the TCP
// checksum, and EncodeIPv4Datagram frames the IPv4 header (its own
// checksum included). A SYN|ACK answer carries the workload MSS option
// (the peer is option-agnostic; peer.go documents the split).
func (d *gvisorDriver) encodeOutbound(response TCPSegment) ([]byte, error) {
	var options []byte
	if response.Flags&FlagSYN != 0 && response.Flags&FlagACK != 0 {
		options = EncodeMSSOption(d.mss)
	}
	segment, err := EncodeTCPSegment(response, options)
	if err != nil {
		return nil, err
	}
	checksum, err := TCPChecksum(peerAddr, stackAddr, segment)
	if err != nil {
		return nil, fmt.Errorf("tcp checksum: %w", err)
	}
	binary.BigEndian.PutUint16(segment[ChecksumOffset:ChecksumOffset+2], checksum)
	return EncodeIPv4Datagram(peerAddr, stackAddr, 64, 6, segment)
}

// tcpError adapts the fork's tcpip.Error (a Stringer without the
// error method) to Go's error for the driver carrier (nil-safe: a nil
// interface stays nil - the typed-nil hazard does not arise because
// the fork's transport calls return plain nils).
func tcpError(err tcpip.Error) error {
	if err == nil {
		return nil
	}
	return errors.New(err.String())
}
