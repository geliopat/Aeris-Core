// The scripted peer (C.6b harness; test scripting, not product). It
// mirrors the Rust peer in
// crates/aeris-rips/tests/bench_harness/peer.rs SEMANTICALLY: same
// lifecycle, same integrity rules, same response sequence rules (the
// C.6a lessons about the peer sequence space carry over), same window
// constant (65535). The peer ISS LITERAL is pinned by the C.6b
// contract (0x9ABCDEF0, journal 25.12) and deliberately differs from
// the Rust PEER_ISS_RAW (0x77770001): the two harnesses never share a
// wire, and the mirror is semantic (sequence-space RULES), not
// literal.
//
// The peer stands in for the wire's other side on the clean channel:
// it answers the stack's SYN with a SYN-ACK carrying the workload
// MSS, verifies every data segment's payload against the positional
// pattern (PatternByte, integrity per D-54), sends one cumulative ACK
// per segment, and echoes the close with a combined FIN-ACK.
//
// Direction note (vs the Rust harness): there the ENGINE dials with a
// FIXED iss the peer can verify; here the stack under test generates
// a RANDOM iss, so the peer LEARNS the stack base from the SYN (base
// = SYN seq + 1) and verifies nothing against a pre-known value.
// Everything else is identical.
//
// Determinism: the peer reads no clock (the clean-channel scenario
// carries no timers); loss scenarios (timed peer state) land in a
// later slice.
//
// Fail-closed integrity: every protocol surprise (a segment in an
// unexpected state, an out-of-order sequence, a pattern mismatch, a
// reset) is RECORDED in Peer.Mismatches - the run continues so one
// pass surfaces every violation, and the driver asserts the list
// empty at the end.
package main

import "fmt"

// PeerISS is the peer's fixed initial sequence number, pinned by the
// C.6b contract (journal 25.12: "peer ISS фикс. 0x9ABCDEF0"). The
// value is semantically arbitrary on the clean channel; the mirrored
// part is the sequence-space RULES below (SYN consumes the ISS, the
// pure ACK rides at ISS+1, the FIN rides at ISS+1).
const PeerISS = uint32(0x9ABC_DEF0)

// PeerWindow is the advertised receive window (the u16 ceiling;
// scaling off - the SYN-ACK carries no WS option).
const PeerWindow = uint16(65_535)

// PeerState is the peer's lifecycle position.
type PeerState int

const (
	// PeerInitial: before any segment arrived.
	PeerInitial PeerState = iota
	// PeerSynReceived: the SYN was answered; waiting for data.
	PeerSynReceived
	// PeerEstablished: data flowing.
	PeerEstablished
	// PeerClosed: the close exchange completed.
	PeerClosed
)

// String renders the state for diagnostics.
func (s PeerState) String() string {
	switch s {
	case PeerInitial:
		return "INITIAL"
	case PeerSynReceived:
		return "SYN-RECEIVED"
	case PeerEstablished:
		return "ESTABLISHED"
	case PeerClosed:
		return "CLOSED"
	}
	return "UNKNOWN"
}

// Peer is the scripted peer for one benchmark run.
type Peer struct {
	// State is the lifecycle position.
	State PeerState
	// StackBase is the stack's first data byte (SYN seq + 1; learned
	// from the SYN - the stack's iss is random).
	StackBase uint32
	// StackPort is the stack's source port (learned from the SYN).
	StackPort uint16
	// RcvNxt is the expected next sequence from the stack (in-order
	// stream).
	RcvNxt uint32
	// AckedBytes is the payload bytes verified so far.
	AckedBytes uint64
	// VerifiedSegments is the data segments verified so far.
	VerifiedSegments uint64
	// Mismatches records integrity/protocol violations (must stay
	// empty; the driver asserts).
	Mismatches []string

	// peerPort is the peer's own port (the SYN destination).
	peerPort uint16
	// mss is the MSS advertised in the SYN-ACK (the workload mss).
	mss uint32
}

// NewPeer creates a fresh peer listening on peerPort, advertising mss.
func NewPeer(peerPort uint16, mss uint32) *Peer {
	return &Peer{
		State:    PeerInitial,
		peerPort: peerPort,
		mss:      mss,
	}
}

// OnSegment ingests one stack-originated segment and returns the
// segments owed back (empty when the segment needs no answer). The
// dispatch order mirrors the Rust peer: RST, SYN, FIN, bare ACK, data.
func (p *Peer) OnSegment(seg TCPSegment) []TCPSegment {
	isSyn := seg.Flags&FlagSYN != 0
	isFin := seg.Flags&FlagFIN != 0
	isRst := seg.Flags&FlagRST != 0

	switch {
	case isRst:
		p.record(fmt.Sprintf("unexpected RST in state %s", p.State))
		return nil
	case isSyn:
		return p.onSyn(seg)
	case isFin:
		return p.onFin(seg)
	case len(seg.Payload) == 0:
		// A bare ACK: nothing owed on the clean channel.
		return nil
	default:
		return p.onData(seg)
	}
}

func (p *Peer) onSyn(seg TCPSegment) []TCPSegment {
	if p.State != PeerInitial {
		p.record(fmt.Sprintf("SYN in state %s, expected INITIAL", p.State))
		return nil
	}
	// The SYN consumes the stack's iss: the data edge is iss+1. (The
	// Rust harness verifies the syn seq against the KNOWN engine iss;
	// here the iss is random and becomes the base.)
	p.StackBase = seg.Seq + 1
	p.StackPort = seg.SrcPort
	p.RcvNxt = p.StackBase
	p.State = PeerSynReceived
	// The SYN-ACK carries the workload MSS: the driver appends the
	// encoded option for any SYN|ACK response (responseEncoding in
	// mipstack.go - the peer stays option-agnostic, mirroring the
	// Rust peer whose syn field feeds the wire builder).
	return []TCPSegment{{
		SrcPort: p.peerPort,
		DstPort: p.StackPort,
		Seq:     PeerISS,
		Ack:     p.StackBase,
		Flags:   FlagSYN | FlagACK,
		Window:  PeerWindow,
	}}
}

func (p *Peer) onData(seg TCPSegment) []TCPSegment {
	if p.State != PeerSynReceived && p.State != PeerEstablished {
		p.record(fmt.Sprintf("data in state %s, expected SYN-RECEIVED/ESTABLISHED", p.State))
		return nil
	}
	if seg.Seq != p.RcvNxt {
		p.record(fmt.Sprintf("out-of-order data: seq %d expected %d", seg.Seq, p.RcvNxt))
		// Keep the stream position (the clean channel never reorders;
		// a mismatch here is a harness/product bug the run must
		// surface, not paper over).
		return nil
	}
	// Integrity: the positional pattern by offset from the stack base
	// (D-54: byte-for-byte verification). The uint32 subtraction wraps
	// exactly like the Rust Value arithmetic.
	offset := uint64(seg.Seq - p.StackBase)
	for i, b := range seg.Payload {
		expected := PatternByte(offset + uint64(i))
		if b != expected {
			p.record(fmt.Sprintf("payload mismatch at offset %d: expected %d, got %d",
				offset+uint64(i), expected, b))
			break // one record per segment suffices
		}
	}
	length := uint64(len(seg.Payload))
	p.RcvNxt += uint32(length)
	p.AckedBytes += length
	p.VerifiedSegments++
	p.State = PeerEstablished
	// The pure ACK rides at PEER_ISS+1 (the C.6a lesson): the peer's
	// SYN consumed PEER_ISS, and a pure ACK carries no sequence space
	// - an ACK at PEER_ISS would sit BELOW the stack's receive edge
	// and invite a challenge ACK.
	return []TCPSegment{{
		SrcPort: p.peerPort,
		DstPort: p.StackPort,
		Seq:     PeerISS + 1,
		Ack:     p.RcvNxt,
		Flags:   FlagACK,
		Window:  PeerWindow,
	}}
}

func (p *Peer) onFin(seg TCPSegment) []TCPSegment {
	if p.State == PeerClosed {
		p.record("FIN after the close exchange")
		return nil
	}
	// The FIN consumes one sequence byte; the peer closes with a
	// combined FIN-ACK from its own sequence space. The peer's SYN
	// consumed PEER_ISS and no data was sent, so the peer's FIN rides
	// at PEER_ISS+1 (the C.6a lesson).
	p.State = PeerClosed
	return []TCPSegment{{
		SrcPort: p.peerPort,
		DstPort: p.StackPort,
		Seq:     PeerISS + 1,
		Ack:     seg.Seq + 1,
		Flags:   FlagFIN | FlagACK,
		Window:  PeerWindow,
	}}
}

func (p *Peer) record(message string) {
	p.Mismatches = append(p.Mismatches, message)
}
