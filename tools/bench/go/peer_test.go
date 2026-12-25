// The peer state-machine tests (C.6b). They MIRROR the Rust suite in
// crates/aeris-rips/tests/bench_harness/peer.rs one for one (same
// scenarios, same recorded-violation semantics), adapted to the one
// structural difference the driver documents: the Rust peer KNOWS
// the engine ISS (the engine dials with a fixed iss), the Go peer
// LEARNS the stack base from the SYN (the stack's iss is random).
// The tests pin the learned base explicitly.
package main

import (
	"strings"
	"testing"
)

// testStackISS is the synthetic stack ISS the tests feed the SYN with
// (any value works; the peer must learn base = ISS + 1).
const testStackISS = uint32(0x5151_0001)

// testStackPort is the synthetic stack source port.
const testStackPort = 40000

// newSynReceivedPeer returns a peer that already answered the SYN.
func newSynReceivedPeer(t *testing.T) *Peer {
	t.Helper()
	p := NewPeer(peerPort, 1460)
	responses := p.OnSegment(TCPSegment{
		SrcPort: testStackPort,
		DstPort: peerPort,
		Seq:     testStackISS,
		Flags:   FlagSYN,
	})
	if len(responses) != 1 {
		t.Fatalf("SYN answer count = %d, want 1", len(responses))
	}
	if p.State != PeerSynReceived {
		t.Fatalf("state = %v, want SYN-RECEIVED", p.State)
	}
	if len(p.Mismatches) != 0 {
		t.Fatalf("mismatches after SYN: %v", p.Mismatches)
	}
	return p
}

// dataSeg builds one in-order data segment at the given offset.
func dataSeg(offset uint32, length int) TCPSegment {
	payload := make([]byte, length)
	for i := range payload {
		payload[i] = PatternByte(uint64(offset) + uint64(i))
	}
	return TCPSegment{
		SrcPort: testStackPort,
		DstPort: peerPort,
		Seq:     testStackISS + 1 + offset,
		Ack:     PeerISS + 1,
		Flags:   FlagACK | FlagPSH,
		Window:  65_535,
		Payload: payload,
	}
}

func TestSynYieldsSynAck(t *testing.T) {
	p := NewPeer(peerPort, 1460)
	responses := p.OnSegment(TCPSegment{
		SrcPort: testStackPort,
		DstPort: peerPort,
		Seq:     testStackISS,
		Flags:   FlagSYN,
	})
	if len(responses) != 1 {
		t.Fatalf("answer count = %d, want 1", len(responses))
	}
	answer := responses[0]
	if answer.SrcPort != peerPort || answer.DstPort != testStackPort {
		t.Errorf("ports = %d->%d, want %d->%d",
			answer.SrcPort, answer.DstPort, peerPort, testStackPort)
	}
	if answer.Seq != PeerISS {
		t.Errorf("seq = %d, want PeerISS", answer.Seq)
	}
	// The learned base: SYN consumed the stack iss; data rides above.
	if answer.Ack != testStackISS+1 {
		t.Errorf("ack = %d, want %d", answer.Ack, testStackISS+1)
	}
	if answer.Flags != FlagSYN|FlagACK {
		t.Errorf("flags = %s, want SYN|ACK", Flags(answer.Flags))
	}
	if answer.Window != PeerWindow {
		t.Errorf("window = %d, want %d", answer.Window, PeerWindow)
	}
	if p.StackBase != testStackISS+1 {
		t.Errorf("learned base = %d, want %d", p.StackBase, testStackISS+1)
	}
	if len(p.Mismatches) != 0 {
		t.Errorf("mismatches: %v", p.Mismatches)
	}
}

func TestDataIsVerifiedAndAckedCumulatively(t *testing.T) {
	p := newSynReceivedPeer(t)
	// Two segments: 100 bytes then 251 bytes (pattern wraps).
	r1 := p.OnSegment(dataSeg(0, 100))
	if len(r1) != 1 {
		t.Fatalf("ack count = %d, want 1", len(r1))
	}
	if r1[0].Ack != testStackISS+1+100 {
		t.Errorf("ack 1 = %d, want %d", r1[0].Ack, testStackISS+101)
	}
	if r1[0].Flags != FlagACK {
		t.Errorf("ack 1 flags = %s, want ACK", Flags(r1[0].Flags))
	}
	// The pure ACK rides at PEER_ISS+1 (the C.6a lesson).
	if r1[0].Seq != PeerISS+1 {
		t.Errorf("ack 1 seq = %d, want %d", r1[0].Seq, PeerISS+1)
	}
	r2 := p.OnSegment(dataSeg(100, 251))
	if len(r2) != 1 {
		t.Fatalf("ack count = %d, want 1", len(r2))
	}
	if r2[0].Ack != testStackISS+1+351 {
		t.Errorf("ack 2 = %d, want %d", r2[0].Ack, testStackISS+352)
	}
	if p.AckedBytes != 351 || p.VerifiedSegments != 2 {
		t.Errorf("acked=%d segments=%d, want 351/2", p.AckedBytes, p.VerifiedSegments)
	}
	if p.State != PeerEstablished {
		t.Errorf("state = %v, want ESTABLISHED", p.State)
	}
	if len(p.Mismatches) != 0 {
		t.Errorf("mismatches: %v", p.Mismatches)
	}
}

func TestCorruptedPayloadIsRecorded(t *testing.T) {
	p := newSynReceivedPeer(t)
	seg := dataSeg(0, 10)
	seg.Payload[5] ^= 0xff
	p.OnSegment(seg)
	if len(p.Mismatches) != 1 {
		t.Fatalf("mismatches = %v, want exactly one", p.Mismatches)
	}
	if !strings.Contains(p.Mismatches[0], "payload mismatch at offset 5") {
		t.Errorf("mismatch = %q, want it to name offset 5", p.Mismatches[0])
	}
}

func TestOutOfOrderSequenceIsRecorded(t *testing.T) {
	p := newSynReceivedPeer(t)
	// Skip the first segment: seq lands past rcv_nxt.
	p.OnSegment(dataSeg(100, 10))
	if len(p.Mismatches) != 1 {
		t.Fatalf("mismatches = %v, want exactly one", p.Mismatches)
	}
	if !strings.Contains(p.Mismatches[0], "out-of-order") {
		t.Errorf("mismatch = %q, want an out-of-order record", p.Mismatches[0])
	}
	if p.AckedBytes != 0 {
		t.Errorf("acked = %d, want 0 (the stream position stays)", p.AckedBytes)
	}
}

func TestFinClosesWithCombinedFinAck(t *testing.T) {
	p := newSynReceivedPeer(t)
	fin := TCPSegment{
		SrcPort: testStackPort,
		DstPort: peerPort,
		Seq:     testStackISS + 500,
		Ack:     PeerISS + 1,
		Flags:   FlagFIN | FlagACK,
		Window:  65_535,
	}
	responses := p.OnSegment(fin)
	if len(responses) != 1 {
		t.Fatalf("answer count = %d, want 1", len(responses))
	}
	if p.State != PeerClosed {
		t.Errorf("state = %v, want CLOSED", p.State)
	}
	answer := responses[0]
	if answer.Flags != FlagFIN|FlagACK {
		t.Errorf("flags = %s, want FIN|ACK", Flags(answer.Flags))
	}
	// The peer's FIN rides at PEER_ISS+1 (the SYN consumed
	// PEER_ISS; no data was sent - the C.6a lesson).
	if answer.Seq != PeerISS+1 {
		t.Errorf("seq = %d, want %d", answer.Seq, PeerISS+1)
	}
	// The FIN consumes one sequence byte: ack = fin seq + 1.
	if answer.Ack != testStackISS+501 {
		t.Errorf("ack = %d, want %d", answer.Ack, testStackISS+501)
	}
}

func TestBareAckNeedsNoAnswer(t *testing.T) {
	p := newSynReceivedPeer(t)
	ack := TCPSegment{
		SrcPort: testStackPort,
		DstPort: peerPort,
		Seq:     testStackISS + 1,
		Ack:     PeerISS + 1,
		Flags:   FlagACK,
		Window:  65_535,
	}
	responses := p.OnSegment(ack)
	if len(responses) != 0 {
		t.Errorf("bare ACK owed %d responses, want 0", len(responses))
	}
	if len(p.Mismatches) != 0 {
		t.Errorf("mismatches: %v", p.Mismatches)
	}
}

func TestRstIsRecorded(t *testing.T) {
	p := NewPeer(peerPort, 1460)
	rst := TCPSegment{
		SrcPort: testStackPort,
		DstPort: peerPort,
		Seq:     testStackISS,
		Flags:   FlagRST,
	}
	p.OnSegment(rst)
	if len(p.Mismatches) != 1 {
		t.Fatalf("mismatches = %v, want exactly one", p.Mismatches)
	}
	if !strings.Contains(p.Mismatches[0], "unexpected RST") {
		t.Errorf("mismatch = %q, want an RST record", p.Mismatches[0])
	}
}

func TestSynTwiceIsRecorded(t *testing.T) {
	p := newSynReceivedPeer(t)
	p.OnSegment(TCPSegment{
		SrcPort: testStackPort,
		DstPort: peerPort,
		Seq:     testStackISS,
		Flags:   FlagSYN,
	})
	if len(p.Mismatches) != 1 {
		t.Fatalf("mismatches = %v, want exactly one", p.Mismatches)
	}
	if !strings.Contains(p.Mismatches[0], "SYN in state") {
		t.Errorf("mismatch = %q, want a state record", p.Mismatches[0])
	}
}
