package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
)

// The quiescence guard is the gvisor line's completion observation (the
// fork does not export BytesAcknowledged): the tests pin the stability
// logic without a live stack (the counter and the sleep are injected).

// TestAwaitQuiescenceStable: an already-stable counter settles after
// exactly stableReads samples.
func TestAwaitQuiescenceStable(t *testing.T) {
	counter := func() uint64 { return 42 }
	noSleep := func(time.Duration) {}
	value, err := awaitQuiescence(counter, 3, noSleep, time.Second)
	if err != nil {
		t.Fatalf("stable counter: %v", err)
	}
	if value != 42 {
		t.Errorf("value %d, want 42", value)
	}
}

// TestAwaitQuiescenceSettles: a counter that moves then settles reports
// the settled value (the moves must not count as stability).
func TestAwaitQuiescenceSettles(t *testing.T) {
	samples := []uint64{0, 1, 2, 3, 3, 3, 3}
	idx := 0
	counter := func() uint64 {
		v := samples[idx]
		if idx < len(samples)-1 {
			idx++
		}
		return v
	}
	noSleep := func(time.Duration) {}
	value, err := awaitQuiescence(counter, 3, noSleep, time.Second)
	if err != nil {
		t.Fatalf("settling counter: %v", err)
	}
	if value != 3 {
		t.Errorf("value %d, want 3", value)
	}
}

// TestAwaitQuiescenceNeverStable: a counter that never settles fails
// closed (the guard expires; a silent pass would corrupt the numbers).
func TestAwaitQuiescenceNeverStable(t *testing.T) {
	seq := uint64(0)
	counter := func() uint64 {
		seq++
		return seq
	}
	noSleep := func(time.Duration) {}
	_, err := awaitQuiescence(counter, 3, noSleep, 20*time.Millisecond)
	if err == nil {
		t.Fatal("never-stable counter passed, want failure")
	}
}

// TestGvisorCCGate pins the C.6c boundary: the fork provides {reno,
// cubic}; the owner-set bbr/bbr3 are an explicit refusal (never a
// silent substitution). The refusal fires before any stack resource is
// created.
func TestGvisorCCGate(t *testing.T) {
	for _, cc := range []CC{CCBbr, CCBbr3} {
		w := &Workload{
			Name: "cc-gate", Protocol: ProtocolTCP, CC: cc,
			Segments: 4, MSS: 100, Direction: DirectionSend,
		}
		_, err := runGvisor(w, false)
		if err == nil {
			t.Errorf("cc %s: run succeeded, want refusal", cc)
			continue
		}
		var derr *DriverError
		if !errors.As(err, &derr) {
			t.Errorf("cc %s: error %T is not *DriverError", cc, err)
			continue
		}
		if derr.Kind != "cc" {
			t.Errorf("cc %s: kind %q, want cc", cc, derr.Kind)
		}
	}
}

// TestForkStateNames pins the fork's terminal-state spellings the
// close-phase observation and the smoke assertions depend on (a fork
// rename must fail here, not in a measurement run).
func TestForkStateNames(t *testing.T) {
	cases := []struct {
		state tcp.EndpointState
		want  string
	}{
		{tcp.StateEstablished, "ESTABLISHED"},
		{tcp.StateFinWait1, "FIN-WAIT1"},
		{tcp.StateTimeWait, "TIME-WAIT"},
		{tcp.StateClose, "CLOSED"},
	}
	for _, tc := range cases {
		if got := tc.state.String(); got != tc.want {
			t.Errorf("state %d: got %q, want %q", tc.state, got, tc.want)
		}
	}
}

// TestGvisorAddressConversion pins the harness addressing boundary: the
// netip.Addr constants convert to the fork's tcpip.Address in the
// 4-byte wire form (the packet axis is IPv4-only). A change to the
// conversion (or to the addressing constants) must fail here, not in a
// measurement run.
func TestGvisorAddressConversion(t *testing.T) {
	cases := []struct {
		name string
		addr netip.Addr
		want [4]byte
	}{
		{"stack", stackAddr, [4]byte{192, 0, 2, 101}},
		{"peer", peerAddr, [4]byte{192, 0, 2, 102}},
		{"zero", netip.MustParseAddr("0.0.0.0"), [4]byte{0, 0, 0, 0}},
	}
	for _, tc := range cases {
		got := gvisorAddress(tc.addr)
		want := tcpip.AddrFrom4(tc.want)
		if !got.Equal(want) {
			t.Errorf("%s: gvisorAddress(%s) = %s, want %s",
				tc.name, tc.addr, got, want)
		}
	}
}
