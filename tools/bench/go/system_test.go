package main

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// The system line's logic tests run against injected conns (stub and
// net.Pipe): the kernel mechanics belong to the smoke gate, the
// harness mechanics (verification, budgets, fail-closed paths) belong
// here (D-54).

// stubConn is a minimal net.Conn for the logic tests (the unused
// methods panic - the driver under test never calls them).
type stubConn struct {
	read  func([]byte) (int, error)
	write func([]byte) (int, error)
}

func (c *stubConn) Read(b []byte) (int, error)  { return c.read(b) }
func (c *stubConn) Write(b []byte) (int, error) { return c.write(b) }
func (c *stubConn) Close() error                { return nil }
func (c *stubConn) LocalAddr() net.Addr         { return stubAddr{} }
func (c *stubConn) RemoteAddr() net.Addr        { return stubAddr{} }
func (c *stubConn) SetDeadline(time.Time) error { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

type stubAddr struct{}

func (stubAddr) Network() string { return "stub" }
func (stubAddr) String() string  { return "stub" }

// TestSystemTransferPipe exercises the full transfer over an in-memory
// pipe: the writer goroutine pushes, the receiver verifies the pattern,
// the stats carry the observations.
func TestSystemTransferPipe(t *testing.T) {
	payload := make([]byte, 1000)
	for i := range payload {
		payload[i] = PatternByte(uint64(i))
	}
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close() }()
	defer func() { _ = p2.Close() }()

	delivery, err := systemTransfer(p1, p2, payload, true, 5*time.Second)
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	if delivery.stats.Read != uint64(len(payload)) {
		t.Errorf("read %d, want %d", delivery.stats.Read, len(payload))
	}
	if len(delivery.stats.Mismatches) != 0 {
		t.Errorf("mismatches: %v", delivery.stats.Mismatches)
	}
	// Measured mode arms the timing instrument: the receiver collects a
	// latency sample per read cycle. The SAMPLE COUNT is the arming
	// signal and is asserted here - it proves the `measured` branch ran
	// (and, sharing that flag, the wall capture at the tail ran too).
	//
	// The wall/latency VALUES are deliberately NOT asserted: they are
	// clock-granularity dependent. A sub-millisecond transfer reads as 0
	// on coarse clocks (empirically confirmed on this host: a 256KB pipe
	// transfer with 4 real read iterations reported wall=0 AND every
	// latency sample=0, non-deterministically). Asserting a non-zero wall
	// on a 1000-byte window would be testing the OS clock, not the harness
	// logic. The measure runs exercise wall/latency at real scale (1s
	// time-box, multi-MB payloads, median over many iterations), where the
	// totals are reliably non-zero; Mpps/MiBPerS additionally guard a
	// zero wall by returning 0.0 rather than dividing.
	if len(delivery.stats.LatencyNs) == 0 {
		t.Error("no latency samples in measured mode")
	}
}

// TestSystemTransferUnmeasured pins the smoke wiring: no timing, no
// samples (the pipeline still runs end to end).
func TestSystemTransferUnmeasured(t *testing.T) {
	payload := make([]byte, 500)
	for i := range payload {
		payload[i] = PatternByte(uint64(i))
	}
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close() }()
	defer func() { _ = p2.Close() }()

	delivery, err := systemTransfer(p1, p2, payload, false, 5*time.Second)
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	if delivery.stats.Read != uint64(len(payload)) {
		t.Errorf("read %d, want %d", delivery.stats.Read, len(payload))
	}
	if len(delivery.stats.LatencyNs) != 0 {
		t.Errorf("latency samples in unmeasured mode: %d", len(delivery.stats.LatencyNs))
	}
	if delivery.WallNs != 0 {
		t.Errorf("wall time %d in unmeasured mode, want 0", delivery.WallNs)
	}
}

// TestSystemTransferMismatch pins the integrity rule: a corrupted byte
// is recorded (one record per chunk), the transfer still completes (the
// callers assert the list empty - the mirror of the peer's rule).
func TestSystemTransferMismatch(t *testing.T) {
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = PatternByte(uint64(i))
	}
	corrupted := make([]byte, len(payload))
	copy(corrupted, payload)
	corrupted[5] ^= 0xFF // offset 5: pattern byte 5 -> corrupted

	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close() }()
	defer func() { _ = p2.Close() }()

	delivery, err := systemTransfer(p1, p2, corrupted, false, 5*time.Second)
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	if delivery.stats.Read != uint64(len(payload)) {
		t.Errorf("read %d, want %d", delivery.stats.Read, len(payload))
	}
	if len(delivery.stats.Mismatches) != 1 {
		t.Fatalf("mismatches %d, want 1: %v", len(delivery.stats.Mismatches),
			delivery.stats.Mismatches)
	}
}

// TestSystemTransferWriterErrorPropagation: the writer fails; the
// reader-side error path surfaces the WRITER's error (the prompt
// cause), never the generic read error.
func TestSystemTransferWriterErrorPropagation(t *testing.T) {
	writerErr := errors.New("writer died")
	payload := make([]byte, 100)
	writeConn := &stubConn{
		write: func([]byte) (int, error) { return 0, writerErr },
		read:  func([]byte) (int, error) { return 0, io.EOF },
	}
	readConn := &stubConn{
		read:  func([]byte) (int, error) { return 0, io.EOF },
		write: func([]byte) (int, error) { return 0, nil },
	}
	_, err := systemTransfer(writeConn, readConn, payload, false, time.Second)
	if err == nil {
		t.Fatal("transfer passed, want failure")
	}
	var derr *DriverError
	if !errors.As(err, &derr) {
		t.Fatalf("error %T is not *DriverError", err)
	}
	if derr.Kind != "write" {
		t.Errorf("kind %q, want write", derr.Kind)
	}
	if !errors.Is(derr.Err, writerErr) {
		t.Errorf("cause %v, want %v", derr.Err, writerErr)
	}
}

// TestSystemTransferZeroByteRead: a zero-byte read with no error is
// pathological - fail closed immediately.
func TestSystemTransferZeroByteRead(t *testing.T) {
	payload := make([]byte, 100)
	writeConn := &stubConn{
		write: func(b []byte) (int, error) { return len(b), nil },
		read:  func([]byte) (int, error) { return 0, io.EOF },
	}
	readConn := &stubConn{
		read:  func([]byte) (int, error) { return 0, nil },
		write: func([]byte) (int, error) { return 0, nil },
	}
	_, err := systemTransfer(writeConn, readConn, payload, false, time.Second)
	if err == nil {
		t.Fatal("zero-byte read passed, want failure")
	}
	var derr *DriverError
	if !errors.As(err, &derr) || derr.Kind != "wire" {
		t.Fatalf("error %v (kind %q), want wire", err, derrOf(err))
	}
}

// TestSystemTransferGuardStall: the writer stalls and the receiver
// receives nothing - the read deadline fails the run closed (the
// phase-watchdog semantics), never hangs it.
func TestSystemTransferGuardStall(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	stalled := &stubConn{
		write: func([]byte) (int, error) {
			<-release
			return 0, errors.New("released after the guard")
		},
		read: func([]byte) (int, error) { return 0, io.EOF },
	}
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close() }()
	defer func() { _ = p2.Close() }()

	payload := make([]byte, 100)
	start := time.Now()
	_, err := systemTransfer(stalled, p2, payload, false, 50*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("stalled transfer passed, want failure")
	}
	if elapsed > 5*time.Second {
		t.Errorf("guard took %s, want the ~50ms deadline to fire", elapsed)
	}
	var derr *DriverError
	if !errors.As(err, &derr) || derr.Kind != "wire" {
		t.Fatalf("error %v (kind %q), want wire", err, derrOf(err))
	}
}

// derrOf extracts the DriverError kind for diagnostics.
func derrOf(err error) string {
	var derr *DriverError
	if errors.As(err, &derr) {
		return derr.Kind
	}
	return "not-a-driver-error"
}
