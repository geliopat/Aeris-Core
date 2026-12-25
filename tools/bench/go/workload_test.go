// The workload grammar tests (C.6b). Every vector MIRRORS the Rust
// suite in crates/aeris-rips/tests/bench_harness/workload.rs one for
// one: same inputs, same expected variants. The two harnesses parse
// the same committed workload files, so the parsers must agree on
// every boundary or the cross-stack comparison is meaningless.
package main

import (
	"strings"
	"testing"
)

// canonicalWorkload mirrors the Rust CANONICAL constant.
const canonicalWorkload = "name = tcp_cubic_send\n" +
	"protocol = tcp\n" +
	"cc = cubic\n" +
	"segments = 1000\n" +
	"mss = 1460\n" +
	"direction = send\n"

// parseWorkloadError parses and REQUIRES a *WorkloadError of the
// given kind (fail-closed helper for the vectors below).
func parseWorkloadError(t *testing.T, text, kind string) *WorkloadError {
	t.Helper()
	w, err := ParseWorkload(text)
	if err == nil {
		t.Fatalf("expected a %q error, got workload %+v", kind, w)
	}
	workloadErr, ok := err.(*WorkloadError)
	if !ok {
		t.Fatalf("expected *WorkloadError, got %T", err)
	}
	if workloadErr.Kind != kind {
		t.Fatalf("expected kind %q, got %q (%v)", kind, workloadErr.Kind, err)
	}
	return workloadErr
}

func TestCanonicalParses(t *testing.T) {
	w, err := ParseWorkload(canonicalWorkload)
	if err != nil {
		t.Fatalf("canonical workload: %v", err)
	}
	if w.Name != "tcp_cubic_send" {
		t.Errorf("name = %q, want tcp_cubic_send", w.Name)
	}
	if w.Protocol != ProtocolTCP {
		t.Errorf("protocol = %v, want tcp", w.Protocol)
	}
	if w.CC != CCCubic {
		t.Errorf("cc = %v, want cubic", w.CC)
	}
	if w.Segments != 1000 {
		t.Errorf("segments = %d, want 1000", w.Segments)
	}
	if w.MSS != 1460 {
		t.Errorf("mss = %d, want 1460", w.MSS)
	}
	if w.Direction != DirectionSend {
		t.Errorf("direction = %v, want send", w.Direction)
	}
	if got := w.PayloadBytes(); got != 1_460_000 {
		t.Errorf("payload = %d, want 1460000", got)
	}
}

func TestCommentsBlankLinesAndCRLFAreSkipped(t *testing.T) {
	text := "# leading comment\r\n\r\nname = x\r\n   \r\n# trailing\r\n" +
		"protocol = tcp\r\ncc = bbr\r\nsegments = 2\r\nmss = 100\r\ndirection = send\r\n"
	w, err := ParseWorkload(text)
	if err != nil {
		t.Fatalf("mixed grammar: %v", err)
	}
	if w.Name != "x" {
		t.Errorf("name = %q, want x", w.Name)
	}
	if w.CC != CCBbr {
		t.Errorf("cc = %v, want bbr", w.CC)
	}
}

func TestSurroundingWhitespaceIsTrimmed(t *testing.T) {
	text := "  name   =   spaced   \nprotocol= tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n"
	w, err := ParseWorkload(text)
	if err != nil {
		t.Fatalf("trimmed: %v", err)
	}
	if w.Name != "spaced" {
		t.Errorf("name = %q, want spaced", w.Name)
	}
}

func TestEmptyTextIsEmptyError(t *testing.T) {
	parseWorkloadError(t, "", "empty")
	parseWorkloadError(t, "# only a comment\n\n", "empty")
}

func TestMissingEachRequiredKeyIsNamed(t *testing.T) {
	cases := []struct {
		text string
		key  string
	}{
		{"protocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n", "name"},
		{"name = x\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n", "protocol"},
		{"name = x\nprotocol = tcp\nsegments = 1\nmss = 1\ndirection = send\n", "cc"},
		{"name = x\nprotocol = tcp\ncc = cubic\nmss = 1\ndirection = send\n", "segments"},
		{"name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\ndirection = send\n", "mss"},
		{"name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\n", "direction"},
	}
	for _, c := range cases {
		err := parseWorkloadError(t, c.text, "missing")
		if err.Key != c.key {
			t.Errorf("missing key = %q, want %q", err.Key, c.key)
		}
	}
}

func TestUnknownKeyIsRejected(t *testing.T) {
	text := "name = x\nextra = 1\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n"
	err := parseWorkloadError(t, text, "unknown")
	if err.Key != "extra" {
		t.Errorf("unknown key = %q, want extra", err.Key)
	}
}

func TestDuplicateKeyIsRejected(t *testing.T) {
	text := "name = x\nname = y\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n"
	err := parseWorkloadError(t, text, "duplicate")
	if err.Key != "name" {
		t.Errorf("duplicate key = %q, want name", err.Key)
	}
}

func TestBadSyntaxWithoutEqualsOrEmptyKey(t *testing.T) {
	text := "name = x\nprotocol tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n"
	err := parseWorkloadError(t, text, "syntax")
	if err.LineNo != 2 {
		t.Errorf("line = %d, want 2", err.LineNo)
	}
	text = "name = x\n = y\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n"
	parseWorkloadError(t, text, "syntax")
}

func TestProtocolDomain(t *testing.T) {
	base := "name = x\nprotocol = {v}\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n"
	// udp/icmp: an explicit refusal (the reason names the slice).
	err := parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "udp"), "unsupported")
	if err.Key != "protocol" || err.Value != "udp" || err.Reason != "the driver lands in C.6b" {
		t.Errorf("udp refusal = %+v", err)
	}
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "icmp"), "unsupported")
	// Case-sensitive: uppercase is a bad value, not a refusal.
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "TCP"), "bad")
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "sctp"), "bad")
}

func TestCCDomain(t *testing.T) {
	base := "name = x\nprotocol = tcp\ncc = {v}\nsegments = 1\nmss = 1\ndirection = send\n"
	w, err := ParseWorkload(strings.ReplaceAll(base, "{v}", "bbr"))
	if err != nil || w.CC != CCBbr {
		t.Errorf("bbr: %v (%+v)", err, w)
	}
	w, err = ParseWorkload(strings.ReplaceAll(base, "{v}", "bbr3"))
	if err != nil || w.CC != CCBbr3 {
		t.Errorf("bbr3: %v (%+v)", err, w)
	}
	// Reno: the owner excluded it from the measurements.
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "reno"), "unsupported")
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "Cubic"), "bad")
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "hyStart"), "bad")
}

func TestDirectionDomain(t *testing.T) {
	base := "name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = {v}\n"
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "recv"), "unsupported")
	parseWorkloadError(t, strings.ReplaceAll(base, "{v}", "SEND"), "bad")
}

func TestCountGrammarIsStrictDecimal(t *testing.T) {
	base := "name = x\nprotocol = tcp\ncc = cubic\nsegments = {s}\nmss = {m}\ndirection = send\n"
	for _, badValue := range []string{
		"0", "-1", "+1", "0x10", "1 0", "1.0", "", "4294967296", "1e3",
	} {
		text := strings.ReplaceAll(strings.ReplaceAll(base, "{s}", badValue), "{m}", "1")
		parseWorkloadError(t, text, "bad")
	}
	// Boundaries that must pass: 1.
	text := strings.ReplaceAll(strings.ReplaceAll(base, "{s}", "1"), "{m}", "1")
	w, err := ParseWorkload(text)
	if err != nil || w.Segments != 1 {
		t.Errorf("segments=1: %v (%+v)", err, w)
	}
}

func TestMSSBoundaries(t *testing.T) {
	base := "name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = {m}\ndirection = send\n"
	parseWorkloadError(t, strings.ReplaceAll(base, "{m}", "0"), "bad")
	parseWorkloadError(t, strings.ReplaceAll(base, "{m}", "1461"), "bad")
	w, err := ParseWorkload(strings.ReplaceAll(base, "{m}", "1460"))
	if err != nil || w.MSS != 1460 {
		t.Errorf("mss=1460: %v (%+v)", err, w)
	}
}

func TestPatternByteMatchesTheRustVector(t *testing.T) {
	// The Rust contract: offset % 251 (a prime, so the pattern never
	// repeats inside one workload's lifetime).
	for _, c := range []struct {
		offset uint64
		want   byte
	}{
		{0, 0},
		{1, 1},
		{250, 250},
		{251, 0},
		{502, 0},
		{1_460_000 - 1, byte((1_460_000 - 1) % 251)},
	} {
		if got := PatternByte(c.offset); got != c.want {
			t.Errorf("PatternByte(%d) = %d, want %d", c.offset, got, c.want)
		}
	}
	// The payload materialisation agrees with the byte function.
	w := &Workload{Segments: 3, MSS: 100}
	payload := w.PatternPayload()
	if len(payload) != 300 {
		t.Fatalf("payload len = %d, want 300", len(payload))
	}
	for i := range payload {
		if payload[i] != PatternByte(uint64(i)) {
			t.Fatalf("payload[%d] = %d, want %d", i, payload[i], PatternByte(uint64(i)))
		}
	}
}
