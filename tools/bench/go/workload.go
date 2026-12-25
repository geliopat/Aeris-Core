// The `.bench` workload grammar parser (C.6b contract: the Go side
// mirrors the Rust parser in crates/aeris-rips/tests/bench_harness/
// workload.rs EXACTLY - same grammar, same domains, same error
// variants; the committed workload files feed both harnesses).
//
// Grammar (pinned by the C.6 contract, journal 25.12):
//
//   - one `key = value` pair per line; the separator is the FIRST `=`;
//   - whole-line comments start with `#` (after trimming); blank
//     lines are skipped;
//   - keys and values are trimmed; keys and values are CASE-SENSITIVE
//     (lowercase spellings only);
//   - the key set is closed: an unknown key is a parse error, as is a
//     duplicate;
//   - required keys: name, protocol, cc, segments, mss, direction
//     (a missing one is a parse error naming the key; a present but
//     empty value is a BadValue - Rust distinguishes the two via
//     Option, the mirror carries the seen flags);
//   - numbers are decimal ASCII digits only (no sign, no prefix, no
//     internal whitespace); overflow is an error.
//
// Domain (measurement boundary, mirrored from Rust):
//
//   - protocol = tcp only (udp/icmp are an explicit refusal);
//   - cc is the owner set {cubic, bbr, bbr3}; reno is refused
//     (reference line only, owner decision);
//   - direction = send only (recv is an explicit refusal);
//   - guardrails: 1 <= mss <= 1460, segments >= 1,
//     segments*mss <= 64 MiB, name is 1..=128 characters.
package main

import (
	"fmt"
	"strconv"
	"strings"
)

// The payload guardrail: segments*mss may not exceed this (the
// harness materialises the whole payload in memory).
const maxPayloadBytes = 64 * 1024 * 1024

// The MSS ceiling: one unfragmented IPv4 datagram per segment keeps
// the wire workload at MTU-1500 scale (no fragmentation).
const maxWorkloadMSS = 1460

// The name length ceiling.
const maxNameLen = 128

// Protocol is the transport the harnesses implement. udp/icmp join in
// a later slice (the parser refuses them explicitly, never silently).
type Protocol int

const (
	// ProtocolTCP is the implemented transport.
	ProtocolTCP Protocol = iota
)

// String renders the protocol for the report line.
func (p Protocol) String() string {
	switch p {
	case ProtocolTCP:
		return "tcp"
	}
	return "unknown"
}

// Direction is the traffic direction the harnesses implement. recv
// joins in a later slice (the parser refuses it explicitly).
type Direction int

const (
	// DirectionSend: the stack sends the workload payload.
	DirectionSend Direction = iota
)

// String renders the direction for the report line.
func (d Direction) String() string {
	switch d {
	case DirectionSend:
		return "send"
	}
	return "unknown"
}

// CC is the congestion controller of the workload (the CC axis).
type CC int

const (
	// CCCubic is the owner-set CUBIC.
	CCCubic CC = iota
	// CCBbr is the owner-set BBR.
	CCBbr
	// CCBbr3 is the owner-set BBRv3.
	CCBbr3
)

// String renders the controller name for the report line and the
// mipstack configuration.
func (c CC) String() string {
	switch c {
	case CCCubic:
		return "cubic"
	case CCBbr:
		return "bbr"
	case CCBbr3:
		return "bbr3"
	}
	return "unknown"
}

// Workload is one parsed workload scenario.
type Workload struct {
	// Name is the scenario identifier (1..=128 characters).
	Name string
	// Protocol is the transport (tcp only).
	Protocol Protocol
	// CC is the congestion controller for the CC axis.
	CC CC
	// Segments is the number of data segments the scenario pushes.
	Segments uint32
	// MSS is the send MSS in bytes (bounds every data segment).
	MSS uint32
	// Direction is send only.
	Direction Direction
}

// PayloadBytes is the payload volume (segments*mss, guarded by the
// parser to fit maxPayloadBytes).
func (w *Workload) PayloadBytes() uint64 {
	return uint64(w.Segments) * uint64(w.MSS)
}

// PatternByte is the payload pattern byte at a positional offset (the
// measurement contract: offset % 251; the peer verifies integrity by
// offset). Mirrors the Rust pattern_byte exactly.
func PatternByte(offset uint64) byte {
	return byte(offset % 251)
}

// PatternPayload materialises the workload payload (positional
// pattern; used by the drivers and the smoke assertions).
func (w *Workload) PatternPayload() []byte {
	payload := make([]byte, w.PayloadBytes())
	for i := range payload {
		payload[i] = PatternByte(uint64(i))
	}
	return payload
}

// WorkloadError is one workload grammar violation (fail-closed). The
// variants mirror the Rust WorkloadError one-to-one.
type WorkloadError struct {
	// Kind names the violation variant: empty, missing, unknown,
	// duplicate, syntax, bad, unsupported.
	Kind string
	// Key is the offending key (where applicable).
	Key string
	// Value is the offending trimmed value (where applicable).
	Value string
	// Reason explains the rejection (where applicable).
	Reason string
	// LineNo is the 1-based line (syntax only).
	LineNo int
	// Line is the raw trimmed line (syntax only).
	Line string
}

// Error renders the violation like the Rust Display impl.
func (e *WorkloadError) Error() string {
	switch e.Kind {
	case "empty":
		return "empty workload: no key-value line"
	case "missing":
		return "missing required key: " + e.Key
	case "unknown":
		return "unknown key: " + e.Key
	case "duplicate":
		return "duplicate key: " + e.Key
	case "syntax":
		return fmt.Sprintf("line %d: not a `key = value` pair: %q", e.LineNo, e.Line)
	case "bad":
		return fmt.Sprintf("key %s: bad value %q (%s)", e.Key, e.Value, e.Reason)
	case "unsupported":
		return fmt.Sprintf("key %s: unsupported value %q (%s)", e.Key, e.Value, e.Reason)
	}
	return "workload error"
}

// The closed key set, in report order.
var workloadKeys = [6]string{"name", "protocol", "cc", "segments", "mss", "direction"}

// keyIndex returns the slot of key in the closed set, or -1.
func keyIndex(key string) int {
	for i, k := range workloadKeys {
		if k == key {
			return i
		}
	}
	return -1
}

// ParseWorkload parses one workload text (the grammar and domain
// rules above). It mirrors the Rust parse exactly.
func ParseWorkload(text string) (*Workload, error) {
	var fields [6]string
	var seen [6]bool
	anyLine := false

	for idx, raw := range strings.Split(text, "\n") {
		// strings.Split on "\n" keeps a trailing "\r" for CRLF texts;
		// TrimSpace below removes it (Rust lines() does the same).
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		anyLine = true
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return nil, &WorkloadError{Kind: "syntax", LineNo: idx + 1, Line: line}
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if key == "" {
			return nil, &WorkloadError{Kind: "syntax", LineNo: idx + 1, Line: line}
		}
		pos := keyIndex(key)
		if pos < 0 {
			return nil, &WorkloadError{Kind: "unknown", Key: key}
		}
		if seen[pos] {
			return nil, &WorkloadError{Kind: "duplicate", Key: key}
		}
		seen[pos] = true
		fields[pos] = value
	}

	if !anyLine {
		return nil, &WorkloadError{Kind: "empty"}
	}

	// A present-but-empty value is a BadValue; an absent key is a
	// MissingKey naming the key (the Rust Option distinction).
	name, err := required(seen[:], fields, 0, "name")
	if err != nil {
		return nil, err
	}
	if len(name) == 0 || len(name) > maxNameLen {
		return nil, badValue("name", name, "1..=128 characters required")
	}
	protocolValue, err := required(seen[:], fields, 1, "protocol")
	if err != nil {
		return nil, err
	}
	var protocol Protocol
	switch protocolValue {
	case "tcp":
		protocol = ProtocolTCP
	case "udp", "icmp":
		return nil, unsupported("protocol", protocolValue, "the driver lands in C.6b")
	default:
		return nil, badValue("protocol", protocolValue, "C.6a implements tcp only")
	}
	ccValue, err := required(seen[:], fields, 2, "cc")
	if err != nil {
		return nil, err
	}
	var cc CC
	switch ccValue {
	case "cubic":
		cc = CCCubic
	case "bbr":
		cc = CCBbr
	case "bbr3":
		cc = CCBbr3
	case "reno":
		return nil, unsupported("cc", ccValue,
			"reference line only, owner decision: not part of the measurements")
	default:
		return nil, badValue("cc", ccValue, "the owner set is {cubic, bbr, bbr3}")
	}
	segments, err := parseCount(seen[:], fields, 3, "segments")
	if err != nil {
		return nil, err
	}
	if segments == 0 {
		return nil, badValue("segments", "0", "segments must be >= 1")
	}
	mss, err := parseCount(seen[:], fields, 4, "mss")
	if err != nil {
		return nil, err
	}
	if mss == 0 {
		return nil, badValue("mss", "0", "mss must be >= 1")
	}
	if mss > maxWorkloadMSS {
		return nil, badValue("mss", fields[4],
			"mss exceeds the 1460 unfragmented-datagram guardrail")
	}
	payload := uint64(segments) * uint64(mss)
	if payload > maxPayloadBytes {
		return nil, badValue("segments", fields[3],
			"segments * mss exceeds the 64 MiB harness guardrail")
	}
	directionValue, err := required(seen[:], fields, 5, "direction")
	if err != nil {
		return nil, err
	}
	var direction Direction
	switch directionValue {
	case "send":
		direction = DirectionSend
	case "recv":
		return nil, unsupported("direction", directionValue, "the driver lands in C.6b")
	default:
		return nil, badValue("direction", directionValue, "C.6a implements send only")
	}

	return &Workload{
		Name:      name,
		Protocol:  protocol,
		CC:        cc,
		Segments:  segments,
		MSS:       mss,
		Direction: direction,
	}, nil
}

// required fetches field index or fails with MissingKey (absent) -
// seen carries the presence flags from the line loop.
func required(seen []bool, fields [6]string, index int, key string) (string, error) {
	if !seen[index] {
		return "", &WorkloadError{Kind: "missing", Key: key}
	}
	return fields[index], nil
}

// parseCount is the strict decimal u32: ASCII digits only,
// no sign/prefix/whitespace, overflow rejected. An absent key is a
// MissingKey; a present-but-empty or malformed value is a BadValue
// (the Rust distinction, preserved).
func parseCount(seen []bool, fields [6]string, index int, key string) (uint32, error) {
	if !seen[index] {
		return 0, &WorkloadError{Kind: "missing", Key: key}
	}
	value := fields[index]
	if !allASCIIDigits(value) {
		return 0, badValue(key, value, "a decimal u32 is required")
	}
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, badValue(key, value, "the value overflows u32")
	}
	return uint32(n), nil
}

// allASCIIDigits reports whether value is a non-empty run of ASCII
// digits.
func allASCIIDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func badValue(key, value, reason string) error {
	return &WorkloadError{Kind: "bad", Key: key, Value: value, Reason: reason}
}

func unsupported(key, value, reason string) error {
	return &WorkloadError{Kind: "unsupported", Key: key, Value: value, Reason: reason}
}
