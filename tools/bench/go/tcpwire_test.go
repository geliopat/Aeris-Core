// The TCP wire-codec tests (C.6b). The Rust wire module
// (crates/aeris-rips/tests/bench_harness/wire.rs) combines IP framing
// and the TCP codec; the Go split puts IP framing on the stack's
// exported primitives (mipstack.ParseIPPacket / IPPacket - exercised
// by every smoke run against the real stack) and keeps ONLY the TCP
// header codec here. These tests mirror the applicable Rust codec
// vectors: segment roundtrips (MSS option, odd payload), strict
// framing rejection, options-area parsing.
package main

import (
	"encoding/binary"
	"testing"
)

func TestSynSegmentRoundtripWithMSSOption(t *testing.T) {
	seg := TCPSegment{
		SrcPort: 1111,
		DstPort: 8080,
		Seq:     0x9ABCDEF0,
		Ack:     0,
		Flags:   FlagSYN,
		Window:  65_535,
	}
	encoded, err := EncodeTCPSegment(seg, EncodeMSSOption(1460))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	// doff = (20 + 4) / 4 = 6; total = 24 bytes (no payload).
	if len(encoded) != 24 {
		t.Fatalf("encoded length = %d, want 24", len(encoded))
	}
	if encoded[12]>>4 != 6 {
		t.Errorf("data offset = %d, want 6", encoded[12]>>4)
	}
	parsed, err := ParseTCPSegment(encoded)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.SrcPort != 1111 || parsed.DstPort != 8080 {
		t.Errorf("ports = %d/%d, want 1111/8080", parsed.SrcPort, parsed.DstPort)
	}
	if parsed.Seq != 0x9ABCDEF0 {
		t.Errorf("seq = %d, want 0x9ABCDEF0", parsed.Seq)
	}
	if parsed.Flags != FlagSYN {
		t.Errorf("flags = %s, want SYN", Flags(parsed.Flags))
	}
	if parsed.Window != 65_535 {
		t.Errorf("window = %d, want 65535", parsed.Window)
	}
	if !parsed.Options.HasMSS || parsed.Options.MSS != 1460 {
		t.Errorf("mss = %d (has=%v), want 1460", parsed.Options.MSS, parsed.Options.HasMSS)
	}
	if len(parsed.Payload) != 0 {
		t.Errorf("payload = %d bytes, want 0", len(parsed.Payload))
	}
}

func TestDataSegmentRoundtripOddPayload(t *testing.T) {
	payload := make([]byte, 251) // odd length; pattern wraps at 251.
	for i := range payload {
		payload[i] = PatternByte(uint64(i))
	}
	seg := TCPSegment{
		SrcPort: 40000,
		DstPort: peerPort,
		Seq:     1000,
		Ack:     2000,
		Flags:   FlagACK | FlagPSH,
		Window:  65_535,
		Payload: payload,
	}
	encoded, err := EncodeTCPSegment(seg, nil)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	parsed, err := ParseTCPSegment(encoded)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Seq != 1000 || parsed.Ack != 2000 {
		t.Errorf("seq/ack = %d/%d, want 1000/2000", parsed.Seq, parsed.Ack)
	}
	if parsed.Flags != FlagACK|FlagPSH {
		t.Errorf("flags = %s, want ACK|PSH", Flags(parsed.Flags))
	}
	if len(parsed.Payload) != 251 {
		t.Fatalf("payload = %d bytes, want 251", len(parsed.Payload))
	}
	for i := range parsed.Payload {
		if parsed.Payload[i] != payload[i] {
			t.Fatalf("payload[%d] = %d, want %d", i, parsed.Payload[i], payload[i])
		}
	}
}

func TestEncodeEnforcesFourByteOptionAlignment(t *testing.T) {
	seg := TCPSegment{Flags: FlagACK}
	if _, err := EncodeTCPSegment(seg, []byte{1, 1, 1}); err == nil {
		t.Error("3-byte options area must be refused (4-byte alignment)")
	}
	if _, err := EncodeTCPSegment(seg, nil); err != nil {
		t.Errorf("empty options must encode: %v", err)
	}
}

func TestMSSOptionEncoding(t *testing.T) {
	option := EncodeMSSOption(1460)
	if len(option)%4 != 0 {
		t.Fatalf("option length %d is not 4-byte aligned", len(option))
	}
	if option[0] != 2 || option[1] != 4 {
		t.Fatalf("option header = %d/%d, want kind 2 length 4", option[0], option[1])
	}
	if got := binary.BigEndian.Uint16(option[2:4]); got != 1460 {
		t.Errorf("mss value = %d, want 1460", got)
	}
}

func TestTruncatedSegmentIsRejected(t *testing.T) {
	if _, err := ParseTCPSegment(make([]byte, 19)); err == nil {
		t.Error("19-byte segment must be refused (fixed header is 20)")
	}
}

func TestDataOffsetBelowMinimumIsRejected(t *testing.T) {
	// doff = 4 (16 bytes) < the 20-byte fixed header.
	segment := make([]byte, 20)
	segment[12] = 4 << 4
	if _, err := ParseTCPSegment(segment); err == nil {
		t.Error("doff=4 must be refused")
	}
}

func TestDataOffsetBeyondSegmentIsRejected(t *testing.T) {
	// doff = 15 (60 bytes) but the segment carries 30 bytes only.
	segment := make([]byte, 30)
	segment[12] = 15 << 4
	if _, err := ParseTCPSegment(segment); err == nil {
		t.Error("doff beyond the segment must be refused")
	}
}

func TestTruncatedOptionIsRejected(t *testing.T) {
	// doff = 6 (24 bytes): the options area holds 4 bytes - three
	// NOPs and then a kind byte with NO length byte left (the area
	// is 4-byte aligned, so a truncated tail is the reachable shape
	// of this violation).
	segment := make([]byte, 24)
	segment[12] = 6 << 4
	segment[20], segment[21], segment[22] = 1, 1, 1 // NOP padding.
	segment[23] = 8                                 // kind with no length byte.
	if _, err := ParseTCPSegment(segment); err == nil {
		t.Error("truncated option must be refused")
	}
}

func TestOptionLengthZeroIsRejected(t *testing.T) {
	// doff = 6 (24 bytes): kind 8 with length 0 - an option length
	// below the 2-byte minimum is refused.
	segment := make([]byte, 24)
	segment[12] = 6 << 4
	segment[20] = 8
	segment[21] = 0
	if _, err := ParseTCPSegment(segment); err == nil {
		t.Error("zero-length option must be refused")
	}
}

func TestOptionLengthOutOfBoundsIsRejected(t *testing.T) {
	// doff = 7 (28 bytes): kind 8, length 20 - beyond the 8-byte
	// options area.
	segment := make([]byte, 28)
	segment[12] = 7 << 4
	segment[20] = 8
	segment[21] = 20
	if _, err := ParseTCPSegment(segment); err == nil {
		t.Error("out-of-bounds option length must be refused")
	}
}

func TestUnknownOptionsAreSkipped(t *testing.T) {
	// doff = 8 (32 bytes): the options area holds 12 bytes -
	// MSS (kind 2, len 4) + NOP + timestamp (kind 8, len 4, unknown
	// to the peer: skipped by its length byte) + NOP padding. The
	// peer must skip the unknown option and still find the MSS.
	segment := make([]byte, 20+12)
	segment[12] = 8 << 4 // (20+12)/4 = 8.
	copy(segment[20:], EncodeMSSOption(1440))
	segment[24] = 1                                 // NOP.
	segment[25] = 8                                 // Timestamp kind.
	segment[26] = 4                                 // Length 4 (2-byte header + 2-byte value).
	segment[27], segment[28] = 0, 0                 // the value bytes.
	segment[29], segment[30], segment[31] = 1, 1, 1 // NOP padding.
	parsed, err := ParseTCPSegment(segment)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !parsed.Options.HasMSS || parsed.Options.MSS != 1440 {
		t.Errorf("mss = %d (has=%v), want 1440", parsed.Options.MSS, parsed.Options.HasMSS)
	}
}

func TestEndOfOptionsStopsParsing(t *testing.T) {
	// doff = 7 (28 bytes): EOL (kind 0) then garbage that would be
	// an invalid option if parsed.
	segment := make([]byte, 28)
	segment[12] = 7 << 4
	segment[20] = 0 // End of option list.
	segment[21] = 2 // would be kind 2 with length 0 if reached.
	parsed, err := ParseTCPSegment(segment)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Options.HasMSS {
		t.Error("EOL must stop option parsing")
	}
}

func TestFlagsRendering(t *testing.T) {
	cases := []struct {
		flags byte
		want  string
	}{
		{0, "-"},
		{FlagSYN, "S"},
		{FlagSYN | FlagACK, "SA"},
		{FlagFIN | FlagACK, "FA"},
		{FlagRST, "R"},
		{FlagPSH | FlagACK, "PA"},
	}
	for _, c := range cases {
		if got := Flags(c.flags); got != c.want {
			t.Errorf("Flags(%s-rendered) = %q, want %q", Flags(c.flags), got, c.want)
		}
	}
}
