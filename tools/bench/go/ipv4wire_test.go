package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// The hand-computed vectors below pin the RFC 1071 fold arithmetic
// independently of the implementation (the C.6c contract: the codec is
// hand-rolled, so its vectors are hand-derived, not generated).

var (
	testStackAddr = netip.MustParseAddr("192.0.2.101")
	testPeerAddr  = netip.MustParseAddr("192.0.2.102")
)

// TestChecksumFoldHandVectors pins the fold and the complement for
// hand-computed areas (odd trailing byte, carry folding, empty).
func TestChecksumFoldHandVectors(t *testing.T) {
	// {0x01, 0x02, 0x03}: words 0x0102 + 0x0300 (odd byte shifted
	// left by 8) = 0x0402; complement = 0xFBFD.
	if got := checksumFold([]byte{0x01, 0x02, 0x03}); got != 0x0402 {
		t.Errorf("fold odd-length: got %#04x, want 0x0402", got)
	}
	if got := IPv4Checksum([]byte{0x01, 0x02, 0x03}); got != 0xFBFD {
		t.Errorf("checksum odd-length: got %#04x, want 0xFBFD", got)
	}
	// {0xFF, 0xFF, 0x01}: 0xFFFF + 0x0100 = 0x100FF -> fold carries
	// to 0x0100; complement = 0xFEFF.
	if got := checksumFold([]byte{0xFF, 0xFF, 0x01}); got != 0x0100 {
		t.Errorf("fold carry: got %#04x, want 0x0100", got)
	}
	if got := IPv4Checksum([]byte{0xFF, 0xFF, 0x01}); got != 0xFEFF {
		t.Errorf("checksum carry: got %#04x, want 0xFEFF", got)
	}
	// Empty area: fold 0, complement 0xFFFF.
	if got := checksumFold(nil); got != 0 {
		t.Errorf("fold empty: got %#04x, want 0", got)
	}
	if got := IPv4Checksum(nil); got != 0xFFFF {
		t.Errorf("checksum empty: got %#04x, want 0xFFFF", got)
	}
}

// TestIPv4ChecksumHandVector pins the 20-byte header checksum of the
// canonical harness datagram (TTL 64, protocol 6, the benchmark
// addresses, checksum placeholder) against a hand-computed value.
func TestIPv4ChecksumHandVector(t *testing.T) {
	header := []byte{
		0x45, 0x00, // version+IHL, TOS
		0x00, 0x14, // total length 20 (no payload)
		0x00, 0x00, // ID
		0x00, 0x00, // flags + fragment offset
		0x40, 0x06, // TTL 64, protocol TCP
		0x00, 0x00, // checksum placeholder
		0xC0, 0x00, 0x02, 0x65, // 192.0.2.101
		0xC0, 0x00, 0x02, 0x66, // 192.0.2.102
	}
	// Hand-computed: word sum 0x4500+0x0014+0x4006+0xC000+0x0265+
	// 0xC000+0x0266 = 0x209E5 -> fold 0x09E5+0x2 = 0x09E7 ->
	// complement 0xF618.
	want := uint16(0xF618)
	if got := IPv4Checksum(header); got != want {
		t.Fatalf("hand vector: got %#04x, want %#04x", got, want)
	}
	stored := make([]byte, len(header))
	copy(stored, header)
	binary.BigEndian.PutUint16(stored[10:12], want)
	if fold := checksumFoldAndComplement(stored); fold != 0 {
		t.Errorf("validation fold: got %#04x, want 0", fold)
	}
}

// TestIPv4EncodeParseRoundTrip exercises the full codec: encode one
// datagram, parse it back, every field must survive.
func TestIPv4EncodeParseRoundTrip(t *testing.T) {
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = PatternByte(uint64(i))
	}
	wire, err := EncodeIPv4Datagram(testStackAddr, testPeerAddr, 64, 6, payload)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(wire) != ipv4HeaderLen+len(payload) {
		t.Fatalf("datagram length %d, want %d", len(wire), ipv4HeaderLen+len(payload))
	}
	dg, err := ParseIPv4Datagram(wire)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if dg.TOS != 0 || dg.TotalLength != uint16(ipv4HeaderLen+len(payload)) ||
		dg.ID != 0 || dg.Flags != 0 || dg.FragmentOffset != 0 ||
		dg.TTL != 64 || dg.Protocol != 6 {
		t.Errorf("header fields: %+v", dg)
	}
	if dg.Src != testStackAddr || dg.Dst != testPeerAddr {
		t.Errorf("addresses: src %s dst %s", dg.Src, dg.Dst)
	}
	if len(dg.Payload) != len(payload) {
		t.Fatalf("payload length %d, want %d", len(dg.Payload), len(payload))
	}
	for i := range payload {
		if dg.Payload[i] != payload[i] {
			t.Fatalf("payload byte %d: got %d, want %d", i, dg.Payload[i], payload[i])
		}
	}
}

// TestIPv4ParseAcceptsOptions pins the RFC faithfulness of the decode
// side: IHL > 5 is accepted (options skipped, the checksum covers the
// whole header) even though the encode side never emits options.
func TestIPv4ParseAcceptsOptions(t *testing.T) {
	// 24-byte header: the fixed 20 bytes + 4 option bytes (NOP, NOP,
	// NOP, EOL). Total length 26 with a 2-byte payload.
	header := []byte{
		0x46, 0x00, // IHL 6
		0x00, 0x1A, // total length 26
		0x00, 0x00, // ID
		0x00, 0x00, // flags + offset
		0x40, 0x06, // TTL, protocol
		0x00, 0x00, // checksum placeholder
		0xC0, 0x00, 0x02, 0x65,
		0xC0, 0x00, 0x02, 0x66,
		0x01, 0x01, 0x01, 0x00, // options: NOP NOP NOP EOL
	}
	binary.BigEndian.PutUint16(header[10:12], IPv4Checksum(header))
	wire := append(append([]byte{}, header...), 0xAA, 0xBB)
	dg, err := ParseIPv4Datagram(wire)
	if err != nil {
		t.Fatalf("parse with options: %v", err)
	}
	if len(dg.Payload) != 2 || dg.Payload[0] != 0xAA || dg.Payload[1] != 0xBB {
		t.Errorf("payload after options: %x", dg.Payload)
	}
}

// TestIPv4ParseFailClosed enumerates every framing rejection of the
// parser (the clean-channel contract: fail-closed, never silently
// tolerant). Each case mutates a valid datagram and re-derives the
// header checksum where the mutation touches checksummed bytes, so
// the rejection under test is the FRAMING rule, not the checksum.
func TestIPv4ParseFailClosed(t *testing.T) {
	valid, err := EncodeIPv4Datagram(testStackAddr, testPeerAddr, 64, 6, []byte{0x01, 0x02})
	if err != nil {
		t.Fatalf("encode baseline: %v", err)
	}
	cases := []struct {
		name string
		wire func() []byte
		want string
	}{
		{"truncated", func() []byte { return valid[:10] }, "shorter"},
		{"version6", func() []byte {
			w := cloneDatagram(valid)
			w[0] = 0x65
			return w
		}, "ip version 6"},
		{"ihl4", func() []byte {
			w := cloneDatagram(valid)
			w[0] = 0x44
			rechecksum(w)
			return w
		}, "below the 20-byte minimum"},
		{"ihl-exceeds", func() []byte {
			w := cloneDatagram(valid)
			w[0] = 0x46 // header length 24 > the 22-byte datagram
			return w
		}, "exceeds the"},
		{"length-mismatch", func() []byte {
			// Drop the trailing payload byte: the total length field
			// still says 22.
			return valid[:len(valid)-1]
		}, "does not match"},
		{"length-below-header", func() []byte {
			w := cloneDatagram(valid)
			binary.BigEndian.PutUint16(w[2:4], 10)
			rechecksum(w)
			return w
		}, "below the header length"},
		{"bad-ip-checksum", func() []byte {
			w := cloneDatagram(valid)
			w[8] ^= 0xFF // corrupt TTL without re-deriving
			return w
		}, "ip header checksum invalid"},
		{"mf-set", func() []byte {
			w := cloneDatagram(valid)
			w[6] |= 0x20
			rechecksum(w)
			return w
		}, "fragmented datagram"},
		{"fragment-offset", func() []byte {
			w := cloneDatagram(valid)
			binary.BigEndian.PutUint16(w[6:8], 1)
			rechecksum(w)
			return w
		}, "fragmented datagram"},
	}
	for _, tc := range cases {
		_, err := ParseIPv4Datagram(tc.wire())
		if err == nil {
			t.Errorf("%s: parse succeeded, want rejection", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

// cloneDatagram copies a wire datagram for in-place mutation.
func cloneDatagram(wire []byte) []byte {
	out := make([]byte, len(wire))
	copy(out, wire)
	return out
}

// rechecksum recomputes the header checksum of an in-place header
// (the tests mutate fields and keep the datagram otherwise valid).
func rechecksum(wire []byte) {
	binary.BigEndian.PutUint16(wire[10:12], 0)
	binary.BigEndian.PutUint16(wire[10:12], IPv4Checksum(wire[:ipv4HeaderLen]))
}

// TestEncodeIPv4DatagramErrors pins the encode-side guardrails.
func TestEncodeIPv4DatagramErrors(t *testing.T) {
	addr6 := netip.AddrFrom16([16]byte{1})
	if _, err := EncodeIPv4Datagram(addr6, testPeerAddr, 64, 6, nil); err == nil {
		t.Error("IPv6 source accepted, want rejection")
	}
	if _, err := EncodeIPv4Datagram(testStackAddr, addr6, 64, 6, nil); err == nil {
		t.Error("IPv6 destination accepted, want rejection")
	}
	huge := make([]byte, 65535-ipv4HeaderLen+1)
	if _, err := EncodeIPv4Datagram(testStackAddr, testPeerAddr, 64, 6, huge); err == nil {
		t.Error("oversized payload accepted, want rejection")
	}
	// The ceiling itself (65535-20 payload bytes) must encode cleanly.
	if _, err := EncodeIPv4Datagram(testStackAddr, testPeerAddr, 64, 6, huge[:len(huge)-1]); err != nil {
		t.Errorf("ceiling payload rejected: %v", err)
	}
}

// TestTCPChecksumRoundTrip exercises the embed/validate pair through
// the shared TCP codec (the driver's exact composition), in both
// wire directions.
func TestTCPChecksumRoundTrip(t *testing.T) {
	dirs := []struct {
		name     string
		src, dst netip.Addr
	}{
		{"stack-to-peer", testStackAddr, testPeerAddr},
		{"peer-to-stack", testPeerAddr, testStackAddr},
	}
	for _, dir := range dirs {
		segment, err := EncodeTCPSegment(TCPSegment{
			SrcPort: 1234, DstPort: 8080, Seq: 1, Ack: 2,
			Flags: FlagACK, Window: 65535, Payload: []byte{0x01, 0x02, 0x03},
		}, nil)
		if err != nil {
			t.Fatalf("%s: encode: %v", dir.name, err)
		}
		checksum, err := TCPChecksum(dir.src, dir.dst, segment)
		if err != nil {
			t.Fatalf("%s: checksum: %v", dir.name, err)
		}
		binary.BigEndian.PutUint16(segment[ChecksumOffset:ChecksumOffset+2], checksum)
		if err = VerifyTCPChecksum(dir.src, dir.dst, segment); err != nil {
			t.Errorf("%s: validation failed: %v", dir.name, err)
		}
		// One corrupted payload byte must fail validation.
		corrupted := cloneDatagram(segment)
		corrupted[len(corrupted)-1] ^= 0xFF
		if err = VerifyTCPChecksum(dir.src, dir.dst, corrupted); err == nil {
			t.Errorf("%s: corrupted segment validated", dir.name)
		}
	}
}

// TestTCPChecksumErrors pins the guardrails of the TCP checksum pair.
func TestTCPChecksumErrors(t *testing.T) {
	addr6 := netip.AddrFrom16([16]byte{1})
	if _, err := TCPChecksum(addr6, testPeerAddr, []byte{1, 2, 3}); err == nil {
		t.Error("IPv6 source accepted, want rejection")
	}
	if err := VerifyTCPChecksum(testStackAddr, addr6, []byte{1, 2, 3}); err == nil {
		t.Error("IPv6 destination accepted, want rejection")
	}
	// A segment shorter than the fixed TCP header cannot carry a
	// checksum field at the documented offset.
	short := make([]byte, 10)
	if _, err := TCPChecksum(testStackAddr, testPeerAddr, short); err == nil {
		t.Error("short segment accepted, want rejection")
	}
	// An oversized segment overflows the u16 length field.
	huge := make([]byte, 65536)
	if _, err := TCPChecksum(testStackAddr, testPeerAddr, huge); err == nil {
		t.Error("oversized segment accepted, want rejection")
	}
}

// TestPseudoHeaderLayout pins the RFC 9293 section 8.1 layout: source,
// destination, zero, protocol, length (big-endian).
func TestPseudoHeaderLayout(t *testing.T) {
	ph, err := pseudoHeader(testStackAddr, testPeerAddr, 6, 300)
	if err != nil {
		t.Fatalf("pseudoHeader: %v", err)
	}
	if len(ph) != 12 {
		t.Fatalf("pseudo-header length %d, want 12", len(ph))
	}
	want := []byte{
		0xC0, 0x00, 0x02, 0x65, // src
		0xC0, 0x00, 0x02, 0x66, // dst
		0x00,       // zero
		0x06,       // protocol TCP
		0x01, 0x2C, // length 300 (big-endian)
	}
	for i := range want {
		if ph[i] != want[i] {
			t.Errorf("pseudo-header byte %d: got %#02x, want %#02x", i, ph[i], want[i])
		}
	}
}
