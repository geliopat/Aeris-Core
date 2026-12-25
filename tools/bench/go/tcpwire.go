// The TCP wire codec for the scripted benchmark peer (C.6b). The IP
// layer framing and the transport checksum ride the stack-under-test's
// own exported codec primitives (mipstack.IPPacket / ParseIPPacket /
// IPTransportChecksum - the mirror of the Rust harness composing the
// crate's primitives; the adapter is test scripting, not product).
//
// What lives HERE is the TCP header codec itself: mipstack keeps its
// TCP wire format internal, so the peer encodes/decodes the fixed
// header and the options area by hand (RFC 9293 section 3). The
// sequence semantics live in peer.go; the wire mapping lives in the
// per-stack driver.
//
// Lessons carried from the C.6a Rust harness (journal 25.12):
//   - the options area must end on a 4-byte boundary (NOP padding);
//   - a pure ACK carries NO sequence space (it rides above the SYN's
//     sequence byte);
//   - the data offset counts the fixed header + options in 4-byte
//     units.
package main

import (
	"encoding/binary"
	"fmt"
)

// TCP flags (RFC 9293 section 3.1).
const (
	FlagFIN = 1 << 0
	FlagSYN = 1 << 1
	FlagRST = 1 << 2
	FlagPSH = 1 << 3
	FlagACK = 1 << 4
)

// Flags renders the flag byte for diagnostics.
func Flags(f byte) string {
	out := ""
	if f&FlagFIN != 0 {
		out += "F"
	}
	if f&FlagSYN != 0 {
		out += "S"
	}
	if f&FlagRST != 0 {
		out += "R"
	}
	if f&FlagPSH != 0 {
		out += "P"
	}
	if f&FlagACK != 0 {
		out += "A"
	}
	if out == "" {
		out = "-"
	}
	return out
}

// TCPOptions is the parsed options area of a segment (the peer only
// needs the MSS value; everything else is tolerated and ignored -
// fail-closed applies to the SEMANTICS, not to option unknowns).
type TCPOptions struct {
	// MSS is the advertised maximum segment size, or false when the
	// segment carried no MSS option.
	MSS uint32
	// HasMSS reports whether MSS was present.
	HasMSS bool
}

// TCPSegment is one decoded TCP segment (header fields + payload).
type TCPSegment struct {
	// SrcPort is the source port.
	SrcPort uint16
	// DstPort is the destination port.
	DstPort uint16
	// Seq is the sequence number.
	Seq uint32
	// Ack is the acknowledgment number.
	Ack uint32
	// Flags is the flag byte (see the Flag* constants).
	Flags byte
	// Window is the advertised receive window.
	Window uint16
	// Payload is the segment data (after the options area).
	Payload []byte
	// Options is the parsed options area.
	Options TCPOptions
}

// minTCPHeader is the fixed header size in bytes (RFC 9293).
const minTCPHeader = 20

// ParseTCPSegment decodes one TCP segment (the IP payload). It is
// fail-closed on framing: a truncated or mis-sized header is an
// error. The checksum is NOT validated here (the wire mapping owns
// that; see the driver).
func ParseTCPSegment(segment []byte) (TCPSegment, error) {
	if len(segment) < minTCPHeader {
		return TCPSegment{}, fmt.Errorf("tcp segment %d bytes shorter than the %d-byte fixed header",
			len(segment), minTCPHeader)
	}
	doff := int(segment[12]>>4) * 4
	if doff < minTCPHeader {
		return TCPSegment{}, fmt.Errorf("tcp data offset %d below the %d-byte minimum",
			segment[12]>>4, minTCPHeader)
	}
	if doff > len(segment) {
		return TCPSegment{}, fmt.Errorf("tcp data offset %d exceeds the %d-byte segment",
			doff, len(segment))
	}
	parsed := TCPSegment{
		SrcPort: binary.BigEndian.Uint16(segment[0:2]),
		DstPort: binary.BigEndian.Uint16(segment[2:4]),
		Seq:     binary.BigEndian.Uint32(segment[4:8]),
		Ack:     binary.BigEndian.Uint32(segment[8:12]),
		Flags:   segment[13],
		Window:  binary.BigEndian.Uint16(segment[14:16]),
		Payload: segment[doff:],
	}
	// The options area: [20, doff). The peer needs MSS only; unknown
	// options are skipped by their length byte (NOP/EOL carry none).
	options := segment[20:doff]
	for len(options) > 0 {
		kind := options[0]
		switch {
		case kind == 0: // End of option list.
			return parsed, nil
		case kind == 1: // NOP.
			options = options[1:]
			continue
		}
		if len(options) < 2 {
			return TCPSegment{}, fmt.Errorf("truncated tcp option kind %d", kind)
		}
		length := int(options[1])
		if length < 2 || length > len(options) {
			return TCPSegment{}, fmt.Errorf("tcp option kind %d length %d out of bounds",
				kind, length)
		}
		if kind == 2 && length == 4 { // MSS (RFC 9293 section 3.2).
			parsed.Options.MSS = uint32(binary.BigEndian.Uint16(options[2:4]))
			parsed.Options.HasMSS = true
		}
		options = options[length:]
	}
	return parsed, nil
}

// EncodeTCPSegment encodes one segment into a fresh buffer: the fixed
// header, the options area (already 4-byte aligned by the caller's
// option bytes), and the payload. The checksum field is left ZERO -
// the wire mapping fills it with the stack's own pseudo-header
// checksum primitive.
func EncodeTCPSegment(seg TCPSegment, options []byte) ([]byte, error) {
	if len(options)%4 != 0 {
		return nil, fmt.Errorf("tcp options area %d bytes is not 4-byte aligned", len(options))
	}
	doff := (minTCPHeader + len(options)) / 4
	if doff > 15 {
		return nil, fmt.Errorf("tcp data offset %d exceeds the 15-unit ceiling", doff)
	}
	encoded := make([]byte, doff*4+len(seg.Payload))
	binary.BigEndian.PutUint16(encoded[0:2], seg.SrcPort)
	binary.BigEndian.PutUint16(encoded[2:4], seg.DstPort)
	binary.BigEndian.PutUint32(encoded[4:8], seg.Seq)
	binary.BigEndian.PutUint32(encoded[8:12], seg.Ack)
	encoded[12] = byte(doff) << 4
	encoded[13] = seg.Flags
	binary.BigEndian.PutUint16(encoded[14:16], seg.Window)
	// encoded[16:18] stays zero (checksum placeholder).
	// encoded[18:20] stays zero (urgent pointer).
	copy(encoded[20:], options)
	copy(encoded[doff*4:], seg.Payload)
	return encoded, nil
}

// EncodeMSSOption encodes the MSS option (kind 2, length 4) padded
// with NOPs to the 4-byte boundary (the C.6a lesson: the options area
// must end aligned; the data offset counts 4-byte units).
func EncodeMSSOption(mss uint32) []byte {
	option := make([]byte, 0, 8)
	option = append(option, 2, 4)
	option = binary.BigEndian.AppendUint16(option, uint16(mss))
	// MSS is 4 bytes: already aligned; the padding branch exists for
	// callers composing larger option sets.
	for len(option)%4 != 0 {
		option = append(option, 1) // NOP.
	}
	return option
}

// ChecksumOffset is the byte offset of the TCP checksum field within
// the segment (the pseudo-header math zeroes it before folding).
const ChecksumOffset = 16
