// The IPv4 wire codec for the scripted benchmark peer (C.6c). It is
// HAND-ROLLED for harness self-containment: the gvisor fork's own
// header package is deliberately NOT used, so the harness keeps one
// symmetric wire builder for every stack-under-test (the C.6b lesson:
// sender and receiver sides share the codec). The mipstack line keeps
// riding the stack's exported primitives (C.6b contract); this codec
// serves the gvisor line and any future line whose stack does not
// export a wire codec.
//
// Scope (the clean-channel contract, journal 25.12):
//
//   - 20-byte IPv4 header WITHOUT options on the encode side (the
//     harness never sends options); the decode side accepts options
//     (IHL >= 5, RFC faithfulness) but the checksum still covers the
//     whole header;
//   - NO fragmentation: MF set or a nonzero fragment offset is a
//     fail-closed error (the workload guardrail mss <= 1460 keeps one
//     unfragmented datagram per segment; a fragment here is a
//     harness/product bug the run must surface);
//   - exact-length datagrams: the total length field must equal the
//     datagram length (no padding tolerated);
//   - the ID field is pinned to 0 on encode (determinism; gvisor does
//     not inspect it for unfragmented datagrams).
//
// Checksums follow RFC 1071 (one's-complement 16-bit fold) and the
// TCP pseudo-header of RFC 9293 section 8.1.
package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// ipv4HeaderLen is the fixed IPv4 header size in bytes (RFC 791).
const ipv4HeaderLen = 20

// ipv4Version is the only IP version the harness codec accepts.
const ipv4Version = 4

// IPv4Datagram is one decoded IPv4 datagram (header fields + payload).
type IPv4Datagram struct {
	// TOS is the differentiated-services field.
	TOS uint8
	// TotalLength is the datagram length (header + payload).
	TotalLength uint16
	// ID is the identification field.
	ID uint16
	// Flags is the flags byte (the harness rejects MF).
	Flags uint8
	// FragmentOffset is the fragment offset in 8-byte units (the
	// harness rejects any nonzero value).
	FragmentOffset uint16
	// TTL is the time-to-live field.
	TTL uint8
	// Protocol is the encapsulated protocol number (6 = TCP).
	Protocol uint8
	// Checksum is the header checksum as received (validated by the
	// parser; the fold over the header including the field is zero).
	Checksum uint16
	// Src is the source address (always IPv4 on this codec).
	Src netip.Addr
	// Dst is the destination address (always IPv4 on this codec).
	Dst netip.Addr
	// Payload is the datagram payload (after the header; borrowed -
	// the caller owns the wire bytes' lifetime).
	Payload []byte
}

// ParseIPv4Datagram decodes one wire datagram. It is fail-closed on
// every framing violation: truncation, wrong version, short header,
// length mismatch, bad header checksum, fragmentation. The transport
// protocol is NOT validated here (the driver owns that check, the
// mirror of the mipstack line).
func ParseIPv4Datagram(wire []byte) (IPv4Datagram, error) {
	if len(wire) < ipv4HeaderLen {
		return IPv4Datagram{}, fmt.Errorf("ipv4 datagram %d bytes shorter than the %d-byte minimum",
			len(wire), ipv4HeaderLen)
	}
	version := wire[0] >> 4
	if version != ipv4Version {
		return IPv4Datagram{}, fmt.Errorf("ip version %d, expected %d", version, ipv4Version)
	}
	ihl := int(wire[0]&0x0f) * 4
	if ihl < ipv4HeaderLen {
		return IPv4Datagram{}, fmt.Errorf("ip header length %d below the %d-byte minimum",
			wire[0]&0x0f, ipv4HeaderLen)
	}
	if ihl > len(wire) {
		return IPv4Datagram{}, fmt.Errorf("ip header length %d exceeds the %d-byte datagram",
			ihl, len(wire))
	}
	totalLength := binary.BigEndian.Uint16(wire[2:4])
	if int(totalLength) < ihl {
		return IPv4Datagram{}, fmt.Errorf("ip total length %d below the header length %d",
			totalLength, ihl)
	}
	if int(totalLength) != len(wire) {
		return IPv4Datagram{}, fmt.Errorf("ip total length %d does not match the %d-byte datagram",
			totalLength, len(wire))
	}
	// The header checksum: the fold over the whole header (including
	// the checksum field) complements to zero (RFC 1071 validation
	// rule: the sum with the field included is all-ones).
	if fold := checksumFoldAndComplement(wire[:ihl]); fold != 0 {
		return IPv4Datagram{}, fmt.Errorf("ip header checksum invalid (fold %04x)", fold)
	}
	flagsAndOffset := binary.BigEndian.Uint16(wire[6:8])
	flags := byte(flagsAndOffset >> 8)
	fragmentOffset := flagsAndOffset & 0x1FFF
	// No fragmentation on the clean channel: MF (the 0x20 bit of the
	// flags byte) or a nonzero offset is a harness/product bug.
	if flags&0x20 != 0 || fragmentOffset != 0 {
		return IPv4Datagram{}, fmt.Errorf("fragmented datagram (flags %02x offset %d) on the clean channel",
			flags, fragmentOffset)
	}
	return IPv4Datagram{
		TOS:            wire[1],
		TotalLength:    totalLength,
		ID:             binary.BigEndian.Uint16(wire[4:6]),
		Flags:          flags,
		FragmentOffset: fragmentOffset,
		TTL:            wire[8],
		Protocol:       wire[9],
		Checksum:       binary.BigEndian.Uint16(wire[10:12]),
		Src:            netip.AddrFrom4([4]byte{wire[12], wire[13], wire[14], wire[15]}),
		Dst:            netip.AddrFrom4([4]byte{wire[16], wire[17], wire[18], wire[19]}),
		Payload:        wire[ihl:totalLength],
	}, nil
}

// EncodeIPv4Datagram encodes one datagram: the 20-byte header (no
// options, ID 0, no fragmentation) plus the payload, with the header
// checksum computed. src/dst must be IPv4 addresses; the payload is
// capped at the 65535-byte datagram ceiling. The datagram is returned
// fresh (the caller owns it).
func EncodeIPv4Datagram(src, dst netip.Addr, ttl, protocol uint8, payload []byte) ([]byte, error) {
	if !src.Is4() || !dst.Is4() {
		return nil, fmt.Errorf("ipv4 codec requires IPv4 addresses (src %s, dst %s)", src, dst)
	}
	if len(payload) > 65535-ipv4HeaderLen {
		return nil, fmt.Errorf("payload %d bytes exceeds the %d-byte datagram ceiling",
			len(payload), 65535-ipv4HeaderLen)
	}
	header := make([]byte, ipv4HeaderLen)
	header[0] = byte(ipv4Version)<<4 | 5 // version + IHL (no options)
	// header[1] stays zero (TOS).
	binary.BigEndian.PutUint16(header[2:4], uint16(ipv4HeaderLen+len(payload)))
	// header[4:6] stays zero (ID pinned by the contract).
	// header[6:8] stays zero (flags + fragment offset).
	header[8] = ttl
	header[9] = protocol
	copy(header[12:16], src.AsSlice())
	copy(header[16:20], dst.AsSlice())
	// The checksum field stays zero while folding; the result is
	// stored at offset 10.
	checksum := checksumFoldAndComplement(header)
	binary.BigEndian.PutUint16(header[10:12], checksum)

	datagram := make([]byte, 0, ipv4HeaderLen+len(payload))
	datagram = append(datagram, header...)
	datagram = append(datagram, payload...)
	return datagram, nil
}

// IPv4Checksum returns the one's-complement checksum of the header
// bytes (the checksum field must be zero in the input; the caller
// composes the field afterwards).
func IPv4Checksum(header []byte) uint16 {
	return checksumFoldAndComplement(header)
}

// pseudoHeader builds the TCP pseudo-header (RFC 9293 section 8.1):
// source address, destination address, zero byte, protocol byte, and
// the TCP segment length. src/dst must be IPv4 addresses.
func pseudoHeader(src, dst netip.Addr, protocol uint8, segmentLen int) ([]byte, error) {
	if !src.Is4() || !dst.Is4() {
		return nil, fmt.Errorf("pseudo-header requires IPv4 addresses (src %s, dst %s)", src, dst)
	}
	if segmentLen < 0 || segmentLen > 65535 {
		return nil, fmt.Errorf("tcp segment length %d out of the u16 range", segmentLen)
	}
	ph := make([]byte, 12)
	copy(ph[0:4], src.AsSlice())
	copy(ph[4:8], dst.AsSlice())
	// ph[8] stays zero; ph[9] is the protocol.
	ph[9] = protocol
	binary.BigEndian.PutUint16(ph[10:12], uint16(segmentLen))
	return ph, nil
}

// TCPChecksum computes the TCP checksum to EMBED into the segment:
// the fold runs over the pseudo-header plus the segment with the
// checksum field treated as zero (the caller must leave the field
// zero in the input, the mirror of the mipstack line's contract).
func TCPChecksum(src, dst netip.Addr, segment []byte) (uint16, error) {
	ph, err := pseudoHeader(src, dst, 6, len(segment))
	if err != nil {
		return 0, err
	}
	// Fold over a scratch copy so the caller's segment is never
	// mutated (the checksum field is treated as zero regardless).
	scratch := make([]byte, 0, len(ph)+len(segment))
	scratch = append(scratch, ph...)
	scratch = append(scratch, segment...)
	// The field at 12+ChecksumOffset must be zero for the fold.
	fieldAt := len(ph) + ChecksumOffset
	if fieldAt+2 > len(scratch) {
		return 0, fmt.Errorf("tcp segment %d bytes too short for the fixed header", len(segment))
	}
	scratch[fieldAt] = 0
	scratch[fieldAt+1] = 0
	return checksumFoldAndComplement(scratch), nil
}

// VerifyTCPChecksum validates one received segment: the fold over the
// pseudo-header plus the WHOLE segment (checksum field included)
// complements to zero (RFC 1071 validation rule: the sum with the
// field included is all-ones). src/dst are the segment's addresses as
// they appear in the IP header.
func VerifyTCPChecksum(src, dst netip.Addr, segment []byte) error {
	ph, err := pseudoHeader(src, dst, 6, len(segment))
	if err != nil {
		return err
	}
	foldArea := make([]byte, 0, len(ph)+len(segment))
	foldArea = append(foldArea, ph...)
	foldArea = append(foldArea, segment...)
	if fold := checksumFoldAndComplement(foldArea); fold != 0 {
		return fmt.Errorf("tcp checksum invalid (fold %04x)", fold)
	}
	return nil
}

// checksumFold is the RFC 1071 one's-complement sum (no complement):
// big-endian 16-bit words, an odd trailing byte shifted left by 8,
// carries folded back. Zero means a correctly checksummed area.
func checksumFold(data []byte) uint16 {
	var sum uint32
	n := len(data)
	i := 0
	for ; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if i < n {
		// Odd trailing byte: the low byte of a 16-bit word.
		sum += uint32(data[i]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return uint16(sum)
}

// checksumFoldAndComplement is the RFC 1071 checksum: the folded sum
// complemented.
func checksumFoldAndComplement(data []byte) uint16 {
	return ^checksumFold(data)
}
