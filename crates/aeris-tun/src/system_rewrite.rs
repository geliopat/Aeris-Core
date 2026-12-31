//! V6 (срез 12-48A; v6-релей — 12-48D): the System-stack header relay
//! — parity `rewriteIPv4TCP` / `resetIPv4TCP` / `rewriteIPv6TCP` /
//! `resetIPv6TCP` (sing-tun v0.4.30 `stack_system.go:583-619` /
//! `:454-497` / `:621-657` / `:539-581`, clean-room).
//!
//! The System stack carries a tunnelled TCP session with the HOST
//! KERNEL's stack: the app relays the frame with IP/TCP ADDRESSING
//! ONLY rewritten (sequence numbers, acknowledgements, flags and the
//! payload untouched — the kernel session and the client session share
//! them; `processIPv4TCP`/`processIPv6TCP` parity,
//! `stack_system.go:414-452` / `:499-537`), writes the frame back to
//! the TUN device, and the kernel delivers it to the app's own
//! listener (`acceptLoop` parity).
//!
//! Checksum discipline: the reference non-offload path maintains the
//! IPv4 header checksum and the TCP pseudo-header checksum INCREMENTALLY
//! (`SetSourceAddressWithChecksumUpdate` /
//! `SetSourcePortWithChecksumUpdate` — RFC 1071 §3); the Aeris relay
//! mirrors it with the `aeris_rips::checksum` helpers (`update_address`
//! / `update_u16` — the same forwarder pattern as the UDP loopback
//! reflection). IPv6 carries NO header checksum: the v6 relay
//! maintains the TCP pseudo-header only (16-byte address words —
//! `update_address` documents the v6 shape). The reference
//! `txChecksumOffload` branch (Windows offload: ports written raw,
//! checksum zeroed) is NOT mirrored: a correct on-wire checksum is
//! accepted by every receiver, and the Aeris forwarder posture
//! maintains checksums itself (forwarder module docs — "checksum
//! posture: selective"). Documented divergence.
//!
//! The RST builders mirror `resetIPv4TCP` / `resetIPv6TCP` EXACTLY,
//! including the reference zero-value spelling of the rebuilt headers
//! (v4: TOS/ID/flags/TTL = 0 — `header.IPv4Fields` zero value; v6:
//! TrafficClass/FlowLabel/HopLimit = 0 — `header.IPv6Fields` zero
//! value, `stack_system.go:545-550`): byte-for-byte parity beats a
//! "nicer" TTL/hop-limit here (D-26; the live behaviour is gated by
//! the live-run evidence, not by taste).
//!
//! The RST payload accounting mirrors the reference `TCP.Payload()`
//! (`internal/gtcpip/header/tcp.go:274-281`: `b[DataOffset():]` — the
//! VARIABLE header boundary): the seq/ack rule counts the bytes past
//! the data-offset boundary, NOT past a fixed 20 — an options-carrying
//! frame counts its options as header, not payload (срез 12-48D
//! alignment; the 12-48A spelling used the fixed boundary).

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use aeris_rips::checksum;
use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::ipv6::Ipv6Header;

// RFC 791 fixed-header offsets (the grammar parser validated the
// layout before any rewrite — the forwarder pattern).
const V4_SRC_OFF: usize = 12;
const V4_DST_OFF: usize = 16;
const V4_CHECKSUM_OFF: usize = 10;
const V4_IHL_OFFSET: usize = 0;
const V4_PROTOCOL_OFFSET: usize = 9;
const V4_TOTAL_LEN_OFFSET: usize = 2;
const V4_MIN_LEN: usize = 20;

// RFC 8200 fixed-header offsets (v6 — the 12-48D relay).
const V6_SRC_OFF: usize = 8;
const V6_DST_OFF: usize = 24;
const V6_PAYLOAD_LEN_OFF: usize = 4;
const V6_NEXT_HEADER_OFF: usize = 6;
const V6_MIN_LEN: usize = 40;

// TCP fixed-header offsets within the segment (RFC 793 §3.1).
const TCP_SRC_PORT_OFF: usize = 0;
const TCP_DST_PORT_OFF: usize = 2;
const TCP_SEQ_OFF: usize = 4;
const TCP_ACK_OFF: usize = 8;
const TCP_DATA_OFFSET_OFF: usize = 12;
const TCP_FLAGS_OFF: usize = 13;
const TCP_CHECKSUM_OFF: usize = 16;
const TCP_MIN_LEN: usize = 20;

// IANA protocol number (IPv4 header).
const PROTO_TCP: u8 = 6;

// TCP flag bits (RFC 793 §3.1).
const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;
const FLAG_ACK: u8 = 0x10;

/// Validation failures of the relay rewrite (fail-closed, D-35: the
/// caller counts and drops — AGENTS §2 no silent drops).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemRewriteError {
    /// The frame is shorter than the family header minimum.
    TooShort,
    /// The IPv4 grammar validation failed.
    InvalidIpv4,
    /// The IPv6 grammar validation failed (срез 12-48D).
    InvalidIpv6,
    /// The IP protocol is not TCP.
    NotTcp,
    /// The TCP header does not fit the frame (or the data offset is
    /// below the minimum).
    InvalidTcpHeader,
}

/// The addressing/flags view of one TCP frame — the dispatcher's input
/// grammar (срез 12-48C; family-generic from 12-48D): the relay branches
/// read the source/destination quadruple and the flags without
/// re-parsing (parity `processIPv4TCP`/`processIPv6TCP` read exactly
/// these fields — the reference projects both families onto
/// `netip.AddrPort`, `stack_system.go:414-452` / `:499-537`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpFrameView {
    /// The IP header length in bytes (the TCP header starts here; v4
    /// carries the options length, v6 is the fixed 40).
    pub header_len: usize,
    /// The source address.
    pub source: IpAddr,
    /// The destination address.
    pub destination: IpAddr,
    /// The source port.
    pub source_port: u16,
    /// The destination port.
    pub destination_port: u16,
    /// The flags byte (RST/ACK/SYN/FIN bits — the relay branches do
    /// not read the flags; the view exposes them for the counters).
    pub flags: u8,
}

/// Validate the frame grammar and project the dispatcher view
/// (fail-closed: `None` on any grammar failure — the caller counts
/// the drop, AGENTS §2 no silent drops). The family rides the version
/// nibble (parity `processPacket`'s `header.IPVersion` switch,
/// `stack_system.go:318-346`): 4 → the v4 grammar, 6 → the v6 grammar,
/// anything else → `None`.
#[must_use]
pub fn view_tcp_frame(frame: &[u8]) -> Option<TcpFrameView> {
    match frame.first()? >> 4 {
        4 => view_tcp_frame_v4(frame).ok(),
        6 => view_tcp_frame_v6(frame).ok(),
        _ => None,
    }
}

/// The v4 projection (the 12-48C shape; the version nibble dispatch
/// lives in [`view_tcp_frame`]).
fn view_tcp_frame_v4(frame: &[u8]) -> Result<TcpFrameView, SystemRewriteError> {
    let header_len = validated_tcp_layout(frame)?;
    Ok(TcpFrameView {
        header_len,
        source: Ipv4Addr::new(
            frame[V4_SRC_OFF],
            frame[V4_SRC_OFF + 1],
            frame[V4_SRC_OFF + 2],
            frame[V4_SRC_OFF + 3],
        )
        .into(),
        destination: Ipv4Addr::new(
            frame[V4_DST_OFF],
            frame[V4_DST_OFF + 1],
            frame[V4_DST_OFF + 2],
            frame[V4_DST_OFF + 3],
        )
        .into(),
        source_port: u16::from_be_bytes([
            frame[header_len + TCP_SRC_PORT_OFF],
            frame[header_len + TCP_SRC_PORT_OFF + 1],
        ]),
        destination_port: u16::from_be_bytes([
            frame[header_len + TCP_DST_PORT_OFF],
            frame[header_len + TCP_DST_PORT_OFF + 1],
        ]),
        flags: frame[header_len + TCP_FLAGS_OFF],
    })
}

/// The v6 projection (срез 12-48D): the fixed header carries the
/// addresses at the RFC 8200 offsets; the forwarder guarantees a clean
/// grammar at the dispatch boundary (the extension-header chain walk
/// rebuilds synthetic frames — forwarder `build_v6_synthetic`), so the
/// view reads the fixed layout directly.
fn view_tcp_frame_v6(frame: &[u8]) -> Result<TcpFrameView, SystemRewriteError> {
    let header_len = validated_tcp_layout_v6(frame)?;
    Ok(TcpFrameView {
        header_len,
        source: v6_addr_at(frame, V6_SRC_OFF),
        destination: v6_addr_at(frame, V6_DST_OFF),
        source_port: u16::from_be_bytes([
            frame[header_len + TCP_SRC_PORT_OFF],
            frame[header_len + TCP_SRC_PORT_OFF + 1],
        ]),
        destination_port: u16::from_be_bytes([
            frame[header_len + TCP_DST_PORT_OFF],
            frame[header_len + TCP_DST_PORT_OFF + 1],
        ]),
        flags: frame[header_len + TCP_FLAGS_OFF],
    })
}

/// The 16-byte v6 address word at `offset` (the validated grammar
/// bounds the frame — the copy cannot fail).
fn v6_addr_at(frame: &[u8], offset: usize) -> IpAddr {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&frame[offset..offset + 16]);
    Ipv6Addr::from(bytes).into()
}

/// Rewrite one IPv4/TCP frame's addressing for the forward leg
/// (parity `rewriteIPv4TCP`, `stack_system.go:583-619`): source →
/// `(new_source, new_source_port)`, destination →
/// `(new_destination, new_destination_port)`; the IPv4 header and TCP
/// pseudo-header checksums maintain incrementally. Sequence numbers,
/// acknowledgements, flags and the payload are UNTOUCHED (the kernel
/// session parity). In-place; on `Err` the frame is NOT partially
/// rewritten beyond the validated grammar (the checksums ride last —
/// a failed validation leaves the frame as-is).
pub fn rewrite_tcp(
    frame: &mut [u8],
    new_source: Ipv4Addr,
    new_source_port: u16,
    new_destination: Ipv4Addr,
    new_destination_port: u16,
) -> Result<(), SystemRewriteError> {
    let header_len = validated_tcp_layout(frame)?;
    let old_source = [
        frame[V4_SRC_OFF],
        frame[V4_SRC_OFF + 1],
        frame[V4_SRC_OFF + 2],
        frame[V4_SRC_OFF + 3],
    ];
    let old_destination = [
        frame[V4_DST_OFF],
        frame[V4_DST_OFF + 1],
        frame[V4_DST_OFF + 2],
        frame[V4_DST_OFF + 3],
    ];
    let new_source_bytes = new_source.octets();
    let new_destination_bytes = new_destination.octets();

    // IPv4 header checksum: incremental over the address words.
    let stored_ip_xsum = u16::from_be_bytes([frame[V4_CHECKSUM_OFF], frame[V4_CHECKSUM_OFF + 1]]);
    let mut ip_acc = !stored_ip_xsum;
    ip_acc = checksum::update_address(ip_acc, &old_source, &new_source_bytes)
        .ok_or(SystemRewriteError::InvalidIpv4)?;
    ip_acc = checksum::update_address(ip_acc, &old_destination, &new_destination_bytes)
        .ok_or(SystemRewriteError::InvalidTcpHeader)?;

    // TCP pseudo-header checksum: incremental over the address words
    // and the two port words (the reference non-offload path).
    let tcp_off = header_len;
    let stored_tcp_xsum = u16::from_be_bytes([
        frame[tcp_off + TCP_CHECKSUM_OFF],
        frame[tcp_off + TCP_CHECKSUM_OFF + 1],
    ]);
    let mut tcp_acc = !stored_tcp_xsum;
    tcp_acc = checksum::update_address(tcp_acc, &old_source, &new_source_bytes)
        .ok_or(SystemRewriteError::InvalidIpv4)?;
    tcp_acc = checksum::update_address(tcp_acc, &old_destination, &new_destination_bytes)
        .ok_or(SystemRewriteError::InvalidTcpHeader)?;
    let old_src_port = u16::from_be_bytes([
        frame[tcp_off + TCP_SRC_PORT_OFF],
        frame[tcp_off + TCP_SRC_PORT_OFF + 1],
    ]);
    let old_dst_port = u16::from_be_bytes([
        frame[tcp_off + TCP_DST_PORT_OFF],
        frame[tcp_off + TCP_DST_PORT_OFF + 1],
    ]);
    tcp_acc = checksum::update_u16(tcp_acc, old_src_port, new_source_port);
    tcp_acc = checksum::update_u16(tcp_acc, old_dst_port, new_destination_port);

    // Commit the rewrites (addresses, then ports, then the checksums —
    // the checksum words ride last so a mid-way failure never leaves
    // a half-updated checksum).
    frame[V4_SRC_OFF..V4_SRC_OFF + 4].copy_from_slice(&new_source_bytes);
    frame[V4_DST_OFF..V4_DST_OFF + 4].copy_from_slice(&new_destination_bytes);
    frame[tcp_off + TCP_SRC_PORT_OFF..tcp_off + TCP_SRC_PORT_OFF + 2]
        .copy_from_slice(&new_source_port.to_be_bytes());
    frame[tcp_off + TCP_DST_PORT_OFF..tcp_off + TCP_DST_PORT_OFF + 2]
        .copy_from_slice(&new_destination_port.to_be_bytes());
    frame[V4_CHECKSUM_OFF..V4_CHECKSUM_OFF + 2].copy_from_slice(&(!ip_acc).to_be_bytes());
    frame[tcp_off + TCP_CHECKSUM_OFF..tcp_off + TCP_CHECKSUM_OFF + 2]
        .copy_from_slice(&(!tcp_acc).to_be_bytes());
    Ok(())
}

/// Rewrite one IPv4/TCP frame's ADDRESSES only — the loopback branch
/// parity (срез 12-48C): `rewriteIPv4TCP` with both port-rewrite flags
/// false (`stack_system.go:432-440` — the destination matched a
/// `tun.loopback-address` entry: the source address becomes the
/// loopback address, the destination the original source, the ports
/// and the segment UNTOUCHED). Checksum discipline identical to
/// [`rewrite_tcp`] (incremental IPv4 header + TCP pseudo-header over
/// the address words; no port words move).
pub fn rewrite_tcp_addresses_only(
    frame: &mut [u8],
    new_source: Ipv4Addr,
    new_destination: Ipv4Addr,
) -> Result<(), SystemRewriteError> {
    let header_len = validated_tcp_layout(frame)?;
    let old_source = [
        frame[V4_SRC_OFF],
        frame[V4_SRC_OFF + 1],
        frame[V4_SRC_OFF + 2],
        frame[V4_SRC_OFF + 3],
    ];
    let old_destination = [
        frame[V4_DST_OFF],
        frame[V4_DST_OFF + 1],
        frame[V4_DST_OFF + 2],
        frame[V4_DST_OFF + 3],
    ];
    let new_source_bytes = new_source.octets();
    let new_destination_bytes = new_destination.octets();

    // IPv4 header checksum: incremental over the address words.
    let stored_ip_xsum = u16::from_be_bytes([frame[V4_CHECKSUM_OFF], frame[V4_CHECKSUM_OFF + 1]]);
    let mut ip_acc = !stored_ip_xsum;
    ip_acc = checksum::update_address(ip_acc, &old_source, &new_source_bytes)
        .ok_or(SystemRewriteError::InvalidIpv4)?;
    ip_acc = checksum::update_address(ip_acc, &old_destination, &new_destination_bytes)
        .ok_or(SystemRewriteError::InvalidTcpHeader)?;

    // TCP pseudo-header checksum: incremental over the ADDRESS words
    // only (the ports do not move — the reference port-flag-false
    // path).
    let tcp_acc;
    {
        let tcp_off = header_len;
        let stored_tcp_xsum = u16::from_be_bytes([
            frame[tcp_off + TCP_CHECKSUM_OFF],
            frame[tcp_off + TCP_CHECKSUM_OFF + 1],
        ]);
        let mut acc = !stored_tcp_xsum;
        acc = checksum::update_address(acc, &old_source, &new_source_bytes)
            .ok_or(SystemRewriteError::InvalidIpv4)?;
        acc = checksum::update_address(acc, &old_destination, &new_destination_bytes)
            .ok_or(SystemRewriteError::InvalidTcpHeader)?;
        tcp_acc = acc;
    }

    // Commit (addresses first, checksums last — the half-updated
    // checksum discipline of [`rewrite_tcp`]).
    frame[V4_SRC_OFF..V4_SRC_OFF + 4].copy_from_slice(&new_source_bytes);
    frame[V4_DST_OFF..V4_DST_OFF + 4].copy_from_slice(&new_destination_bytes);
    frame[V4_CHECKSUM_OFF..V4_CHECKSUM_OFF + 2].copy_from_slice(&(!ip_acc).to_be_bytes());
    let tcp_off = header_len;
    frame[tcp_off + TCP_CHECKSUM_OFF..tcp_off + TCP_CHECKSUM_OFF + 2]
        .copy_from_slice(&(!tcp_acc).to_be_bytes());
    Ok(())
}

/// Build the honest RST for an unrelayed TCP frame (parity
/// `resetIPv4TCP`, `stack_system.go:454-497`): addressing reversed,
/// ports swapped, the RST flag set with the reference's seq/ack rules
/// (ACK set → seq = orig ack; else ack = orig seq + payload length,
/// +1 per SYN/FIN byte), the rebuilt header carrying the reference
/// zero-value spelling (TOS/ID/flags/TTL = 0, `IPv4Fields` zero
/// value). `None` when the grammar does not validate (the caller
/// drops — counted).
#[must_use]
pub fn build_tcp_rst(original: &[u8]) -> Option<Vec<u8>> {
    let header_len = validated_tcp_layout(original).ok()?;
    let src_port = u16::from_be_bytes([
        original[header_len + TCP_SRC_PORT_OFF],
        original[header_len + TCP_SRC_PORT_OFF + 1],
    ]);
    let dst_port = u16::from_be_bytes([
        original[header_len + TCP_DST_PORT_OFF],
        original[header_len + TCP_DST_PORT_OFF + 1],
    ]);
    let seq = u32::from_be_bytes([
        original[header_len + TCP_SEQ_OFF],
        original[header_len + TCP_SEQ_OFF + 1],
        original[header_len + TCP_SEQ_OFF + 2],
        original[header_len + TCP_SEQ_OFF + 3],
    ]);
    let ack = u32::from_be_bytes([
        original[header_len + TCP_ACK_OFF],
        original[header_len + TCP_ACK_OFF + 1],
        original[header_len + TCP_ACK_OFF + 2],
        original[header_len + TCP_ACK_OFF + 3],
    ]);
    let flags = original[header_len + TCP_FLAGS_OFF];
    // The payload length: the reference counts the bytes past the
    // DATA-OFFSET boundary (`TCP.Payload()` = `b[DataOffset():]`,
    // `internal/gtcpip/header/tcp.go:274-281` — the VARIABLE header
    // boundary; an options-carrying frame counts its options as
    // header), clamped to the actual frame bytes (the trusted-local
    // posture; the declared length rides the total-length field).
    let data_offset_bytes = ((original[header_len + TCP_DATA_OFFSET_OFF] >> 4) as usize) * 4;
    let total_len = u16::from_be_bytes([
        original[V4_TOTAL_LEN_OFFSET],
        original[V4_TOTAL_LEN_OFFSET + 1],
    ]) as usize;
    let declared_payload = total_len.saturating_sub(header_len + data_offset_bytes);
    let actual_payload = original
        .len()
        .saturating_sub(header_len + data_offset_bytes);
    let payload_len = declared_payload.min(actual_payload);

    // Seq/ack rules (parity `resetIPv4TCP:473-485`).
    let (rst_flags, seq_num, ack_num) = if flags & FLAG_ACK != 0 {
        (FLAG_RST, ack, 0)
    } else {
        let mut ack_value = seq + payload_len as u32;
        if flags & FLAG_SYN != 0 {
            ack_value += 1;
        }
        if flags & FLAG_FIN != 0 {
            ack_value += 1;
        }
        (FLAG_RST | FLAG_ACK, 0, ack_value)
    };

    let mut out = vec![0u8; V4_MIN_LEN + TCP_MIN_LEN];
    // IPv4 header (the reference zero-value spelling: TOS/ID/flags/
    // TTL stay 0; total_len/protocol/addresses written).
    out[V4_IHL_OFFSET] = 0x45;
    out[V4_TOTAL_LEN_OFFSET..V4_TOTAL_LEN_OFFSET + 2]
        .copy_from_slice(&((V4_MIN_LEN + TCP_MIN_LEN) as u16).to_be_bytes());
    out[V4_PROTOCOL_OFFSET] = PROTO_TCP;
    let orig_dst = [
        original[V4_DST_OFF],
        original[V4_DST_OFF + 1],
        original[V4_DST_OFF + 2],
        original[V4_DST_OFF + 3],
    ];
    let orig_src = [
        original[V4_SRC_OFF],
        original[V4_SRC_OFF + 1],
        original[V4_SRC_OFF + 2],
        original[V4_SRC_OFF + 3],
    ];
    out[V4_SRC_OFF..V4_SRC_OFF + 4].copy_from_slice(&orig_dst);
    out[V4_DST_OFF..V4_DST_OFF + 4].copy_from_slice(&orig_src);
    // TCP header: reversed ports, the RST(+ACK) flags, the seq/ack
    // rules; the rest zero (parity: TCPFields zero value).
    let tcp = V4_MIN_LEN;
    out[tcp + TCP_SRC_PORT_OFF..tcp + TCP_SRC_PORT_OFF + 2]
        .copy_from_slice(&dst_port.to_be_bytes());
    out[tcp + TCP_DST_PORT_OFF..tcp + TCP_DST_PORT_OFF + 2]
        .copy_from_slice(&src_port.to_be_bytes());
    out[tcp + TCP_SEQ_OFF..tcp + TCP_SEQ_OFF + 4].copy_from_slice(&seq_num.to_be_bytes());
    out[tcp + TCP_ACK_OFF..tcp + TCP_ACK_OFF + 4].copy_from_slice(&ack_num.to_be_bytes());
    out[tcp + TCP_DATA_OFFSET_OFF] = 5 << 4;
    out[tcp + TCP_FLAGS_OFF] = rst_flags;

    // Checksums: TCP over the pseudo-header (the reference uses
    // TCPMinimumSize — the RST carries no payload), IPv4 over the
    // rebuilt header.
    let pseudo =
        checksum::pseudo_header_checksum(PROTO_TCP, &orig_dst, &orig_src, TCP_MIN_LEN as u16);
    let mut acc = checksum::sum_with(&out[tcp..tcp + TCP_CHECKSUM_OFF], pseudo);
    acc = checksum::sum_with(&out[tcp + TCP_CHECKSUM_OFF + 2..tcp + TCP_MIN_LEN], acc);
    out[tcp + TCP_CHECKSUM_OFF..tcp + TCP_CHECKSUM_OFF + 2].copy_from_slice(&(!acc).to_be_bytes());
    let ip_xsum = checksum::compute(&out[..V4_MIN_LEN]);
    out[V4_CHECKSUM_OFF..V4_CHECKSUM_OFF + 2].copy_from_slice(&ip_xsum.to_be_bytes());
    Some(out)
}

/// Rewrite one IPv6/TCP frame's addressing for the forward leg (parity
/// `rewriteIPv6TCP`, `stack_system.go:621-657`): the v6 mirror of
/// [`rewrite_tcp`] — the 16-byte address words and the TCP
/// pseudo-header checksum ONLY (IPv6 carries NO header checksum — the
/// reference `SetSourceAddress` rides WITHOUT the v4
/// `SetSourceAddressWithChecksumUpdate` companion). Sequence numbers,
/// acknowledgements, flags and the payload are UNTOUCHED; in-place;
/// on `Err` the frame is NOT partially rewritten beyond the validated
/// grammar.
pub fn rewrite_tcp_v6(
    frame: &mut [u8],
    new_source: Ipv6Addr,
    new_source_port: u16,
    new_destination: Ipv6Addr,
    new_destination_port: u16,
) -> Result<(), SystemRewriteError> {
    let header_len = validated_tcp_layout_v6(frame)?;
    let mut old_source = [0u8; 16];
    old_source.copy_from_slice(&frame[V6_SRC_OFF..V6_SRC_OFF + 16]);
    let mut old_destination = [0u8; 16];
    old_destination.copy_from_slice(&frame[V6_DST_OFF..V6_DST_OFF + 16]);
    let new_source_bytes = new_source.octets();
    let new_destination_bytes = new_destination.octets();

    // TCP pseudo-header checksum: incremental over the 16-byte address
    // words and the two port words (the reference non-offload path —
    // `UpdateChecksumPseudoHeaderAddress` / `SetSourcePortWithChecksumUpdate`).
    let tcp_off = header_len;
    let stored_tcp_xsum = u16::from_be_bytes([
        frame[tcp_off + TCP_CHECKSUM_OFF],
        frame[tcp_off + TCP_CHECKSUM_OFF + 1],
    ]);
    let mut tcp_acc = !stored_tcp_xsum;
    // Defensive: the validated grammar bounds the 16-byte words (the
    // equal even length holds by construction — the failure path never
    // rides, D-35 fail-closed spelling).
    tcp_acc = checksum::update_address(tcp_acc, &old_source, &new_source_bytes)
        .ok_or(SystemRewriteError::InvalidIpv6)?;
    tcp_acc = checksum::update_address(tcp_acc, &old_destination, &new_destination_bytes)
        .ok_or(SystemRewriteError::InvalidIpv6)?;
    let old_src_port = u16::from_be_bytes([
        frame[tcp_off + TCP_SRC_PORT_OFF],
        frame[tcp_off + TCP_SRC_PORT_OFF + 1],
    ]);
    let old_dst_port = u16::from_be_bytes([
        frame[tcp_off + TCP_DST_PORT_OFF],
        frame[tcp_off + TCP_DST_PORT_OFF + 1],
    ]);
    tcp_acc = checksum::update_u16(tcp_acc, old_src_port, new_source_port);
    tcp_acc = checksum::update_u16(tcp_acc, old_dst_port, new_destination_port);

    // Commit the rewrites (addresses, then ports, then the checksum —
    // the checksum word rides last so a mid-way failure never leaves
    // a half-updated checksum; the v4 discipline).
    frame[V6_SRC_OFF..V6_SRC_OFF + 16].copy_from_slice(&new_source_bytes);
    frame[V6_DST_OFF..V6_DST_OFF + 16].copy_from_slice(&new_destination_bytes);
    frame[tcp_off + TCP_SRC_PORT_OFF..tcp_off + TCP_SRC_PORT_OFF + 2]
        .copy_from_slice(&new_source_port.to_be_bytes());
    frame[tcp_off + TCP_DST_PORT_OFF..tcp_off + TCP_DST_PORT_OFF + 2]
        .copy_from_slice(&new_destination_port.to_be_bytes());
    frame[tcp_off + TCP_CHECKSUM_OFF..tcp_off + TCP_CHECKSUM_OFF + 2]
        .copy_from_slice(&(!tcp_acc).to_be_bytes());
    Ok(())
}

/// Rewrite one IPv6/TCP frame's ADDRESSES only — the loopback branch
/// parity (срез 12-48D): `rewriteIPv6TCP` with both port-rewrite flags
/// false (`stack_system.go:516-525` — the destination matched an
/// `inet6-loopback-address` entry: the source address becomes the
/// loopback address, the destination the original source, the ports
/// and the segment UNTOUCHED). Checksum discipline: the v6 mirror of
/// [`rewrite_tcp_addresses_only`] (pseudo-header over the address
/// words only; NO IP checksum — IPv6 carries none).
pub fn rewrite_tcp_addresses_only_v6(
    frame: &mut [u8],
    new_source: Ipv6Addr,
    new_destination: Ipv6Addr,
) -> Result<(), SystemRewriteError> {
    let header_len = validated_tcp_layout_v6(frame)?;
    let mut old_source = [0u8; 16];
    old_source.copy_from_slice(&frame[V6_SRC_OFF..V6_SRC_OFF + 16]);
    let mut old_destination = [0u8; 16];
    old_destination.copy_from_slice(&frame[V6_DST_OFF..V6_DST_OFF + 16]);
    let new_source_bytes = new_source.octets();
    let new_destination_bytes = new_destination.octets();

    // TCP pseudo-header checksum: incremental over the ADDRESS words
    // only (the ports do not move — the reference port-flag-false path).
    let tcp_acc;
    {
        let tcp_off = header_len;
        let stored_tcp_xsum = u16::from_be_bytes([
            frame[tcp_off + TCP_CHECKSUM_OFF],
            frame[tcp_off + TCP_CHECKSUM_OFF + 1],
        ]);
        let mut acc = !stored_tcp_xsum;
        acc = checksum::update_address(acc, &old_source, &new_source_bytes)
            .ok_or(SystemRewriteError::InvalidIpv6)?;
        acc = checksum::update_address(acc, &old_destination, &new_destination_bytes)
            .ok_or(SystemRewriteError::InvalidIpv6)?;
        tcp_acc = acc;
    }

    // Commit (addresses first, checksum last — the half-updated
    // checksum discipline of [`rewrite_tcp_v6`]).
    frame[V6_SRC_OFF..V6_SRC_OFF + 16].copy_from_slice(&new_source_bytes);
    frame[V6_DST_OFF..V6_DST_OFF + 16].copy_from_slice(&new_destination_bytes);
    let tcp_off = header_len;
    frame[tcp_off + TCP_CHECKSUM_OFF..tcp_off + TCP_CHECKSUM_OFF + 2]
        .copy_from_slice(&(!tcp_acc).to_be_bytes());
    Ok(())
}

/// Build the honest RST for an unrelayed IPv6/TCP frame (parity
/// `resetIPv6TCP`, `stack_system.go:539-581`): the v6 mirror of
/// [`build_tcp_rst`] — addressing reversed, ports swapped, the RST
/// flag set with the reference's seq/ack rules (the DATA-OFFSET payload
/// boundary), the rebuilt header carrying the reference zero-value
/// spelling (TrafficClass/FlowLabel/HopLimit = 0 — `IPv6Fields` zero
/// value) and NO IP checksum (IPv6 carries none — the reference sets
/// the TCP checksum only). `None` when the grammar does not validate
/// (the caller drops — counted).
#[must_use]
pub fn build_tcp_rst_v6(original: &[u8]) -> Option<Vec<u8>> {
    let header_len = validated_tcp_layout_v6(original).ok()?;
    let tcp_off = header_len;
    let src_port = u16::from_be_bytes([
        original[tcp_off + TCP_SRC_PORT_OFF],
        original[tcp_off + TCP_SRC_PORT_OFF + 1],
    ]);
    let dst_port = u16::from_be_bytes([
        original[tcp_off + TCP_DST_PORT_OFF],
        original[tcp_off + TCP_DST_PORT_OFF + 1],
    ]);
    let seq = u32::from_be_bytes([
        original[tcp_off + TCP_SEQ_OFF],
        original[tcp_off + TCP_SEQ_OFF + 1],
        original[tcp_off + TCP_SEQ_OFF + 2],
        original[tcp_off + TCP_SEQ_OFF + 3],
    ]);
    let ack = u32::from_be_bytes([
        original[tcp_off + TCP_ACK_OFF],
        original[tcp_off + TCP_ACK_OFF + 1],
        original[tcp_off + TCP_ACK_OFF + 2],
        original[tcp_off + TCP_ACK_OFF + 3],
    ]);
    let flags = original[tcp_off + TCP_FLAGS_OFF];
    // The payload length past the DATA-OFFSET boundary (the reference
    // `TCP.Payload()` = `b[DataOffset():]`), bounded by the declared
    // payload-length field and clamped to the actual frame bytes.
    let data_offset_bytes = ((original[tcp_off + TCP_DATA_OFFSET_OFF] >> 4) as usize) * 4;
    let declared_payload_len = u16::from_be_bytes([
        original[V6_PAYLOAD_LEN_OFF],
        original[V6_PAYLOAD_LEN_OFF + 1],
    ]) as usize;
    let declared_payload = declared_payload_len.saturating_sub(data_offset_bytes);
    let actual_payload = original.len().saturating_sub(tcp_off + data_offset_bytes);
    let payload_len = declared_payload.min(actual_payload);

    // Seq/ack rules (parity `resetIPv6TCP:558-570` — the v4 mirror).
    let (rst_flags, seq_num, ack_num) = if flags & FLAG_ACK != 0 {
        (FLAG_RST, ack, 0)
    } else {
        let mut ack_value = seq + payload_len as u32;
        if flags & FLAG_SYN != 0 {
            ack_value += 1;
        }
        if flags & FLAG_FIN != 0 {
            ack_value += 1;
        }
        (FLAG_RST | FLAG_ACK, 0, ack_value)
    };

    let mut out = vec![0u8; V6_MIN_LEN + TCP_MIN_LEN];
    // IPv6 header (the reference zero-value spelling: TrafficClass/
    // FlowLabel/HopLimit stay 0 — `IPv6Fields` zero value; version 6
    // rides the first nibble; payload-length/next-header/addresses
    // written).
    out[0] = 0x60;
    out[V6_PAYLOAD_LEN_OFF..V6_PAYLOAD_LEN_OFF + 2]
        .copy_from_slice(&(TCP_MIN_LEN as u16).to_be_bytes());
    out[V6_NEXT_HEADER_OFF] = PROTO_TCP;
    let mut orig_dst = [0u8; 16];
    orig_dst.copy_from_slice(&original[V6_DST_OFF..V6_DST_OFF + 16]);
    let mut orig_src = [0u8; 16];
    orig_src.copy_from_slice(&original[V6_SRC_OFF..V6_SRC_OFF + 16]);
    out[V6_SRC_OFF..V6_SRC_OFF + 16].copy_from_slice(&orig_dst);
    out[V6_DST_OFF..V6_DST_OFF + 16].copy_from_slice(&orig_src);
    // TCP header: reversed ports, the RST(+ACK) flags, the seq/ack
    // rules; the rest zero (parity: TCPFields zero value).
    out[tcp_off + TCP_SRC_PORT_OFF..tcp_off + TCP_SRC_PORT_OFF + 2]
        .copy_from_slice(&dst_port.to_be_bytes());
    out[tcp_off + TCP_DST_PORT_OFF..tcp_off + TCP_DST_PORT_OFF + 2]
        .copy_from_slice(&src_port.to_be_bytes());
    out[tcp_off + TCP_SEQ_OFF..tcp_off + TCP_SEQ_OFF + 4].copy_from_slice(&seq_num.to_be_bytes());
    out[tcp_off + TCP_ACK_OFF..tcp_off + TCP_ACK_OFF + 4].copy_from_slice(&ack_num.to_be_bytes());
    out[tcp_off + TCP_DATA_OFFSET_OFF] = 5 << 4;
    out[tcp_off + TCP_FLAGS_OFF] = rst_flags;

    // Checksum: TCP over the v6 pseudo-header (the rebuilt addresses —
    // the reference reads the NEW header slices; TCPMinimumSize length
    // — the RST carries no payload). NO IP checksum (IPv6 carries
    // none — parity `resetIPv6TCP` without the v4 SetChecksum
    // companion).
    let pseudo =
        checksum::pseudo_header_checksum(PROTO_TCP, &orig_dst, &orig_src, TCP_MIN_LEN as u16);
    let mut acc = checksum::sum_with(&out[tcp_off..tcp_off + TCP_CHECKSUM_OFF], pseudo);
    acc = checksum::sum_with(
        &out[tcp_off + TCP_CHECKSUM_OFF + 2..tcp_off + TCP_MIN_LEN],
        acc,
    );
    out[tcp_off + TCP_CHECKSUM_OFF..tcp_off + TCP_CHECKSUM_OFF + 2]
        .copy_from_slice(&(!acc).to_be_bytes());
    Some(out)
}

/// Validate the IPv4/TCP layout and return the IPv4 header length
/// (the grammar guard shared by the rewrite and the RST builder — the
/// forwarder pattern: "the layout is validated by the parser before
/// any rewrite").
fn validated_tcp_layout(frame: &[u8]) -> Result<usize, SystemRewriteError> {
    if frame.len() < V4_MIN_LEN {
        return Err(SystemRewriteError::TooShort);
    }
    let header = Ipv4Header::parse(frame).map_err(|_| SystemRewriteError::InvalidIpv4)?;
    if header.protocol() != PROTO_TCP {
        return Err(SystemRewriteError::NotTcp);
    }
    let header_len = header.header_len();
    if frame.len() < header_len + TCP_MIN_LEN {
        return Err(SystemRewriteError::InvalidTcpHeader);
    }
    // The data offset guard (the reference operates on the fixed
    // fields only, but a sub-minimum data offset is a grammar failure
    // — fail-closed, D-35).
    let data_offset = (frame[header_len + TCP_DATA_OFFSET_OFF] >> 4) as usize;
    if data_offset < 5 {
        return Err(SystemRewriteError::InvalidTcpHeader);
    }
    Ok(header_len)
}

/// Validate the IPv6/TCP layout (срез 12-48D — the v6 mirror of
/// [`validated_tcp_layout`]): the rips parser validates the fixed
/// header (length, version, the declared payload bound); the forwarder
/// guarantees a clean grammar at the dispatch boundary (the extension
/// chain walk rebuilds synthetic frames), so the TCP header rides the
/// fixed-header end directly.
fn validated_tcp_layout_v6(frame: &[u8]) -> Result<usize, SystemRewriteError> {
    if frame.len() < V6_MIN_LEN {
        return Err(SystemRewriteError::TooShort);
    }
    Ipv6Header::parse(frame).map_err(|_| SystemRewriteError::InvalidIpv6)?;
    if frame[V6_NEXT_HEADER_OFF] != PROTO_TCP {
        return Err(SystemRewriteError::NotTcp);
    }
    if frame.len() < V6_MIN_LEN + TCP_MIN_LEN {
        return Err(SystemRewriteError::InvalidTcpHeader);
    }
    let data_offset = (frame[V6_MIN_LEN + TCP_DATA_OFFSET_OFF] >> 4) as usize;
    if data_offset < 5 {
        return Err(SystemRewriteError::InvalidTcpHeader);
    }
    Ok(V6_MIN_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic IPv4/TCP frame (20+20, no options): the given
    /// addressing/ports/flags/seq/ack and an optional payload.
    // The argument count mirrors the frame grammar field-by-field
    // (test-only builder; a struct would obscure the vectors).
    #[allow(clippy::too_many_arguments)]
    fn frame(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![0u8; 40 + payload.len()];
        // The TCP header starts at the IPv4 header boundary (20).
        const TCP_HDR: usize = V4_MIN_LEN;
        out[0] = 0x45;
        out[V4_TOTAL_LEN_OFFSET..V4_TOTAL_LEN_OFFSET + 2]
            .copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
        out[V4_PROTOCOL_OFFSET] = PROTO_TCP;
        out[V4_SRC_OFF..V4_SRC_OFF + 4].copy_from_slice(&src.octets());
        out[V4_DST_OFF..V4_DST_OFF + 4].copy_from_slice(&dst.octets());
        out[TCP_HDR + TCP_DATA_OFFSET_OFF] = 5 << 4;
        out[TCP_HDR + TCP_FLAGS_OFF] = flags;
        out[TCP_HDR + TCP_SRC_PORT_OFF..TCP_HDR + TCP_SRC_PORT_OFF + 2]
            .copy_from_slice(&src_port.to_be_bytes());
        out[TCP_HDR + TCP_DST_PORT_OFF..TCP_HDR + TCP_DST_PORT_OFF + 2]
            .copy_from_slice(&dst_port.to_be_bytes());
        out[TCP_HDR + TCP_SEQ_OFF..TCP_HDR + TCP_SEQ_OFF + 4].copy_from_slice(&seq.to_be_bytes());
        out[TCP_HDR + TCP_ACK_OFF..TCP_HDR + TCP_ACK_OFF + 4].copy_from_slice(&ack.to_be_bytes());
        // The TCP checksum over the pseudo-header (valid from the
        // start — the incremental maintenance mirrors a real frame).
        let pseudo = checksum::pseudo_header_checksum(
            PROTO_TCP,
            &src.octets(),
            &dst.octets(),
            20 + payload.len() as u16,
        );
        let mut acc = checksum::sum_with(&out[TCP_HDR..TCP_HDR + TCP_CHECKSUM_OFF], pseudo);
        acc = checksum::sum_with(
            &out[TCP_HDR + TCP_CHECKSUM_OFF + 2..TCP_HDR + TCP_MIN_LEN],
            acc,
        );
        acc = checksum::sum_with(payload, acc);
        out[TCP_HDR + TCP_CHECKSUM_OFF..TCP_HDR + TCP_CHECKSUM_OFF + 2]
            .copy_from_slice(&(!acc).to_be_bytes());
        // The IPv4 header checksum.
        let ip_xsum = checksum::compute(&out[..20]);
        out[10..12].copy_from_slice(&ip_xsum.to_be_bytes());
        out[40..].copy_from_slice(payload);
        out
    }

    fn verify_tcp_checksum(frame: &[u8]) -> bool {
        let pseudo = checksum::pseudo_header_checksum(
            PROTO_TCP,
            &frame[V4_SRC_OFF..V4_SRC_OFF + 4],
            &frame[V4_DST_OFF..V4_DST_OFF + 4],
            (frame.len() - 20) as u16,
        );
        // The stored checksum field rides INSIDE the summed segment:
        // a valid frame folds pseudo + segment (with the field) to
        // all-ones (the forwarder test pattern, forwarder.rs:1338).
        checksum::combine(pseudo, checksum::sum(&frame[20..])) == 0xffff
    }

    #[test]
    fn rewrite_swaps_addressing_and_keeps_the_segment_intact() {
        let src = Ipv4Addr::new(192, 168, 1, 5);
        let dst = Ipv4Addr::new(198, 18, 0, 5);
        let mut original = frame(src, dst, 50000, 443, FLAG_SYN, 1000, 0, b"");
        let rewritten = original.clone();
        rewrite_tcp(
            &mut original,
            Ipv4Addr::new(198, 18, 0, 2),
            10000,
            Ipv4Addr::new(198, 18, 0, 1),
            51000,
        )
        .expect("rewrite");
        // Addressing + ports rewritten.
        assert_eq!(
            Ipv4Addr::new(
                original[V4_SRC_OFF],
                original[V4_SRC_OFF + 1],
                original[V4_SRC_OFF + 2],
                original[V4_SRC_OFF + 3]
            ),
            Ipv4Addr::new(198, 18, 0, 2)
        );
        assert_eq!(u16::from_be_bytes([original[20], original[21]]), 10000);
        assert_eq!(u16::from_be_bytes([original[22], original[23]]), 51000);
        // Seq/ack/flags/payload UNTOUCHED (the kernel-session parity).
        assert_eq!(&original[24..34], &rewritten[24..34]);
        assert_eq!(original[33], FLAG_SYN);
        // Both checksums valid after the incremental maintenance.
        assert!(checksum::verify(&original[..20]));
        assert!(verify_tcp_checksum(&original));
    }

    #[test]
    fn rewrite_payload_frames_keep_the_payload_bytes() {
        let mut original = frame(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(198, 18, 0, 9),
            40000,
            80,
            FLAG_ACK | 0x08,
            77,
            88,
            b"GET / HTTP/1.1\r\n\r\n",
        );
        rewrite_tcp(
            &mut original,
            Ipv4Addr::new(198, 18, 0, 2),
            12345,
            Ipv4Addr::new(198, 18, 0, 1),
            443,
        )
        .expect("rewrite");
        assert_eq!(&original[40..], b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(original[24..28], 77u32.to_be_bytes());
        assert_eq!(original[28..32], 88u32.to_be_bytes());
        assert!(verify_tcp_checksum(&original));
        assert!(checksum::verify(&original[..20]));
    }

    #[test]
    fn addresses_only_rewrite_touches_addresses_and_never_ports() {
        // The loopback branch shape (срез 12-48C): source → the
        // loopback address, destination → the original source; ports,
        // seq/ack/flags/payload UNTOUCHED (parity
        // `stack_system.go:432-440`).
        let src = Ipv4Addr::new(192, 168, 1, 5);
        let dst = Ipv4Addr::new(198, 18, 0, 1);
        let mut original = frame(src, dst, 50000, 443, FLAG_ACK, 1000, 2000, b"probe");
        let before_ports = original[20..24].to_vec();
        // The TCP head minus the checksum word (the rewrite maintains
        // it — bytes 36..38 excluded): seq/ack/data-offset/flags/
        // window.
        let before_head = original[24..36].to_vec();
        let before_payload = original[40..45].to_vec();
        let loopback = Ipv4Addr::new(198, 18, 0, 1);
        rewrite_tcp_addresses_only(&mut original, loopback, src).expect("rewrite");
        // Addresses rewritten.
        assert_eq!(
            Ipv4Addr::new(
                original[V4_SRC_OFF],
                original[V4_SRC_OFF + 1],
                original[V4_SRC_OFF + 2],
                original[V4_SRC_OFF + 3]
            ),
            loopback
        );
        assert_eq!(
            Ipv4Addr::new(
                original[V4_DST_OFF],
                original[V4_DST_OFF + 1],
                original[V4_DST_OFF + 2],
                original[V4_DST_OFF + 3]
            ),
            src
        );
        // Ports + seq/ack/flags/payload UNTOUCHED.
        assert_eq!(original[20..24], before_ports);
        assert_eq!(original[24..36], before_head);
        assert_eq!(original[40..45], before_payload);
        // Both checksums valid after the incremental maintenance.
        assert!(checksum::verify(&original[..20]));
        assert!(verify_tcp_checksum(&original));
    }

    #[test]
    fn addresses_only_rewrite_rejects_bad_grammar() {
        let mut short = [0u8; 10];
        assert_eq!(
            rewrite_tcp_addresses_only(&mut short, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            Err(SystemRewriteError::TooShort)
        );
    }

    #[test]
    fn rewrite_rejects_bad_grammar_fail_closed() {
        let src = Ipv4Addr::new(1, 2, 3, 4);
        let dst = Ipv4Addr::new(5, 6, 7, 8);
        // Too short.
        let mut short = [0u8; 10];
        assert_eq!(
            rewrite_tcp(&mut short, src, 1, dst, 2),
            Err(SystemRewriteError::TooShort)
        );
        // Not TCP (protocol 17).
        let mut udp_like = frame(src, dst, 1, 2, 0, 0, 0, b"");
        udp_like[V4_PROTOCOL_OFFSET] = 17;
        assert_eq!(
            rewrite_tcp(&mut udp_like, src, 1, dst, 2),
            Err(SystemRewriteError::NotTcp)
        );
        // Truncated TCP header (total_len = 20: the IP grammar passes,
        // the TCP header does not fit the frame).
        let mut truncated = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        assert_eq!(
            rewrite_tcp(&mut truncated, src, 1, dst, 2),
            Err(SystemRewriteError::InvalidTcpHeader)
        );
    }

    #[test]
    fn rst_builder_mirrors_the_reference_spelling() {
        let src = Ipv4Addr::new(192, 168, 1, 5);
        let dst = Ipv4Addr::new(198, 18, 0, 5);
        // A bare SYN (no ACK): ack = seq + 1 (SYN consumes a number).
        let original = frame(src, dst, 50000, 443, FLAG_SYN, 1000, 0, b"");
        let rst = build_tcp_rst(original.as_slice()).expect("built");
        assert_eq!(rst.len(), 40);
        // Addressing reversed, ports swapped.
        assert_eq!(
            Ipv4Addr::new(
                rst[V4_DST_OFF],
                rst[V4_DST_OFF + 1],
                rst[V4_DST_OFF + 2],
                rst[V4_DST_OFF + 3]
            ),
            src
        );
        assert_eq!(u16::from_be_bytes([rst[20], rst[21]]), 443);
        assert_eq!(u16::from_be_bytes([rst[22], rst[23]]), 50000);
        // RST+ACK flags, ack = 1000 + 0 + 1 (SYN), seq = 0 (zero value).
        assert_eq!(rst[33], FLAG_RST | FLAG_ACK);
        assert_eq!(u32::from_be_bytes([rst[24], rst[25], rst[26], rst[27]]), 0);
        assert_eq!(
            u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]),
            1001
        );
        // The reference zero-value spelling: TOS/ID/flags/TTL = 0.
        assert_eq!(rst[1], 0);
        assert_eq!(&rst[4..8], &[0, 0, 0, 0]);
        assert_eq!(rst[8], 0);
        // total_len = 40, protocol = 6, IHL = 5.
        assert_eq!(u16::from_be_bytes([rst[2], rst[3]]), 40);
        assert_eq!(rst[9], PROTO_TCP);
        assert_eq!(rst[0], 0x45);
        // Both checksums valid.
        assert!(checksum::verify(&rst[..20]));
        let pseudo = checksum::pseudo_header_checksum(PROTO_TCP, &src.octets(), &dst.octets(), 20);
        assert_eq!(checksum::combine(pseudo, checksum::sum(&rst[20..])), 0xffff);
    }

    #[test]
    fn rst_builder_ack_rule_and_payload_accounting() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(198, 18, 0, 7);
        // ACK set: seq = orig ack, ack = 0 (zero value).
        let original = frame(src, dst, 4000, 80, FLAG_ACK, 55, 66, b"abc");
        let rst = build_tcp_rst(original.as_slice()).expect("built");
        assert_eq!(rst[33], FLAG_RST);
        assert_eq!(u32::from_be_bytes([rst[24], rst[25], rst[26], rst[27]]), 66);
        assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 0);
        // No ACK, with payload + FIN: ack = seq + payload + 1 (FIN).
        let original = frame(src, dst, 4000, 80, FLAG_FIN, 55, 0, b"abcd");
        let rst = build_tcp_rst(original.as_slice()).expect("built");
        assert_eq!(rst[33], FLAG_RST | FLAG_ACK);
        assert_eq!(
            u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]),
            55 + 4 + 1
        );
    }

    #[test]
    fn rst_builder_rejects_bad_grammar() {
        assert!(build_tcp_rst(&[0u8; 10]).is_none());
        let mut not_tcp = frame(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(2, 2, 2, 2),
            1,
            2,
            0,
            0,
            0,
            b"",
        );
        not_tcp[V4_PROTOCOL_OFFSET] = 17;
        assert!(build_tcp_rst(&not_tcp).is_none());
    }

    #[test]
    fn view_projects_the_dispatcher_grammar() {
        let src = Ipv4Addr::new(192, 168, 1, 5);
        let dst = Ipv4Addr::new(198, 18, 0, 5);
        let original = frame(src, dst, 50000, 443, FLAG_SYN | FLAG_ACK, 1000, 0, b"");
        let view = view_tcp_frame(&original).expect("view");
        assert_eq!(view.header_len, 20);
        assert_eq!(view.source, IpAddr::V4(src));
        assert_eq!(view.destination, IpAddr::V4(dst));
        assert_eq!(view.source_port, 50000);
        assert_eq!(view.destination_port, 443);
        assert_eq!(view.flags, FLAG_SYN | FLAG_ACK);
        // Fail-closed на плохой грамматике (обе семьи + чужой nibble).
        assert!(view_tcp_frame(&[0u8; 10]).is_none());
        assert!(view_tcp_frame(&[0x50; 60]).is_none());
    }

    // ----- v6-грамматика (срез 12-48D) -----

    /// Свёрнутый v6/TCP фрейм (тест-билдер — зеркало v4-формы: фикс-
    /// заголовок 40 + TCP 20 + payload; TCP-чексумма по v6-
    /// псевдозаголовку вычислена; IP-чексуммы у v6 НЕТ).
    // Тест-билдер: параметры = адресация + сегмент (прецедент
    // aeris-tun тест-грамматик).
    #[allow(clippy::too_many_arguments)]
    fn frame_v6(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = TCP_MIN_LEN + payload.len();
        let mut out = vec![0u8; V6_MIN_LEN + payload_len];
        out[0] = 0x60; // версия 6 / TC / flow = 0
        out[V6_PAYLOAD_LEN_OFF..V6_PAYLOAD_LEN_OFF + 2]
            .copy_from_slice(&(payload_len as u16).to_be_bytes());
        out[V6_NEXT_HEADER_OFF] = PROTO_TCP;
        out[7] = 64; // hop limit
        out[V6_SRC_OFF..V6_SRC_OFF + 16].copy_from_slice(&src.octets());
        out[V6_DST_OFF..V6_DST_OFF + 16].copy_from_slice(&dst.octets());
        let tcp = V6_MIN_LEN;
        out[tcp + TCP_DATA_OFFSET_OFF] = 5 << 4;
        out[tcp + TCP_FLAGS_OFF] = flags;
        out[tcp + TCP_SRC_PORT_OFF..tcp + TCP_SRC_PORT_OFF + 2]
            .copy_from_slice(&src_port.to_be_bytes());
        out[tcp + TCP_DST_PORT_OFF..tcp + TCP_DST_PORT_OFF + 2]
            .copy_from_slice(&dst_port.to_be_bytes());
        out[tcp + TCP_SEQ_OFF..tcp + TCP_SEQ_OFF + 4].copy_from_slice(&seq.to_be_bytes());
        out[tcp + TCP_ACK_OFF..tcp + TCP_ACK_OFF + 4].copy_from_slice(&ack.to_be_bytes());
        // TCP-чексумма: псевдозаголовок (16-байтные адреса) + сегмент.
        let pseudo = checksum::pseudo_header_checksum(
            PROTO_TCP,
            &src.octets(),
            &dst.octets(),
            payload_len as u16,
        );
        let mut acc = checksum::sum_with(&out[tcp..tcp + TCP_CHECKSUM_OFF], pseudo);
        acc = checksum::sum_with(&out[tcp + TCP_CHECKSUM_OFF + 2..tcp + TCP_MIN_LEN], acc);
        acc = checksum::sum_with(payload, acc);
        out[tcp + TCP_CHECKSUM_OFF..tcp + TCP_CHECKSUM_OFF + 2]
            .copy_from_slice(&(!acc).to_be_bytes());
        out[V6_MIN_LEN + TCP_MIN_LEN..].copy_from_slice(payload);
        out
    }

    /// Проверка TCP-чексуммы v6-фрейма (stored-поле ВКЛЮЧЕНО —
    /// свёртка псевдозаголовка + сегмента даёт 0xffff).
    fn verify_tcp_checksum_v6(frame: &[u8]) -> bool {
        let pseudo = checksum::pseudo_header_checksum(
            PROTO_TCP,
            &frame[V6_SRC_OFF..V6_SRC_OFF + 16],
            &frame[V6_DST_OFF..V6_DST_OFF + 16],
            (frame.len() - V6_MIN_LEN) as u16,
        );
        checksum::combine(pseudo, checksum::sum(&frame[V6_MIN_LEN..])) == 0xffff
    }

    fn v6(value: &str) -> Ipv6Addr {
        value.parse().expect("v6 fixture")
    }

    #[test]
    fn v6_rewrite_swaps_addressing_and_keeps_the_segment_intact() {
        let src = v6("fd00::1");
        let dst = v6("fd00::2");
        let mut original = frame_v6(src, dst, 50000, 443, FLAG_SYN, 1000, 0, b"");
        let rewritten = original.clone();
        rewrite_tcp_v6(&mut original, v6("fd00::9"), 10000, v6("fd00::8"), 51000).expect("rewrite");
        // Адреса + порты переписаны.
        let mut src_after = [0u8; 16];
        src_after.copy_from_slice(&original[V6_SRC_OFF..V6_SRC_OFF + 16]);
        assert_eq!(Ipv6Addr::from(src_after), v6("fd00::9"));
        assert_eq!(
            u16::from_be_bytes([original[V6_MIN_LEN], original[V6_MIN_LEN + 1]]),
            10000
        );
        assert_eq!(
            u16::from_be_bytes([original[V6_MIN_LEN + 2], original[V6_MIN_LEN + 3]]),
            51000
        );
        // Seq/ack/флаги/payload НЕ тронуты (релей адресации).
        assert_eq!(
            &original[V6_MIN_LEN + 4..V6_MIN_LEN + 14],
            &rewritten[V6_MIN_LEN + 4..V6_MIN_LEN + 14]
        );
        assert_eq!(original[V6_MIN_LEN + 13], FLAG_SYN);
        // Чексумма целы (инкрементальная дисциплина; IP-чексуммы у
        // v6 нет — проверять нечего).
        assert!(verify_tcp_checksum_v6(&original));
    }

    #[test]
    fn v6_addresses_only_rewrite_touches_addresses_and_never_ports() {
        // Loopback-ветка v6 (паритет `stack_system.go:516-525`):
        // порты, seq/ack/флаги/payload НЕ ТРОНУТЫ.
        let src = v6("fd00::1");
        let dst = v6("fd00::5");
        let mut original = frame_v6(src, dst, 50000, 443, FLAG_ACK, 1000, 2000, b"probe");
        let before_ports = original[V6_MIN_LEN..V6_MIN_LEN + 4].to_vec();
        let before_head = original[V6_MIN_LEN + 4..V6_MIN_LEN + 16].to_vec();
        let before_payload = original[V6_MIN_LEN + 20..].to_vec();
        let loopback = v6("fd00::5");
        rewrite_tcp_addresses_only_v6(&mut original, loopback, src).expect("rewrite");
        let mut src_after = [0u8; 16];
        src_after.copy_from_slice(&original[V6_SRC_OFF..V6_SRC_OFF + 16]);
        assert_eq!(Ipv6Addr::from(src_after), loopback);
        let mut dst_after = [0u8; 16];
        dst_after.copy_from_slice(&original[V6_DST_OFF..V6_DST_OFF + 16]);
        assert_eq!(Ipv6Addr::from(dst_after), src);
        assert_eq!(original[V6_MIN_LEN..V6_MIN_LEN + 4], before_ports);
        assert_eq!(original[V6_MIN_LEN + 4..V6_MIN_LEN + 16], before_head);
        assert_eq!(original[V6_MIN_LEN + 20..], before_payload);
        assert!(verify_tcp_checksum_v6(&original));
    }

    #[test]
    fn v6_rst_builder_mirrors_the_reference_spelling() {
        let src = v6("fd00::1");
        let dst = v6("fd00::2");
        // Голый SYN (без ACK): ack = seq + 1 (SYN потребляет номер).
        let original = frame_v6(src, dst, 50000, 443, FLAG_SYN, 1000, 0, b"");
        let rst = build_tcp_rst_v6(original.as_slice()).expect("built");
        assert_eq!(rst.len(), 60);
        // Адреса развёрнуты, порты переставлены.
        let mut src_after = [0u8; 16];
        src_after.copy_from_slice(&rst[V6_SRC_OFF..V6_SRC_OFF + 16]);
        assert_eq!(Ipv6Addr::from(src_after), dst);
        let mut dst_after = [0u8; 16];
        dst_after.copy_from_slice(&rst[V6_DST_OFF..V6_DST_OFF + 16]);
        assert_eq!(Ipv6Addr::from(dst_after), src);
        assert_eq!(
            u16::from_be_bytes([rst[V6_MIN_LEN], rst[V6_MIN_LEN + 1]]),
            443
        );
        assert_eq!(
            u16::from_be_bytes([rst[V6_MIN_LEN + 2], rst[V6_MIN_LEN + 3]]),
            50000
        );
        // RST+ACK, ack = 1000 + 0 + 1 (SYN), seq = 0 (zero value).
        assert_eq!(rst[V6_MIN_LEN + 13], FLAG_RST | FLAG_ACK);
        assert_eq!(&rst[V6_MIN_LEN + 4..V6_MIN_LEN + 8], &[0, 0, 0, 0]);
        assert_eq!(
            u32::from_be_bytes([
                rst[V6_MIN_LEN + 8],
                rst[V6_MIN_LEN + 9],
                rst[V6_MIN_LEN + 10],
                rst[V6_MIN_LEN + 11]
            ]),
            1001
        );
        // Zero-value spelling эталона: версия 6, TC/flow = 0,
        // payload_len = 20, next_header = 6, hop limit = 0.
        assert_eq!(rst[0], 0x60);
        assert_eq!(&rst[1..4], &[0, 0, 0]);
        assert_eq!(u16::from_be_bytes([rst[4], rst[5]]), 20);
        assert_eq!(rst[6], PROTO_TCP);
        assert_eq!(rst[7], 0);
        // Чексумма TCP по псевдозаголовку (НОВЫЕ адреса — развёрнутые
        // оригинальные); IP-чексуммы у v6 нет.
        let pseudo = checksum::pseudo_header_checksum(PROTO_TCP, &dst.octets(), &src.octets(), 20);
        assert_eq!(
            checksum::combine(pseudo, checksum::sum(&rst[V6_MIN_LEN..])),
            0xffff
        );
    }

    #[test]
    fn v6_rst_options_accounting_uses_the_data_offset_boundary() {
        // Паритет `TCP.Payload()` = `b[DataOffset():]`: опции TCP —
        // ЗАГОЛОВОК, не payload (формула единая с v4 — 12-48D).
        let src = v6("fd00::1");
        let dst = v6("fd00::2");
        let mut original = frame_v6(src, dst, 4000, 80, FLAG_SYN, 55, 0, b"");
        // Опции 12 байт (data offset 8): фрейм 40 + 32 + 0.
        original.splice(
            V6_MIN_LEN + 20..V6_MIN_LEN + 20,
            std::iter::repeat_n(0u8, 12),
        );
        original[V6_MIN_LEN + 12] = 8 << 4;
        // Payload_len пересчитан (32 после фикс-заголовка).
        original[V6_PAYLOAD_LEN_OFF..V6_PAYLOAD_LEN_OFF + 2].copy_from_slice(&32u16.to_be_bytes());
        let rst = build_tcp_rst_v6(original.as_slice()).expect("built");
        // ACK-вычисление: 55 + 0 (опции НЕ payload) + 1 (SYN).
        assert_eq!(
            u32::from_be_bytes([
                rst[V6_MIN_LEN + 8],
                rst[V6_MIN_LEN + 9],
                rst[V6_MIN_LEN + 10],
                rst[V6_MIN_LEN + 11]
            ]),
            56
        );
    }

    #[test]
    fn v4_rst_options_accounting_uses_the_data_offset_boundary() {
        // То же для v4 (выравнивание формулы 12-48A → 12-48D).
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(198, 18, 0, 7);
        let mut original = frame(src, dst, 4000, 80, FLAG_SYN, 55, 0, b"");
        // Опции 8 байт (data offset 7): фрейм 20 + 28.
        original.splice(40..40, std::iter::repeat_n(0u8, 8));
        original[32] = 7 << 4;
        original[V4_TOTAL_LEN_OFFSET..V4_TOTAL_LEN_OFFSET + 2]
            .copy_from_slice(&48u16.to_be_bytes());
        let rst = build_tcp_rst(original.as_slice()).expect("built");
        // ACK: 55 + 0 (опции НЕ payload) + 1 (SYN).
        assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 56);
        // Заголовок RST — по-прежнему 40 байт (20 + 20: опции
        // оригинала НЕ переносятся — паритет TCPFields zero value).
        assert_eq!(rst.len(), 40);
    }

    #[test]
    fn v6_view_projects_the_dispatcher_grammar() {
        let src = v6("fd00::1");
        let dst = v6("fd00::2");
        let original = frame_v6(src, dst, 50000, 443, FLAG_SYN, 1000, 0, b"");
        let view = view_tcp_frame(&original).expect("view");
        assert_eq!(view.header_len, 40);
        assert_eq!(view.source, IpAddr::V6(src));
        assert_eq!(view.destination, IpAddr::V6(dst));
        assert_eq!(view.source_port, 50000);
        assert_eq!(view.destination_port, 443);
        assert_eq!(view.flags, FLAG_SYN);
    }

    #[test]
    fn v6_grammar_failures_close_fail_closed() {
        // Короткий фрейм.
        let mut short = [0u8; 10];
        short[0] = 0x60;
        assert_eq!(
            rewrite_tcp_v6(&mut short, v6("fd00::1"), 1, v6("fd00::2"), 2),
            Err(SystemRewriteError::TooShort)
        );
        // Не-TCP next header (UDP = 17).
        let mut udp_like = frame_v6(v6("fd00::1"), v6("fd00::2"), 1, 2, 0, 0, 0, b"");
        udp_like[V6_NEXT_HEADER_OFF] = 17;
        assert_eq!(
            rewrite_tcp_v6(&mut udp_like, v6("fd00::1"), 1, v6("fd00::2"), 2),
            Err(SystemRewriteError::NotTcp)
        );
        // v4-форма под v6-валидатором (парсер отказать должен).
        let mut v4_shape = frame(
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(5, 6, 7, 8),
            1,
            2,
            0,
            0,
            0,
            b"",
        );
        v4_shape.resize(60, 0);
        assert_eq!(
            rewrite_tcp_v6(&mut v4_shape, v6("fd00::1"), 1, v6("fd00::2"), 2),
            Err(SystemRewriteError::InvalidIpv6)
        );
        // Обрезанный TCP-заголовок (payload_len в заголовке теперь
        // врёт — парсер отказать должен).
        let mut truncated = frame_v6(v6("fd00::1"), v6("fd00::2"), 1, 2, 0, 0, 0, b"");
        truncated.truncate(50);
        assert!(rewrite_tcp_v6(&mut truncated, v6("fd00::1"), 1, v6("fd00::2"), 2).is_err());
        // RST-билдер на мусоре — None.
        assert!(build_tcp_rst_v6(&[0u8; 10]).is_none());
    }
}
