//! XUDP/Mux frame codec (command 3 sessions).
//!
//! Frame layouts (verified against sing-vmess v0.2.5 `xudp.go` / `mux.go`):
//!
//! **Client → server, first frame** (StatusNew):
//! `BE16(headerLen-4) ‖ 0 ‖ 0 ‖ 1 ‖ 1 ‖ 2 ‖ AddrPort(dst) ‖ [globalID(8) if
//! nonzero] ‖ BE16(payloadLen) ‖ payload`, where
//! `headerLen = 2 + 5 + addrLen + gidLen + 2`.
//!
//! **Client → server, subsequent frames** (StatusKeep):
//! `BE16(5+addrLen) ‖ 0 ‖ 0 ‖ 2 ‖ 1 ‖ 2 ‖ AddrPort(dst) ‖ BE16(payloadLen) ‖
//! payload`.
//!
//! **Server → client, packet frames** (`serverMuxPacketConn.WritePacket`):
//! `BE16(5+addrLen) ‖ BE16(sessionID) ‖ 2 ‖ 1 ‖ 2 ‖ AddrPort(src) ‖
//! BE16(payloadLen) ‖ payload`.
//!
//! `AddrPort` is the port-first serializer (`address::write_addrport`).
//!
//! Decoding follows `XUDPConn.ReadPacket` semantics: status byte drives the
//! branch (New → error on the client path, Keep → parse, End → EOF,
//! KeepAlive → skip); option-error bit → remote closed; option-data bit clear
//! → the frame carries no payload and parsing recurses.

use crate::address::{self, Address};
use crate::{
    Error, ErrorKind, NETWORK_UDP, OPTION_DATA, OPTION_ERROR, Result, STATUS_END, STATUS_KEEP,
    STATUS_KEEP_ALIVE, STATUS_NEW,
};

/// Outcome of parsing one server frame from a byte buffer.
#[derive(Debug, Clone)]
pub enum FrameEvent {
    /// A datagram payload with its source address.
    Datagram {
        /// Source address reported by the server.
        address: Option<(u16, Address)>,
        /// Payload bytes.
        payload: Vec<u8>,
    },
    /// StatusEnd — the session is finished.
    End,
    /// StatusKeepAlive or a data-less frame — skip and keep reading.
    Skipped,
}

/// Encode the client's first XUDP frame (StatusNew).
///
/// `global_id`: 8 bytes; when all-zero the field is omitted (reference:
/// `if c.globalID != [8]byte{}`).
pub fn encode_first_frame(
    port: u16,
    dest: &Address,
    global_id: &[u8; 8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut addrport = Vec::new();
    address::write_addrport(&mut addrport, port, dest);
    let addr_len = addrport.len();
    let gid_len = if global_id.iter().any(|&b| b != 0) {
        8
    } else {
        0
    };

    // headerLen = 2 (frame len field) + 5 (frame header) + addrLen + gidLen
    //           + 2 (payload len field); the length field stores headerLen-4.
    let header_len = 2 + 5 + addr_len + gid_len + 2;
    let mut out = Vec::with_capacity(header_len + payload.len());
    out.extend_from_slice(&((header_len - 4) as u16).to_be_bytes());
    out.push(0); // session ID high
    out.push(0); // session ID low
    out.push(STATUS_NEW);
    out.push(OPTION_DATA);
    out.push(NETWORK_UDP);
    out.extend_from_slice(&addrport);
    if gid_len == 8 {
        out.extend_from_slice(global_id);
    }
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encode a subsequent client XUDP frame (StatusKeep).
pub fn encode_keep_frame(port: u16, dest: &Address, payload: &[u8]) -> Result<Vec<u8>> {
    let mut addrport = Vec::new();
    address::write_addrport(&mut addrport, port, dest);
    let addr_len = addrport.len();

    let mut out = Vec::with_capacity(7 + addr_len + 2 + payload.len());
    out.extend_from_slice(&((5 + addr_len) as u16).to_be_bytes());
    out.push(0); // session ID high
    out.push(0); // session ID low
    out.push(STATUS_KEEP);
    out.push(OPTION_DATA);
    out.push(NETWORK_UDP);
    out.extend_from_slice(&addrport);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse one server frame from `buf` at `pos`.
///
/// Returns `(consumed, event)`; `consumed` counts bytes taken from `pos`.
/// Truncated input yields [`ErrorKind::Truncated`] — callers should buffer
/// more wire data and retry (the frame parser is retried on the accumulated
/// stream, mirroring the blocking reference reader).
///
/// Ordering mirrors `XUDPConn.ReadPacket` exactly: the status switch runs
/// first (StatusEnd short-circuits to EOF *before* the option checks), then
/// option-error, then option-data.
pub fn decode_server_frame(buf: &[u8], pos: usize) -> Result<(usize, FrameEvent)> {
    // Frame header: BE16 length + 4 bytes (sessionID(2), status, option).
    if buf.len() < pos + 6 {
        return Err(Error::new(ErrorKind::Truncated, "xudp frame header"));
    }
    let length = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    let status = buf[pos + 4];
    let option = buf[pos + 5];
    let mut p = pos + 6;

    let mut address = None;
    match status {
        STATUS_NEW => {
            // The server never sends StatusNew on an established XUDP session;
            // the reference treats it as a protocol error.
            return Err(Error::new(ErrorKind::BadFrame, "unexpected xudp frame new"));
        }
        STATUS_KEEP => {
            if length == 4 {
                // Data frame without address: the reference reads the
                // 2-byte payload length and keeps the session destination.
                if buf.len() < p + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "xudp payload length"));
                }
            } else {
                if length < 4 {
                    return Err(Error::new(ErrorKind::BadFrame, "xudp frame length"));
                }
                // Addressed packet frame: the reference reads `length-2`
                // bytes (network byte + AddrPort + payload-len field), skips
                // the network byte, then reads AddrPort; the payload-len
                // field stays in the buffer for the data read below.
                if buf.len() < p + length - 2 {
                    return Err(Error::new(ErrorKind::Truncated, "xudp keep frame body"));
                }
                p += 1; // skip the network byte
                let (consumed, port, addr) = address::read_addrport(buf, p)?;
                p += consumed;
                address = Some((port, addr));
                if buf.len() < p + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "xudp payload length"));
                }
            }
        }
        STATUS_END => {
            // EOF short-circuits before the option checks (reference order).
            return Ok((6, FrameEvent::End));
        }
        STATUS_KEEP_ALIVE => {
            // No destination parsing; falls through to the option checks.
        }
        _ => {
            return Err(Error::new(ErrorKind::BadFrame, "unknown xudp frame status"));
        }
    }

    // Option error → remote closed.
    if option & OPTION_ERROR == OPTION_ERROR {
        return Err(Error::new(
            ErrorKind::RemoteClosed,
            "xudp option-error frame",
        ));
    }
    // Data-less frame (option-data bit clear): the reference recurses; there
    // is nothing to deliver — surface as Skipped so the caller keeps parsing.
    if option & OPTION_DATA != OPTION_DATA {
        return Ok((p - pos, FrameEvent::Skipped));
    }

    if buf.len() < p + 2 {
        return Err(Error::new(ErrorKind::Truncated, "xudp payload length"));
    }
    let payload_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2;
    if buf.len() < p + payload_len {
        return Err(Error::new(ErrorKind::Truncated, "xudp payload"));
    }
    let payload = buf[p..p + payload_len].to_vec();
    p += payload_len;

    Ok((p - pos, FrameEvent::Datagram { address, payload }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_frame_layout_v4() {
        let dest = Address::V4([93, 184, 216, 34]);
        let gid = [0u8; 8]; // omitted
        let payload = vec![0xAAu8; 64];
        let frame = encode_first_frame(53, &dest, &gid, &payload).unwrap();
        // headerLen = 2+5+(2+1+4)+0+2 = 16 → length field = 12
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]), 12);
        assert_eq!(frame[2], 0);
        assert_eq!(frame[3], 0);
        assert_eq!(frame[4], STATUS_NEW);
        assert_eq!(frame[5], OPTION_DATA);
        assert_eq!(frame[6], NETWORK_UDP);
        // AddrPort: port BE16, atyp 1, 4 bytes
        assert_eq!(&frame[7..9], &53u16.to_be_bytes());
        assert_eq!(frame[9], 1);
        assert_eq!(&frame[10..14], &[93, 184, 216, 34]);
        // payload len + payload
        assert_eq!(u16::from_be_bytes([frame[14], frame[15]]), 64);
        assert_eq!(&frame[16..], &payload[..]);
        assert_eq!(frame.len(), 16 + 64);
    }

    #[test]
    fn first_frame_with_global_id() {
        let dest = Address::V4([1, 2, 3, 4]);
        let gid = [1, 2, 3, 4, 5, 6, 7, 8];
        let payload = vec![0u8; 10];
        let frame = encode_first_frame(5353, &dest, &gid, &payload).unwrap();
        // headerLen = 2+5+7+8+2 = 24 → length field = 20
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]), 20);
        // globalID present after AddrPort (7..14), then payload len at 22
        assert_eq!(&frame[14..22], &gid[..]);
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 10);
    }

    #[test]
    fn keep_frame_layout() {
        let dest = Address::domain("aeris.example").unwrap();
        let payload = vec![0xBBu8; 30];
        let frame = encode_keep_frame(443, &dest, &payload).unwrap();
        // "aeris.example" = 13 bytes → addrLen = 2(port)+1(atyp)+1(len)+13 = 17
        // → length field = 5 + 17 = 22
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]), 5 + 17);
        assert_eq!(frame[4], STATUS_KEEP);
        assert_eq!(frame[5], OPTION_DATA);
    }

    #[test]
    fn decode_server_datagram_frame() {
        // Server frame: BE16(5+addrLen) ‖ BE16(sid) ‖ 2 ‖ 1 ‖ 2 ‖ AddrPort ‖ BE16(len) ‖ payload
        let src = Address::V4([93, 184, 216, 34]);
        let payload = vec![0xCCu8; 64];
        let mut addrport = Vec::new();
        address::write_addrport(&mut addrport, 53, &src);
        let addr_len = addrport.len();
        let mut frame = Vec::new();
        frame.extend_from_slice(&((5 + addr_len) as u16).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes()); // sessionID
        frame.push(STATUS_KEEP);
        frame.push(OPTION_DATA);
        frame.push(NETWORK_UDP);
        frame.extend_from_slice(&addrport);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&payload);

        let (consumed, event) = decode_server_frame(&frame, 0).unwrap();
        assert_eq!(consumed, frame.len());
        match event {
            FrameEvent::Datagram {
                address,
                payload: p,
            } => {
                assert_eq!(p, payload);
                let (port, addr) = address.unwrap();
                assert_eq!(port, 53);
                assert_eq!(addr, src);
            }
            // J (D-54 б3 с2): defensive panic arm of the test itself —
            // the fixture frame above always decodes to a datagram.
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn decode_end_frame() {
        // BE16(4) ‖ sid ‖ End ‖ option
        let mut frame = Vec::new();
        frame.extend_from_slice(&4u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(STATUS_END);
        frame.push(0);
        let (consumed, event) = decode_server_frame(&frame, 0).unwrap();
        assert_eq!(consumed, 6);
        assert!(matches!(event, FrameEvent::End));
    }

    #[test]
    fn decode_error_option_frame() {
        // StatusKeep with the option-error bit: the reference parses the
        // addressed body first (network byte + AddrPort + payload-len field),
        // then reports remote closed.
        let dest = Address::V4([10, 0, 0, 1]);
        let mut addrport = Vec::new();
        address::write_addrport(&mut addrport, 53, &dest);
        let mut frame = Vec::new();
        frame.extend_from_slice(&((5 + addrport.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(STATUS_KEEP);
        frame.push(OPTION_ERROR | OPTION_DATA);
        frame.push(NETWORK_UDP);
        frame.extend_from_slice(&addrport);
        frame.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::RemoteClosed
        );
    }

    #[test]
    fn end_frame_with_error_option_is_plain_eof() {
        // Reference: StatusEnd returns EOF before consulting the option byte.
        let mut frame = Vec::new();
        frame.extend_from_slice(&4u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(STATUS_END);
        frame.push(OPTION_ERROR);
        let (consumed, event) = decode_server_frame(&frame, 0).unwrap();
        assert_eq!(consumed, 6);
        assert!(matches!(event, FrameEvent::End));
    }

    #[test]
    fn truncated_frame_reports_truncated() {
        let frame = [0u8; 4];
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    /// Build a minimal 6-byte frame header (len, sid, status, option).
    fn frame_header(length: u16, status: u8, option: u8) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(status);
        frame.push(option);
        frame
    }

    #[test]
    fn decode_status_new_is_protocol_error() {
        // The server never sends StatusNew on an established session.
        let frame = frame_header(4, STATUS_NEW, OPTION_DATA);
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::BadFrame
        );
    }

    #[test]
    fn decode_unknown_status_is_bad_frame() {
        let frame = frame_header(4, 9, 0);
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::BadFrame
        );
    }

    #[test]
    fn decode_keep_alive_frame_is_skipped() {
        // KeepAlive with the data bit clear: skip, keep parsing.
        let frame = frame_header(4, STATUS_KEEP_ALIVE, 0);
        let (consumed, event) = decode_server_frame(&frame, 0).unwrap();
        assert_eq!(consumed, 6);
        assert!(matches!(event, FrameEvent::Skipped));
    }

    #[test]
    fn decode_dataless_frames_are_skipped() {
        // StatusKeep with length == 4 (no address) and the data bit clear.
        // The reference still requires the payload-len field to be present
        // even when no payload follows.
        let mut frame = frame_header(4, STATUS_KEEP, 0);
        frame.extend_from_slice(&0u16.to_be_bytes());
        let (consumed, event) = decode_server_frame(&frame, 0).unwrap();
        assert_eq!(consumed, 6);
        assert!(matches!(event, FrameEvent::Skipped));

        // length == 4 but the payload-len field is missing.
        let frame = frame_header(4, STATUS_KEEP, OPTION_DATA);
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn decode_keep_frame_length_and_body_truncation() {
        // length < 4 → BadFrame (cannot even hold the frame overhead).
        let frame = frame_header(3, STATUS_KEEP, OPTION_DATA);
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::BadFrame
        );

        // Addressed frame (length > 4) whose body is cut short.
        let mut frame = frame_header(10, STATUS_KEEP, OPTION_DATA);
        frame.resize(10, 0); // needs 6 + (10 - 2) = 14 bytes
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn decode_addressed_frame_payload_len_field_missing() {
        // The length field under-declares: the address parses, but the
        // payload-len field is absent (fail-closed, not a misparse).
        let src = Address::V4([1, 2, 3, 4]);
        let mut addrport = Vec::new();
        address::write_addrport(&mut addrport, 53, &src);
        let mut frame = frame_header(5, STATUS_KEEP, OPTION_DATA);
        frame.push(NETWORK_UDP);
        frame.extend_from_slice(&addrport);
        // 6 + 1 + addrport.len() bytes total; no payload-len field.
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn decode_payload_field_truncation() {
        // Data bit set but the payload-len field itself is absent
        // (keep-alive-style frame carrying the data option).
        let frame = frame_header(4, STATUS_KEEP_ALIVE, OPTION_DATA);
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );

        // Fully addressed datagram frame whose payload is cut short.
        let src = Address::V4([1, 2, 3, 4]);
        let mut addrport = Vec::new();
        address::write_addrport(&mut addrport, 53, &src);
        let mut frame = frame_header((5 + addrport.len()) as u16, STATUS_KEEP, OPTION_DATA);
        frame.push(NETWORK_UDP);
        frame.extend_from_slice(&addrport);
        frame.extend_from_slice(&8u16.to_be_bytes()); // payload-len = 8
        frame.extend_from_slice(&[0xAAu8; 3]); // only 3 of 8 bytes
        assert_eq!(
            decode_server_frame(&frame, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }
}
