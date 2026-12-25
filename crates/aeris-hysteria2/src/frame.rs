//! Hysteria2 wire framing: TCP request/response and UDP message codecs.
//!
//! Byte layouts (reference `core/internal/protocol/proxy.go`, cross-checked
//! against Mihomo `sing-quic` and Xray `proxy/hysteria` — the three sources
//! agree byte-for-byte, D-48):
//!
//! * **TCP request** (client → server, on a fresh bidirectional QUIC stream):
//!   `[varint]0x401 [varint]addrLen [bytes]addr [varint]padLen [bytes]pad`.
//!   The `0x401` frame type is consumed by the server's stream dispatcher
//!   before the address is read (reference `ProxyStreamHijacker`: "Stream
//!   Dispatcher only peeks the frame type. Consume it so ReadTCPRequest
//!   starts at address length"), so [`decode_tcp_request`] starts at
//!   `addrLen`.
//! * **TCP response** (server → client, same stream):
//!   `[u8]status [varint]msgLen [bytes]msg [varint]padLen [bytes]pad`, where
//!   `status` is `0` (ok) or `1` (error).
//! * **UDP message** (one QUIC datagram):
//!   `[u32be]sessionId [u16be]packetId [u8]fragId [u8]fragCount
//!   [varint]addrLen [bytes]addr [bytes]data`.
//!
//! The destination `addr` is an opaque "host:port" string on the wire — the
//! server hands it verbatim to its dialer (reference `defaultOutbound.TCP` →
//! `net.Dial("tcp", addr)`; Mihomo parses it with `ParseSocksaddr`). Framing
//! validates only its length; host/port validation is the caller's concern.
//!
//! Fragmentation of oversized UDP messages (`MaxUDPSize` 4096 >
//! `MaxDatagramFrameSize` 1200) lives in the session layer, not here: this
//! module codecs a single (unfragmented) message whose `fragId`/`fragCount`
//! header fields are carried verbatim.

use crate::varint;
use crate::{Error, ErrorKind, Result};

/// Hysteria2 TCP request frame type (QUIC varint), reference
/// `FrameTypeTCPRequest`.
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

/// Maximum destination address length (reference `MaxAddressLength`).
pub const MAX_ADDRESS_LENGTH: usize = 2048;
/// Maximum response message length (reference `MaxMessageLength`).
pub const MAX_MESSAGE_LENGTH: usize = 2048;
/// Maximum padding length (reference `MaxPaddingLength`).
pub const MAX_PADDING_LENGTH: usize = 4096;
/// Maximum UDP datagram frame payload (reference `MaxDatagramFrameSize`).
pub const MAX_DATAGRAM_FRAME_SIZE: usize = 1200;
/// Maximum UDP message size (reference `MaxUDPSize`).
pub const MAX_UDP_SIZE: usize = 4096;

// ---------------------------------------------------------------------------
// TCP request (client → server)
// ---------------------------------------------------------------------------

/// Encode a TCP request: `[varint]0x401 [varint]addrLen [bytes]addr
/// [varint]padLen [bytes]pad`.
///
/// Fails closed when the address length is outside `(0, MAX_ADDRESS_LENGTH]`
/// or the padding exceeds [`MAX_PADDING_LENGTH`]. The reference write path
/// does not validate; Aeris does (fail-closed discipline — a well-behaved
/// server accepts exactly the validated range).
pub fn encode_tcp_request(addr: &str, padding: &[u8]) -> Result<Vec<u8>> {
    let addr_len = addr.len();
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "address length out of range",
        ));
    }
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "padding length out of range",
        ));
    }
    let mut buf = Vec::with_capacity(
        varint::encoded_len(FRAME_TYPE_TCP_REQUEST).unwrap_or(0)
            + varint::encoded_len(addr_len as u64).unwrap_or(0)
            + addr_len
            + varint::encoded_len(padding.len() as u64).unwrap_or(0)
            + padding.len(),
    );
    varint::append(&mut buf, FRAME_TYPE_TCP_REQUEST)?;
    varint::append(&mut buf, addr_len as u64)?;
    buf.extend_from_slice(addr.as_bytes());
    varint::append(&mut buf, padding.len() as u64)?;
    buf.extend_from_slice(padding);
    Ok(buf)
}

/// Decode a TCP request from `buf`, assuming the `0x401` frame type has
/// already been consumed by the stream dispatcher (reference
/// `ReadTCPRequest`). Returns the address and the number of bytes consumed.
///
/// Mirrors the reference acceptance set: address length must be in
/// `(0, MAX_ADDRESS_LENGTH]`, padding length in `[0, MAX_PADDING_LENGTH]`.
/// Aeris additionally requires the address to be valid UTF-8 (the reference
/// reinterprets bytes as a string without validating; a "host:port" address
/// is always ASCII, so this is a strict-but-safe narrowing).
pub fn decode_tcp_request(buf: &[u8]) -> Result<(String, usize)> {
    let (addr_len, n) = varint::parse(buf)?;
    let mut pos = n;
    if addr_len == 0 || addr_len as usize > MAX_ADDRESS_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "address length out of range",
        ));
    }
    let addr_len = addr_len as usize;
    if buf.len() < pos + addr_len {
        return Err(Error::new(
            ErrorKind::Truncated,
            "address extends past buffer",
        ));
    }
    let addr = std::str::from_utf8(&buf[pos..pos + addr_len])
        .map_err(|_| Error::new(ErrorKind::InvalidAddress, "address is not valid UTF-8"))?;
    pos += addr_len;

    let (pad_len, n) = varint::parse(&buf[pos..])?;
    pos += n;
    if pad_len as usize > MAX_PADDING_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "padding length out of range",
        ));
    }
    let pad_len = pad_len as usize;
    if buf.len() < pos + pad_len {
        return Err(Error::new(
            ErrorKind::Truncated,
            "padding extends past buffer",
        ));
    }
    pos += pad_len;
    Ok((addr.to_owned(), pos))
}

// ---------------------------------------------------------------------------
// TCP response (server → client)
// ---------------------------------------------------------------------------

/// Encode a TCP response: `[u8]status [varint]msgLen [bytes]msg
/// [varint]padLen [bytes]pad` (`status` = 0 when `ok`, else 1).
pub fn encode_tcp_response(ok: bool, msg: &str, padding: &[u8]) -> Result<Vec<u8>> {
    let msg_len = msg.len();
    if msg_len > MAX_MESSAGE_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "message length out of range",
        ));
    }
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "padding length out of range",
        ));
    }
    let mut buf = Vec::with_capacity(
        1 + varint::encoded_len(msg_len as u64).unwrap_or(0)
            + msg_len
            + varint::encoded_len(padding.len() as u64).unwrap_or(0)
            + padding.len(),
    );
    // Reference: status byte 0 = ok, 1 = error.
    buf.push(u8::from(!ok));
    varint::append(&mut buf, msg_len as u64)?;
    buf.extend_from_slice(msg.as_bytes());
    varint::append(&mut buf, padding.len() as u64)?;
    buf.extend_from_slice(padding);
    Ok(buf)
}

/// Decode a TCP response from `buf` (reference `ReadTCPResponse`). Returns
/// `(ok, message, consumed)`. `status == 0` means ok; any other byte means
/// error (reference semantics — no validation of the status value itself).
/// A zero message length is legal (empty message).
pub fn decode_tcp_response(buf: &[u8]) -> Result<(bool, String, usize)> {
    let Some(&status) = buf.first() else {
        return Err(Error::new(ErrorKind::Truncated, "empty response buffer"));
    };
    let mut pos = 1;

    let (msg_len, n) = varint::parse(&buf[pos..])?;
    pos += n;
    if msg_len as usize > MAX_MESSAGE_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "message length out of range",
        ));
    }
    let msg_len = msg_len as usize;
    let msg = if msg_len > 0 {
        if buf.len() < pos + msg_len {
            return Err(Error::new(
                ErrorKind::Truncated,
                "message extends past buffer",
            ));
        }
        let s = std::str::from_utf8(&buf[pos..pos + msg_len])
            .map_err(|_| Error::new(ErrorKind::InvalidFrame, "message is not valid UTF-8"))?;
        pos += msg_len;
        s.to_owned()
    } else {
        String::new()
    };

    let (pad_len, n) = varint::parse(&buf[pos..])?;
    pos += n;
    if pad_len as usize > MAX_PADDING_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "padding length out of range",
        ));
    }
    let pad_len = pad_len as usize;
    if buf.len() < pos + pad_len {
        return Err(Error::new(
            ErrorKind::Truncated,
            "padding extends past buffer",
        ));
    }
    pos += pad_len;
    Ok((status == 0, msg, pos))
}

// ---------------------------------------------------------------------------
// UDP message (one QUIC datagram)
// ---------------------------------------------------------------------------

/// A Hysteria2 UDP message (reference `protocol.UDPMessage`). A single
/// datagram; oversized messages are split into several of these by the
/// session layer (fragId/fragCount carried verbatim here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    /// Session identifier (u32 big-endian on the wire).
    pub session_id: u32,
    /// Packet identifier within the session (u16 big-endian). Fragmented
    /// messages share one packetId across their fragments.
    pub packet_id: u16,
    /// Zero-based fragment index (0 when unfragmented).
    pub frag_id: u8,
    /// Total fragment count (1 when unfragmented).
    pub frag_count: u8,
    /// Destination "host:port" string.
    pub addr: String,
    /// Payload bytes (at least one byte must follow the address).
    pub data: Vec<u8>,
}

impl UdpMessage {
    /// Serialized header size (reference `HeaderSize`): the 8 fixed bytes +
    /// `varint(addrLen)` + the address.
    #[must_use]
    pub fn header_size(&self) -> usize {
        8 + varint::encoded_len(self.addr.len() as u64).unwrap_or(0) + self.addr.len()
    }

    /// Total serialized size (reference `Size`): header + payload.
    #[must_use]
    pub fn size(&self) -> usize {
        self.header_size() + self.data.len()
    }
}

/// Encode a UDP message into a fresh buffer (reference `Serialize`, which
/// writes into a caller buffer — Aeris allocates for clarity).
///
/// Fails closed when the address length is outside `(0, MAX_MESSAGE_LENGTH]`
/// (the reference parse-side bound) — a well-behaved peer never emits an
/// address the reference would reject.
pub fn encode_udp_message(msg: &UdpMessage) -> Result<Vec<u8>> {
    let addr_len = msg.addr.len();
    if addr_len == 0 || addr_len > MAX_MESSAGE_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "address length out of range",
        ));
    }
    let mut buf = Vec::with_capacity(msg.size());
    buf.extend_from_slice(&msg.session_id.to_be_bytes());
    buf.extend_from_slice(&msg.packet_id.to_be_bytes());
    buf.push(msg.frag_id);
    buf.push(msg.frag_count);
    varint::append(&mut buf, addr_len as u64)?;
    buf.extend_from_slice(msg.addr.as_bytes());
    buf.extend_from_slice(&msg.data);
    Ok(buf)
}

/// Parse a UDP message from a complete datagram (reference
/// `ParseUDPMessage`). Enforces the reference bounds: at least the 8-byte
/// header, address length in `(0, MAX_MESSAGE_LENGTH]`, and at least one
/// payload byte after the address. Aeris additionally requires the address
/// to be valid UTF-8 (strict-but-safe narrowing, as for TCP).
pub fn decode_udp_message(buf: &[u8]) -> Result<UdpMessage> {
    if buf.len() < 8 {
        return Err(Error::new(
            ErrorKind::Truncated,
            "UDP message shorter than 8-byte header",
        ));
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];

    let (addr_len, n) = varint::parse(&buf[8..])?;
    let header_end = 8 + n;
    if addr_len == 0 || addr_len as usize > MAX_MESSAGE_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "address length out of range",
        ));
    }
    let addr_len = addr_len as usize;
    if buf.len() < header_end + addr_len {
        return Err(Error::new(
            ErrorKind::Truncated,
            "address extends past buffer",
        ));
    }
    if buf.len() == header_end + addr_len {
        // Reference: `len(bs) <= lAddr` → at least one data byte required.
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "no payload after address",
        ));
    }
    let addr = std::str::from_utf8(&buf[header_end..header_end + addr_len])
        .map_err(|_| Error::new(ErrorKind::InvalidAddress, "address is not valid UTF-8"))?;
    let data = buf[header_end + addr_len..].to_vec();
    Ok(UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr: addr.to_owned(),
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_request_roundtrip() {
        let addr = "example.com:443";
        let padding = b"xyz".to_vec(); // произвольный паддинг
        let encoded = encode_tcp_request(addr, &padding).unwrap();
        // Пропускаем 0x401 (его поглощает диспетчер) — декод начинается с addrLen.
        let (frame_type, n) = varint::parse(&encoded).unwrap();
        assert_eq!(frame_type, FRAME_TYPE_TCP_REQUEST);
        let (decoded_addr, consumed) = decode_tcp_request(&encoded[n..]).unwrap();
        assert_eq!(decoded_addr, addr);
        assert_eq!(n + consumed, encoded.len());
    }

    #[test]
    fn tcp_request_known_encoding() {
        // addr="a:b" (3 байта), пустой паддинг.
        // 0x401 → varint 2 байта: (0x401>>8)|0x40 = 0x44, 0x01.
        // addrLen=3 → 1 байт: 0x03.
        // "a:b" → 0x61 0x3a 0x62.
        // padLen=0 → 1 байт: 0x00.
        let encoded = encode_tcp_request("a:b", b"").unwrap();
        assert_eq!(encoded, vec![0x44, 0x01, 0x03, 0x61, 0x3a, 0x62, 0x00]);
    }

    #[test]
    fn tcp_request_rejects_bad_address() {
        // Пустой адрес.
        assert_eq!(
            encode_tcp_request("", b"").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        // Адрес > MAX_ADDRESS_LENGTH.
        let long = "a".repeat(MAX_ADDRESS_LENGTH + 1);
        assert_eq!(
            encode_tcp_request(&long, b"").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        // Паддинг > MAX_PADDING_LENGTH.
        let big_pad = vec![0u8; MAX_PADDING_LENGTH + 1];
        assert_eq!(
            encode_tcp_request("a:b", &big_pad).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
    }

    #[test]
    fn tcp_response_roundtrip_ok_and_err() {
        let padding = b"pad".to_vec();
        // ok=true, сообщение "Connected".
        let enc = encode_tcp_response(true, "Connected", &padding).unwrap();
        let (ok, msg, consumed) = decode_tcp_response(&enc).unwrap();
        assert!(ok);
        assert_eq!(msg, "Connected");
        assert_eq!(consumed, enc.len());
        // ok=false, сообщение об ошибке.
        let enc = encode_tcp_response(false, "dial failed", &padding).unwrap();
        let (ok, msg, _) = decode_tcp_response(&enc).unwrap();
        assert!(!ok);
        assert_eq!(msg, "dial failed");
    }

    #[test]
    fn tcp_response_empty_message() {
        let enc = encode_tcp_response(true, "", b"").unwrap();
        // status=0, msgLen=0, padLen=0.
        assert_eq!(enc, vec![0x00, 0x00, 0x00]);
        let (ok, msg, consumed) = decode_tcp_response(&enc).unwrap();
        assert!(ok);
        assert!(msg.is_empty());
        assert_eq!(consumed, 3);
    }

    #[test]
    fn udp_message_roundtrip() {
        let msg = UdpMessage {
            session_id: 0x0102_0304,
            packet_id: 0x0506,
            frag_id: 0,
            frag_count: 1,
            addr: "127.0.0.1:53".to_owned(),
            data: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let encoded = encode_udp_message(&msg).unwrap();
        assert_eq!(encoded.len(), msg.size());
        let decoded = decode_udp_message(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn udp_message_known_encoding() {
        // sid=1, pid=2, fragId=0, fragCount=1, addr="a:b"(3), data=[0xff].
        let msg = UdpMessage {
            session_id: 1,
            packet_id: 2,
            frag_id: 0,
            frag_count: 1,
            addr: "a:b".to_owned(),
            data: vec![0xff],
        };
        let encoded = encode_udp_message(&msg).unwrap();
        // sid(4 BE) pid(2 BE) fragId fragCount addrLen addr data
        assert_eq!(
            encoded,
            vec![
                0x00, 0x00, 0x00, 0x01, // session_id
                0x00, 0x02, // packet_id
                0x00, // frag_id
                0x01, // frag_count
                0x03, // addrLen
                b'a', b':', b'b', // addr
                0xff, // data
            ]
        );
    }

    #[test]
    fn udp_message_requires_payload() {
        // Адрес есть, но data пуста → отказ (reference: ≥1 байт после адреса).
        let msg = UdpMessage {
            session_id: 1,
            packet_id: 1,
            frag_id: 0,
            frag_count: 1,
            addr: "a:b".to_owned(),
            data: vec![],
        };
        let encoded = encode_udp_message(&msg).unwrap();
        assert_eq!(
            decode_udp_message(&encoded).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
    }

    #[test]
    fn udp_message_truncated_header() {
        // Меньше 8 байт → Truncated.
        assert_eq!(
            decode_udp_message(&[0u8; 7]).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn udp_message_rejects_bad_address_len() {
        // addrLen=0 → InvalidAddress (проверка адреса раньше чтения данных).
        // buf[8] = 0x00 — varint addrLen = 0; буфер ≥9 байт, чтобы варинт
        // прочитался.
        let mut buf = vec![0u8; 9];
        buf[8] = 0x00;
        assert_eq!(
            decode_udp_message(&buf).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }

    // --- decode_tcp_request: каждая ветка отказов ---

    /// Собрать «тело» запроса (без 0x401) из полей для тестов отказов.
    fn tcp_request_body(addr_len: u64, addr: &[u8], pad_len: u64, pad: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        varint::append(&mut buf, addr_len).unwrap();
        buf.extend_from_slice(addr);
        varint::append(&mut buf, pad_len).unwrap();
        buf.extend_from_slice(pad);
        buf
    }

    #[test]
    fn decode_tcp_request_all_failure_branches() {
        // Пустой буфер: варинт addrLen не читается.
        assert_eq!(
            decode_tcp_request(&[]).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // addrLen = 0.
        assert_eq!(
            decode_tcp_request(&tcp_request_body(0, b"", 0, b""))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
        // addrLen > MAX_ADDRESS_LENGTH (до чтения байтов адреса).
        let too_long = MAX_ADDRESS_LENGTH as u64 + 1;
        assert_eq!(
            decode_tcp_request(&tcp_request_body(too_long, b"a:b", 0, b""))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
        // Адрес заявлен, но буфер короче.
        assert_eq!(
            decode_tcp_request(&tcp_request_body(5, b"a:b", 0, b""))
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        // Адрес не-UTF-8.
        assert_eq!(
            decode_tcp_request(&tcp_request_body(2, &[0xff, 0xfe], 0, b""))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
        // Варинт padLen усечён (буфер обрывается сразу после адреса).
        let mut truncated_pad_varint = tcp_request_body(3, b"a:b", 0, b"");
        truncated_pad_varint.truncate(4); // варинт padLen не влезает
        assert_eq!(
            decode_tcp_request(&truncated_pad_varint)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        // padLen > MAX_PADDING_LENGTH.
        assert_eq!(
            decode_tcp_request(&tcp_request_body(
                3,
                b"a:b",
                MAX_PADDING_LENGTH as u64 + 1,
                b""
            ))
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidFrame
        );
        // Паддинг усечён.
        assert_eq!(
            decode_tcp_request(&tcp_request_body(3, b"a:b", 10, &[1, 2, 3]))
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn decode_tcp_request_boundaries_and_trailing() {
        // Адрес ровно MAX_ADDRESS_LENGTH — допустим (граница включения).
        let addr = "a".repeat(MAX_ADDRESS_LENGTH);
        let body = tcp_request_body(addr.len() as u64, addr.as_bytes(), 0, b"");
        let (decoded, consumed) = decode_tcp_request(&body).unwrap();
        assert_eq!(decoded, addr);
        assert_eq!(consumed, body.len());
        // Паддинг ровно MAX_PADDING_LENGTH — допустим.
        let pad = vec![0x61; MAX_PADDING_LENGTH];
        let body = tcp_request_body(3, b"a:b", pad.len() as u64, &pad);
        let (decoded, consumed) = decode_tcp_request(&body).unwrap();
        assert_eq!(decoded, "a:b");
        assert_eq!(consumed, body.len());
        // Хвостовые байты после кадра игнорируются (возвращается consumed).
        let mut body = tcp_request_body(3, b"a:b", 2, b"xy");
        body.extend_from_slice(b"trailing-junk");
        let (decoded, consumed) = decode_tcp_request(&body).unwrap();
        assert_eq!(decoded, "a:b");
        assert_eq!(consumed, body.len() - b"trailing-junk".len());
    }

    // --- encode_tcp_response: ветки отказов ---

    #[test]
    fn encode_tcp_response_rejects_oversize() {
        let long_msg = "m".repeat(MAX_MESSAGE_LENGTH + 1);
        assert_eq!(
            encode_tcp_response(true, &long_msg, b"")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidFrame
        );
        let big_pad = vec![0u8; MAX_PADDING_LENGTH + 1];
        assert_eq!(
            encode_tcp_response(true, "ok", &big_pad)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidFrame
        );
        // Границы включения: сообщение ровно MAX, паддинг ровно MAX.
        let ok_msg = "m".repeat(MAX_MESSAGE_LENGTH);
        let ok_pad = vec![0x62; MAX_PADDING_LENGTH];
        let enc = encode_tcp_response(false, &ok_msg, &ok_pad).unwrap();
        let (ok, msg, consumed) = decode_tcp_response(&enc).unwrap();
        assert!(!ok);
        assert_eq!(msg.len(), MAX_MESSAGE_LENGTH);
        assert_eq!(consumed, enc.len());
    }

    // --- decode_tcp_response: каждая ветка отказов ---

    #[test]
    fn decode_tcp_response_all_failure_branches() {
        // Пустой буфер (нет даже status-байта).
        assert_eq!(
            decode_tcp_response(&[]).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // Варинт msgLen усечён.
        assert_eq!(
            decode_tcp_response(&[0x00, 0x40]).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // msgLen > MAX_MESSAGE_LENGTH.
        let mut buf = vec![0x00];
        varint::append(&mut buf, MAX_MESSAGE_LENGTH as u64 + 1).unwrap();
        assert_eq!(
            decode_tcp_response(&buf).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
        // Сообщение усечено.
        let mut buf = vec![0x00];
        varint::append(&mut buf, 10).unwrap();
        buf.extend_from_slice(b"short");
        assert_eq!(
            decode_tcp_response(&buf).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // Сообщение не-UTF-8.
        let mut buf = vec![0x00];
        varint::append(&mut buf, 2).unwrap();
        buf.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(
            decode_tcp_response(&buf).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
        // Варинт padLen усечён (после сообщения).
        let mut buf = vec![0x00];
        varint::append(&mut buf, 1).unwrap();
        buf.push(b'x');
        buf.push(0x40); // префикс 2-байтного варинта, второго байта нет
        assert_eq!(
            decode_tcp_response(&buf).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // padLen > MAX_PADDING_LENGTH.
        let mut buf = vec![0x00];
        varint::append(&mut buf, 0).unwrap();
        varint::append(&mut buf, MAX_PADDING_LENGTH as u64 + 1).unwrap();
        assert_eq!(
            decode_tcp_response(&buf).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
        // Паддинг усечён.
        let mut buf = vec![0x00];
        varint::append(&mut buf, 0).unwrap();
        varint::append(&mut buf, 100).unwrap();
        buf.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            decode_tcp_response(&buf).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn decode_tcp_response_status_byte_semantics() {
        // Reference: status == 0 → ok; ЛЮБОЙ другой байт → ошибка (значение
        // самого байта не валидируется).
        for status in [0x01u8, 0x02, 0x7f, 0xff] {
            let mut buf = vec![status];
            varint::append(&mut buf, 0).unwrap(); // пустое сообщение
            varint::append(&mut buf, 0).unwrap(); // пустой паддинг
            let (ok, msg, consumed) = decode_tcp_response(&buf).unwrap();
            assert!(!ok, "status {status:#04x} должен означать ошибку");
            assert!(msg.is_empty());
            assert_eq!(consumed, buf.len());
        }
    }

    // --- UDP: границы, длинный адрес, фрагмент-поля, экстремумы ---

    #[test]
    fn udp_message_address_boundaries() {
        // Адрес ровно MAX_MESSAGE_LENGTH — допустим (encode и decode).
        let addr = "h".repeat(MAX_MESSAGE_LENGTH);
        let msg = UdpMessage {
            session_id: 7,
            packet_id: 8,
            frag_id: 0,
            frag_count: 1,
            addr: addr.clone(),
            data: vec![0x01],
        };
        let enc = encode_udp_message(&msg).unwrap();
        let dec = decode_udp_message(&enc).unwrap();
        assert_eq!(dec.addr, addr);
        // Адрес > MAX_MESSAGE_LENGTH → отказ encode (fail-closed).
        let too_long = UdpMessage {
            addr: "h".repeat(MAX_MESSAGE_LENGTH + 1),
            ..msg.clone()
        };
        assert_eq!(
            encode_udp_message(&too_long).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }

    #[test]
    fn udp_message_decode_rejects_bad_addresses() {
        // addrLen > MAX_MESSAGE_LENGTH: заголовок 8 байт + варинт длины.
        let mut buf = vec![0u8; 8];
        varint::append(&mut buf, MAX_MESSAGE_LENGTH as u64 + 1).unwrap();
        buf.extend_from_slice(&[0u8; 4]); // хвост, чтобы буфер не был пуст
        assert_eq!(
            decode_udp_message(&buf).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        // Адрес заявлен, но усечён.
        let mut buf = vec![0u8; 8];
        varint::append(&mut buf, 10).unwrap();
        buf.extend_from_slice(b"short");
        assert_eq!(
            decode_udp_message(&buf).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // Адрес не-UTF-8 (с валидным хвостом-данными).
        let mut buf = vec![0u8; 8];
        varint::append(&mut buf, 2).unwrap();
        buf.extend_from_slice(&[0xff, 0xfe, 0x00]);
        assert_eq!(
            decode_udp_message(&buf).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        // Варинт addrLen усечён (префикс 2 байт, есть только первый).
        let mut buf = vec![0u8; 9];
        buf[8] = 0x40;
        assert_eq!(
            decode_udp_message(&buf).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn udp_message_long_addr_varint_width_and_fields() {
        // Адрес длиной 100 → варинт длины 2-байтный: header_size учитывает
        // фактическую ширину.
        let addr = "z".repeat(100);
        let msg = UdpMessage {
            session_id: u32::MAX,
            packet_id: u16::MAX,
            frag_id: 200,
            frag_count: 250,
            addr: addr.clone(),
            data: vec![0xa5; 300],
        };
        // 8 фикс + 2 (варинт 100) + 100 = 110.
        assert_eq!(msg.header_size(), 110);
        assert_eq!(msg.size(), 410);
        let enc = encode_udp_message(&msg).unwrap();
        assert_eq!(enc.len(), 410);
        let dec = decode_udp_message(&enc).unwrap();
        assert_eq!(dec, msg);
        // Экстремальные session_id/packet_id сохранились (BE-порядок).
        assert_eq!(dec.session_id, u32::MAX);
        assert_eq!(dec.packet_id, u16::MAX);
        assert_eq!(dec.frag_id, 200);
        assert_eq!(dec.frag_count, 250);
    }

    #[test]
    fn udp_message_minimal_payload() {
        // Минимальный валидный кадр: 8 + 1 (addrLen) + 1 (адрес) + 1 (данные).
        let msg = UdpMessage {
            session_id: 0,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: "a".to_owned(),
            data: vec![0xff],
        };
        let enc = encode_udp_message(&msg).unwrap();
        assert_eq!(enc, vec![0, 0, 0, 0, 0, 0, 0, 1, 1, b'a', 0xff]);
        assert_eq!(decode_udp_message(&enc).unwrap(), msg);
    }
}
