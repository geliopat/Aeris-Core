//! VLESS protocol wire codec (PROTO-01, stage 5).
//!
//! This crate implements the VLESS request/response header codec and the UDP
//! packet length-prefix framing, derived from the Xray-core reference
//! semantics (clean-room: the wire format is documented behaviour, the
//! implementation is original Rust). It does not open sockets, perform the
//! VLESS handshake over TLS, or implement REALITY/Vision body transforms;
//! those build on this codec in later stage-5 sub-steps.
//!
//! Wire format (Xray-core baseline `0176bef`, see docs/UPSTREAM.md):
//!
//! Request header (version 0):
//! 1. Version: 1 byte = `0`.
//! 2. Account ID: 16 bytes (UUID).
//! 3. Addons length: 1 byte. `0` means no addons; otherwise N bytes of a
//!    protobuf `{ Flow: string (field 1), Seed: bytes (field 2) }`. Addons are
//!    only emitted when `Flow == "xtls-rprx-vision"` (Vision).
//! 4. Command: 1 byte (1=TCP, 2=UDP, 3=Mux, 4=Rvs).
//! 5. For TCP/UDP only: Port (2 bytes, big-endian) FIRST, then Address:
//!    - Address type: 1 byte (1=IPv4 [4 bytes], 2=Domain [1-byte length +
//!      domain], 3=IPv6 [16 bytes]).
//!
//! Response header: Version (1 byte, must equal the request version) then
//! Addons (same length-prefixed protobuf form).
//!
//! UDP body framing: each datagram is prefixed with a 2-byte big-endian length.
//!
//! The account ID is secret material: it is never formatted into error messages
//! (AGENTS §2, SPECIFICATION §7).

#![forbid(unsafe_code)]

use std::fmt;
use std::io;

use prost::Message as _;

pub mod client;
pub mod vision;

/// VLESS protocol version byte. Only version 0 is defined.
pub const VERSION: u8 = 0;

/// VLESS request command (Xray `RequestCommand` byte values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// Stream command (TCP).
    Tcp = 0x01,
    /// Packet command (UDP).
    Udp = 0x02,
    /// Multiplexed command; carries no address.
    Mux = 0x03,
    /// Reverse command; carries no address.
    Rvs = 0x04,
}

impl Command {
    /// Decode a command byte, rejecting unknown values.
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            0x03 => Ok(Self::Mux),
            0x04 => Ok(Self::Rvs),
            other => Err(Error::protocol(format!("unknown command byte {other}"))),
        }
    }

    /// Whether this command carries an address in the request header.
    #[must_use]
    pub fn has_address(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

/// A VLESS target address. The domain variant stores the raw domain bytes; the
/// reference validates the domain character set, which this codec enforces on
/// decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// IPv4 (4 bytes).
    Ipv4([u8; 4]),
    /// IPv6 (16 bytes).
    Ipv6([u8; 16]),
    /// Domain name (validated character set on decode).
    Domain(String),
}

/// Address-type bytes used on the wire (Xray `AddressTypeIPv4/Domain/IPv6`).
const ADDR_IPV4: u8 = 1;
const ADDR_DOMAIN: u8 = 2;
const ADDR_IPV6: u8 = 3;

/// Maximum domain length accepted by the reference (`isDomainTooLong` rejects
/// domains of 256+ bytes on write; the wire length byte caps at 255).
const MAX_DOMAIN_LEN: usize = 255;

/// VLESS header addons: a protobuf `{ Flow: string, Seed: bytes }`.
///
/// Defined with `prost` so the wire encoding matches the Xray reference exactly.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Addons {
    /// Flow identifier (e.g. `xtls-rprx-vision` for Vision).
    #[prost(string, tag = "1")]
    pub flow: String,
    /// Vision seed bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub seed: Vec<u8>,
}

impl Addons {
    /// The Vision flow identifier (Xray `vless.XRV`).
    pub const XRV_FLOW: &'static str = "xtls-rprx-vision";

    /// Whether these addons carry a Vision flow.
    #[must_use]
    pub fn is_vision(&self) -> bool {
        self.flow == Self::XRV_FLOW
    }
}

/// A decoded VLESS request header.
#[derive(Clone, Debug)]
pub struct RequestHeader {
    /// Target command.
    pub command: Command,
    /// Target address (only present for TCP/UDP commands).
    pub address: Option<Address>,
    /// Decoded addons.
    pub addons: Addons,
}

/// A decoded VLESS response header.
#[derive(Clone, Debug)]
pub struct ResponseHeader {
    /// Decoded addons.
    pub addons: Addons,
}

/// A VLESS codec error that never carries secret material.
///
/// The 16-byte account ID is secret and is never formatted into messages
/// (AGENTS §2, SPECIFICATION §7). Only structural / protocol descriptions are
/// surfaced.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
}

#[derive(Debug)]
enum ErrorKind {
    /// The input ended before a required field was complete.
    UnexpectedEof,
    /// A protocol field had an invalid value or shape.
    Protocol(String),
    /// An underlying IO error.
    Io(io::Error),
}

impl Error {
    fn protocol(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Protocol(msg.into()),
        }
    }
    fn eof() -> Self {
        Self {
            kind: ErrorKind::UnexpectedEof,
        }
    }
    fn io(err: io::Error) -> Self {
        Self {
            kind: ErrorKind::Io(err),
        }
    }

    /// A short, stable, non-secret description of the failure category.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self.kind {
            ErrorKind::UnexpectedEof => "unexpected-eof",
            ErrorKind::Protocol(_) => "protocol",
            ErrorKind::Io(_) => "io",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::UnexpectedEof => write!(f, "unexpected end of input"),
            ErrorKind::Protocol(m) => write!(f, "protocol error: {m}"),
            ErrorKind::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ErrorKind::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::io(err)
    }
}

impl From<prost::EncodeError> for Error {
    // J (D-54 б3 с2): недостижимо — `prost::EncodeError::new` имеет
    // видимость pub(crate), а encode в динамически растущий Vec
    // непроверяемо падуч (ёмкость всегда растёт). Конверсия нужна
    // для `?` на пути encode_addons (полнота поверхности ошибок).
    fn from(err: prost::EncodeError) -> Self {
        Self::protocol(format!("addons encode: {err}"))
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Encode a VLESS request header into `out`.
///
/// `account_id` is the 16-byte UUID and is treated as secret: it is written to
/// the output but never logged or included in errors. `port` is the target port
/// and is written before the address, matching the reference `PortThenAddress`
/// ordering; it is only written for TCP/UDP commands.
///
/// The addons are emitted only when `header.addons.flow == Addons::XRV_FLOW`
/// (Vision) or a non-empty seed is present; otherwise a single zero length byte
/// is written, matching the reference `EncodeHeaderAddons`.
pub fn encode_request_header(
    account_id: &[u8; 16],
    port: u16,
    header: &RequestHeader,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.push(VERSION);
    // Account ID (secret; written, never logged).
    out.extend_from_slice(account_id);
    // Addons: length-prefixed protobuf.
    encode_addons(&header.addons, out)?;
    // Command.
    out.push(header.command as u8);
    // Address (port first) for TCP/UDP only.
    if header.command.has_address() {
        let addr = header
            .address
            .as_ref()
            .ok_or_else(|| Error::protocol("TCP/UDP command requires an address"))?;
        encode_addrport(port, addr, out)?;
    }
    Ok(())
}

/// Encode an address plus its port in the shared port-first wire layout
/// (port as 2 bytes big-endian, then the typed address block). This is the
/// XUDP `PortThenAddress` format used by both the VLESS request header and the
/// VLESS multiplex (XMUX) frame metadata, so it is a single source of truth
/// reused by both codecs (no duplicated address encoding).
pub fn encode_addrport(port: u16, addr: &Address, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&port.to_be_bytes());
    encode_typed_address(addr, out)
}

/// Decode an address plus its port from the shared port-first wire layout.
/// Returns the port and address, advancing `pos` past the block.
pub fn decode_addrport(input: &[u8], pos: &mut usize) -> Result<(u16, Address)> {
    let port = read_u16_be(input, pos)?;
    let addr = decode_typed_address(input, pos)?;
    Ok((port, addr))
}

/// Encode a VLESS response header into `out`.
pub fn encode_response_header(header: &ResponseHeader, out: &mut Vec<u8>) -> Result<()> {
    out.push(VERSION);
    encode_addons(&header.addons, out)?;
    Ok(())
}

/// Encode the length-prefixed addons block.
fn encode_addons(addons: &Addons, out: &mut Vec<u8>) -> Result<()> {
    if addons.is_vision() || !addons.seed.is_empty() {
        let mut buf = Vec::new();
        addons.encode(&mut buf)?;
        // Length is a single byte in the wire format; reject oversized addons.
        u8::try_from(buf.len())
            .map_err(|_| Error::protocol("addons too large for length-prefixed form"))?;
        out.push(buf.len() as u8);
        out.extend_from_slice(&buf);
    } else {
        out.push(0);
    }
    Ok(())
}

/// Encode only the typed address block (no port), used after the port.
fn encode_typed_address(addr: &Address, out: &mut Vec<u8>) -> Result<()> {
    match addr {
        Address::Ipv4(ip) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(ip);
        }
        Address::Ipv6(ip) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(ip);
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() {
                return Err(Error::protocol("domain must not be empty"));
            }
            if bytes.len() > MAX_DOMAIN_LEN {
                return Err(Error::protocol("domain too long"));
            }
            out.push(ADDR_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    Ok(())
}

/// Decode a VLESS request header from `input` starting at `offset`.
///
/// On success returns the decoded request header, the target port (valid only
/// for TCP/UDP commands; zero otherwise) and the new offset. The account ID is
/// validated only for length; its value is never logged.
pub fn decode_request_header(input: &[u8], offset: usize) -> Result<(RequestHeader, u16, usize)> {
    let mut pos = offset;
    // Version.
    let version = read_u8(input, &mut pos)?;
    if version != VERSION {
        return Err(Error::protocol(format!("unsupported version {version}")));
    }
    // Account ID (16 bytes); value is secret and not surfaced.
    if pos + 16 > input.len() {
        return Err(Error::eof());
    }
    pos += 16;
    // Addons.
    let addons = decode_addons(input, &mut pos)?;
    // Command.
    let command = Command::from_byte(read_u8(input, &mut pos)?)?;
    // Address (port first) for TCP/UDP.
    let mut address = None;
    let mut port = 0u16;
    if command.has_address() {
        let (p, addr) = decode_addrport(input, &mut pos)?;
        port = p;
        address = Some(addr);
    }
    Ok((
        RequestHeader {
            command,
            address,
            addons,
        },
        port,
        pos,
    ))
}

/// Decode a VLESS response header from `input` starting at `offset`.
pub fn decode_response_header(input: &[u8], offset: usize) -> Result<(ResponseHeader, usize)> {
    let mut pos = offset;
    let version = read_u8(input, &mut pos)?;
    if version != VERSION {
        return Err(Error::protocol(format!(
            "unexpected response version {version}"
        )));
    }
    let addons = decode_addons(input, &mut pos)?;
    Ok((ResponseHeader { addons }, pos))
}

/// Decode the length-prefixed addons block.
fn decode_addons(input: &[u8], pos: &mut usize) -> Result<Addons> {
    let len = read_u8(input, pos)? as usize;
    if len == 0 {
        return Ok(Addons::default());
    }
    if *pos + len > input.len() {
        return Err(Error::eof());
    }
    let addons = prost::Message::decode(&input[*pos..*pos + len])
        .map_err(|e| Error::protocol(format!("addons decode: {e}")))?;
    *pos += len;
    Ok(addons)
}

/// Decode a typed address block (no port).
fn decode_typed_address(input: &[u8], pos: &mut usize) -> Result<Address> {
    let addr_type = read_u8(input, pos)?;
    match addr_type {
        ADDR_IPV4 => {
            if *pos + 4 > input.len() {
                return Err(Error::eof());
            }
            let mut ip = [0u8; 4];
            ip.copy_from_slice(&input[*pos..*pos + 4]);
            *pos += 4;
            Ok(Address::Ipv4(ip))
        }
        ADDR_IPV6 => {
            if *pos + 16 > input.len() {
                return Err(Error::eof());
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&input[*pos..*pos + 16]);
            *pos += 16;
            Ok(Address::Ipv6(ip))
        }
        ADDR_DOMAIN => {
            let domain_len = read_u8(input, pos)? as usize;
            if domain_len == 0 {
                return Err(Error::protocol("domain length must not be zero"));
            }
            if *pos + domain_len > input.len() {
                return Err(Error::eof());
            }
            let domain = &input[*pos..*pos + domain_len];
            // The reference treats a domain that looks like an IP prefix
            // (`[` or digit) as a possible embedded address; for the codec we
            // validate the character set directly.
            if !is_valid_domain(domain) {
                return Err(Error::protocol("invalid domain name"));
            }
            // J (D-54 б3 с2): ошибка UTF-8 недостижима — проверка
            // алфавита выше принимает только ASCII-байты, а ASCII ⊂ UTF-8.
            let domain_str = String::from_utf8(domain.to_vec())
                .map_err(|_| Error::protocol("domain is not valid UTF-8"))?;
            *pos += domain_len;
            Ok(Address::Domain(domain_str))
        }
        other => Err(Error::protocol(format!("unknown address type {other}"))),
    }
}

/// Domain character-set validation matching the reference `isValidDomain`
/// (alphanumerics, `-`, `.`, `_`).
fn is_valid_domain(domain: &[u8]) -> bool {
    !domain.is_empty()
        && domain.iter().all(|&c| {
            c.is_ascii_digit() || c.is_ascii_alphabetic() || c == b'-' || c == b'.' || c == b'_'
        })
}

fn read_u8(input: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= input.len() {
        return Err(Error::eof());
    }
    let b = input[*pos];
    *pos += 1;
    Ok(b)
}

fn read_u16_be(input: &[u8], pos: &mut usize) -> Result<u16> {
    if *pos + 2 > input.len() {
        return Err(Error::eof());
    }
    let v = u16::from_be_bytes([input[*pos], input[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

/// Frame a single UDP datagram with the VLESS 2-byte big-endian length prefix.
///
/// The reference `MultiLengthPacketWriter` skips datagrams whose length is zero
/// or whose length plus the 2-byte prefix would exceed the buffer size; this
/// mirrors that by rejecting empty datagrams and datagrams whose payload does
/// not fit in a `u16` length.
pub fn frame_udp_datagram(payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if payload.is_empty() {
        return Err(Error::protocol("empty UDP datagram"));
    }
    let len = u16::try_from(payload.len())
        .map_err(|_| Error::protocol("UDP datagram too large for 2-byte length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Parse one length-prefixed UDP datagram from `input` starting at `offset`.
///
/// Returns the payload slice and the new offset.
pub fn parse_udp_datagram(input: &[u8], offset: usize) -> Result<(&[u8], usize)> {
    let mut pos = offset;
    let len = read_u16_be(input, &mut pos)? as usize;
    if len == 0 {
        return Err(Error::protocol("zero-length UDP datagram"));
    }
    if pos + len > input.len() {
        return Err(Error::eof());
    }
    let payload = &input[pos..pos + len];
    pos += len;
    Ok((payload, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed, non-secret test account id (all zeroes). Real account ids are
    /// secret; this test vector is synthetic.
    fn test_account_id() -> [u8; 16] {
        [0x11; 16]
    }

    #[test]
    fn tcp_request_header_roundtrip_ipv4() {
        let id = test_account_id();
        let header = RequestHeader {
            command: Command::Tcp,
            address: Some(Address::Ipv4([192, 0, 2, 1])),
            addons: Addons::default(),
        };
        let mut buf = Vec::new();
        encode_request_header(&id, 443, &header, &mut buf).unwrap();

        // Exact wire layout: version(1) + id(16) + addons_len(1=0) + command(1)
        // + port(2 BE) + addr_type(1=1) + ipv4(4).
        assert_eq!(buf.len(), 1 + 16 + 1 + 1 + 2 + 1 + 4);
        assert_eq!(buf[0], VERSION);
        assert_eq!(buf[17], 0); // no addons
        assert_eq!(buf[18], Command::Tcp as u8);
        assert_eq!(&buf[19..21], &443u16.to_be_bytes());
        assert_eq!(buf[21], ADDR_IPV4);
        assert_eq!(&buf[22..26], &[192, 0, 2, 1]);

        let (decoded, port, next) = decode_request_header(&buf, 0).unwrap();
        assert_eq!(next, buf.len());
        assert_eq!(port, 443);
        assert_eq!(decoded.command, Command::Tcp);
        assert_eq!(decoded.address, Some(Address::Ipv4([192, 0, 2, 1])));
        assert_eq!(decoded.addons, Addons::default());
    }

    #[test]
    fn addrport_matches_xray_wire_vector() {
        // Xray frame_test.go targetBytes addrport portion for
        // TCPDestination(DomainAddress("example.test"), 443):
        //   port(2 BE)=0x01bb + family(1)=2(domain) + len(1)=0x0c + "example.test".
        let mut buf = Vec::new();
        encode_addrport(443, &Address::Domain("example.test".to_string()), &mut buf).unwrap();
        let mut want = vec![0x01, 0xbb, ADDR_DOMAIN, 0x0c];
        want.extend_from_slice(b"example.test");
        assert_eq!(buf, want);

        let mut pos = 0;
        let (port, addr) = decode_addrport(&buf, &mut pos).unwrap();
        assert_eq!(pos, buf.len());
        assert_eq!(port, 443);
        assert_eq!(addr, Address::Domain("example.test".to_string()));
    }

    #[test]
    fn udp_request_header_domain_roundtrip() {
        let id = test_account_id();
        let header = RequestHeader {
            command: Command::Udp,
            address: Some(Address::Domain("example.com".to_string())),
            addons: Addons::default(),
        };
        let mut buf = Vec::new();
        encode_request_header(&id, 5353, &header, &mut buf).unwrap();

        let (decoded, port, next) = decode_request_header(&buf, 0).unwrap();
        assert_eq!(next, buf.len());
        assert_eq!(port, 5353);
        assert_eq!(decoded.command, Command::Udp);
        assert_eq!(
            decoded.address,
            Some(Address::Domain("example.com".to_string()))
        );
    }

    #[test]
    fn mux_command_carries_no_address() {
        let id = test_account_id();
        let header = RequestHeader {
            command: Command::Mux,
            address: None,
            addons: Addons::default(),
        };
        let mut buf = Vec::new();
        encode_request_header(&id, 0, &header, &mut buf).unwrap();
        // version + id + addons_len + command, no port/address.
        assert_eq!(buf.len(), 1 + 16 + 1 + 1);

        let (decoded, port, _) = decode_request_header(&buf, 0).unwrap();
        assert_eq!(decoded.command, Command::Mux);
        assert_eq!(decoded.address, None);
        assert_eq!(port, 0);
    }

    #[test]
    fn vision_flow_emits_addons_protobuf() {
        let id = test_account_id();
        let addons = Addons {
            flow: Addons::XRV_FLOW.to_string(),
            seed: vec![0xAA, 0xBB],
        };
        let header = RequestHeader {
            command: Command::Tcp,
            address: Some(Address::Ipv4([10, 0, 0, 1])),
            addons: addons.clone(),
        };
        let mut buf = Vec::new();
        encode_request_header(&id, 443, &header, &mut buf).unwrap();

        // addons length byte must be non-zero and match the protobuf size.
        let addons_len = buf[17] as usize;
        assert!(addons_len > 0);
        assert_eq!(buf.len(), 1 + 16 + 1 + addons_len + 1 + 2 + 1 + 4);

        let (decoded, _, _) = decode_request_header(&buf, 0).unwrap();
        assert_eq!(decoded.addons.flow, Addons::XRV_FLOW);
        assert_eq!(decoded.addons.seed, vec![0xAA, 0xBB]);
        assert!(decoded.addons.is_vision());
    }

    #[test]
    fn non_vision_flow_emits_zero_addons() {
        let id = test_account_id();
        let addons = Addons {
            flow: "some-other-flow".to_string(),
            seed: vec![],
        };
        let header = RequestHeader {
            command: Command::Tcp,
            address: Some(Address::Ipv4([10, 0, 0, 1])),
            addons,
        };
        let mut buf = Vec::new();
        encode_request_header(&id, 443, &header, &mut buf).unwrap();
        // Non-Vision, empty seed -> zero addons length byte (matches reference).
        assert_eq!(buf[17], 0);
    }

    #[test]
    fn response_header_roundtrip() {
        let header = ResponseHeader {
            addons: Addons {
                flow: String::new(),
                seed: vec![1, 2, 3],
            },
        };
        let mut buf = Vec::new();
        encode_response_header(&header, &mut buf).unwrap();
        let (decoded, next) = decode_response_header(&buf, 0).unwrap();
        assert_eq!(next, buf.len());
        assert_eq!(decoded.addons.seed, vec![1, 2, 3]);
    }

    #[test]
    fn udp_datagram_framing_roundtrip() {
        let mut buf = Vec::new();
        frame_udp_datagram(b"hello", &mut buf).unwrap();
        frame_udp_datagram(b"world!", &mut buf).unwrap();

        let (p1, off) = parse_udp_datagram(&buf, 0).unwrap();
        assert_eq!(p1, b"hello");
        let (p2, off2) = parse_udp_datagram(&buf, off).unwrap();
        assert_eq!(p2, b"world!");
        assert_eq!(off2, buf.len());
    }

    #[test]
    fn udp_empty_datagram_rejected() {
        let mut buf = Vec::new();
        assert!(frame_udp_datagram(b"", &mut buf).is_err());
    }

    #[test]
    fn unknown_command_rejected() {
        // Build a header with an invalid command byte (0x09).
        let mut buf = Vec::new();
        buf.push(VERSION);
        buf.extend_from_slice(&[0u8; 16]);
        buf.push(0); // no addons
        buf.push(0x09); // invalid command
        assert!(decode_request_header(&buf, 0).is_err());
    }

    #[test]
    fn invalid_domain_rejected() {
        let id = test_account_id();
        // Domain with an invalid character (space).
        let mut buf = Vec::new();
        buf.push(VERSION);
        buf.extend_from_slice(&id);
        buf.push(0); // no addons
        buf.push(Command::Tcp as u8);
        buf.extend_from_slice(&80u16.to_be_bytes());
        buf.push(ADDR_DOMAIN);
        buf.push(5);
        buf.extend_from_slice(&b"bad domain"[..5]); // contains a space at index 3
        assert!(decode_request_header(&buf, 0).is_err());
    }

    #[test]
    fn truncated_input_is_unexpected_eof() {
        let id = test_account_id();
        let header = RequestHeader {
            command: Command::Tcp,
            address: Some(Address::Ipv4([1, 2, 3, 4])),
            addons: Addons::default(),
        };
        let mut buf = Vec::new();
        encode_request_header(&id, 443, &header, &mut buf).unwrap();
        // Truncate mid-address.
        let truncated = &buf[..buf.len() - 2];
        assert!(matches!(
            decode_request_header(truncated, 0),
            Err(e) if e.kind() == "unexpected-eof"
        ));
    }

    #[test]
    fn error_kind_is_stable_and_non_secret() {
        let e = Error::protocol("bad thing");
        assert_eq!(e.kind(), "protocol");
        assert!(e.to_string().contains("bad thing"));
    }

    // -----------------------------------------------------------------------
    // D-54 б3 с2: поверхности ошибок, границы кодека, Rvs.
    // -----------------------------------------------------------------------

    #[test]
    fn rvs_command_decoded_without_address() {
        // D-54 б3 с2: команда 0x04 (Rvs) — без адреса, как Mux.
        let id = test_account_id();
        let mut buf = Vec::new();
        buf.push(VERSION);
        buf.extend_from_slice(&id);
        buf.push(0); // no addons
        buf.push(0x04); // Rvs
        let (decoded, port, next) = decode_request_header(&buf, 0).unwrap();
        assert_eq!(decoded.command, Command::Rvs);
        assert_eq!(decoded.address, None);
        assert_eq!(port, 0);
        assert_eq!(next, buf.len());
        // Не-каноничный байт команды отклоняется (существовавший тест
        // покрывает 0x09; здесь — соседняя граница 0x05).
        buf[18] = 0x05;
        assert!(decode_request_header(&buf, 0).is_err());
    }

    #[test]
    fn tcp_command_without_address_rejected() {
        // D-54 б3 с2: TCP/UDP требуют адрес на encode.
        let id = test_account_id();
        let header = RequestHeader {
            command: Command::Tcp,
            address: None,
            addons: Addons::default(),
        };
        let mut buf = Vec::new();
        let err = encode_request_header(&id, 443, &header, &mut buf).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn oversized_addons_rejected() {
        // D-54 б3 с2: protobuf addons > 255 байт не влезают в
        // однобайтовую длину-префикс wire-формата.
        let id = test_account_id();
        let addons = Addons {
            flow: String::new(),
            seed: vec![0xAB; 300],
        };
        let header = RequestHeader {
            command: Command::Tcp,
            address: Some(Address::Ipv4([10, 0, 0, 1])),
            addons,
        };
        let mut buf = Vec::new();
        let err = encode_request_header(&id, 443, &header, &mut buf).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn ipv6_address_roundtrip_and_truncation() {
        // D-54 б3 с2: IPv6-ветка encode/decode + усечение.
        let ip = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut buf = Vec::new();
        encode_addrport(8443, &Address::Ipv6(ip), &mut buf).unwrap();
        assert_eq!(&buf[0..2], &8443u16.to_be_bytes());
        assert_eq!(buf[2], ADDR_IPV6);
        assert_eq!(&buf[3..19], &ip);
        let mut pos = 0;
        let (port, addr) = decode_addrport(&buf, &mut pos).unwrap();
        assert_eq!(port, 8443);
        assert_eq!(addr, Address::Ipv6(ip));
        // Усечённый IPv6-блок — unexpected-eof.
        let short = buf[..10].to_vec();
        let mut pos2 = 0;
        assert!(matches!(
            decode_addrport(&short, &mut pos2),
            Err(e) if e.kind() == "unexpected-eof"
        ));
    }

    #[test]
    fn domain_bounds_enforced_on_encode() {
        // D-54 б3 с2: пустой домен и домен > 255 отклоняются; 255 — ок.
        let mut buf = Vec::new();
        assert!(encode_addrport(80, &Address::Domain(String::new()), &mut buf).is_err());
        let long = "a".repeat(256);
        let mut buf2 = Vec::new();
        assert!(encode_addrport(80, &Address::Domain(long), &mut buf2).is_err());
        let ok = "a".repeat(255);
        let mut buf3 = Vec::new();
        encode_addrport(80, &Address::Domain(ok), &mut buf3).unwrap();
    }

    /// Собрать request-заголовок (version+id+пустые addons+TCP+порт) с
    /// данным адрес-блоком.
    fn request_with_addr_block(block: &[u8]) -> Vec<u8> {
        let mut buf = vec![VERSION];
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(0); // no addons
        buf.push(Command::Tcp as u8);
        buf.extend_from_slice(&443u16.to_be_bytes());
        buf.extend_from_slice(block);
        buf
    }

    #[test]
    fn request_version_mismatch_rejected() {
        // D-54 б3 с2: версия запроса != 0.
        let mut buf = request_with_addr_block(&[ADDR_IPV4, 1, 2, 3, 4]);
        buf[0] = 0xFF;
        let err = decode_request_header(&buf, 0).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn response_version_mismatch_rejected() {
        // D-54 б3 с2: версия ответа != 0.
        let err = decode_response_header(&[0xFF, 0x00], 0).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn truncated_account_id_eof() {
        // D-54 б3 с2: id короче 16 байт.
        let mut buf = vec![VERSION];
        buf.extend_from_slice(&[0x11; 10]);
        assert!(matches!(
            decode_request_header(&buf, 0),
            Err(e) if e.kind() == "unexpected-eof"
        ));
    }

    #[test]
    fn truncated_addons_eof() {
        // D-54 б3 с2: заявленная длина addons превышает остаток.
        let mut buf = vec![VERSION];
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(5); // addons_len = 5, байт нет
        assert!(matches!(
            decode_request_header(&buf, 0),
            Err(e) if e.kind() == "unexpected-eof"
        ));
    }

    #[test]
    fn invalid_addons_protobuf_rejected() {
        // D-54 б3 с2: 0xFF — тег с невалидным wire type (7).
        let mut buf = vec![VERSION];
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(1);
        buf.push(0xFF);
        let err = decode_request_header(&buf, 0).unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[test]
    fn domain_decode_guards() {
        // D-54 б3 с2: нулевая длина домена, усечённый домен, неизвестный
        // тип адреса, усечённый порт.
        // Нулевая длина.
        let buf = request_with_addr_block(&[ADDR_DOMAIN, 0]);
        assert_eq!(
            decode_request_header(&buf, 0).unwrap_err().kind(),
            "protocol"
        );
        // Усечённый домен (заявлено 5, есть 3).
        let mut buf = request_with_addr_block(&[ADDR_DOMAIN, 5]);
        buf.extend_from_slice(b"abc");
        assert!(matches!(
            decode_request_header(&buf, 0),
            Err(e) if e.kind() == "unexpected-eof"
        ));
        // Неизвестный тип адреса.
        let buf = request_with_addr_block(&[0x09]);
        assert_eq!(
            decode_request_header(&buf, 0).unwrap_err().kind(),
            "protocol"
        );
        // Усечённый порт (нет 2 байт после команды).
        let mut buf = vec![VERSION];
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(0);
        buf.push(Command::Tcp as u8);
        assert!(matches!(
            decode_request_header(&buf, 0),
            Err(e) if e.kind() == "unexpected-eof"
        ));
    }

    #[test]
    fn udp_datagram_guards() {
        // D-54 б3 с2: границы UDP-фрейминга.
        // Payload > u16 при frame.
        let mut buf = Vec::new();
        let big = vec![0u8; 65_536];
        assert_eq!(
            frame_udp_datagram(&big, &mut buf).unwrap_err().kind(),
            "protocol"
        );
        // Нулевая длина при parse.
        assert_eq!(
            parse_udp_datagram(&[0x00, 0x00], 0).unwrap_err().kind(),
            "protocol"
        );
        // Усечённый payload при parse.
        assert!(matches!(
            parse_udp_datagram(&[0x00, 0x05, b'a', b'b'], 0),
            Err(e) if e.kind() == "unexpected-eof"
        ));
    }

    #[test]
    fn error_surfaces_io_eof_protocol() {
        // D-54 б3 с2: полная поверхность Error: kind/Display/source/From.
        // Io-конверсия.
        let io_err = Error::from(std::io::Error::other("boom"));
        assert_eq!(io_err.kind(), "io");
        assert!(io_err.to_string().starts_with("io error:"));
        assert!(std::error::Error::source(&io_err).is_some());
        // Eof-ветка.
        let eof_err = decode_request_header(&[], 0).unwrap_err();
        assert_eq!(eof_err.kind(), "unexpected-eof");
        assert_eq!(eof_err.to_string(), "unexpected end of input");
        assert!(std::error::Error::source(&eof_err).is_none());
        // Protocol-ветка.
        let proto_err = decode_request_header(&[0xFF], 0).unwrap_err();
        assert_eq!(proto_err.kind(), "protocol");
        assert!(proto_err.to_string().starts_with("protocol error:"));
        assert!(std::error::Error::source(&proto_err).is_none());
    }
}
