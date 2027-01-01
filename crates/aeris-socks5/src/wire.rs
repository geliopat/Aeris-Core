//! SOCKS5 wire grammar: addresses (RFC 1928 §5), UDP relay packet framing
//! (RFC 1928 §7), host:port parsing (reference `ParseAddr`).
//!
//! NOTE the address family bytes here (`0x01`=IPv4, `0x03`=domain,
//! `0x04`=IPv6) differ from the VMess header serializer; the Trojan codec
//! shares the SOCKS assignment (`0x01`/`0x03`/`0x04`) but is a SEPARATE
//! crate with its own port-last framing rules - do not cross ports.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Error, ErrorKind, Result};

/// ATYP byte: IPv4 (4 bytes follow).
pub const ATYP_IPV4: u8 = 0x01;
/// ATYP byte: domain name (length byte ? bytes follow).
pub const ATYP_DOMAIN: u8 = 0x03;
/// ATYP byte: IPv6 (16 bytes follow).
pub const ATYP_IPV6: u8 = 0x04;

/// Maximum domain length in bytes (u8 length prefix, reference
/// `MaxAddrLen` accounting: 1 + 1 + 255 + 2).
pub const MAX_DOMAIN_LEN: usize = 255;
/// Maximum username/password length in bytes (RFC 1929 u8 length prefix).
pub const MAX_AUTH_LEN: usize = 255;

/// Minimum UDP relay packet size (reference `DecodeUDPPacket`:
/// `len(packet) < 5` -> "insufficient length of packet").
const UDP_PACKET_MIN_LEN: usize = 5;

/// Address host part (without port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressHost {
    /// 4-byte IPv4 address.
    V4([u8; 4]),
    /// 16-byte IPv6 address.
    V6([u8; 16]),
    /// Domain name (1..=255 printable-ASCII bytes as they appear on wire).
    Domain(Vec<u8>),
}

impl AddressHost {
    /// Family byte for the SOCKS5 serializer (RFC 1928 §5).
    fn atyp(&self) -> u8 {
        match self {
            Self::V4(_) => ATYP_IPV4,
            Self::V6(_) => ATYP_IPV6,
            Self::Domain(_) => ATYP_DOMAIN,
        }
    }

    /// Raw address bytes (without family byte and port).
    fn bytes(&self) -> &[u8] {
        match self {
            Self::V4(a) => a,
            Self::V6(a) => a,
            Self::Domain(d) => d,
        }
    }

    /// Encoded length of this host part WITHOUT the family byte.
    fn encoded_len(&self) -> usize {
        match self {
            Self::V4(_) => 4,
            Self::V6(_) => 16,
            Self::Domain(d) => 1 + d.len(),
        }
    }
}

/// A SOCKS5 address: host + BE16 port (RFC 1928 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Address {
    /// Host part (IPv4 / IPv6 / domain).
    pub host: AddressHost,
    /// Port (big-endian on the wire).
    pub port: u16,
}

impl Socks5Address {
    /// Parse a `host:port` string (reference `ParseAddr` semantics):
    ///
    /// * bracketed IPv6 (`[::1]:80`) or bare IPv4/IPv6 literal -> IP family;
    /// * anything else -> domain (1..=255 printable-ASCII bytes; the
    ///   reference accepts any bytes <= 255 - see crate docs for the
    ///   documented strict-superset divergence);
    /// * port must be decimal `u16`.
    ///
    /// Mirrors Go `net.SplitHostPort` colon rules: a bare (unbracketed)
    /// host must contain exactly one colon.
    pub fn parse(s: &str) -> Result<Self> {
        let (host, port_str) = split_host_port(s)?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| Error::new(ErrorKind::InvalidAddress, "port out of range"))?;
        Self::from_host(host, port)
    }

    /// Build an address from an already-separated host string (IP literal or
    /// domain, validated as in [`Self::parse`]) + port.
    pub fn from_host(host: &str, port: u16) -> Result<Self> {
        let host = if host.starts_with('[') {
            // Bracketed IPv6 literal.
            let inner = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidAddress, "unterminated IPv6 bracket")
                })?;
            let ip = IpAddr::from_str(inner)
                .map_err(|_| Error::new(ErrorKind::InvalidAddress, "malformed IPv6 literal"))?;
            host_from_ip(ip)
        } else if let Ok(ip) = IpAddr::from_str(host) {
            host_from_ip(ip)
        } else {
            domain_host(host)?
        };
        Ok(Self { host, port })
    }

    /// Build an address from an already-parsed IP literal + port.
    #[must_use]
    pub fn from_ip(ip: IpAddr, port: u16) -> Self {
        Self {
            host: host_from_ip(ip),
            port,
        }
    }

    /// Serialized wire form: `ATYP ? addr ? BE16(port)`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.host.encoded_len() + 2);
        out.push(self.host.atyp());
        match &self.host {
            AddressHost::Domain(d) => {
                // Length byte is validated at construction (<= 255).
                out.push(d.len() as u8);
                out.extend_from_slice(d);
            }
            other => out.extend_from_slice(other.bytes()),
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        out
    }

    /// Decode an address from a byte slice (used by the async read path and
    /// by UDP packet framing). Returns the address and consumed length.
    pub fn decode_bytes(buf: &[u8]) -> Result<(Self, usize)> {
        let (&atyp, rest) = buf
            .split_first()
            .ok_or(Error::new(ErrorKind::Truncated, "address truncated"))?;
        let body_len = match atyp {
            ATYP_IPV4 => 4 + 2,
            ATYP_IPV6 => 16 + 2,
            ATYP_DOMAIN => {
                let (&len, _) = rest
                    .split_first()
                    .ok_or(Error::new(ErrorKind::Truncated, "domain length truncated"))?;
                // domain bytes + port
                1 + len as usize + 2
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::AddressTypeNotSupported,
                    "unknown address type",
                ));
            }
        };
        if rest.len() < body_len {
            return Err(Error::new(ErrorKind::Truncated, "address truncated"));
        }
        // `rest` points past the ATYP byte: body, then BE16 port.
        let (host, body_len) = match atyp {
            ATYP_IPV4 => (
                AddressHost::V4(rest[..4].try_into().expect("4 bytes checked")),
                4,
            ),
            ATYP_IPV6 => (
                AddressHost::V6(rest[..16].try_into().expect("16 bytes checked")),
                16,
            ),
            _ => {
                let len = rest[0] as usize;
                (AddressHost::Domain(rest[1..1 + len].to_vec()), 1 + len)
            }
        };
        let port = u16::from_be_bytes([rest[body_len], rest[body_len + 1]]);
        // Total consumed: ATYP(1) + body + port(2).
        Ok((Self { host, port }, 1 + body_len + 2))
    }

    /// Read an address from an async stream (reference `ReadAddr`
    /// semantics: family byte, then family-specific body, then BE16 port).
    pub async fn decode_async<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Self> {
        let mut atyp = [0u8; 1];
        read_exact(stream, &mut atyp).await?;
        // NOTE the domain length byte is consumed by its OWN read below,
        // so the body buffer holds exactly `len` domain bytes (NOT
        // `1 + len` - double-counting the length byte desyncs the stream;
        // regression: domain BND.ADDR reply hung the handshake).
        let mut body = vec![
            0u8;
            match atyp[0] {
                ATYP_IPV4 => 4,
                ATYP_IPV6 => 16,
                ATYP_DOMAIN => {
                    let mut len = [0u8; 1];
                    read_exact(stream, &mut len).await?;
                    len[0] as usize
                }
                _ => {
                    return Err(Error::new(
                        ErrorKind::AddressTypeNotSupported,
                        "unknown address type",
                    ));
                }
            }
        ];
        read_exact(stream, &mut body).await?;
        let mut port_bytes = [0u8; 2];
        read_exact(stream, &mut port_bytes).await?;

        let host = match atyp[0] {
            ATYP_IPV4 => AddressHost::V4(body[..4].try_into().expect("4 bytes read")),
            ATYP_IPV6 => AddressHost::V6(body[..16].try_into().expect("16 bytes read")),
            // Body IS the domain (length byte already consumed).
            _ => AddressHost::Domain(body),
        };
        Ok(Self {
            host,
            port: u16::from_be_bytes(port_bytes),
        })
    }

    /// Writable socket address (reference `Addr.UDPAddr()`): IPv4/IPv6 only,
    /// `None` for domains - the reference adapter turns that into
    /// "invalid UDP bind address".
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match &self.host {
            AddressHost::V4(a) => Some(SocketAddr::new(IpAddr::V4((*a).into()), self.port)),
            AddressHost::V6(a) => Some(SocketAddr::new(IpAddr::V6((*a).into()), self.port)),
            AddressHost::Domain(_) => None,
        }
    }

    /// Whether the host is an unspecified IP (`0.0.0.0` / `::`) - the
    /// reference adapter substitutes the server IP for such binds.
    #[must_use]
    pub fn host_is_unspecified_ip(&self) -> bool {
        match &self.host {
            AddressHost::V4(a) => a.iter().all(|b| *b == 0),
            AddressHost::V6(a) => a.iter().all(|b| *b == 0),
            AddressHost::Domain(_) => false,
        }
    }
}

impl fmt::Display for Socks5Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            AddressHost::V4(a) => write!(f, "{}:{}", std::net::Ipv4Addr::from(*a), self.port),
            AddressHost::V6(a) => write!(f, "[{}]:{}", std::net::Ipv6Addr::from(*a), self.port),
            AddressHost::Domain(d) => {
                let host = String::from_utf8_lossy(d);
                write!(f, "{host}:{}", self.port)
            }
        }
    }
}

/// Encode a UDP relay packet: `{RSV(2)=0, FRAG=0} ? BND.ADDR ? payload`
/// (reference `EncodeUDPPacket`).
pub fn encode_udp_packet(addr: &Socks5Address, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(3 + addr_len(addr) + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&addr.encode());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a UDP relay packet (reference `DecodeUDPPacket` semantics):
/// minimum length, reserved field must be `{0, 0}`, FRAG must be `0`
/// (fragmentation unsupported - reference parity).
pub fn decode_udp_packet(packet: &[u8]) -> Result<(Socks5Address, &[u8])> {
    if packet.len() < UDP_PACKET_MIN_LEN {
        return Err(Error::new(
            ErrorKind::Truncated,
            "insufficient length of packet",
        ));
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err(Error::new(
            ErrorKind::ReservedNonZero,
            "reserved fields should be zero",
        ));
    }
    if packet[2] != 0 {
        return Err(Error::new(
            ErrorKind::FragmentedPayload,
            "discarding fragmented payload",
        ));
    }
    let (addr, consumed) =
        Socks5Address::decode_bytes(&packet[3..]).map_err(|e| match e.kind() {
            ErrorKind::Truncated => Error::new(ErrorKind::Truncated, "failed to read UDP header"),
            _ => e,
        })?;
    Ok((addr, &packet[3 + consumed..]))
}

/// Total encoded length of an address (atyp + body + port).
fn addr_len(addr: &Socks5Address) -> usize {
    1 + addr.host.encoded_len() + 2
}

fn host_from_ip(ip: IpAddr) -> AddressHost {
    match ip {
        IpAddr::V4(v4) => AddressHost::V4(v4.octets()),
        IpAddr::V6(v6) => AddressHost::V6(v6.octets()),
    }
}

/// Validate + build a domain host (fail-closed charset: printable ASCII,
/// non-empty, <= 255 bytes - see crate docs).
fn domain_host(host: &str) -> Result<AddressHost> {
    if host.is_empty() {
        return Err(Error::new(ErrorKind::InvalidAddress, "empty domain"));
    }
    if host.len() > MAX_DOMAIN_LEN {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "domain longer than 255 bytes",
        ));
    }
    if !host.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "domain contains non-printable bytes",
        ));
    }
    Ok(AddressHost::Domain(host.as_bytes().to_vec()))
}

/// Split `host:port` with Go `net.SplitHostPort` colon rules.
fn split_host_port(s: &str) -> Result<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']').ok_or(Error::new(
            ErrorKind::InvalidAddress,
            "missing ']' in IPv6 literal",
        ))?;
        let after = &rest[close + 1..];
        let port = after.strip_prefix(':').ok_or(Error::new(
            ErrorKind::InvalidAddress,
            "missing port after ']'",
        ))?;
        Ok((&s[..close + 2], port))
    } else {
        let (host, port) = s
            .rsplit_once(':')
            .ok_or(Error::new(ErrorKind::InvalidAddress, "missing port"))?;
        if host.contains(':') {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "too many colons in address (bare IPv6 needs brackets)",
            ));
        }
        Ok((host, port))
    }
}

/// `read_exact` with EOF/truncated classification (reference uses
/// `io.ReadFull`, whose UnexpectedEof surfaces as a short-read error).
pub(crate) async fn read_exact<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
) -> Result<()> {
    stream
        .read_exact(buf)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => Error::new(ErrorKind::Eof, "stream ended mid-frame"),
            _ => Error::new(ErrorKind::Io, "stream read error"),
        })
        .map(|_| ())
}

/// Write helper with Io classification (used by the handshake module).
pub(crate) async fn write_all<S: AsyncWriteExt + Unpin>(stream: &mut S, buf: &[u8]) -> Result<()> {
    stream
        .write_all(buf)
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "stream write error"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_literal() {
        let addr = Socks5Address::parse("192.168.1.1:443").unwrap();
        assert_eq!(addr.host, AddressHost::V4([192, 168, 1, 1]));
        assert_eq!(addr.port, 443);
        assert_eq!(addr.encode().len(), 1 + 4 + 2);
    }

    #[test]
    fn parse_bare_ipv6_literal() {
        let addr = Socks5Address::parse("::1:53").unwrap_err();
        assert_eq!(addr.kind(), ErrorKind::InvalidAddress);
    }

    #[test]
    fn parse_bracketed_ipv6() {
        let addr = Socks5Address::parse("[fe80::1]:80").unwrap();
        assert_eq!(addr.port, 80);
        assert!(matches!(addr.host, AddressHost::V6(_)));
        assert_eq!(addr.encode().len(), 1 + 16 + 2);
    }

    #[test]
    fn parse_domain() {
        let addr = Socks5Address::parse("example.com:1080").unwrap();
        assert_eq!(addr.host, AddressHost::Domain(b"example.com".to_vec()));
        assert_eq!(addr.port, 1080);
        let encoded = addr.encode();
        assert_eq!(encoded[0], ATYP_DOMAIN);
        assert_eq!(encoded[1] as usize, 11);
    }

    #[test]
    fn parse_rejects_bad_inputs() {
        assert!(matches!(
            Socks5Address::parse("no-port").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        ));
        assert!(matches!(
            Socks5Address::parse("host:99999").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        ));
        assert!(matches!(
            Socks5Address::parse("host:-1").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        ));
        // Domain with a space is rejected (fail-closed charset).
        assert!(matches!(
            Socks5Address::parse("bad domain:80").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        ));
        // 256-byte domain rejected.
        let long = format!("{}:80", "a".repeat(256));
        assert!(matches!(
            Socks5Address::parse(&long).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        ));
        // 255-byte domain accepted.
        let ok = format!("{}:80", "a".repeat(255));
        assert!(Socks5Address::parse(&ok).is_ok());
    }

    #[test]
    fn encode_decode_roundtrip() {
        for host in ["1.2.3.4:80", "[2001:db8::1]:443", "example.com:8080"] {
            let addr = Socks5Address::parse(host).unwrap();
            let encoded = addr.encode();
            let (decoded, consumed) = Socks5Address::decode_bytes(&encoded).unwrap();
            assert_eq!(decoded, addr, "roundtrip failed for {host}");
            assert_eq!(consumed, encoded.len());
        }
    }

    #[test]
    fn decode_bytes_rejects_unknown_atyp() {
        let buf = [0x02, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            Socks5Address::decode_bytes(&buf).unwrap_err().kind(),
            ErrorKind::AddressTypeNotSupported
        );
    }

    #[test]
    fn decode_bytes_rejects_truncated() {
        // ATYP=domain, len=10, but no body.
        let buf = [ATYP_DOMAIN, 10];
        assert_eq!(
            Socks5Address::decode_bytes(&buf).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn udp_packet_roundtrip() {
        let addr = Socks5Address::parse("93.184.216.34:443").unwrap();
        let payload = b"hello udp";
        let packet = encode_udp_packet(&addr, payload).unwrap();
        assert_eq!(packet[..3], [0, 0, 0]);
        let (decoded_addr, decoded_payload) = decode_udp_packet(&packet).unwrap();
        assert_eq!(decoded_addr, addr);
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn udp_packet_rejects_fragmentation() {
        let addr = Socks5Address::parse("1.1.1.1:53").unwrap();
        let mut packet = encode_udp_packet(&addr, b"x").unwrap();
        packet[2] = 1; // FRAG != 0
        assert_eq!(
            decode_udp_packet(&packet).unwrap_err().kind(),
            ErrorKind::FragmentedPayload
        );
    }

    #[test]
    fn udp_packet_rejects_nonzero_reserved() {
        let addr = Socks5Address::parse("1.1.1.1:53").unwrap();
        let mut packet = encode_udp_packet(&addr, b"x").unwrap();
        packet[1] = 7;
        assert_eq!(
            decode_udp_packet(&packet).unwrap_err().kind(),
            ErrorKind::ReservedNonZero
        );
    }

    #[test]
    fn udp_packet_rejects_short() {
        assert_eq!(
            decode_udp_packet(&[0, 0, 0, 1]).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn socket_addr_and_unspecified() {
        let v4 = Socks5Address::parse("0.0.0.0:0").unwrap();
        assert_eq!(v4.socket_addr().unwrap().ip().to_string(), "0.0.0.0");
        assert!(v4.host_is_unspecified_ip());

        let v6 = Socks5Address::parse("[::]:0").unwrap();
        assert!(v6.host_is_unspecified_ip());

        let real = Socks5Address::parse("203.0.113.5:9000").unwrap();
        assert!(!real.host_is_unspecified_ip());

        let domain = Socks5Address::parse("example.com:80").unwrap();
        assert!(domain.socket_addr().is_none());
        assert!(!domain.host_is_unspecified_ip());
    }

    #[test]
    fn display_format() {
        assert_eq!(
            Socks5Address::parse("1.2.3.4:80").unwrap().to_string(),
            "1.2.3.4:80"
        );
        assert_eq!(
            Socks5Address::parse("example.com:80").unwrap().to_string(),
            "example.com:80"
        );
    }
}
