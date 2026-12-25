//! Address types and the two wire address serializers used by VMess.
//!
//! Two distinct serializers exist in the reference protocol — do not confuse
//! them (verified against sing-vmess v0.2.5 `protocol.go` / `packetaddr`):
//!
//! 1. **Header/XUDP serializer** (`AddressSerializer`, port-first):
//!    `BE16(port) ‖ atyp ‖ addr` where `atyp`: `1`=IPv4 (4 bytes),
//!    `3`=IPv6 (16 bytes), `2`=domain (length byte ‖ bytes). Used by the
//!    request header and XUDP/Mux frames.
//! 2. **packet-addr datagram serializer** (`packetaddr.AddressSerializer`,
//!    address-first): `atyp ‖ addr ‖ BE16(port)` where `atyp`: `1`=IPv4,
//!    `2`=IPv6. Domains are rejected (`ErrFqdnUnsupported`).

use crate::{Error, ErrorKind, Result};

/// A VMess wire address: IPv4, IPv6, or domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// 4-byte IPv4 address.
    V4([u8; 4]),
    /// 16-byte IPv6 address.
    V6([u8; 16]),
    /// Domain name (ASCII bytes as they appear on the wire, ≤ 255 bytes).
    Domain(Vec<u8>),
}

impl Address {
    /// Family byte for the header/XUDP serializer (port-first form).
    fn header_family(&self) -> u8 {
        match self {
            Self::V4(_) => 1,
            Self::V6(_) => 3,
            Self::Domain(_) => 2,
        }
    }

    /// Raw address bytes (without family byte) for the header serializer.
    fn header_bytes(&self) -> &[u8] {
        match self {
            Self::V4(a) => a,
            Self::V6(a) => a,
            Self::Domain(d) => d,
        }
    }

    /// Serialized length under the header serializer (atyp + payload).
    pub fn header_len(&self) -> usize {
        match self {
            Self::V4(_) => 1 + 4,
            Self::V6(_) => 1 + 16,
            Self::Domain(d) => 1 + 1 + d.len(),
        }
    }

    /// Parse a domain from UTF-8 text.
    pub fn domain(s: &str) -> Result<Self> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "domain length out of range",
            ));
        }
        Ok(Self::Domain(bytes.to_vec()))
    }

    /// Render for logs/tests. Never used for secrets (addresses are not
    /// secrets, but keep it compact and allocation-light).
    pub fn describe(&self) -> String {
        match self {
            Self::V4(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            Self::V6(a) => {
                let mut parts = Vec::with_capacity(8);
                for i in 0..8 {
                    parts.push(format!("{:x}{:x}", a[i * 2], a[i * 2 + 1]));
                }
                parts.join(":")
            }
            Self::Domain(d) => format!("{}", String::from_utf8_lossy(d)),
        }
    }
}

// ---------------------------------------------------------------------------
// Header/XUDP serializer (port-first)
// ---------------------------------------------------------------------------

/// Length of the port-first serialization of an address.
pub fn addrport_len(addr: &Address) -> usize {
    2 + addr.header_len()
}

/// Append the port-first serialization `BE16(port) ‖ atyp ‖ addr`.
pub fn write_addrport(out: &mut Vec<u8>, port: u16, addr: &Address) {
    out.extend_from_slice(&port.to_be_bytes());
    out.push(addr.header_family());
    match addr {
        Address::Domain(d) => {
            out.push(d.len() as u8);
            out.extend_from_slice(d);
        }
        other => out.extend_from_slice(other.header_bytes()),
    }
}

/// Parse the port-first serialization from `buf` at `pos`.
///
/// Returns `(consumed, port, addr)` or an error when the buffer is truncated
/// or the family byte is unknown.
pub fn read_addrport(buf: &[u8], pos: usize) -> Result<(usize, u16, Address)> {
    if buf.len() < pos + 3 {
        return Err(Error::new(ErrorKind::Truncated, "addrport header"));
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let mut p = pos + 2;
    let atyp = buf[p];
    p += 1;
    let addr = match atyp {
        1 => {
            if buf.len() < p + 4 {
                return Err(Error::new(ErrorKind::Truncated, "ipv4 address"));
            }
            let mut a = [0u8; 4];
            a.copy_from_slice(&buf[p..p + 4]);
            p += 4;
            Address::V4(a)
        }
        3 => {
            if buf.len() < p + 16 {
                return Err(Error::new(ErrorKind::Truncated, "ipv6 address"));
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[p..p + 16]);
            p += 16;
            Address::V6(a)
        }
        2 => {
            if buf.len() < p + 1 {
                return Err(Error::new(ErrorKind::Truncated, "domain length"));
            }
            let dlen = buf[p] as usize;
            p += 1;
            if buf.len() < p + dlen {
                return Err(Error::new(ErrorKind::Truncated, "domain bytes"));
            }
            let d = buf[p..p + dlen].to_vec();
            p += dlen;
            Address::Domain(d)
        }
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "unknown address family byte",
            ));
        }
    };
    Ok((p - pos, port, addr))
}

// ---------------------------------------------------------------------------
// packet-addr datagram serializer (address-first, no domains)
// ---------------------------------------------------------------------------

/// Length of the packet-addr datagram address prefix (atyp + addr + port).
pub fn packetaddr_len(addr: &Address) -> Result<usize> {
    match addr {
        Address::V4(_) => Ok(1 + 4 + 2),
        Address::V6(_) => Ok(1 + 16 + 2),
        Address::Domain(_) => Err(Error::new(
            ErrorKind::InvalidAddress,
            "packet-addr does not support domains",
        )),
    }
}

/// Append the packet-addr datagram prefix `atyp ‖ addr ‖ BE16(port)`.
pub fn write_packetaddr(out: &mut Vec<u8>, port: u16, addr: &Address) -> Result<()> {
    match addr {
        Address::V4(a) => {
            out.push(1);
            out.extend_from_slice(a);
            out.extend_from_slice(&port.to_be_bytes());
            Ok(())
        }
        Address::V6(a) => {
            out.push(2);
            out.extend_from_slice(a);
            out.extend_from_slice(&port.to_be_bytes());
            Ok(())
        }
        Address::Domain(_) => Err(Error::new(
            ErrorKind::InvalidAddress,
            "packet-addr does not support domains",
        )),
    }
}

/// Parse a packet-addr datagram prefix from `buf` at `pos`.
///
/// Returns `(consumed, port, addr)`; the remaining bytes are the payload.
pub fn read_packetaddr(buf: &[u8], pos: usize) -> Result<(usize, u16, Address)> {
    if buf.len() < pos + 1 {
        return Err(Error::new(ErrorKind::Truncated, "packetaddr atyp"));
    }
    let atyp = buf[pos];
    let mut p = pos + 1;
    let addr = match atyp {
        1 => {
            if buf.len() < p + 4 + 2 {
                return Err(Error::new(ErrorKind::Truncated, "packetaddr ipv4"));
            }
            let mut a = [0u8; 4];
            a.copy_from_slice(&buf[p..p + 4]);
            p += 4;
            Address::V4(a)
        }
        2 => {
            if buf.len() < p + 16 + 2 {
                return Err(Error::new(ErrorKind::Truncated, "packetaddr ipv6"));
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[p..p + 16]);
            p += 16;
            Address::V6(a)
        }
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "unknown packetaddr family byte",
            ));
        }
    };
    let port = u16::from_be_bytes([buf[p], buf[p + 1]]);
    p += 2;
    Ok((p - pos, port, addr))
}

/// The magic packet-addr destination used in the VMess request header.
pub fn packet_addr_magic() -> (u16, Address) {
    (
        crate::PACKET_ADDR_MAGIC_PORT,
        Address::Domain(PACKET_ADDR_MAGIC.to_vec()),
    )
}

const PACKET_ADDR_MAGIC: &[u8] = b"sp.packet-addr.v2fly.arpa";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addrport_roundtrip_v4() {
        let addr = Address::V4([192, 0, 2, 1]);
        let mut buf = Vec::new();
        write_addrport(&mut buf, 8443, &addr);
        assert_eq!(buf.len(), addrport_len(&addr));
        assert_eq!(&buf[..2], &[0x20, 0xFB]); // BE16 port
        assert_eq!(buf[2], 1); // atyp v4
        let (consumed, port, parsed) = read_addrport(&buf, 0).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(port, 8443);
        assert_eq!(parsed, addr);
    }

    #[test]
    fn addrport_roundtrip_domain() {
        let addr = Address::domain("aeris.example").unwrap();
        let mut buf = Vec::new();
        write_addrport(&mut buf, 443, &addr);
        let (consumed, port, parsed) = read_addrport(&buf, 0).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(port, 443);
        assert_eq!(parsed, addr);
        // atyp == 2, затем длина домена ("aeris.example" = 13 байт)
        assert_eq!(buf[2], 2);
        assert_eq!(buf[3], 13);
    }

    #[test]
    fn addrport_roundtrip_v6() {
        let addr = Address::V6([0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let mut buf = Vec::new();
        write_addrport(&mut buf, 53, &addr);
        let (consumed, port, parsed) = read_addrport(&buf, 0).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(port, 53);
        assert_eq!(parsed, addr);
    }

    #[test]
    fn packetaddr_roundtrip_v4_and_v6() {
        let v4 = Address::V4([93, 184, 216, 34]);
        let mut buf = Vec::new();
        write_packetaddr(&mut buf, 53, &v4).unwrap();
        assert_eq!(packetaddr_len(&v4).unwrap(), buf.len());
        let (consumed, port, addr) = read_packetaddr(&buf, 0).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(port, 53);
        assert_eq!(addr, v4);

        let v6 = Address::V6([0; 16]);
        let mut buf = Vec::new();
        write_packetaddr(&mut buf, 5353, &v6).unwrap();
        let (_, port, addr) = read_packetaddr(&buf, 0).unwrap();
        assert_eq!(port, 5353);
        assert_eq!(addr, v6);
    }

    #[test]
    fn packetaddr_rejects_domain() {
        let dom = Address::domain("example.com").unwrap();
        assert!(write_packetaddr(&mut Vec::new(), 53, &dom).is_err());
        assert!(packetaddr_len(&dom).is_err());
    }

    #[test]
    fn truncated_reads_fail_closed() {
        let addr = Address::V4([1, 2, 3, 4]);
        let mut buf = Vec::new();
        write_addrport(&mut buf, 80, &addr);
        buf.truncate(4);
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn magic_destination() {
        let (port, addr) = packet_addr_magic();
        assert_eq!(port, 443);
        assert_eq!(addr, Address::Domain(b"sp.packet-addr.v2fly.arpa".to_vec()));
    }

    #[test]
    fn domain_length_bounds() {
        // Empty and >255-byte domains are rejected fail-closed.
        assert_eq!(
            Address::domain("").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(
            Address::domain(&"a".repeat(256)).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        // 255 is the inclusive wire maximum.
        let ok = Address::domain(&"a".repeat(255)).unwrap();
        assert_eq!(ok.header_len(), 1 + 1 + 255);
    }

    #[test]
    fn describe_renders_all_families() {
        assert_eq!(Address::V4([192, 0, 2, 1]).describe(), "192.0.2.1");
        // IPv6 groups render as `{:x}{:x}` per byte pair — compact, NOT
        // zero-padded per byte (documented "keep it compact"; logs/tests
        // only, never wire-facing). Pinning the actual rendering here.
        assert_eq!(
            Address::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).describe(),
            "201:db8:00:00:00:00:00:01"
        );
        assert_eq!(
            Address::domain("aeris.example").unwrap().describe(),
            "aeris.example"
        );
        // The Domain arm of header_bytes is exercised directly: the public
        // serializer handles domains in its own match arm and never routes
        // them through header_bytes.
        assert_eq!(Address::domain("abc").unwrap().header_bytes(), b"abc");
    }

    #[test]
    fn header_len_pins_every_family_width() {
        // Port-first wire width = 2 (port) + atyp(1) + payload; the reference
        // header serializer writes exactly these widths. Pins the V6 arm
        // (handshake fixtures never carried an IPv6 destination).
        assert_eq!(Address::V4([0; 4]).header_len(), 1 + 4);
        assert_eq!(Address::V6([0; 16]).header_len(), 1 + 16);
        assert_eq!(Address::domain("abc").unwrap().header_len(), 1 + 1 + 3);
        // addrport_len consistency: port prefix + header width, all families.
        assert_eq!(addrport_len(&Address::V4([0; 4])), 2 + 1 + 4);
        assert_eq!(addrport_len(&Address::V6([0; 16])), 2 + 1 + 16);
        assert_eq!(
            addrport_len(&Address::domain("resolver.example").unwrap()),
            2 + 1 + 1 + "resolver.example".len()
        );
    }

    #[test]
    fn addrport_truncation_and_unknown_family() {
        // Header region shorter than port(2) + atyp(1).
        assert_eq!(
            read_addrport(&[0x1f, 0x40], 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // IPv6: atyp present, fewer than 16 address bytes.
        let mut buf = vec![0x00, 0x53, 3];
        buf.resize(5, 0);
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // Domain: atyp present, length byte missing.
        let buf = vec![0x00, 0x53, 2];
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // Domain: length byte present (5), domain bytes truncated.
        let buf = vec![0x00, 0x53, 2, 5];
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // Unknown family byte → InvalidAddress (not Truncated).
        let buf = vec![0x00, 0x53, 7];
        let e = read_addrport(&buf, 0).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAddress);
        // Detail strings are static and carry no wire content.
        assert_eq!(e.detail(), "unknown address family byte");
    }

    #[test]
    fn packetaddr_truncation_and_unknown_family() {
        // atyp byte missing.
        assert_eq!(
            read_packetaddr(&[], 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // IPv4: atyp present, fewer than 4 + 2 bytes.
        let buf = vec![1u8; 1 + 4 + 1];
        assert_eq!(
            read_packetaddr(&buf, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // IPv6: atyp present, fewer than 16 + 2 bytes.
        let buf = vec![2u8; 1 + 16 + 1];
        assert_eq!(
            read_packetaddr(&buf, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        // Family byte 3 exists in the header serializer but NOT in the
        // packet-addr serializer (only 1=v4, 2=v6).
        let buf = [3u8; 19];
        let e = read_packetaddr(&buf, 0).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAddress);
        assert_eq!(e.detail(), "unknown packetaddr family byte");
        // V6 length arm.
        let v6 = Address::V6([7; 16]);
        assert_eq!(packetaddr_len(&v6).unwrap(), 1 + 16 + 2);
    }
}
