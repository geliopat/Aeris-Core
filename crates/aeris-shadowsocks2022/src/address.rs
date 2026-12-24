//! SOCKS5-style address serialization for Shadowsocks 2022 (SIP022 §3.1).
//!
//! Wire layout (both references agree — Xray `AddrPortLength` /
//! `ParseAddressPort`, Mihomo `SocksaddrSerializer`): the address family
//! byte comes FIRST, the port LAST:
//!
//! * `0x01` ‖ IPv4(4) ‖ BE16(port) — 7 bytes
//! * `0x03` ‖ domainLen(1) ‖ domain ‖ BE16(port) — 4 + len bytes
//! * `0x04` ‖ IPv6(16) ‖ BE16(port) — 19 bytes
//!
//! Divergence note: Xray's address PARSER masks the family byte with `0x0F`
//! (a legacy tolerance); Aeris accepts only the exact family bytes on the
//! read path (fail-closed, documented in the crate docs).

use crate::{Error, ErrorKind, Result};

/// A destination address (family-tagged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    /// IPv4 (4 bytes).
    Ipv4([u8; 4]),
    /// Domain name (length-prefixed on the wire; stored as UTF-8 — invalid
    /// UTF-8 fails closed, see the module docs).
    Domain(String),
    /// IPv6 (16 bytes).
    Ipv6([u8; 16]),
}

/// An address plus its big-endian u16 port (the wire "addrport" pair).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrPort {
    addr: Addr,
    port: u16,
}

impl AddrPort {
    /// Construct an addr/port pair.
    pub fn new(addr: Addr, port: u16) -> Self {
        Self { addr, port }
    }

    /// The address.
    pub fn addr(&self) -> &Addr {
        &self.addr
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Consume and return the address.
    pub fn into_addr(self) -> Addr {
        self.addr
    }

    /// Serialized length of the addrport pair (reference `AddrPortLen`).
    pub fn len(&self) -> usize {
        self.addr.len_with_port()
    }

    /// True when the serialized length is zero (unreachable for valid addrs).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Serialize `addr ‖ BE16(port)` into `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        self.addr.write_to(out, self.port)
    }
}

impl Addr {
    /// Serialized length WITHOUT the port (reference `AddrPortLen` minus 2):
    /// IPv4 = 5, domain = 2 + len, IPv6 = 17.
    pub fn addr_len(&self) -> usize {
        match self {
            Self::Ipv4(_) => 1 + 4,
            Self::Domain(domain) => 1 + 1 + domain.len(),
            Self::Ipv6(_) => 1 + 16,
        }
    }

    /// Serialized length including the trailing BE16 port.
    pub fn len_with_port(&self) -> usize {
        self.addr_len() + 2
    }

    /// Serialize `atyp ‖ addr ‖ BE16(port)` into `out` (reference
    /// `WriteAddressPort` / `SocksaddrSerializer.WriteAddrPort`).
    pub fn write_to(&self, out: &mut Vec<u8>, port: u16) -> Result<()> {
        match self {
            Self::Ipv4(ip) => {
                out.push(0x01);
                out.extend_from_slice(ip);
            }
            Self::Domain(domain) => {
                if domain.is_empty() || domain.len() > u8::MAX as usize {
                    return Err(Error::new(
                        ErrorKind::InvalidAddress,
                        "domain length outside 1..=255",
                    ));
                }
                out.push(0x03);
                out.push(domain.len() as u8);
                out.extend_from_slice(domain.as_bytes());
            }
            Self::Ipv6(ip) => {
                out.push(0x04);
                out.extend_from_slice(ip);
            }
        }
        out.extend_from_slice(&port.to_be_bytes());
        Ok(())
    }

    /// Parse `atyp ‖ addr ‖ BE16(port)` from the front of `data`.
    ///
    /// Returns `(addr, port, consumed_bytes)`. Fails closed on unknown
    /// family bytes and truncation (reference `ParseAddressPort`).
    pub fn read_from(data: &[u8]) -> Result<(Self, u16, usize)> {
        if data.is_empty() {
            return Err(Error::new(ErrorKind::Truncated, "address family byte"));
        }
        match data[0] {
            0x01 => {
                if data.len() < 1 + 4 + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "ipv4 addrport"));
                }
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&data[1..5]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok((Self::Ipv4(ip), port, 7))
            }
            0x03 => {
                if data.len() < 2 {
                    return Err(Error::new(ErrorKind::Truncated, "domain length byte"));
                }
                let domain_len = data[1] as usize;
                if data.len() < 2 + domain_len + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "domain addrport"));
                }
                let domain = std::str::from_utf8(&data[2..2 + domain_len])
                    .map_err(|_| {
                        Error::new(ErrorKind::InvalidAddress, "domain is not valid UTF-8")
                    })?
                    .to_string();
                let port_offset = 2 + domain_len;
                let port = u16::from_be_bytes([data[port_offset], data[port_offset + 1]]);
                Ok((Self::Domain(domain), port, port_offset + 2))
            }
            0x04 => {
                if data.len() < 1 + 16 + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "ipv6 addrport"));
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&data[1..17]);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok((Self::Ipv6(ip), port, 19))
            }
            // Unknown family byte — fail closed (static detail only; the
            // byte value never reaches diagnostics).
            _ => Err(Error::new(
                ErrorKind::InvalidAddress,
                "unknown address family byte",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_roundtrip() {
        let addr = Addr::Ipv4([192, 0, 2, 1]);
        let mut out = Vec::new();
        addr.write_to(&mut out, 443).unwrap();
        assert_eq!(out, vec![0x01, 192, 0, 2, 1, 0x01, 0xBB]);
        let (parsed, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(port, 443);
        assert_eq!(consumed, 7);
    }

    #[test]
    fn ipv6_roundtrip() {
        let addr = Addr::Ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let mut out = Vec::new();
        addr.write_to(&mut out, 53).unwrap();
        assert_eq!(out.len(), 19);
        assert_eq!(out[0], 0x04);
        let (parsed, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(port, 53);
        assert_eq!(consumed, 19);
    }

    #[test]
    fn domain_roundtrip() {
        let addr = Addr::Domain("example.com".to_string());
        let mut out = Vec::new();
        addr.write_to(&mut out, 80).unwrap();
        assert_eq!(out[0], 0x03);
        assert_eq!(out[1], 11);
        assert_eq!(&out[2..13], b"example.com");
        assert_eq!(&out[13..15], &[0x00, 0x50]);
        let (parsed, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(port, 80);
        assert_eq!(consumed, 15);
    }

    #[test]
    fn lengths_match_reference_formulas() {
        // Xray AddrPortLength: IPv4 = 7, domain = 4 + len, IPv6 = 19.
        assert_eq!(Addr::Ipv4([0; 4]).len_with_port(), 7);
        assert_eq!(Addr::Domain("a.b".to_string()).len_with_port(), 7);
        assert_eq!(Addr::Ipv6([0; 16]).len_with_port(), 19);
    }

    #[test]
    fn read_rejects_unknown_family_and_truncation() {
        assert!(Addr::read_from(&[]).is_err());
        assert!(Addr::read_from(&[0x02, 0, 0, 0, 0, 0, 0]).is_err());
        // Truncated IPv4 (family + 3 bytes).
        assert!(Addr::read_from(&[0x01, 1, 2, 3]).is_err());
        // Truncated domain (length byte promises more than present).
        assert!(Addr::read_from(&[0x03, 10, b'a']).is_err());
        // Invalid UTF-8 domain fails closed (Aeris divergence: strict).
        assert!(Addr::read_from(&[0x03, 2, 0xFF, 0xFE, 0, 80]).is_err());
    }

    #[test]
    fn domain_length_bounds() {
        // Empty domain fails closed at write time.
        let mut out = Vec::new();
        assert!(Addr::Domain(String::new()).write_to(&mut out, 80).is_err());
        // 255-byte domain is the wire maximum (length byte).
        let big = "a".repeat(255);
        let mut out = Vec::new();
        assert!(Addr::Domain(big).write_to(&mut out, 80).is_ok());
        // 256 bytes exceeds the length byte.
        let too_big = "a".repeat(256);
        assert!(Addr::Domain(too_big).write_to(&mut out, 80).is_err());
    }

    #[test]
    fn addrport_pair_serialization() {
        let pair = AddrPort::new(Addr::Ipv4([10, 0, 0, 1]), 5353);
        let mut out = Vec::new();
        pair.write_to(&mut out).unwrap();
        assert_eq!(out.len(), pair.len());
        let (addr, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(AddrPort::new(addr, port), pair);
        assert_eq!(consumed, out.len());
    }
}
