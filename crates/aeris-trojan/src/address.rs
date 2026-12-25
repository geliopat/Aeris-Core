//! Trojan wire addresses: the port-last socks5-style serializer.
//!
//! Format (reference: Xray `protocol.NewAddressParser` with
//! `AddressFamilyByte(0x01, IPv4)`, `(0x04, IPv6)`, `(0x03, Domain)`; Mihomo
//! writes the identical layout):
//!
//! ```text
//! atyp ‖ addr ‖ BE16(port)
//!   0x01 ‖ IPv4(4)  ‖ port
//!   0x04 ‖ IPv6(16) ‖ port
//!   0x03 ‖ len(1) ‖ domain ‖ port
//! ```
//!
//! The port is LAST (contrast the VMess header serializer, port-first, with a
//! different family-byte assignment — the two codecs must not cross ports).
//! Domain charset on parse: `[0-9A-Za-z-._]` (reference `isValidDomain`);
//! length byte is u8, and the Aeris encoder rejects > 255 (fail-closed over
//! the reference's > 256 truncation quirk — see the crate docs).

use crate::{Error, ErrorKind, Result};

/// A Trojan wire address: IPv4, IPv6, or domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// 4-byte IPv4 address.
    V4([u8; 4]),
    /// 16-byte IPv6 address.
    V6([u8; 16]),
    /// Domain name (ASCII bytes as they appear on the wire, 1..=255 bytes).
    Domain(Vec<u8>),
}

impl Address {
    /// Family byte for the Trojan serializer.
    fn family(&self) -> u8 {
        match self {
            Self::V4(_) => 0x01,
            Self::V6(_) => 0x04,
            Self::Domain(_) => 0x03,
        }
    }

    /// Raw address bytes (without family byte).
    fn bytes(&self) -> &[u8] {
        match self {
            Self::V4(a) => a,
            Self::V6(a) => a,
            Self::Domain(d) => d,
        }
    }

    /// Serialized length under the Trojan serializer (atyp + payload).
    pub fn addr_len(&self) -> usize {
        match self {
            Self::V4(_) => 1 + 4,
            Self::V6(_) => 1 + 16,
            Self::Domain(d) => 1 + 1 + d.len(),
        }
    }

    /// Parse a domain from UTF-8 text. Length-checked here (1..=255); the
    /// charset is enforced on the parse path (reference read-side parity) —
    /// callers building from resolved config text get the same strictness.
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

    /// Render for logs/tests. Addresses are not secrets; keep it compact.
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

/// Length of the port-last serialization of an address (`atyp ‖ addr ‖ port`).
pub fn addrport_len(addr: &Address) -> usize {
    2 + addr.addr_len()
}

/// Append the port-last serialization `atyp ‖ addr ‖ BE16(port)`.
pub fn write_addrport(out: &mut Vec<u8>, port: u16, addr: &Address) {
    out.push(addr.family());
    // Domain carries a length prefix before the raw bytes; every family
    // then appends `bytes()` verbatim (D-54 б3 с2: единый путь — все ветки
    // `bytes()` достижимы, мёртвой Domain-ветки нет).
    if let Address::Domain(d) = addr {
        out.push(d.len() as u8);
    }
    out.extend_from_slice(addr.bytes());
    out.extend_from_slice(&port.to_be_bytes());
}

/// Parse the port-last serialization from `buf` at `pos`.
///
/// Returns `(consumed, port, addr)` or an error when the buffer is truncated,
/// the family byte is unknown (including the Mihomo-listener-only `0x7f`
/// space — only 0x01/0x03/0x04 are valid here), or the domain fails the
/// reference charset check.
pub fn read_addrport(buf: &[u8], pos: usize) -> Result<(usize, u16, Address)> {
    if buf.len() < pos + 3 {
        return Err(Error::new(ErrorKind::Truncated, "addrport header"));
    }
    let atyp = buf[pos];
    let mut p = pos + 1;
    let addr = match atyp {
        0x01 => {
            if buf.len() < p + 4 + 2 {
                return Err(Error::new(ErrorKind::Truncated, "ipv4 addrport"));
            }
            let mut a = [0u8; 4];
            a.copy_from_slice(&buf[p..p + 4]);
            p += 4;
            Address::V4(a)
        }
        0x04 => {
            if buf.len() < p + 16 + 2 {
                return Err(Error::new(ErrorKind::Truncated, "ipv6 addrport"));
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[p..p + 16]);
            p += 16;
            Address::V6(a)
        }
        0x03 => {
            if buf.len() < p + 1 {
                // J (D-54 б3 с2): недостижимо — входной страж выше уже
                // требует buf.len() >= pos + 3, а p = pos + 1.
                return Err(Error::new(ErrorKind::Truncated, "domain length byte"));
            }
            let dlen = buf[p] as usize;
            p += 1;
            if dlen == 0 {
                // Fail-closed over the reference crash path: the reference
                // parser indexes `domain[0]` unconditionally (IP-prefix
                // probe), which panics on an empty domain.
                return Err(Error::new(ErrorKind::InvalidAddress, "empty domain"));
            }
            if buf.len() < p + dlen + 2 {
                return Err(Error::new(ErrorKind::Truncated, "domain addrport"));
            }
            let domain = &buf[p..p + dlen];
            let valid = domain.iter().all(
                |&b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' | b'.' | b'_'),
            );
            if !valid {
                return Err(Error::new(ErrorKind::InvalidAddress, "domain charset"));
            }
            p += dlen;
            Address::Domain(domain.to_vec())
        }
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "unknown address family byte",
            ));
        }
    };
    if buf.len() < p + 2 {
        // J (D-54 б3 с2): недостижимо — проверки каждого семейства выше
        // гарантируют p + 2 доступных байта (V4: pos+7, V6: pos+19,
        // Domain: pos + 4 + dlen) перед увеличением p.
        return Err(Error::new(ErrorKind::Truncated, "addrport port"));
    }
    let port = u16::from_be_bytes([buf[p], buf[p + 1]]);
    Ok((p + 2 - pos, port, addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addrport_roundtrip_v4() {
        let addr = Address::V4([127, 0, 0, 1]);
        let mut buf = Vec::new();
        write_addrport(&mut buf, 443, &addr);
        assert_eq!(buf, vec![0x01, 127, 0, 0, 1, 0x01, 0xbb]);
        let (consumed, port, got) = read_addrport(&buf, 0).expect("parse");
        assert_eq!(consumed, buf.len());
        assert_eq!(port, 443);
        assert_eq!(got, addr);
    }

    fn roundtrip(addr: Address, port: u16) {
        let mut buf = Vec::new();
        write_addrport(&mut buf, port, &addr);
        let (consumed, got_port, got) = read_addrport(&buf, 0).expect("parse");
        assert_eq!(consumed, buf.len());
        assert_eq!(got_port, port);
        assert_eq!(got, addr);
    }

    #[test]
    fn addrport_roundtrip_v6() {
        roundtrip(Address::V6([0; 16]), 8080);
    }

    #[test]
    fn addrport_roundtrip_domain() {
        roundtrip(Address::domain("a-b.c_d.e").expect("domain"), 80);
    }

    #[test]
    fn domain_length_bounds() {
        assert!(Address::domain(&"a".repeat(255)).is_ok());
        assert_eq!(
            Address::domain(&"a".repeat(256)).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(
            Address::domain("").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }

    #[test]
    fn domain_charset_rejected_on_parse() {
        // atyp=3, len=5, "exa m" (oracle edge vector domain_invalid_charset_read)
        let mut buf = vec![0x03, 5];
        buf.extend_from_slice(b"exa m");
        buf.extend_from_slice(&80u16.to_be_bytes());
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }

    #[test]
    fn unknown_family_rejected() {
        let buf = vec![0x7f, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }

    #[test]
    fn truncated_inputs() {
        assert_eq!(
            read_addrport(&[0x01, 127], 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        assert_eq!(
            read_addrport(&[0x01, 127, 0, 0, 1, 0x01], 0)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        assert_eq!(
            read_addrport(&[0x03, 5, b'a'], 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn describe_renders() {
        assert_eq!(Address::V4([1, 2, 3, 4]).describe(), "1.2.3.4");
        assert_eq!(
            Address::domain("example.com").unwrap().describe(),
            "example.com"
        );
    }

    #[test]
    fn describe_v6_renders_hex_groups() {
        // D-54 б3 с2: V6-ветка describe — 8 групп по паре байт, каждая
        // печатается как `{:x}{:x}` без дополнения нулей (рендер для
        // логов/тестов, не RFC 5952).
        let mut a = [0u8; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        a[15] = 0x01;
        assert_eq!(Address::V6(a).describe(), "201:00:00:00:00:00:00:01");
    }

    #[test]
    fn truncated_ipv6_addrport() {
        // D-54 б3 с2: atyp=4, но 16+2 байт не добраны.
        let mut buf = vec![0x04];
        buf.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn empty_domain_rejected_fail_closed() {
        // D-54 б3 с2: atyp=3, dlen=0 — референс паникует на domain[0];
        // Aeris отклоняет (см. комментарий в read_addrport).
        let buf = vec![0x03, 0x00, 0x00, 0x50];
        assert_eq!(
            read_addrport(&buf, 0).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }
}
