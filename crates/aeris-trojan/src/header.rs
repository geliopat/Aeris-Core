//! Trojan request header: `key(56) ‖ CRLF ‖ command(1) ‖ socks5addr ‖ CRLF`.
//!
//! Reference write path: Xray `ConnWriter.writeHeader` / Mihomo
//! `trojan.WriteHeader` — identical layout. Reference read path: Xray
//! `ConnReader.ParseHeader` — reads the key opaquely (the server validates
//! `hexString(key)` against its user table; the client never checks it), then
//! command, address, and skips the trailing CRLF **without validating its
//! value** (Aeris mirrors this exactly — see the crate docs).
//!
//! The Mihomo-listener-only `CommandMux` (0x7f) is rejected on parse: no
//! reference client emits it (see the crate docs).

use crate::address::{self, Address};
use crate::{COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, Error, ErrorKind, KEY_LEN, Result};

/// Trojan association command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// TCP stream association (byte `1`).
    Tcp,
    /// UDP association (byte `3`).
    Udp,
}

impl Command {
    /// Wire byte.
    pub fn as_byte(self) -> u8 {
        match self {
            Self::Tcp => COMMAND_TCP,
            Self::Udp => COMMAND_UDP,
        }
    }

    /// Parse the command byte. Fail-closed: only 1/3 are accepted; the
    /// Mihomo-listener-only `0x7f` and every other value are rejected.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            COMMAND_TCP => Ok(Self::Tcp),
            COMMAND_UDP => Ok(Self::Udp),
            COMMAND_MUX => Err(Error::new(ErrorKind::BadCommand, "mux command")),
            _ => Err(Error::new(ErrorKind::BadCommand, "unknown command byte")),
        }
    }
}

/// A parsed (or about-to-be-written) Trojan request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The 56-byte wire key (ASCII hex of SHA-224 of the password). Secret;
    /// never logged. On the parse path this is the remote-supplied key read
    /// opaquely (reference semantics: the client does not validate it).
    pub key: [u8; KEY_LEN],
    /// Association command.
    pub command: Command,
    /// Target address.
    pub addr: Address,
    /// Target port.
    pub port: u16,
}

/// Append the encoded header to `out`.
pub fn encode_header(
    out: &mut Vec<u8>,
    key: &[u8; KEY_LEN],
    command: Command,
    addr: &Address,
    port: u16,
) {
    out.extend_from_slice(key);
    out.extend_from_slice(b"\r\n");
    out.push(command.as_byte());
    address::write_addrport(out, port, addr);
    out.extend_from_slice(b"\r\n");
}

/// Encode a complete header into a fresh buffer.
pub fn encode(key: &[u8; KEY_LEN], command: Command, addr: &Address, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(KEY_LEN + 2 + 1 + address::addrport_len(addr) + 2);
    encode_header(&mut out, key, command, addr, port);
    out
}

/// Parse the header from `buf` at `pos`. Returns `(consumed, header)`.
///
/// The trailing CRLF markers are skipped without value validation (reference
/// parity). The key is returned opaquely — validation is a server-side
/// concern.
pub fn parse_header(buf: &[u8], pos: usize) -> Result<(usize, Header)> {
    // key(56) ‖ CRLF(2) ‖ command(1) = 59 bytes minimum before the address.
    if buf.len() < pos + KEY_LEN + 2 + 1 {
        return Err(Error::new(ErrorKind::Truncated, "header prefix"));
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&buf[pos..pos + KEY_LEN]);
    let mut p = pos + KEY_LEN;
    // CRLF markers: skipped, not validated (reference parity).
    p += 2;
    let command = Command::from_byte(buf[p])?;
    p += 1;
    let (consumed, port, addr) = address::read_addrport(buf, p)?;
    p += consumed;
    // Trailing CRLF: skipped, not validated (reference parity).
    if buf.len() < p + 2 {
        return Err(Error::new(ErrorKind::Truncated, "header trailing crlf"));
    }
    p += 2;
    Ok((
        p - pos,
        Header {
            key,
            command,
            addr,
            port,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; KEY_LEN] {
        // hex(SHA-224("password")) as ASCII — oracle vector.
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01");
        key
    }

    #[test]
    fn command_bytes() {
        assert_eq!(Command::from_byte(1).unwrap(), Command::Tcp);
        assert_eq!(Command::from_byte(3).unwrap(), Command::Udp);
        assert_eq!(
            Command::from_byte(0x7f).unwrap_err().kind(),
            ErrorKind::BadCommand
        );
        assert_eq!(
            Command::from_byte(2).unwrap_err().kind(),
            ErrorKind::BadCommand
        );
    }

    #[test]
    fn header_roundtrip() {
        let key = test_key();
        let addr = Address::domain("example.com").unwrap();
        let wire = encode(&key, Command::Tcp, &addr, 443);
        let (consumed, header) = parse_header(&wire, 0).expect("parse");
        assert_eq!(consumed, wire.len());
        assert_eq!(header.key, key);
        assert_eq!(header.command, Command::Tcp);
        assert_eq!(header.addr, addr);
        assert_eq!(header.port, 443);
    }

    #[test]
    fn header_trailing_clf_not_validated() {
        // Reference parity: arbitrary bytes in the CRLF positions parse fine.
        let key = test_key();
        let addr = Address::V4([10, 0, 0, 1]);
        let mut wire = encode(&key, Command::Udp, &addr, 53);
        let len = wire.len();
        wire[len - 2] = b'X';
        wire[len - 1] = b'Y';
        let (_, header) = parse_header(&wire, 0).expect("parse");
        assert_eq!(header.command, Command::Udp);
    }

    #[test]
    fn header_truncated() {
        let key = test_key();
        let addr = Address::V4([10, 0, 0, 1]);
        let wire = encode(&key, Command::Tcp, &addr, 80);
        for cut in [0, 30, 58, 60, wire.len() - 1] {
            assert_eq!(
                parse_header(&wire[..cut], 0).unwrap_err().kind(),
                ErrorKind::Truncated,
                "cut={cut}"
            );
        }
    }

    #[test]
    fn header_mux_command_rejected() {
        let key = test_key();
        let mut wire = Vec::new();
        wire.extend_from_slice(&key);
        wire.extend_from_slice(b"\r\n");
        wire.push(0x7f);
        wire.extend_from_slice(&[0x01, 10, 0, 0, 1, 0x00, 0x50, b'\r', b'\n']);
        assert_eq!(
            parse_header(&wire, 0).unwrap_err().kind(),
            ErrorKind::BadCommand
        );
    }
}
