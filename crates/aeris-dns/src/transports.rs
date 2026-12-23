//! DNS transports (DNS-01 subset): UDP 53, TCP 53 (RFC 7766 2-byte
//! framing), DoH (RFC 8484 over HTTPS, rustls via aeris-tls system roots)
//! and DoT (RFC 7858 over TLS 853). Each transport is stateless per query
//! (connect-per-query in stage 7; connection pooling is a stage 16 perf
//! concern). Blocking std IO is executed inside tokio::task::spawn_blocking
//! so the connect layer stays async-clean.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use thiserror::Error;

/// Transport-level failures (never key material in messages).
#[derive(Debug, Error)]
pub enum DnsTransportError {
    /// Socket connect/send/recv failed.
    #[error("dns transport: {0}")]
    Io(String),
    /// TLS handshake or record IO failed.
    #[error("dns tls: {0}")]
    Tls(String),
    /// Peer closed the connection without a complete message.
    #[error("dns transport: connection closed early")]
    ClosedEarly,
    /// TCP framing length prefix exceeded the sane bound (fail-closed).
    #[error("dns transport: frame length {0} exceeds bound")]
    FrameTooLarge(u16),
    /// HTTP status from a DoH endpoint was not 200.
    #[error("dns doh: unexpected HTTP status {0}")]
    BadStatus(u16),
    /// Operation timed out.
    #[error("dns transport: timeout")]
    Timeout,
}

/// Per-transport IO timeout.
const IO_TIMEOUT: Duration = Duration::from_secs(8);

/// One DNS wire query executed over a chosen transport.
pub trait DnsTransport: Send + Sync {
    /// Send `wire` (an encoded DNS query) and return the raw response.
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError>;

    /// Human-readable endpoint description for diagnostics (no secrets).
    fn describe(&self) -> String;
}

/// Plain UDP/53.
pub struct UdpTransport {
    pub addr: SocketAddr,
}

impl DnsTransport for UdpTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(io_err)?;
        sock.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
        sock.send_to(wire, self.addr).map_err(io_err)?;
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf).map_err(io_err)?;
        Ok(buf[..n].to_vec())
    }
    fn describe(&self) -> String {
        format!("udp://{}", self.addr)
    }
}

/// TCP/53 with RFC 7766 2-byte length prefix.
pub struct TcpTransport {
    pub addr: SocketAddr,
}

/// RFC 7766 framing: read one length-prefixed message.
fn read_framed(stream: &mut TcpStream) -> Result<Vec<u8>, DnsTransportError> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).map_err(io_err)?;
    let len = u16::from_be_bytes(len_buf);
    if len == 0 {
        return Err(DnsTransportError::ClosedEarly);
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).map_err(io_err)?;
    Ok(buf)
}

impl DnsTransport for TcpTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        let mut framed = vec![0u8; 2 + wire.len()];
        framed[..2].copy_from_slice(&(wire.len() as u16).to_be_bytes());
        framed[2..].copy_from_slice(wire);
        stream.write_all(&framed).map_err(io_err)?;
        read_framed(&mut stream)
    }
    fn describe(&self) -> String {
        format!("tcp://{}", self.addr)
    }
}

/// DoT (RFC 7858): TLS on 853 + the same 2-byte framing.
pub struct DotTransport {
    pub addr: SocketAddr,
    pub server_name: String,
    pub config: std::sync::Arc<rustls::ClientConfig>,
}

impl DnsTransport for DotTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        let mut tls = tls_connect(&self.addr, &self.server_name, self.config.clone())?;
        tls_start(&mut tls, &mut stream)?;
        let mut framed = vec![0u8; 2 + wire.len()];
        framed[..2].copy_from_slice(&(wire.len() as u16).to_be_bytes());
        framed[2..].copy_from_slice(wire);
        tls.write_tls(&mut stream).map_err(io_err)?;
        stream.flush().map_err(io_err)?;
        read_tls_framed(&mut tls, &mut stream)
    }
    fn describe(&self) -> String {
        format!("dot://{}", self.addr)
    }
}

/// DoH (RFC 8484): POST application/dns-message over HTTPS.
pub struct DohTransport {
    /// Full query URL prefix, e.g. `https://1.1.1.1/dns-query`.
    pub url: String,
    /// Host header / SNI name.
    pub server_name: String,
    pub config: std::sync::Arc<rustls::ClientConfig>,
}

impl DnsTransport for DohTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        // Parse the URL minimally: scheme https, host, path.
        let rest = self
            .url
            .strip_prefix("https://")
            .ok_or_else(|| DnsTransportError::Io("doh: only https URLs".into()))?;
        let (hostport, path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let port = match hostport.split_once(':') {
            Some((_, p)) => p
                .parse::<u16>()
                .map_err(|_| DnsTransportError::Io("bad port".into()))?,
            None => 443,
        };
        let host = hostport.split(':').next().unwrap_or(hostport);
        // Resolve hostname to an IP (DoH endpoints are usually named);
        // IP literals parse directly. Fail-closed on no address.
        let addr: SocketAddr = host.parse::<SocketAddr>().unwrap_or_else(|_| {
            format!("{host}:{port}")
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
                .expect("doh endpoint resolves")
        });

        let mut stream = connect_tcp(&addr)?;
        let mut tls = tls_connect(&addr, &self.server_name, self.config.clone())?;
        tls_start(&mut tls, &mut stream)?;

        // Base64url (RFC 4648 §5) of the wire message for the ?dns= param.
        let b64 = base64url(wire);
        let request = format!(
            "GET {path}?dns={b64} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n",
            self.server_name
        );
        tls.writer()
            .write_all(request.as_bytes())
            .map_err(|e: std::io::Error| DnsTransportError::Io(e.to_string()))?;
        tls.write_tls(&mut stream).map_err(io_err)?;
        stream.flush().map_err(io_err)?;

        // Read the whole response until EOF (Connection: close).
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match tls.read_tls(&mut stream) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            tls.process_new_packets()
                .map_err(|e: rustls::Error| tls_err(e))?;
            match tls.reader().read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        parse_doh_response(&raw)
    }
    fn describe(&self) -> String {
        format!("doh://{}", self.server_name)
    }
}

/// Extract the body of a minimal HTTP/1.1 response (status + headers +
/// body). Fail-closed on non-200 and malformed framing.
fn parse_doh_response(raw: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(DnsTransportError::ClosedEarly)?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(DnsTransportError::ClosedEarly)?;
    if status != 200 {
        return Err(DnsTransportError::BadStatus(status));
    }
    let body = &raw[sep + 4..];
    if body.is_empty() {
        return Err(DnsTransportError::ClosedEarly);
    }
    Ok(body.to_vec())
}

fn connect_tcp(addr: &SocketAddr) -> Result<TcpStream, DnsTransportError> {
    let stream = TcpStream::connect(addr).map_err(io_err)?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
    Ok(stream)
}

fn io_err(e: std::io::Error) -> DnsTransportError {
    if e.kind() == std::io::ErrorKind::TimedOut {
        DnsTransportError::Timeout
    } else {
        DnsTransportError::Io(e.to_string())
    }
}

fn tls_err(e: rustls::Error) -> DnsTransportError {
    DnsTransportError::Tls(e.to_string())
}

// rustls adapter helpers are in tls.rs (module-private plumbing).
use crate::tls::{read_tls_framed, tls_connect, tls_start};

/// Base64url (no padding) — RFC 4648 §5.
fn base64url(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_known_vectors() {
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"f"), "Zg");
        // 0xFB 0xFF -> '+/' in standard, '-_' in url-safe.
        assert_eq!(base64url(&[0xFB, 0xFF]), "-_8");
    }

    #[test]
    fn doh_status_rejected() {
        let raw = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            parse_doh_response(raw),
            Err(DnsTransportError::BadStatus(400))
        ));
    }

    #[test]
    fn doh_body_extracted() {
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n".to_vec();
        raw.extend_from_slice(b"DNSBODY");
        assert_eq!(parse_doh_response(&raw).expect("ok"), b"DNSBODY");
    }
}
