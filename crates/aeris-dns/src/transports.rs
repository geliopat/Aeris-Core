//! DNS transports (DNS-01 subset): UDP 53, TCP 53 (RFC 7766 2-byte
//! framing), DoH (RFC 8484 over HTTPS, rustls via aeris-tls system roots)
//! and DoT (RFC 7858 over TLS 853). Each transport is stateless per query
//! (connect-per-query in stage 7; connection pooling is a stage 16 perf
//! concern). Blocking std IO is executed inside tokio::task::spawn_blocking
//! so the connect layer stays async-clean.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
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
        // D-54 fix: the framed query must enter the TLS writer before
        // write_tls flushes — previously it was built but never handed
        // over, so the server never received a query and the client
        // blocked until the IO timeout.
        tls.writer()
            .write_all(&framed)
            .map_err(|e: std::io::Error| DnsTransportError::Io(e.to_string()))?;
        tls.write_tls(&mut stream).map_err(io_err)?;
        stream.flush().map_err(io_err)?;
        read_tls_framed(&mut tls, &mut stream)
    }
    fn describe(&self) -> String {
        format!("dot://{}", self.addr)
    }
}

/// DoH (RFC 8484): GET application/dns-message over HTTPS. The endpoint
/// address is PRE-RESOLVED by the bootstrap layer (plain DNS from the
/// config's `default-nameserver`) — the transport never touches the
/// system resolver and never resolves via another DoH endpoint (no
/// cycle; owner decision 23.12). `server_name` is the SNI/Host name.
pub struct DohTransport {
    /// Pre-resolved endpoint address.
    pub addr: SocketAddr,
    /// URL path prefix, e.g. `/dns-query`.
    pub path: String,
    /// SNI + Host header name.
    pub server_name: String,
    pub config: std::sync::Arc<rustls::ClientConfig>,
}

impl DnsTransport for DohTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        let mut tls = tls_connect(&self.addr, &self.server_name, self.config.clone())?;
        tls_start(&mut tls, &mut stream)?;

        // Base64url (RFC 4648 §5) of the wire message for the ?dns= param.
        let request = doh_request(&self.path, &self.server_name, wire);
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

/// DoH over plaintext HTTP/1.1 (`http://` scheme, mihomo keeps the
/// scheme in the DoH client address: no TLS wrapper). Same RFC 8484
/// GET semantics and pre-resolved address contract as [`DohTransport`].
pub struct DohPlainTransport {
    /// Pre-resolved endpoint address.
    pub addr: SocketAddr,
    /// URL path prefix, e.g. `/dns-query`.
    pub path: String,
    /// Host header name.
    pub server_name: String,
}

impl DnsTransport for DohPlainTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        stream
            .write_all(doh_request(&self.path, &self.server_name, wire).as_bytes())
            .map_err(io_err)?;
        stream.flush().map_err(io_err)?;
        // Read the whole response until EOF (Connection: close).
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        parse_doh_response(&raw)
    }
    fn describe(&self) -> String {
        format!("doh-plain://{}", self.server_name)
    }
}

/// Build the RFC 8484 GET request head shared by TLS/plaintext DoH.
fn doh_request(path: &str, host: &str, wire: &[u8]) -> String {
    let b64 = base64url(wire);
    format!(
        "GET {path}?dns={b64} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
    )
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

    // -- D-54 gap closure: describe surfaces, error-mapping arms --

    #[test]
    fn udp_describe_surface() {
        // D-54: diagnostics descriptor never leaks beyond the endpoint.
        let t = UdpTransport {
            addr: SocketAddr::from(([198, 51, 100, 1], 53)),
        };
        assert_eq!(t.describe(), "udp://198.51.100.1:53");
        let t = TcpTransport {
            addr: SocketAddr::from(([198, 51, 100, 1], 53)),
        };
        assert_eq!(t.describe(), "tcp://198.51.100.1:53");
    }

    #[test]
    fn doh_empty_body_is_closed_early() {
        // D-54: a 200 with an empty body carries no DNS message.
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            parse_doh_response(raw),
            Err(DnsTransportError::ClosedEarly)
        ));
    }

    #[test]
    fn io_error_mapping_arms() {
        // D-54: the timeout classification arm (a live 8s timeout test
        // would only re-prove the same mapping slowly).
        let timed_out = io_err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        assert!(matches!(timed_out, DnsTransportError::Timeout));
        let other = io_err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert!(matches!(other, DnsTransportError::Io(_)));
    }

    #[test]
    fn tls_error_mapping_arm() {
        // D-54: rustls errors surface as typed Tls without payload echo.
        let e = tls_err(rustls::Error::General("synthetic failure".to_owned()));
        assert!(matches!(e, DnsTransportError::Tls(_)));
        assert!(e.to_string().contains("synthetic failure"));
    }
}
