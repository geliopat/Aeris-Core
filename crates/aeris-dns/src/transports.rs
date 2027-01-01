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

/// AUD-T2-17 fix (DNS-01/DNS-06 parity): the local bind address follows
/// the TARGET address family — a V4 wildcard socket cannot connect to a
/// V6 resolver address (and vice versa), while the policy parser accepts
/// IPv6 literals for `udp://`/`quic://` endpoints (`strip_brackets` +
/// `IpAddr` validation, policy.rs). Precedent of the family-aware bind:
/// `doh_h3.rs` (DohH3Transport).
pub(crate) fn udp_bind_for(target: &SocketAddr) -> SocketAddr {
    match target.ip() {
        std::net::IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static"),
        std::net::IpAddr::V6(_) => "[::]:0".parse().expect("static"),
    }
}

impl DnsTransport for UdpTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let sock = std::net::UdpSocket::bind(udp_bind_for(&self.addr)).map_err(io_err)?;
        sock.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
        // Audit DNS-SEC-1: connect the socket to the resolver so the
        // kernel drops datagrams from any other source before `recv`
        // (Win32/POSIX connected-UDP semantics) — an off-path or
        // on-path attacker injecting from a different address can no
        // longer reach the read side. The id/question checks at the
        // orchestrator layer remain the second line of defense (a
        // source-spoofed packet from the resolver's own address still
        // passes this filter). Note: on Windows an ICMP port-unreachable
        // after `connect` may surface on `recv` as a connection error
        // instead of a timeout — both fail closed into the plan's
        // failover.
        sock.connect(self.addr).map_err(io_err)?;
        sock.send(wire).map_err(io_err)?;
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
fn read_framed<S: Read>(stream: &mut S) -> Result<Vec<u8>, DnsTransportError> {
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

/// The stream-generic TCP/53 core (срез 12-38b, D13): RFC 7766 framing
/// over ANY `Read + Write` stream. The routed DNS endpoints dial
/// through proxy sessions whose stream adapter rides this core — the
/// direct [`TcpTransport`] path and the session path share ONE
/// implementation (behaviour identity by construction).
pub fn tcp_query<S: Read + Write>(
    stream: &mut S,
    wire: &[u8],
) -> Result<Vec<u8>, DnsTransportError> {
    let mut framed = vec![0u8; 2 + wire.len()];
    framed[..2].copy_from_slice(&(wire.len() as u16).to_be_bytes());
    framed[2..].copy_from_slice(wire);
    stream.write_all(&framed).map_err(io_err)?;
    read_framed(stream)
}

impl DnsTransport for TcpTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        tcp_query(&mut stream, wire)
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

/// The stream-generic DoT core (срез 12-38b, D13): RFC 7858 — TLS on
/// the stream + the 2-byte framing. The routed endpoints ride the
/// session stream adapter; [`DotTransport`] keeps the direct
/// connect-then-core shape (behaviour identity by construction).
pub fn dot_query<S: Read + Write>(
    stream: &mut S,
    server_name: &str,
    config: std::sync::Arc<rustls::ClientConfig>,
    wire: &[u8],
) -> Result<Vec<u8>, DnsTransportError> {
    let mut tls = tls_connect(server_name, config)?;
    tls_start(&mut tls, stream)?;
    let mut framed = vec![0u8; 2 + wire.len()];
    framed[..2].copy_from_slice(&(wire.len() as u16).to_be_bytes());
    framed[2..].copy_from_slice(wire);
    tls.write_tls(stream).map_err(io_err)?;
    stream.flush().map_err(io_err)?;
    read_tls_framed(&mut tls, stream)
}

impl DnsTransport for DotTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        dot_query(&mut stream, &self.server_name, self.config.clone(), wire)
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

/// The stream-generic DoH core (срез 12-38b, D13): RFC 8484 GET over
/// TLS on ANY `Read + Write` stream. The routed endpoints ride the
/// session stream adapter; [`DohTransport`] keeps the direct
/// connect-then-core shape (behaviour identity by construction).
pub fn doh_query<S: Read + Write>(
    stream: &mut S,
    server_name: &str,
    config: std::sync::Arc<rustls::ClientConfig>,
    path: &str,
    wire: &[u8],
) -> Result<Vec<u8>, DnsTransportError> {
    let mut tls = tls_connect(server_name, config)?;
    tls_start(&mut tls, stream)?;

    // Base64url (RFC 4648 §5) of the wire message for the ?dns= param.
    let request = doh_request(path, server_name, wire);
    tls.writer()
        .write_all(request.as_bytes())
        .map_err(|e: std::io::Error| DnsTransportError::Io(e.to_string()))?;
    tls.write_tls(stream).map_err(io_err)?;
    stream.flush().map_err(io_err)?;

    // Read the whole response until EOF (Connection: close).
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tls.read_tls(stream) {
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

impl DnsTransport for DohTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        doh_query(
            &mut stream,
            &self.server_name,
            self.config.clone(),
            &self.path,
            wire,
        )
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

/// The stream-generic DoH-plain core (срез 12-38b, D13): RFC 8484 GET
/// over plaintext HTTP/1.1 on ANY `Read + Write` stream (mihomo keeps
/// the scheme in the DoH client address: no TLS wrapper). The routed
/// endpoints ride the session stream adapter; [`DohPlainTransport`]
/// keeps the direct connect-then-core shape.
pub fn doh_plain_query<S: Read + Write>(
    stream: &mut S,
    server_name: &str,
    path: &str,
    wire: &[u8],
) -> Result<Vec<u8>, DnsTransportError> {
    stream
        .write_all(doh_request(path, server_name, wire).as_bytes())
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

impl DnsTransport for DohPlainTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = connect_tcp(&self.addr)?;
        doh_plain_query(&mut stream, &self.server_name, &self.path, wire)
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

    /// AUD-T2-17 (DNS-01/DNS-06 parity): the UDP bind family follows the
    /// target family — a V4 wildcard cannot reach a V6 resolver address.
    #[test]
    fn udp_bind_matches_the_target_family() {
        let v4: SocketAddr = "1.1.1.1:53".parse().expect("v4");
        let v6: SocketAddr = "[2001:db8::53]:53".parse().expect("v6");
        assert!(udp_bind_for(&v4).is_ipv4());
        assert!(udp_bind_for(&v6).is_ipv6());
        assert_eq!(udp_bind_for(&v4).port(), 0);
        assert_eq!(udp_bind_for(&v6).port(), 0);
    }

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

    // --- Stream-generic cores (срез 12-38b, D13) -------------------------
    //
    // The cores speak their framing over ANY `Read + Write` stream; the
    // loopback socket pair stands in for the proxy-session stream
    // adapters the routed DNS endpoints ride (the direct transports
    // keep the connect-then-core shape — behaviour identity by
    // construction).

    /// A loopback stream pair for the core tests: connect lands in the
    /// listener backlog, accept hands over the peer half.
    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let caller = TcpStream::connect(addr).expect("connect");
        let (peer, _) = listener.accept().expect("accept");
        (caller, peer)
    }

    #[test]
    fn tcp_query_core_roundtrip_over_stream() {
        let (mut caller, mut peer) = loopback_pair();
        let peer_thread = std::thread::spawn(move || {
            let mut len_buf = [0u8; 2];
            peer.read_exact(&mut len_buf).expect("frame len");
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut query = vec![0u8; len];
            peer.read_exact(&mut query).expect("query");
            assert_eq!(&query[..2], &[0xAB, 0xCD], "payload rides verbatim");
            let answer = b"ANSWER".to_vec();
            let mut framed = vec![0u8; 2 + answer.len()];
            framed[..2].copy_from_slice(&(answer.len() as u16).to_be_bytes());
            framed[2..].copy_from_slice(&answer);
            peer.write_all(&framed).expect("answer");
        });
        let out = tcp_query(&mut caller, &[0xAB, 0xCD]).expect("roundtrip");
        assert_eq!(out, b"ANSWER");
        peer_thread.join().expect("peer thread");
    }

    #[test]
    fn doh_plain_query_core_roundtrip_over_stream() {
        let (mut caller, mut peer) = loopback_pair();
        let peer_thread = std::thread::spawn(move || {
            // Read the request head (ends at \r\n\r\n).
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = peer.read(&mut chunk).expect("read request");
                assert_ne!(n, 0, "caller closed before the head");
                head.extend_from_slice(&chunk[..n]);
                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(text.starts_with("GET /dns-query?dns="), "{text}");
            let mut response =
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n".to_vec();
            response.extend_from_slice(b"DNSBODY");
            peer.write_all(&response).expect("response");
            // The drop closes the stream — the caller reads to EOF.
        });
        let out =
            doh_plain_query(&mut caller, "dns.example", "/dns-query", b"wire").expect("roundtrip");
        assert_eq!(out, b"DNSBODY");
        peer_thread.join().expect("peer thread");
    }
}
