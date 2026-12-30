//! Minimal rustls plumbing for DoH/DoT (stage 7 first cut): connect +
//! handshake helpers and TLS-framed reads over blocking streams. The
//! helpers are generic over `Read + Write` (срез 12-38b, D13 — the
//! routed endpoints ride proxy-session stream adapters); the direct
//! `TcpStream` paths and the generic paths share ONE implementation.
//! Pooling and async streams arrive with stage 16 perf work; here
//! clarity over speed.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

use crate::transports::DnsTransportError;

/// Build a rustls client connection for `sni`. The config comes from
/// aeris-tls (system roots in prod).
pub fn tls_connect(
    sni: &str,
    config: Arc<ClientConfig>,
) -> Result<ClientConnection, DnsTransportError> {
    // IP literals require the IpAddress SNI variant (RFC 6066 §3: DNS
    // names are NOT valid SNI for IP targets); named hosts use DNS SNI.
    let name = if let Ok(ip) = sni.parse::<std::net::IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(sni.to_string()).map_err(|e| DnsTransportError::Tls(e.to_string()))?
    };
    ClientConnection::new(config, name).map_err(|e| DnsTransportError::Tls(e.to_string()))
}

/// Drive the TLS handshake to completion over a blocking stream.
///
/// Generic over `Read + Write` (срез 12-38b, D13): the routed DNS
/// endpoints dial through proxy sessions, whose stream adapter rides
/// the same helpers as the direct `TcpStream` paths.
pub fn tls_start<S: Read + Write>(
    conn: &mut ClientConnection,
    stream: &mut S,
) -> Result<(), DnsTransportError> {
    loop {
        while conn.wants_write() {
            conn.write_tls(stream)
                .map_err(|e| DnsTransportError::Tls(e.to_string()))?;
        }
        match conn.read_tls(stream) {
            Ok(0) => return Err(DnsTransportError::ClosedEarly),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(DnsTransportError::Tls(e.to_string())),
        }
        conn.process_new_packets()
            .map_err(|e| DnsTransportError::Tls(e.to_string()))?;
        if !conn.is_handshaking() {
            return Ok(());
        }
    }
}

/// Read one 2-byte-framed message off a TLS connection (DoT).
pub fn read_tls_framed<S: Read + Write>(
    conn: &mut ClientConnection,
    stream: &mut S,
) -> Result<Vec<u8>, DnsTransportError> {
    let mut len_buf = [0u8; 2];
    fill_tls(conn, stream, &mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(DnsTransportError::ClosedEarly);
    }
    let mut buf = vec![0u8; len];
    fill_tls(conn, stream, &mut buf)?;
    Ok(buf)
}

/// Keep feeding TLS until `dst` is full.
fn fill_tls<S: Read + Write>(
    conn: &mut ClientConnection,
    stream: &mut S,
    dst: &mut [u8],
) -> Result<(), DnsTransportError> {
    let mut filled = 0usize;
    while filled < dst.len() {
        match conn.read_tls(stream) {
            Ok(0) => return Err(DnsTransportError::ClosedEarly),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(DnsTransportError::Tls(e.to_string())),
        }
        conn.process_new_packets()
            .map_err(|e| DnsTransportError::Tls(e.to_string()))?;
        let n = conn
            .reader()
            .read(&mut dst[filled..])
            .map_err(|e| DnsTransportError::Tls(e.to_string()))?;
        filled += n;
    }
    Ok(())
}
