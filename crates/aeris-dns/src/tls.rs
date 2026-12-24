//! Minimal rustls plumbing for DoH/DoT over std TcpStream (stage 7 first
//! cut): connect + handshake helpers and TLS-framed reads. Pooling and
//! async streams arrive with stage 16 perf work; here clarity over speed.

use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

use crate::transports::DnsTransportError;

/// Build a rustls client connection for `addr`/`sni`. The config comes
/// from aeris-tls (system roots in prod).
pub fn tls_connect(
    _addr: &SocketAddr,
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

/// Drive the TLS handshake to completion over a blocking TcpStream.
pub fn tls_start(
    conn: &mut ClientConnection,
    stream: &mut TcpStream,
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
pub fn read_tls_framed(
    conn: &mut ClientConnection,
    stream: &mut TcpStream,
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
///
/// D-54 fix (drain-first): a single TLS record can carry more bytes than one
/// framed read needs (e.g. the 2-byte length prefix and the whole payload
/// arrive in one record for a small DNS answer). The previous order called
/// `read_tls` *before* draining the rustls decrypt buffer, so the second
/// framed read re-entered `read_tls` on an already-consumed socket: it saw
/// only the peer FIN (→ `ClosedEarly`, dropping the buffered tail) or, with a
/// keep-alive peer, blocked until the IO timeout. We now drain already
/// decrypted bytes first and only touch the wire when the buffer is empty.
fn fill_tls(
    conn: &mut ClientConnection,
    stream: &mut TcpStream,
    dst: &mut [u8],
) -> Result<(), DnsTransportError> {
    let mut filled = 0usize;
    while filled < dst.len() {
        // 1. Drain whatever rustls has already decrypted. An empty buffer
        //    surfaces as `Err(WouldBlock)` (rustls ReadWorker contract), not
        //    `Ok(0)`; `Ok(0)` is a clean peer close.
        loop {
            match conn.reader().read(&mut dst[filled..]) {
                Ok(0) => break,
                Ok(n) => {
                    filled += n;
                    if filled >= dst.len() {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(DnsTransportError::Tls(e.to_string())),
            }
        }
        if filled >= dst.len() {
            break;
        }
        // 2. Buffer empty — fetch more ciphertext from the wire.
        match conn.read_tls(stream) {
            Ok(0) => return Err(DnsTransportError::ClosedEarly),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(DnsTransportError::Tls(e.to_string())),
        }
        conn.process_new_packets()
            .map_err(|e| DnsTransportError::Tls(e.to_string()))?;
    }
    Ok(())
}
