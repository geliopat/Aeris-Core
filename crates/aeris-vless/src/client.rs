//! VLESS client orchestration over a TLS channel (PROTO-01, stage 5).
//!
//! The client is stream-agnostic: it upgrades any [`AsyncRead`] +
//! [`AsyncWrite`] stream to TLS (using a caller-supplied [`ClientConfig`],
//! which in production comes from `aeris-tls`'s system trust store), performs
//! the VLESS request/response header exchange using the crate's codec, and
//! exposes the resulting session for proxying application data.
//!
//! It does not open sockets and does not depend on `aeris-transport`; wiring a
//! transport connection (for example `TcpConnection::into_stream`) into
//! [`connect`] is the caller's responsibility. This keeps the protocol layer
//! decoupled from the socket lifecycle.
//!
//! The 16-byte account id is secret material: it is written to the wire but
//! never logged or included in error messages (AGENTS §2, SPECIFICATION §7).

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::{
    Address, Command, Error, RequestHeader, Result, decode_response_header, encode_request_header,
};

/// The VLESS target destination (address + port).
#[derive(Clone, Debug)]
pub struct VlessTarget {
    /// Destination address.
    pub address: Address,
    /// Destination port.
    pub port: u16,
}

/// Configuration for a VLESS client connection.
pub struct VlessClientConfig {
    /// The 16-byte VLESS account id (UUID). Secret; never logged.
    pub account_id: [u8; 16],
    /// Destination to request.
    pub target: VlessTarget,
    /// TLS client configuration. In production this is built from the system
    /// trust store via `aeris-tls::system_client_config()`.
    pub tls: Arc<ClientConfig>,
    /// SNI / certificate-verification server name for the TLS handshake.
    pub server_name: ServerName<'static>,
}

/// An established VLESS session: TLS is up and the VLESS header exchange has
/// completed. Application data is proxied over [`VlessSession::read`] /
/// [`VlessSession::write`].
///
/// Generic over the underlying stream type `S` (the stream passed to
/// [`connect`]); the session holds the TLS stream wrapping it.
pub struct VlessSession<S> {
    tls: tokio_rustls::client::TlsStream<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessSession<S> {
    /// Read up to `buf.len()` bytes of proxied application data. Zero with a
    /// nonempty buffer means EOF.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.tls.read(buf).await.map_err(Error::from)
    }

    /// Write one partial write of application data; the caller advances by the
    /// returned byte count.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.tls.write(buf).await.map_err(Error::from)
    }

    /// Half-close the write side of the session.
    pub async fn shutdown(&mut self) -> Result<()> {
        self.tls.shutdown().await.map_err(Error::from)
    }
}

/// Perform the VLESS-over-TLS handshake over `stream` and return an established
/// session.
///
/// Flow: TLS handshake → send the VLESS request header (TCP command, the
/// configured target) → read and validate the VLESS response header. On
/// success the session is ready to proxy application data.
///
/// The account id is treated as secret and never surfaced in errors.
pub async fn connect<S>(stream: S, config: VlessClientConfig) -> Result<VlessSession<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // TLS handshake.
    let connector = TlsConnector::from(Arc::clone(&config.tls));
    let mut tls = connector
        .connect(config.server_name.clone(), stream)
        .await
        .map_err(|err| Error::protocol(format!("tls handshake failed: {err}")))?;

    // Build and send the VLESS request header (TCP command to the target).
    let request = RequestHeader {
        command: Command::Tcp,
        address: Some(config.target.address.clone()),
        addons: crate::Addons::default(),
    };
    let mut header = Vec::new();
    encode_request_header(
        &config.account_id,
        config.target.port,
        &request,
        &mut header,
    )?;
    tls.write_all(&header).await.map_err(Error::from)?;

    // Read the VLESS response header: version (1) + addons length (1) + addons.
    // read_exact handles partial TLS reads correctly.
    let mut version = [0u8; 1];
    tls.read_exact(&mut version).await.map_err(Error::from)?;
    let mut addons_len = [0u8; 1];
    tls.read_exact(&mut addons_len).await.map_err(Error::from)?;
    let len = addons_len[0] as usize;
    let mut addons_buf = vec![0u8; len];
    if len > 0 {
        tls.read_exact(&mut addons_buf).await.map_err(Error::from)?;
    }

    // Reassemble and validate the response header via the codec.
    let mut response_bytes = Vec::with_capacity(2 + len);
    response_bytes.push(version[0]);
    response_bytes.push(addons_len[0]);
    response_bytes.extend_from_slice(&addons_buf);
    let (_response, _consumed) = decode_response_header(&response_bytes, 0)?;

    Ok(VlessSession { tls })
}
