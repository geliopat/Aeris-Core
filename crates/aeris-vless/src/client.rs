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

/// An established VLESS session: TLS is up and the VLESS request header has
/// been sent. The VLESS response header is validated lazily on the first
/// [`VlessSession::read`] (see [`connect`]); application data is proxied over
/// [`VlessSession::read`] / [`VlessSession::write`].
///
/// Generic over the underlying stream type `S` (the stream passed to
/// [`connect`]); the session holds the TLS stream wrapping it.
pub struct VlessSession<S> {
    tls: tokio_rustls::client::TlsStream<S>,
    /// `true` until the VLESS response header has been consumed by a read.
    ///
    /// The reference Xray server batches the response header with the first
    /// body data (a `BufferedWriter` + `SetFlushNext` around the connection:
    /// `proxy/vless/inbound/inbound.go`), so the header may only arrive once
    /// the target's response flows. The reference Xray client parses the
    /// response header lazily on first read the same way (the `responseReader`
    /// in `proxy/vless/multiplex/connection.go`). Parsing eagerly in `connect`
    /// would deadlock against a real server whenever the caller has not sent
    /// any data yet.
    response_pending: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessSession<S> {
    /// Read up to `buf.len()` bytes of proxied application data. Zero with a
    /// nonempty buffer means EOF.
    ///
    /// The first call consumes (and validates) the VLESS response header
    /// before returning application data; the response header is never
    /// surfaced to the caller.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.response_pending {
            read_response_header(&mut self.tls).await?;
            self.response_pending = false;
        }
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

/// Read and validate the VLESS response header: version (1) + addons length
/// (1) + addons. Blocks until the header arrives; a real server may only send
/// it together with the first body data (see [`connect`]). Shared by the TCP
/// ([`VlessSession`]) and UDP ([`VlessUdpSession`]) sessions.
async fn read_response_header<S>(tls: &mut tokio_rustls::client::TlsStream<S>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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
    Ok(())
}

/// An established VLESS **UDP** session: TLS is up and a `Command::Udp`
/// request header (target address/port) has been sent. Datagrams are framed
/// with the 2-byte big-endian length prefix — parity with the reference
/// `MultiLengthPacketWriter` (write) / `LengthPacketReader` (read) used by the
/// Xray inbound whenever `request.Command == UDP`
/// (`proxy/vless/encoding/addons.go`).
///
/// Like [`VlessSession`], the VLESS response header is consumed lazily on the
/// first [`VlessUdpSession::recv_datagram`]: the reference server batches it
/// with the first body data, so reading it eagerly in `connect_udp` would
/// deadlock whenever the caller has not sent a datagram yet.
pub struct VlessUdpSession<S> {
    tls: tokio_rustls::client::TlsStream<S>,
    /// `true` until the VLESS response header has been consumed by a recv.
    response_pending: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessUdpSession<S> {
    /// Send one datagram, framed with the 2-byte big-endian length prefix.
    /// Empty payloads and payloads that do not fit a `u16` length are rejected
    /// by the codec (parity with `MultiLengthPacketWriter`, which skips them).
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 2);
        crate::frame_udp_datagram(payload, &mut frame)?;
        self.tls.write_all(&frame).await.map_err(Error::from)
    }

    /// Receive one datagram into `buf`, returning its byte length. The first
    /// call consumes (and validates) the VLESS response header first. A
    /// zero-length datagram or one larger than `buf` is rejected (fail-closed).
    pub async fn recv_datagram(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.response_pending {
            read_response_header(&mut self.tls).await?;
            self.response_pending = false;
        }
        // Length prefix (2 bytes, big-endian), then exactly that many bytes.
        let mut len_bytes = [0u8; 2];
        self.tls
            .read_exact(&mut len_bytes)
            .await
            .map_err(Error::from)?;
        let len = u16::from_be_bytes(len_bytes) as usize;
        if len == 0 {
            return Err(Error::protocol("zero-length UDP datagram"));
        }
        if len > buf.len() {
            return Err(Error::protocol("UDP datagram exceeds receive buffer"));
        }
        self.tls
            .read_exact(&mut buf[..len])
            .await
            .map_err(Error::from)?;
        Ok(len)
    }

    /// Half-close the write side of the session.
    pub async fn shutdown(&mut self) -> Result<()> {
        self.tls.shutdown().await.map_err(Error::from)
    }
}

/// Perform the VLESS-over-TLS handshake over `stream` and return an
/// established session.
///
/// Flow: TLS handshake → send the VLESS request header (TCP command, the
/// configured target). The VLESS response header is deliberately NOT read
/// here: the reference Xray server buffers it and only flushes it together
/// with the first body data, so reading it eagerly would deadlock whenever
/// the caller has not sent application data yet. The response header is
/// consumed and validated lazily by the first [`VlessSession::read`],
/// mirroring the reference client (Xray `responseReader`). Servers that send
/// the response header immediately are handled identically.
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

    Ok(VlessSession {
        tls,
        response_pending: true,
    })
}

/// Perform the VLESS-over-TLS handshake over `stream` and return an
/// established **UDP** session (`Command::Udp` request to the configured
/// target).
///
/// Identical to [`connect`] except the request command byte is `0x02` (UDP);
/// the request header still carries the target address/port, and the body is
/// exchanged as length-prefixed datagrams via [`VlessUdpSession`]. The VLESS
/// response header is deliberately not read here (same lazy reasoning as
/// [`connect`]): the reference Xray server flushes it only together with the
/// first body data, so the first [`VlessUdpSession::recv_datagram`] consumes
/// it. The account id is treated as secret and never surfaced in errors.
pub async fn connect_udp<S>(stream: S, config: VlessClientConfig) -> Result<VlessUdpSession<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // TLS handshake.
    let connector = TlsConnector::from(Arc::clone(&config.tls));
    let mut tls = connector
        .connect(config.server_name.clone(), stream)
        .await
        .map_err(|err| Error::protocol(format!("tls handshake failed: {err}")))?;

    // Build and send the VLESS request header (UDP command to the target).
    let request = RequestHeader {
        command: Command::Udp,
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

    Ok(VlessUdpSession {
        tls,
        response_pending: true,
    })
}
