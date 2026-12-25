//! VLESS client orchestration (PROTO-01, stage 5).
//!
//! The session is **transport-agnostic**: it performs the VLESS
//! request/response header exchange over any [`AsyncRead`] + [`AsyncWrite`]
//! stream and exposes the result for proxying application data. Two entry
//! points:
//!
//! * [`connect`] / [`connect_udp`] — upgrade the given stream to TLS (using a
//!   caller-supplied [`ClientConfig`], in production from `aeris-tls`'s system
//!   trust store), then run the header exchange. The returned session is
//!   `VlessSession<TlsStream<S>>` / `VlessUdpSession<TlsStream<S>>`.
//! * [`connect_over`] — run the header exchange over an already-established
//!   stream (no TLS here). This is the primitive the connect layer uses to run
//!   VLESS over a WebSocket or plain-HTTP transport: the caller upgrades the
//!   socket itself (TCP → TLS → WS/HTTP) and hands the resulting stream in.
//!
//! It does not open sockets and does not depend on `aeris-transport`; wiring a
//! transport connection into these functions is the caller's responsibility.
//! This keeps the protocol layer decoupled from the socket lifecycle.
//!
//! # Session lifecycle
//!
//! Like the [`aeris_vmess`] / [`aeris_trojan`] sessions, a VLESS session owns
//! its stream and is torn down by dropping it (the underlying transport close
//! is the caller's / transport's concern); there is no session-level `shutdown`
//! because the close semantics are transport-specific (TLS `close_notify` vs
//! WebSocket close frame vs plain HTTP) and cannot be unified over a generic
//! [`AsyncWrite`].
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

/// Transport-agnostic VLESS request parameters, consumed by [`connect_over`].
///
/// These are exactly the fields of [`VlessClientConfig`] minus the TLS material
/// (`tls` / `server_name`): [`connect_over`] runs the header exchange over an
/// already-established stream, so it needs only the account id, the target and
/// the Vision flag. [`VlessClientConfig`] is the TLS-flavoured superset used by
/// [`connect`] / [`connect_udp`].
pub struct VlessRequestConfig {
    /// The 16-byte VLESS account id (UUID). Secret; never logged.
    pub account_id: [u8; 16],
    /// Destination to request.
    pub target: VlessTarget,
    /// Vision flow (`xtls-rprx-vision`); see [`VlessClientConfig::vision`].
    /// Meaningful for TCP sessions only (UDP has no Vision framing).
    pub vision: bool,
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
    /// Vision flow (`xtls-rprx-vision`, PROTO-01 stage 5): when `true`, the
    /// request carries the Vision addons flow and the uplink payload is
    /// Vision-framed (`crate::vision`); the downlink is unpadded the same
    /// way. The outer TLS must be TLS 1.3 for Vision to be meaningful (the
    /// reference client requires it); the caller enforces that.
    pub vision: bool,
}

/// An established VLESS session: the transport stream is up (TLS handshake or
/// WebSocket / plain-HTTP upgrade already performed) and the VLESS request
/// header has been sent. The VLESS response header is validated lazily on the
/// first [`VlessSession::read`] (see [`connect`]); application data is proxied
/// over [`VlessSession::read`] / [`VlessSession::write`].
///
/// Generic over the underlying stream type `S`: the session owns `S` directly.
/// [`connect`] produces `VlessSession<TlsStream<S>>` (TLS done internally);
/// [`connect_over`] produces `VlessSession<S>` over a caller-established stream
/// (e.g. a WebSocket or plain-HTTP transport).
pub struct VlessSession<S> {
    stream: S,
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
    /// Vision state (PROTO-01 stage 5): `Some` when the session negotiated
    /// `xtls-rprx-vision`. `unpadder` strips downlink frames; `uplink_framed`
    /// flips after the first (End-command) uplink frame — the reference
    /// receiver switches to raw passthrough after an End block.
    vision: Option<VisionState>,
}

struct VisionState {
    account_id: [u8; 16],
    unpadder: crate::vision::VisionUnpadder,
    uplink_framed: bool,
    /// Plain bytes produced by the unpadder but not yet copied out by `read`.
    pending_plain: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessSession<S> {
    /// Read up to `buf.len()` bytes of proxied application data. Zero with a
    /// nonempty buffer means EOF.
    ///
    /// The first call consumes (and validates) the VLESS response header
    /// before returning application data; the response header is never
    /// surfaced to the caller.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        // The VLESS response header is written raw by the reference inbound
        // (`proxy/vless/inbound/inbound.go` `EncodeResponseHeader` on the
        // bare `bufferWriter`); Vision framing covers only the body blocks.
        // So the header is consumed raw in both modes.
        if self.response_pending {
            read_response_header(&mut self.stream).await?;
            self.response_pending = false;
        }
        match self.vision.as_mut() {
            None => self.stream.read(buf).await.map_err(Error::from),
            Some(state) => {
                if state.pending_plain.is_empty() {
                    // Read one raw chunk, strip Vision frames from it.
                    let mut raw = vec![0u8; buf.len().max(256)];
                    let n = self.stream.read(&mut raw).await.map_err(Error::from)?;
                    if n == 0 {
                        return Ok(0); // EOF
                    }
                    state.unpadder.feed(&raw[..n], &mut state.pending_plain)?;
                }
                let take = state.pending_plain.len().min(buf.len());
                buf[..take].copy_from_slice(&state.pending_plain[..take]);
                state.pending_plain.drain(..take);
                Ok(take)
            }
        }
    }

    /// Write one partial write of application data; the caller advances by the
    /// returned byte count.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize> {
        match self.vision.as_mut() {
            None => self.stream.write(buf).await.map_err(Error::from),
            Some(state) => {
                if state.uplink_framed {
                    // Reference receiver switched to raw passthrough after
                    // the End block; everything after it is raw bytes.
                    return self.stream.write(buf).await.map_err(Error::from);
                }
                if buf.is_empty() {
                    return Ok(0);
                }
                let frame = crate::vision::frame_uplink(
                    &state.account_id,
                    true, // first (and only) uplink block carries the UUID
                    crate::vision::VisionCommand::End,
                    buf,
                    &random_padding()?,
                )?;
                self.stream.write_all(&frame).await.map_err(Error::from)?;
                state.uplink_framed = true;
                Ok(buf.len())
            }
        }
    }
}

/// Read and validate the VLESS response header: version (1) + addons length
/// (1) + addons. Blocks until the header arrives; a real server may only send
/// it together with the first body data (see [`connect`]). Shared by the TCP
/// ([`VlessSession`]) and UDP ([`VlessUdpSession`]) sessions, over any
/// transport stream (TLS, WebSocket, plain HTTP).
async fn read_response_header<S>(stream: &mut S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // read_exact handles partial reads correctly.
    let mut version = [0u8; 1];
    stream.read_exact(&mut version).await.map_err(Error::from)?;
    let mut addons_len = [0u8; 1];
    stream
        .read_exact(&mut addons_len)
        .await
        .map_err(Error::from)?;
    let len = addons_len[0] as usize;
    let mut addons_buf = vec![0u8; len];
    if len > 0 {
        stream
            .read_exact(&mut addons_buf)
            .await
            .map_err(Error::from)?;
    }

    // Reassemble and validate the response header via the codec.
    let mut response_bytes = Vec::with_capacity(2 + len);
    response_bytes.push(version[0]);
    response_bytes.push(addons_len[0]);
    response_bytes.extend_from_slice(&addons_buf);
    validate_response_header(&response_bytes)
}

/// Validate a complete response header byte slice via the codec (version +
/// addons). Shared by the raw TLS read path and the Vision unpadded stream
/// path, where the header arrives inside the first unpadded frame.
fn validate_response_header(bytes: &[u8]) -> Result<()> {
    let (_response, _consumed) = decode_response_header(bytes, 0)?;
    Ok(())
}

/// An established VLESS **UDP** session: the transport stream is up and a
/// `Command::Udp` request header (target address/port) has been sent.
/// Datagrams are framed with the 2-byte big-endian length prefix — parity with
/// the reference `MultiLengthPacketWriter` (write) / `LengthPacketReader`
/// (read) used by the Xray inbound whenever `request.Command == UDP`
/// (`proxy/vless/encoding/addons.go`).
///
/// Generic over the underlying stream type `S` (owned directly), like
/// [`VlessSession`]; [`connect_udp`] produces `VlessUdpSession<TlsStream<S>>`.
///
/// Like [`VlessSession`], the VLESS response header is consumed lazily on the
/// first [`VlessUdpSession::recv_datagram`]: the reference server batches it
/// with the first body data, so reading it eagerly in `connect_udp` would
/// deadlock whenever the caller has not sent a datagram yet.
pub struct VlessUdpSession<S> {
    stream: S,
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
        self.stream.write_all(&frame).await.map_err(Error::from)
    }

    /// Receive one datagram into `buf`, returning its byte length. The first
    /// call consumes (and validates) the VLESS response header first. A
    /// zero-length datagram or one larger than `buf` is rejected (fail-closed).
    pub async fn recv_datagram(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.response_pending {
            read_response_header(&mut self.stream).await?;
            self.response_pending = false;
        }
        // Length prefix (2 bytes, big-endian), then exactly that many bytes.
        let mut len_bytes = [0u8; 2];
        self.stream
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
        self.stream
            .read_exact(&mut buf[..len])
            .await
            .map_err(Error::from)?;
        Ok(len)
    }
}

/// Perform the VLESS-over-TLS handshake over `stream` and return an
/// established session (`VlessSession<TlsStream<S>>`).
///
/// Flow: TLS handshake → [`connect_over`] (VLESS request header exchange). The
/// response header is consumed lazily by the first [`VlessSession::read`] (see
/// [`connect_over`] for the deadlock reasoning).
///
/// The account id is treated as secret and never surfaced in errors.
pub async fn connect<S>(
    stream: S,
    config: VlessClientConfig,
) -> Result<VlessSession<tokio_rustls::client::TlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // TLS handshake.
    let connector = TlsConnector::from(Arc::clone(&config.tls));
    let tls = connector
        .connect(config.server_name.clone(), stream)
        .await
        .map_err(|err| Error::protocol(format!("tls handshake failed: {err}")))?;

    // Header exchange over the established TLS stream.
    connect_over(
        tls,
        VlessRequestConfig {
            account_id: config.account_id,
            target: config.target,
            vision: config.vision,
        },
    )
    .await
}

/// Perform the VLESS request/response header exchange over an already
/// established `stream` (no TLS is performed here) and return a session.
///
/// This is the transport primitive: the caller owns the stream lifecycle. For
/// a plain TCP+TLS connection it is the `TlsStream` produced by [`connect`]'s
/// handshake; for the WebSocket or plain-HTTP transports the caller upgrades
/// the socket first (TCP → TLS → WS/HTTP upgrade) and hands the resulting
/// stream in. Vision framing (when enabled) is a VLESS-layer concern and
/// applies over any transport.
///
/// The VLESS response header is deliberately NOT read here: the reference
/// Xray server buffers it and only flushes it together with the first body
/// data, so reading it eagerly would deadlock whenever the caller has not sent
/// any data yet. The response header is consumed and validated lazily by the
/// first [`VlessSession::read`], mirroring the reference client (Xray
/// `responseReader`). Servers that send the response header immediately are
/// handled identically.
///
/// The request header is flushed after writing so it reaches the wire before
/// the client waits for the response — essential when the stream buffers
/// (WebSocket framing / plain HTTP request), and a no-op for a raw TLS stream.
///
/// The account id is treated as secret and never surfaced in errors.
pub async fn connect_over<S>(stream: S, config: VlessRequestConfig) -> Result<VlessSession<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Build and send the VLESS request header (TCP command to the target).
    let mut addons = crate::Addons::default();
    if config.vision {
        addons.flow = crate::Addons::XRV_FLOW.to_owned();
    }
    let request = RequestHeader {
        command: Command::Tcp,
        address: Some(config.target.address.clone()),
        addons,
    };
    let mut header = Vec::new();
    encode_request_header(
        &config.account_id,
        config.target.port,
        &request,
        &mut header,
    )?;

    let mut stream = stream;
    stream.write_all(&header).await.map_err(Error::from)?;
    stream.flush().await.map_err(Error::from)?;

    let vision = config.vision.then(|| VisionState {
        account_id: config.account_id,
        unpadder: crate::vision::VisionUnpadder::new(config.account_id),
        uplink_framed: false,
        pending_plain: Vec::new(),
    });

    Ok(VlessSession {
        stream,
        response_pending: true,
        vision,
    })
}

/// Random Vision padding of uniform length 0..=255 bytes (parity with the
/// reference `testseed[3] = 256` bound in `proxy/proxy.go` `XtlsPadding`).
/// Fail-closed on CSPRNG failure.
fn random_padding() -> Result<Vec<u8>> {
    let mut len_byte = [0u8; 1];
    // J (D-54 б3 с2): обе CSPRNG-ветки ниже недостижимы детерминированно —
    // aws-lc-rs `fill` на буферах 1..=255 байт ОС не отбрасывает;
    // fail-closed ветки — защитные.
    aws_lc_rs::rand::fill(&mut len_byte)
        .map_err(|_| Error::protocol("vision: CSPRNG failure generating padding length"))?;
    let mut padding = vec![0u8; usize::from(len_byte[0])];
    if !padding.is_empty() {
        aws_lc_rs::rand::fill(&mut padding)
            .map_err(|_| Error::protocol("vision: CSPRNG failure generating padding"))?;
    }
    Ok(padding)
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
pub async fn connect_udp<S>(
    stream: S,
    config: VlessClientConfig,
) -> Result<VlessUdpSession<tokio_rustls::client::TlsStream<S>>>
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
        stream: tls,
        response_pending: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Addons, VERSION, decode_request_header};
    use prost::Message as _;
    use tokio::io::duplex;

    fn target() -> VlessTarget {
        VlessTarget {
            address: Address::Domain("example.test".to_string()),
            port: 443,
        }
    }

    fn request_config(vision: bool) -> VlessRequestConfig {
        VlessRequestConfig {
            account_id: [0xAA; 16],
            target: target(),
            vision,
        }
    }

    #[tokio::test]
    async fn connect_over_sends_tcp_request_header() {
        // D-54 б3 с2: базовый путь connect_over — TCP-заголовок с целью.
        let (client_side, mut server_side) = duplex(65_536);
        let _session = connect_over(client_side, request_config(false))
            .await
            .expect("connect");
        let mut buf = vec![0u8; 256];
        let n = server_side.read(&mut buf).await.expect("read");
        let (header, port, consumed) = decode_request_header(&buf[..n], 0).expect("decode");
        assert_eq!(header.command, Command::Tcp);
        assert_eq!(
            header.address,
            Some(Address::Domain("example.test".to_string()))
        );
        assert_eq!(port, 443);
        assert_eq!(consumed, n);
    }

    #[tokio::test]
    async fn vision_uplink_framed_then_raw_passthrough() {
        // D-54 б3 с2: Vision-верхняя полоса — первый блок кадрируется
        // (UUID + End + контент + случайная подкладка), пустая запись —
        // Ok(0) без кадра, последующие — сырой пропуск.
        let (client_side, mut server_side) = duplex(65_536);
        let mut session = connect_over(client_side, request_config(true))
            .await
            .expect("connect");
        // Запрос несёт XRV-поток (ветка addons.flow).
        let mut buf = vec![0u8; 256];
        let n = server_side.read(&mut buf).await.expect("read");
        let (header, _, _) = decode_request_header(&buf[..n], 0).expect("decode");
        assert_eq!(header.addons.flow, Addons::XRV_FLOW);
        // Пустая запись до первого кадра: Ok(0), поток не трогается.
        assert_eq!(session.write(b"").await.expect("write empty"), 0);
        // Первая запись: Vision-кадр.
        session.write(b"hello").await.expect("write1");
        let mut frame_buf = vec![0u8; 512];
        let n = server_side.read(&mut frame_buf).await.expect("read frame");
        assert_eq!(&frame_buf[..16], &[0xAA; 16]);
        assert_eq!(frame_buf[16], 0x01); // End
        let content_len = u16::from_be_bytes([frame_buf[17], frame_buf[18]]) as usize;
        let padding_len = u16::from_be_bytes([frame_buf[19], frame_buf[20]]) as usize;
        assert_eq!(&frame_buf[21..21 + content_len], b"hello");
        assert!(padding_len <= 255);
        // Полный размер кадра: заголовок(21) + контент + подкладка.
        assert_eq!(n, 21 + content_len + padding_len);
        // Вторая запись: сырой пропуск после End-блока.
        session.write(b"-raw").await.expect("write2");
        let mut raw_buf = vec![0u8; 64];
        let n = server_side.read(&mut raw_buf).await.expect("read raw");
        assert_eq!(&raw_buf[..n], b"-raw");
    }

    #[tokio::test]
    async fn vision_read_unpads_frames_and_eof() {
        // D-54 б3 с2: Vision-нижняя полоса — ответный заголовок сырой,
        // тело распаковывается; EOF после End-блока — Ok(0).
        let (client_side, mut server_side) = duplex(65_536);
        let mut session = connect_over(client_side, request_config(true))
            .await
            .expect("connect");
        let frame = crate::vision::frame_uplink(
            &[0xAA; 16],
            true,
            crate::vision::VisionCommand::End,
            b"world",
            &[0u8; 8],
        )
        .expect("frame");
        let mut out = vec![VERSION, 0]; // ответный заголовок: без addons
        out.extend_from_slice(&frame);
        server_side.write_all(&out).await.expect("write");
        server_side.flush().await.expect("flush");
        let mut buf = [0u8; 64];
        let n = session.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"world");
        // EOF: сервер закрыт — read отдаёт 0.
        drop(server_side);
        let n = session.read(&mut buf).await.expect("read eof");
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn vision_read_pending_plain_spans_reads() {
        // D-54 б3 с2: контент больше буфера — остаток живёт в
        // pending_plain и отдаётся без чтения потока.
        let (client_side, mut server_side) = duplex(65_536);
        let mut session = connect_over(client_side, request_config(true))
            .await
            .expect("connect");
        let content = vec![0x5A_u8; 100];
        let frame = crate::vision::frame_uplink(
            &[0xAA; 16],
            true,
            crate::vision::VisionCommand::End,
            &content,
            &[0u8; 4],
        )
        .expect("frame");
        let mut out = vec![VERSION, 0];
        out.extend_from_slice(&frame);
        server_side.write_all(&out).await.expect("write");
        server_side.flush().await.expect("flush");
        let mut buf = [0u8; 10];
        let n = session.read(&mut buf).await.expect("read1");
        assert_eq!(n, 10);
        assert_eq!(&buf, &content[..10]);
        // Второй read берёт из pending_plain (ветка `!is_empty()`).
        let n = session.read(&mut buf).await.expect("read2");
        assert_eq!(n, 10);
        assert_eq!(&buf, &content[10..20]);
    }

    #[tokio::test]
    async fn read_response_header_with_addons() {
        // D-54 б3 с2: ответный заголовок с ненулевой длиной addons —
        // ветка чтения addons-блока.
        let (mut client_side, mut server_side) = duplex(65_536);
        let addons = Addons {
            flow: String::new(),
            seed: vec![1, 2, 3],
        };
        let mut addons_buf = Vec::new();
        addons.encode(&mut addons_buf).expect("encode addons");
        let mut header = vec![VERSION, addons_buf.len() as u8];
        header.extend_from_slice(&addons_buf);
        server_side.write_all(&header).await.expect("write");
        server_side.flush().await.expect("flush");
        read_response_header(&mut client_side)
            .await
            .expect("read header");
    }

    #[tokio::test]
    async fn udp_recv_lazy_header_then_zero_length_rejected() {
        // D-54 б3 с2: ленивый ответный заголовок UDP-сессии + отказ
        // нулевой датаграммы.
        let (client_side, mut server_side) = duplex(65_536);
        let mut session = VlessUdpSession {
            stream: client_side,
            response_pending: true,
        };
        let mut out = vec![VERSION, 0]; // ответный заголовок
        out.extend_from_slice(&[0x00, 0x00]); // датаграмма длины 0
        server_side.write_all(&out).await.expect("write");
        server_side.flush().await.expect("flush");
        let mut buf = [0u8; 64];
        // usize: Debug — unwrap_err без паник-ветки (артефакт-покрытия нет).
        let err = session.recv_datagram(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[tokio::test]
    async fn udp_recv_oversize_vs_buffer_rejected() {
        // D-54 б3 с2: датаграмма больше приёмного буфера — отказ.
        let (client_side, mut server_side) = duplex(65_536);
        let mut session = VlessUdpSession {
            stream: client_side,
            response_pending: false,
        };
        server_side.write_all(&[0x00, 0x64]).await.expect("write");
        server_side.flush().await.expect("flush");
        let mut buf = [0u8; 10];
        let err = session.recv_datagram(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    #[tokio::test]
    async fn vision_write_oversized_rejected() {
        // D-54 б3 с2: запись > u16::MAX — frame_uplink отказывает до
        // отправки в поток; покрывает ветку `?` в write.
        let (client_side, _server_side) = duplex(65_536);
        let mut session = connect_over(client_side, request_config(true))
            .await
            .expect("connect");
        let big = vec![0u8; 65_537];
        let err = session.write(&big).await.unwrap_err();
        assert_eq!(err.kind(), "protocol");
    }

    fn test_client_config() -> Arc<ClientConfig> {
        // D-54 б3 с2: клиентский конфиг с пустым хранилищем корней —
        // рукопожатие с «мусорным» сервером должно падать.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    fn tls_config_pair() -> VlessClientConfig {
        VlessClientConfig {
            account_id: [0x11; 16],
            target: VlessTarget {
                address: Address::Ipv4([127, 0, 0, 1]),
                port: 443,
            },
            tls: test_client_config(),
            server_name: ServerName::try_from("localhost").unwrap(),
            vision: false,
        }
    }

    #[tokio::test]
    async fn connect_tls_handshake_failure_maps_protocol_error() {
        // D-54 б3 с2: сбой TLS-рукопожатия — протокольная ошибка.
        let (client_side, mut server_side) = duplex(65_536);
        server_side
            .write_all(b"not-a-tls-handshake")
            .await
            .expect("write");
        server_side.flush().await.expect("flush");
        drop(server_side);
        let err = connect(client_side, tls_config_pair())
            .await
            .err()
            .expect("handshake must fail");
        assert_eq!(err.kind(), "protocol");
        assert!(err.to_string().contains("tls handshake failed"));
    }

    #[tokio::test]
    async fn connect_udp_tls_handshake_failure_maps_protocol_error() {
        // D-54 б3 с2: тот же маппинг для UDP-ветки connect_udp.
        let (client_side, mut server_side) = duplex(65_536);
        server_side
            .write_all(b"not-a-tls-handshake")
            .await
            .expect("write");
        server_side.flush().await.expect("flush");
        drop(server_side);
        let err = connect_udp(client_side, tls_config_pair())
            .await
            .err()
            .expect("handshake must fail");
        assert_eq!(err.kind(), "protocol");
        assert!(err.to_string().contains("tls handshake failed"));
    }
}
