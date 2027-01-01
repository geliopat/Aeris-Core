//! HTTP/3 (QUIC) client transport for XHTTP (D-32 stage 5, sub-item 3).
//!
//! Mirrors Xray `splithttp/dialer.go` case `"h3"`: the client dials over
//! QUIC with ALPN `h3` to an Xray XHTTP/3 listener. Server-side detection
//! (`splithttp/hub.go` `ListenXH`): `isH3 = len(tlsConfig.NextProtos) == 1
//! && NextProtos[0] == "h3"` — i.e. the Xray config must carry
//! `tlsSettings.alpn: ["h3"]`; then Xray serves QUIC on UDP instead of TCP.
//!
//! Wire format is identical to h1/h2 (the same `PreparedRequest` is reused);
//! only the transport differs. Request body is sent via QUIC stream data
//! frames with END_STREAM (`finish()`), the response is read incrementally
//! because the packet-up downlink stream is bidirectional and never ends
//! on its own (VLESS session semantics).
//!
//! Clean room (D-26/D-29): semantics re-derived from Xray server sources;
//! no code copied. Interop is proven against a real Xray server
//! (`tests/xhttp_h3_server.rs`, env-gated).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aeris_xhttp::{BodyKind, Error, PreparedRequest, RequestTarget};
use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint};
use tokio::sync::mpsc;

use crate::client::{build_headless_request, build_http_request};

/// Abort-on-drop guard for the background tasks of one h3 session (driver,
/// uplink pump, downlink forwarder). Mirrors [`crate::stream::UplinkGuard`]
/// but covers a task set.
pub struct H3Guard(Vec<tokio::task::JoinHandle<()>>);

impl H3Guard {
    fn new(handles: Vec<tokio::task::JoinHandle<()>>) -> Self {
        Self(handles)
    }
}

impl Drop for H3Guard {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// Incremental h3 downlink: response chunks forwarded by a background task
/// into a bounded channel. Reading blocks per chunk; the session guard aborts
/// the forwarder when the session drops (fail-closed, no leaked tasks).
pub struct H3Downlink {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl H3Downlink {
    /// Next response chunk, or `None` when the server ended the stream.
    pub async fn next(&mut self) -> Option<Result<Bytes, std::io::Error>> {
        self.rx.recv().await
    }

    /// Aggregate chunks until `min_bytes` collected or the per-frame budget
    /// (5s) / `deadline` passes — mirrors `execute_packet_downlink` bounds.
    pub async fn read_until(&mut self, min_bytes: usize, deadline: Duration) -> Vec<u8> {
        let mut out = Vec::new();
        let limit = tokio::time::Instant::now() + deadline;
        while out.len() < min_bytes && tokio::time::Instant::now() < limit {
            match tokio::time::timeout(Duration::from_secs(5), self.rx.recv()).await {
                Ok(Some(Ok(chunk))) => out.extend_from_slice(&chunk),
                Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
            }
        }
        out
    }
}

/// Живучесть h3-сессии (T3B-05 — проводка h3 в сессионный путь
/// `aeris-connect`): sender-хендл + guard фоновых задач (драйвер
/// соединения, uplink-памп, downlink-форвардер). Потребитель держит
/// её до своего дропа: дроп = abort задач + закрытие QUIC-соединения
/// (h3 0.0.9 закрывает соединение при дропе последнего sender-хендла —
/// `connection.rs:256-267`; семантика сессионного `Conn.Close`).
pub struct H3SessionKeepAlive {
    _sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _guard: H3Guard,
}

/// Stream-one session over h3 (PROTO-01 h3-стрим): single full-duplex QUIC
/// stream; uplink pumped from the caller channel, downlink read incrementally.
pub struct H3StreamSession {
    /// HTTP status of the response head (checked 2xx before return).
    pub status: u16,
    /// Incremental response body.
    pub downlink: H3Downlink,
    /// Keeps the h3 sender alive: h3 0.0.9 closes the connection when the
    /// last sender handle drops (`connection.rs` Drop). Dropped with the
    /// session — closing the session closes the connection.
    _sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _guard: H3Guard,
}

/// Stream-up session over h3: downlink GET stream + fire-and-forget uplink
/// POST stream on the same QUIC connection (Xray does not flush the uplink
/// response promptly — failures surface on the downlink, mirroring the h2
/// path finding).
pub struct StreamUpSessionH3 {
    /// Incremental downlink body.
    pub downlink: H3Downlink,
    /// Keeps the h3 sender alive (see [`H3StreamSession::_sender`]).
    _sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _guard: H3Guard,
}

impl H3StreamSession {
    /// Расщепление сессии для потребителя (T3B-05 — проводка в
    /// сессионный путь `aeris-connect`): статус + downlink + живучесть.
    /// Потребитель держит [`H3SessionKeepAlive`] до своего дропа (его
    /// дроп закрывает QUIC-соединение — семантика `Conn.Close`).
    #[must_use]
    pub fn into_parts(self) -> (u16, H3Downlink, H3SessionKeepAlive) {
        (
            self.status,
            self.downlink,
            H3SessionKeepAlive {
                _sender: self._sender,
                _guard: self._guard,
            },
        )
    }
}

impl StreamUpSessionH3 {
    /// Расщепление сессии (см. [`H3StreamSession::into_parts`]).
    #[must_use]
    pub fn into_parts(self) -> (H3Downlink, H3SessionKeepAlive) {
        (
            self.downlink,
            H3SessionKeepAlive {
                _sender: self._sender,
                _guard: self._guard,
            },
        )
    }
}

/// Per-frame budget for downlink forwarding (same as the buffered paths).
const H3_FRAME_BUDGET: Duration = Duration::from_secs(5);

impl H3Client {
    /// Stream-one over h3 (PROTO-01 h3-стрим): one full-duplex QUIC stream,
    /// split via `RequestStream::split` so the uplink pump and the downlink
    /// forwarder run concurrently. Status checked 2xx before return; all
    /// background tasks die with the returned session guard.
    pub async fn execute_stream_one_h3(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
        deadline: Duration,
    ) -> Result<H3StreamSession, Error> {
        let request = build_headless_request(prepared, target)?;
        let (driver, mut send_request) = self.h3_handshake(target, deadline).await?;
        let (send, mut recv) = send_request
            .send_request(request)
            .await
            .map_err(|_| Error::Transport)?
            .split();

        // Uplink pump starts BEFORE awaiting the response head: Xray may
        // reset a stream-one request whose body never starts (mirrors the
        // chromium_h2_open ordering).
        let pump = Self::spawn_uplink_pump(send, body_rx);

        let status = match Self::await_status(&mut recv, deadline).await {
            Ok(status) => status,
            Err(e) => {
                // Error path: abort the pump so it cannot outlive the failed
                // call (no leaked task while the caller holds the receiver).
                pump.abort();
                return Err(e);
            }
        };
        let (dl_tx, dl_rx) = mpsc::channel(8);
        let forward = Self::spawn_forwarder(recv, dl_tx);
        Ok(H3StreamSession {
            status,
            downlink: H3Downlink { rx: dl_rx },
            _sender: send_request,
            _guard: H3Guard::new(vec![driver, forward, pump]),
        })
    }

    /// Stream-up over h3: downlink GET stream (status-checked, forwarded
    /// incrementally) + fire-and-forget uplink POST stream on the same QUIC
    /// connection. Xray does not flush the uplink response promptly in
    /// stream-up mode (h2-path finding), so its head is not inspected —
    /// failures surface on the downlink.
    pub async fn execute_stream_up_h3(
        &self,
        downlink_prepared: &PreparedRequest,
        uplink_prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
        deadline: Duration,
    ) -> Result<StreamUpSessionH3, Error> {
        let down_request = build_headless_request(downlink_prepared, target)?;
        let up_request = build_headless_request(uplink_prepared, target)?;
        let (driver, mut send_request) = self.h3_handshake(target, deadline).await?;

        // Downlink GET first (status-checked before the session is returned).
        let (_, mut recv) = send_request
            .send_request(down_request)
            .await
            .map_err(|_| Error::Transport)?
            .split();
        Self::await_status(&mut recv, deadline).await?;
        let (dl_tx, dl_rx) = mpsc::channel(8);
        let forward = Self::spawn_forwarder(recv, dl_tx);

        // Uplink POST fire-and-forget on a second stream of the same
        // connection (h3 multiplexes; browser-like topology).
        let mut send = send_request
            .send_request(up_request)
            .await
            .map_err(|_| Error::Transport)?
            .split()
            .0;
        let pump = tokio::spawn(async move {
            let mut body_rx = body_rx;
            while let Some(chunk) = body_rx.recv().await {
                match chunk {
                    Ok(data) => {
                        if send.send_data(data).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = send.finish().await;
        });

        Ok(StreamUpSessionH3 {
            downlink: H3Downlink { rx: dl_rx },
            _sender: send_request,
            _guard: H3Guard::new(vec![driver, forward, pump]),
        })
    }

    /// Dial QUIC + h3 client handshake and spawn the connection driver.
    async fn h3_handshake(
        &self,
        target: &RequestTarget,
        deadline: Duration,
    ) -> Result<
        (
            tokio::task::JoinHandle<()>,
            h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        ),
        Error,
    > {
        let addr = target
            .host
            .parse::<SocketAddr>()
            .map_err(|_| Error::InvalidUrl)?;
        let sni = self
            .config
            .server_name
            .clone()
            .unwrap_or_else(|| host_only(&target.host));
        let conn = tokio::time::timeout(deadline, self.dial(addr, &sni))
            .await
            .map_err(|_| Error::Transport)??;
        let quic_conn = h3_quinn::Connection::new(conn);
        let (mut driver, send_request) = tokio::time::timeout(deadline, h3::client::new(quic_conn))
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)?;
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(move |cx| driver.poll_close(cx)).await;
        });
        Ok((driver, send_request))
    }

    /// Await the response head bounded by `deadline`, check 2xx.
    async fn await_status<S: h3::quic::RecvStream + Send>(
        recv: &mut h3::client::RequestStream<S, Bytes>,
        deadline: Duration,
    ) -> Result<u16, Error> {
        let resp = tokio::time::timeout(deadline, recv.recv_response())
            .await
            .map_err(|_| Error::Transport)?
            .map_err(|_| Error::Transport)?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::UnexpectedStatus(status));
        }
        Ok(status)
    }

    /// Spawn the downlink forwarder: relay response chunks into the session
    /// channel with a per-frame budget; the sender drops on stream end so
    /// [`H3Downlink::next`] yields `None`.
    fn spawn_forwarder<S: h3::quic::RecvStream + Send + 'static>(
        mut recv: h3::client::RequestStream<S, Bytes>,
        dl_tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match tokio::time::timeout(H3_FRAME_BUDGET, recv.recv_data()).await {
                    Ok(Ok(Some(mut buf))) => {
                        let mut agg = bytes::BytesMut::with_capacity(buf.remaining());
                        while buf.has_remaining() {
                            agg.extend_from_slice(buf.chunk());
                            buf.advance(buf.remaining());
                        }
                        if dl_tx.send(Ok(agg.freeze())).await.is_err() {
                            break; // caller stopped reading
                        }
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(_e)) => {
                        let _ = dl_tx
                            .send(Err(std::io::Error::other("h3 downlink failed")))
                            .await;
                        break;
                    }
                    Err(_) => {
                        let _ = dl_tx
                            .send(Err(std::io::Error::other("h3 downlink failed")))
                            .await;
                        break;
                    }
                }
            }
        })
    }

    /// Spawn the uplink pump: relay channel chunks into the request stream;
    /// producer error or channel close ends the upload (`finish()` on close —
    /// fail-closed on error: the server sees a truncated stream).
    fn spawn_uplink_pump<S: h3::quic::SendStream<Bytes> + Send + 'static>(
        mut send: h3::client::RequestStream<S, Bytes>,
        mut body_rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(chunk) = body_rx.recv().await {
                match chunk {
                    Ok(data) => {
                        if send.send_data(data).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = send.finish().await;
        })
    }
}

/// HTTP/3 client configuration.
#[derive(Debug, Clone)]
pub struct H3ClientConfig {
    /// Request timeout in seconds (None = no timeout).
    pub timeout_secs: Option<u64>,
    /// Server name for TLS SNI override (None = derive from target host).
    pub server_name: Option<String>,
}

impl Default for H3ClientConfig {
    fn default() -> Self {
        Self {
            timeout_secs: Some(30),
            server_name: None,
        }
    }
}

/// HTTP/3 client that executes prepared XHTTP requests over QUIC.
///
/// Each `execute*` call dials a fresh QUIC connection (QUIC connection
/// setup is cheap; Xray's h3 listener is per-inbound). Reuse/pooling for
/// h3 is deferred — the XMUX pool operates at the TCP layer and does not
/// apply to QUIC connection tokens.
pub struct H3Client {
    config: H3ClientConfig,
    tls: rustls::ClientConfig,
}

impl H3Client {
    /// Create with the system TLS config (`aeris-tls`, fail-closed).
    pub fn new(config: H3ClientConfig) -> Result<Self, Error> {
        let tls = aeris_tls::system_client_config().map_err(|_| Error::TlsHandshake)?;
        Self::with_tls_config(config, tls)
    }

    /// Create with a custom TLS config (interop tests with self-signed
    /// certificates). ALPN is forced to `["h3"]` — QUIC negotiation
    /// requires it and Xray's h3 detection requires exactly this value.
    pub fn with_tls_config(
        config: H3ClientConfig,
        mut tls: rustls::ClientConfig,
    ) -> Result<Self, Error> {
        tls.alpn_protocols = vec![b"h3".to_vec()];
        Ok(Self { config, tls })
    }

    /// Execute a prepared request and aggregate the response body until
    /// the stream ends. Fails with [`Error::Transport`] on timeout.
    pub async fn execute(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
    ) -> Result<Vec<u8>, Error> {
        self.execute_inner(prepared, target, 0).await
    }

    /// Execute a prepared request, stopping early once at least
    /// `min_bytes` response body bytes are collected. Needed for the
    /// packet-up downlink GET, whose stream stays open (bidirectional
    /// VLESS session) and never terminates on its own.
    pub async fn execute_until_bytes(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        min_bytes: usize,
    ) -> Result<Vec<u8>, Error> {
        self.execute_inner(prepared, target, min_bytes).await
    }

    async fn execute_inner(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        min_bytes: usize,
    ) -> Result<Vec<u8>, Error> {
        // 1. Build the HTTP request (reuse the pure h1/h2 builder).
        let http_req = build_http_request(prepared, target)?;
        let body = match &prepared.body {
            BodyKind::Empty => None,
            BodyKind::Bytes(b) => Some(Bytes::from(b.clone())),
            BodyKind::Stream => return Err(Error::StreamNotSupported),
        };
        // h3 takes headers/URI via send_request and the body separately.
        // `hyper::Request` is a re-export of `http::Request`.
        let req = http_req.map(|_| ());

        // 2. Resolve dial address and SNI.
        let addr = target
            .host
            .parse::<SocketAddr>()
            .map_err(|_| Error::InvalidUrl)?;
        let sni = self
            .config
            .server_name
            .clone()
            .unwrap_or_else(|| host_only(&target.host));

        // 3. QUIC dial (timeout-bound).
        let timeout = Duration::from_secs(self.config.timeout_secs.unwrap_or(30));
        let conn = tokio::time::timeout(timeout, self.dial(addr, &sni))
            .await
            .map_err(|_| Error::Transport)??;

        // 4. h3 client handshake (timeout-bound).
        let quic_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) =
            tokio::time::timeout(timeout, h3::client::new(quic_conn))
                .await
                .map_err(|_| Error::Transport)?
                .map_err(|_| Error::Transport)?;

        // 5. Drive the connection concurrently with the request exchange.
        let drive = tokio::spawn(std::future::poll_fn(move |cx| driver.poll_close(cx)));

        let result = tokio::time::timeout(timeout, async {
            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|_| Error::Transport)?;

            // Body: send then END_STREAM (Xray reads until EOF when
            // Content-Length is absent — h3 requests carry none).
            if let Some(data) = body {
                stream.send_data(data).await.map_err(|_| Error::Transport)?;
            }
            stream.finish().await.map_err(|_| Error::Transport)?;

            // Response status.
            let resp = stream.recv_response().await.map_err(|_| Error::Transport)?;
            let status = resp.status().as_u16();
            if status != 200 {
                return Err(Error::UnexpectedStatus(status));
            }

            // Response body aggregation.
            let mut out = Vec::new();
            loop {
                if min_bytes > 0 && out.len() >= min_bytes {
                    break;
                }
                match stream.recv_data().await.map_err(|_| Error::Transport)? {
                    Some(mut chunk) => {
                        // Aggregate all Buf chunks (h3 frames may split).
                        while chunk.has_remaining() {
                            out.extend_from_slice(chunk.chunk());
                            chunk.advance(chunk.remaining());
                        }
                    }
                    None => break, // stream ended
                }
            }
            Ok(out)
        })
        .await
        .map_err(|_| Error::Transport)?;

        drive.abort();
        result
    }

    async fn dial(&self, addr: SocketAddr, sni: &str) -> Result<quinn::Connection, Error> {
        // Bind a local UDP socket matching the target address family.
        let bind: SocketAddr = match addr.ip() {
            IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static valid addr"),
            IpAddr::V6(_) => "[::]:0".parse().expect("static valid addr"),
        };
        let mut endpoint = Endpoint::client(bind).map_err(|_| Error::Transport)?;

        let quic_crypto =
            QuicClientConfig::try_from(self.tls.clone()).map_err(|_| Error::TlsHandshake)?;
        endpoint.set_default_client_config(ClientConfig::new(Arc::new(quic_crypto)));

        endpoint
            .connect(addr, sni)
            .map_err(|_| Error::Transport)?
            .await
            .map_err(|_| Error::Transport)
    }
}

/// Strip the port from `host:port` for SNI use (handles `[v6]:port`).
/// A bare colon-containing host without brackets is treated as a raw IPv6
/// literal and left as-is (no port to strip).
fn host_only(host: &str) -> String {
    if let Some(rest) = host.strip_prefix('[') {
        // IPv6 literal: [addr]:port or bare [addr].
        if let Some((addr, _)) = rest.split_once(']') {
            return format!("[{addr}]");
        }
        return host.to_string();
    }
    match host.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            h.to_string()
        }
        _ => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_only_strips_port() {
        assert_eq!(host_only("127.0.0.1:443"), "127.0.0.1");
        assert_eq!(host_only("example.com"), "example.com");
        assert_eq!(host_only("[::1]:443"), "[::1]");
        assert_eq!(host_only("[::1]"), "[::1]");
        // Non-numeric tail (e.g. IPv6 without brackets in odd forms) — leave as-is.
        assert_eq!(host_only("::1"), "::1");
    }

    #[test]
    fn with_tls_config_sets_h3_alpn() {
        let client = H3Client::with_tls_config(H3ClientConfig::default(), tls_with_empty_roots())
            .expect("client build");
        assert_eq!(client.tls.alpn_protocols, vec![b"h3".to_vec()]);
    }

    /// A complete rustls client config with an empty root store (no
    /// network contact; construction-only test fixture).
    fn tls_with_empty_roots() -> rustls::ClientConfig {
        let roots = rustls::RootCertStore::empty();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe default versions available")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
}
