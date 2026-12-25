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
        // J (D-54 б3): send_request (h3-0.0.9 client/connection.rs) — только
        // локальные Ready-операции (проверка состояния пира + открытие
        // QUIC-стрима + буферизация HEADERS) без уступки драйверу соединения
        // на current-thread: гибель соединения внутри него не наблюдалась
        // бы; детерминированного триггера Err-амы в тестах нет (гибель
        // проявляется на последующих амах — await_status/форвардер/памп,
        // покрыты). Multi-thread production: достижима при конкурентной
        // гибели соединения — дефенсивный fail-closed.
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
        // J (D-54 б3): как в execute_stream_one_h3 — локальные Ready-операции
        // без уступки драйверу; Err-ама дефенсивно недостижима в тестах.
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
        // J (D-54 б3): как в execute_stream_one_h3 — локальные Ready-операции
        // без уступки драйверу (гибель соединения после downlink-ответа
        // обрабатывается драйвером лишь на последующих уступках — памп
        // send_data Err-амы, покрыты); Err-ама дефенсивно недостижима.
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
        // J (D-54 б3): обе амы дефенсивно недостижимы в тестах:
        // ConnectionInner::new (h3-0.0.9 connection.rs) — только локальные
        // Ready-операции (3× открытие uni-стрима + буферизация SETTINGS/
        // qpack-заголовков); SETTINGS пира НЕ ждёт и драйверу не уступает →
        // Err-ама (гибель соединения в окне хендшейка) не наблюдалась бы,
        // а таймаут-ама требует стол-а локальных операций на свежем
        // соединении (невозможен). Multi-thread production: достижимы при
        // конкурентной гибели соединения.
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
                            // J (D-54 б3): send падает только на дропнутом
                            // приёмнике. В current-thread тестах дроп сессии
                            // (rx → guard.abort) атомарен (между ними нет
                            // await), поэтому ама там недостижима; в
                            // production (multi-thread) достижима при
                            // интерливинге — дефенсивный fail-closed.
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
            // J (D-54 б3): недостижимо — build_http_request (выше по коду) уже
            // отклоняет BodyKind::Stream той же ошибкой; ама — дефенсивный
            // дубль гейта (тест execute_stream_body_rejected проходит через
            // гейт билдера, не доходя до этого match).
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
        // J (D-54 б3): обе амы дефенсивно недостижимы в тестах — см. J в
        // h3_handshake (те же локальные Ready-операции без уступки драйверу;
        // SETTINGS пира не ждут; стол локальных операций невозможен).
        let quic_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut send_request) =
            tokio::time::timeout(timeout, h3::client::new(quic_conn))
                .await
                .map_err(|_| Error::Transport)?
                .map_err(|_| Error::Transport)?;

        // 5. Drive the connection concurrently with the request exchange.
        let drive = tokio::spawn(std::future::poll_fn(move |cx| driver.poll_close(cx)));

        let result = tokio::time::timeout(timeout, async {
            // J (D-54 б3): как в execute_stream_one_h3 — локальные Ready-
            // операции без уступки драйверу; Err-ама дефенсивно недостижима
            // в тестах (гибель соединения проявляется на recv_response/
            // recv_data амах ниже — покрыты).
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

    // ===== D-54 б3 deep coverage =====
    //
    // Harness: local quinn+h3 mock servers on loopback (rcgen self-signed
    // cert, ALPN `h3`) — deterministic, no real network. Kx groups pinned to
    // X25519 (aeris-tuic harness precedent) to remove PQ handshake-size
    // fragmentation as a variable. Budget note: `forwarder_stall_budget`
    // below is a sanctioned ~5s wall-clock test of the fixed H3_FRAME_BUDGET
    // (same precedent as the client/h2 budget tests).

    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type OnConn =
        dyn Fn(quinn::Connection) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

    fn test_certified() -> rcgen::CertifiedKey<rcgen::KeyPair> {
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("rcgen test cert")
    }

    fn x25519_provider() -> rustls::crypto::CryptoProvider {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .kx_groups
            .retain(|g| matches!(g.name(), rustls::NamedGroup::X25519));
        provider
    }

    fn trust_only(cert: &rcgen::Certificate) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).expect("test root");
        rustls::ClientConfig::builder_with_provider(Arc::new(x25519_provider()))
            .with_safe_default_protocol_versions()
            .expect("safe default versions")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    struct MockH3 {
        addr: SocketAddr,
        _accept: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockH3 {
        fn drop(&mut self) {
            self._accept.abort();
        }
    }

    fn spawn_h3_server(
        certified: &rcgen::CertifiedKey<rcgen::KeyPair>,
        on_conn: Arc<OnConn>,
    ) -> MockH3 {
        let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(x25519_provider()))
            .with_safe_default_protocol_versions()
            .expect("safe default versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::from(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(
                        certified.signing_key.serialize_der(),
                    ),
                ),
            )
            .expect("single cert");
        sc.alpn_protocols = vec![b"h3".to_vec()];
        let quic =
            quinn::crypto::rustls::QuicServerConfig::try_from(sc).expect("quic server config");
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic)),
            "127.0.0.1:0".parse().expect("bind addr"),
        )
        .expect("server endpoint");
        let addr = endpoint.local_addr().expect("local addr");
        let accept = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let fut = on_conn(conn);
                tokio::spawn(async move {
                    fut.await;
                });
            }
        });
        MockH3 {
            addr,
            _accept: accept,
        }
    }

    /// Answers every request with `status` + chunks (+ optional finish);
    /// the stream (and the connection's accept loop) stays alive until the
    /// client goes away when `finish` is false.
    fn ok_handler(status: u16, chunks: Vec<&'static [u8]>, finish: bool) -> Arc<OnConn> {
        Arc::new(move |conn: quinn::Connection| {
            // Clone in the Fn body (borrows the capture); the async block
            // owns only the clone.
            let chunks = chunks.clone();
            Box::pin(async move {
                let quic = h3_quinn::Connection::new(conn);
                let Ok(mut h3) = h3::server::Connection::new(quic).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let chunks = chunks.clone();
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut resp = hyper::http::Response::new(());
                        *resp.status_mut() =
                            hyper::http::StatusCode::from_u16(status).expect("valid status");
                        if stream.send_response(resp).await.is_err() {
                            return;
                        }
                        for chunk in chunks {
                            if stream.send_data(Bytes::from_static(chunk)).await.is_err() {
                                return;
                            }
                        }
                        if finish {
                            let _ = stream.finish().await;
                        }
                        // Hold the stream open (no reset) until the client
                        // goes away.
                        std::future::pending::<()>().await;
                    });
                }
            })
        })
    }

    /// GET gets `status` + chunks + finish; any other method's stream is
    /// held open without ever answering (fire-and-forget uplink semantics).
    fn stream_up_handler(status: u16, chunks: Vec<&'static [u8]>) -> Arc<OnConn> {
        Arc::new(move |conn: quinn::Connection| {
            // Clone in the Fn body (borrows the capture); the async block
            // owns only the clone.
            let chunks = chunks.clone();
            Box::pin(async move {
                let quic = h3_quinn::Connection::new(conn);
                let Ok(mut h3) = h3::server::Connection::new(quic).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let chunks = chunks.clone();
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        if *req.method() != hyper::Method::GET {
                            // Uplink: hold the stream, never answer.
                            let _hold = stream;
                            std::future::pending::<()>().await;
                            return;
                        }
                        let mut resp = hyper::http::Response::new(());
                        *resp.status_mut() =
                            hyper::http::StatusCode::from_u16(status).expect("valid status");
                        if stream.send_response(resp).await.is_err() {
                            return;
                        }
                        for chunk in chunks {
                            if stream.send_data(Bytes::from_static(chunk)).await.is_err() {
                                return;
                            }
                        }
                        let _ = stream.finish().await;
                        std::future::pending::<()>().await;
                    });
                }
            })
        })
    }

    /// 200 + b"PARTIAL", then RESET_STREAM — but only after a delay.
    /// quinn NUFS the receive buffers when a reset arrives (quinn-proto
    /// `recv.rs`: "Nuke buffers so that future reads fail immediately"), so
    /// an immediate reset would discard the head/data frames before the
    /// client reads them. The delay lets the client consume everything
    /// first; the reset then surfaces as a stream error on the NEXT read
    /// (forwarder error relay / aggregation-loop error arm).
    fn reset_after_chunk_handler() -> Arc<OnConn> {
        Arc::new(|conn: quinn::Connection| {
            Box::pin(async move {
                let quic = h3_quinn::Connection::new(conn);
                let Ok(mut h3) = h3::server::Connection::new(quic).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut resp = hyper::http::Response::new(());
                        *resp.status_mut() = hyper::http::StatusCode::OK;
                        if stream.send_response(resp).await.is_err() {
                            return;
                        }
                        let _ = stream.send_data(Bytes::from_static(b"PARTIAL")).await;
                        // 250ms ≫ loopback frame delivery (µs): the client
                        // consumes head+data long before the reset lands.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                        std::future::pending::<()>().await;
                    });
                }
            })
        })
    }

    /// Resolves requests but never answers (resolvers dropped silently).
    fn silent_handler() -> Arc<OnConn> {
        Arc::new(|conn: quinn::Connection| {
            Box::pin(async move {
                let quic = h3_quinn::Connection::new(conn);
                let Ok(mut h3) =
                    h3::server::Connection::<h3_quinn::Connection, Bytes>::new(quic).await
                else {
                    return;
                };
                while let Ok(Some(_resolver)) = h3.accept().await {}
            })
        })
    }

    /// Resets the request stream without answering (client sees a stream
    /// error while awaiting the response head).
    fn reset_no_response_handler() -> Arc<OnConn> {
        Arc::new(|conn: quinn::Connection| {
            Box::pin(async move {
                let quic = h3_quinn::Connection::new(conn);
                let Ok(mut h3) =
                    h3::server::Connection::<h3_quinn::Connection, Bytes>::new(quic).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                        std::future::pending::<()>().await;
                    });
                }
            })
        })
    }

    /// Drops the QUIC connection immediately (no h3 handshake at all).
    fn vanish_handler() -> Arc<OnConn> {
        Arc::new(|_conn: quinn::Connection| Box::pin(async {}))
    }

    /// Resolves requests and HOLDS the streams without ever answering: no
    /// finish, no reset, no drop (a dropped stream fires `RequestEnd` → the
    /// accept loop returns `None` + GOAWAY → the client sees an error path,
    /// not a deadline). While the stream is held, the outer accept loop keeps
    /// driving the connection (same mechanism as `ok_handler`), so the
    /// client's response-head wait runs into its DEADLINE — that arms the
    /// await_status / execute exchange timeout arms instead of error arms.
    fn hold_no_response_handler() -> Arc<OnConn> {
        Arc::new(|conn: quinn::Connection| {
            Box::pin(async move {
                let quic = h3_quinn::Connection::new(conn);
                let Ok(mut h3) =
                    h3::server::Connection::<h3_quinn::Connection, Bytes>::new(quic).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    tokio::spawn(async move {
                        let Ok((_req, stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        // Hold: stream stays alive (no RequestEnd, no GOAWAY),
                        // no response head ever arrives.
                        let _hold = stream;
                        std::future::pending::<()>().await;
                    });
                }
            })
        })
    }

    fn h3_client_for(certified: &rcgen::CertifiedKey<rcgen::KeyPair>) -> H3Client {
        H3Client::with_tls_config(H3ClientConfig::default(), trust_only(&certified.cert))
            .expect("client build")
    }

    fn target_for(addr: SocketAddr) -> RequestTarget {
        RequestTarget {
            scheme: "https".to_string(),
            host: addr.to_string(),
        }
    }

    fn req(method: &str, body: BodyKind) -> PreparedRequest {
        PreparedRequest {
            method: method.to_string(),
            path: "/xhttp/SESS".to_string(),
            query: vec![],
            headers: vec![],
            cookies: vec![],
            body,
        }
    }

    async fn uplink_channel(data: &[u8]) -> mpsc::Receiver<Result<Bytes, std::io::Error>> {
        let (tx, rx) = mpsc::channel(4);
        tx.send(Ok(Bytes::copy_from_slice(data)))
            .await
            .expect("send");
        drop(tx); // EOS after one chunk
        rx
    }

    async fn uplink_error_channel() -> mpsc::Receiver<Result<Bytes, std::io::Error>> {
        let (tx, rx) = mpsc::channel(4);
        tx.send(Err(std::io::Error::other("producer gone")))
            .await
            .expect("send");
        drop(tx);
        rx
    }

    // ----- pure units -----

    #[test]
    fn host_only_unclosed_bracket_returns_input() {
        // '[' prefix without ']' — the raw literal stays as-is.
        assert_eq!(host_only("[::1"), "[::1");
    }

    #[test]
    fn h3_client_config_defaults() {
        let cfg = H3ClientConfig::default();
        assert_eq!(cfg.timeout_secs, Some(30));
        assert_eq!(cfg.server_name, None);
    }

    #[test]
    fn h3_new_uses_system_trust_store() {
        // Fail-closed on an empty store; the dev machine has one (offline OK).
        assert!(H3Client::new(H3ClientConfig::default()).is_ok());
    }

    #[tokio::test]
    async fn guard_drops_abort_background_tasks() {
        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        let handle = tokio::spawn(async move {
            loop {
                c.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
        tokio::task::yield_now().await; // let the task start
        let guard = H3Guard::new(vec![handle]);
        let before = counter.load(Ordering::Relaxed);
        drop(guard);
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let after = counter.load(Ordering::Relaxed);
        assert_eq!(before, after, "aborted task must not advance");
    }

    #[tokio::test]
    async fn downlink_next_returns_chunks_then_none() {
        let (tx, rx) = mpsc::channel(4);
        let mut dl = H3Downlink { rx };
        tx.send(Ok(Bytes::from_static(b"AB"))).await.expect("send");
        assert_eq!(
            dl.next().await.expect("frame").expect("ok"),
            Bytes::from_static(b"AB")
        );
        drop(tx);
        assert!(dl.next().await.is_none(), "channel close → None");
    }

    #[tokio::test]
    async fn read_until_collects_until_min_bytes() {
        let (tx, rx) = mpsc::channel(8);
        let mut dl = H3Downlink { rx };
        tx.send(Ok(Bytes::from_static(b"AB"))).await.expect("send");
        tx.send(Ok(Bytes::from_static(b"CD"))).await.expect("send");
        drop(tx);
        // min_bytes=3: stops once "CD" pushes the total to 4 ≥ 3.
        assert_eq!(dl.read_until(3, Duration::from_secs(5)).await, b"ABCD");
    }

    #[tokio::test]
    async fn read_until_breaks_on_producer_error() {
        let (tx, rx) = mpsc::channel(8);
        let mut dl = H3Downlink { rx };
        tx.send(Ok(Bytes::from_static(b"AB"))).await.expect("send");
        tx.send(Err(std::io::Error::other("boom")))
            .await
            .expect("send");
        drop(tx);
        // The Err item breaks the loop (the trailing None is never read).
        assert_eq!(dl.read_until(100, Duration::from_secs(5)).await, b"AB");
    }

    #[tokio::test]
    async fn read_until_zero_deadline_returns_immediately() {
        let (_tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        let mut dl = H3Downlink { rx };
        // Zero deadline: the loop guard fails before any recv (no I/O wait).
        assert!(dl.read_until(10, Duration::ZERO).await.is_empty());
    }

    // ----- execute / execute_until_bytes over the QUIC mock -----

    #[tokio::test]
    async fn execute_aggregates_full_body() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(200, vec![b"HE", b"LLO-WORLD"], true));
        let client = h3_client_for(&certified);
        let body = client
            .execute(
                &req("POST", BodyKind::Bytes(vec![1, 2, 3])),
                &target_for(server.addr),
            )
            .await
            .expect("execute");
        assert_eq!(body, b"HELLO-WORLD");
    }

    #[tokio::test]
    async fn execute_empty_body_sends_head_only() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(200, vec![b"OK"], true));
        let client = h3_client_for(&certified);
        let body = client
            .execute(&req("GET", BodyKind::Empty), &target_for(server.addr))
            .await
            .expect("execute");
        assert_eq!(body, b"OK");
    }

    #[tokio::test]
    async fn execute_stream_body_rejected() {
        // The body match precedes any I/O: no server needed.
        let client = h3_client_for(&test_certified());
        let err = client
            .execute(
                &req("POST", BodyKind::Stream),
                &target_for("127.0.0.1:1".parse().unwrap()),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::StreamNotSupported));
    }

    #[tokio::test]
    async fn execute_host_without_port_rejected() {
        let client = h3_client_for(&test_certified());
        let t = RequestTarget {
            scheme: "https".to_string(),
            host: "example.com".to_string(), // not a SocketAddr
        };
        let err = client.execute(&req("GET", BodyKind::Empty), &t).await.err();
        assert_eq!(err, Some(Error::InvalidUrl));
    }

    #[tokio::test]
    async fn execute_non_200_rejected() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(404, vec![], true));
        let client = h3_client_for(&certified);
        let err = client
            .execute(&req("GET", BodyKind::Empty), &target_for(server.addr))
            .await
            .err();
        assert_eq!(err, Some(Error::UnexpectedStatus(404)));
    }

    #[tokio::test]
    async fn execute_until_bytes_stops_early() {
        let certified = test_certified();
        // Two chunks, stream held open (never finishes).
        let server = spawn_h3_server(
            &certified,
            ok_handler(200, vec![b"0123456789", b"LATER"], false),
        );
        let client = h3_client_for(&certified);
        let body = client
            .execute_until_bytes(&req("GET", BodyKind::Empty), &target_for(server.addr), 5)
            .await
            .expect("execute_until_bytes");
        // Stops at min_bytes=5 → first chunk only.
        assert_eq!(body, b"0123456789");
    }

    /// ~1s wall clock: the server accepts but never answers; the exchange
    /// timeout fires.
    #[tokio::test]
    async fn execute_silent_server_times_out() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, silent_handler());
        let client = H3Client::with_tls_config(
            H3ClientConfig {
                timeout_secs: Some(1),
                server_name: None,
            },
            trust_only(&certified.cert),
        )
        .expect("client build");
        let err = client
            .execute(&req("GET", BodyKind::Empty), &target_for(server.addr))
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    /// ~1s wall clock: held stream (no answer, connection alive — see
    /// `hold_no_response_handler`) — the whole exchange runs into the client
    /// timeout, arming the OUTER `timeout` arm of `execute_inner` (the silent
    /// handler resolves into GOAWAY/error instead: llvm-cov D-54 б3).
    #[tokio::test]
    async fn execute_held_server_times_out_exchange() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, hold_no_response_handler());
        let client = H3Client::with_tls_config(
            H3ClientConfig {
                timeout_secs: Some(1),
                server_name: None,
            },
            trust_only(&certified.cert),
        )
        .expect("client build");
        let err = client
            .execute(&req("GET", BodyKind::Empty), &target_for(server.addr))
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    /// ~1s wall clock (timeout-bounded): dead UDP port on loopback.
    #[tokio::test]
    async fn execute_dead_port_times_out() {
        let certified = test_certified();
        let client = H3Client::with_tls_config(
            H3ClientConfig {
                timeout_secs: Some(1),
                server_name: None,
            },
            trust_only(&certified.cert),
        )
        .expect("client build");
        let err = client
            .execute(
                &req("GET", BodyKind::Empty),
                &target_for("127.0.0.1:1".parse().unwrap()),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    #[tokio::test]
    async fn execute_untrusted_server_cert_rejected() {
        // The server presents a DIFFERENT cert than the client trusts.
        let client_cert = test_certified();
        let server_cert = test_certified();
        let server = spawn_h3_server(&server_cert, ok_handler(200, vec![b"X"], true));
        let client = h3_client_for(&client_cert);
        let err = client
            .execute(&req("GET", BodyKind::Empty), &target_for(server.addr))
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    #[tokio::test]
    async fn execute_cipher_suite_stripped_tls_handshake_error() {
        // quinn's QuicClientConfig requires exactly TLS13_AES_128_GCM_SHA256
        // as the initial suite; removing it (keeping the other TLS 1.3 suites
        // so the rustls builder still accepts the provider) makes the QUIC
        // config conversion fail → TlsHandshake before any I/O.
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .cipher_suites
            .retain(|c| c.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let client = H3Client::with_tls_config(H3ClientConfig::default(), tls).expect("build");
        let err = client
            .execute(
                &req("GET", BodyKind::Empty),
                &target_for("127.0.0.1:1".parse().unwrap()),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::TlsHandshake));
    }

    #[tokio::test]
    async fn execute_invalid_sni_rejected() {
        // "bad sni!" is neither a DNS name nor an IP → the connect fails.
        let certified = test_certified();
        let client = H3Client::with_tls_config(
            H3ClientConfig {
                timeout_secs: Some(1),
                server_name: Some("bad sni!".to_string()),
            },
            trust_only(&certified.cert),
        )
        .expect("client build");
        let err = client
            .execute(
                &req("GET", BodyKind::Empty),
                &target_for("127.0.0.1:1".parse().unwrap()),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    /// D-54 б3 observation (report §4): `host_only` keeps the IPv6 brackets
    /// ("[::1]"), which `ServerName::try_from` rejects — h3 dial to an IPv6
    /// target therefore always fails with Transport. Pinned as-is (a product
    /// change needs owner sign-off); the V6 bind arm runs before rejection.
    #[tokio::test]
    async fn execute_ipv6_target_bracketed_sni_rejected() {
        let certified = test_certified();
        let client = H3Client::with_tls_config(
            H3ClientConfig {
                timeout_secs: Some(2),
                server_name: None,
            },
            trust_only(&certified.cert),
        )
        .expect("client build");
        let err = client
            .execute(
                &req("GET", BodyKind::Empty),
                &target_for("[::1]:1".parse().unwrap()),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    // ----- stream-one over the QUIC mock -----

    #[tokio::test]
    async fn stream_one_success_roundtrip() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(200, vec![b"STREAM-ONE"], true));
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let mut session = client
            .execute_stream_one_h3(
                &req("POST", BodyKind::Bytes(vec![7])),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream one");
        assert_eq!(session.status, 200);
        // Downlink: one chunk, then the clean end.
        let chunk = session.downlink.next().await.expect("frame").expect("ok");
        assert_eq!(chunk, Bytes::from_static(b"STREAM-ONE"));
        assert!(
            session.downlink.next().await.is_none(),
            "server finished → None"
        );
        // Dropping the session aborts the background tasks (guard).
        drop(session);
    }

    #[tokio::test]
    async fn stream_one_pump_producer_error_finishes_stream() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(200, vec![b"OK"], true));
        let client = h3_client_for(&certified);
        let rx = uplink_error_channel().await;
        let mut session = client
            .execute_stream_one_h3(
                &req("POST", BodyKind::Bytes(vec![7])),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream one");
        // Pump saw the producer error → broke out; the server still answered
        // (it does not read the request body).
        assert_eq!(session.status, 200);
        let chunk = session.downlink.next().await.expect("frame").expect("ok");
        assert_eq!(chunk, Bytes::from_static(b"OK"));
        drop(session);
    }

    #[tokio::test]
    async fn stream_one_non_2xx_rejected() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(404, vec![], true));
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let err = client
            .execute_stream_one_h3(
                &req("POST", BodyKind::Bytes(vec![7])),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::UnexpectedStatus(404)));
    }

    /// 300ms deadline: the server never answers → await_status timeout.
    #[tokio::test]
    async fn stream_one_status_timeout() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, silent_handler());
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let err = client
            .execute_stream_one_h3(
                &req("POST", BodyKind::Bytes(vec![7])),
                &target_for(server.addr),
                rx,
                Duration::from_millis(300),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    /// ~300ms wall clock: the server HOLDS the request stream without ever
    /// answering (no FIN/GOAWAY/reset — the connection stays alive), so the
    /// response-head deadline fires INSIDE `await_status` (timeout arm), not
    /// an error path. The silent handler cannot arm it: dropping the resolver
    /// completes the request tracking → accept returns None → GOAWAY → the
    /// client takes the Err arm (llvm-cov D-54 б3: the timeout arm stayed
    /// uncovered while every "silent" test resolved into GOAWAY/error).
    #[tokio::test]
    async fn stream_one_status_deadline_holds_connection() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, hold_no_response_handler());
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let err = client
            .execute_stream_one_h3(
                &req("POST", BodyKind::Bytes(vec![7])),
                &target_for(server.addr),
                rx,
                Duration::from_millis(300),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    #[tokio::test]
    async fn stream_one_status_stream_reset() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, reset_no_response_handler());
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let err = client
            .execute_stream_one_h3(
                &req("POST", BodyKind::Bytes(vec![7])),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    #[tokio::test]
    async fn stream_one_invalid_url_rejected() {
        let client = h3_client_for(&test_certified());
        let t = RequestTarget {
            scheme: "https".to_string(),
            host: "example.com".to_string(),
        };
        let rx = uplink_channel(b"UP").await;
        let err = client
            .execute_stream_one_h3(&req("GET", BodyKind::Empty), &t, rx, Duration::from_secs(5))
            .await
            .err();
        assert_eq!(err, Some(Error::InvalidUrl));
    }

    /// 300ms deadline: dead UDP port → dial timeout.
    #[tokio::test]
    async fn stream_one_dead_port_deadline() {
        let client = h3_client_for(&test_certified());
        let rx = uplink_channel(b"UP").await;
        let err = client
            .execute_stream_one_h3(
                &req("GET", BodyKind::Empty),
                &target_for("127.0.0.1:1".parse().unwrap()),
                rx,
                Duration::from_millis(300),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    #[tokio::test]
    async fn stream_one_sni_override_success() {
        // server_name override ("localhost" — a dNSName SAN of the cert)
        // while the dial address stays the loopback IP literal.
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(200, vec![b"SNI-OK"], true));
        let client = H3Client::with_tls_config(
            H3ClientConfig {
                timeout_secs: Some(5),
                server_name: Some("localhost".to_string()),
            },
            trust_only(&certified.cert),
        )
        .expect("client build");
        let rx = uplink_channel(b"UP").await;
        let mut session = client
            .execute_stream_one_h3(
                &req("GET", BodyKind::Empty),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream one with SNI override");
        let chunk = session.downlink.next().await.expect("frame").expect("ok");
        assert_eq!(chunk, Bytes::from_static(b"SNI-OK"));
        drop(session);
    }

    #[tokio::test]
    async fn stream_one_server_vanishes_maps_transport() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, vanish_handler());
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let err = client
            .execute_stream_one_h3(
                &req("GET", BodyKind::Empty),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    // ----- stream-up over the QUIC mock -----

    #[tokio::test]
    async fn stream_up_success_roundtrip() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, stream_up_handler(200, vec![b"UP-DOWN"]));
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let mut session = client
            .execute_stream_up_h3(
                &req("GET", BodyKind::Empty),
                &req("POST", BodyKind::Bytes(vec![9])),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream up");
        // Downlink chunk, then the clean end (GET stream finished).
        let chunk = session.downlink.next().await.expect("frame").expect("ok");
        assert_eq!(chunk, Bytes::from_static(b"UP-DOWN"));
        assert!(session.downlink.next().await.is_none());
        drop(session);
    }

    #[tokio::test]
    async fn stream_up_pump_producer_error() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, stream_up_handler(200, vec![b"X"]));
        let client = h3_client_for(&certified);
        let rx = uplink_error_channel().await;
        let mut session = client
            .execute_stream_up_h3(
                &req("GET", BodyKind::Empty),
                &req("POST", BodyKind::Bytes(vec![9])),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream up");
        // The uplink pump broke on the producer error; the downlink is
        // unaffected (fire-and-forget semantics).
        let chunk = session.downlink.next().await.expect("frame").expect("ok");
        assert_eq!(chunk, Bytes::from_static(b"X"));
        drop(session);
    }

    // ----- forwarder error arms -----

    /// ~5s wall clock (sanctioned D-54 б3 budget test): the server sends one
    /// chunk then stalls; the forwarder's fixed 5s per-frame budget fires and
    /// relays an Err item into the session channel.
    ///
    /// Read via bare `next()` — NOT `read_until`: its own 5s per-recv budget
    /// races the forwarder's budget at (nearly) identical deadlines and the
    /// reader timer wins (µs-earlier forwarder registration is swallowed by
    /// timer-wheel granularity), so `read_until` broke on its OWN budget and
    /// dropped the session — aborting the forwarder before its arm ran
    /// (llvm-cov D-54 б3 measurement: the forwarder timeout arm stayed
    /// uncovered while the old assertion passed via the reader's budget —
    /// "assertion weaker than the comment" precedent). `next()` leaves the
    /// forwarder's budget as the ONLY 5s timer: deterministic Err relay.
    #[tokio::test]
    async fn forwarder_stall_budget_breaks_with_error() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, ok_handler(200, vec![b"CHUNK"], false));
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let mut session = client
            .execute_stream_one_h3(
                &req("GET", BodyKind::Empty),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream one");
        let first = session.downlink.next().await.expect("frame present");
        let first = first.expect("frame ok");
        assert_eq!(first, Bytes::from_static(b"CHUNK"));
        // The forwarder's per-frame budget (5s) must fire and relay the error.
        // Bounded by 7s so a regression fails instead of hanging the suite.
        let second = tokio::time::timeout(Duration::from_secs(7), session.downlink.next())
            .await
            .expect("forwarder budget must fire within the test bound");
        assert!(
            matches!(second, Some(Err(_))),
            "expected the forwarder's relayed error item"
        );
        drop(session);
    }

    #[tokio::test]
    async fn forwarder_stream_reset_relays_error() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, reset_after_chunk_handler());
        let client = h3_client_for(&certified);
        let rx = uplink_channel(b"UP").await;
        let mut session = client
            .execute_stream_one_h3(
                &req("GET", BodyKind::Empty),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream one");
        // DATA frame arrives, then the reset → the forwarder relays an error
        // item and read_until breaks with the partial body.
        let buf = session
            .downlink
            .read_until(100, Duration::from_secs(5))
            .await;
        assert_eq!(buf, b"PARTIAL");
        drop(session);
    }

    #[tokio::test]
    async fn execute_recv_data_error_maps_transport() {
        let certified = test_certified();
        let server = spawn_h3_server(&certified, reset_after_chunk_handler());
        let client = h3_client_for(&certified);
        // The aggregation loop's recv_data error arm fires mid-body.
        let err = client
            .execute(&req("GET", BodyKind::Empty), &target_for(server.addr))
            .await
            .err();
        assert_eq!(err, Some(Error::Transport));
    }

    // ----- uplink pump send_data Err arms (connection close, deterministic) -----

    /// Close delay for [`drop_conn_after_response_handler`]: ≫ loopback
    /// frame delivery, so the outer accept loop flushes every queued answer
    /// before the connection dies.
    const CLOSE_AFTER: Duration = Duration::from_millis(500);

    /// Answers `n_requests` (status + chunks, no finish — the streams stay
    /// open), then closes the QUIC connection explicitly (CONNECTION_CLOSE)
    /// after [`CLOSE_AFTER`]. Each responder task HOLDS its stream while
    /// sleeping: dropping it would notify `RequestEnd`, which makes the
    /// outer `accept` return `None` + GOAWAY before the queued answer is
    /// flushed. While a stream is held, the outer accept loop keeps driving
    /// the connection (same mechanism as `ok_handler`), flushing HEADERS+DATA
    /// to the client. Dropping `quinn::Connection` alone does NOT close it
    /// (the endpoint keeps a reference; `ConnectionRef::drop` skips the close
    /// while ref_count > 1), so the explicit `close` is the deterministic
    /// trigger: every pending client-side stream send fails afterwards —
    /// that arms the uplink pumps' `send_data` Err arms.
    fn drop_conn_after_response_handler(
        status: u16,
        chunks: Vec<&'static [u8]>,
        n_requests: usize,
    ) -> Arc<OnConn> {
        Arc::new(move |conn: quinn::Connection| {
            // Clone in the Fn body (borrows the capture); the async block
            // owns only the clone.
            let chunks = chunks.clone();
            Box::pin(async move {
                let quic = h3_quinn::Connection::new(conn.clone());
                let Ok(mut h3) =
                    h3::server::Connection::<h3_quinn::Connection, Bytes>::new(quic).await
                else {
                    return;
                };
                let mut answered = 0usize;
                while answered < n_requests {
                    let Ok(Some(resolver)) = h3.accept().await else {
                        break;
                    };
                    answered += 1;
                    let chunks = chunks.clone();
                    let conn_for_close = conn.clone();
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut resp = hyper::http::Response::new(());
                        *resp.status_mut() =
                            hyper::http::StatusCode::from_u16(status).expect("valid status");
                        if stream.send_response(resp).await.is_err() {
                            return;
                        }
                        for chunk in chunks {
                            if stream.send_data(Bytes::from_static(chunk)).await.is_err() {
                                break;
                            }
                        }
                        // No finish + stream held: the outer accept loop
                        // drives/flushes the answer; after the delay the
                        // connection closes under every client.
                        tokio::time::sleep(CLOSE_AFTER).await;
                        conn_for_close.close(quinn::VarInt::from(0u32), b"test done");
                        // `stream` drops here (connection already closed).
                    });
                }
                // Keep driving the connection (flush the answers, serve any
                // late requests) until the close lands.
                let _ = tokio::time::timeout(CLOSE_AFTER + Duration::from_millis(500), async {
                    while let Ok(Some(_r)) = h3.accept().await {}
                })
                .await;
                // End of block: h3/quic references drop.
            })
        })
    }

    /// The server answers 200 + b"OK" (stream kept open), flushes, then
    /// closes the connection. The forwarder relays the chunk and then an
    /// error item (dead connection); the uplink pump is parked on the empty
    /// channel. The chunk handed over AFTER the close was processed fails
    /// `send_data` → break (the send_data Err arm). The channel stays open —
    /// the pump can only exit via that arm.
    #[tokio::test]
    async fn stream_one_pump_send_data_error_breaks() {
        let certified = test_certified();
        let server = spawn_h3_server(
            &certified,
            drop_conn_after_response_handler(200, vec![b"OK"], 1),
        );
        let client = h3_client_for(&certified);
        let (tx, rx) = mpsc::channel(4);
        let mut session = client
            .execute_stream_one_h3(
                &req("GET", BodyKind::Empty),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream one");
        assert_eq!(session.status, 200);
        // The answered chunk, then the dead connection surfaces as an error
        // item from the forwarder (proves the close was processed).
        let chunk = tokio::time::timeout(Duration::from_secs(5), session.downlink.next())
            .await
            .expect("chunk within budget")
            .expect("frame present")
            .expect("ok");
        assert_eq!(chunk, Bytes::from_static(b"OK"));
        let err_item = tokio::time::timeout(Duration::from_secs(5), session.downlink.next())
            .await
            .expect("error item within budget")
            .expect("frame present");
        assert!(err_item.is_err(), "dead connection relays an error item");
        // The pump wakes on this chunk; send_data on the dead connection
        // fails → break. The channel stays open (no EOS): the only exit is
        // that arm.
        tx.send(Ok(Bytes::from_static(b"LATE")))
            .await
            .expect("send into the open channel");
        // Give the pump a moment to consume and exit; the session drop then
        // aborts whatever remains (no-op for the finished pump).
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(session);
        drop(tx);
    }

    /// Same construction for the stream-up uplink pump: the GET is answered,
    /// the connection closes, and the chunk handed to the parked uplink pump
    /// afterwards fails `send_data` → break (the send_data Err arm of
    /// `execute_stream_up_h3`). The downlink is unaffected (fire-and-forget
    /// semantics).
    #[tokio::test]
    async fn stream_up_pump_send_data_error_breaks() {
        let certified = test_certified();
        // n_requests=2: GET (downlink, answered) + POST (uplink, answered —
        // the client never reads it; harmless).
        let server = spawn_h3_server(
            &certified,
            drop_conn_after_response_handler(200, vec![b"UP-DOWN"], 2),
        );
        let client = h3_client_for(&certified);
        let (tx, rx) = mpsc::channel(4);
        let mut session = client
            .execute_stream_up_h3(
                &req("GET", BodyKind::Empty),
                &req("POST", BodyKind::Bytes(vec![9])),
                &target_for(server.addr),
                rx,
                Duration::from_secs(5),
            )
            .await
            .expect("stream up");
        let chunk = tokio::time::timeout(Duration::from_secs(5), session.downlink.next())
            .await
            .expect("chunk within budget")
            .expect("frame present")
            .expect("ok");
        assert_eq!(chunk, Bytes::from_static(b"UP-DOWN"));
        let err_item = tokio::time::timeout(Duration::from_secs(5), session.downlink.next())
            .await
            .expect("error item within budget")
            .expect("frame present");
        assert!(err_item.is_err(), "dead connection relays an error item");
        // The uplink pump wakes on this chunk; send_data fails → break.
        tx.send(Ok(Bytes::from_static(b"LATE")))
            .await
            .expect("send into the open channel");
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(session);
        drop(tx);
    }
}
