//! HTTP client execution of prepared XHTTP requests (hyper h1/h2 + rustls).
//!
//! Mirrors Xray `splithttp/dialer.go` `createHTTPClient` and Mihomo
//! `transport/xhttp/client.go` `NewTransport`: build the HTTP request from
//! the prepared wire format, execute over TLS (rustls + aws-lc-rs via
//! `aeris-tls`), parse the response.
//!
//! The request-building logic is a pure function ([`build_http_request`]) so
//! it can be unit-tested without network or TLS.

use std::time::Duration;

use aeris_xhttp::{BodyKind, Error, PreparedRequest, RequestTarget, urlutil};
use http_body_util::BodyExt as _;
use hyper::body::{Bytes, Incoming};
use hyper::header::HeaderValue;
use hyper::{Method, Request, Uri};

use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::stream::{BoxedBody, BytesBody, box_body};

/// Client configuration: ALPN preference, optional SNI override, timeout.
#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    /// ALPN protocols to negotiate (e.g. `["h2", "http/1.1"]`).
    pub alpn: Vec<String>,
    /// Server name for TLS SNI override (None = derive from URI host).
    pub server_name: Option<String>,
    /// Request timeout in seconds (None = no timeout).
    pub timeout_secs: Option<u64>,
    /// Browser fingerprint name (phase B, PARITY §3): selects the per-browser
    /// h2 SETTINGS set on the Chromium h2 paths. `None` keeps the Chromium
    /// set (interim policy).
    pub fingerprint: Option<String>,
    /// Период H2 PING-keep-alive долгоживущих chromium-ног
    /// (паритет-фоллоу-аут 5а — `h-keep-alive-period`; решение
    /// владельца 01.01: узлы 3/4 — строгий паритет): `Some(period)` —
    /// PING каждый период (стрим-он/даунлинк/аплинк-ноги); `None` —
    /// без PING. Семантика периода (дефолт 45s при `0`, выкл при
    /// `<0`) — на ПРОВОДКЕ (aeris-connect); транспортный слой
    /// получает готовый [`Duration`]. Legacy hyper-путь (rustls-нога)
    /// PING-поверхности не имеет — REPORT-граница (док модуля).
    pub h2_keep_alive: Option<Duration>,
    /// AUD-T3B-06: окно приёма h2-стрима (`SETTINGS_INITIAL_WINDOW_SIZE`;
    /// паритет mihomo `HTTP2Config.MaxReceiveBufferPerStream` @
    /// `transport/xhttp/client.go:226` — проводка `max-receive-
    /// buffer-per-stream`). `Some(w)` перекрывает окно отпечатка на
    /// chromium-h2-ногах; `None` — окно отпечатка (дефолт / поле не
    /// задано). Семантика (диапазон 0…2147483647, `0`/отсутствие =
    /// дефолт, download-переопределение) — на ПРОВОДКЕ (aeris-connect);
    /// транспортный слой получает готовый `Option<u32>`.
    pub h2_stream_window: Option<u32>,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            server_name: None,
            timeout_secs: Some(30),
            fingerprint: None,
            h2_keep_alive: None,
            h2_stream_window: None,
        }
    }
}

/// HTTP client that executes prepared XHTTP requests over TLS.
///
/// Owns the hyper client lifecycle (connection pooling is handled by
/// hyper-util's built-in pool). For XHTTP-specific reuse semantics
/// (cMaxReuseTimes, hMaxRequestTimes, hMaxReusableSecs), wrap in
/// [`crate::xmux::XmuxManager`].
pub struct HttpClient {
    // Uniform body type: every request body (packet-up bytes, stream body) is
    // boxed into [`BoxedBody`] so one client serves all XHTTP modes.
    client: Client<HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>, BoxedBody>,
    config: HttpClientConfig,
    /// TLS config retained for the Chromium h2 fingerprint path (D-35
    /// slice 2), which performs its own TCP+TLS handshake per request.
    tls: rustls::ClientConfig,
    /// Registry card resolved once at construction (phase B/C): randomized
    /// names pick a single card per client; `None` keeps Chromium defaults.
    profile: Option<&'static aeris_tls::fingerprints::BrowserProfile>,
}

impl HttpClient {
    /// Create a new HTTP client with the given configuration.
    ///
    /// TLS is built via [`aeris_tls::system_client_config`] (rustls +
    /// aws-lc-rs, Windows system trust store, fail-closed). ALPN is
    /// negotiated by the hyper-rustls builder based on the enabled HTTP
    /// versions (HTTP/1.1 + HTTP/2).
    pub fn new(config: HttpClientConfig) -> Result<Self, Error> {
        // Phase B/C: one connection-level resolution feeds both the rustls
        // ClientHello (cipher + extension order, optional per-connection
        // shuffle for randomized names) and the h2 SETTINGS set below.
        let (profile, shuffle) = aeris_tls::fingerprints::resolve_for_connection(
            config.fingerprint.as_deref().unwrap_or(""),
        );
        let tls_config = aeris_tls::system_client_config_with_profile_and_shuffle(profile, shuffle)
            .map_err(|_| Error::TlsHandshake)?;
        Self::build(config, tls_config, profile)
    }

    /// Resolve the registry card for the h2 paths (phase B/C): set once at
    /// construction, mirroring per-connection semantics of the reference
    /// dial-per-post topology.
    fn resolved_profile(&self) -> Option<&'static aeris_tls::fingerprints::BrowserProfile> {
        self.profile
    }

    /// Create a new HTTP client with a custom TLS config (for testing with
    /// self-signed certificates). Profile resolution is skipped (tests use
    /// fixed shapes); the Chromium defaults apply to the h2 paths.
    pub fn with_tls_config(
        config: HttpClientConfig,
        tls_config: rustls::ClientConfig,
    ) -> Result<Self, Error> {
        Self::build(config, tls_config, None)
    }

    fn build(
        config: HttpClientConfig,
        tls_config: rustls::ClientConfig,
        profile: Option<&'static aeris_tls::fingerprints::BrowserProfile>,
    ) -> Result<Self, Error> {
        // NOTE: Do NOT set alpn_protocols on the config used by hyper-rustls —
        // its builder panics if ALPN is pre-defined (it sets ALPN based on
        // enable_http1()/enable_http2() calls below). The Chromium h2 path
        // clones the config and drives its own TLS handshake, so it MUST set
        // ALPN itself: without the ALPN extension Go servers fall back to
        // HTTP/1.1 and parse our h2 preface as a garbage request line.
        let mut chromium_tls = tls_config.clone();
        let alpn: Vec<Vec<u8>> = config.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        if !alpn.is_empty() {
            chromium_tls.alpn_protocols = alpn;
        }

        let mut builder = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_only();

        // SNI override: use non-deprecated resolver API.
        if let Some(ref sn) = config.server_name {
            let server_name = rustls::pki_types::ServerName::try_from(sn.clone())
                .map_err(|_| Error::TlsHandshake)?;
            builder = builder
                .with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(server_name));
        }

        let https = builder.enable_http1().enable_http2().build();
        let client = Client::builder(TokioExecutor::new()).build(https);

        Ok(Self {
            client,
            config,
            tls: chromium_tls,
            profile,
        })
    }

    /// Execute a prepared XHTTP request and return the response body bytes.
    ///
    /// For streaming responses (stream-up/stream-one), use
    /// [`execute_stream_one`] / [`execute_stream_up`] instead.
    pub async fn execute(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
    ) -> Result<Vec<u8>, Error> {
        let req = build_http_request(prepared, target)?.map(box_body);
        let resp = self.send(req).await?;
        self.expect_success(&resp)?;

        // Aggregate response body via frame loop (hyper 1.x has no to_bytes).
        let mut body = resp.into_body();
        let mut buf = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| Error::Transport)?;
            // data_ref() returns None for trailers frames — no is_data() check needed.
            if let Some(d) = frame.data_ref() {
                buf.extend_from_slice(d);
            }
        }

        Ok(buf)
    }

    /// Execute a packet-up downlink GET and read frames until at least
    /// `min_bytes` accumulate or `deadline` passes.
    ///
    /// The packet-up downlink is a streaming response (`text/event-stream`)
    /// that does not terminate on its own, so full-body aggregation (as in
    /// [`Self::execute`]) would hang until the session ends. This reads
    /// incrementally instead, mirroring the reference client's bounded read.
    /// Returns the accumulated bytes (VLESS response header + trailing data).
    pub async fn execute_packet_downlink(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        min_bytes: usize,
        deadline: Duration,
    ) -> Result<Vec<u8>, Error> {
        let req = build_http_request(prepared, target)?.map(box_body);
        let resp = self.send(req).await?;
        self.expect_success(&resp)?;

        let mut body = resp.into_body();
        let mut buf = Vec::new();
        let limit = tokio::time::Instant::now() + deadline;
        while buf.len() < min_bytes && tokio::time::Instant::now() < limit {
            match tokio::time::timeout(Duration::from_secs(5), body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Some(d) = frame.data_ref() {
                        buf.extend_from_slice(d);
                    }
                }
                Ok(Some(Err(_))) => break,
                Ok(None) => break,
                Err(_) => break,
            }
        }
        Ok(buf)
    }

    /// Execute a prepared request over the Chromium-fingerprinted HTTP/2 path
    /// (D-35 slice 2): fresh TCP + TLS + h2 handshake per request with the
    /// Chromium SETTINGS set (`h2_chromium`), mirroring the reference
    /// `Dial`-per-post topology. Fail-closed: no fallback to the generic
    /// hyper-util stack if h2 negotiation or frames fail.
    pub async fn execute_chromium_h2(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        min_bytes: usize,
        deadline: Duration,
    ) -> Result<Vec<u8>, Error> {
        use crate::h2_chromium::{h2_exchange_with_profile, prepared_body};

        let profile = self.resolved_profile();
        let request = build_h2_request(prepared, target)?;
        let body = prepared_body(prepared)?;
        let tls_stream = self.connect_tls(target).await?;
        let (status, buf) = h2_exchange_with_profile(
            tls_stream,
            request,
            body,
            min_bytes,
            deadline,
            profile,
            // AUD-T3B-06: окно приёма стрима (max-receive-buffer).
            self.config.h2_stream_window,
        )
        .await?;
        debug_assert_eq!(status, 200); // exchange rejects non-success already
        Ok(buf)
    }

    /// Fresh TCP + TLS (+ ALPN from config) to the target host, trying all
    /// resolved addresses fail-closed. Shared by the Chromium h2 paths.
    async fn connect_tls(
        &self,
        target: &RequestTarget,
    ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, Error> {
        connect_tls(&self.tls, self.config.server_name.as_deref(), target).await
    }

    /// Stream-one over the Chromium h2 path (D-35 slice 2c): single
    /// full-duplex request, uplink pumped from a channel, downlink returned
    /// for incremental reads after the 200 check.
    pub async fn execute_stream_one_chromium(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
        deadline: Duration,
    ) -> Result<
        (
            u16,
            crate::h2_chromium::H2Downlink,
            Option<tokio::task::JoinHandle<()>>,
        ),
        Error,
    > {
        let profile = self.resolved_profile();
        let request = build_h2_request(prepared, target)?;
        let tls_stream = self.connect_tls(target).await?;
        crate::h2_chromium::h2_open_with_profile(
            tls_stream,
            request,
            Some(body_rx),
            deadline,
            profile,
            // PING-луп долгоживущей стрим-он-ноги (5а — h-keep-alive-period).
            self.config.h2_keep_alive,
            // AUD-T3B-06: окно приёма стрима (max-receive-buffer).
            self.config.h2_stream_window,
        )
        .await
    }

    /// Stream-up over the Chromium h2 path (D-35 slice 2c): downlink GET
    /// first (status-checked), then the uplink POST fire-and-forget on a
    /// fresh connection — Xray does not flush the uplink response promptly,
    /// so awaiting its headers would hang; failures surface on the downlink.
    /// The returned guard aborts the uplink task when the session drops.
    pub async fn execute_stream_up_chromium(
        &self,
        downlink_prepared: &PreparedRequest,
        uplink_prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
        deadline: Duration,
    ) -> Result<crate::stream::StreamUpSessionH2, Error> {
        // 1. Downlink GET (no body), status-checked via h2_open_with_profile.
        let profile = self.resolved_profile();
        let get_req = build_h2_request(downlink_prepared, target)?;
        let get_stream = self.connect_tls(target).await?;
        let (_, downlink, _no_uplink) = crate::h2_chromium::h2_open_with_profile(
            get_stream,
            get_req,
            None,
            deadline,
            profile,
            // PING-луп долгоживущего GET-даунлинка (5а).
            self.config.h2_keep_alive,
            // AUD-T3B-06: окно приёма стрима (max-receive-buffer).
            self.config.h2_stream_window,
        )
        .await?;

        // 2. Uplink POST fire-and-forget on a fresh connection.
        let guard = self.spawn_uplink_fire_and_forget(uplink_prepared, target, body_rx)?;
        Ok(crate::stream::StreamUpSessionH2::new(downlink, guard))
    }

    /// Uplink POST fire-and-forget на НОВОМ соединении (stream-up).
    ///
    /// Вынесено из [`Self::execute_stream_up_chromium`] для download-
    /// топологии (паритет mihomo `DialStreamUp` @
    /// `transport/xhttp/client.go:553-565`): аплинк может идти на
    /// ДРУГОЙ таргет, чем GET-downlink (download-адрес ноды), —
    /// uplink-нога спавнится отдельным методом на своём клиенте.
    /// Ошибки соединения здесь НЕ всплывают — они всплывают на
    /// downlink (эталонная дисциплина: Xray не флашит uplink-ответ
    /// promptly). Дроп возвращаемого guard отменяет задачу (паритет
    /// `Conn.Close`).
    pub fn spawn_uplink_fire_and_forget(
        &self,
        uplink_prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    ) -> Result<crate::stream::UplinkGuard, Error> {
        let profile = self.resolved_profile();
        let up_req = build_h2_request(uplink_prepared, target)?;
        let tls = self.tls.clone();
        let sni = self.config.server_name.clone();
        let target_owned = target.clone();
        // PING-луп долгоживущего UPlink-соединения (5а —
        // h-keep-alive-period): период захвачен в задачу.
        let keepalive = self.config.h2_keep_alive;
        // AUD-T3B-06: окно приёма стрима (max-receive-buffer) — захват
        // в задачу аплинк-ноги.
        let stream_window = self.config.h2_stream_window;
        let handle = tokio::spawn(async move {
            if let Ok(stream) = connect_tls(&tls, sni.as_deref(), &target_owned).await {
                let _ = crate::h2_chromium::h2_uplink_fire_and_forget_with_profile(
                    stream,
                    up_req,
                    body_rx,
                    profile,
                    keepalive,
                    stream_window,
                )
                .await;
            }
        });
        Ok(crate::stream::UplinkGuard::new(handle))
    }

    /// Open a persistent downlink-only stream (XHTTP-2, packet-up GET
    /// topology): status-checked h2 open WITHOUT an uplink body — the
    /// returned [`H2Downlink`] streams the session downlink for the
    /// tunnel's lifetime (mihomo `DialPacketUp` @ `transport/xhttp/
    /// client.go:649`: the GET-downlink goroutine runs parallel to the
    /// POST loop on the shared session id).
    pub async fn execute_downlink_open(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        deadline: Duration,
    ) -> Result<(u16, crate::h2_chromium::H2Downlink), Error> {
        let profile = self.resolved_profile();
        let request = build_h2_request(prepared, target)?;
        let tls_stream = self.connect_tls(target).await?;
        let (status, downlink, _no_uplink) = crate::h2_chromium::h2_open_with_profile(
            tls_stream,
            request,
            None,
            deadline,
            profile,
            // PING-луп долгоживущего GET-даунлинка (5а).
            self.config.h2_keep_alive,
            // AUD-T3B-06: окно приёма стрима (max-receive-buffer).
            self.config.h2_stream_window,
        )
        .await?;
        Ok((status, downlink))
    }

    /// Send a request with the configured timeout, mapping failures to
    /// [`Error::Transport`].
    async fn send(&self, req: Request<BoxedBody>) -> Result<hyper::Response<Incoming>, Error> {
        if let Some(secs) = self.config.timeout_secs {
            tokio::time::timeout(Duration::from_secs(secs), self.client.request(req))
                .await
                .map_err(|_| Error::Transport)?
                .map_err(|_| Error::Transport)
        } else {
            self.client.request(req).await.map_err(|_| Error::Transport)
        }
    }

    /// Reject non-success responses with [`Error::UnexpectedStatus`].
    fn expect_success(&self, resp: &hyper::Response<Incoming>) -> Result<(), Error> {
        let status = resp.status();
        if !status.is_success() {
            return Err(Error::UnexpectedStatus(status.as_u16()));
        }
        Ok(())
    }
}

/// Build an HTTP request from a prepared XHTTP request and target.
///
/// Pure function: no I/O, no TLS. Testable in isolation.
///
/// URL assembly: `{scheme}://{host}{path_escaped}?{query_encoded}`.
/// Headers are added as-is; cookies are joined into a single `Cookie` header.
/// Body is mapped from [`BodyKind`].
pub fn build_http_request(
    prepared: &PreparedRequest,
    target: &RequestTarget,
) -> Result<Request<BytesBody>, Error> {
    let body = match &prepared.body {
        BodyKind::Empty => BytesBody::empty(),
        BodyKind::Bytes(b) => BytesBody::new(Bytes::from(b.clone())),
        BodyKind::Stream => return Err(Error::StreamNotSupported),
    };
    request_head(prepared, target)?
        .body(body)
        .map_err(|_| Error::RequestBuild)
}

/// Build a bodyless [`http::Request`] for the direct h2 path (D-35 slice 2):
/// same head assembly as [`build_http_request`] (URL, method, headers,
/// cookies), body is supplied separately via
/// [`crate::h2_chromium::prepared_body`].
pub fn build_h2_request(
    prepared: &PreparedRequest,
    target: &RequestTarget,
) -> Result<hyper::http::Request<()>, Error> {
    let mut request = build_headless_request(prepared, target)?;
    // D-35: Chromium HEADERS stream priority (clean-room capture of a real
    // Edge request: dep=0 root, exclusive, weight=255). Emitted by the h2
    // fork patch via request extensions (D-33 surface: HEADERS frame bytes).
    request
        .extensions_mut()
        .insert(h2::StreamDependency::root_exclusive(255));
    Ok(request)
}

/// Build a bodyless [`http::Request`] for transports that carry the body
/// out-of-band (h3 stream modes reuse the identical head assembly: URL,
/// method, headers, cookies — [`request_head`]).
pub fn build_headless_request(
    prepared: &PreparedRequest,
    target: &RequestTarget,
) -> Result<hyper::http::Request<()>, Error> {
    request_head(prepared, target)?
        .body(())
        .map_err(|_| Error::RequestBuild)
}

/// Assemble URL + method + headers + cookies into a request builder (no body).
/// Shared by the buffered and streaming build paths so both produce identical
/// wire metadata.
fn request_head(
    prepared: &PreparedRequest,
    target: &RequestTarget,
) -> Result<hyper::http::request::Builder, Error> {
    let path = urlutil::path_escape(&prepared.path);
    let query = urlutil::encode_query(&prepared.query);
    let url_str = format!(
        "{}://{}{}{}",
        target.scheme,
        target.host,
        path,
        if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        }
    );

    let uri: Uri = url_str.parse().map_err(|_| Error::InvalidUrl)?;
    let method: Method = prepared.method.parse().map_err(|_| Error::InvalidMethod)?;

    let mut builder = Request::builder().method(method).uri(uri);

    // Headers (hyper canonicalizes header names).
    for (name, value) in &prepared.headers {
        let hv = HeaderValue::from_str(value).map_err(|_| Error::RequestBuild)?;
        builder = builder.header(name.as_str(), hv);
    }

    // Cookies: join into a single Cookie header (RFC 6265 §4.2).
    if !prepared.cookies.is_empty() {
        let cookie_str = prepared
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let hv = HeaderValue::from_str(&cookie_str).map_err(|_| Error::RequestBuild)?;
        builder = builder.header("Cookie", hv);
    }

    Ok(builder)
}

/// Fresh TCP + TLS to the target host over the given rustls config, trying
/// all resolved addresses fail-closed. Free function so spawned uplink tasks
/// (which cannot borrow the client) reuse the exact same logic.
pub async fn connect_tls(
    tls: &rustls::ClientConfig,
    server_name_override: Option<&str>,
    target: &RequestTarget,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, Error> {
    // Authority parsing: "host:port" (port after the last colon, so IPv6
    // literals split correctly), bare host → 443.
    let (host, port): (String, u16) = match target.host.rsplit_once(':') {
        Some((h, p)) => {
            let port = p.parse().map_err(|_| Error::InvalidUrl)?;
            (h.trim_matches(['[', ']']).to_owned(), port)
        }
        None => (target.host.trim_matches(['[', ']']).to_owned(), 443),
    };

    // SNI: explicit override, else the host.
    let sni = server_name_override.unwrap_or(&host);
    let server_name =
        rustls::pki_types::ServerName::try_from(sni.to_owned()).map_err(|_| Error::TlsHandshake)?;

    // TCP connect over all resolved addresses (fail-closed after all).
    let mut last_err: Option<Error> = None;
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| Error::Transport)?
        .collect();
    if addrs.is_empty() {
        return Err(Error::Transport);
    }
    let mut tls_stream = None;
    for addr in addrs {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(tcp) => {
                match tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls.clone()))
                    .connect(server_name.clone(), tcp)
                    .await
                {
                    Ok(stream) => {
                        tls_stream = Some(stream);
                        break;
                    }
                    Err(_) => last_err = Some(Error::TlsHandshake),
                }
            }
            Err(_) => last_err = Some(Error::Transport),
        }
    }
    tls_stream.ok_or(last_err.unwrap_or(Error::Transport))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_xhttp::BodyKind;

    fn target() -> RequestTarget {
        RequestTarget {
            scheme: "https".to_string(),
            host: "example.com".to_string(),
        }
    }

    fn prepared(method: &str, path: &str) -> PreparedRequest {
        PreparedRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: vec![],
            headers: vec![],
            cookies: vec![],
            body: BodyKind::Empty,
        }
    }

    #[test]
    fn builds_correct_url_and_method() {
        let req = build_http_request(&prepared("POST", "/xhttp"), &target()).unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri().to_string(), "https://example.com/xhttp");
    }

    #[test]
    fn builds_url_with_query() {
        let mut p = prepared("GET", "/xhttp");
        p.query = vec![("ed".to_string(), "2580".to_string())];
        let req = build_http_request(&p, &target()).unwrap();
        assert_eq!(req.uri().to_string(), "https://example.com/xhttp?ed=2580");
    }

    #[test]
    fn adds_headers_and_cookies() {
        let mut p = prepared("POST", "/xhttp");
        p.headers = vec![(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        )];
        p.cookies = vec![("session".to_string(), "abc123".to_string())];
        let req = build_http_request(&p, &target()).unwrap();
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "application/octet-stream"
        );
        assert_eq!(req.headers().get("cookie").unwrap(), "session=abc123");
    }

    #[test]
    fn body_bytes_are_set() {
        let mut p = prepared("POST", "/xhttp");
        p.body = BodyKind::Bytes(vec![1, 2, 3]);
        let req = build_http_request(&p, &target()).unwrap();
        // Full<Bytes> wraps the body; verify via size_hint.
        use hyper::body::Body as _;
        assert_eq!(req.body().size_hint().exact(), Some(3));
    }

    #[test]
    fn stream_body_rejected() {
        let mut p = prepared("POST", "/xhttp");
        p.body = BodyKind::Stream;
        let err = build_http_request(&p, &target()).unwrap_err();
        assert_eq!(err, Error::StreamNotSupported);
    }

    #[test]
    fn invalid_method_rejected() {
        let p = prepared("INVALID METHOD!", "/xhttp");
        let err = build_http_request(&p, &target()).unwrap_err();
        assert_eq!(err, Error::InvalidMethod);
    }
}
