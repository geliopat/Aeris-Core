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
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            server_name: None,
            timeout_secs: Some(30),
            fingerprint: None,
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
            // J (D-54 б3): Err-ама — только при пустом/нечитаемом системном
            // траст-сторе (aeris-tls: `loaded.certs.is_empty()` / `added == 0`);
            // ОС-стор вне зоны детерминированного контроля тестов. Дефенсивный
            // fail-closed.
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
        let (status, buf) =
            h2_exchange_with_profile(tls_stream, request, body, min_bytes, deadline, profile)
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
        let (_, downlink, _no_uplink) =
            crate::h2_chromium::h2_open_with_profile(get_stream, get_req, None, deadline, profile)
                .await?;

        // 2. Uplink POST fire-and-forget on a fresh connection.
        let up_req = build_h2_request(uplink_prepared, target)?;
        let tls = self.tls.clone();
        let sni = self.config.server_name.clone();
        let target_owned = target.clone();
        let handle = tokio::spawn(async move {
            if let Ok(stream) = connect_tls(&tls, sni.as_deref(), &target_owned).await {
                let _ = crate::h2_chromium::h2_uplink_fire_and_forget_with_profile(
                    stream, up_req, body_rx, profile,
                )
                .await;
            }
        });
        Ok(crate::stream::StreamUpSessionH2::new(
            downlink,
            crate::stream::UplinkGuard::new(handle),
        ))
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
    // J (D-54 б3): lookup_host либо ошибается (ама выше), либо возвращает ≥1
    // адрес (имя/литерал); Ok-пустой набор недостижим — дефенсивный
    // fail-closed. Детерминированного триггера без DNS-мока нет.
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

    // ===== D-54 б3 deep coverage =====
    //
    // Harness: rcgen self-signed cert (localhost + 127.0.0.1 IP SAN) with a
    // `trust_only` client config (same pattern as tests/xhttp_stream_server.rs)
    // and local loopback mock servers — no real network, deterministic.

    use std::sync::Arc;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    fn self_signed() -> rcgen::CertifiedKey<rcgen::KeyPair> {
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("rcgen test cert")
    }

    /// rustls client config trusting exactly the test certificate.
    fn trust_only(cert: &rcgen::Certificate) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).expect("add test root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    fn server_config(
        certified: &rcgen::CertifiedKey<rcgen::KeyPair>,
        alpn: &[Vec<u8>],
    ) -> rustls::ServerConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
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
        cfg.alpn_protocols = alpn.to_vec();
        cfg
    }

    fn h1_alpn() -> Vec<Vec<u8>> {
        vec![b"http/1.1".to_vec()]
    }

    fn h2_alpn() -> Vec<Vec<u8>> {
        vec![b"h2".to_vec()]
    }

    fn loopback_target(port: u16) -> RequestTarget {
        RequestTarget {
            scheme: "https".to_string(),
            host: format!("127.0.0.1:{port}"),
        }
    }

    async fn accept_tls(
        listener: &TcpListener,
        acceptor: &TlsAcceptor,
    ) -> tokio_rustls::server::TlsStream<TcpStream> {
        let (stream, _) = listener.accept().await.expect("accept");
        acceptor
            .accept(stream)
            .await
            .expect("tls accept (ALPN/config match)")
    }

    // ----- pure construction -----

    #[test]
    fn default_config_values() {
        let cfg = HttpClientConfig::default();
        assert_eq!(cfg.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
        assert_eq!(cfg.server_name, None);
        assert_eq!(cfg.timeout_secs, Some(30));
        assert_eq!(cfg.fingerprint, None);
    }

    #[test]
    fn new_uses_system_trust_store() {
        // Fail-closed on an empty store; the dev machine has one (offline OK).
        assert!(HttpClient::new(HttpClientConfig::default()).is_ok());
    }

    #[test]
    fn new_with_fingerprint_resolves_card() {
        let cfg = HttpClientConfig {
            fingerprint: Some("firefox".to_string()),
            ..Default::default()
        };
        assert!(HttpClient::new(cfg).is_ok());
    }

    #[test]
    fn with_tls_config_builds_client() {
        let certified = self_signed();
        assert!(
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .is_ok()
        );
    }

    #[test]
    fn server_name_override_accepted() {
        let certified = self_signed();
        let cfg = HttpClientConfig {
            server_name: Some("localhost".to_string()),
            ..Default::default()
        };
        assert!(HttpClient::with_tls_config(cfg, trust_only(&certified.cert)).is_ok());
    }

    #[test]
    fn invalid_server_name_rejected() {
        let certified = self_signed();
        let cfg = HttpClientConfig {
            server_name: Some(String::new()), // not a valid ServerName
            ..Default::default()
        };
        // `.err()` (not `unwrap_err`): HttpClient is not Debug.
        let err = HttpClient::with_tls_config(cfg, trust_only(&certified.cert)).err();
        assert_eq!(err, Some(Error::TlsHandshake));
    }

    #[test]
    fn empty_alpn_keeps_hyper_rustls_defaults() {
        let certified = self_signed();
        let cfg = HttpClientConfig {
            alpn: vec![],
            ..Default::default()
        };
        assert!(HttpClient::with_tls_config(cfg, trust_only(&certified.cert)).is_ok());
    }

    // ----- head assembly (h2 / headless builders) -----

    #[test]
    fn build_h2_request_attaches_chromium_priority() {
        let req = build_h2_request(&prepared("GET", "/xhttp"), &target()).unwrap();
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri().to_string(), "https://example.com/xhttp");
        // D-35: the captured Edge preset (root, exclusive, weight 255) rides
        // in the request extensions for the h2 fork's HEADERS encoder.
        let dep = req
            .extensions()
            .get::<h2::StreamDependency>()
            .expect("priority extension");
        assert_eq!(dep.weight(), 255);
        assert!(dep.is_exclusive());
    }

    #[test]
    fn build_headless_request_assembles_head_without_priority() {
        let mut p = prepared("POST", "/xhttp");
        p.headers = vec![("X-Test".to_string(), "1".to_string())];
        let req = build_headless_request(&p, &target()).unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri().to_string(), "https://example.com/xhttp");
        assert_eq!(req.headers().get("x-test").unwrap(), "1");
        assert!(
            req.extensions().get::<h2::StreamDependency>().is_none(),
            "headless carries no priority extension"
        );
    }

    // ----- connect_tls (free function) -----

    #[tokio::test]
    async fn connect_tls_invalid_port_rejected() {
        let tls = trust_only(&self_signed().cert);
        let t = RequestTarget {
            scheme: "https".to_string(),
            host: "127.0.0.1:notaport".to_string(),
        };
        let err = crate::client::connect_tls(&tls, None, &t)
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidUrl);
    }

    #[tokio::test]
    async fn connect_tls_bare_host_defaults_to_443() {
        let tls = trust_only(&self_signed().cert);
        let t = RequestTarget {
            scheme: "https".to_string(),
            host: "127.0.0.1".to_string(),
        };
        // Loopback port 443: nothing listens (and even if it did, the
        // handshake would fail — no trusted cert there); fail-closed either
        // way. Covers the bare-host → 443 defaulting branch.
        assert!(crate::client::connect_tls(&tls, None, &t).await.is_err());
    }

    #[tokio::test]
    async fn connect_tls_unresolvable_host_fails_closed() {
        let tls = trust_only(&self_signed().cert);
        // RFC 6761 .invalid — guaranteed NXDOMAIN, deterministic offline.
        let t = RequestTarget {
            scheme: "https".to_string(),
            host: "aeris-d54b3.invalid".to_string(),
        };
        let err = crate::client::connect_tls(&tls, None, &t)
            .await
            .unwrap_err();
        assert_eq!(err, Error::Transport);
    }

    #[tokio::test]
    async fn connect_tls_invalid_server_name_rejected() {
        let tls = trust_only(&self_signed().cert);
        let t = loopback_target(1);
        let err = crate::client::connect_tls(&tls, Some("invalid server name!"), &t)
            .await
            .unwrap_err();
        assert_eq!(err, Error::TlsHandshake);
    }

    #[tokio::test]
    async fn connect_tls_connection_refused_maps_transport() {
        let tls = trust_only(&self_signed().cert);
        let t = loopback_target(1); // closed loopback port → refuse
        let err = crate::client::connect_tls(&tls, None, &t)
            .await
            .unwrap_err();
        assert_eq!(err, Error::Transport);
    }

    // ----- send / execute / expect_success over a local TLS+h1 server -----

    #[tokio::test]
    async fn execute_success_returns_body() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await; // request head
            tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\nHELLO-WORLD")
                .await
                .unwrap();
        });
        let body = client
            .execute(&prepared("GET", "/xhttp/SESS"), &loopback_target(port))
            .await
            .unwrap();
        assert_eq!(String::from_utf8(body).unwrap(), "HELLO-WORLD");
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_non_2xx_rejected() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let err = client
            .execute(&prepared("GET", "/xhttp/SESS"), &loopback_target(port))
            .await
            .unwrap_err();
        assert_eq!(err, Error::UnexpectedStatus(404));
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_send_timeout_maps_transport() {
        let certified = self_signed();
        let client = HttpClient::with_tls_config(
            HttpClientConfig {
                timeout_secs: Some(1),
                ..Default::default()
            },
            trust_only(&certified.cert),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            // Never respond within the 1s client timeout.
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let err = client
            .execute(&prepared("GET", "/xhttp/SESS"), &loopback_target(port))
            .await
            .unwrap_err();
        assert_eq!(err, Error::Transport);
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_without_timeout_uses_untimed_branch() {
        let certified = self_signed();
        let client = HttpClient::with_tls_config(
            HttpClientConfig {
                timeout_secs: None,
                ..Default::default()
            },
            trust_only(&certified.cert),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK")
                .await
                .unwrap();
        });
        let body = client
            .execute(&prepared("GET", "/xhttp/SESS"), &loopback_target(port))
            .await
            .unwrap();
        assert_eq!(body, b"OK");
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_truncated_body_maps_transport() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            // content-length promises 100 bytes; deliver 7 and close → the
            // aggregation loop's frame error arm fires.
            tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nPARTIAL")
                .await
                .unwrap();
            tls.shutdown().await.ok();
        });
        let err = client
            .execute(&prepared("GET", "/xhttp/SESS"), &loopback_target(port))
            .await
            .unwrap_err();
        assert_eq!(err, Error::Transport);
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_connection_refused_maps_transport() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        // Closed loopback port: the hyper connector fails → request error arm.
        let err = client
            .execute(&prepared("GET", "/xhttp/SESS"), &loopback_target(1))
            .await
            .unwrap_err();
        assert_eq!(err, Error::Transport);
    }

    /// h1 chunked response WITH trailers: the aggregation loop must skip the
    /// trailers frame (`Frame::data_ref()` == None — hyper delivers chunked
    /// trailers through `Chan::take_trailers`) and aggregate only the DATA
    /// bytes. Covers the implicit-else of `if let Some(d)` (llvm-cov D-54 б3:
    /// every existing response was data-only).
    #[tokio::test]
    async fn execute_trailers_frame_skipped_not_appended() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            // Chunked body "HELLO" + trailer headers after the last chunk.
            tls.write_all(
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
                  5\r\nHELLO\r\n0\r\nx-trail: yes\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let body = client
            .execute(&prepared("GET", "/xhttp/SESS"), &loopback_target(port))
            .await
            .unwrap();
        assert_eq!(body, b"HELLO", "trailers must not be appended to the body");
        let _ = server.await;
    }

    // ----- execute_packet_downlink frame-loop arms -----

    #[tokio::test]
    async fn packet_downlink_collects_until_min_bytes() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        // Detached: the streaming server holds the connection for 10s; the
        // client stops at min_bytes and the runtime cancels the task at end.
        let _server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for chunk in [b"HELLO".as_slice(), b"WORLD"] {
                tls.write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                tls.write_all(chunk).await.unwrap();
                tls.write_all(b"\r\n").await.unwrap();
            }
            // Streaming response: keep the connection open (never self-ends).
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let buf = client
            .execute_packet_downlink(
                &prepared("GET", "/xhttp/SESS"),
                &loopback_target(port),
                5, // "HELLO" → stop at min_bytes
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(buf, b"HELLO");
    }

    #[tokio::test]
    async fn packet_downlink_eof_breaks_with_partial() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            // No content-length/transfer-encoding → body ends at EOF.
            tls.write_all(b"HTTP/1.1 200 OK\r\n\r\nPARTIAL")
                .await
                .unwrap();
            tls.shutdown().await.ok();
        });
        let buf = client
            .execute_packet_downlink(
                &prepared("GET", "/xhttp/SESS"),
                &loopback_target(port),
                100, // never reached → EOF break
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(buf, b"PARTIAL");
        let _ = server.await;
    }

    #[tokio::test]
    async fn packet_downlink_frame_error_breaks_with_partial() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            // Truncated body → frame error break arm.
            tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nPARTIAL")
                .await
                .unwrap();
            tls.shutdown().await.ok();
        });
        let buf = client
            .execute_packet_downlink(
                &prepared("GET", "/xhttp/SESS"),
                &loopback_target(port),
                100,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(buf, b"PARTIAL");
        let _ = server.await;
    }

    /// ~5s wall clock (sanctioned D-54 б3 budget test): the server sends the
    /// head but no body data; the fixed 5s per-frame budget fires and the
    /// accumulated (empty) body is returned with Ok.
    #[tokio::test]
    async fn packet_downlink_stall_breaks_on_frame_budget() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        // Detached: holds the head-only stream for 10s; the client's 5s
        // per-frame budget fires first and the runtime cancels the task.
        let _server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            // No chunks ever: the client's per-frame budget must fire.
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let buf = client
            .execute_packet_downlink(
                &prepared("GET", "/xhttp/SESS"),
                &loopback_target(port),
                10,
                Duration::from_secs(8), // outer deadline > per-frame budget
            )
            .await
            .unwrap();
        assert!(buf.is_empty());
    }

    /// Same trailers response as `execute_trailers_frame_skipped_not_appended`,
    /// but `min_bytes` > DATA length: the packet-downlink loop must continue
    /// past DATA, skip the trailers frame (`data_ref()` == None — implicit-else
    /// region, llvm-cov D-54 б3), then break at stream end.
    #[tokio::test]
    async fn packet_downlink_trailers_frame_skipped() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h1_alpn())));
        let server = tokio::spawn(async move {
            let mut tls = accept_tls(&listener, &acceptor).await;
            let mut buf = [0u8; 8192];
            let _ = tls.read(&mut buf).await;
            tls.write_all(
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
                  5\r\nHELLO\r\n0\r\nx-trail: yes\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let buf = client
            .execute_packet_downlink(
                &prepared("GET", "/xhttp/SESS"),
                &loopback_target(port),
                100, // never reached → loop runs to the trailers frame + EOF
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(buf, b"HELLO", "trailers must not be appended to the body");
        let _ = server.await;
    }

    // ----- Chromium h2 paths over a local TLS+h2 server -----

    #[tokio::test]
    async fn execute_chromium_h2_success() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h2_alpn())));
        let server = tokio::spawn(async move {
            let tls = accept_tls(&listener, &acceptor).await;
            let mut connection = h2::server::handshake(tls).await.unwrap();
            if let Some(Ok((_req, mut respond))) = connection.accept().await {
                let mut resp = hyper::http::Response::new(());
                *resp.status_mut() = hyper::http::StatusCode::OK;
                let mut send = respond.send_response(resp, false).unwrap();
                let _ = send.send_data(Bytes::from_static(b"H2-BODY"), true);
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while let Some(_r) = connection.accept().await {}
                })
                .await;
            }
        });
        let mut p = prepared("POST", "/xhttp/SESS");
        p.body = BodyKind::Bytes(vec![1, 2, 3]); // prepared_body → Some path
        let body = client
            .execute_chromium_h2(&p, &loopback_target(port), 7, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(String::from_utf8(body).unwrap(), "H2-BODY");
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_chromium_h2_tls_handshake_failure_maps_tls_error() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // Plain TCP, no TLS: the rustls handshake fails (server drops).
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let err = client
            .execute_chromium_h2(
                &prepared("GET", "/xhttp/SESS"),
                &loopback_target(port),
                0,
                Duration::from_secs(5),
            )
            .await
            .err();
        assert_eq!(err, Some(Error::TlsHandshake));
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_stream_one_chromium_success() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h2_alpn())));
        let server = tokio::spawn(async move {
            let tls = accept_tls(&listener, &acceptor).await;
            let mut connection = h2::server::handshake(tls).await.unwrap();
            if let Some(Ok((_req, mut respond))) = connection.accept().await {
                let mut resp = hyper::http::Response::new(());
                *resp.status_mut() = hyper::http::StatusCode::OK;
                let _ = respond.send_response(resp, true); // empty EOS body
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while let Some(_r) = connection.accept().await {}
                })
                .await;
            }
        });
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(Bytes::from_static(b"UP1"))).await.unwrap();
        drop(tx); // EOS
        let (status, mut downlink, guard) = client
            .execute_stream_one_chromium(
                &prepared("POST", "/xhttp/SESS"),
                &loopback_target(port),
                rx,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert!(guard.is_some(), "body channel → pump task");
        // Downlink ends immediately: the server answered with an EOS head,
        // so the first read is EOF (None), not a frame.
        let first = tokio::time::timeout(Duration::from_secs(5), downlink.recv_mut().data())
            .await
            .expect("frame budget");
        assert!(first.is_none(), "empty EOS body → immediate EOF");
        drop(guard);
        let _ = server.await;
    }

    #[tokio::test]
    async fn execute_stream_up_chromium_assembles_session() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h2_alpn())));
        // Two concurrent connections: downlink GET (answers body) + uplink
        // POST (fire-and-forget on its own connection). Each handler reports
        // the method it served so the test proves both streams arrived.
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
        let server = tokio::spawn(async move {
            // Overall bound: a bounded test must never hang the suite if the
            // client never delivers the second connection.
            let _ = tokio::time::timeout(Duration::from_secs(15), async {
                let mut tasks = Vec::new();
                for _ in 0..2 {
                    let (stream, _) = listener.accept().await.unwrap();
                    let acc = acceptor.clone();
                    let seen = seen_tx.clone();
                    tasks.push(tokio::spawn(async move {
                        let tls = acc.accept(stream).await.unwrap();
                        let mut connection = h2::server::handshake(tls).await.unwrap();
                        if let Some(Ok((req, mut respond))) = connection.accept().await {
                            let mut resp = hyper::http::Response::new(());
                            *resp.status_mut() = hyper::http::StatusCode::OK;
                            let mut send = respond.send_response(resp, false).unwrap();
                            let is_get = *req.method() == hyper::Method::GET;
                            let body: &[u8] = if is_get { b"DOWN" } else { b"" };
                            let _ = send.send_data(Bytes::from_static(body), true);
                            let _ = seen.send(if is_get { "get" } else { "post" });
                            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                                while let Some(_r) = connection.accept().await {}
                            })
                            .await;
                        }
                    }));
                }
                for t in tasks {
                    let _ = t.await;
                }
            })
            .await;
        });
        let mut downlink_prepared = prepared("GET", "/xhttp/SESS");
        downlink_prepared.body = BodyKind::Empty;
        let mut uplink_prepared = prepared("POST", "/xhttp/SESS");
        uplink_prepared.body = BodyKind::Bytes(vec![9]);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(Bytes::from_static(b"UP"))).await.unwrap();
        drop(tx);
        let mut session = client
            .execute_stream_up_chromium(
                &downlink_prepared,
                &uplink_prepared,
                &loopback_target(port),
                rx,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        // D-54 б3 ordering note: await BOTH server notices BEFORE dropping
        // the session. The uplink runs as a detached task (DNS → TCP → TLS
        // hops); on the single-threaded test runtime dropping the session
        // first would abort it mid-connect, and the server's second accept
        // would never fire. Waiting here lets the detached task finish
        // deterministically.
        let mut seen_get = false;
        let mut seen_post = false;
        for _ in 0..2 {
            match tokio::time::timeout(Duration::from_secs(10), seen_rx.recv()).await {
                Ok(Some("get")) => seen_get = true,
                Ok(Some("post")) => seen_post = true,
                other => panic!("expected get/post server notices, got {other:?}"),
            }
        }
        assert!(seen_get && seen_post, "both streams served");
        // Downlink frame readable (handler #1 answered before the notices).
        let frame =
            tokio::time::timeout(Duration::from_secs(5), session.downlink.recv_mut().data())
                .await
                .expect("frame budget")
                .expect("frame present")
                .expect("frame ok");
        assert_eq!(&frame[..], b"DOWN");
        // Dropping the session aborts the (now finished) uplink task.
        drop(session);
        let _ = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("server bounded");
    }

    /// Uplink connect FAILURE isolation: the server serves the downlink GET
    /// on conn #1 and drops conn #2 (the uplink) BEFORE its TLS handshake —
    /// the spawned uplink task takes the `if let Ok(stream)` FALSE branch and
    /// completes naturally (no abort needed). Covers the false branch + task
    /// completion (llvm-cov D-54 б3: the existing test aborts the uplink task
    /// before it ever completes) and pins the documented semantics: uplink
    /// connect failures never affect the downlink session.
    #[tokio::test]
    async fn execute_stream_up_chromium_uplink_connect_failure_isolated() {
        let certified = self_signed();
        let client =
            HttpClient::with_tls_config(HttpClientConfig::default(), trust_only(&certified.cert))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&certified, &h2_alpn())));
        let (killed_tx, mut killed_rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
        let server = tokio::spawn(async move {
            // Conn #1: downlink — served in a detached task kept driving so
            // the session's downlink stays readable.
            let tls = accept_tls(&listener, &acceptor).await;
            let _drv = tokio::spawn(async move {
                let mut connection = h2::server::handshake(tls).await.unwrap();
                if let Some(Ok((_req, mut respond))) = connection.accept().await {
                    let mut resp = hyper::http::Response::new(());
                    *resp.status_mut() = hyper::http::StatusCode::OK;
                    let mut send = respond.send_response(resp, false).unwrap();
                    let _ = send.send_data(Bytes::from_static(b"DOWN"), true);
                }
                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                    while let Some(_r) = connection.accept().await {}
                })
                .await;
            });
            // Conn #2: uplink — accept TCP, drop BEFORE TLS: the client's
            // uplink handshake fails → connect_tls Err → the spawned task
            // ends quietly through the if-let false branch.
            let (stream2, _) = listener.accept().await.unwrap();
            drop(stream2);
            let _ = killed_tx.send("killed");
        });
        let mut downlink_prepared = prepared("GET", "/xhttp/SESS");
        downlink_prepared.body = BodyKind::Empty;
        let mut uplink_prepared = prepared("POST", "/xhttp/SESS");
        uplink_prepared.body = BodyKind::Bytes(vec![9]);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(Ok(Bytes::from_static(b"UP"))).await.unwrap();
        drop(tx);
        let mut session = client
            .execute_stream_up_chromium(
                &downlink_prepared,
                &uplink_prepared,
                &loopback_target(port),
                rx,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        // The killed notice proves the uplink task TCP-connected (the server
        // accepted conn #2); the TLS failure lands right after the drop.
        tokio::time::timeout(Duration::from_secs(10), killed_rx.recv())
            .await
            .expect("server bounded")
            .expect("killed notice");
        // Margin for the uplink task to process the handshake failure and
        // complete (the loopback TLS failure is immediate).
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Downlink unaffected — failure isolation (documented semantics).
        let frame =
            tokio::time::timeout(Duration::from_secs(5), session.downlink.recv_mut().data())
                .await
                .expect("frame budget")
                .expect("frame present")
                .expect("frame ok");
        assert_eq!(&frame[..], b"DOWN");
        drop(session);
        let _ = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("server bounded");
    }
}
