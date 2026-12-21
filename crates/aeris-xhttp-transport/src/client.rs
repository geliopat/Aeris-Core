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
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::HeaderValue;
use hyper::{Method, Request, Uri};

use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

/// Client configuration: ALPN preference, optional SNI override, timeout.
#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    /// ALPN protocols to negotiate (e.g. `["h2", "http/1.1"]`).
    pub alpn: Vec<String>,
    /// Server name for TLS SNI override (None = derive from URI host).
    pub server_name: Option<String>,
    /// Request timeout in seconds (None = no timeout).
    pub timeout_secs: Option<u64>,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            server_name: None,
            timeout_secs: Some(30),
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
    client: Client<HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>, Full<Bytes>>,
    config: HttpClientConfig,
}

impl HttpClient {
    /// Create a new HTTP client with the given configuration.
    ///
    /// TLS is built via [`aeris_tls::system_client_config`] (rustls +
    /// aws-lc-rs, Windows system trust store, fail-closed). ALPN is
    /// negotiated by the hyper-rustls builder based on the enabled HTTP
    /// versions (HTTP/1.1 + HTTP/2).
    pub fn new(config: HttpClientConfig) -> Result<Self, Error> {
        let tls_config = aeris_tls::system_client_config().map_err(|_| Error::TlsHandshake)?;
        Self::with_tls_config(config, tls_config)
    }

    /// Create a new HTTP client with a custom TLS config (for testing with
    /// self-signed certificates).
    pub fn with_tls_config(
        config: HttpClientConfig,
        tls_config: rustls::ClientConfig,
    ) -> Result<Self, Error> {
        // NOTE: Do NOT set alpn_protocols manually — hyper-rustls builder
        // panics if ALPN is pre-defined. The builder sets ALPN based on
        // enable_http1()/enable_http2() calls below.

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

        Ok(Self { client, config })
    }

    /// Execute a prepared XHTTP request and return the response body bytes.
    ///
    /// For streaming responses (stream-up/stream-one), use
    /// [`execute_stream`] instead (not yet implemented).
    pub async fn execute(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
    ) -> Result<Vec<u8>, Error> {
        let req = build_http_request(prepared, target)?;

        let resp = if let Some(secs) = self.config.timeout_secs {
            tokio::time::timeout(Duration::from_secs(secs), self.client.request(req))
                .await
                .map_err(|_| Error::Transport)?
                .map_err(|_| Error::Transport)?
        } else {
            self.client
                .request(req)
                .await
                .map_err(|_| Error::Transport)?
        };

        let status = resp.status();
        if !status.is_success() {
            return Err(Error::UnexpectedStatus(status.as_u16()));
        }

        // Aggregate response body via frame loop (hyper 1.x has no to_bytes).
        use http_body_util::BodyExt as _;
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
) -> Result<Request<Full<Bytes>>, Error> {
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

    let body = match &prepared.body {
        BodyKind::Empty => Full::new(Bytes::new()),
        BodyKind::Bytes(b) => Full::new(Bytes::from(b.clone())),
        BodyKind::Stream => return Err(Error::StreamNotSupported),
    };

    builder.body(body).map_err(|_| Error::RequestBuild)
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
