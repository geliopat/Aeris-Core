//! HTTP delivery vehicle (stage 8, sub-item 4, slice R3).
//!
//! # Reference parity
//!
//! Mirrors `component/resource/vehicle.go` (`HTTPVehicle`) + the request
//! semantics of `component/http.HttpRequest`:
//!
//! - **Read flow** (parity `HTTPVehicle.Read`): the whole read runs under
//!   the vehicle timeout (parity: the reference's 20 s context deadline
//!   covers dial + TLS + headers + body). ETag gate: when enabled, the
//!   previous hash is valid and the cache holds a matching non-empty ETag,
//!   `If-None-Match` is added (parity `header.Clone` + `Set`). A 304 under
//!   a conditional request yields `(nil, oldHash)` — the nil-buffer
//!   unchanged outcome. Statuses outside 200–299 are errors carrying the
//!   numeric status (the reference carries `resp.Status` text). The body is
//!   read with silent truncation at `sizeLimit` (parity `io.LimitReader`:
//!   truncated bytes are hashed and cached — never an error). On success
//!   the ETag cache is updated (parity `SetETagWithHash`, errors ignored —
//!   see [`crate::cache`] module docs).
//! - **In-read callback** (parity `SetInRead`): invoked with the final
//!   response's status + headers after the redirect loop and *before* the
//!   status check (parity call order). The reference consumer
//!   (subscription-userinfo extraction, `adapter/provider/provider.go`)
//!   reads headers only — the callback receives a status+headers subset of
//!   `*http.Response`.
//! - **Request shaping** (parity `HttpRequest`): configured headers are
//!   appended (multi-value parity); `User-Agent` is set from the injected
//!   global UA only when the config carries none; URL userinfo becomes
//!   `Authorization: Basic base64(user:pass)` with percent-decoded parts
//!   (parity `url.User` + `SetBasicAuth`); fragments are excluded from the
//!   request target (parity `URL.RequestURI`).
//! - **Redirects** (parity Go default `CheckRedirect`): 301/302/303/307/308
//!   with a `Location` are followed, up to ten; the eleventh errors.
//!   Relative locations resolve against the current URL (RFC 3986 subset —
//!   see [`resolve_reference`]).
//! - **Write** reuses [`crate::vehicle::safe_write`] (parity: both vehicles
//!   call `safeWrite`).
//!
//! # Divergences (documented)
//!
//! - **Transport stack**: the reference builds a Go `http.Transport` per
//!   request through `mihomoHttp.HttpRequest`; Aeris uses the workspace-
//!   locked hyper/hyper-util/hyper-rustls stack with the `aeris_tls`
//!   system-root config (D-30/D-35: aws-lc-rs, Windows trust store,
//!   browser-shaped ClientHello) and **reuses connections across reads**
//!   (unobservable at the application level; the reference's per-request
//!   transport never pools).
//! - **TLS config is built once per vehicle** (parity builds it per
//!   request; loading the system trust store per read would be wasteful
//!   and the failure timing is equivalent — both surface at provider
//!   initialization).
//! - **Proxy path** (срез 12-46 P12): a named `proxy` routes the fetch
//!   dial through the [`FetchDialer`](crate::fetch_dial::FetchDialer) seam
//!   (parity: `WithSpecialProxy` → `inner.HandleTcp` → tunnel name
//!   resolution; TLS above the seam dial for https targets, bare for http
//!   — the reference transport's scheme gate). The seam is injected by the
//!   composing layer ([`HttpVehicle::with_fetch_dialer`]); without a wired
//!   seam a named-proxy read fails typed
//!   ([`VehicleError::FetchDialUnavailable`]) instead of silently dialing
//!   direct (AGENTS §2). An unnamed `proxy` keeps the direct dial; the
//!   reference instead routes those connections through the inner tunnel's
//!   rule chain (tunnel.go:333+) — fetch-connection routing is a separate
//!   track.
//! - **ETag gate is per-vehicle config** (`etag_support`), not the
//!   reference package-global `SetETag` (no globals inside the crate);
//!   integration wires it from `general.etag-support` (default true).
//!   Likewise the UA comes from injected config (parity `global-ua`,
//!   reference default `"clash.meta/" + version`).
//! - **URL parsing is strict-RFC subset**: `http::Uri` validation + a
//!   hand-rolled resolver for the redirect/reference cases that occur in
//!   practice; Go `net/url` is more lenient about exotic characters.
//! - **Header validation is eager and strict** (see [`VehicleError`] docs).
//! - **Percent-decoding of userinfo is lenient**: invalid `%XX` sequences
//!   pass through literally (Go's parse fails the whole URL).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::cache::{EtagCache, EtagWithHash};
use crate::fetch_dial::{FetchDialer, SeamConnector};
use crate::hash::ContentHash;
use crate::vehicle::{ReadFuture, ReadOutcome, Vehicle, VehicleError, VehicleType, safe_write};

/// Parity Go default `CheckRedirect` policy limit: ten redirects are
/// followed, the eleventh errors.
const MAX_REDIRECTS: usize = 10;

/// Configuration for [`HttpVehicle`] (wired from the provider schema in
/// slice R4).
pub struct HttpVehicleConfig {
    /// Source URL (parity `HTTPVehicle.url`).
    pub url: String,
    /// Local file the refreshed payload is written to (parity `path`).
    pub path: String,
    /// Proxy name (parity `proxy`). Срез 12-46 P12: applied through the
    /// [`FetchDialer`](crate::fetch_dial::FetchDialer) seam when wired
    /// ([`HttpVehicle::with_fetch_dialer`]); a named proxy without a wired
    /// seam fails reads typed ([`VehicleError::FetchDialUnavailable`]) — no
    /// hidden direct fallback (AGENTS §2).
    pub proxy: String,
    /// Extra request headers (parity `header http.Header`; multi-value
    /// entries are appended in order).
    pub headers: Vec<(String, String)>,
    /// Whole-read deadline (parity `timeout`; reference default
    /// [`DEFAULT_HTTP_TIMEOUT`](crate::vehicle::DEFAULT_HTTP_TIMEOUT) = 20 s).
    pub timeout: Duration,
    /// Body size cap (parity `sizeLimit > 0` → `io.LimitReader`: silent
    /// truncation, never an error). `None`/`Some(0)` = unlimited.
    pub size_limit: Option<u64>,
    /// ETag support gate (parity `general.etag-support`, reference default
    /// true; the reference carries it as a package-global — no globals here).
    pub etag_support: bool,
    /// User-Agent injected when the config headers carry none (parity
    /// `mihomoHttp.UA()` global; reference default `"clash.meta/<version>"`).
    pub user_agent: String,
    /// Status gate (parity divergence between the two reference fetch
    /// paths): `HTTPVehicle.Read` rejects non-2xx via `resp.Status`, but
    /// `geodata.downloadToPath` issues a bare `HttpRequest` and never
    /// checks the status — a 500 body is written to the file as-is.
    /// `true` (default) = vehicle semantics; `false` = downloadToPath
    /// semantics (the body is returned whatever the status).
    pub check_status: bool,
}

impl HttpVehicleConfig {
    /// Constructor with the reference defaults: no headers, no size limit,
    /// 20 s timeout; ETag support and UA are integration-wired (parity
    /// `NewHTTPVehicle` leaves `header` nil and takes timeout/sizeLimit).
    pub fn new(url: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            path: path.into(),
            proxy: String::new(),
            headers: Vec::new(),
            timeout: crate::vehicle::DEFAULT_HTTP_TIMEOUT,
            size_limit: None,
            etag_support: true,
            user_agent: String::new(),
            check_status: true,
        }
    }
}

/// Response metadata handed to the in-read callback (parity subset of
/// `*http.Response`: the reference consumer reads headers only).
#[derive(Debug, Clone)]
pub struct InReadInfo {
    /// Final response status (after redirects).
    pub status: u16,
    /// Final response headers.
    pub headers: HeaderMap,
}

/// In-read callback (parity `SetInRead`).
pub type InReadCallback = Arc<dyn Fn(&InReadInfo) + Send + Sync>;

/// Legacy hyper client over the rustls HTTPS connector (request body:
/// empty GETs; response body: hyper `Incoming`, consumed frame-by-frame).
type VehicleClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

/// Proxy-path client (срез 12-46 P12): the seam connector wrapped in the
/// rustls HTTPS connector — `https://` targets get TLS on top of the seam
/// dial (parity: the Go transport applies `TLSClientConfig` above
/// `DialContext`), `http://` targets pass through bare (parity: the
/// scheme gate of the reference transport).
type ProxyVehicleClient = Client<hyper_rustls::HttpsConnector<SeamConnector>, Full<Bytes>>;

/// Parity `resource.HTTPVehicle`: URL-backed provider delivery with ETag
/// conditional requests, size limits, redirects and basic auth.
pub struct HttpVehicle {
    config: HttpVehicleConfig,
    headers: HeaderMap,
    cache: Option<Arc<EtagCache>>,
    client: VehicleClient,
    /// Proxy-path client (срез 12-46 P12): built only when the config
    /// names a proxy AND a fetch dial seam is wired. `None` + non-empty
    /// proxy → reads fail typed ([`VehicleError::FetchDialUnavailable`]) —
    /// no hidden direct fallback (AGENTS §2).
    proxy_client: Option<ProxyVehicleClient>,
    in_read: Mutex<Option<InReadCallback>>,
}

impl HttpVehicle {
    /// Build the vehicle WITHOUT a fetch dial seam: an unnamed proxy
    /// keeps the direct dial; a named proxy fails reads typed
    /// ([`VehicleError::FetchDialUnavailable`]) — no hidden fallback
    /// (AGENTS §2). Production compositions wire the seam through
    /// [`HttpVehicle::with_fetch_dialer`].
    pub fn new(
        config: HttpVehicleConfig,
        cache: Option<Arc<EtagCache>>,
    ) -> Result<Self, VehicleError> {
        Self::with_fetch_dialer(config, cache, None)
    }

    /// Build the vehicle with the optional named-proxy fetch dial seam
    /// (срез 12-46 P12, D-54): when the config names a proxy AND the seam
    /// is `Some`, reads dispatch through the seam-backed proxy client
    /// (TLS above the seam dial for https, bare for http — parity the
    /// reference transport's scheme gate). Fails closed on: URL parse/
    /// scheme errors, header syntax errors, and an unusable system trust
    /// store (parity: the reference fails per request inside `HttpRequest`;
    /// Aeris fails at construction — equivalent provider-initialization
    /// timing).
    pub fn with_fetch_dialer(
        config: HttpVehicleConfig,
        cache: Option<Arc<EtagCache>>,
        dialer: Option<Arc<dyn FetchDialer>>,
    ) -> Result<Self, VehicleError> {
        // Eager validation (divergence note: strict + eager).
        split_url_for_request(&config.url)?;
        let mut headers = HeaderMap::new();
        for (name, value) in &config.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| VehicleError::InvalidHeader(format!("{name}: {e}")))?;
            let value = HeaderValue::from_str(value)
                .map_err(|e| VehicleError::InvalidHeader(format!("{name}: {e}")))?;
            headers.append(name, value);
        }
        // Parity: TLS via the audited aeris_tls system-root config (D-30).
        let tls =
            aeris_tls::system_client_config().map_err(|e| VehicleError::Tls(e.to_string()))?;
        // Parity Go auto-h2: offer h2 + http/1.1 via ALPN.
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_all_versions()
            .build();
        let client = Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(connector);
        // Срез 12-46 P12: the proxy path builds only when the config names
        // a proxy AND the seam is wired. No seam + named proxy → reads fail
        // typed ([`VehicleError::FetchDialUnavailable`]) — no hidden direct
        // fallback (AGENTS §2); the reference fails the read inside the
        // tunnel instead (tunnel.go:324-331) — same honest outcome, typed.
        let proxy_client = if config.proxy.is_empty() {
            None
        } else {
            match dialer {
                Some(dialer) => {
                    // Second trust-store read: the direct client's builder
                    // consumed the first config by value (divergence note:
                    // built once per vehicle per path — the reference
                    // builds its TLS config per request anyway).
                    let tls = aeris_tls::system_client_config()
                        .map_err(|e| VehicleError::Tls(e.to_string()))?;
                    let seam = SeamConnector::new(dialer, config.proxy.clone());
                    let connector = hyper_rustls::HttpsConnectorBuilder::new()
                        .with_tls_config(tls)
                        .https_or_http()
                        .enable_all_versions()
                        .wrap_connector(seam);
                    Some(Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(connector))
                }
                None => None,
            }
        };
        Ok(Self {
            config,
            headers,
            cache,
            client,
            proxy_client,
            in_read: Mutex::new(None),
        })
    }

    /// Parity `SetInRead`: install the response observer (called before the
    /// first read in the reference wiring).
    pub fn set_in_read(&self, f: impl Fn(&InReadInfo) + Send + Sync + 'static) {
        *self.lock_in_read() = Some(Arc::new(f));
    }

    fn lock_in_read(&self) -> MutexGuard<'_, Option<InReadCallback>> {
        self.in_read.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The whole read under the vehicle timeout (parity: the reference's
    /// context deadline covers dial + TLS + headers + body).
    async fn read_inner(&self, old_hash: ContentHash) -> Result<ReadOutcome, VehicleError> {
        // Parity: If-None-Match gating on the ETag cache.
        let mut headers = self.headers.clone();
        let mut set_if_none_match = false;
        if self.config.etag_support
            && old_hash.is_valid()
            && let Some(cache) = self.cache.as_ref()
        {
            let entry = cache.get(&self.config.url);
            if entry.hash == old_hash && !entry.etag.is_empty() {
                // Parity header.Set replaces any existing value.
                headers.insert(
                    http::header::IF_NONE_MATCH,
                    HeaderValue::from_str(&entry.etag)
                        .map_err(|e| VehicleError::InvalidHeader(format!("ETag: {e}")))?,
                );
                set_if_none_match = true;
            }
        }

        // Parity: userinfo → basic auth (decoded once). Audit RELOAD-SEC-1:
        // credentials ride only while the redirect target keeps the original
        // authority — Go's client strips Authorization on cross-domain
        // redirects, so Aeris does too (an authority change must never leak
        // the provider credentials to the redirect target). Fail-closed
        // direction: a port-only difference also drops the credentials.
        let auth = basic_auth_from_url(&self.config.url)?;
        let original_host = host_of(&self.config.url);

        // Redirect loop (parity Go default CheckRedirect policy).
        let mut current_url = self.config.url.clone();
        let mut redirects = 0usize;
        let response = loop {
            let req_auth = if host_of(&current_url) == original_host {
                auth.as_ref()
            } else {
                None
            };
            let req = self.build_request(&current_url, &headers, req_auth)?;
            // Срез 12-46 P12 dispatch: named proxy → seam-backed client;
            // unnamed → direct. A named proxy without a wired seam fails
            // typed (no hidden direct fallback — AGENTS §2).
            let request_result = if self.config.proxy.is_empty() {
                self.client.request(req).await
            } else {
                match self.proxy_client.as_ref() {
                    Some(proxy_client) => proxy_client.request(req).await,
                    None => {
                        return Err(VehicleError::FetchDialUnavailable {
                            proxy: self.config.proxy.clone(),
                        });
                    }
                }
            };
            let resp = match request_result {
                Ok(resp) => resp,
                Err(e) => return Err(std::io::Error::other(e).into()),
            };
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(location) = resp
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
            {
                redirects += 1;
                if redirects > MAX_REDIRECTS {
                    return Err(VehicleError::TooManyRedirects);
                }
                current_url = resolve_reference(&current_url, location)?;
                continue;
            }
            break resp;
        };

        // Parity: inRead runs before the status check, on the final response.
        let status = response.status().as_u16();
        if let Some(callback) = self.lock_in_read().clone() {
            callback(&InReadInfo {
                status,
                headers: response.headers().clone(),
            });
        }

        // Parity divergence (documented on the config field): the vehicle
        // path rejects non-2xx; the downloadToPath path (check_status =
        // false) writes the body regardless of status.
        if self.config.check_status && !(200..=299).contains(&status) {
            // Parity: 304 under a conditional request = unchanged payload.
            if set_if_none_match && status == 304 {
                return Ok(ReadOutcome {
                    buf: None,
                    hash: old_hash,
                });
            }
            return Err(VehicleError::HttpStatus { status });
        }

        // Parity: body with optional silent truncation (io.LimitReader).
        // The ETag is read before the body is consumed (into_body moves).
        let etag_header = response
            .headers()
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let mut body = response.into_body();
        let mut buf = Vec::new();
        let mut remaining = self.config.size_limit;
        loop {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        match remaining.as_mut() {
                            Some(limit) if *limit > 0 => {
                                let take = (*limit).min(data.len() as u64) as usize;
                                buf.extend_from_slice(&data[..take]);
                                *limit -= take as u64;
                            }
                            // Limit reached: parity LimitReader discards
                            // the rest without error.
                            Some(_) => {}
                            None => buf.extend_from_slice(data),
                        }
                    }
                }
                Some(Err(e)) => return Err(std::io::Error::other(e).into()),
                None => break,
            }
        }

        let hash = ContentHash::of(&buf);
        // Parity: cache the ETag on every successful 2xx (error ignored —
        // cache.rs module docs: reference logs and continues).
        if self.config.etag_support
            && let Some(cache) = self.cache.as_ref()
        {
            let _ = cache.set(
                &self.config.url,
                EtagWithHash {
                    hash,
                    etag: etag_header,
                    time: SystemTime::now(),
                },
            );
        }
        Ok(ReadOutcome {
            buf: Some(buf),
            hash,
        })
    }

    /// Build one GET request: clean URI (no userinfo/fragment), configured
    /// headers, UA default, basic auth (parity `HttpRequest` shaping).
    fn build_request(
        &self,
        url: &str,
        headers: &HeaderMap,
        auth: Option<&(String, String)>,
    ) -> Result<Request<Full<Bytes>>, VehicleError> {
        let (clean_url, _) = split_url_for_request(url)?;
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(clean_url.clone());
        for (name, value) in headers.iter() {
            builder = builder.header(name, value);
        }
        // Parity: UA set only when the config carries none.
        if !headers.contains_key(http::header::USER_AGENT) && !self.config.user_agent.is_empty() {
            builder = builder.header(
                http::header::USER_AGENT,
                HeaderValue::from_str(&self.config.user_agent)
                    .map_err(|e| VehicleError::InvalidHeader(format!("User-Agent: {e}")))?,
            );
        }
        // Parity: SetBasicAuth from URL userinfo.
        if let Some((user, pass)) = auth {
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            builder = builder.header(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Basic {token}"))
                    .map_err(|e| VehicleError::InvalidHeader(format!("Authorization: {e}")))?,
            );
        }
        builder
            .body(Full::new(Bytes::new()))
            .map_err(|e| VehicleError::InvalidUrl(format!("{}: {e}", redact_url_userinfo(url))))
    }
}

impl Vehicle for HttpVehicle {
    fn read<'a>(&'a self, old_hash: ContentHash) -> ReadFuture<'a> {
        Box::pin(async move {
            match tokio::time::timeout(self.config.timeout, self.read_inner(old_hash)).await {
                Ok(result) => result,
                Err(_elapsed) => Err(VehicleError::Timeout),
            }
        })
    }

    fn write(&self, buf: &[u8]) -> Result<(), VehicleError> {
        safe_write(&self.config.path, buf)
    }

    fn path(&self) -> &str {
        &self.config.path
    }

    fn url(&self) -> String {
        self.config.url.clone()
    }

    fn vehicle_type(&self) -> VehicleType {
        VehicleType::Http
    }

    fn proxy(&self) -> &str {
        &self.config.proxy
    }
}

/// Split a URL into the clean request target (scheme + authority-without-
/// userinfo + path/query; fragment excluded — parity `URL.RequestURI`) and
/// the decoded basic-auth credentials (parity `url.User` + `SetBasicAuth`).
/// Restricted to the http/https schemes (provider URLs).
fn split_url_for_request(url: &str) -> Result<(String, Option<(String, String)>), VehicleError> {
    let invalid = |reason: String| {
        VehicleError::InvalidUrl(format!("{}: {reason}", redact_url_userinfo(url)))
    };
    // Parity: the fragment never reaches the request target.
    let without_fragment = match url.find('#') {
        Some(i) => &url[..i],
        None => url,
    };
    let uri = without_fragment
        .parse::<Uri>()
        .map_err(|e| invalid(e.to_string()))?;
    let scheme = uri
        .scheme()
        .map(|s| s.as_str().to_string())
        .ok_or_else(|| invalid("missing scheme".to_string()))?;
    if scheme != "http" && scheme != "https" {
        return Err(invalid(format!("unsupported scheme {scheme}")));
    }
    let authority = uri
        .authority()
        .map(|a| a.as_str().to_string())
        .ok_or_else(|| invalid("missing authority".to_string()))?;
    let (userinfo, hostport) = match authority.find('@') {
        Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
        None => (None, authority.as_str()),
    };
    if hostport.is_empty() {
        return Err(invalid("missing host".to_string()));
    }
    let path_and_query = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let clean = format!("{scheme}://{hostport}{path_and_query}");
    // Validate the rebuilt target (catches exotic authority shapes).
    clean
        .parse::<Uri>()
        .map_err(|e| invalid(format!("rebuilt target: {e}")))?;
    let auth = userinfo.map(|ui| {
        let (user, pass) = match ui.find(':') {
            Some(i) => (&ui[..i], Some(&ui[i + 1..])),
            None => (ui, None),
        };
        // Parity: userinfo is percent-decoded before basic auth.
        (
            percent_decode(user),
            pass.map(percent_decode).unwrap_or_default(),
        )
    });
    Ok((clean, auth))
}

/// Redact `user[:pass]@` from a URL's authority for safe display in error
/// text (audit RELOAD-SEC-1: provider credentials must never reach
/// logs/diagnostics). The scheme and host stay visible.
fn redact_url_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    match authority.rfind('@') {
        Some(at) => format!("{scheme}://***@{}{tail}", &authority[at + 1..]),
        None => url.to_string(),
    }
}

/// Host portion of a URL's authority (userinfo and path/query excluded) —
/// the comparison key of the redirect credential policy (audit
/// RELOAD-SEC-1). `None` when the URL carries no authority.
fn host_of(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let hostport = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    if hostport.is_empty() {
        None
    } else {
        Some(hostport.to_string())
    }
}

/// Percent-decode `%XX` sequences; invalid escapes pass through literally
/// (divergence note: Go's parse fails the whole URL).
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2]))
        {
            out.push(hi * 16 + lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Extract basic-auth credentials from a URL's userinfo (parity
/// `url.User` + `SetBasicAuth`).
fn basic_auth_from_url(url: &str) -> Result<Option<(String, String)>, VehicleError> {
    Ok(split_url_for_request(url)?.1)
}

/// Resolve a redirect `Location` against the current URL (RFC 3986 §5.2
/// subset — see module divergences): absolute references pass through
/// (fragment excluded), `//host/...` inherits the base scheme, `/...`
/// inherits scheme+authority, relative paths merge with the base path.
fn resolve_reference(base: &str, reference: &str) -> Result<String, VehicleError> {
    let reference = reference.trim();
    if reference.is_empty() {
        // Parity Go: an empty Location keeps the current URL.
        return Ok(base.to_string());
    }
    // Absolute reference (has a scheme) → use as-is (fragment excluded).
    if let Ok(uri) = reference.parse::<Uri>()
        && uri.scheme().is_some()
    {
        return Ok(match reference.find('#') {
            Some(i) => reference[..i].to_string(),
            None => reference.to_string(),
        });
    }
    let base_uri = base.parse::<Uri>().map_err(|e| {
        VehicleError::InvalidUrl(format!("base {}: {e}", redact_url_userinfo(base)))
    })?;
    let scheme = base_uri.scheme().map(|s| s.as_str()).ok_or_else(|| {
        VehicleError::InvalidUrl(format!(
            "base {}: missing scheme",
            redact_url_userinfo(base)
        ))
    })?;
    let authority = base_uri.authority().map(|a| a.as_str()).unwrap_or_default();
    let resolved = if reference.starts_with("//") {
        // Authority-relative: inherit the base scheme.
        format!("{scheme}:{reference}")
    } else if reference.starts_with('/') {
        // Absolute path: inherit scheme + authority (the reference string
        // carries any query).
        format!("{scheme}://{authority}{reference}")
    } else {
        // Relative path: merge with the base path up to and INCLUDING the
        // last '/' (RFC 3986 §5.3), then remove dot segments.
        let base_path = base_uri.path();
        let merged = match base_path.rfind('/') {
            Some(i) => format!("{}{}", &base_path[..i + 1], reference),
            None => format!("/{reference}"),
        };
        format!(
            "{scheme}://{authority}{}",
            remove_dot_segments(merged.as_bytes())
        )
    };
    // Validate the resolved target.
    resolved
        .parse::<Uri>()
        .map_err(|e| VehicleError::InvalidUrl(format!("location {reference}: {e}")))?;
    Ok(resolved)
}

/// RFC 3986 §5.2.4 `remove_dot_segments`, byte-exact (steps A–E).
fn remove_dot_segments(input: &[u8]) -> String {
    let mut output: Vec<u8> = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        // A: strip leading "../" / "./" prefixes (complete segments).
        if rest.starts_with(b"../") || rest.starts_with(b"./") {
            rest = &rest[2..];
            continue;
        }
        // B: "/./" prefix, or "/." complete → replace with "/".
        if rest.starts_with(b"/./") {
            rest = &rest[2..];
            continue;
        }
        if rest == b"/." {
            rest = b"/";
            continue;
        }
        // C: "/../" prefix, or "/.." complete → replace with "/" and pop
        // the last output segment.
        if rest.starts_with(b"/../") {
            rest = &rest[3..];
            pop_last_segment(&mut output);
            continue;
        }
        if rest == b"/.." {
            rest = b"/";
            pop_last_segment(&mut output);
            continue;
        }
        // D: input is only "." or ".." → drop it.
        if rest == b"." || rest == b".." {
            rest = &rest[rest.len()..];
            continue;
        }
        // E: move the first segment — including the initial "/" (if any)
        // — up to, but NOT including, the next "/".
        if rest.starts_with(b"/") {
            match rest[1..].iter().position(|&b| b == b'/') {
                Some(i) => {
                    output.extend_from_slice(&rest[..i + 1]);
                    rest = &rest[i + 1..];
                }
                None => {
                    output.extend_from_slice(rest);
                    rest = &rest[rest.len()..];
                }
            }
        } else {
            match rest.iter().position(|&b| b == b'/') {
                Some(i) => {
                    output.extend_from_slice(&rest[..i]);
                    // The "/" stays in the input for the next B/C check.
                    rest = &rest[i..];
                }
                None => {
                    output.extend_from_slice(rest);
                    rest = &rest[rest.len()..];
                }
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

/// Pop the last `/`-separated segment from the output buffer (RFC 3986
/// §5.2.4 step C).
fn pop_last_segment(output: &mut Vec<u8>) {
    match output.iter().rposition(|&b| b == b'/') {
        Some(i) => output.truncate(i),
        None => output.clear(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vehicle::VehicleError;
    use std::time::Instant;

    // ---------------------------------------------------------------------
    // Helper unit tests (pure functions).
    // ---------------------------------------------------------------------

    #[test]
    fn split_url_strips_userinfo_and_fragment() {
        let (clean, auth) =
            split_url_for_request("https://user:p%40ss@Example.COM:8443/a/b?x=1#frag").unwrap();
        // The clean target carries no userinfo and no fragment.
        assert!(!clean.contains('@'));
        assert_eq!(clean, "https://Example.COM:8443/a/b?x=1");
        let (user, pass) = auth.unwrap();
        // Parity: percent-decoded userinfo.
        assert_eq!(user, "user");
        assert_eq!(pass, "p@ss");
    }

    #[test]
    fn split_url_without_userinfo() {
        let (clean, auth) = split_url_for_request("http://127.0.0.1:8080/r?a=1").unwrap();
        assert_eq!(clean, "http://127.0.0.1:8080/r?a=1");
        assert!(auth.is_none());
    }

    #[test]
    fn split_url_rejects_bad_schemes() {
        assert!(matches!(
            split_url_for_request("ftp://example.com/x"),
            Err(VehicleError::InvalidUrl(_))
        ));
        assert!(matches!(
            split_url_for_request("not a url"),
            Err(VehicleError::InvalidUrl(_))
        ));
        // Missing host.
        assert!(matches!(
            split_url_for_request("https:///path"),
            Err(VehicleError::InvalidUrl(_))
        ));
    }

    #[test]
    fn percent_decode_passes_invalid_escapes_through() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("plain"), "plain");
        // '+' is literal (form-encoding is not applied); %2B decodes to '+'.
        assert_eq!(percent_decode("ru%20+%2B"), "ru ++");
    }

    #[test]
    fn resolve_reference_cases() {
        let base = "https://example.com/a/b/resource?old=1";
        // Absolute.
        assert_eq!(
            resolve_reference(base, "https://other.org/x").unwrap(),
            "https://other.org/x"
        );
        // Absolute with fragment: fragment excluded.
        assert_eq!(
            resolve_reference(base, "https://other.org/x#f").unwrap(),
            "https://other.org/x"
        );
        // Authority-relative.
        assert_eq!(
            resolve_reference(base, "//cdn.example.org/y").unwrap(),
            "https://cdn.example.org/y"
        );
        // Root-relative (query in the location wins).
        assert_eq!(
            resolve_reference(base, "/final?new=2").unwrap(),
            "https://example.com/final?new=2"
        );
        // Relative path: merge with the base path up to the last '/'.
        assert_eq!(
            resolve_reference("https://example.com/a/b/", "c.txt").unwrap(),
            "https://example.com/a/b/c.txt"
        );
        // Merge without a trailing base slash: last segment is replaced.
        assert_eq!(
            resolve_reference("https://example.com/a/b", "c.txt").unwrap(),
            "https://example.com/a/c.txt"
        );
        assert_eq!(
            resolve_reference("https://example.com/a/b/r", "../x").unwrap(),
            "https://example.com/a/x"
        );
        // Empty location keeps the base.
        assert_eq!(resolve_reference(base, "  ").unwrap(), base);
    }

    #[test]
    fn remove_dot_segments_rfc_vectors() {
        // RFC 3986 §5.2.4 examples.
        assert_eq!(remove_dot_segments(b"/a/b/c/./../../g"), "/a/g");
        assert_eq!(remove_dot_segments(b"mid/content=5/../6"), "mid/6");
        assert_eq!(remove_dot_segments(b"/../.."), "/");
        // Steps A+D: "./.." → ".." → dropped → empty.
        assert_eq!(remove_dot_segments(b"./.."), "");
        assert_eq!(remove_dot_segments(b"."), "");
        assert_eq!(remove_dot_segments(b".."), "");
        assert_eq!(remove_dot_segments(b""), "");
        assert_eq!(remove_dot_segments(b"a"), "a");
        // B: "/." complete → "/".
        assert_eq!(remove_dot_segments(b"/a/."), "/a/");
    }

    // ---------------------------------------------------------------------
    // Local scripted HTTP/1.1 server: shared crate test support (R3).
    // ---------------------------------------------------------------------

    use crate::test_support::{Scripted, header_of, spawn_server};

    fn temp_cache_path(tag: &str) -> std::path::PathBuf {
        crate::test_support::temp_path("http-vehicle", tag, "json")
    }

    fn test_vehicle(url: String, cache: Option<Arc<EtagCache>>) -> HttpVehicle {
        let mut config = HttpVehicleConfig::new(url, "x.unused");
        config.user_agent = "aeris-test/1.0".to_string();
        HttpVehicle::new(config, cache).unwrap()
    }

    #[tokio::test]
    async fn read_200_returns_payload_and_caches_etag() {
        let path = temp_cache_path("etag-cache");
        let _ = std::fs::remove_file(&path);
        let cache = Arc::new(EtagCache::open(&path));
        let (url, recorded, server) =
            spawn_server(vec![Scripted::ok(b"payload-abc").header("ETag", "\"v1\"")]).await;
        let vehicle = test_vehicle(url.clone(), Some(Arc::clone(&cache)));
        let outcome = vehicle.read(ContentHash::ZERO).await.unwrap();
        assert_eq!(outcome.buf.as_deref(), Some(&b"payload-abc"[..]));
        assert_eq!(outcome.hash, ContentHash::of(b"payload-abc"));
        // Parity: the ETag cache recorded hash + ETag.
        let entry = cache.get(&url);
        assert_eq!(entry.hash, ContentHash::of(b"payload-abc"));
        assert_eq!(entry.etag, "\"v1\"");
        // UA injected (config carried none).
        assert_eq!(
            header_of(&recorded.lock().unwrap()[0], "user-agent").as_deref(),
            Some("aeris-test/1.0")
        );
        server.abort();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn conditional_read_sends_if_none_match_and_304_is_unchanged() {
        let path = temp_cache_path("etag-304");
        let _ = std::fs::remove_file(&path);
        let cache = Arc::new(EtagCache::open(&path));
        let hash = ContentHash::of(b"payload-abc");
        let (url, recorded, server) = spawn_server(vec![Scripted::status(304)]).await;
        // Parity: a previous successful read seeded the cache under the URL.
        cache
            .set(
                &url,
                EtagWithHash {
                    hash,
                    etag: "\"v1\"".to_string(),
                    time: SystemTime::now(),
                },
            )
            .unwrap();
        let vehicle = test_vehicle(url, Some(cache));
        let outcome = vehicle.read(hash).await.unwrap();
        // Parity: nil buffer + unchanged hash.
        assert_eq!(outcome.buf, None);
        assert_eq!(outcome.hash, hash);
        // The server saw If-None-Match.
        let rec = recorded.lock().unwrap();
        assert_eq!(
            header_of(&rec[0], "if-none-match").as_deref(),
            Some("\"v1\"")
        );
        server.abort();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn non_2xx_status_is_error() {
        let (url, _recorded, server) = spawn_server(vec![Scripted::status(404)]).await;
        let vehicle = test_vehicle(url, None);
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        assert!(matches!(err, VehicleError::HttpStatus { status: 404 }));
        server.abort();
    }

    #[tokio::test]
    async fn size_limit_truncates_silently() {
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(b"0123456789")]).await;
        let mut config = HttpVehicleConfig::new(url, "x.unused");
        config.size_limit = Some(4);
        config.user_agent = String::new();
        let vehicle = HttpVehicle::new(config, None).unwrap();
        let outcome = vehicle.read(ContentHash::ZERO).await.unwrap();
        // Parity io.LimitReader: silent truncation, hash of the truncated
        // payload.
        assert_eq!(outcome.buf.as_deref(), Some(&b"0123"[..]));
        assert_eq!(outcome.hash, ContentHash::of(b"0123"));
        server.abort();
    }

    #[tokio::test]
    async fn redirect_chain_followed() {
        let (url, recorded, server) = spawn_server(vec![
            Scripted::status(302).header("Location", "/final"),
            Scripted::ok(b"arrived"),
        ])
        .await;
        let vehicle = test_vehicle(url, None);
        let outcome = vehicle.read(ContentHash::ZERO).await.unwrap();
        assert_eq!(outcome.buf.as_deref(), Some(&b"arrived"[..]));
        let rec = recorded.lock().unwrap();
        assert_eq!(rec.len(), 2);
        assert_eq!(rec[0].target, "/resource");
        assert_eq!(rec[1].target, "/final");
        server.abort();
    }

    #[tokio::test]
    async fn too_many_redirects_errors() {
        // Ten redirects are followed (parity), the eleventh errors. The
        // script holds 12; only the first 11 are consumed.
        let script: Vec<Scripted> = (0..12)
            .map(|_| Scripted::status(302).header("Location", "/loop"))
            .collect();
        let (url, _recorded, server) = spawn_server(script).await;
        let vehicle = test_vehicle(url, None);
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        assert!(matches!(err, VehicleError::TooManyRedirects));
        server.abort();
    }

    #[tokio::test]
    async fn userinfo_becomes_basic_auth() {
        let (base, recorded, server) = spawn_server(vec![Scripted::ok(b"x")]).await;
        // Inject userinfo into the URL (host stays the test server).
        let url = base.replace("http://", "http://user:p%40ss@");
        let vehicle = test_vehicle(url, None);
        vehicle.read(ContentHash::ZERO).await.unwrap();
        let rec = recorded.lock().unwrap();
        // Parity: SetBasicAuth over the percent-decoded userinfo.
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("user:p@ss")
        );
        assert_eq!(
            header_of(&rec[0], "authorization").as_deref(),
            Some(expected.as_str())
        );
        // The request target carries no userinfo.
        assert!(!rec[0].target.contains('@'));
        server.abort();
    }

    #[tokio::test]
    async fn same_authority_redirect_keeps_basic_auth() {
        // Audit RELOAD-SEC-1: credentials ride while the redirect target
        // keeps the original authority (a root-relative Location stays on
        // the same authority).
        let (base, recorded, server) = spawn_server(vec![
            Scripted::status(302).header("Location", "/final"),
            Scripted::ok(b"x"),
        ])
        .await;
        let url = base.replace("http://", "http://user:sup3rs3cr3t@");
        let vehicle = test_vehicle(url, None);
        vehicle.read(ContentHash::ZERO).await.unwrap();
        let rec = recorded.lock().unwrap();
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("user:sup3rs3cr3t")
        );
        assert_eq!(
            header_of(&rec[0], "authorization").as_deref(),
            Some(expected.as_str()),
            "first hop carries the credentials"
        );
        assert_eq!(
            header_of(&rec[1], "authorization").as_deref(),
            Some(expected.as_str()),
            "same-authority redirect keeps the credentials"
        );
        server.abort();
    }

    #[test]
    fn redact_url_userinfo_strips_credentials() {
        // Audit RELOAD-SEC-1: error text must never carry userinfo.
        assert_eq!(
            redact_url_userinfo("https://user:secret@provider.example/a/b?x=1"),
            "https://***@provider.example/a/b?x=1"
        );
        assert_eq!(
            redact_url_userinfo("http://user-only@host:8080/p"),
            "http://***@host:8080/p"
        );
        // No userinfo → unchanged; no scheme → unchanged.
        assert_eq!(
            redact_url_userinfo("https://provider.example/a"),
            "https://provider.example/a"
        );
        assert_eq!(redact_url_userinfo("not a url"), "not a url");
    }

    #[test]
    fn invalid_url_errors_never_carry_userinfo() {
        // The error text of a bad URL with credentials must show the
        // redacted form only.
        let err = split_url_for_request("ftp://user:sup3rs3cr3t@example.com/x")
            .expect_err("unsupported scheme");
        let text = err.to_string();
        assert!(
            !text.contains("sup3rs3cr3t"),
            "credentials leaked into the error text: {text}"
        );
        assert!(
            text.contains("***@example.com"),
            "redacted authority expected in: {text}"
        );
        // Missing-host shape with userinfo: same guarantee.
        let err = split_url_for_request("http://user:sup3rs3cr3t@/path").expect_err("missing host");
        let text = err.to_string();
        assert!(
            !text.contains("sup3rs3cr3t"),
            "credentials leaked into the error text: {text}"
        );
    }

    #[test]
    fn host_of_extracts_authority_host() {
        // Comparison key of the redirect credential policy.
        assert_eq!(
            host_of("https://provider.example/a/b").as_deref(),
            Some("provider.example")
        );
        assert_eq!(
            host_of("https://user:pass@provider.example:8443/x?y=1").as_deref(),
            Some("provider.example:8443")
        );
        assert_eq!(
            host_of("http://127.0.0.1:8080/r").as_deref(),
            Some("127.0.0.1:8080")
        );
        // No scheme → no authority.
        assert_eq!(host_of("not a url"), None);
    }

    #[test]
    fn redirect_credential_policy_comparison() {
        // The loop decision: credentials ride iff the host portion of the
        // current URL equals the original host (userinfo in either URL is
        // irrelevant for the comparison; a cross-authority hop drops them).
        let original = "https://user:sup3rs3cr3t@provider.example/resource";
        let original_host = host_of(original);
        // Same authority (userinfo-less target, path change).
        assert_eq!(host_of("https://provider.example/final"), original_host);
        // Same host, different port → fail-closed drop (documented).
        assert_ne!(
            host_of("https://provider.example:9443/final"),
            original_host
        );
        // Cross authority → drop.
        assert_ne!(host_of("https://attacker.example/final"), original_host);
        // A userinfo-bearing redirect target compares on the host only.
        assert_eq!(
            host_of("https://other:pw@provider.example/final"),
            original_host
        );
    }

    #[tokio::test]
    async fn custom_headers_and_ua_override() {
        let (url, recorded, server) = spawn_server(vec![Scripted::ok(b"x")]).await;
        let mut config = HttpVehicleConfig::new(url, "x.unused");
        config
            .headers
            .push(("X-Custom".to_string(), "v1".to_string()));
        config
            .headers
            .push(("User-Agent".to_string(), "custom-ua/2.0".to_string()));
        config.user_agent = "default-ua/9".to_string();
        let vehicle = HttpVehicle::new(config, None).unwrap();
        vehicle.read(ContentHash::ZERO).await.unwrap();
        let rec = recorded.lock().unwrap();
        assert_eq!(header_of(&rec[0], "x-custom").as_deref(), Some("v1"));
        // Parity: an explicit UA header wins over the injected default.
        assert_eq!(
            header_of(&rec[0], "user-agent").as_deref(),
            Some("custom-ua/2.0")
        );
        server.abort();
    }

    #[tokio::test]
    async fn timeout_fires() {
        let (url, _recorded, server) = spawn_server(vec![
            Scripted::ok(b"late").delay(Duration::from_millis(600)),
        ])
        .await;
        let mut config = HttpVehicleConfig::new(url, "x.unused");
        config.timeout = Duration::from_millis(120);
        config.user_agent = String::new();
        let vehicle = HttpVehicle::new(config, None).unwrap();
        let started = Instant::now();
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        assert!(matches!(err, VehicleError::Timeout));
        // The deadline is honored (not the full server delay).
        assert!(started.elapsed() < Duration::from_millis(550));
        server.abort();
    }

    #[tokio::test]
    async fn etag_disabled_skips_cache_and_conditional() {
        let path = temp_cache_path("etag-off");
        let _ = std::fs::remove_file(&path);
        let cache = Arc::new(EtagCache::open(&path));
        let hash = ContentHash::of(b"payload");
        cache
            .set(
                "https://unused",
                EtagWithHash {
                    hash,
                    etag: "\"v1\"".to_string(),
                    time: SystemTime::now(),
                },
            )
            .unwrap();
        let (url, recorded, server) =
            spawn_server(vec![Scripted::ok(b"payload").header("ETag", "\"v2\"")]).await;
        let mut config = HttpVehicleConfig::new(url.clone(), "x.unused");
        config.etag_support = false;
        config.user_agent = String::new();
        let vehicle = HttpVehicle::new(config, Some(cache.clone())).unwrap();
        let outcome = vehicle.read(hash).await.unwrap();
        assert_eq!(outcome.buf.as_deref(), Some(&b"payload"[..]));
        // Parity: no If-None-Match was sent (gate disabled).
        assert!(header_of(&recorded.lock().unwrap()[0], "if-none-match").is_none());
        // Parity: the cache was NOT updated (etag gate off).
        assert_eq!(cache.get(&url).etag, "");
        server.abort();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn write_goes_through_safe_write() {
        let dir = temp_cache_path("write-dir");
        let dir = dir.with_extension("");
        let _ = std::fs::remove_dir_all(&dir);
        let target = dir.join("nested").join("payload.mrs");
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(b"data")]).await;
        let mut config = HttpVehicleConfig::new(url, target.to_string_lossy().as_ref());
        config.user_agent = String::new();
        let vehicle = HttpVehicle::new(config, None).unwrap();
        vehicle.write(b"written-bytes").unwrap();
        // Parity safeWrite: parents created, exact bytes.
        assert_eq!(std::fs::read(&target).unwrap(), b"written-bytes");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn vehicle_accessors_parity() {
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(b"x")]).await;
        let mut config = HttpVehicleConfig::new(url.clone(), "some/path");
        config.proxy = "proxy-name".to_string();
        config.user_agent = String::new();
        let vehicle = HttpVehicle::new(config, None).unwrap();
        assert_eq!(vehicle.url(), url);
        assert_eq!(vehicle.path(), "some/path");
        assert_eq!(vehicle.vehicle_type(), VehicleType::Http);
        // Parity: the proxy string is carried (application = срез 12-46 P12).
        assert_eq!(vehicle.proxy(), "proxy-name");
        server.abort();
    }

    // ---------------------------------------------------------------------
    // Срез 12-46 P12: proxy-path dispatch over a fake seam dialer.
    // ---------------------------------------------------------------------

    use crate::fetch_dial::{FetchDialer, FetchStream};
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;

    /// Fake seam dialer: records the dial coordinates and lands the fake
    /// tunnel on a local TCP server — the composition side stands in for
    /// the node dial (the seam contract: coordinates in, duplex stream
    /// out; the pumped pipe mirrors the reference `inner.HandleTcp`).
    struct FakeSeamDialer {
        calls: Mutex<Vec<(String, String, u16)>>,
        target: SocketAddr,
    }

    impl FakeSeamDialer {
        fn new(target: SocketAddr) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                target,
            }
        }
    }

    impl FetchDialer for FakeSeamDialer {
        fn dial(
            &self,
            proxy: &str,
            host: &str,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<FetchStream>> + Send>> {
            self.calls
                .lock()
                .unwrap()
                .push((proxy.to_string(), host.to_string(), port));
            let target = self.target;
            Box::pin(async move {
                let mut tcp = tokio::net::TcpStream::connect(target).await?;
                let (client_side, mut tunnel_side) = tokio::io::duplex(8 * 1024);
                // Pump the fake tunnel until either half closes (the
                // reference pipe semantics: the connection lives until the
                // vehicle drops it).
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut tunnel_side).await;
                });
                Ok(client_side)
            })
        }
    }

    /// The local server address out of the scripted server URL.
    fn server_addr_of(url: &str) -> SocketAddr {
        let rest = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("https://"))
            .expect("scripted server URLs are http(s)");
        let hostport = rest.split('/').next().expect("authority present");
        hostport.parse().expect("host:port parses")
    }

    #[tokio::test]
    async fn proxy_dial_goes_through_the_seam() {
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(b"via-proxy")]).await;
        let addr = server_addr_of(&url);
        let fake = Arc::new(FakeSeamDialer::new(addr));
        let mut config = HttpVehicleConfig::new(url, "x.unused");
        config.proxy = "test-node".to_string();
        config.user_agent = "aeris-test/1.0".to_string();
        let vehicle = HttpVehicle::with_fetch_dialer(
            config,
            None,
            Some(Arc::clone(&fake) as Arc<dyn FetchDialer>),
        )
        .unwrap();
        let outcome = vehicle.read(ContentHash::ZERO).await.unwrap();
        assert_eq!(outcome.buf.as_deref(), Some(&b"via-proxy"[..]));
        // The seam saw the URL coordinates + the proxy name (parity: the
        // tunnel resolves the name and dials the metadata host:port).
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "test-node");
        assert_eq!(calls[0].1, "127.0.0.1");
        assert_eq!(calls[0].2, addr.port());
        server.abort();
    }

    #[tokio::test]
    async fn proxy_without_seam_fails_typed() {
        // AGENTS §2: no hidden direct fallback — a named proxy without a
        // wired seam fails the read typed (the reference fails inside the
        // tunnel instead: tunnel.go:324-331 — same honest outcome).
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(b"x")]).await;
        let mut config = HttpVehicleConfig::new(url, "x.unused");
        config.proxy = "test-node".to_string();
        config.user_agent = String::new();
        // `new` delegates with no seam.
        let vehicle = HttpVehicle::new(config, None).unwrap();
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        match err {
            VehicleError::FetchDialUnavailable { proxy } => assert_eq!(proxy, "test-node"),
            other => panic!("expected FetchDialUnavailable, got {other:?}"),
        }
        server.abort();
    }

    #[tokio::test]
    async fn empty_proxy_uses_direct_dial_even_with_seam() {
        // Parity divergence boundary: an unnamed `proxy` keeps the direct
        // dial (the reference routes through the inner tunnel's rule chain
        // instead — fetch-connection routing is a separate track).
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(b"direct")]).await;
        let fake = Arc::new(FakeSeamDialer::new(server_addr_of(&url)));
        let mut config = HttpVehicleConfig::new(url, "x.unused");
        config.user_agent = String::new();
        let vehicle = HttpVehicle::with_fetch_dialer(
            config,
            None,
            Some(Arc::clone(&fake) as Arc<dyn FetchDialer>),
        )
        .unwrap();
        let outcome = vehicle.read(ContentHash::ZERO).await.unwrap();
        assert_eq!(outcome.buf.as_deref(), Some(&b"direct"[..]));
        // The seam was never touched.
        assert!(fake.calls.lock().unwrap().is_empty());
        server.abort();
    }
}
