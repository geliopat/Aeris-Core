//! Request preparation: the wire-format core of the XHTTP client.
//!
//! The prepare functions reproduce the reference request assembly exactly:
//!
//! - Xray `splithttp/config.go` `FillStreamRequest` / `FillPacketRequest` /
//!   `ApplyMetaToRequest` / `ApplyXPaddingToRequest` and
//!   `splithttp/config.go` `GetNormalizedPath` / `GetNormalizedQuery`;
//! - Mihomo `transport/xhttp/config.go` (identical for the shared parts).
//!
//! Operation order matters and mirrors the references:
//!
//! 1. configured headers;
//! 2. uplink data placement (packet-up: body bytes, or base64url chunks in
//!    `<key>-<i>` headers / `<key>_<i>` cookies);
//! 3. xpadding — applied **before** meta, so the pseudo-`Referer` URL carries
//!    the base path without session/seq (the reference captures `RawURL` at
//!    this point);
//! 4. session/seq meta (path suffix, query, header or cookie);
//! 5. stream requests only: `Content-Type: application/grpc` unless
//!    `no-grpc-header` (packet requests carry no explicit content type).
//!
//! The prepared request is transport-agnostic: paths stay logical (the
//! transport escapes them via [`crate::urlutil::path_escape`]), query pairs
//! stay decoded (the transport encodes via [`crate::urlutil::encode_query`]),
//! and the `Stream` body is supplied by the transport layer.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::config::XHttpSettings;
use crate::placement::Placement;
use crate::rng::Rng;
use crate::urlutil;
use crate::xpadding::{self, RequestView};
use crate::{Error, Result};

/// The request target (scheme + `host[:port]`). The wiring layer derives the
/// scheme from the TLS/REALITY configuration and the host from `host` /
/// `servername` (reference priority: `host` > `servername` > address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTarget {
    pub scheme: String,
    pub host: String,
}

/// How a prepared request carries its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyKind {
    /// No body (downlink GET; packet-up with header/cookie data placement).
    Empty,
    /// packet-up body placement: exact payload bytes.
    Bytes(Vec<u8>),
    /// stream-up/stream-one: the upload stream, supplied by the transport.
    Stream,
}

/// A fully prepared request ready for transport execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRequest {
    pub method: String,
    /// Logical (unescaped) path; the transport escapes it for the wire.
    pub path: String,
    /// Decoded query pairs in insertion order (config query first). The
    /// transport encodes them with `urlutil::encode_query` (sorted keys).
    pub query: Vec<(String, String)>,
    /// Header pairs in insertion order. Name case is preserved as
    /// configured/generated; HTTP/1.1 canonicalization and HTTP/2 lowercasing
    /// are transport concerns.
    pub headers: Vec<(String, String)>,
    /// Cookie pairs in insertion order.
    pub cookies: Vec<(String, String)>,
    pub body: BodyKind,
}

/// Prepares the downlink request (packet-up/stream-up stream-down, or the
/// stream-one bidirectional request when used without a separate uplink).
/// Mirrors `OpenStream` with `body == nil`: `GET` + `FillStreamRequest`.
pub fn prepare_download_request(
    settings: &XHttpSettings,
    target: &RequestTarget,
    session_id: &str,
    rng: &mut impl Rng,
) -> Result<PreparedRequest> {
    let mut req = base_request(settings, "GET".to_string(), BodyKind::Empty, rng)?;
    apply_padding(&mut req, settings, target, rng)?;
    apply_meta(&mut req, settings, session_id, None);
    Ok(req)
}

/// Prepares the stream-up/stream-one uplink request. Mirrors `OpenStream`
/// with a body: the configured uplink method + `FillStreamRequest` with
/// `Content-Type: application/grpc` unless `no-grpc-header`.
pub fn prepare_stream_request(
    settings: &XHttpSettings,
    target: &RequestTarget,
    session_id: &str,
    rng: &mut impl Rng,
) -> Result<PreparedRequest> {
    let method = settings.uplink_http_method().to_owned();
    let mut req = base_request(settings, method, BodyKind::Stream, rng)?;
    apply_padding(&mut req, settings, target, rng)?;
    apply_meta(&mut req, settings, session_id, None);
    if !settings.no_grpc_header() {
        set_header(&mut req.headers, "Content-Type", "application/grpc");
    }
    Ok(req)
}

/// Prepares one packet-up upload POST. Mirrors `PostPacket` +
/// `FillPacketRequest`: data placement first, then padding, then session/seq
/// meta. `seq` is the decimal sequence number within the session.
pub fn prepare_packet_request(
    settings: &XHttpSettings,
    target: &RequestTarget,
    session_id: &str,
    seq: u64,
    payload: &[u8],
    rng: &mut impl Rng,
) -> Result<PreparedRequest> {
    let method = settings.uplink_http_method().to_owned();
    let mut req = base_request(settings, method, BodyKind::Empty, rng)?;

    // Uplink data placement (references: `PlacementAuto` behaves as body).
    match settings.uplink_data_placement() {
        Placement::Body | Placement::Auto => {
            req.body = BodyKind::Bytes(payload.to_vec());
        }
        Placement::Header => {
            let chunks = uplink_chunks(payload, settings, rng)?;
            for (i, chunk) in chunks.iter().enumerate() {
                let name = format!("{}-{}", settings.uplink_data_key(), i);
                set_header(&mut req.headers, &name, chunk);
            }
        }
        Placement::Cookie => {
            let chunks = uplink_chunks(payload, settings, rng)?;
            for (i, chunk) in chunks.iter().enumerate() {
                req.cookies.push((
                    format!("{}_{}", settings.uplink_data_key(), i),
                    chunk.clone(),
                ));
            }
        }
        // Settings validation rejects anything else.
        _ => {
            return Err(Error::PlacementNotAllowed {
                field: "uplink-data-placement",
            });
        }
    }

    apply_padding(&mut req, settings, target, rng)?;
    apply_meta(&mut req, settings, session_id, Some(seq));
    Ok(req)
}

/// Builds the base request from settings (path, query, config headers) and
/// applies the browser masquerade (D-35, reference `GetRequestHeader` →
/// `TryDefaultHeadersWith(header, "fetch")`). Masquerade runs before padding
/// and meta so config headers keep precedence where the reference says
/// "if absent".
fn base_request(
    settings: &XHttpSettings,
    method: String,
    body: BodyKind,
    rng: &mut impl Rng,
) -> Result<PreparedRequest> {
    let mut headers: Vec<(String, String)> = settings
        .headers()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    crate::browser::apply_default_masquerade_now(&mut headers, rng)?;
    Ok(PreparedRequest {
        method,
        path: settings.normalized_path().to_owned(),
        query: urlutil::parse_query(settings.config_query()),
        headers,
        cookies: Vec::new(),
        body,
    })
}

/// Applies xpadding to a prepared request (client side; mirrors
/// `ApplyXPaddingToRequest` with the reference placement resolution: obfs mode
/// uses the configured placement/key/header, otherwise the hardcoded
/// `queryInHeader`/`x_padding`/`Referer`).
fn apply_padding(
    req: &mut PreparedRequest,
    settings: &XHttpSettings,
    target: &RequestTarget,
    rng: &mut impl Rng,
) -> Result<()> {
    let length = settings.x_padding_bytes().rand(rng)?;
    let padding = xpadding::generate_padding(settings.x_padding_method(), length, rng)?;
    if padding.is_empty() {
        return Ok(());
    }

    let (placement, key, header) = if settings.x_padding_obfs_mode() {
        (
            settings.x_padding_placement(),
            settings.x_padding_key(),
            settings.x_padding_header(),
        )
    } else {
        (Placement::QueryInHeader, "x_padding", "Referer")
    };

    match placement {
        Placement::Header => set_header(&mut req.headers, header, &padding),
        Placement::QueryInHeader => {
            // Go: u.RawQuery = key + "=" + padding (raw, unescaped), then
            // h.Set(header, u.String()). The original query is replaced.
            let referer = format!(
                "{}://{}{}?{}={}",
                target.scheme,
                target.host,
                urlutil::path_escape(settings.normalized_path()),
                key,
                padding
            );
            set_header(&mut req.headers, header, &referer);
        }
        Placement::Cookie => req.cookies.push((key.to_owned(), padding)),
        Placement::Query => set_query(&mut req.query, key, &padding),
        // Settings validation restricts obfs placement to these four.
        _ => {
            return Err(Error::PlacementNotAllowed {
                field: "x-padding-placement",
            });
        }
    }
    Ok(())
}

/// Applies session/seq meta (mirrors `ApplyMetaToRequest`; empty values are
/// skipped by the references).
fn apply_meta(
    req: &mut PreparedRequest,
    settings: &XHttpSettings,
    session_id: &str,
    seq: Option<u64>,
) {
    if !session_id.is_empty() {
        match settings.session_placement() {
            Placement::Path => req.path = append_to_path(&req.path, session_id),
            Placement::Query => set_query(&mut req.query, settings.session_key(), session_id),
            Placement::Header => set_header(&mut req.headers, settings.session_key(), session_id),
            Placement::Cookie => {
                req.cookies
                    .push((settings.session_key().to_owned(), session_id.to_owned()));
            }
            _ => {}
        }
    }
    if let Some(seq) = seq {
        let seq_str = seq.to_string();
        match settings.seq_placement() {
            Placement::Path => req.path = append_to_path(&req.path, &seq_str),
            Placement::Query => set_query(&mut req.query, settings.seq_key(), &seq_str),
            Placement::Header => set_header(&mut req.headers, settings.seq_key(), &seq_str),
            Placement::Cookie => {
                req.cookies.push((settings.seq_key().to_owned(), seq_str));
            }
            _ => {}
        }
    }
}

/// Uplink data chunking for header/cookie placement: base64url-no-pad encoded
/// payload split into random-sized chunks (reference
/// `GetRequestHeaderWithPayload` / `GetRequestCookiesWithPayload`). The RNG is
/// consulted once per chunk, including the final (possibly short) chunk.
fn uplink_chunks(
    payload: &[u8],
    settings: &XHttpSettings,
    rng: &mut impl Rng,
) -> Result<Vec<String>> {
    let encoded = URL_SAFE_NO_PAD.encode(payload);
    let encoded = encoded.as_bytes();
    let mut chunks = Vec::new();
    let mut offset = 0;
    while offset < encoded.len() {
        let max_chunk = settings.uplink_chunk_size().rand(rng)? as usize;
        let end = (offset + max_chunk).min(encoded.len());
        // base64url is ASCII; from_utf8 is infallible here.
        chunks.push(
            String::from_utf8(encoded[offset..end].to_vec()).map_err(|_| Error::InvalidUtf8)?,
        );
        offset = end;
    }
    Ok(chunks)
}

/// Server-side session/seq extraction (mirrors `ExtractMetaFromRequest`),
/// used by the mock server and interop diagnostics. `request.path` is the
/// full request path; the configured base path prefix is stripped before
/// splitting.
pub fn extract_meta(settings: &XHttpSettings, request: &RequestView) -> (String, String) {
    let session_placement = settings.session_placement();
    let seq_placement = settings.seq_placement();

    let subpath: Vec<&str> =
        if session_placement == Placement::Path || seq_placement == Placement::Path {
            request
                .path
                .strip_prefix(settings.normalized_path())
                .unwrap_or("")
                .split('/')
                .collect()
        } else {
            Vec::new()
        };

    let mut path_part = 0usize;
    let mut session_id = String::new();
    let mut seq_str = String::new();

    match session_placement {
        Placement::Path => {
            if let Some(part) = subpath.get(path_part) {
                session_id = (*part).to_owned();
                path_part += 1;
            }
        }
        Placement::Query => {
            session_id = request
                .query_value(settings.session_key())
                .unwrap_or("")
                .to_owned();
        }
        Placement::Header => {
            session_id = request
                .header(settings.session_key())
                .unwrap_or("")
                .to_owned();
        }
        Placement::Cookie => {
            session_id = request
                .cookie(settings.session_key())
                .unwrap_or("")
                .to_owned();
        }
        _ => {}
    }

    match seq_placement {
        Placement::Path => {
            if let Some(part) = subpath.get(path_part) {
                seq_str = (*part).to_owned();
            }
        }
        Placement::Query => {
            seq_str = request
                .query_value(settings.seq_key())
                .unwrap_or("")
                .to_owned();
        }
        Placement::Header => {
            seq_str = request.header(settings.seq_key()).unwrap_or("").to_owned();
        }
        Placement::Cookie => {
            seq_str = request.cookie(settings.seq_key()).unwrap_or("").to_owned();
        }
        _ => {}
    }

    (session_id, seq_str)
}

/// Go `appendToPath`: append without doubling the separator.
fn append_to_path(path: &str, value: &str) -> String {
    if path.ends_with('/') {
        format!("{path}{value}")
    } else {
        format!("{path}/{value}")
    }
}

/// Go `http.Header.Set` semantics: replace all values of the name (exact
/// match; case normalization is a transport concern).
fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    headers.retain(|(k, _)| k != name);
    headers.push((name.to_owned(), value.to_owned()));
}

/// Go `url.Values.Set` semantics: drop all values of the key, append one.
fn set_query(query: &mut Vec<(String, String)>, key: &str, value: &str) {
    query.retain(|(k, _)| k != key);
    query.push((key.to_owned(), value.to_owned()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{XHttpOptions, XHttpSettings};
    use crate::test_rng::TestRng;

    fn default_options() -> XHttpOptions {
        XHttpOptions::default()
    }

    fn target() -> RequestTarget {
        RequestTarget {
            scheme: "https".to_string(),
            host: "example.com".to_string(),
        }
    }

    #[test]
    fn download_request_get_with_session_path_meta() {
        let settings = XHttpSettings::try_new(&default_options()).unwrap();
        let mut rng = TestRng::new(11);
        let req = prepare_download_request(&settings, &target(), "SESS123", &mut rng).unwrap();
        assert_eq!(req.method, "GET");
        // Default session placement is path; base path "/" gets a trailing
        // slash, then the session id appends.
        assert_eq!(req.path, "/SESS123");
        assert_eq!(req.body, BodyKind::Empty);
        // Default padding: query-in-header pseudo-Referer, no session in it.
        let referer = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Referer"))
            .expect("Referer header");
        assert!(referer.1.starts_with("https://example.com/?x_padding="));
        assert!(!referer.1.contains("SESS123"));
    }

    #[test]
    fn prepared_requests_carry_browser_masquerade_by_default() {
        // D-35: no UA in config → chrome masquerade applied to every request.
        let settings = XHttpSettings::try_new(&default_options()).unwrap();
        let mut rng = TestRng::new(31);
        let req = prepare_download_request(&settings, &target(), "S1", &mut rng).unwrap();
        let ua = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.as_str())
            .expect("User-Agent masquerade");
        assert!(ua.contains("Chrome/"), "ua: {ua}");
        assert!(
            req.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("sec-ch-ua"))
        );
        assert!(
            req.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-mode"))
        );

        let mut rng2 = TestRng::new(32);
        let up = prepare_stream_request(&settings, &target(), "S1", &mut rng2).unwrap();
        assert!(
            up.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        );
    }

    #[test]
    fn custom_user_agent_suppresses_masquerade() {
        // Reference parity: a custom UA value means no masquerade headers.
        let mut options = default_options();
        options
            .headers
            .insert("User-Agent".to_owned(), "MyCorp/1.0".to_owned());
        let settings = XHttpSettings::try_new(&options).unwrap();
        let mut rng = TestRng::new(41);
        let req = prepare_download_request(&settings, &target(), "S", &mut rng).unwrap();
        let ua = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(ua, "MyCorp/1.0");
        assert!(
            req.headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("sec-fetch-mode"))
        );
    }

    #[test]
    fn packet_request_body_placement() {
        let settings = XHttpSettings::try_new(&default_options()).unwrap();
        let mut rng = TestRng::new(22);
        let req =
            prepare_packet_request(&settings, &target(), "S", 7, b"payload", &mut rng).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, BodyKind::Bytes(b"payload".to_vec()));
        assert_eq!(req.path, "/S/7");
        // No grpc content type on packet requests.
        assert!(
            req.headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("Content-Type"))
        );
    }

    #[test]
    fn packet_request_seq_decimal() {
        let settings = XHttpSettings::try_new(&default_options()).unwrap();
        let mut rng = TestRng::new(1);
        let req = prepare_packet_request(&settings, &target(), "S", 42, b"", &mut rng).unwrap();
        assert_eq!(req.path, "/S/42");
    }

    #[test]
    fn stream_request_sets_grpc_content_type() {
        let settings = XHttpSettings::try_new(&default_options()).unwrap();
        let mut rng = TestRng::new(3);
        let req = prepare_stream_request(&settings, &target(), "S", &mut rng).unwrap();
        assert_eq!(req.body, BodyKind::Stream);
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("Content-Type") && v == "application/grpc")
        );
    }

    #[test]
    fn no_grpc_header_suppresses_content_type() {
        let opts = XHttpOptions {
            no_grpc_header: true,
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(4);
        let req = prepare_stream_request(&settings, &target(), "S", &mut rng).unwrap();
        assert!(
            req.headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("Content-Type"))
        );
    }

    #[test]
    fn stream_one_without_session_has_no_meta() {
        let settings = XHttpSettings::try_new(&default_options()).unwrap();
        let mut rng = TestRng::new(5);
        let req = prepare_stream_request(&settings, &target(), "", &mut rng).unwrap();
        // Path placement with empty session: no suffix appended.
        assert_eq!(req.path, "/");
    }

    #[test]
    fn header_data_placement_chunks_and_keys() {
        let opts = XHttpOptions {
            // Header placement requires explicit packet-up mode (reference
            // rule, enforced by settings validation).
            mode: "packet-up".to_string(),
            uplink_data_placement: "header".to_string(),
            uplink_data_key: "x-blob".to_string(),
            // Below the 64 minimum; settings validation clamps it to a fixed
            // 64, keeping the test deterministic.
            uplink_chunk_size: "4-4".to_string(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(6);
        // 200 bytes -> 268 base64url chars; with the (clamped) fixed 64-char
        // chunks: 64+64+64+64+12 = 5 chunks.
        let payload = vec![0u8; 200];
        let req = prepare_packet_request(&settings, &target(), "S", 0, &payload, &mut rng).unwrap();
        let data_headers: Vec<_> = req
            .headers
            .iter()
            .filter(|(k, _)| k.starts_with("x-blob-"))
            .collect();
        assert_eq!(data_headers.len(), 5);
        assert_eq!(data_headers[0].0, "x-blob-0");
        assert_eq!(data_headers[4].0, "x-blob-4");
        // Concatenation reproduces the base64url encoding.
        let joined: String = data_headers.iter().map(|(_, v)| v.as_str()).collect();
        assert_eq!(joined, URL_SAFE_NO_PAD.encode(&payload));
        assert_eq!(req.body, BodyKind::Empty);
    }

    #[test]
    fn cookie_data_placement_chunks_and_keys() {
        let opts = XHttpOptions {
            mode: "packet-up".to_string(),
            uplink_data_placement: "cookie".to_string(),
            uplink_chunk_size: "4-4".to_string(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(8);
        let req =
            prepare_packet_request(&settings, &target(), "S", 0, &[1, 2, 3], &mut rng).unwrap();
        // 3 bytes -> 4 base64url chars -> exactly one chunk.
        let data_cookies: Vec<_> = req
            .cookies
            .iter()
            .filter(|(k, _)| k.starts_with("x_data_"))
            .collect();
        assert_eq!(data_cookies.len(), 1);
        assert_eq!(data_cookies[0].0, "x_data_0");
        assert_eq!(data_cookies[0].1, URL_SAFE_NO_PAD.encode([1u8, 2, 3]));
    }

    #[test]
    fn query_meta_encodes_sorted() {
        let opts = XHttpOptions {
            session_placement: "query".to_string(),
            seq_placement: "query".to_string(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(9);
        let req = prepare_packet_request(&settings, &target(), "SID", 3, b"x", &mut rng).unwrap();
        // Default keys x_session/x_seq; wire form is sorted by key.
        let encoded = urlutil::encode_query(&req.query);
        assert!(encoded.contains("x_session=SID"));
        assert!(encoded.contains("x_seq=3"));
        assert!(encoded.find("x_seq").unwrap() < encoded.find("x_session").unwrap());
    }

    #[test]
    fn header_meta_uses_reference_keys() {
        let opts = XHttpOptions {
            session_placement: "header".to_string(),
            seq_placement: "header".to_string(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(10);
        let req = prepare_packet_request(&settings, &target(), "SID", 3, b"x", &mut rng).unwrap();
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k == "X-Session" && v == "SID")
        );
        assert!(req.headers.iter().any(|(k, v)| k == "X-Seq" && v == "3"));
    }

    #[test]
    fn extract_meta_path_placement() {
        let settings = XHttpSettings::try_new(&default_options()).unwrap();
        let request = RequestView {
            path: "/SESS/9".to_string(),
            ..Default::default()
        };
        let (session, seq) = extract_meta(&settings, &request);
        assert_eq!(session, "SESS");
        assert_eq!(seq, "9");
    }

    #[test]
    fn extract_meta_query_and_header_mix() {
        let opts = XHttpOptions {
            session_placement: "query".to_string(),
            seq_placement: "header".to_string(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let request = RequestView {
            path: "/".to_string(),
            query: vec![("x_session".to_string(), "QSID".to_string())],
            headers: vec![("X-Seq".to_string(), "12".to_string())],
            ..Default::default()
        };
        let (session, seq) = extract_meta(&settings, &request);
        assert_eq!(session, "QSID");
        assert_eq!(seq, "12");
    }

    #[test]
    fn append_to_path_no_double_slash() {
        assert_eq!(append_to_path("/a/", "b"), "/a/b");
        assert_eq!(append_to_path("/a", "b"), "/a/b");
    }

    #[test]
    fn configured_headers_carry_over() {
        let opts = XHttpOptions {
            headers: [("X-Test".to_string(), "v".to_string())].into(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(12);
        let req = prepare_download_request(&settings, &target(), "", &mut rng).unwrap();
        assert!(req.headers.iter().any(|(k, v)| k == "X-Test" && v == "v"));
    }

    #[test]
    fn config_query_flows_into_request() {
        let opts = XHttpOptions {
            path: "/base?ed=2048".to_string(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(13);
        let req = prepare_download_request(&settings, &target(), "", &mut rng).unwrap();
        assert_eq!(req.path, "/base/");
        assert!(req.query.contains(&("ed".to_string(), "2048".to_string())));
    }

    #[test]
    fn padding_method_tokenish_used_when_configured() {
        let opts = XHttpOptions {
            x_padding_obfs_mode: true,
            x_padding_method: "tokenish".to_string(),
            x_padding_placement: "header".to_string(),
            x_padding_header: "X-Custom".to_string(),
            x_padding_bytes: "50-50".to_string(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).unwrap();
        let mut rng = TestRng::new(14);
        let req = prepare_download_request(&settings, &target(), "", &mut rng).unwrap();
        let pad = req
            .headers
            .iter()
            .find(|(k, _)| k == "X-Custom")
            .expect("X-Custom header")
            .1
            .clone();
        // Tokenish: alphanumeric base62 + X/Z adjusters, Huffman length within
        // ±2 of 50.
        assert!(pad.bytes().all(|b| b.is_ascii_alphanumeric()));
        let encoded = crate::hpack::huffman_encode_length(pad.as_bytes());
        assert!((48..=52).contains(&encoded));
        assert!(
            !pad.bytes().all(|b| b == b'X'),
            "tokenish must not be plain repeat-x"
        );
    }
}
