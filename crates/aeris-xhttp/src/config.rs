//! Runtime settings: the validated, normalized view of `xhttp-opts`.
//!
//! [`XHttpOptions`] mirrors the approved config schema (`aeris-config`
//! `xhttp-opts`, PR #27 — 26 fields; the `reuse-settings` and
//! `download-settings` blocks are consumed by the wiring layer, not here).
//! [`XHttpSettings::try_new`] validates and normalizes once, fail-closed,
//! mirroring the reference validation (`infra/conf/transport_method.go`
//! `NewSplitHTTP` + Mihomo `transport/xhttp/config.go`):
//!
//! - unknown modes/placements/methods are rejected (the schema types these as
//!   plain strings; enum validation lives in the runtime, per the
//!   "schema validation is not runtime support" convention);
//! - `headers` must not contain `host` (case-insensitive);
//! - `uplink-data-placement` cookie/header require explicit `packet-up` mode
//!   (reference rule: with mode `auto` the reference rejects the combination);
//! - `uplink-http-method` GET requires explicit `packet-up` mode;
//! - `x-padding-bytes`, when present, must be strictly positive (the reference
//!   forbids disabling padding);
//! - `sc-max-each-post-bytes` / `sc-min-posts-interval-ms` upper bounds must
//!   be positive (Aeris is stricter than Xray here, matching Mihomo);
//! - session table/length validation lives in [`SessionIdGenerator`].
//!
//! Query-in-path handling follows the **Xray** semantics (split `path` at the
//! first `?`: path part normalized, query part carried as URL query) rather
//! than Mihomo's (path taken verbatim, `?` escaped into the path): the wire
//! peer is an Xray server, whose own normalization splits the query, and the
//! Xray client does the same. Divergences are documented in
//! `docs/XHTTP-IMPLEMENTATION.md`.

use std::collections::BTreeMap;

use crate::mode::{Mode, effective_mode};
use crate::placement::Placement;
use crate::range::Range;
use crate::session::SessionIdGenerator;
use crate::xpadding::PaddingMethod;
use crate::{Error, Result};

/// Raw `xhttp-opts` options (client-facing fields of the approved schema).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XHttpOptions {
    pub mode: String,
    pub path: String,
    pub host: String,
    pub headers: BTreeMap<String, String>,
    pub x_padding_bytes: String,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub session_table: String,
    pub session_length: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: String,
    pub sc_max_each_post_bytes: String,
    pub sc_min_posts_interval_ms: String,
    pub no_grpc_header: bool,
    pub max_receive_buffer_per_stream: Option<i64>,
}

/// Validated and normalized runtime settings.
#[derive(Debug, Clone)]
pub struct XHttpSettings {
    mode_spec: String,
    host: String,
    headers: BTreeMap<String, String>,
    normalized_path: String,
    config_query: String,
    x_padding_bytes: Range,
    x_padding_obfs_mode: bool,
    x_padding_key: String,
    x_padding_header: String,
    x_padding_placement: Placement,
    x_padding_method: PaddingMethod,
    uplink_http_method: String,
    session_placement: Placement,
    session_key: String,
    session_generator: SessionIdGenerator,
    seq_placement: Placement,
    seq_key: String,
    uplink_data_placement: Placement,
    uplink_data_key: String,
    uplink_chunk_size: Range,
    sc_max_each_post_bytes: Range,
    sc_min_posts_interval_ms: Range,
    no_grpc_header: bool,
    max_receive_buffer_per_stream: Option<i64>,
}

impl XHttpSettings {
    /// Validates and normalizes raw options (fail-closed).
    pub fn try_new(opts: &XHttpOptions) -> Result<Self> {
        // Mode spec: validate eagerly so later mode-conditional checks use a
        // known-good value.
        let mode_spec = opts.mode.as_str();
        if !matches!(
            mode_spec,
            "" | "auto" | "packet-up" | "stream-up" | "stream-one"
        ) {
            return Err(Error::InvalidMode);
        }

        // The Host header is derived from host/servername; the reference
        // rejects a configured `host` header.
        if opts.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(Error::HeaderHostConflict);
        }

        // xpadding bytes: default 100..1000; a present spec must be > 0.
        let x_padding_bytes = Range::parse("x-padding-bytes", &opts.x_padding_bytes, "100-1000")?;
        if !opts.x_padding_bytes.trim().is_empty()
            && (x_padding_bytes.from == 0 || x_padding_bytes.to == 0)
        {
            return Err(Error::RangeMustBePositive {
                field: "x-padding-bytes",
            });
        }

        // xpadding key/header defaults (reference config normalization).
        let x_padding_key = normalize_or(opts.x_padding_key.as_str(), "x_padding");
        let x_padding_header = normalize_or(opts.x_padding_header.as_str(), "X-Padding");

        // xpadding placement: only obfs mode consults the config value; the
        // enum is validated regardless (fail-closed).
        let x_padding_placement = match opts.x_padding_placement.as_str() {
            "" => Placement::QueryInHeader,
            "header" => Placement::Header,
            "query" => Placement::Query,
            "cookie" => Placement::Cookie,
            "queryInHeader" => Placement::QueryInHeader,
            _ => {
                return Err(Error::PlacementNotAllowed {
                    field: "x-padding-placement",
                });
            }
        };

        let x_padding_method = match opts.x_padding_method.as_str() {
            "" | "repeat-x" => PaddingMethod::RepeatX,
            "tokenish" => PaddingMethod::Tokenish,
            _ => {
                return Err(Error::InvalidPaddingMethod {
                    field: "x-padding-method",
                });
            }
        };

        // Uplink data placement: "" → body (Xray GetNormalizedUplinkDataPlacement
        // returns PlacementBody for empty); cookie/header only with explicit
        // packet-up mode (reference rule).
        let uplink_data_placement = Placement::parse(
            "uplink-data-placement",
            if opts.uplink_data_placement.is_empty() {
                "body"
            } else {
                &opts.uplink_data_placement
            },
        )?;
        match uplink_data_placement {
            Placement::Body | Placement::Auto => {}
            Placement::Cookie | Placement::Header => {
                if mode_spec != "packet-up" {
                    return Err(Error::PlacementNotAllowed {
                        field: "uplink-data-placement",
                    });
                }
            }
            _ => {
                return Err(Error::PlacementNotAllowed {
                    field: "uplink-data-placement",
                });
            }
        }

        // Uplink HTTP method: "" → POST, upper-cased; GET only with explicit
        // packet-up mode.
        let uplink_http_method = if opts.uplink_http_method.is_empty() {
            "POST".to_string()
        } else {
            let method = opts.uplink_http_method.to_ascii_uppercase();
            if method == "GET" && mode_spec != "packet-up" {
                return Err(Error::UplinkMethodNotAllowed);
            }
            method
        };

        // Session/seq placements: "" → path; path/cookie/header/query only.
        let session_placement = parse_meta_placement("session-placement", &opts.session_placement)?;
        let seq_placement = parse_meta_placement("seq-placement", &opts.seq_placement)?;

        // Key defaults per placement (reference: header → X-Session/X-Seq;
        // cookie/query → x_session/x_seq; path → unused).
        let session_key = meta_key(
            &opts.session_key,
            session_placement,
            "X-Session",
            "x_session",
        );
        let seq_key = meta_key(&opts.seq_key, seq_placement, "X-Seq", "x_seq");

        // Session generator (validates table/length combination).
        let session_generator = SessionIdGenerator::new(&opts.session_table, &opts.session_length)?;

        // Uplink data key defaults: non-body placements get reference defaults.
        let uplink_data_key =
            if uplink_data_placement != Placement::Body && opts.uplink_data_key.is_empty() {
                if uplink_data_placement == Placement::Cookie {
                    "x_data".to_string()
                } else {
                    "X-Data".to_string()
                }
            } else {
                opts.uplink_data_key.clone()
            };

        // scMaxEachPostBytes: default 1000000; bounds must be positive.
        let sc_max_each_post_bytes = Range::parse(
            "sc-max-each-post-bytes",
            &opts.sc_max_each_post_bytes,
            "1000000",
        )?;
        if sc_max_each_post_bytes.from == 0 || sc_max_each_post_bytes.to == 0 {
            return Err(Error::RangeMustBePositive {
                field: "sc-max-each-post-bytes",
            });
        }

        // Uplink chunk size: "0" (or absent) → per-placement defaults; an
        // explicit range with min < 64 is raised to 64 (reference rule).
        let chunk_parsed = Range::parse("uplink-chunk-size", &opts.uplink_chunk_size, "0")?;
        let uplink_chunk_size = if chunk_parsed.to == 0 {
            match uplink_data_placement {
                Placement::Cookie => Range {
                    from: 2 * 1024,
                    to: 3 * 1024,
                },
                // Mihomo uses KiB for the header default (3..4 KiB); Xray uses
                // KB (3..4 KB). Client reference wins; divergence documented.
                Placement::Header => Range {
                    from: 3 * 1024,
                    to: 4 * 1024,
                },
                _ => sc_max_each_post_bytes,
            }
        } else {
            let mut r = chunk_parsed;
            if r.from < 64 {
                r.from = 64;
                if r.to < 64 {
                    r.to = 64;
                }
            }
            r
        };

        // scMinPostsIntervalMs: default 30; upper bound must be positive
        // (Mihomo rule). A zero lower bound is allowed and means "no
        // throttling" (Xray only sleeps when From > 0).
        let sc_min_posts_interval_ms = Range::parse(
            "sc-min-posts-interval-ms",
            &opts.sc_min_posts_interval_ms,
            "30",
        )?;
        if sc_min_posts_interval_ms.to == 0 {
            return Err(Error::RangeMustBePositive {
                field: "sc-min-posts-interval-ms",
            });
        }

        // Path/query normalization (Xray GetNormalizedPath/GetNormalizedQuery).
        let (path_part, query_part) = match opts.path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (opts.path.as_str(), ""),
        };
        let mut normalized_path = path_part.to_string();
        if normalized_path.is_empty() || !normalized_path.starts_with('/') {
            normalized_path.insert(0, '/');
        }
        if (session_placement == Placement::Path || seq_placement == Placement::Path)
            && !normalized_path.ends_with('/')
        {
            normalized_path.push('/');
        }

        Ok(Self {
            mode_spec: mode_spec.to_string(),
            host: opts.host.clone(),
            headers: opts.headers.clone(),
            config_query: query_part.to_string(),
            normalized_path,
            x_padding_bytes,
            x_padding_obfs_mode: opts.x_padding_obfs_mode,
            x_padding_key,
            x_padding_header,
            x_padding_placement,
            x_padding_method,
            uplink_http_method,
            session_placement,
            session_key,
            session_generator,
            seq_placement,
            seq_key,
            uplink_data_placement,
            uplink_data_key,
            uplink_chunk_size,
            sc_max_each_post_bytes,
            sc_min_posts_interval_ms,
            no_grpc_header: opts.no_grpc_header,
            max_receive_buffer_per_stream: opts.max_receive_buffer_per_stream,
        })
    }

    /// Resolves the effective mode for a dial (see [`effective_mode`]).
    pub fn effective_mode(&self, has_reality: bool, has_download_settings: bool) -> Result<Mode> {
        effective_mode(&self.mode_spec, has_reality, has_download_settings)
    }

    pub fn mode_spec(&self) -> &str {
        &self.mode_spec
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    /// Normalized base path (leading slash; trailing slash when session/seq
    /// use path placement).
    pub fn normalized_path(&self) -> &str {
        &self.normalized_path
    }

    /// Raw query carried by the configured path (Xray semantics: split at the
    /// first `?`).
    pub fn config_query(&self) -> &str {
        &self.config_query
    }

    pub fn x_padding_bytes(&self) -> &Range {
        &self.x_padding_bytes
    }

    pub fn x_padding_obfs_mode(&self) -> bool {
        self.x_padding_obfs_mode
    }

    pub fn x_padding_key(&self) -> &str {
        &self.x_padding_key
    }

    pub fn x_padding_header(&self) -> &str {
        &self.x_padding_header
    }

    pub fn x_padding_placement(&self) -> Placement {
        self.x_padding_placement
    }

    pub fn x_padding_method(&self) -> PaddingMethod {
        self.x_padding_method
    }

    pub fn uplink_http_method(&self) -> &str {
        &self.uplink_http_method
    }

    pub fn session_placement(&self) -> Placement {
        self.session_placement
    }

    pub fn session_key(&self) -> &str {
        &self.session_key
    }

    pub fn session_generator(&self) -> &SessionIdGenerator {
        &self.session_generator
    }

    pub fn seq_placement(&self) -> Placement {
        self.seq_placement
    }

    pub fn seq_key(&self) -> &str {
        &self.seq_key
    }

    /// Normalized uplink data placement (`Auto` behaves as [`Placement::Body`
    /// `]).
    pub fn uplink_data_placement(&self) -> Placement {
        self.uplink_data_placement
    }

    pub fn uplink_data_key(&self) -> &str {
        &self.uplink_data_key
    }

    pub fn uplink_chunk_size(&self) -> &Range {
        &self.uplink_chunk_size
    }

    pub fn sc_max_each_post_bytes(&self) -> &Range {
        &self.sc_max_each_post_bytes
    }

    pub fn sc_min_posts_interval_ms(&self) -> &Range {
        &self.sc_min_posts_interval_ms
    }

    pub fn no_grpc_header(&self) -> bool {
        self.no_grpc_header
    }

    pub fn max_receive_buffer_per_stream(&self) -> Option<i64> {
        self.max_receive_buffer_per_stream
    }
}

fn normalize_or(value: &str, default: &str) -> String {
    if value.is_empty() {
        default.to_string()
    } else {
        value.to_string()
    }
}

/// Session/seq placement parsing: path/cookie/header/query only.
fn parse_meta_placement(field: &'static str, value: &str) -> Result<Placement> {
    let placement = Placement::parse(field, if value.is_empty() { "path" } else { value })?;
    match placement {
        Placement::Path | Placement::Cookie | Placement::Header | Placement::Query => Ok(placement),
        _ => Err(Error::PlacementNotAllowed { field }),
    }
}

/// Reference key defaults per placement.
fn meta_key(
    configured: &str,
    placement: Placement,
    header_default: &str,
    cookie_query_default: &str,
) -> String {
    if !configured.is_empty() {
        return configured.to_string();
    }
    match placement {
        Placement::Header => header_default.to_string(),
        Placement::Cookie | Placement::Query => cookie_query_default.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_references() {
        let s = XHttpSettings::try_new(&XHttpOptions::default()).unwrap();
        assert_eq!(s.normalized_path(), "/");
        assert_eq!(s.config_query(), "");
        assert_eq!(s.uplink_http_method(), "POST");
        assert_eq!(s.session_placement(), Placement::Path);
        assert_eq!(s.seq_placement(), Placement::Path);
        assert_eq!(s.uplink_data_placement(), Placement::Body);
        assert_eq!(s.x_padding_method(), PaddingMethod::RepeatX);
        assert_eq!(s.x_padding_placement(), Placement::QueryInHeader);
        assert!((100..=1000).contains(&s.x_padding_bytes().from));
        assert_eq!(s.x_padding_bytes().to, 1000);
        assert_eq!(
            (
                s.sc_max_each_post_bytes().from,
                s.sc_max_each_post_bytes().to
            ),
            (1_000_000, 1_000_000)
        );
        assert_eq!(
            (
                s.sc_min_posts_interval_ms().from,
                s.sc_min_posts_interval_ms().to
            ),
            (30, 30)
        );
        // Body/auto default chunk size mirrors scMaxEachPostBytes.
        assert_eq!(s.uplink_chunk_size(), s.sc_max_each_post_bytes());
        assert!(!s.no_grpc_header());
        assert_eq!(s.max_receive_buffer_per_stream(), None);
    }

    #[test]
    fn path_normalization() {
        // No leading slash.
        let s = XHttpSettings::try_new(&XHttpOptions {
            path: "abc".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.normalized_path(), "/abc/"); // path placement adds trailing slash
        // Query split (Xray semantics).
        let s = XHttpSettings::try_new(&XHttpOptions {
            path: "/base?ed=2048".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.normalized_path(), "/base/");
        assert_eq!(s.config_query(), "ed=2048");
        // Query placement: no trailing slash.
        let s = XHttpSettings::try_new(&XHttpOptions {
            path: "/base".into(),
            session_placement: "query".into(),
            seq_placement: "query".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.normalized_path(), "/base");
    }

    #[test]
    fn key_defaults_per_placement() {
        let s = XHttpSettings::try_new(&XHttpOptions {
            session_placement: "header".into(),
            seq_placement: "query".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.session_key(), "X-Session");
        assert_eq!(s.seq_key(), "x_seq");
        // Explicit keys win.
        let s = XHttpSettings::try_new(&XHttpOptions {
            session_placement: "query".into(),
            session_key: "custom".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.session_key(), "custom");
    }

    #[test]
    fn rejects_bad_mode_and_host_header() {
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                mode: "nope".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::InvalidMode
        );
        let mut headers = BTreeMap::new();
        headers.insert("Host".to_string(), "evil".to_string());
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                headers,
                ..Default::default()
            })
            .unwrap_err(),
            Error::HeaderHostConflict
        );
    }

    #[test]
    fn data_placement_mode_constraints() {
        // cookie/header data placement requires explicit packet-up.
        let err = XHttpSettings::try_new(&XHttpOptions {
            uplink_data_placement: "cookie".into(),
            ..Default::default() // mode "" != "packet-up"
        })
        .unwrap_err();
        assert_eq!(
            err,
            Error::PlacementNotAllowed {
                field: "uplink-data-placement"
            }
        );

        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_data_placement: "cookie".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.uplink_data_key(), "x_data");
        assert_eq!(
            (s.uplink_chunk_size().from, s.uplink_chunk_size().to),
            (2048, 3072)
        );

        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_data_placement: "header".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.uplink_data_key(), "X-Data");
        assert_eq!(
            (s.uplink_chunk_size().from, s.uplink_chunk_size().to),
            (3072, 4096)
        );

        // Invalid placement value.
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                uplink_data_placement: "path".into(),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn uplink_method_constraints() {
        // GET requires explicit packet-up.
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                uplink_http_method: "get".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::UplinkMethodNotAllowed
        );
        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_http_method: "get".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.uplink_http_method(), "GET");
        // Arbitrary methods upper-case (reference has no method enum).
        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_http_method: "put".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.uplink_http_method(), "PUT");
    }

    #[test]
    fn padding_validation() {
        // Present spec must be positive (reference: "cannot be disabled").
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                x_padding_bytes: "0".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::RangeMustBePositive {
                field: "x-padding-bytes"
            }
        );
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                x_padding_bytes: "100-0".into(),
                ..Default::default()
            })
            .is_err()
        );
        // Valid spec passes.
        let s = XHttpSettings::try_new(&XHttpOptions {
            x_padding_bytes: "50-60".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!((s.x_padding_bytes().from, s.x_padding_bytes().to), (50, 60));
        // Bad method/placement rejected.
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                x_padding_method: "gzip".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                x_padding_placement: "path".into(),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn sc_ranges_must_be_positive() {
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                sc_max_each_post_bytes: "0".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::RangeMustBePositive {
                field: "sc-max-each-post-bytes"
            }
        );
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                sc_min_posts_interval_ms: "0".into(),
                ..Default::default()
            })
            .is_err()
        );
        // Zero lower bound with positive upper bound is allowed (no throttle / partial range).
        let s = XHttpSettings::try_new(&XHttpOptions {
            sc_min_posts_interval_ms: "0-30".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            (
                s.sc_min_posts_interval_ms().from,
                s.sc_min_posts_interval_ms().to
            ),
            (0, 30)
        );
    }

    #[test]
    fn chunk_size_min_raised_to_64() {
        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_data_placement: "header".into(),
            uplink_chunk_size: "10-20".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            (s.uplink_chunk_size().from, s.uplink_chunk_size().to),
            (64, 64)
        );
        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_data_placement: "header".into(),
            uplink_chunk_size: "10-500".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            (s.uplink_chunk_size().from, s.uplink_chunk_size().to),
            (64, 500)
        );
    }

    #[test]
    fn effective_mode_integration() {
        let s = XHttpSettings::try_new(&XHttpOptions::default()).unwrap();
        assert_eq!(s.effective_mode(false, false).unwrap(), Mode::PacketUp);
        assert_eq!(s.effective_mode(true, false).unwrap(), Mode::StreamOne);
        assert_eq!(s.effective_mode(true, true).unwrap(), Mode::StreamUp);
    }

    #[test]
    fn mode_spec_accepts_every_reference_spelling() {
        // Every accepted spelling round-trips through mode_spec(); explicit
        // modes are not rewritten by validation.
        for mode in ["", "auto", "packet-up", "stream-up", "stream-one"] {
            let s = XHttpSettings::try_new(&XHttpOptions {
                mode: mode.into(),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(s.mode_spec(), mode);
        }
    }

    #[test]
    fn malformed_range_fields_fail_closed() {
        // Every range-parsed field rejects garbage with InvalidRange.
        for field in [
            "x-padding-bytes",
            "uplink-chunk-size",
            "sc-max-each-post-bytes",
        ] {
            let opts = XHttpOptions {
                x_padding_bytes: if field == "x-padding-bytes" {
                    "abc".into()
                } else {
                    Default::default()
                },
                uplink_chunk_size: if field == "uplink-chunk-size" {
                    "1-2-3".into()
                } else {
                    Default::default()
                },
                sc_max_each_post_bytes: if field == "sc-max-each-post-bytes" {
                    "-1".into()
                } else {
                    Default::default()
                },
                ..Default::default()
            };
            assert!(
                XHttpSettings::try_new(&opts).is_err(),
                "field {field} must reject garbage"
            );
        }
        // x-padding-bytes "0-100": upper bound positive, lower zero → rejected.
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                x_padding_bytes: "0-100".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::RangeMustBePositive {
                field: "x-padding-bytes"
            }
        );
        // sc-max-each-post-bytes "1000-0": inverted ranges are caught by
        // Range::parse first (InvalidRange), before the positivity check.
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                sc_max_each_post_bytes: "1000-0".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::InvalidRange {
                field: "sc-max-each-post-bytes"
            }
        );
        // "0-0" passes the parse (not inverted) and fails positivity.
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                sc_max_each_post_bytes: "0-0".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::RangeMustBePositive {
                field: "sc-max-each-post-bytes"
            }
        );
        // sc-min-posts-interval-ms garbage fails too.
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                sc_min_posts_interval_ms: "1x2".into(),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn x_padding_key_header_defaults_and_overrides() {
        // Defaults (reference normalization).
        let s = XHttpSettings::try_new(&XHttpOptions::default()).unwrap();
        assert_eq!(s.x_padding_key(), "x_padding");
        assert_eq!(s.x_padding_header(), "X-Padding");
        assert!(!s.x_padding_obfs_mode());
        // Explicit values win.
        let s = XHttpSettings::try_new(&XHttpOptions {
            x_padding_key: "tok".into(),
            x_padding_header: "X-Tok".into(),
            x_padding_obfs_mode: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.x_padding_key(), "tok");
        assert_eq!(s.x_padding_header(), "X-Tok");
        assert!(s.x_padding_obfs_mode());
    }

    #[test]
    fn x_padding_placement_accepts_every_reference_spelling() {
        // "" and "queryInHeader" both normalize to QueryInHeader; header,
        // query and cookie pass through unchanged.
        let cases = [
            ("", Placement::QueryInHeader),
            ("queryInHeader", Placement::QueryInHeader),
            ("header", Placement::Header),
            ("query", Placement::Query),
            ("cookie", Placement::Cookie),
        ];
        for (value, expected) in cases {
            let s = XHttpSettings::try_new(&XHttpOptions {
                x_padding_placement: value.into(),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(s.x_padding_placement(), expected, "value {value:?}");
        }
        // Case-sensitive rejection (reference switches on exact strings).
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                x_padding_placement: "Header".into(),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn x_padding_method_tokenish_accepted() {
        let s = XHttpSettings::try_new(&XHttpOptions {
            x_padding_method: "tokenish".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.x_padding_method(), PaddingMethod::Tokenish);
        assert_eq!(s.x_padding_method().as_str(), "tokenish");
        assert_eq!(PaddingMethod::RepeatX.as_str(), "repeat-x");
    }

    #[test]
    fn uplink_data_placement_auto_and_body_accepted() {
        // "auto" behaves as body and needs no packet-up mode.
        let s = XHttpSettings::try_new(&XHttpOptions {
            uplink_data_placement: "auto".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.uplink_data_placement(), Placement::Auto);
        // Explicit "body" likewise.
        let s = XHttpSettings::try_new(&XHttpOptions {
            uplink_data_placement: "body".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.uplink_data_placement(), Placement::Body);
        // Configured keys are kept even for non-body placements.
        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_data_placement: "cookie".into(),
            uplink_data_key: "my-data".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.uplink_data_key(), "my-data");
        // query/queryInHeader are not valid uplink placements.
        for value in ["query", "queryInHeader"] {
            assert_eq!(
                XHttpSettings::try_new(&XHttpOptions {
                    uplink_data_placement: value.into(),
                    ..Default::default()
                })
                .unwrap_err(),
                Error::PlacementNotAllowed {
                    field: "uplink-data-placement"
                },
                "value {value:?}"
            );
        }
    }

    #[test]
    fn uplink_data_placement_unknown_value_fails_at_parse() {
        // Values outside the placement vocabulary never reach the
        // mode-conditional check: Placement::parse rejects them first
        // (case-sensitive, fail-closed). Covers the `?` propagation
        // edge of the parse call in try_new.
        for value in ["Path", "garbage", "query InHeader"] {
            assert_eq!(
                XHttpSettings::try_new(&XHttpOptions {
                    uplink_data_placement: value.into(),
                    ..Default::default()
                })
                .unwrap_err(),
                Error::InvalidPlacement {
                    field: "uplink-data-placement"
                },
                "value {value:?}"
            );
        }
    }

    #[test]
    fn meta_placement_rejects_non_meta_values() {
        // body/auto/queryInHeader are invalid for session/seq placement; the
        // error carries the wire field name (hyphenated).
        for (field, value_field) in [
            ("session-placement", "session_placement"),
            ("seq-placement", "seq_placement"),
        ] {
            for value in ["body", "auto", "queryInHeader"] {
                let opts = XHttpOptions {
                    session_placement: if value_field == "session_placement" {
                        value.into()
                    } else {
                        Default::default()
                    },
                    seq_placement: if value_field == "seq_placement" {
                        value.into()
                    } else {
                        Default::default()
                    },
                    ..Default::default()
                };
                assert_eq!(
                    XHttpSettings::try_new(&opts).unwrap_err(),
                    Error::PlacementNotAllowed { field },
                    "{field}={value:?}"
                );
            }
        }
        // Cookie placement for seq gets the cookie/query key default.
        let s = XHttpSettings::try_new(&XHttpOptions {
            seq_placement: "cookie".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.seq_key(), "x_seq");
    }

    #[test]
    fn session_generator_errors_propagate_from_settings() {
        // Table/length validation errors surface through try_new.
        assert_eq!(
            XHttpSettings::try_new(&XHttpOptions {
                session_table: "таблица".into(),
                ..Default::default()
            })
            .unwrap_err(),
            Error::SessionTableNonAscii
        );
        assert!(
            XHttpSettings::try_new(&XHttpOptions {
                session_table: "ab".into(),
                session_length: "10-10".into(),
                ..Default::default()
            })
            .is_err()
        );
        // The generator itself is reachable from settings.
        let s = XHttpSettings::try_new(&XHttpOptions::default()).unwrap();
        let id = s
            .session_generator()
            .generate(&mut crate::test_rng::TestRng::new(1))
            .unwrap();
        assert_eq!(id.len(), 32);
    }

    #[test]
    fn chunk_size_passthrough_when_above_minimum() {
        // Explicit chunk sizes with from >= 64 pass through unchanged.
        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_chunk_size: "100-200".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            (s.uplink_chunk_size().from, s.uplink_chunk_size().to),
            (100, 200)
        );
        // Exactly at the boundary: from == 64 stays.
        let s = XHttpSettings::try_new(&XHttpOptions {
            mode: "packet-up".into(),
            uplink_chunk_size: "64-64".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            (s.uplink_chunk_size().from, s.uplink_chunk_size().to),
            (64, 64)
        );
    }

    #[test]
    fn path_edge_cases() {
        // Path already starts with '/' and ends with '/', query placement:
        // no trailing-slash push.
        let s = XHttpSettings::try_new(&XHttpOptions {
            path: "/base/".into(),
            session_placement: "query".into(),
            seq_placement: "query".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.normalized_path(), "/base/");
        // Path placement with a path already ending in '/': no doubling.
        let s = XHttpSettings::try_new(&XHttpOptions {
            path: "/base/".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.normalized_path(), "/base/");
        // Only the first '?' splits: later '?' stay in the query part.
        let s = XHttpSettings::try_new(&XHttpOptions {
            path: "/a?b=1?c=2".into(),
            session_placement: "query".into(),
            seq_placement: "query".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.normalized_path(), "/a");
        assert_eq!(s.config_query(), "b=1?c=2");
        // Empty path with query placement stays "/" (leading slash inserted,
        // no trailing push).
        let s = XHttpSettings::try_new(&XHttpOptions {
            path: "?ed=1".into(),
            session_placement: "query".into(),
            seq_placement: "query".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.normalized_path(), "/");
        assert_eq!(s.config_query(), "ed=1");
    }

    #[test]
    fn scalar_getters_reflect_options() {
        let opts = XHttpOptions {
            host: "cdn.example.net".into(),
            headers: [("X-A".to_string(), "1".to_string())].into(),
            no_grpc_header: true,
            max_receive_buffer_per_stream: Some(4096),
            ..Default::default()
        };
        let s = XHttpSettings::try_new(&opts).unwrap();
        assert_eq!(s.host(), "cdn.example.net");
        assert_eq!(s.headers().get("X-A").map(String::as_str), Some("1"));
        assert!(s.no_grpc_header());
        assert_eq!(s.max_receive_buffer_per_stream(), Some(4096));
        // Default options: no receive-buffer cap, grpc header enabled.
        let s = XHttpSettings::try_new(&XHttpOptions::default()).unwrap();
        assert_eq!(s.host(), "");
        assert!(s.headers().is_empty());
        assert!(!s.no_grpc_header());
        assert_eq!(s.max_receive_buffer_per_stream(), None);
    }
}
