//! Placement vocabulary shared by session/seq meta, xpadding and uplink data.
//!
//! Reference: Xray `splithttp` placement constants and Mihomo
//! `transport/xhttp/config.go`. Parsing is case-sensitive: both references
//! switch on exact strings.

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Placement {
    /// URL path suffix (`/base/<session>/<seq>`).
    Path,
    /// URL query parameter.
    Query,
    /// HTTP header.
    Header,
    /// Cookie.
    Cookie,
    /// Query string embedded inside a header value (xpadding default:
    /// `Referer: <url>?x_padding=<pad>`).
    QueryInHeader,
    /// Raw request body (uplink data).
    Body,
    /// Uplink data: behave as [`Placement::Body`] (Xray config default).
    Auto,
}

impl Placement {
    /// Parses an exact-match placement name. Unknown values are rejected
    /// (fail-closed runtime; the `aeris-config` schema types these fields as
    /// plain strings, so enum validation lives here).
    pub fn parse(field: &'static str, value: &str) -> Result<Self> {
        match value {
            "path" => Ok(Self::Path),
            "query" => Ok(Self::Query),
            "header" => Ok(Self::Header),
            "cookie" => Ok(Self::Cookie),
            "queryInHeader" => Ok(Self::QueryInHeader),
            "body" => Ok(Self::Body),
            "auto" => Ok(Self::Auto),
            _ => Err(Error::InvalidPlacement { field }),
        }
    }

    /// The reference spelling of this placement.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::QueryInHeader => "queryInHeader",
            Self::Body => "body",
            Self::Auto => "auto",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trip() {
        for value in [
            "path",
            "query",
            "header",
            "cookie",
            "queryInHeader",
            "body",
            "auto",
        ] {
            let p = Placement::parse("f", value).unwrap();
            assert_eq!(p.as_str(), value);
        }
    }

    #[test]
    fn parse_is_case_sensitive_and_rejects_unknown() {
        assert!(Placement::parse("f", "Path").is_err());
        assert!(Placement::parse("f", "QUERYINHEADER").is_err());
        assert!(Placement::parse("f", "").is_err());
        assert!(Placement::parse("f", "queryInHeader ").is_err());
    }
}
