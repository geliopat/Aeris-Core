#![forbid(unsafe_code)]

//! Verified TLS foundation for Aeris (CORE-04).
//!
//! This crate establishes the TLS layer that later protocol stages (VLESS/
//! REALITY, stage 5) build on. It intentionally stops at a verified TLS
//! channel over any [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] stream
//! (the tokio-rustls model); it does not open sockets and does not depend on
//! `aeris-transport` internals. Wiring TLS onto the transport's owned sockets
//! is stage 5 work.
//!
//! Scope of this stage (see docs/DECISIONS.md D-30):
//! - TLS client/server configuration over rustls with the `aws-lc-rs` backend.
//! - Certificate verification against the Windows system trust store
//!   (`rustls-native-certs`), matching the Mihomo reference behaviour.
//! - The ML-KEM post-quantum key-encapsulation primitive is available through
//!   the `aws-lc-rs` backend and `prefer-post-quantum`; the REALITY protocol
//!   that consumes it lands in stage 5.
//!
//! No custom cryptography is implemented here (SPECIFICATION): only the pinned,
//! audited rustls / aws-lc-rs / rustls-native-certs stack is used.

use std::fmt;
use std::io;

use rustls::ClientConfig;

/// A TLS error that never carries secret material.
///
/// The underlying rustls / IO errors are described, but certificate contents,
/// keys and handshake secrets are never formatted into messages (AGENTS §2,
/// SPECIFICATION §7). This mirrors the typed-error discipline of
/// `aeris-transport`.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
}

#[derive(Debug)]
enum ErrorKind {
    /// The platform trust store could not be read or yielded no usable roots.
    TrustStore(String),
    /// The underlying IO operation failed.
    Io(io::Error),
}

impl Error {
    fn trust_store(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::TrustStore(msg.into()),
        }
    }
    fn io(err: io::Error) -> Self {
        Self {
            kind: ErrorKind::Io(err),
        }
    }

    /// A short, stable, non-secret description of the failure category.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self.kind {
            ErrorKind::TrustStore(_) => "trust-store",
            ErrorKind::Io(_) => "io",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::TrustStore(m) => write!(f, "trust store error: {m}"),
            ErrorKind::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ErrorKind::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::io(err)
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Build a [`ClientConfig`] that verifies peer certificates against the
/// Windows system trust store.
///
/// This is the trust model for stage 4: the OS-managed root store is the source
/// of trust, matching the Mihomo reference client behaviour. Verification is
/// fail-closed: if the store cannot be read or yields no usable roots, this
/// returns an error rather than silently disabling verification.
///
/// The `aws-lc-rs` crypto provider and `prefer-post-quantum` are selected by the
/// pinned rustls features (see Cargo.toml). No ALPN is configured here;
/// protocol negotiation is a later-stage concern.
pub fn system_client_config() -> Result<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();

    // An empty usable root set is a hard failure (fail-closed), not a fallback.
    // Individual parse errors are tolerated: one malformed store entry must not
    // block an otherwise valid trust store. Errors carry no secret material and
    // are not logged (AGENTS §2).
    if loaded.certs.is_empty() {
        return Err(Error::trust_store(
            "platform trust store yielded no usable root certificates",
        ));
    }

    let mut added = 0usize;
    for cert in loaded.certs {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return Err(Error::trust_store(
            "no platform root certificate could be added to the verifier store",
        ));
    }

    // Explicitly select the aws-lc-rs crypto provider (D-30). Using
    // `builder_with_provider` rather than the deprecated `builder()` makes the
    // backend choice auditable in code rather than relying on feature defaults.
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_kind_is_stable_and_non_secret() {
        let e = Error::trust_store("boom");
        assert_eq!(e.kind(), "trust-store");
        // Display must not leak the placeholder into a secret-shaped string;
        // it only names the category and the (non-secret) description.
        assert!(e.to_string().contains("trust store"));
    }

    #[test]
    fn io_error_source_is_preserved() {
        use std::error::Error as _;
        let io_err = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        let e = Error::io(io_err);
        assert_eq!(e.kind(), "io");
        assert!(e.source().is_some());
    }
}
