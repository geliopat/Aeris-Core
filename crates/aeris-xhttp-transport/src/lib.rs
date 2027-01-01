//! Aeris XHTTP transport: HTTP/1.1 + HTTP/2 client execution of prepared
//! XHTTP requests, with XMUX connection pooling and downloadSettings
//! orchestration (D-32 stage 5, sub-item 2).
//!
//! This crate is the **execution layer** for `aeris-xhttp` (which prepares
//! transport-agnostic `PreparedRequest` values). It owns the HTTP client
//! lifecycle: connection pooling, TLS handshake, request serialization and
//! response parsing.
//!
//! # References (clean room, D-26/D-29)
//!
//! - Xray-core `transport/internet/splithttp/dialer.go` (XMUX manager,
//!   downloadSettings second client) and `hub.go` (server-side dispatcher).
//! - Mihomo `transport/xhttp/reuse.go` (ReuseManager, reuseEntry lifecycle)
//!   and `client.go` (NewTransport, ALPN negotiation).
//! - No code is copied; semantics were re-derived and are covered by
//!   cross-validation vectors against the reference (PR #30).
//!
//! # Security notes
//!
//! - `#![forbid(unsafe_code)]`.
//! - TLS via `aeris-tls` (rustls + aws-lc-rs, system trust store, fail-closed).
//! - Connection pooling respects `maxConcurrency`/`maxConnections` bounds
//!   (fail-closed rejection when pool is exhausted).
//! - Secrets (session IDs, padding values) are never logged.

#![forbid(unsafe_code)]

pub mod client;
pub mod download;
pub mod h2_chromium;
/// Персистентная h2-сессия (паритет-фоллоу-аут 4б): стримы-обмены
/// мультиплексируются по одному долгоживущему соединению.
pub mod h2_persistent;
pub mod h3;
pub mod stream;
pub mod xmux;

pub use client::{HttpClient, HttpClientConfig, build_http_request};
pub use download::{DownloadOrchestrator, DownloadSettingsConfig};
pub use h2_persistent::H2PersistentSession;
pub use h3::{
    H3Client, H3ClientConfig, H3Downlink, H3Guard, H3SessionKeepAlive, H3StreamSession,
    StreamUpSessionH3,
};
pub use stream::{BoxedBody, BytesBody, StreamBody, StreamUpSessionH2, UplinkGuard, box_body};
pub use xmux::{XmuxConfig, XmuxManager, XmuxPermit};
