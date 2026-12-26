//! Aeris REALITY transport layer (PROTO-01, stage 5).
//!
//! REALITY is a TLS 1.3-based protocol that masks proxy traffic as
//! normal HTTPS to a decoy destination. The client performs a TLS 1.3
//! handshake where the server authenticates via an HMAC-signed
//! ephemeral certificate, and the client embeds an authenticated
//! session ID inside the `ClientHello`.
//!
//! # Modules
//!
//! - [`auth`]: ECDH X25519 + HKDF-SHA256 → auth key derivation.
//! - [`session`]: AES-256-GCM seal/open of the session ID.
//! - [`verify`]: HMAC-SHA512 certificate verification (+ optional ML-DSA-65).
//! - [`config`]: REALITY configuration types.
//! - [`error`]: typed errors without secret leakage.
//! - [`dial`]: owned duplex tunnel for long-lived protocol sessions (A1).
//!
//! # Security notes
//!
//! - `#![forbid(unsafe_code)]` (enforced via `[lints.rust]` in Cargo.toml).
//! - All crypto via `aws-lc-rs` (D-30 invariant: no `ring` in runtime tree).
//! - Secrets are zeroized on drop where possible.
//! - Diagnostics reference field paths, never key material or short IDs.
//!
//! # References (clean room, D-26/D-29)
//!
//! - Xray-core `transport/internet/reality/reality.go` (server + client
//!   handshake semantics, baseline `f964526`).
//! - xray-rs `transport/internet/reality/reality.rs` (independent Rust
//!   implementation used as cross-check reference, MIT/Apache-2.0).
//! - No code copied; semantics re-derived and verified by vectors.

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod dial;
pub mod error;
pub mod handshake;
pub mod session;
pub mod stream;
pub mod transport;
pub mod verify;

pub use config::RealityConfig;
pub use dial::{RealityTunnel, reality_dial};
pub use error::Error;
pub use session::RealitySession;
pub use transport::{RealityVerifier, reality_exchange, recv_records, send_record};
pub use verify::{compute_cert_hmac, verify_cert_hmac};
