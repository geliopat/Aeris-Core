#![forbid(unsafe_code)]

//! Provider & geo-resource reload for Aeris-Core (stage 8, sub-item 4):
//! URL-backed rule/proxy providers and geo databases with local caching,
//! change detection, scheduled refresh and file watching.
//!
//! # Provenance
//!
//! Clean-room Rust implementation of the Mihomo reload semantics
//! (functional reference Mihomo v1.19.35, `af0c8cd6`, pinned in
//! `upstream/sources.json`; assembly reference: FlClashX build). Mirrored
//! surfaces: `component/resource` (fetcher/vehicle), `component/slowdown`
//! (backoff), `component/profile/cachefile` (ETag bucket), `constant/path`
//! (home layout) and the Windows path primitives from Go `path/filepath`
//! (no code copied; see docs/DECISIONS.md D-26).
//!
//! # Slice plan (stage 8 п.4)
//!
//! - **R1 (this cut) — core:** content hash ([`ContentHash`]), retry
//!   backoff ([`Backoff`]), Windows path semantics + home layout
//!   ([`paths`]), the vehicle trait + [`FileVehicle`] ([`vehicle`]), the
//!   ETag cache ([`cache`]).
//! - R2 — fetcher lifecycle + pull scheduler + file watching.
//! - R3 — HTTP vehicle (hyper stack, timeout, ETag conditional requests).
//! - R4 — provider schemas + integrations (rule-providers →
//!   `aeris-routing::compile_provider`, proxy-providers structural, geo
//!   refresh over [`paths`] accessors).
//! - R5 — oracle harness + documentation + production smoke.
//!
//! # Cross-cutting rules
//!
//! - No logging inside this crate: results travel through typed outcomes
//!   and errors; the integrating layers own observability.
//! - Fail closed on path/validation errors (AGENTS §4).
//! - Divergences from the reference are documented per module; the hash
//!   algorithm (blake2b-256 instead of MD5) and the cache storage (JSON +
//!   atomic replace instead of bbolt + msgpack) are internal details that
//!   never cross a compatibility boundary.

pub mod backoff;
pub mod cache;
pub mod hash;
pub mod paths;
pub mod vehicle;

pub use backoff::Backoff;
pub use cache::{CacheError, EtagCache, EtagWithHash};
pub use hash::ContentHash;
pub use paths::{ErrNotSafePath, PathLayout};
pub use vehicle::{
    DEFAULT_HTTP_TIMEOUT, FileVehicle, ReadOutcome, Vehicle, VehicleError, VehicleType,
};
