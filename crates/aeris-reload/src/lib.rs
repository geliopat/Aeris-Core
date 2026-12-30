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
//! - **R1 — core:** content hash ([`ContentHash`]), retry backoff
//!   ([`Backoff`]), Windows path semantics + home layout ([`paths`]), the
//!   vehicle trait + [`FileVehicle`] ([`vehicle`]), the ETag cache
//!   ([`cache`]).
//! - **R2 — orchestration:** fetcher lifecycle + pull scheduler
//!   ([`Fetcher`]) and the polling file watcher ([`watch`]).
//! - **R3 — HTTP delivery:** [`HttpVehicle`] on the locked hyper stack
//!   (timeout, ETag conditional requests, size limits, redirects, basic
//!   auth).
//! - **R4 (this cut) — schemas + integrations:** weak-typed provider
//!   schemas ([`schema`]), rule/proxy provider handles over [`Fetcher`]
//!   ([`provider`]) and the geo refresh/scheduler ([`geo`]).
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
pub mod fetch_dial;
pub mod fetcher;
pub mod geo;
pub mod hash;
pub mod http_vehicle;
pub mod paths;
pub mod provider;
pub mod schema;
#[cfg(test)]
mod test_support;
pub mod vehicle;
pub mod watch;

pub use backoff::Backoff;
pub use cache::{CacheError, EtagCache, EtagWithHash};
pub use fetch_dial::{FetchDialer, FetchStream};
pub use fetcher::{BoxError, BundleBuf, BundleReader, Fetcher, ParserFn, UpdateFn};
pub use geo::{
    DEFAULT_GEO_UPDATE_INTERVAL_HOURS, GeoError, GeoSettings, GeoUpdater, download_to_path,
    update_asn, update_geoip, update_geosite, update_mmdb,
};
pub use hash::ContentHash;
pub use http_vehicle::{HttpVehicle, HttpVehicleConfig, InReadCallback, InReadInfo};
pub use paths::{ErrNotSafePath, PathLayout};
pub use provider::{
    HealthCheckSettings, HttpWiring, ProviderError, ProxyPayloadParser, ProxyProviderHandle,
    RuleProviderHandle, RuleUpdateCallback, SubscriptionInfo, parse_proxy_provider,
    parse_rule_provider, parse_subscription_info,
};
pub use schema::{
    HealthCheckSchema, ParseIntError, ProxyProviderSchema, RuleProviderSchema, SchemaError,
    decode_proxy_provider, decode_rule_provider,
};
pub use vehicle::{
    DEFAULT_HTTP_TIMEOUT, FileVehicle, ReadOutcome, Vehicle, VehicleError, VehicleType,
};
pub use watch::{
    DEBOUNCE_QUIET, POLL_INTERVAL, Snapshot, WatchCallback, WatchFuture, watch_file,
    watch_file_with_baseline,
};
