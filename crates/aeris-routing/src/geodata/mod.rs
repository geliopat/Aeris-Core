//! Geodata subsystem (stage 8, sub-item 3, slices B/C).
//!
//! Clean-room decoding of the Mihomo geodata formats that back the
//! `GEOIP`, `GEOSITE` and `IP-ASN` rule types (reference: Mihomo v1.19.35
//! `af0c8cd6`, `component/geodata` + `component/mmdb`; no code copied, see
//! docs/DECISIONS.md D-26/D-40).
//!
//! Two independent families:
//!
//! - **protobuf `.dat`** lists (`GeoIP.dat`, `GeoSite.dat`) — the schema in
//!   [`proto`]. Both reference loaders (`standard`, `memconservative`) read
//!   this same protobuf and differ only in decode strategy; Aeris decodes
//!   the whole list.
//! - **MaxMind DB** (`.mmdb`, `.metadb`) — the reader in [`mmdb`], used for
//!   `ASN.mmdb` and the geoip-mmdb variants (`geoip.metadb`,
//!   `Country.mmdb`).
//! - **RE2-subset regexes** — the matcher in [`regex`] for `GEOSITE`
//!   `Regex`-kind domains (hand-rolled per D-40; fail-closed outside the
//!   supported subset).
//! - **Zstandard frames** — the RFC 8878 decoder in [`zstd`] unwraps the
//!   `.mrs` rule-set envelopes (stage 8 sub-item 3 slice C; hand-rolled
//!   per D-40, no new dependencies).
//! - **MRS rule sets** — the envelope + succinct bodies reader in [`mrs`]
//!   (domain tries and IP CIDR sets) on top of [`zstd`].
//!
//! Decoding is pure CPU work over caller-supplied bytes (the engine stays
//! I/O-free, parity with the provider slice); file/HTTP vehicles are an
//! integration concern.
//!
//! The lookup indexes over the decoded lists and the resource bundle the
//! engine consumes live in [`index`] (slice B): [`GeoData`] carries the
//! injected resources; [`RuleChain::compile_with_geo`] validates geo rule
//! references against it (reference test-load parity) and the matchers
//! consult it per connection.

pub(crate) mod index;
mod mmdb;
mod mrs;
mod proto;
mod regex;
mod zstd;

pub use index::{GeoData, GeoIpIndexSet, GeoSiteIndexSet};
pub use mmdb::{Mmdb, MmdbError, MmdbMetadata, MmdbValue};
pub use mrs::{
    BEHAVIOR_CLASSICAL, BEHAVIOR_DOMAIN, BEHAVIOR_IPCIDR, MRS_MAGIC, MrsBody, MrsDecoded, MrsError,
    decode_mrs,
};
pub use proto::{
    GeoIpCidr, GeoIpEntry, GeoSiteDomain, GeoSiteDomainKind, GeoSiteEntry, GeodataError,
    decode_geoip_list, decode_geosite_list,
};
pub use regex::{Regex, RegexError};
pub use zstd::{DecodedFrame, FRAME_MAGIC, ZstdError, decode_frame};

#[cfg(test)]
pub(crate) use mmdb::test_builders;
