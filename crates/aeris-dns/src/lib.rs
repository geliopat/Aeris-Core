//! Aeris DNS slice (stage 7, DNS-01/02/04 first cut): typed DNS wire
//! format, transport chain (UDP/TCP/DoH/DoT), TTL + negative cache, and a
//! resilient client that falls through blocked transports. Policy routing
//! (nameserver-policy, fallback-filter) and Fake-IP (DNS-03) build on top;
//! DPI uses the same rules per D-38 (no separate DNS contour).

pub mod bootstrap;
pub mod cache;
pub mod client;
pub mod dnssec;
pub mod doh_h2;
pub mod doh_h3;
pub mod doq;
pub mod fakeip;
pub mod fakestore;
pub mod orchestrator;
pub mod policy;
pub mod quic_sniff;
pub mod rebind;
pub mod sniffer;
pub mod stamps;
mod tls;
pub mod transports;
pub mod wire;

pub use bootstrap::{BootstrapAddress, BootstrapError, BootstrapResolver, resolve_endpoint};
pub use orchestrator::{OrchestratedResolver, OrchestratorError, TlsConfigProvider};
pub use policy::{
    DnsPolicy, EndpointKind, FallbackFilter, PolicyError, PolicyRule, RawDnsConfig, ResolutionPlan,
    ResolverEndpoint, parse_endpoint,
};
pub use quic_sniff::{INITIAL_SALT, QuicInitialInfo, QuicSniffError, sniff_quic_initial};
pub use rebind::{RebindGuard, guard_response, is_private_addr};

pub use cache::{DnsCache, NEGATIVE_TTL_SECS};
pub use client::{DnsClient, DnsResolveError, build_client};
pub use dnssec::{
    DnsKey, DnssecStatus, RawRecord, Rrsig, RrsigHeader, Sections, TrustAnchor,
    canonical_name_wire, canonical_rr_for_rrsig, dnskey_rdata, ds_digest, key_tag, not_expired,
    parse_dnskey, parse_rrsig_header, parse_sections, root_anchors, validate_message,
    validate_sections, verify_rrset_signature, verify_signature,
};
pub use doh_h2::DohH2Transport;
pub use doh_h3::DohH3Transport;
pub use doq::DoqTransport;
pub use fakeip::{DEFAULT_FAKE_IP_TTL, FakeIpEngine, OWNER_FAKE_IP_RANGE, parse_range};
pub use fakestore::{FakeIpStore, FakeIpStoreError};
pub use sniffer::{SniffError, SniffResult, sniff_http_host, sniff_tls_sni};
pub use stamps::parse_stamp;
pub use transports::{
    DnsTransport, DnsTransportError, DohTransport, DotTransport, TcpTransport, UdpTransport,
};
pub use wire::encode_query_do;
pub use wire::{
    DnsResponse, DnsWireError, Qtype, Record, RecordData, encode_query, encode_query_ecs, first_a,
    first_aaaa, first_addr, parse_response,
};
