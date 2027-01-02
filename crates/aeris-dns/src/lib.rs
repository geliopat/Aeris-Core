//! Aeris DNS slice (stage 7, DNS-01/02/04 first cut): typed DNS wire
//! format, transport chain (UDP/TCP/DoH/DoT), TTL + negative cache, and a
//! resilient client that falls through blocked transports. Policy routing
//! (nameserver-policy, fallback-filter) and Fake-IP (DNS-03) build on top;
//! DPI uses the same rules per D-38 (no separate DNS contour).
//!
//! Stage 7 remainder (P3-A, DNS runtime): the full reference endpoint
//! scheme set (`system`/`dhcp://`/`rcode://`/`udp://`/`tcp://`/`http://`),
//! the OS hosts file layer with reference gates, enhanced-mode config
//! wiring (fake-ip range/TTL from config), EDNS0 plain queries with the
//! TC=1 → TCP retry rule, and synthetic rcode answers.
#![warn(unsafe_code)]

pub mod bootstrap;
pub mod cache;
pub mod client;
pub mod dhcp;
pub mod dnssec;
pub mod doh_h2;
pub mod doh_h3;
pub mod doq;
pub mod ech;
pub mod fakeip;
pub mod fakestore;
pub mod hosts_file;
pub mod mapping;
pub mod orchestrator;
pub mod platform;
pub mod policy;
pub mod quic_sniff;
pub mod rebind;
pub mod sniffer;
pub mod stamps;
pub mod system;
mod tls;
pub mod transports;
pub mod wire;

pub use bootstrap::{
    BootstrapAddress, BootstrapError, BootstrapResolver, BootstrapServer, resolve_endpoint,
};
pub use dhcp::{DHCP_TIMEOUT, DHCP_TTL, DhcpError, DhcpResolver};
pub use ech::{EchResolveError, resolve_ech_config, resolve_ech_config_over};
pub use hosts_file::{CACHE_MAX_AGE, HostsFile, system_hosts_enabled};
pub use orchestrator::{
    EndpointRouter, OrchestratedResolver, OrchestratorError, TlsConfigProvider,
};
pub use platform::{AdapterInfo, PlatformError};
pub use policy::{
    DEFAULT_FAKE_IP_RANGE, DnsMode, DnsPolicy, EndpointKind, FallbackFilter, FallbackIpMatcher,
    FallbackPolicy, HostValue, PolicyError, PolicyKind, PolicyRule, RESPECT_RULES_SENTINEL,
    RawDnsConfig, ResolutionPlan, ResolverEndpoint, parse_endpoint,
};
pub use quic_sniff::{INITIAL_SALT, QuicInitialInfo, QuicSniffError, sniff_quic_initial};
pub use rebind::{RebindGuard, guard_response, is_private_addr};
pub use system::{SYSTEM_DNS_FLUSH_TIME, SystemResolver};

pub use cache::{DnsCache, NEGATIVE_TTL_SECS, PREFETCH_WINDOW_SECS, STALE_WINDOW_SECS};
pub use client::{DnsClient, DnsResolveError, build_client};
pub use dnssec::{
    ChainValidator, ChainVerdict, DnsKey, DnssecFetchError, DnssecFetcher, DnssecStatus, RawRecord,
    Rrsig, RrsigHeader, Sections, TrustAnchor, canonical_name_wire, canonical_rr_for_rrsig,
    dnskey_rdata, ds_digest, key_tag, not_expired, parse_dnskey, parse_rrsig_header,
    parse_sections, root_anchors, validate_chain_to_root, validate_message, validate_sections,
    verify_rrset_signature, verify_signature,
};
pub use doh_h2::DohH2Transport;
pub use doh_h3::DohH3Transport;
pub use doq::DoqTransport;
pub use fakeip::{DEFAULT_FAKE_IP_TTL, FakeIpEngine, OWNER_FAKE_IP_RANGE, parse_range};
pub use fakestore::{FakeIpStore, FakeIpStoreError};
pub use mapping::HostMapping;
pub use sniffer::{SniffError, SniffResult, sniff_http_host, sniff_tls_sni};
pub use stamps::parse_stamp;
pub use transports::{
    DEFAULT_DOH_PATH, DnsTransport, DnsTransportError, DohPlainTransport, DohTransport,
    DotTransport, TcpTransport, UdpTransport, doh_plain_query, doh_query, dot_query, tcp_query,
};
pub use wire::encode_query_do;
pub use wire::{
    DnsQuery, DnsResponse, DnsWireError, Qtype, Record, RecordData, advertised_udp_size,
    encode_query, encode_query_ecs, encode_query_plain, encode_rcode_response, encode_response,
    encode_response_udp, first_a, first_aaaa, first_addr, parse_query, parse_response,
};
