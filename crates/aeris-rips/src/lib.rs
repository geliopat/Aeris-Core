//! `aeris-rips` - own native user-space RIPS stack core (TUN-01/TUN-02,
//! ROADMAP stage 9, slice C.3).
//!
//! Slice C.3 (25.12) delivers the pure-logic IP layer of the stack:
//! IPv4/IPv6 header parsing and validation, IPv4 options, IPv6
//! extension-header chain walking, IP fragment reassembly (IPv4 +
//! IPv6, Linux-parity limits), and prefix routing (longest-prefix
//! match). The transport layer (TCP CUBIC/BBR3, UDP, ICMP) joins in
//! C.4; device integration and MTU application join in C.7.
//! D-71 (01.01, п.1(б) срез 1): the UDP TRANSPORT (the per-flow
//! datagram machine, единый путь System/Rips/Mixed) joins here as
//! [`udp_transport`] — migrated 1:1 from `aeris_tun::udp_flow`
//! (C.7c), no semantic change.
//!
//! Reference basis (clean-room semantics research, pinned revisions -
//! semantics/RFC behaviour only, no code copied from Apache-2.0
//! sources):
//! - Mihomo `af0c8cd6` (v1.19.35): the product-side consumer of the
//!   stack behaviour.
//! - sing-tun `28b73db26483ea2360c2890c510d1737fc4bf5cc` (v0.4.30):
//!   `internal/gtcpip/header/ipv4.go`, `ipv6.go`,
//!   `ipv6_extension_headers.go`, `ipv6_fragment.go` - header field
//!   layout, validation bounds, option grammar.
//! - gvisor `e2cbcd6e74001f78951025900d9b3fee1664d6c2`
//!   (metacubex fork): `pkg/tcpip/network/ipv4`, `.../ipv6`,
//!   `.../internal/fragmentation` - fragment reassembly algorithm
//!   (hole model), Linux-parity limits (reassemble timeout 30s/60s,
//!   4MiB/3MiB memory thresholds), extension-header processing rules.
//! - RFC primaries: 791 (IPv4), 2460/8200 (IPv6), 815 (reassembly
//!   security), 4963/6946 (fragmentation updates, atomic fragments),
//!   1071 (one's complement checksum), 4291 (IPv6 addressing).
//!
//! Aeris mapping per D-04 (as amended): the gvisor/mips lineage is
//! replaced by this own native Rust stack; the MIPS comparison stays
//! obligatory at stage 9 (C.6, TUN-01/D-26).
//!
//! # Security posture
//!
//! `#![forbid(unsafe_code)]` (D-35). Fail-closed validation at every
//! parsing boundary (D-35): malformed input yields typed errors, never
//! panics; fragment reassembly drops the whole datagram on any
//! overlap/conflict (RFC 8200 section 4.5 parity, Linux-parity for
//! IPv4). No secrets are logged (there is no logging in this crate).
//!
//! # Determinism
//!
//! The fragment reassembly table is clock-agnostic: the caller injects
//! monotonic milliseconds into [`fragment::Fragmentation::process`] and
//! [`fragment::Fragmentation::evict_expired`], which keeps timeout
//! behaviour fully deterministic in tests (D-54 depth).

#![forbid(unsafe_code)]

pub mod checksum;
pub mod congestion;
pub mod engine;
pub mod error;
pub mod fragment;
pub mod icmp4;
pub mod icmp6;
pub mod ipv4;
pub mod ipv6;
pub mod ipv6_ext;
pub mod keepalive;
pub mod ndp;
pub mod ndp_options;
pub mod rcv;
pub mod route;
pub mod rto;
pub mod sack;
pub mod seqnum;
pub mod state;
pub mod tcp;
pub mod timer;
pub mod udp;
pub mod udp_transport;
pub mod xmit;

pub use error::RipsError;
