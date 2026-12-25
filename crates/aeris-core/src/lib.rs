//! C.7d3: the aeris-core library surface — the reusable components the
//! CLI binary and (from C.7d4) the threaded runtime consume.
//!
//! - [`tun_command`]: the `YAML → RawTunConfig → TunConfig → wiring →
//!   политика` derivation behind the `aeris tun plan` diagnostic.
//! - [`tun_pipeline`]: the synchronous payload pipeline bridging the
//!   TUN session layer and the proxy dialer (rule chain, group set and
//!   dialer injected); its runtime wiring lands with C.7d4.
//!
//! The split keeps the binary a thin CLI over the library: the
//! pipeline is a public component of the crate (reachable by the d4
//! runtime and by integration tests), not dead code awaiting a caller.

pub mod tun_command;
pub mod tun_pipeline;
