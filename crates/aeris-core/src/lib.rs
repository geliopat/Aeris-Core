//! C.7d3/C.7d4: the aeris-core library surface — the reusable
//! components the CLI binary and the threaded runtime consume.
//!
//! - [`tun_command`]: the `YAML → RawTunConfig → TunConfig → wiring →
//!   политика` derivation behind the `aeris tun plan` diagnostic.
//! - [`tun_pipeline`]: the synchronous payload pipeline bridging the
//!   TUN session layer and the proxy dialer (rule chain, group set and
//!   dialer injected); its runtime wiring landed with C.7d4.
//! - [`tun_runtime`]: the event loop (tick grid, idle reclamation,
//!   graceful shutdown) + the composition surfaces (the clock/pause
//!   injection, the AVTO occupied-names scan).
//! - [`tun_wg`]: the WireGuard tunnel bridge (parity A8.2 part 2) —
//!   the runtime driver of the connect-layer `WireGuardSession` in the
//!   TUN shape (owner decision 26.12): device frames → session TX,
//!   session RX → device write-back, the timer service on the tick
//!   grid under the `tun_runtime` discipline.
//!
//! The split keeps the binary a thin CLI over the library: the
//! pipeline and the runtime are public components of the crate
//! (reachable by the production composition and by integration
//! tests), not dead code awaiting a caller.

pub mod tun_bridge;
pub mod tun_command;
pub mod tun_pipeline;
pub mod tun_runtime;
pub mod tun_wg;
