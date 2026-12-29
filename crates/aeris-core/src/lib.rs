//! C.7d3/C.7d4: the aeris-core library surface — the reusable
//! components the CLI binary and the threaded runtime consume.
//!
//! - [`assembly`]: the config→routing adapter (11-1a, D-45) — the
//!   document surfaces (chain, rule-provider set, sub-rule sets, group
//!   set) assembled with the ordering discipline (enabled user rules
//!   first), the deferral reports (provider vehicles, group fields) and
//!   the geodata injection point.
//! - [`core_root`]: the lifecycle composition root (11-1b, P3-E) —
//!   the independent VPN/DNS/DPI cycles (SPEC §4:43), the serialized
//!   operations (ARCHITECTURE §1), the per-module state machine and
//!   the best-effort shutdown discipline; the module seams ride the
//!   D-54 injections (the production implementations gate on Windows
//!   inside the module).
//! - [`vpn_session_builder`]: the production VPN session assembly
//!   (11-1c, P3-E) — the config → TUN derivation → RoutePlan →
//!   interface/WFP plan surfaces behind the injected host probes, the
//!   module-inputs feed (contract decision 1) and the Windows runtime
//!   probe resolution.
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
//! - [`tun_wg_command`]: the `aeris tun wg FILE PROXY` command layer
//!   (parity A8.4, owner decision 26.12) — the diagnostic foreground
//!   run of the tunnel profile over [`tun_wg`] with the graceful stop
//!   discipline (duration watchdog + console handler).
//! - [`log`]: the kernel log channel (C.7e e-2, the minimal OBS-01
//!   subset): typed levels, the bounded buffer with the drop counter,
//!   the redaction hook, the backend attach point, and the Wintun
//!   bridge guard (the single `set_logger` call in the tun
//!   composition).
//! - [`zapret_outbound`]: the ZAPRET-outbound bridge (10g-2, D-g1) —
//!   the core→dpi edge: the engine assembly from the D-55 `zapret:`
//!   schema, the RawSink implementation (verdict → injection), the
//!   engine loop over the injected transport seam and the
//!   DlogSink→log binding (D2).
//! - [`zapret_divert`]: the WinDivert transport adapter (10g-3а,
//!   D-g8..D-g13) — the concrete `PacketTransport` over the WinDivert
//!   boundary (the FFI edge the bridge deferred here): the open/recv/
//!   send parity (darkmagic.c), the impostor loop guard and the
//!   port abstraction for the deterministic tests.
//! - [`zapret_runtime`]: the DPI runtime composition (10g-3б-1,
//!   D-g21) — the thread that owns the engine (the Rc-clock
//!   discipline — !Send) and drives the step grid on the slice
//!   cadence (D-g19), with the boot-time clocks (D-g20) and the
//!   per-step diagnostics snapshot.
//!
//! The split keeps the binary a thin CLI over the library: the
//! pipeline and the runtime are public components of the crate
//! (reachable by the production composition and by integration
//! tests), not dead code awaiting a caller.

mod console_ctrl;
// 10g-3б-1 (D-g20): the boot-time clock source — consumed solely by
// the capture runtime (Windows-only); NO non-Windows stub (the
// console_ctrl precedent keeps the crate cross-compilable).
#[cfg(windows)]
mod boot_clock;
// 11-1a (D-45): the config→routing adapter — the document→chain/
// provider/group assembly for the stage-11 runtime composition
// (platform-neutral: pure data mapping, no I/O — the tun_pipeline
// precedent).
pub mod assembly;
// 11-1b (P3-E): the lifecycle composition root — the independent
// VPN/DNS/DPI cycles (SPEC §4:43), the operation serialization
// (ARCHITECTURE §1), the state machine + the best-effort shutdown
// discipline. Platform-neutral core (the seams ride the D-54
// injections); the production module implementations gate on Windows
// inside the module (the zapret_runtime module-gate precedent).
pub mod core_root;
pub mod log;
pub mod tun_bridge;
pub mod tun_command;
pub mod tun_pipeline;
pub mod tun_runtime;
pub mod tun_session;
pub mod tun_wg;
pub mod tun_wg_command;
// 11-1c (P3-E): the production VPN session assembly — the config →
// RoutePlan → interface/WFP plan surfaces behind the injected host
// probes (the pure assembly stays platform-neutral, D-54; the
// if_index/AppId/IPv6 probe resolution gates on Windows inside the
// module — the core_root production-section precedent).
pub mod vpn_session_builder;
pub mod zapret_outbound;
// 10g-3б-3 (D-g16 AMENDED): the alignment diagnostic — the honest
// overlap report between the kill-switch plane and the DPI capture
// plane («тихое пересечение запрещено»). Platform-neutral: every
// input is neutral data (the tun_pipeline/zapret_outbound precedent).
pub mod zapret_alignment;
// 10g-4а (D-g23): the concrete probe transport — HTTPS-over-DIRECT
// through the core DNS (the ProbeTransport seam of aeris-dpi, decision
// D1). Platform-neutral: the sync diagnostic class (std sockets +
// rustls + aeris-dns wire; no FFI, no runtime ownership — the
// tun_pipeline/zapret_alignment precedent).
pub mod zapret_probe;
// 10g-3а (D-g8): the WinDivert transport adapter — the FFI edge rides
// the windows-only boundary crate (the aeris-wintun consumption
// precedent); the bridge module stays platform-neutral.
#[cfg(windows)]
pub mod zapret_divert;
// 10g-6а (D-g28..D-g32): the core-service singleton guard — the
// dedup mutex + the open serialization + the `--wf-save` writer
// (the module-level unsafe discipline — the boot_clock precedent;
// the runtime composition consumes them around the capture open).
#[cfg(windows)]
pub mod zapret_singleton;
// 10g-3б-1 (D-g21): the DPI runtime composition — the thread that
// owns the engine (the Rc-clock discipline — !Send; born on the
// thread) and drives the step grid on the slice cadence (D-g19).
#[cfg(windows)]
pub mod zapret_runtime;
// 10g-4в (D-g25): the lifecycle bridge — the concrete CandidateTransport
// over ZapretRuntime (per-candidate engine restart) + the headless
// escalation-cycle API (the core bridge owns the cycle execution —
// escalation.rs:67-72). Windows-gated: the bridge restarts the
// WinDivert-backed engine per candidate.
#[cfg(windows)]
pub mod zapret_lifecycle;
