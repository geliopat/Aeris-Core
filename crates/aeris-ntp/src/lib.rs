//! # aeris-ntp — SNTP clock synchronization (parity A3)
//!
//! Parity slice for the mihomo `ntp` surface (inventory: PARITY
//! `VMess` «NTP-время», срез A3). Clean room (D-26): semantics read from
//! `metacubex/mihomo` (`ntp/time.go`, `ntp/ntp/service.go`) and
//! `metacubex/sing/common/ntp` (SNTP client, Vickers-derived) — no code
//! ported.
//!
//! ## Model (mihomo parity)
//!
//! A process-global nanosecond offset ([`offset`]): `now_unix() =
//! system clock + offset`. Protocol consumers (`VMess` auth timestamp,
//! `REALITY` session-ID timestamp) read through [`offset::now_unix`]; with
//! the default zero offset the result is byte-identical to the bare system
//! clock, so behaviour without a running service never changes.
//!
//! ## Modules
//!
//! - [`offset`]: the atomic offset store + `now_unix()` (floor semantics,
//!   Go `time.Time.Unix()` parity).
//! - [`sntp`]: pure wire semantics — request layout (the random
//!   `TransmitTime` quirk), Q32.32 fixed-point arithmetic with the
//!   reference's exact rounding, offset/RTT formulas.
//! - [`exchange`]: one UDP SNTP exchange with the 5-second deadline.
//! - [`service`]: the sync loop — immediate first update + interval ticks,
//!   3 attempts per update, stop resets the offset to 0.
//!
//! ## Deliberate divergences (documented, D-36 discipline)
//!
//! - `Response.Validate()` exists in the reference package but the mihomo
//!   service never calls it — Aeris matches (no validation).
//! - `WriteToSystem` (mihomo `syncSystemTime`) is OUT OF SCOPE of this
//!   slice: elevation + system state mutation belongs to the service
//!   runtime stage.
//! - `DialerProxy` (routing the NTP query through a proxy): the
//!   exchange-path seam landed with 12-6c ([`path::NtpPath`] +
//!   [`path::UdpPath`] + [`service::spawn_with_path`]) — the CHAINED
//!   implementation rides the «document → node templates + TLS»
//!   composition (P3-E territory, stages 4-5); the documented
//!   injection point is `spawn_with_path`. The machine-side refusal
//!   while the composition has not landed rides the core owner
//!   (`aeris-core::ntp_runtime` — honest refusal beats a silent
//!   direct fallback).
//! - The reference dials a fresh UDP connection per exchange; Aeris owns
//!   the socket for the service lifetime (observable behaviour identical:
//!   SNTP is stateless; the deadline semantics differ imperceptibly —
//!   per-operation absolute deadline vs whole-exchange timeout).

#![forbid(unsafe_code)]

pub mod error;
pub mod exchange;
pub mod offset;
pub mod path;
pub mod service;
pub mod sntp;

pub use error::NtpError;
pub use exchange::{EXCHANGE_TIMEOUT, exchange, exchange_with};
pub use offset::{get_offset_nanos, now_unix, set_offset};
pub use path::{NtpPath, UdpPath};
pub use service::{NtpHandle, NtpServiceConfig, UpdateInfo, spawn, spawn_with_path};
pub use sntp::{MSG_LEN, Response, build_request, from_ntp_time, parse_response, to_ntp_time};
