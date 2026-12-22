//! Aeris XHTTP (splithttp) wire format — stage 5 core (PROTO-01).
//!
//! This crate implements the *wire format* of the XHTTP transport: session ID
//! generation, session/seq meta placement, xpadding (including the tokenish
//! HPACK-length adjustment), uplink data placement (body/header/cookie),
//! packet-up/stream-up/stream-one request preparation and the server-side
//! extraction counterpart used by the test mock server. It deliberately
//! contains **no HTTP transport**: the prepared requests are executed by the
//! transport layer (hyper for h1/h2; quinn+h3 per D-32) in later sub-items.
//!
//! # References (clean room, D-26/D-29)
//!
//! - Server-side protocol reference: Xray-core `transport/internet/splithttp`
//!   (baseline `900fb48`; the splithttp area is unchanged since `7f6bd90`).
//!   MPL-2.0; no code is copied — semantics were re-derived and are covered by
//!   cross-validation vectors against a Go oracle built from the reference.
//! - Client behaviour reference: Mihomo v1.19.35 (`af0c8cd6`)
//!   `transport/xhttp`. GPL-3.0; no code is copied. Where the references
//!   diverge on client-side behaviour (session ID defaults, uplink chunk
//!   sizes, query-in-path handling), the Mihomo client semantics win for
//!   config interpretation and the Xray semantics win for wire bytes; every
//!   divergence is documented in `docs/XHTTP-IMPLEMENTATION.md`.
//! - Approved config schema: `aeris-config` `xhttp-opts` (PR #27, 26 fields).
//!
//! # Deliberate deferrals
//!
//! - Browser masquerade default headers (`TryDefaultHeadersWith` in both
//!   references) belong to the fingerprint/masquerade stage together with
//!   `client-fingerprint` (see the `aeris-config` schema comment); this crate
//!   only carries the explicitly configured `headers`.
//! - XMUX connection pooling and `downloadSettings` orchestration are later
//!   sub-items; the `reuse-settings`/`download-settings` blocks are validated
//!   by `aeris-config` and consumed by the wiring layer.
//! - HTTP/3 transport is D-32 (stage 5, after the core).
//!
//! # Security notes
//!
//! - `#![forbid(unsafe_code)]`.
//! - Randomness comes from the OS CSPRNG via [`crate::rng::SystemRng`] (or an
//!   injected [`crate::rng::Rng`] for deterministic tests); range selection
//!   uses rejection sampling to stay unbiased.
//! - Error messages carry field paths only, never supplied values (the
//!   `aeris-config` convention: config values may contain secrets).

#![forbid(unsafe_code)]

pub mod browser;
pub mod config;
pub mod error;
pub mod mode;
pub mod placement;
pub mod range;
pub mod request;
pub mod rng;
pub mod session;
pub mod urlutil;
pub mod xpadding;

pub mod hpack;

pub use config::{XHttpOptions, XHttpSettings};
pub use error::{Error, Result};
pub use mode::{Mode, effective_mode};
pub use placement::Placement;
pub use range::Range;
pub use request::{BodyKind, PreparedRequest, RequestTarget};
pub use rng::{Rng, SystemRng};
pub use session::SessionIdGenerator;
pub use xpadding::PaddingMethod;

/// Deterministic test RNG (xorshift64*). Tests only; never wire it into
/// production code paths — production uses [`SystemRng`].
#[cfg(test)]
pub(crate) mod test_rng {
    use super::{Error, Rng};

    pub(crate) struct TestRng(u64);

    impl TestRng {
        pub(crate) fn new(seed: u64) -> Self {
            Self(seed | 1)
        }
    }

    impl Rng for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            for byte in dest {
                // xorshift64* step; one output byte per word keeps the stream
                // trivially reproducible across call shapes.
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = (self.0 >> 24) as u8;
            }
            Ok(())
        }
    }
}
