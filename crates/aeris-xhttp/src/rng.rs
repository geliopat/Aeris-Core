//! Entropy abstraction. All randomization in the wire format (session IDs,
//! padding lengths, chunk sizes) is injected, which keeps the codec fully
//! deterministic under test and the production source auditable.

use crate::{Error, Result};

/// A random byte source. Implementations must provide OS-quality randomness
/// in production; tests inject deterministic sources.
pub trait Rng {
    /// Fills `dest` with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()>;
}

/// Production entropy: the OS CSPRNG via `getrandom` (fail-closed on error).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRng;

impl Rng for SystemRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        getrandom::fill(dest).map_err(|_| Error::Entropy)
    }
}
