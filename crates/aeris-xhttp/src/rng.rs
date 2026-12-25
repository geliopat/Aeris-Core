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
        // J (D-54 б3): the Entropy error branch is unreachable in practice —
        // getrandom always succeeds on supported Windows targets; kept
        // fail-closed for the type system.
        getrandom::fill(dest).map_err(|_| Error::Entropy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_rng_fills_bytes() {
        // Production entropy source: the OS CSPRNG fill succeeds and writes
        // the full buffer (two different sizes; an empty destination is a
        // no-op, not an error).
        let mut rng = SystemRng;
        let mut buf = [0u8; 64];
        rng.fill_bytes(&mut buf).unwrap();
        let mut small = [0u8; 1];
        rng.fill_bytes(&mut small).unwrap();
        let mut empty: [u8; 0] = [];
        rng.fill_bytes(&mut empty).unwrap();
    }
}
