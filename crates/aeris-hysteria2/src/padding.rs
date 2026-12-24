//! Wire padding generation (reference `core/internal/protocol/padding.go`).
//!
//! The reference fills padding with `math/rand` from the half-open range
//! `[Min, Max)` over the charset `[a-zA-Z0-9]` (62 chars). Aeris sources the
//! same distribution from the injected [`Rng`] (CSPRNG in production) —
//! strictly stronger entropy, wire-compatible: the reference server only
//! bounds-checks the padding LENGTH, never the characters.
//!
//! Uniform integers come from rejection sampling over CSPRNG bytes
//! (unbiased; `rand.Intn` in the reference is uniform too).

use crate::{Error, ErrorKind, Result, Rng};

/// Padding charset (reference `paddingChars`): `[a-zA-Z0-9]`, 62 chars.
const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Half-open padding range `[Min, Max)` (reference `padding` struct).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingSpec {
    /// Inclusive lower bound of the generated length.
    pub min: usize,
    /// Exclusive upper bound of the generated length.
    pub max: usize,
}

/// Auth request/response padding (reference `authRequestPadding` /
/// `authResponsePadding`): `[256, 2048)`.
pub const AUTH_PADDING: PaddingSpec = PaddingSpec {
    min: 256,
    max: 2048,
};
/// TCP request padding (reference `tcpRequestPadding`): `[64, 512)`.
pub const TCP_REQUEST_PADDING: PaddingSpec = PaddingSpec { min: 64, max: 512 };
/// TCP response padding (reference `tcpResponsePadding`): `[128, 1024)`.
pub const TCP_RESPONSE_PADDING: PaddingSpec = PaddingSpec {
    min: 128,
    max: 1024,
};

impl PaddingSpec {
    /// Generate a padding of length in `[min, max)` with random charset
    /// bytes (reference `padding.String`).
    ///
    /// Fails closed when the spec is degenerate (`max <= min`).
    pub fn generate(self, rng: &mut dyn Rng) -> Result<Vec<u8>> {
        if self.max <= self.min {
            return Err(Error::new(
                ErrorKind::InvalidFrame,
                "degenerate padding spec",
            ));
        }
        let span = self.max - self.min;
        let extra = uniform_below(span, rng)?;
        let len = self.min + extra;
        let mut out = vec![0u8; len];
        for byte in out.iter_mut() {
            let idx = uniform_below(PADDING_CHARS.len(), rng)?;
            *byte = PADDING_CHARS[idx];
        }
        Ok(out)
    }
}

/// Uniform integer in `[0, bound)` via rejection sampling over CSPRNG bytes.
///
/// `bound` must be ≥ 1. Uses the smallest byte-width `k` with `2^k >= bound`,
/// masks to `k` bits and rejects values `>= bound` (expected iterations < 2;
/// unbiased — no modulo bias).
///
/// `pub(crate)`: переиспользуется gecko-обфускацией (число чанков, padLen —
/// безотбрацовая выборка вместо модульной в референсе).
pub(crate) fn uniform_below(bound: usize, rng: &mut dyn Rng) -> Result<usize> {
    debug_assert!(bound >= 1);
    if bound <= 1 {
        return Ok(0);
    }
    // Smallest k with 2^k >= bound.
    let bits = usize::BITS - (bound - 1).leading_zeros();
    let byte_width = usize::try_from(bits).expect("bits fits usize").div_ceil(8);
    let mask = if bits >= usize::BITS {
        usize::MAX
    } else {
        (1usize << bits) - 1
    };
    let mut buf = [0u8; 8];
    loop {
        if byte_width <= 8 {
            rng.fill_random(&mut buf[..byte_width])?;
        } else {
            // bound > 2^64 is impossible for usize on supported targets, but
            // keep the path total: fill everything.
            rng.fill_random(&mut buf)?;
        }
        let mut value = 0usize;
        for &b in &buf[..byte_width.min(8)] {
            value = (value << 8) | usize::from(b);
        }
        value &= mask;
        if value < bound {
            return Ok(value);
        }
        // Rejected: resample (rejection sampling keeps the distribution uniform).
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic test Rng: a seeded LCG (xorshift64*) — enough entropy
    /// structure for boundary/distribution checks without CSPRNG overhead.
    struct LcgRng(u64);

    impl Rng for LcgRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for b in buf.iter_mut() {
                // xorshift64* step.
                let mut x = self.0;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.0 = x;
                *b = x.wrapping_mul(0x2545_F491_4F6C_DD1D) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn lengths_within_half_open_range() {
        for spec in [AUTH_PADDING, TCP_REQUEST_PADDING, TCP_RESPONSE_PADDING] {
            let mut rng = LcgRng(0x1234_5678_9abc_def0);
            for _ in 0..200 {
                let pad = spec.generate(&mut rng).unwrap();
                assert!(
                    pad.len() >= spec.min && pad.len() < spec.max,
                    "length {} outside [{}, {})",
                    pad.len(),
                    spec.min,
                    spec.max
                );
            }
        }
    }

    #[test]
    fn charset_only() {
        let mut rng = LcgRng(0xffff_eeee_dddd_cccc);
        for spec in [AUTH_PADDING, TCP_REQUEST_PADDING, TCP_RESPONSE_PADDING] {
            let pad = spec.generate(&mut rng).unwrap();
            for &b in &pad {
                assert!(
                    PADDING_CHARS.contains(&b),
                    "byte {b:#04x} outside padding charset"
                );
            }
        }
    }

    #[test]
    fn known_spec_exact_bounds() {
        // TCP_REQUEST_PADDING: [64, 512) — минимальная и максимальная длины
        // недостижимы точно (half-open), но 64 и 511 достижимы.
        let spec = TCP_REQUEST_PADDING;
        let mut rng = LcgRng(42);
        let mut saw_min = false;
        let mut saw_max_minus_1 = false;
        for _ in 0..5000 {
            let len = spec.generate(&mut rng).unwrap().len();
            saw_min |= len == 64;
            saw_max_minus_1 |= len == 511;
        }
        assert!(saw_min, "никогда не генерировалась длина 64");
        assert!(saw_max_minus_1, "никогда не генерировалась длина 511");
    }

    #[test]
    fn degenerate_spec_fails() {
        let mut rng = LcgRng(1);
        let bad = PaddingSpec { min: 10, max: 10 };
        assert_eq!(
            bad.generate(&mut rng).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
        let bad2 = PaddingSpec { min: 10, max: 5 };
        assert_eq!(
            bad2.generate(&mut rng).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
    }

    #[test]
    fn uniform_below_is_unbiased_at_edges() {
        // bound=1 → всегда 0; bound=256 → все байты встречаются (покрытие
        // без смещения); больше bound → значения < bound.
        let mut rng = LcgRng(7);
        assert_eq!(uniform_below(1, &mut rng).unwrap(), 0);
        let mut seen = [false; 256];
        for _ in 0..2000 {
            let v = uniform_below(256, &mut rng).unwrap();
            assert!(v < 256);
            seen[v] = true;
        }
        assert!(seen.iter().all(|&s| s), "не все значения [0,256) покрыты");
        // Небольшой bound с отказом: 3 → значения 0..3.
        for _ in 0..500 {
            assert!(uniform_below(3, &mut rng).unwrap() < 3);
        }
    }
}
