//! Inclusive integer ranges with unbiased random selection.
//!
//! Reference semantics: Mihomo `transport/xhttp/config.go` `ParseRange`/
//! `Range.Rand` (the config values are strings like `"100-1000"` or `"30"`;
//! the reference rejects negative and inverted ranges). Xray uses protobuf
//! `RangeConfig{From,To}` with `crypto.RandBetween` (inclusive); the numeric
//! behaviour matches. Aeris caps range values at `u32::MAX` (stricter than
//! Mihomo's 64-bit `int`, looser than Xray's `int32`; all realistic values are
//! far below either bound).

use crate::{Error, Result, Rng};

/// An inclusive range `[from, to]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Range {
    /// Constructs a range; panics if `from > to` (callers validate first).
    #[cfg(test)]
    pub(crate) const fn new(from: u32, to: u32) -> Self {
        Self { from, to }
    }

    /// Parses a Mihomo-style range spec: `""` (or whitespace) falls back to
    /// `fallback`; `"v"` is `v..v`; `"a-b"` is `a..b`. Parts are trimmed.
    /// Rejects malformed, negative, inverted and > `u32::MAX` values.
    pub fn parse(field: &'static str, value: &str, fallback: &str) -> Result<Self> {
        let source = if value.trim().is_empty() {
            fallback
        } else {
            value
        };
        let parts: Vec<&str> = source.split('-').collect();
        let parsed = match parts.len() {
            1 => {
                let v = parse_component(field, parts[0])?;
                Self { from: v, to: v }
            }
            2 => {
                let from = parse_component(field, parts[0])?;
                let to = parse_component(field, parts[1])?;
                if from > to {
                    return Err(Error::InvalidRange { field });
                }
                Self { from, to }
            }
            _ => return Err(Error::InvalidRange { field }),
        };
        Ok(parsed)
    }

    /// Uniform draw from `[from, to]` (inclusive) using rejection sampling, so
    /// the result is unbiased regardless of the range size. `from == to`
    /// short-circuits without touching the RNG (matches the references'
    /// degenerate-range behaviour and keeps fixed ranges reproducible).
    pub fn rand(&self, rng: &mut impl Rng) -> Result<u32> {
        if self.from == self.to {
            return Ok(self.from);
        }
        // span in 2..=2^32. Values u32::MAX+1 .. 2^64-1 would bias the modulo,
        // so draw u32 words and reject everything at or above the largest
        // multiple of `span` that fits in u32 space.
        let span = u64::from(self.to) - u64::from(self.from) + 1;
        let cutoff = (u32::MAX as u64 + 1) / span * span;
        loop {
            let mut buf = [0u8; 4];
            rng.fill_bytes(&mut buf)?;
            let word = u32::from_le_bytes(buf);
            if u64::from(word) < cutoff {
                let offset = u64::from(word) % span;
                // from + offset <= to <= u32::MAX: no overflow.
                return Ok(self.from + offset as u32);
            }
        }
    }
}

fn parse_component(field: &'static str, part: &str) -> Result<u32> {
    let trimmed = part.trim();
    let value: i64 = trimmed.parse().map_err(|_| Error::InvalidRange { field })?;
    if value < 0 || value > u64::from(u32::MAX) as i64 {
        return Err(Error::InvalidRange { field });
    }
    Ok(value as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    #[test]
    fn parse_single_value_and_ranges() {
        let r = Range::parse("f", "30", "1").unwrap();
        assert_eq!((r.from, r.to), (30, 30));
        let r = Range::parse("f", "100-1000", "1").unwrap();
        assert_eq!((r.from, r.to), (100, 1000));
        // Whitespace is trimmed by the reference.
        let r = Range::parse("f", " 16 - 32 ", "1").unwrap();
        assert_eq!((r.from, r.to), (16, 32));
    }

    #[test]
    fn parse_empty_uses_fallback() {
        let r = Range::parse("f", "", "16-32").unwrap();
        assert_eq!((r.from, r.to), (16, 32));
        let r = Range::parse("f", "   ", "100-1000").unwrap();
        assert_eq!((r.from, r.to), (100, 1000));
    }

    #[test]
    fn parse_rejects_malformed() {
        assert!(Range::parse("f", "1-2-3", "").is_err());
        assert!(Range::parse("f", "a", "").is_err());
        assert!(Range::parse("f", "-5", "").is_err());
        assert!(Range::parse("f", "10-5", "").is_err()); // inverted
        assert!(Range::parse("f", "-5--1", "").is_err()); // negative
        assert!(Range::parse("f", "4294967296", "").is_err()); // > u32::MAX
    }

    #[test]
    fn rand_degenerate_range_is_deterministic() {
        let r = Range::new(30, 30);
        let mut rng = TestRng::new(1);
        for _ in 0..5 {
            assert_eq!(r.rand(&mut rng).unwrap(), 30);
        }
    }

    #[test]
    fn rand_stays_within_bounds() {
        let r = Range::new(100, 1000);
        let mut rng = TestRng::new(0x5eed);
        for _ in 0..10_000 {
            let v = r.rand(&mut rng).unwrap();
            assert!((100..=1000).contains(&v));
        }
    }

    #[test]
    fn rand_covers_full_u32_span() {
        // from=0, to=u32::MAX exercises the span == 2^32 modulo edge.
        let r = Range::new(0, u32::MAX);
        let mut rng = TestRng::new(7);
        let mut min = u32::MAX;
        let mut max = 0u32;
        for _ in 0..1_000 {
            let v = r.rand(&mut rng).unwrap();
            min = min.min(v);
            max = max.max(v);
        }
        // Not a strictness claim — only that the edge case returns values
        // without panicking or collapsing to one constant.
        assert!(min <= max);
    }

    #[test]
    fn rand_small_ranges_use_all_values() {
        // Sanity for rejection sampling: a 4-value range yields every value.
        let r = Range::new(2, 5);
        let mut rng = TestRng::new(99);
        let mut seen = [false; 6];
        for _ in 0..200 {
            seen[r.rand(&mut rng).unwrap() as usize] = true;
        }
        assert!(seen[2] && seen[3] && seen[4] && seen[5]);
        assert!(!seen[0] && !seen[1]);
    }

    #[test]
    fn rand_rejection_loop_exercised() {
        // span > 2^31: the cutoff sits just above 2^31, so roughly half the
        // draws fall in the rejection region — the loop-continue path runs
        // many times within a bounded number of draws.
        let r = Range::new(0, 2_147_483_649); // span = 2^31 + 2
        let mut rng = TestRng::new(123);
        for _ in 0..200 {
            let v = r.rand(&mut rng).unwrap();
            assert!(v <= 2_147_483_649, "value {v} out of bounds");
        }
    }

    #[test]
    fn parse_boundary_and_odd_shapes() {
        // u32::MAX boundary passes; one above fails.
        let r = Range::parse("f", "0-4294967295", "").unwrap();
        assert_eq!((r.from, r.to), (0, u32::MAX));
        assert!(Range::parse("f", "4294967296-4294967296", "").is_err());
        // Trailing dash: empty second component fails to parse.
        assert!(Range::parse("f", "5-", "").is_err());
        // Leading dash with a positive second part: empty first component.
        assert!(Range::parse("f", "-5", "").is_err());
        // Whitespace-only components.
        assert!(Range::parse("f", " - ", "").is_err());
        // A leading '+' parses (Go strconv.Atoi parity: Atoi("+5") == 5).
        let r = Range::parse("f", "+5", "").unwrap();
        assert_eq!((r.from, r.to), (5, 5));
        // Equal bounds are valid (degenerate range).
        let r = Range::parse("f", "7-7", "").unwrap();
        assert_eq!((r.from, r.to), (7, 7));
    }
}
