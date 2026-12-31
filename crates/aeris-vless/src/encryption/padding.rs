//! Padding planner: spec parsing and random padding/gap generation.
//!
//! Parity targets (reference `common.go` `ParsePadding`/`CreatPadding`):
//! the padding spec is a dot-separated list of `prob-min-max` segments;
//! even-indexed segments are padding lengths, odd-indexed ones are
//! inter-fragment gaps (milliseconds). The first segment must carry
//! `prob ≥ 100`, `min ≥ 35` and `max ≥ 35` (18 + 17 — the sealed-length
//! prefix that always precedes padding); the summed maximum length of
//! the length segments must not exceed 18 + 65535 (the 2-byte length
//! field ceiling). An empty spec selects the reference defaults
//! `lens = [(100, 111, 1111), (50, 0, 3333)]`, `gaps = [(75, 0, 111)]`.
//!
//! Each length segment fires with probability `prob/100` (reference gate:
//! `prob >= randBetween(0, 100)`) and then contributes a uniform random
//! value in `[min, max)`; gaps likewise (ms). Randomness comes from the
//! aws-lc-rs CSPRNG with unbiased rejection sampling (D-30 backend;
//! the reference uses `randv2.Int64N` — distribution shape parity, not
//! stream parity).
//!
//! Deviation (fail-closed): the reference `randBetween` wraps on
//! pathological `i64` spans (`to - from` overflow); the port computes
//! spans in `i128` and samples in `u64`, which is correct for every
//! parseable spec (no practical difference — real specs are millisecond
//! magnitudes).

use crate::encryption::{Error, Result};

/// One parsed padding segment: `[probability, min, max]`.
pub type PaddingSegment = [i32; 3];

/// The parsed padding specification (reference `PaddingLens` /
/// `PaddingGaps`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaddingSpec {
    /// Even-indexed segments (lengths).
    pub lens: Vec<PaddingSegment>,
    /// Odd-indexed segments (gaps, milliseconds).
    pub gaps: Vec<PaddingSegment>,
}

/// The generated padding plan for one hello (reference `CreatPadding`
/// return values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddingPlan {
    /// Total padding bytes to append after the sealed sections.
    pub length: usize,
    /// Per-length-segment padding bytes (fragment sizes).
    pub lens: Vec<usize>,
    /// Per-gap-segment sleep before the next fragment (ms).
    pub gaps_ms: Vec<u64>,
}

/// Parse a padding spec string (reference `ParsePadding`). An empty
/// string yields an empty spec (the defaults then apply at generation
/// time). Errors mirror the reference rejections: malformed segments,
/// first-segment bounds, total length ceiling.
pub fn parse_padding(padding: &str) -> Result<PaddingSpec> {
    if padding.is_empty() {
        return Ok(PaddingSpec::default());
    }
    let mut spec = PaddingSpec::default();
    let mut max_len: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(Error::config(format!(
                "invalid padding length/gap parameter: {s}"
            )));
        }
        // Reference: strconv.Atoi on each part (extra parts beyond the
        // first three are ignored — `strings.Split` semantics).
        let y: PaddingSegment = [
            x[0].parse()
                .map_err(|_| Error::config(format!("invalid padding parameter value: {}", x[0])))?,
            x[1].parse()
                .map_err(|_| Error::config(format!("invalid padding parameter value: {}", x[1])))?,
            x[2].parse()
                .map_err(|_| Error::config(format!("invalid padding parameter value: {}", x[2])))?,
        ];
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err(Error::config(
                "first padding length must not be smaller than 35",
            ));
        }
        if i % 2 == 0 {
            spec.lens.push(y);
            max_len += i64::from(y[1].max(y[2]));
        } else {
            spec.gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err(Error::config(
            "total padding length must not be larger than 65553",
        ));
    }
    Ok(spec)
}

/// Generate the padding plan for one hello (reference `CreatPadding`).
///
/// # Errors
/// [`Error::Crypto`] when the CSPRNG fails (the reference `rand.Read`
/// aborts the process on failure; the port fails closed).
pub fn create_padding(spec: &PaddingSpec) -> Result<PaddingPlan> {
    // Reference: an empty length spec replaces BOTH lists with defaults.
    let (lens_spec, gaps_spec) = if spec.lens.is_empty() {
        (vec![[100, 111, 1111], [50, 0, 3333]], vec![[75, 0, 111]])
    } else {
        (spec.lens.clone(), spec.gaps.clone())
    };

    let mut length = 0usize;
    let mut lens = Vec::with_capacity(lens_spec.len());
    for y in &lens_spec {
        let l = if i64::from(y[0]) >= rand_between(0, 100)? {
            rand_between(i64::from(y[1]), i64::from(y[2]))? as usize
        } else {
            0
        };
        length += l;
        lens.push(l);
    }

    let mut gaps_ms = Vec::with_capacity(gaps_spec.len());
    for y in &gaps_spec {
        let g = if i64::from(y[0]) >= rand_between(0, 100)? {
            rand_between(i64::from(y[1]), i64::from(y[2]))? as u64
        } else {
            0
        };
        gaps_ms.push(g);
    }

    Ok(PaddingPlan {
        length,
        lens,
        gaps_ms,
    })
}

/// Uniform integer in `[from, to)` (reference `randBetween`: equal
/// bounds return the bound; reversed bounds are swapped first).
///
/// # Errors
/// [`Error::Crypto`] on CSPRNG failure.
fn rand_between(from: i64, to: i64) -> Result<i64> {
    if from == to {
        return Ok(from);
    }
    let (from, to) = if to < from { (to, from) } else { (from, to) };
    // Exact span in i128 (no i64 overflow for pathological bounds),
    // sampled in u64 (the span of two i64 values fits u64).
    let span = (i128::from(to) - i128::from(from)) as u64;
    let offset = rand_below(span)?;
    // from + offset <= to <= i64::MAX: no overflow.
    Ok(from + offset as i64)
}

/// Uniform integer in `[0, n)` with rejection sampling over 64-bit
/// CSPRNG words (unbiased; `n >= 1`).
///
/// # Errors
/// [`Error::Crypto`] on CSPRNG failure.
fn rand_below(n: u64) -> Result<u64> {
    debug_assert!(n >= 1);
    if n == 1 {
        return Ok(0);
    }
    // Largest multiple of n that fits u64; values at or above it are
    // rejected, keeping the quotient uniform.
    let limit = u64::MAX / n * n;
    let mut buf = [0u8; 8];
    loop {
        aws_lc_rs::rand::fill(&mut buf).map_err(|_| Error::crypto("padding CSPRNG failure"))?;
        let v = u64::from_le_bytes(buf);
        if v < limit {
            return Ok(v % n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_empty_spec() {
        let spec = parse_padding("").unwrap();
        assert!(spec.lens.is_empty());
        assert!(spec.gaps.is_empty());
    }

    #[test]
    fn parse_valid_spec_parity() {
        // Reference shape: first segment prob>=100, min/max>=35; even
        // segments -> lens, odd -> gaps.
        let spec = parse_padding("100-111-1111.75-0-111.50-0-3333").unwrap();
        assert_eq!(spec.lens, vec![[100, 111, 1111], [50, 0, 3333]]);
        assert_eq!(spec.gaps, vec![[75, 0, 111]]);
    }

    #[test]
    fn parse_rejections() {
        // First segment bounds (reference: "must not be smaller than 35").
        assert!(parse_padding("99-111-1111").is_err()); // prob < 100
        assert!(parse_padding("100-34-1111").is_err()); // min < 35
        assert!(parse_padding("100-111-34").is_err()); // max < 35
        // Malformed segments.
        assert!(parse_padding("100-111").is_err()); // too few parts
        assert!(parse_padding("100--1111").is_err()); // empty part
        assert!(parse_padding("-111-1111").is_err()); // empty first part
        assert!(parse_padding("100-abc-111").is_err()); // non-numeric
        // Total length ceiling: 18 + 65535. Only even-indexed (lens)
        // segments sum — odd-indexed gap segments never count
        // (reference common.go:243-248).
        assert!(parse_padding("100-65553-65553").is_ok()); // = 65553 exactly
        assert!(parse_padding("100-32776-32776.1-1-1.100-32777-32777").is_ok()); // 32776 + 32777 = 65553
        assert!(parse_padding("100-65553-65553.1-1-1.1-2-2").is_err()); // 65553 + 2 = 65555 > 65553
        // Fewer than three dash-parts is rejected at any position
        // (reference common.go:227 len(x) < 3).
        assert!(parse_padding("100-65553-65553.1-1").is_err());
        // First-segment max < 35 (18 + 17) rejected.
        assert!(parse_padding("100-65554-1").is_err());
    }

    #[test]
    fn parse_ignores_extra_parts() {
        // Reference strings.Split + x[0..2]: extra dash parts ignored.
        let spec = parse_padding("100-111-1111-9").unwrap();
        assert_eq!(spec.lens, vec![[100, 111, 1111]]);
    }

    #[test]
    fn create_padding_defaults_shape() {
        // Empty spec -> reference defaults; lengths within the gated
        // ranges, gaps within their ranges.
        let plan = create_padding(&PaddingSpec::default()).unwrap();
        assert_eq!(plan.lens.len(), 2);
        assert_eq!(plan.gaps_ms.len(), 1);
        for (i, &l) in plan.lens.iter().enumerate() {
            let (min, max) = if i == 0 { (111, 1111) } else { (0, 3333) };
            assert!(l == 0 || (min..max).contains(&l), "lens[{i}] = {l}");
        }
        // prob=75 gate: gap fires ~75% — over many runs it must fire at
        // least once (and the bound must hold).
        let mut fired = 0;
        for _ in 0..200 {
            let p = create_padding(&PaddingSpec::default()).unwrap();
            assert!(p.gaps_ms[0] < 111);
            if p.gaps_ms[0] > 0 {
                fired += 1;
            }
            assert_eq!(p.length, p.lens.iter().sum::<usize>());
        }
        assert!(fired > 100, "gap gate fired {fired}/200 times");
    }

    #[test]
    fn create_padding_zero_prob_segments() {
        // prob=0 segments never fire (gate: 0 >= randBetween(0,100) is
        // false for every uniform [0,100) sample... except none: the
        // smallest sample is 0 and 0 >= 0 is TRUE — the reference gate
        // fires at prob 0 with probability 1/100. Preserve exactly.)
        let spec = PaddingSpec {
            lens: vec![[0, 50, 60]],
            gaps: vec![[0, 50, 60]],
        };
        let mut fired = 0;
        for _ in 0..2000 {
            let p = create_padding(&spec).unwrap();
            assert!(p.lens[0] == 0 || (50..60).contains(&p.lens[0]));
            if p.lens[0] > 0 {
                fired += 1;
            }
        }
        // ~1/100 of runs: with 2000 samples, firing at least once is
        // overwhelmingly likely (P(miss) = 0.99^2000 ≈ 2e-9).
        assert!(fired >= 1, "prob-0 gate never fired in 2000 runs");
    }

    #[test]
    fn rand_between_parity_edges() {
        // Equal bounds.
        assert_eq!(rand_between(7, 7).unwrap(), 7);
        // Reversed bounds swap.
        for _ in 0..50 {
            let v = rand_between(10, 3).unwrap();
            assert!((3..10).contains(&v));
        }
        // Range coverage.
        for _ in 0..200 {
            let v = rand_between(100, 200).unwrap();
            assert!((100..200).contains(&v));
        }
    }

    #[test]
    fn rand_below_unbiased_bounds() {
        for n in [1u64, 2, 3, 7, 100, 65_553, u64::MAX] {
            for _ in 0..100 {
                let v = rand_below(n).unwrap();
                assert!(v < n || n == u64::MAX);
            }
        }
        // n=1 always zero.
        assert_eq!(rand_below(1).unwrap(), 0);
    }
}
