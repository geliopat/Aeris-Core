//! The measurement statistics (C.6a contract, question Q5).
//!
//! Protocol pinned BEFORE the runs (D-54): median/p50, p99 by
//! NEAREST-RANK (no interpolation: the ceiling of the 99th percentile
//! of the sorted sample), mean, the SAMPLE standard deviation (n-1;
//! `0.0` when n=1, documented), min/max, and the spread
//! `(max - min) / median`. Throughput math: Mpps and MiB/s from the
//! wall time of the measurement window.
//!
//! The inputs are harness samples (event latencies in ns, iteration
//! wall times in ns); they are finite and non-negative by
//! construction (`Instant` deltas). `summarize` does not validate
//! that - the callers own the input contract (test scripting).

/// The summary of one sample population.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Summary {
    /// The sample count.
    pub n: usize,
    /// The median (= p50): the middle order statistic (the mean of
    /// the two middle values for even n).
    pub median: f64,
    /// The p99 by nearest rank (no interpolation).
    pub p99: f64,
    /// The arithmetic mean.
    pub mean: f64,
    /// The sample standard deviation (n-1 denominator; `0.0` for
    /// n=1).
    pub std_dev: f64,
    /// The minimum.
    pub min: f64,
    /// The maximum.
    pub max: f64,
}

/// Summarizes `samples`; `None` for the empty population.
pub fn summarize(samples: &[f64]) -> Option<Summary> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted: Vec<f64> = samples.to_vec();
    // total_cmp: a deterministic total order (the inputs are finite
    // non-negative by the caller contract; NaN would sort first and
    // is out of contract anyway).
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    };
    // Nearest rank: the ceil(0.99 * n)-th order statistic (1-based),
    // clamped into the sample (n=1 -> the only value; n=100 -> the
    // 99th smallest).
    let rank = ((0.99 * n as f64).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let mean = sorted.iter().sum::<f64>() / n as f64;
    let std_dev = if n < 2 {
        0.0
    } else {
        let variance = sorted.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1) as f64;
        variance.sqrt()
    };
    Some(Summary {
        n,
        median,
        p99: sorted[rank],
        mean,
        std_dev,
        min: sorted[0],
        max: sorted[n - 1],
    })
}

/// The spread `(max - min) / median` across repeated runs; `None`
/// for an empty population or a zero median (undefined ratio).
pub fn spread(samples: &[f64]) -> Option<f64> {
    let summary = summarize(samples)?;
    if summary.median == 0.0 {
        return None;
    }
    Some((summary.max - summary.min) / summary.median)
}

/// Million packets per second from a packet count and wall nanoseconds.
/// The math: packets / ns * 1e3 - the 1e9 ns-per-second cancels six of
/// the seven zeros in "million" (1e9 / 1e6 = 1e3). The C.6b Go harness
/// MUST use the same formula for the comparison to be meaningful.
pub fn mpps(packets: u64, wall_ns: u128) -> f64 {
    if wall_ns == 0 {
        return 0.0;
    }
    packets as f64 * 1e3 / wall_ns as f64
}

/// MiB per second from a byte count and wall nanoseconds.
pub fn mib_per_s(bytes: u64, wall_ns: u128) -> f64 {
    if wall_ns == 0 {
        return 0.0;
    }
    (bytes as f64 / 1_048_576.0) / (wall_ns as f64 / 1e9)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_population_is_none() {
        assert_eq!(summarize(&[]), None);
        assert_eq!(spread(&[]), None);
    }

    #[test]
    fn single_sample_summary() {
        let s = summarize(&[42.0]).expect("one sample");
        assert_eq!(s.n, 1);
        assert_eq!(s.median, 42.0);
        assert_eq!(s.p99, 42.0);
        assert_eq!(s.mean, 42.0);
        assert_eq!(s.std_dev, 0.0, "n=1 documents to zero");
        assert_eq!(s.min, 42.0);
        assert_eq!(s.max, 42.0);
    }

    #[test]
    fn odd_count_known_vector() {
        // 1..=5: median 3, p99 rank = ceil(4.95) = 5th = 5, mean 3,
        // sample variance = (4+1+0+1+4)/4 = 2.5.
        let s = summarize(&[1.0, 2.0, 3.0, 4.0, 5.0]).expect("five samples");
        assert_eq!(s.median, 3.0);
        assert_eq!(s.p99, 5.0);
        assert_eq!(s.mean, 3.0);
        assert!((s.std_dev - 2.5f64.sqrt()).abs() < 1e-12);
        assert_eq!((s.min, s.max), (1.0, 5.0));
    }

    #[test]
    fn even_count_median_averages_the_middle() {
        // 1..=4: median (2+3)/2 = 2.5, p99 rank = ceil(3.96) = 4th = 4.
        let s = summarize(&[1.0, 2.0, 3.0, 4.0]).expect("four samples");
        assert_eq!(s.median, 2.5);
        assert_eq!(s.p99, 4.0);
        assert_eq!(s.mean, 2.5);
    }

    #[test]
    fn p99_nearest_rank_on_100_samples() {
        // 1..=100 sorted: rank = ceil(99) = 99th = 99.
        let samples: Vec<f64> = (1..=100).map(|x| x as f64).collect();
        let s = summarize(&samples).expect("100 samples");
        assert_eq!(s.p99, 99.0);
        assert_eq!(s.median, 50.5);
    }

    #[test]
    fn unsorted_input_is_sorted_internally() {
        let a = summarize(&[5.0, 1.0, 3.0, 2.0, 4.0]).expect("a");
        let b = summarize(&[1.0, 2.0, 3.0, 4.0, 5.0]).expect("b");
        assert_eq!(a, b);
    }

    #[test]
    fn spread_ratio_and_zero_median() {
        assert_eq!(spread(&[10.0, 20.0, 30.0]), Some((30.0 - 10.0) / 20.0));
        // Zero median: undefined ratio (the middle of [0, 0, 1] is 0).
        assert_eq!(spread(&[0.0, 0.0, 1.0]), None);
        assert_eq!(spread(&[0.0]), None);
        // A nonzero median divides normally.
        assert_eq!(spread(&[0.0, 1.0]), Some((1.0 - 0.0) / 0.5));
    }

    #[test]
    fn throughput_math() {
        // 1e6 packets in 1e9 ns = 1 Mpps (one million per second).
        assert!((mpps(1_000_000, 1_000_000_000) - 1.0).abs() < 1e-9);
        // 1000 packets in 1 ms = 1 Mpps (cross-check at harness scale).
        assert!((mpps(1_000, 1_000_000) - 1.0).abs() < 1e-9);
        // 1 MiB in 1e9 ns = 1 MiB/s.
        assert!((mib_per_s(1_048_576, 1_000_000_000) - 1.0).abs() < 1e-9);
        // Zero wall time documents to zero (never divides by zero).
        assert_eq!(mpps(5, 0), 0.0);
        assert_eq!(mib_per_s(5, 0), 0.0);
    }

    #[test]
    fn large_values_stay_finite() {
        let samples: Vec<f64> = (1..=1000).map(|x| (x as f64) * 1e6).collect();
        let s = summarize(&samples).expect("large");
        assert!(s.median.is_finite() && s.p99.is_finite() && s.std_dev.is_finite());
    }
}
