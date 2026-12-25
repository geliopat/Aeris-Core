// The measurement statistics (C.6b contract: the Go side mirrors the
// Rust stats module in crates/aeris-rips/tests/bench_harness/stats.rs
// EXACTLY - same summary fields, same percentile rules, same
// throughput math. The cross-stack comparison is only meaningful if
// both sides reduce their samples identically).
//
// Protocol pinned BEFORE the runs (D-54): median/p50, p99 by
// NEAREST-RANK (no interpolation: the ceiling of the 99th percentile
// of the sorted sample), mean, the SAMPLE standard deviation (n-1;
// 0.0 when n=1, documented), min/max, and the spread
// (max - min) / median. Throughput math: Mpps and MiB/s from the
// wall time of the measurement window.
//
// The inputs are harness samples (event latencies in ns, iteration
// wall times in ns); they are finite and non-negative by
// construction. Summarize does not validate that - the callers own
// the input contract (test scripting).
package main

import (
	"math"
	"sort"
)

// Summary is the summary of one sample population.
type Summary struct {
	// N is the sample count.
	N int
	// Median is the p50: the middle order statistic (the mean of the
	// two middle values for even n).
	Median float64
	// P99 is the nearest-rank 99th percentile.
	P99 float64
	// Mean is the arithmetic mean.
	Mean float64
	// StdDev is the sample standard deviation (n-1 denominator; 0.0
	// for n=1).
	StdDev float64
	// Min is the minimum.
	Min float64
	// Max is the maximum.
	Max float64
}

// Summarize summarizes samples; nil for the empty population. The
// sort is total (sort.Float64s is deterministic for finite inputs).
func Summarize(samples []float64) *Summary {
	if len(samples) == 0 {
		return nil
	}
	sorted := make([]float64, len(samples))
	copy(sorted, samples)
	sort.Float64s(sorted)
	n := len(sorted)
	median := sorted[n/2]
	if n%2 == 0 {
		median = (sorted[n/2-1] + sorted[n/2]) / 2.0
	}
	// Nearest rank: the ceil(0.99*n)-th order statistic (1-based),
	// clamped into the sample (n=1 -> the only value).
	rank := int(math.Ceil(0.99 * float64(n)))
	if rank < 1 {
		rank = 1
	}
	if rank > n {
		rank = n
	}
	p99 := sorted[rank-1]
	mean := 0.0
	for _, x := range sorted {
		mean += x
	}
	mean /= float64(n)
	stdDev := 0.0
	if n >= 2 {
		variance := 0.0
		for _, x := range sorted {
			variance += (x - mean) * (x - mean)
		}
		variance /= float64(n - 1)
		stdDev = math.Sqrt(variance)
	}
	return &Summary{
		N:      n,
		Median: median,
		P99:    p99,
		Mean:   mean,
		StdDev: stdDev,
		Min:    sorted[0],
		Max:    sorted[n-1],
	}
}

// Spread is (max - min) / median across repeated runs; 0, false for
// an empty population or a zero median (undefined ratio).
func Spread(samples []float64) (float64, bool) {
	summary := Summarize(samples)
	if summary == nil || summary.Median == 0.0 {
		return 0.0, false
	}
	return (summary.Max - summary.Min) / summary.Median, true
}

// Mpps is million packets per second from a packet count and wall
// nanoseconds. The math: packets / ns * 1e3 - the 1e9 ns-per-second
// cancels six of the seven zeros in "million". THE RUST HARNESS
// (crates/aeris-rips/tests/bench_harness/stats.rs) FIXED THIS SAME
// FORMULA in C.6a; both sides MUST keep it identical or the
// comparison is meaningless.
func Mpps(packets uint64, wallNs uint64) float64 {
	if wallNs == 0 {
		return 0.0
	}
	return float64(packets) * 1e3 / float64(wallNs)
}

// MiBPerS is MiB per second from a byte count and wall nanoseconds.
func MiBPerS(bytes uint64, wallNs uint64) float64 {
	if wallNs == 0 {
		return 0.0
	}
	return (float64(bytes) / 1048576.0) / (float64(wallNs) / 1e9)
}
