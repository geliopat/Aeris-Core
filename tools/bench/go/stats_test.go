// The statistics tests (C.6b). Every vector MIRRORS the Rust suite
// in crates/aeris-rips/tests/bench_harness/stats.rs one for one:
// same inputs, same expected values. Both harnesses reduce their
// samples with these rules, so any drift here invalidates the
// cross-stack comparison.
package main

import (
	"math"
	"testing"
)

func TestEmptyPopulationIsNone(t *testing.T) {
	if Summarize(nil) != nil {
		t.Error("Summarize([]) must be nil")
	}
	if _, ok := Spread(nil); ok {
		t.Error("Spread([]) must be false")
	}
}

func TestSingleSampleSummary(t *testing.T) {
	s := Summarize([]float64{42.0})
	if s == nil {
		t.Fatal("one sample must summarize")
	}
	if s.N != 1 || s.Median != 42.0 || s.P99 != 42.0 || s.Mean != 42.0 {
		t.Errorf("single sample summary = %+v", s)
	}
	if s.StdDev != 0.0 { // n=1 documents to zero.
		t.Errorf("std dev = %v, want 0", s.StdDev)
	}
	if s.Min != 42.0 || s.Max != 42.0 {
		t.Errorf("min/max = %v/%v, want 42/42", s.Min, s.Max)
	}
}

func TestOddCountKnownVector(t *testing.T) {
	// 1..=5: median 3, p99 rank = ceil(4.95) = 5th = 5, mean 3,
	// sample variance = (4+1+0+1+4)/4 = 2.5.
	s := Summarize([]float64{1.0, 2.0, 3.0, 4.0, 5.0})
	if s.Median != 3.0 || s.P99 != 5.0 || s.Mean != 3.0 {
		t.Errorf("median/p99/mean = %v/%v/%v, want 3/5/3", s.Median, s.P99, s.Mean)
	}
	if math.Abs(s.StdDev-math.Sqrt(2.5)) > 1e-12 {
		t.Errorf("std dev = %v, want sqrt(2.5)", s.StdDev)
	}
	if s.Min != 1.0 || s.Max != 5.0 {
		t.Errorf("min/max = %v/%v, want 1/5", s.Min, s.Max)
	}
}

func TestEvenCountMedianAveragesTheMiddle(t *testing.T) {
	// 1..=4: median (2+3)/2 = 2.5, p99 rank = ceil(3.96) = 4th = 4.
	s := Summarize([]float64{1.0, 2.0, 3.0, 4.0})
	if s.Median != 2.5 || s.P99 != 4.0 || s.Mean != 2.5 {
		t.Errorf("median/p99/mean = %v/%v/%v, want 2.5/4/2.5", s.Median, s.P99, s.Mean)
	}
}

func TestP99NearestRankOn100Samples(t *testing.T) {
	// 1..=100 sorted: rank = ceil(99) = 99th = 99.
	samples := make([]float64, 100)
	for i := range samples {
		samples[i] = float64(i + 1)
	}
	s := Summarize(samples)
	if s.P99 != 99.0 {
		t.Errorf("p99 = %v, want 99", s.P99)
	}
	if s.Median != 50.5 {
		t.Errorf("median = %v, want 50.5", s.Median)
	}
}

func TestUnsortedInputIsSortedInternally(t *testing.T) {
	a := Summarize([]float64{5.0, 1.0, 3.0, 2.0, 4.0})
	b := Summarize([]float64{1.0, 2.0, 3.0, 4.0, 5.0})
	if *a != *b {
		t.Errorf("unsorted summary %+v != sorted %+v", a, b)
	}
}

func TestSpreadRatioAndZeroMedian(t *testing.T) {
	if v, ok := Spread([]float64{10.0, 20.0, 30.0}); !ok || v != (30.0-10.0)/20.0 {
		t.Errorf("spread = %v (%v), want 1.0 (true)", v, ok)
	}
	// Zero median: undefined ratio (the middle of [0, 0, 1] is 0).
	if _, ok := Spread([]float64{0.0, 0.0, 1.0}); ok {
		t.Error("Spread([0,0,1]) must be false (zero median)")
	}
	if _, ok := Spread([]float64{0.0}); ok {
		t.Error("Spread([0]) must be false")
	}
	// A nonzero median divides normally.
	if v, ok := Spread([]float64{0.0, 1.0}); !ok || v != (1.0-0.0)/0.5 {
		t.Errorf("spread = %v (%v), want 2 (true)", v, ok)
	}
}

func TestThroughputMath(t *testing.T) {
	// 1e6 packets in 1e9 ns = 1 Mpps (one million per second).
	if math.Abs(Mpps(1_000_000, 1_000_000_000)-1.0) > 1e-9 {
		t.Error("Mpps(1e6, 1e9) must be 1")
	}
	// 1000 packets in 1 ms = 1 Mpps (cross-check at harness scale).
	if math.Abs(Mpps(1_000, 1_000_000)-1.0) > 1e-9 {
		t.Error("Mpps(1000, 1e6) must be 1")
	}
	// 1 MiB in 1e9 ns = 1 MiB/s.
	if math.Abs(MiBPerS(1_048_576, 1_000_000_000)-1.0) > 1e-9 {
		t.Error("MiBPerS(1MiB, 1e9) must be 1")
	}
	// Zero wall time documents to zero (never divides by zero).
	if Mpps(5, 0) != 0.0 || MiBPerS(5, 0) != 0.0 {
		t.Error("zero wall time must document to 0")
	}
}

func TestLargeValuesStayFinite(t *testing.T) {
	samples := make([]float64, 1000)
	for i := range samples {
		samples[i] = float64(i+1) * 1e6
	}
	s := Summarize(samples)
	if s == nil {
		t.Fatal("1000 samples must summarize")
	}
	if math.IsInf(s.Median, 0) || math.IsInf(s.P99, 0) || math.IsInf(s.StdDev, 0) {
		t.Errorf("large-value summary must stay finite: %+v", s)
	}
}
