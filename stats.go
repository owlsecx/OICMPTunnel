package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Numeric / statistical / byte utilities (shared, genuine).
// ---------------------------------------------------------------------------

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	var h float64
	n := float64(len(data))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func shannonEntropyStr(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	var h float64
	n := float64(len([]rune(s)))
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func mean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	var s float64
	for _, x := range xs {
		s += x
	}
	return s / float64(len(xs))
}

func stddev(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	m := mean(xs)
	var s float64
	for _, x := range xs {
		d := x - m
		s += d * d
	}
	return math.Sqrt(s / float64(len(xs)-1))
}

func medianF(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	c := append([]float64(nil), xs...)
	sort.Float64s(c)
	n := len(c)
	if n%2 == 1 {
		return c[n/2]
	}
	return (c[n/2-1] + c[n/2]) / 2
}

func percentile(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	c := append([]float64(nil), xs...)
	sort.Float64s(c)
	if p <= 0 {
		return c[0]
	}
	if p >= 100 {
		return c[len(c)-1]
	}
	rank := (p / 100) * float64(len(c)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return c[lo]
	}
	frac := rank - float64(lo)
	return c[lo]*(1-frac) + c[hi]*frac
}

func minF(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := xs[0]
	for _, x := range xs {
		if x < m {
			m = x
		}
	}
	return m
}

func maxF(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := xs[0]
	for _, x := range xs {
		if x > m {
			m = x
		}
	}
	return m
}

func clampF(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func asciiBar(frac float64, width int) string {
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	fill := int(frac * float64(width))
	return strings.Repeat("█", fill) + strings.Repeat("░", width-fill)
}

func sparkline(xs []float64) string {
	if len(xs) == 0 {
		return ""
	}
	ticks := []rune("▁▂▃▄▅▆▇█")
	lo, hi := minF(xs), maxF(xs)
	rng := hi - lo
	var b strings.Builder
	for _, x := range xs {
		idx := 0
		if rng > 0 {
			idx = int((x - lo) / rng * float64(len(ticks)-1))
		}
		if idx < 0 {
			idx = 0
		}
		if idx >= len(ticks) {
			idx = len(ticks) - 1
		}
		b.WriteRune(ticks[idx])
	}
	return b.String()
}

// --- Histograms & rolling stats ---------------------------------------------

type Histogram struct {
	Bins   []int
	Min    float64
	Max    float64
	Width  float64
	Counts []int
	Total  int
}

func newHistogram(values []float64, bins int) Histogram {
	h := Histogram{Counts: make([]int, bins)}
	if len(values) == 0 || bins <= 0 {
		return h
	}
	h.Min = minF(values)
	h.Max = maxF(values)
	h.Width = (h.Max - h.Min) / float64(bins)
	if h.Width == 0 {
		h.Width = 1
	}
	for _, v := range values {
		idx := int((v - h.Min) / h.Width)
		if idx < 0 {
			idx = 0
		}
		if idx >= bins {
			idx = bins - 1
		}
		h.Counts[idx]++
		h.Total++
	}
	return h
}

func (h Histogram) render(width int) string {
	var b strings.Builder
	maxc := 0
	for _, c := range h.Counts {
		if c > maxc {
			maxc = c
		}
	}
	for i, c := range h.Counts {
		lo := h.Min + float64(i)*h.Width
		frac := 0.0
		if maxc > 0 {
			frac = float64(c) / float64(maxc)
		}
		fmt.Fprintf(&b, "  %10.2f │ %s %d\n", lo, asciiBar(frac, width), c)
	}
	return b.String()
}

// chiSquareUniform tests how far a byte distribution is from uniform.
func chiSquareUniform(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	expected := float64(len(data)) / 256.0
	var chi float64
	for _, c := range counts {
		d := float64(c) - expected
		chi += d * d / expected
	}
	return chi
}

// indexOfCoincidence measures repetition in a byte stream (crypto heuristic).
func indexOfCoincidence(data []byte) float64 {
	if len(data) < 2 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var sum float64
	for _, c := range counts {
		sum += float64(c) * float64(c-1)
	}
	return sum / (n * (n - 1))
}

// ============================================================================
// OWL EXTRA CORE II — online statistics, anomaly detection, string distance,
// varint/zigzag, OUI vendor lookup, expanded ATT&CK, CVSS helper, charts.
// All stdlib, reused across OWL v2 tools.
// ============================================================================

// Welford implements numerically stable online mean/variance.
type Welford struct {
	n    int
	mean float64
	m2   float64
	min  float64
	max  float64
}

func (w *Welford) Add(x float64) {
	if w.n == 0 {
		w.min, w.max = x, x
	} else {
		if x < w.min {
			w.min = x
		}
		if x > w.max {
			w.max = x
		}
	}
	w.n++
	d := x - w.mean
	w.mean += d / float64(w.n)
	w.m2 += d * (x - w.mean)
}

func (w *Welford) Mean() float64 { return w.mean }

func (w *Welford) Variance() float64 {
	if w.n < 2 {
		return 0
	}
	return w.m2 / float64(w.n-1)
}

func (w *Welford) Stddev() float64 { return math.Sqrt(w.Variance()) }

func (w *Welford) N() int { return w.n }

func (w *Welford) Min() float64 { return w.min }

func (w *Welford) Max() float64 { return w.max }

// zscore returns the standard score of x against a sample.
func zscore(x float64, xs []float64) float64 {
	m := mean(xs)
	sd := stddev(xs)
	if sd == 0 {
		return 0
	}
	return (x - m) / sd
}

// zscoreAnomalies returns indices whose z-score exceeds threshold.
func zscoreAnomalies(xs []float64, threshold float64) []int {
	var out []int
	m := mean(xs)
	sd := stddev(xs)
	if sd == 0 {
		return out
	}
	for i, x := range xs {
		if math.Abs((x-m)/sd) >= threshold {
			out = append(out, i)
		}
	}
	return out
}

// madOutliers uses the robust median-absolute-deviation method.
func madOutliers(xs []float64, k float64) []int {
	if len(xs) < 3 {
		return nil
	}
	med := medianF(xs)
	dev := make([]float64, len(xs))
	for i, x := range xs {
		dev[i] = math.Abs(x - med)
	}
	mad := medianF(dev)
	if mad == 0 {
		return nil
	}
	var out []int
	for i, x := range xs {
		if 0.6745*math.Abs(x-med)/mad > k {
			out = append(out, i)
		}
	}
	return out
}

// --- charts / rings ---------------------------------------------------------

// RingF is a fixed-capacity float ring buffer.
type RingF struct {
	data []float64
	cap  int
}

func newRingF(cap int) *RingF { return &RingF{cap: cap} }

func (r *RingF) Push(v float64) {
	r.data = append(r.data, v)
	if len(r.data) > r.cap {
		r.data = r.data[1:]
	}
}

func (r *RingF) Values() []float64 { return r.data }

func barChart(labels []string, values []float64, width int) string {
	var b strings.Builder
	maxv := maxF(values)
	if maxv == 0 {
		maxv = 1
	}
	wl := 0
	for _, l := range labels {
		if len(l) > wl {
			wl = len(l)
		}
	}
	for i := range labels {
		if i >= len(values) {
			break
		}
		fmt.Fprintf(&b, "  %s │ %s %.2f\n", pad(labels[i], wl), asciiBar(values[i]/maxv, width), values[i])
	}
	return b.String()
}

// tokenFrequency counts whitespace tokens and returns sorted pairs.
func tokenFrequency(s string) []struct {
	Token string
	Count int
} {
	m := map[string]int{}
	for _, t := range strings.Fields(s) {
		m[t]++
	}
	var out []struct {
		Token string
		Count int
	}
	for k, v := range m {
		out = append(out, struct {
			Token string
			Count int
		}{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}
