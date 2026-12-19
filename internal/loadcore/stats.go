package loadcore

import (
	"math"
	"sort"
	"strconv"
	"sync"
	"time"
)

// LatencyStats holds nearest-rank latency percentiles in milliseconds over
// all completed request attempts (including non-2xx and transport failures).
type LatencyStats struct {
	P50   float64 `json:"p50"`
	P95   float64 `json:"p95"`
	P99   float64 `json:"p99"`
	Min   float64 `json:"min"`
	Max   float64 `json:"max"`
	Mean  float64 `json:"mean"`
	Count int     `json:"count"`
}

// PercentileSorted returns the nearest-rank percentile from an ascending
// sorted slice. pct is clamped to [0, 100]. An empty slice returns 0.
func PercentileSorted(sorted []float64, pct float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if pct <= 0 {
		return sorted[0]
	}
	if pct >= 100 {
		return sorted[n-1]
	}
	rank := int(math.Ceil(pct / 100 * float64(n)))
	if rank < 1 {
		rank = 1
	}
	if rank > n {
		rank = n
	}
	return sorted[rank-1]
}

// ComputeLatencyStats calculates summary statistics without mutating samples.
func ComputeLatencyStats(samples []float64) LatencyStats {
	n := len(samples)
	if n == 0 {
		return LatencyStats{}
	}
	sorted := make([]float64, n)
	copy(sorted, samples)
	sort.Float64s(sorted)

	sum := 0.0
	for _, v := range sorted {
		sum += v
	}
	return LatencyStats{
		P50:   PercentileSorted(sorted, 50),
		P95:   PercentileSorted(sorted, 95),
		P99:   PercentileSorted(sorted, 99),
		Min:   sorted[0],
		Max:   sorted[n-1],
		Mean:  sum / float64(n),
		Count: n,
	}
}

type algAccum struct {
	dispatched      int
	completed       int
	errors          int
	transportErrors int
	statusCounts    map[string]int
	latencies       []float64 // milliseconds
}

func newAccum() *algAccum {
	return &algAccum{statusCounts: make(map[string]int)}
}

func (c *algAccum) record(status int, err error, latencyMS float64) {
	c.completed++
	c.latencies = append(c.latencies, latencyMS)
	if err != nil {
		c.errors++
		c.transportErrors++
		return
	}
	key := strconv.Itoa(status)
	c.statusCounts[key]++
	if status < 200 || status >= 300 {
		c.errors++
	}
}

type accumSnapshot struct {
	dispatched      int
	completed       int
	errors          int
	transportErrors int
	statusCounts    map[string]int
	latencies       []float64
}

func (c *algAccum) snapshot() accumSnapshot {
	counts := make(map[string]int, len(c.statusCounts))
	for k, v := range c.statusCounts {
		counts[k] = v
	}
	latencies := make([]float64, len(c.latencies))
	copy(latencies, c.latencies)
	return accumSnapshot{
		dispatched:      c.dispatched,
		completed:       c.completed,
		errors:          c.errors,
		transportErrors: c.transportErrors,
		statusCounts:    counts,
		latencies:       latencies,
	}
}

// Aggregator is a concurrency-safe request result collector. The zero value
// is not usable; call NewAggregator.
type Aggregator struct {
	mu     sync.Mutex
	order  []string
	perAlg map[string]*algAccum
	total  *algAccum
}

// NewAggregator creates an aggregator for the algorithms in plan.
func NewAggregator(plan *Plan) *Aggregator {
	a := &Aggregator{
		perAlg: make(map[string]*algAccum),
		total:  newAccum(),
	}
	if plan != nil {
		for _, w := range plan.Weights {
			if _, exists := a.perAlg[w.Alg]; exists {
				continue
			}
			a.perAlg[w.Alg] = newAccum()
			a.order = append(a.order, w.Alg)
		}
	}
	return a
}

// RecordDispatched counts a request handed to the HTTP client. alg is empty
// for --alg none.
func (a *Aggregator) RecordDispatched(alg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total.dispatched++
	if acc := a.perAlg[alg]; acc != nil {
		acc.dispatched++
	}
}

// Record stores one completed attempt. A non-nil err is a transport failure
// (including timeout or body read failure) and ignores status. Otherwise any
// status outside 200-299 counts as an error.
func (a *Aggregator) Record(alg string, status int, err error, latency time.Duration) {
	ms := float64(latency) / float64(time.Millisecond)
	if ms < 0 || math.IsNaN(ms) {
		ms = 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total.record(status, err, ms)
	if acc := a.perAlg[alg]; acc != nil {
		acc.record(status, err, ms)
	}
}

// SummaryConfig is the JSON "config" section of a run summary.
type SummaryConfig struct {
	Rate                float64 `json:"rate"`
	Duration            string  `json:"duration"`
	DurationSeconds     float64 `json:"duration_seconds"`
	Concurrency         int     `json:"concurrency"`
	URL                 string  `json:"url"`
	Method              string  `json:"method"`
	PoolSize            int     `json:"pool_size"`
	PayloadPadBytes     int     `json:"payload_pad_bytes"`
	TokenTTL            string  `json:"token_ttl"`
	EffectiveTokenTTL   string  `json:"effective_token_ttl"`
	Timeout             string  `json:"timeout"`
	MaxConnsPerHost     int     `json:"max_conns_per_host"`
	MaxIdleConnsPerHost int     `json:"max_idle_conns_per_host"`
	KeysDir             string  `json:"keys_dir"`
}

// Totals is the top-level request accounting section of a run summary.
type Totals struct {
	Scheduled       int     `json:"scheduled"`
	Dispatched      int     `json:"dispatched"`
	Completed       int     `json:"completed"`
	Errors          int     `json:"errors"`
	ErrorRate       float64 `json:"error_rate"`
	TransportErrors int     `json:"transport_errors"`
}

// AlgorithmSummary is the per-algorithm breakdown included for mixed runs.
type AlgorithmSummary struct {
	Algorithm       string         `json:"algorithm"`
	Weight          float64        `json:"weight"`
	WeightFraction  float64        `json:"weight_fraction"`
	RPS             float64        `json:"rps"`
	Dispatched      int            `json:"dispatched"`
	Completed       int            `json:"completed"`
	Errors          int            `json:"errors"`
	ErrorRate       float64        `json:"error_rate"`
	TransportErrors int            `json:"transport_errors"`
	StatusCounts    map[string]int `json:"status_counts"`
	LatencyMS       LatencyStats   `json:"latency_ms"`
	P50MS           float64        `json:"p50_ms"`
	P95MS           float64        `json:"p95_ms"`
	P99MS           float64        `json:"p99_ms"`
}

// Summary is the detailed JSON document written by --json-out and printed in
// abbreviated form to stdout.
type Summary struct {
	Algorithm          string             `json:"algorithm"`
	RequestedAlgorithm string             `json:"requested_algorithm"`
	TokensGenerated    int                `json:"tokens_generated"`
	RPS                float64            `json:"rps"`
	ElapsedSeconds     float64            `json:"elapsed_seconds"`
	Elapsed            string             `json:"elapsed"`
	Totals             Totals             `json:"totals"`
	StatusCounts       map[string]int     `json:"status_counts"`
	ErrorCount         int                `json:"error_count"`
	ErrorRate          float64            `json:"error_rate"`
	LatencyMS          LatencyStats       `json:"latency_ms"`
	P50MS              float64            `json:"p50_ms"`
	P95MS              float64            `json:"p95_ms"`
	P99MS              float64            `json:"p99_ms"`
	Config             SummaryConfig      `json:"config"`
	PerAlgorithm       []AlgorithmSummary `json:"per_algorithm,omitempty"`
}

func rate(part, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(part) / float64(total)
}

func rps(completed int, elapsedSeconds float64) float64 {
	if elapsedSeconds <= 0 || completed == 0 {
		return 0
	}
	return float64(completed) / elapsedSeconds
}

// BuildSummary snapshots agg and produces the final run summary. elapsed is
// the measured wall clock from dispatch start through in-flight drain.
func BuildSummary(plan *Plan, cfg SummaryConfig, agg *Aggregator, scheduled, tokensGenerated int, elapsed time.Duration) Summary {
	agg.mu.Lock()
	total := agg.total.snapshot()
	perAlg := make(map[string]accumSnapshot, len(agg.perAlg))
	for alg, acc := range agg.perAlg {
		perAlg[alg] = acc.snapshot()
	}
	agg.mu.Unlock()

	elapsedSeconds := elapsed.Seconds()
	if elapsedSeconds < 0 || math.IsNaN(elapsedSeconds) {
		elapsedSeconds = 0
	}
	latency := ComputeLatencyStats(total.latencies)
	summary := Summary{
		Algorithm:          plan.Label,
		RequestedAlgorithm: plan.Alg,
		TokensGenerated:    tokensGenerated,
		RPS:                rps(total.completed, elapsedSeconds),
		ElapsedSeconds:     elapsedSeconds,
		Elapsed:            elapsed.String(),
		Totals: Totals{
			Scheduled:       scheduled,
			Dispatched:      total.dispatched,
			Completed:       total.completed,
			Errors:          total.errors,
			ErrorRate:       rate(total.errors, total.completed),
			TransportErrors: total.transportErrors,
		},
		StatusCounts: total.statusCounts,
		ErrorCount:   total.errors,
		ErrorRate:    rate(total.errors, total.completed),
		LatencyMS:    latency,
		P50MS:        latency.P50,
		P95MS:        latency.P95,
		P99MS:        latency.P99,
		Config:       cfg,
	}

	if plan.Mode == "mixed" {
		summary.PerAlgorithm = make([]AlgorithmSummary, 0, len(plan.Weights))
		for _, w := range plan.Weights {
			snap := perAlg[w.Alg]
			lat := ComputeLatencyStats(snap.latencies)
			summary.PerAlgorithm = append(summary.PerAlgorithm, AlgorithmSummary{
				Algorithm:       w.Alg,
				Weight:          w.Weight,
				WeightFraction:  w.Fraction,
				RPS:             rps(snap.completed, elapsedSeconds),
				Dispatched:      snap.dispatched,
				Completed:       snap.completed,
				Errors:          snap.errors,
				ErrorRate:       rate(snap.errors, snap.completed),
				TransportErrors: snap.transportErrors,
				StatusCounts:    snap.statusCounts,
				LatencyMS:       lat,
				P50MS:           lat.P50,
				P95MS:           lat.P95,
				P99MS:           lat.P99,
			})
		}
	} else if summary.StatusCounts == nil {
		summary.StatusCounts = map[string]int{}
	}
	return summary
}

// CSVHeader returns the exact header for --csv-out.
func CSVHeader() []string {
	return []string{"algorithm", "rps", "p50_ms", "p95_ms", "p99_ms", "errors"}
}

// CSVRecord returns one CSV data row for the summary.
func (s Summary) CSVRecord() []string {
	return []string{
		s.Algorithm,
		strconv.FormatFloat(s.RPS, 'f', 3, 64),
		strconv.FormatFloat(s.P50MS, 'f', 3, 64),
		strconv.FormatFloat(s.P95MS, 'f', 3, 64),
		strconv.FormatFloat(s.P99MS, 'f', 3, 64),
		strconv.Itoa(s.ErrorCount),
	}
}
