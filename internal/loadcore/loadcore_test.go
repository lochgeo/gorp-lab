package loadcore

import (
	"encoding/json"
	"errors"
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"gorp-lab/internal/labkeys"
)

func TestBuildPlan(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		plan, err := BuildPlan("none", "")
		if err != nil {
			t.Fatal(err)
		}
		if plan.Mode != "none" || plan.Label != "NONE" || len(plan.Weights) != 0 {
			t.Fatalf("plan = %+v", plan)
		}
	})

	t.Run("single", func(t *testing.T) {
		plan, err := BuildPlan("ML-DSA-65", "")
		if err != nil {
			t.Fatal(err)
		}
		if plan.Mode != "single" || plan.Label != "ML-DSA-65" {
			t.Fatalf("plan = %+v", plan)
		}
		if len(plan.Weights) != 1 || plan.Weights[0].Alg != "ML-DSA-65" || plan.Weights[0].Weight != 1 || plan.Weights[0].Fraction != 1 {
			t.Fatalf("weights = %+v", plan.Weights)
		}
	})

	t.Run("mixed default equal weights", func(t *testing.T) {
		plan, err := BuildPlan("mixed", "")
		if err != nil {
			t.Fatal(err)
		}
		if plan.Mode != "mixed" || plan.Label != "MIXED" {
			t.Fatalf("plan = %+v", plan)
		}
		if len(plan.Weights) != len(labkeys.Specs()) {
			t.Fatalf("got %d weights, want %d", len(plan.Weights), len(labkeys.Specs()))
		}
		for i, w := range plan.Weights {
			if w.Weight != 1 {
				t.Errorf("weight[%d] = %v, want 1", i, w.Weight)
			}
			if math.Abs(w.Fraction-1.0/float64(len(labkeys.Specs()))) > 1e-12 {
				t.Errorf("fraction[%d] = %v, want %v", i, w.Fraction, 1.0/float64(len(labkeys.Specs())))
			}
		}
	})

	t.Run("mixed custom weights", func(t *testing.T) {
		plan, err := BuildPlan("mixed", " PS256 = 2 , ML-DSA-65=1 ")
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Weights) != 2 {
			t.Fatalf("got %d weights, want 2", len(plan.Weights))
		}
		if plan.Weights[0].Alg != "PS256" || plan.Weights[0].Weight != 2 || math.Abs(plan.Weights[0].Fraction-2.0/3.0) > 1e-12 {
			t.Errorf("weight[0] = %+v", plan.Weights[0])
		}
		if plan.Weights[1].Alg != "ML-DSA-65" || plan.Weights[1].Weight != 1 || math.Abs(plan.Weights[1].Fraction-1.0/3.0) > 1e-12 {
			t.Errorf("weight[1] = %+v", plan.Weights[1])
		}
		if sum := plan.Weights[0].Fraction + plan.Weights[1].Fraction; math.Abs(sum-1) > 1e-12 {
			t.Errorf("fractions sum to %v", sum)
		}
	})

	invalid := []struct {
		name, alg, mix, want string
	}{
		{"empty alg", "", "", "unsupported algorithm"},
		{"unsupported alg", "HS256", "", "unsupported algorithm"},
		{"none uppercase rejected", "NONE", "", "unsupported algorithm"},
		{"none with mix", "none", "PS256=1", "not valid with --alg none"},
		{"single with mix", "PS256", "PS256=1", "requires --alg mixed"},
		{"mix missing equals", "mixed", "PS256", "want ALG=WEIGHT"},
		{"mix empty weight", "mixed", "PS256=", "want ALG=WEIGHT"},
		{"mix empty alg", "mixed", "=2", "want ALG=WEIGHT"},
		{"mix extra equals", "mixed", "PS256=1=2", "want ALG=WEIGHT"},
		{"mix empty entry", "mixed", "PS256=1,", "empty entry"},
		{"mix leading comma", "mixed", ",PS256=1", "empty entry"},
		{"mix zero weight", "mixed", "PS256=0", "positive finite"},
		{"mix negative weight", "mixed", "PS256=-1", "positive finite"},
		{"mix bad number", "mixed", "PS256=abc", "positive finite"},
		{"mix NaN", "mixed", "PS256=NaN", "positive finite"},
		{"mix Inf", "mixed", "PS256=Inf", "positive finite"},
		{"mix duplicate", "mixed", "PS256=1,PS256=2", "duplicate"},
		{"mix unsupported", "mixed", "BOGUS=1", "invalid --mix algorithm"},
		{"mix none", "mixed", "none=1", "invalid --mix algorithm"},
		{"mix mixed", "mixed", "mixed=1", "invalid --mix algorithm"},
		{"mix lowercase alg", "mixed", "ps256=1", "invalid --mix algorithm"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildPlan(tc.alg, tc.mix)
			if err == nil {
				t.Fatalf("BuildPlan(%q,%q) succeeded", tc.alg, tc.mix)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
}

func TestEffectiveTokenTTL(t *testing.T) {
	cases := []struct {
		requested, duration, want time.Duration
	}{
		{time.Hour, 10 * time.Second, time.Hour},
		{time.Hour, 55 * time.Minute, time.Hour + time.Second},
		{time.Hour, 2 * time.Hour, 2*time.Hour + 5*time.Minute + time.Second},
		{30 * time.Minute, time.Minute, 30 * time.Minute},
	}
	for _, tc := range cases {
		got := EffectiveTokenTTL(tc.requested, tc.duration)
		if got != tc.want {
			t.Errorf("EffectiveTokenTTL(%s,%s) = %s, want %s", tc.requested, tc.duration, got, tc.want)
		}
		if got < tc.requested {
			t.Errorf("effective TTL %s shorter than requested %s", got, tc.requested)
		}
		if got < tc.duration+5*time.Minute {
			t.Errorf("effective TTL %s shorter than duration+5m %s", got, tc.duration+5*time.Minute)
		}
	}
}

func TestTargetRequestsAndSchedule(t *testing.T) {
	if got := TargetRequests(1000, 10*time.Second); got != 10000 {
		t.Errorf("1000rps*10s = %d, want 10000", got)
	}
	if got := TargetRequests(100, time.Second); got != 100 {
		t.Errorf("100rps*1s = %d, want 100", got)
	}
	if got := TargetRequests(33.3, 1500*time.Millisecond); got != 50 {
		t.Errorf("33.3rps*1.5s = %d, want 50", got)
	}
	if got := TargetRequests(0.5, time.Second); got != 1 {
		t.Errorf("0.5rps*1s = %d, want 1", got)
	}
	for _, bad := range []struct {
		rate float64
		dur  time.Duration
	}{{0, time.Second}, {-1, time.Second}, {math.NaN(), time.Second}, {math.Inf(1), time.Second}, {10, 0}, {10, -time.Second}} {
		if got := TargetRequests(bad.rate, bad.dur); got != 0 {
			t.Errorf("TargetRequests(%v,%s) = %d, want 0", bad.rate, bad.dur, got)
		}
	}

	if got := ScheduledOffset(0, 100); got != 0 {
		t.Errorf("offset(0) = %s, want 0", got)
	}
	if got := ScheduledOffset(1, 100); got != 10*time.Millisecond {
		t.Errorf("offset(1) = %s, want 10ms", got)
	}
	if got := ScheduledOffset(99, 100); got != 990*time.Millisecond {
		t.Errorf("offset(99) = %s, want 990ms", got)
	}
	prev := time.Duration(-1)
	for i := 0; i < 1000; i++ {
		off := ScheduledOffset(i, 1000)
		if off <= prev {
			t.Fatalf("offsets not increasing at %d: %s <= %s", i, off, prev)
		}
		if off >= time.Second {
			t.Fatalf("offset %d = %s landed outside a 1s window", i, off)
		}
		prev = off
	}
	if got := ScheduledOffset(-1, 100); got != 0 {
		t.Errorf("offset(-1) = %s, want 0", got)
	}
	if got := ScheduledOffset(5, 0); got != 0 {
		t.Errorf("offset with zero rate = %s, want 0", got)
	}
}

func TestPercentiles(t *testing.T) {
	samples := []float64{5, 1, 4, 2, 3}
	original := append([]float64(nil), samples...)
	stats := ComputeLatencyStats(samples)
	if !reflect.DeepEqual(samples, original) {
		t.Fatalf("ComputeLatencyStats mutated input: %v -> %v", original, samples)
	}
	if stats.P50 != 3 || stats.P95 != 5 || stats.P99 != 5 || stats.Min != 1 || stats.Max != 5 || stats.Count != 5 {
		t.Fatalf("stats = %+v", stats)
	}
	if math.Abs(stats.Mean-3) > 1e-12 {
		t.Errorf("mean = %v, want 3", stats.Mean)
	}

	hundred := make([]float64, 0, 100)
	for i := 100; i >= 1; i-- {
		hundred = append(hundred, float64(i))
	}
	stats = ComputeLatencyStats(hundred)
	if stats.P50 != 50 || stats.P95 != 95 || stats.P99 != 99 || stats.Min != 1 || stats.Max != 100 || stats.Count != 100 {
		t.Errorf("100-sample stats = %+v", stats)
	}
	if math.Abs(stats.Mean-50.5) > 1e-12 {
		t.Errorf("mean = %v, want 50.5", stats.Mean)
	}

	// Nearest-rank on an even count selects the lower middle element.
	four := ComputeLatencyStats([]float64{1, 2, 3, 4})
	if four.P50 != 2 || four.P95 != 4 || four.P99 != 4 {
		t.Errorf("four-sample stats = %+v", four)
	}
	if zero := ComputeLatencyStats(nil); zero != (LatencyStats{}) {
		t.Errorf("empty stats = %+v, want zero", zero)
	}

	sorted := []float64{10, 20, 30, 40}
	if got := PercentileSorted(sorted, 0); got != 10 {
		t.Errorf("p0 = %v, want 10", got)
	}
	if got := PercentileSorted(sorted, 100); got != 40 {
		t.Errorf("p100 = %v, want 40", got)
	}
	if got := PercentileSorted(sorted, 50); got != 20 {
		t.Errorf("p50 = %v, want 20", got)
	}
	if got := PercentileSorted(nil, 50); got != 0 {
		t.Errorf("empty p50 = %v, want 0", got)
	}
}

func testSummaryConfig() SummaryConfig {
	return SummaryConfig{
		Rate:                100,
		Duration:            "2s",
		DurationSeconds:     2,
		Concurrency:         5,
		URL:                 "http://127.0.0.1:8080/whoami",
		Method:              "GET",
		PoolSize:            16,
		TokenTTL:            "1h",
		EffectiveTokenTTL:   "1h",
		Timeout:             "5s",
		MaxConnsPerHost:     0,
		MaxIdleConnsPerHost: 100,
		KeysDir:             "keys",
	}
}

func TestAggregatorMixedSummary(t *testing.T) {
	plan, err := BuildPlan("mixed", "PS256=2,ML-DSA-65=1")
	if err != nil {
		t.Fatal(err)
	}
	agg := NewAggregator(plan)
	agg.RecordDispatched("PS256")
	agg.RecordDispatched("PS256")
	agg.RecordDispatched("PS256")
	agg.RecordDispatched("ML-DSA-65")

	agg.Record("PS256", 200, nil, 10*time.Millisecond)
	agg.Record("PS256", 500, nil, 20*time.Millisecond)
	agg.Record("PS256", 0, errors.New("connection refused"), 30*time.Millisecond)
	agg.Record("ML-DSA-65", 302, nil, 40*time.Millisecond)

	summary := BuildSummary(plan, testSummaryConfig(), agg, 10, 32, 2*time.Second)
	if summary.Algorithm != "MIXED" || summary.RequestedAlgorithm != "mixed" || summary.TokensGenerated != 32 {
		t.Errorf("summary header = %+v", summary)
	}
	if summary.RPS != 2.0 {
		t.Errorf("rps = %v, want 2.0", summary.RPS)
	}
	if summary.ElapsedSeconds != 2 || summary.Elapsed != "2s" {
		t.Errorf("elapsed = %v / %q", summary.ElapsedSeconds, summary.Elapsed)
	}
	wantTotals := Totals{Scheduled: 10, Dispatched: 4, Completed: 4, Errors: 3, ErrorRate: 0.75, TransportErrors: 1}
	if summary.Totals != wantTotals {
		t.Errorf("totals = %+v, want %+v", summary.Totals, wantTotals)
	}
	if summary.ErrorCount != 3 || summary.ErrorRate != 0.75 {
		t.Errorf("error_count=%d error_rate=%v", summary.ErrorCount, summary.ErrorRate)
	}
	wantStatus := map[string]int{"200": 1, "500": 1, "302": 1}
	if !reflect.DeepEqual(summary.StatusCounts, wantStatus) {
		t.Errorf("status_counts = %v, want %v", summary.StatusCounts, wantStatus)
	}
	if summary.P50MS != 20 || summary.P95MS != 40 || summary.P99MS != 40 {
		t.Errorf("percentiles = %v/%v/%v, want 20/40/40", summary.P50MS, summary.P95MS, summary.P99MS)
	}
	if summary.LatencyMS.P50 != 20 || summary.LatencyMS.Count != 4 || summary.LatencyMS.Min != 10 || summary.LatencyMS.Max != 40 {
		t.Errorf("latency_ms = %+v", summary.LatencyMS)
	}

	if len(summary.PerAlgorithm) != 2 {
		t.Fatalf("per_algorithm = %+v, want 2 entries", summary.PerAlgorithm)
	}
	ps, ml := summary.PerAlgorithm[0], summary.PerAlgorithm[1]
	if ps.Algorithm != "PS256" || ps.Weight != 2 || math.Abs(ps.WeightFraction-2.0/3.0) > 1e-12 {
		t.Errorf("PS256 weight fields = %+v", ps)
	}
	if ps.Dispatched != 3 || ps.Completed != 3 || ps.Errors != 2 || ps.TransportErrors != 1 || ps.RPS != 1.5 {
		t.Errorf("PS256 totals = %+v", ps)
	}
	if math.Abs(ps.ErrorRate-2.0/3.0) > 1e-12 {
		t.Errorf("PS256 error_rate = %v", ps.ErrorRate)
	}
	if !reflect.DeepEqual(ps.StatusCounts, map[string]int{"200": 1, "500": 1}) {
		t.Errorf("PS256 status counts = %v", ps.StatusCounts)
	}
	if ps.P50MS != 20 || ps.P95MS != 30 || ps.P99MS != 30 {
		t.Errorf("PS256 percentiles = %v/%v/%v", ps.P50MS, ps.P95MS, ps.P99MS)
	}
	if ml.Algorithm != "ML-DSA-65" || math.Abs(ml.WeightFraction-1.0/3.0) > 1e-12 || ml.Dispatched != 1 || ml.Completed != 1 || ml.Errors != 1 || ml.RPS != 0.5 || ml.P50MS != 40 {
		t.Errorf("ML-DSA-65 fields = %+v", ml)
	}
	if !reflect.DeepEqual(ml.StatusCounts, map[string]int{"302": 1}) {
		t.Errorf("ML-DSA-65 status counts = %v", ml.StatusCounts)
	}

	// Verify the JSON field contract.
	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"algorithm", "requested_algorithm", "tokens_generated", "rps", "elapsed_seconds", "elapsed",
		"totals", "status_counts", "error_count", "error_rate", "latency_ms", "p50_ms", "p95_ms", "p99_ms",
		"config", "per_algorithm",
	} {
		if _, ok := doc[field]; !ok {
			t.Errorf("summary JSON missing %q", field)
		}
	}
	latency := doc["latency_ms"].(map[string]any)
	for _, field := range []string{"p50", "p95", "p99", "min", "max", "mean", "count"} {
		if _, ok := latency[field]; !ok {
			t.Errorf("latency_ms JSON missing %q", field)
		}
	}
	cfg := doc["config"].(map[string]any)
	for _, field := range []string{
		"rate", "duration", "duration_seconds", "concurrency", "url", "method", "pool_size",
		"token_ttl", "effective_token_ttl", "timeout", "max_conns_per_host", "max_idle_conns_per_host", "keys_dir",
	} {
		if _, ok := cfg[field]; !ok {
			t.Errorf("config JSON missing %q", field)
		}
	}
	totals := doc["totals"].(map[string]any)
	for _, field := range []string{"scheduled", "dispatched", "completed", "errors", "error_rate", "transport_errors"} {
		if _, ok := totals[field]; !ok {
			t.Errorf("totals JSON missing %q", field)
		}
	}
	per := doc["per_algorithm"].([]any)
	first := per[0].(map[string]any)
	for _, field := range []string{
		"algorithm", "weight", "weight_fraction", "rps", "dispatched", "completed", "errors",
		"error_rate", "status_counts", "latency_ms", "p50_ms", "p95_ms", "p99_ms",
	} {
		if _, ok := first[field]; !ok {
			t.Errorf("per_algorithm JSON missing %q", field)
		}
	}
}

func TestSummarySingleNoneAndCSV(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		plan, _ := BuildPlan("PS256", "")
		agg := NewAggregator(plan)
		agg.RecordDispatched("PS256")
		agg.Record("PS256", 200, nil, 5*time.Millisecond)
		summary := BuildSummary(plan, testSummaryConfig(), agg, 1, 16, time.Second)
		if summary.Algorithm != "PS256" || summary.RequestedAlgorithm != "PS256" {
			t.Errorf("algorithm fields = %q / %q", summary.Algorithm, summary.RequestedAlgorithm)
		}
		if summary.PerAlgorithm != nil {
			t.Errorf("single-alg summary unexpectedly has per_algorithm: %+v", summary.PerAlgorithm)
		}
		if summary.RPS != 1 || summary.P50MS != 5 || summary.P95MS != 5 || summary.P99MS != 5 || summary.ErrorCount != 0 {
			t.Errorf("summary = %+v", summary)
		}
		wantCSV := []string{"PS256", "1.000", "5.000", "5.000", "5.000", "0"}
		if got := summary.CSVRecord(); !reflect.DeepEqual(got, wantCSV) {
			t.Errorf("CSVRecord = %v, want %v", got, wantCSV)
		}
		raw, _ := json.Marshal(summary)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		if _, exists := doc["per_algorithm"]; exists {
			t.Errorf("single-alg JSON unexpectedly includes per_algorithm")
		}
	})

	t.Run("none", func(t *testing.T) {
		plan, _ := BuildPlan("none", "")
		agg := NewAggregator(plan)
		agg.RecordDispatched("")
		agg.RecordDispatched("")
		agg.Record("", 200, nil, 2*time.Millisecond)
		agg.Record("", 401, nil, 4*time.Millisecond)
		summary := BuildSummary(plan, testSummaryConfig(), agg, 2, 0, time.Second)
		if summary.Algorithm != "NONE" || summary.TokensGenerated != 0 {
			t.Errorf("none summary = %+v", summary)
		}
		if summary.Totals.Dispatched != 2 || summary.Totals.Completed != 2 || summary.ErrorCount != 1 || summary.ErrorRate != 0.5 {
			t.Errorf("none totals = %+v, errors=%d rate=%v", summary.Totals, summary.ErrorCount, summary.ErrorRate)
		}
		if !reflect.DeepEqual(summary.StatusCounts, map[string]int{"200": 1, "401": 1}) {
			t.Errorf("none status counts = %v", summary.StatusCounts)
		}
		if summary.PerAlgorithm != nil {
			t.Errorf("none summary has per_algorithm")
		}
		if got := summary.CSVRecord()[0]; got != "NONE" {
			t.Errorf("none CSV label = %q, want NONE", got)
		}
	})

	t.Run("csv header", func(t *testing.T) {
		want := []string{"algorithm", "rps", "p50_ms", "p95_ms", "p99_ms", "errors"}
		if !reflect.DeepEqual(CSVHeader(), want) {
			t.Errorf("CSVHeader = %v, want %v", CSVHeader(), want)
		}
	})

	t.Run("zero completed", func(t *testing.T) {
		plan, _ := BuildPlan("PS256", "")
		agg := NewAggregator(plan)
		summary := BuildSummary(plan, testSummaryConfig(), agg, 10, 16, 0)
		if summary.RPS != 0 || summary.ErrorRate != 0 || summary.StatusCounts == nil || len(summary.StatusCounts) != 0 {
			t.Errorf("empty summary = %+v", summary)
		}
	})
}

func TestTokenPoolWeightedRoundRobin(t *testing.T) {
	plan, err := BuildPlan("mixed", "PS256=2,ML-DSA-65=1")
	if err != nil {
		t.Fatal(err)
	}
	tokensByAlg := map[string][]string{
		"PS256":     {"p1", "p2", "p3"},
		"ML-DSA-65": {"m1", "m2"},
	}
	pool, err := NewTokenPoolWithRand(plan, tokensByAlg, rand.New(rand.NewSource(42)))
	if err != nil {
		t.Fatalf("NewTokenPoolWithRand: %v", err)
	}
	if pool.TotalTokens() != 5 {
		t.Fatalf("TotalTokens = %d, want 5", pool.TotalTokens())
	}

	const draws = 30000
	algCounts := map[string]int{}
	tokenCounts := map[string]int{}
	valid := map[string]bool{"p1": true, "p2": true, "p3": true, "m1": true, "m2": true}
	for i := 0; i < draws; i++ {
		tok, alg, err := pool.Next()
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if !valid[tok] {
			t.Fatalf("pool returned unknown token %q", tok)
		}
		if strings.HasPrefix(tok, "p") && alg != "PS256" || strings.HasPrefix(tok, "m") && alg != "ML-DSA-65" {
			t.Fatalf("token %q labeled with wrong alg %q", tok, alg)
		}
		algCounts[alg]++
		tokenCounts[tok]++
	}
	if got := algCounts["PS256"] + algCounts["ML-DSA-65"]; got != draws {
		t.Fatalf("alg counts sum to %d, want %d", got, draws)
	}
	// Expected 2/3 vs 1/3; allow >6 standard deviations.
	if ps := algCounts["PS256"]; ps < 19500 || ps > 20500 {
		t.Errorf("PS256 selections = %d of %d, want about 20000", ps, draws)
	}
	if ml := algCounts["ML-DSA-65"]; ml < 9500 || ml > 10500 {
		t.Errorf("ML-DSA-65 selections = %d of %d, want about 10000", ml, draws)
	}
	// Within each algorithm tokens are strictly round-robin.
	for _, group := range [][]string{{"p1", "p2", "p3"}, {"m1", "m2"}} {
		minC, maxC := math.MaxInt, 0
		for _, tok := range group {
			c := tokenCounts[tok]
			if c < minC {
				minC = c
			}
			if c > maxC {
				maxC = c
			}
			if c == 0 {
				t.Errorf("token %s never selected", tok)
			}
		}
		if maxC-minC > 1 {
			t.Errorf("tokens %v counts not balanced: %v", group, tokenCounts)
		}
	}
}

func TestTokenPoolSingleNoneAndErrors(t *testing.T) {
	t.Run("single round robin", func(t *testing.T) {
		plan, _ := BuildPlan("PS256", "")
		pool, err := NewTokenPool(plan, map[string][]string{"PS256": {"a", "b"}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for i := 0; i < 5; i++ {
			tok, alg, err := pool.Next()
			if err != nil {
				t.Fatal(err)
			}
			if alg != "PS256" {
				t.Errorf("alg = %q, want PS256", alg)
			}
			got = append(got, tok)
		}
		want := []string{"a", "b", "a", "b", "a"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("sequence = %v, want %v", got, want)
		}
	})

	t.Run("none", func(t *testing.T) {
		plan, _ := BuildPlan("none", "")
		pool, err := NewTokenPool(plan, nil)
		if err != nil {
			t.Fatal(err)
		}
		if pool.TotalTokens() != 0 {
			t.Errorf("TotalTokens = %d, want 0", pool.TotalTokens())
		}
		if _, _, err := pool.Next(); err == nil {
			t.Error("Next on none pool succeeded")
		}
	})

	t.Run("errors", func(t *testing.T) {
		if _, err := NewTokenPool(nil, nil); err == nil {
			t.Error("nil plan accepted")
		}
		mixed, _ := BuildPlan("mixed", "PS256=1,ES256=1")
		if _, err := NewTokenPool(mixed, map[string][]string{"PS256": {"a"}}); err == nil {
			t.Error("missing ES256 pool accepted")
		}
		if _, err := NewTokenPool(mixed, map[string][]string{"PS256": {"a"}, "ES256": {""}}); err == nil {
			t.Error("empty token accepted")
		}
		single, _ := BuildPlan("PS256", "")
		badPlan := *single
		badPlan.Weights = []AlgWeight{{Alg: "PS256", Weight: 0}}
		if _, err := NewTokenPool(&badPlan, map[string][]string{"PS256": {"a"}}); err == nil {
			t.Error("zero weight accepted")
		}
	})
}
