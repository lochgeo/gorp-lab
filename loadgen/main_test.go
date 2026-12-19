package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"gorp-lab/internal/labkeys"
	"gorp-lab/internal/loadcore"
	"gorp-lab/internal/tokens"
)

func TestParseConfigDefaults(t *testing.T) {
	cfg, err := parseConfig(nil, io.Discard)
	if err != nil {
		t.Fatalf("parseConfig defaults: %v", err)
	}
	if cfg.plan.Mode != "mixed" || cfg.plan.Label != "MIXED" || len(cfg.plan.Weights) != len(labkeys.Specs()) {
		t.Errorf("default plan = %+v", cfg.plan)
	}
	if cfg.rate != 1000 || cfg.duration != 10*time.Second || cfg.concurrency != 100 {
		t.Errorf("rate/duration/concurrency = %v/%s/%d", cfg.rate, cfg.duration, cfg.concurrency)
	}
	if cfg.url != "http://127.0.0.1:8080/whoami" || cfg.method != "GET" {
		t.Errorf("url/method = %q/%q", cfg.url, cfg.method)
	}
	if cfg.keysDir != "keys" || cfg.poolSize != 16 || cfg.tokenTTL != time.Hour || cfg.timeout != 5*time.Second {
		t.Errorf("keysDir/poolSize/tokenTTL/timeout = %q/%d/%s/%s", cfg.keysDir, cfg.poolSize, cfg.tokenTTL, cfg.timeout)
	}
	if cfg.maxConnsPerHost != 0 || cfg.maxIdleConnsPerHost != 100 {
		t.Errorf("max conns = %d / idle %d", cfg.maxConnsPerHost, cfg.maxIdleConnsPerHost)
	}
	if cfg.jsonOut != "" || cfg.csvOut != "" {
		t.Errorf("default output paths = %q / %q", cfg.jsonOut, cfg.csvOut)
	}
}

func TestParseConfigValidation(t *testing.T) {
	dir := t.TempDir()
	same := filepath.Join(dir, "same.out")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"unsupported alg", []string{"--alg", "HS256"}, "unsupported algorithm"},
		{"single with mix", []string{"--alg", "PS256", "--mix", "PS256=1"}, "requires --alg mixed"},
		{"none with mix", []string{"--alg", "none", "--mix", "PS256=1"}, "not valid"},
		{"bad mix weight", []string{"--alg", "mixed", "--mix", "PS256=0"}, "positive finite"},
		{"zero rate", []string{"--rate", "0"}, "positive finite"},
		{"negative rate", []string{"--rate", "-5"}, "positive finite"},
		{"NaN rate", []string{"--rate", "NaN"}, "positive finite"},
		{"Inf rate", []string{"--rate", "Inf"}, "positive finite"},
		{"zero duration", []string{"--duration", "0s"}, "positive"},
		{"negative concurrency", []string{"--concurrency", "-1"}, "positive"},
		{"zero pool size", []string{"--pool-size", "0"}, "positive"},
		{"zero token ttl", []string{"--token-ttl", "0s"}, "positive"},
		{"zero timeout", []string{"--timeout", "0s"}, "positive"},
		{"negative max conns", []string{"--max-conns-per-host", "-1"}, ">= 0"},
		{"negative max idle", []string{"--max-idle-conns-per-host", "-1"}, ">= 0"},
		{"bad scheme", []string{"--url", "ftp://127.0.0.1/x"}, "scheme must be http or https"},
		{"relative url", []string{"--url", "/whoami"}, "scheme must be http or https"},
		{"empty method", []string{"--method", ""}, "must not be empty"},
		{"method whitespace", []string{"--method", "BAD METHOD"}, "invalid --method/--url"},
		{"same output path", []string{"--json-out", same, "--csv-out", same}, "must not point to the same file"},
		{"extra positional", []string{"--rate", "10", "extra"}, "unexpected arguments"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig(tc.args, io.Discard)
			if err == nil {
				t.Fatalf("parseConfig(%v) succeeded", tc.args)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
}

var (
	ps256Once sync.Once
	ps256Key  *labkeys.Key
	ps256Err  error
)

func getPS256Key(t *testing.T) *labkeys.Key {
	t.Helper()
	ps256Once.Do(func() {
		spec, _ := labkeys.Lookup("PS256")
		ps256Key, ps256Err = labkeys.GenerateKey(spec)
	})
	if ps256Err != nil {
		t.Fatalf("generate PS256 key: %v", ps256Err)
	}
	return ps256Key
}

func writeSingleKey(t *testing.T, dir string, key *labkeys.Key) {
	t.Helper()
	if err := labkeys.WritePrivateFile(dir, key); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
}

func readSummary(t *testing.T, path string) (loadcore.Summary, []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var summary loadcore.Summary
	if err := json.Unmarshal(data, &summary); err != nil {
		t.Fatalf("decode summary %s: %v", path, err)
	}
	return summary, data
}

func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV %s: %v", path, err)
	}
	return records
}

func assertCSVHeader(t *testing.T, records [][]string) {
	t.Helper()
	if len(records) != 2 {
		t.Fatalf("CSV has %d rows, want header + 1 data row", len(records))
	}
	want := []string{"algorithm", "rps", "p50_ms", "p95_ms", "p99_ms", "errors"}
	if strings.Join(records[0], ",") != strings.Join(want, ",") {
		t.Fatalf("CSV header = %v, want %v", records[0], want)
	}
	for i := 1; i <= 4; i++ {
		if _, err := strconv.ParseFloat(records[1][i], 64); err != nil {
			t.Errorf("CSV column %d = %q is not numeric: %v", i, records[1][i], err)
		}
	}
}

func TestRunNoneBaseline(t *testing.T) {
	var requests atomic.Int64
	var withAuth atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "" {
			withAuth.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	outDir := t.TempDir()
	jsonPath := filepath.Join(outDir, "nested", "summary.json")
	csvPath := filepath.Join(outDir, "nested", "summary.csv")
	var stdout, stderr bytes.Buffer
	args := []string{
		"--alg", "none",
		"--rate", "20",
		"--duration", "500ms",
		"--concurrency", "4",
		"--url", srv.URL + "/whoami",
		"--keys-dir", filepath.Join(outDir, "missing-keys"),
		"--json-out", jsonPath,
		"--csv-out", csvPath,
	}
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, stderr.String())
	}
	if got := requests.Load(); got != 10 {
		t.Errorf("server received %d requests, want 10", got)
	}
	if got := withAuth.Load(); got != 0 {
		t.Errorf("%d baseline requests carried Authorization", got)
	}

	summary, raw := readSummary(t, jsonPath)
	if summary.Algorithm != "NONE" || summary.RequestedAlgorithm != "none" || summary.TokensGenerated != 0 {
		t.Errorf("summary alg/tokens = %q/%q/%d", summary.Algorithm, summary.RequestedAlgorithm, summary.TokensGenerated)
	}
	if summary.Totals.Scheduled != 10 || summary.Totals.Dispatched != 10 || summary.Totals.Completed != 10 || summary.Totals.Errors != 0 {
		t.Errorf("totals = %+v", summary.Totals)
	}
	if summary.ErrorCount != 0 || summary.ErrorRate != 0 {
		t.Errorf("error count/rate = %d/%v", summary.ErrorCount, summary.ErrorRate)
	}
	if !reflect.DeepEqual(summary.StatusCounts, map[string]int{"200": 10}) {
		t.Errorf("status_counts = %v", summary.StatusCounts)
	}
	if summary.RPS <= 0 || summary.RPS > 100 {
		t.Errorf("rps = %v, expected realistic value around 20", summary.RPS)
	}
	if summary.ElapsedSeconds <= 0 || summary.Elapsed == "" {
		t.Errorf("elapsed = %v / %q", summary.ElapsedSeconds, summary.Elapsed)
	}
	if summary.LatencyMS.Count != 10 || summary.P50MS < 0 || summary.P99MS < summary.P50MS {
		t.Errorf("latency = %+v", summary.LatencyMS)
	}
	if summary.PerAlgorithm != nil {
		t.Errorf("none run has per_algorithm: %+v", summary.PerAlgorithm)
	}
	if summary.Config.Rate != 20 || summary.Config.Duration != "500ms" || summary.Config.Concurrency != 4 || summary.Config.Method != "GET" || summary.Config.URL != srv.URL+"/whoami" || summary.Config.PoolSize != 16 {
		t.Errorf("config = %+v", summary.Config)
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"algorithm", "config", "totals", "rps", "status_counts", "error_count", "error_rate", "latency_ms", "elapsed"} {
		if _, ok := doc[field]; !ok {
			t.Errorf("JSON summary missing %q", field)
		}
	}

	records := readCSV(t, csvPath)
	assertCSVHeader(t, records)
	if records[1][0] != "NONE" || records[1][5] != "0" {
		t.Errorf("CSV row = %v", records[1])
	}

	out := stdout.String()
	for _, want := range []string{"algorithm=NONE", "tokens: none", "scheduled=10", "completed=10", "errors=0", "json: ", "csv: "} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestRunSingleSignedPS256(t *testing.T) {
	key := getPS256Key(t)
	keysDir := t.TempDir()
	writeSingleKey(t, keysDir, key)

	var (
		mu     sync.Mutex
		auths  []string
		method string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		method = r.Method
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	outDir := t.TempDir()
	jsonPath := filepath.Join(outDir, "ps256.json")
	csvPath := filepath.Join(outDir, "ps256.csv")
	start := time.Now()
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--alg", "PS256",
		"--rate", "20",
		"--duration", "500ms",
		"--concurrency", "5",
		"--pool-size", "3",
		"--keys-dir", keysDir,
		"--url", srv.URL + "/whoami",
		"--json-out", jsonPath,
		"--csv-out", csvPath,
		"--timeout", "2s",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, stderr.String())
	}

	mu.Lock()
	gotAuths := append([]string(nil), auths...)
	gotMethod := method
	mu.Unlock()
	if len(gotAuths) != 10 {
		t.Fatalf("server received %d requests, want 10", len(gotAuths))
	}
	if gotMethod != "GET" {
		t.Errorf("method = %q, want GET", gotMethod)
	}

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: key.Public, KeyID: key.Spec.Kid, Algorithm: key.Spec.Name, Use: "sig",
	}}}
	seen := map[string]int{}
	for i, auth := range gotAuths {
		if !strings.HasPrefix(auth, "Bearer ") {
			t.Fatalf("request %d Authorization = %q, want Bearer token", i, auth)
		}
		compact := strings.TrimPrefix(auth, "Bearer ")
		verified, err := tokens.VerifyCompact(compact, jwks)
		if err != nil {
			t.Fatalf("request %d token failed verification: %v", i, err)
		}
		if verified.Algorithm != "PS256" || verified.KeyID != key.Spec.Kid {
			t.Errorf("request %d alg/kid = %s/%s", i, verified.Algorithm, verified.KeyID)
		}
		claims := verified.Claims
		if claims.Sub != tokens.DefaultSub || claims.Aud != tokens.DefaultAud || claims.Iss != tokens.DefaultIssuer || claims.ClientID != tokens.DefaultClientID {
			t.Errorf("request %d claims = %+v", i, claims)
		}
		if len(claims.Scope) != 2 || claims.Scope[0] != "read" || claims.Scope[1] != "write" {
			t.Errorf("request %d scope = %v", i, claims.Scope)
		}
		if minExp := start.Add(500*time.Millisecond + 5*time.Minute).Unix(); claims.Exp < minExp {
			t.Errorf("request %d token exp %d earlier than start+duration+5m (%d)", i, claims.Exp, minExp)
		}
		seen[compact]++
	}
	if len(seen) != 3 {
		t.Errorf("saw %d distinct tokens, want pool of 3", len(seen))
	}
	for tok, count := range seen {
		if count < 3 || count > 4 {
			t.Errorf("token %s... used %d times in 10 round-robin requests", tok[:12], count)
		}
	}

	summary, _ := readSummary(t, jsonPath)
	if summary.Algorithm != "PS256" || summary.RequestedAlgorithm != "PS256" || summary.TokensGenerated != 3 {
		t.Errorf("summary alg/tokens = %q/%q/%d", summary.Algorithm, summary.RequestedAlgorithm, summary.TokensGenerated)
	}
	if summary.Totals.Completed != 10 || summary.Totals.Errors != 0 || summary.PerAlgorithm != nil {
		t.Errorf("summary = %+v", summary)
	}
	if summary.Config.PoolSize != 3 || summary.Config.EffectiveTokenTTL != "1h0m0s" || summary.Config.TokenTTL != "1h0m0s" {
		t.Errorf("config ttl/pool = %+v", summary.Config)
	}
	records := readCSV(t, csvPath)
	assertCSVHeader(t, records)
	if records[1][0] != "PS256" || records[1][5] != "0" {
		t.Errorf("CSV row = %v", records[1])
	}
	if !strings.Contains(stdout.String(), "tokens: 3 pre-generated") || !strings.Contains(stdout.String(), "algorithm=PS256") {
		t.Errorf("stdout = %s", stdout.String())
	}
}

func TestRunMixedWithErrors(t *testing.T) {
	psKey := getPS256Key(t)
	esSpec, _ := labkeys.Lookup("ES256")
	esKey, err := labkeys.GenerateKey(esSpec)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	keysDir := t.TempDir()
	writeSingleKey(t, keysDir, psKey)
	writeSingleKey(t, keysDir, esKey)

	var (
		mu    sync.Mutex
		auths []string
		count atomic.Int64
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := count.Add(1)
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		if n%5 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"synthetic"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	outDir := t.TempDir()
	jsonPath := filepath.Join(outDir, "mixed.json")
	csvPath := filepath.Join(outDir, "mixed.csv")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--alg", "mixed",
		"--mix", "PS256=3,ES256=1",
		"--rate", "40",
		"--duration", "1500ms",
		"--concurrency", "4",
		"--pool-size", "2",
		"--keys-dir", keysDir,
		"--url", srv.URL + "/whoami",
		"--json-out", jsonPath,
		"--csv-out", csvPath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit = %d, stderr = %s", code, stderr.String())
	}

	mu.Lock()
	gotAuths := append([]string(nil), auths...)
	mu.Unlock()
	if len(gotAuths) != 60 {
		t.Fatalf("server received %d requests, want 60", len(gotAuths))
	}

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: psKey.Public, KeyID: psKey.Spec.Kid, Algorithm: "PS256", Use: "sig"},
		{Key: esKey.Public, KeyID: esKey.Spec.Kid, Algorithm: "ES256", Use: "sig"},
	}}
	seenByAlg := map[string]map[string]bool{"PS256": {}, "ES256": {}}
	for i, auth := range gotAuths {
		compact := strings.TrimPrefix(auth, "Bearer ")
		verified, err := tokens.VerifyCompact(compact, jwks)
		if err != nil {
			t.Fatalf("request %d token failed verification: %v", i, err)
		}
		if _, ok := seenByAlg[verified.Algorithm]; !ok {
			t.Fatalf("request %d unexpected alg %q", i, verified.Algorithm)
		}
		seenByAlg[verified.Algorithm][compact] = true
	}
	for alg, seen := range seenByAlg {
		if len(seen) == 0 || len(seen) > 2 {
			t.Errorf("%s distinct tokens used = %d, want 1..2 (pool size 2/alg)", alg, len(seen))
		}
	}

	summary, _ := readSummary(t, jsonPath)
	if summary.Algorithm != "MIXED" || summary.TokensGenerated != 4 {
		t.Errorf("algorithm/tokens = %q/%d, want MIXED/4", summary.Algorithm, summary.TokensGenerated)
	}
	if summary.Totals.Scheduled != 60 || summary.Totals.Completed != 60 || summary.Totals.Errors != 12 || summary.ErrorCount != 12 {
		t.Errorf("totals = %+v error_count=%d", summary.Totals, summary.ErrorCount)
	}
	if math.Abs(summary.ErrorRate-0.2) > 1e-12 {
		t.Errorf("error_rate = %v, want 0.2", summary.ErrorRate)
	}
	if len(summary.StatusCounts) != 2 || summary.StatusCounts["200"] != 48 || summary.StatusCounts["500"] != 12 {
		t.Errorf("status_counts = %v", summary.StatusCounts)
	}
	if len(summary.PerAlgorithm) != 2 {
		t.Fatalf("per_algorithm = %+v, want 2", summary.PerAlgorithm)
	}
	ps, es := summary.PerAlgorithm[0], summary.PerAlgorithm[1]
	if ps.Algorithm != "PS256" || ps.Weight != 3 || math.Abs(ps.WeightFraction-0.75) > 1e-12 {
		t.Errorf("PS256 per_algorithm = %+v", ps)
	}
	if es.Algorithm != "ES256" || es.Weight != 1 || math.Abs(es.WeightFraction-0.25) > 1e-12 {
		t.Errorf("ES256 per_algorithm = %+v", es)
	}
	if ps.Completed < 1 || es.Completed < 1 {
		t.Errorf("expected both algorithms dispatched at least once over 60 draws: ps=%d es=%d", ps.Completed, es.Completed)
	}
	if ps.Completed+es.Completed != 60 || ps.Dispatched+es.Dispatched != 60 || ps.Errors+es.Errors != 12 {
		t.Errorf("per-alg totals do not sum: ps=%+v es=%+v", ps, es)
	}
	if ps.RPS+es.RPS < summary.RPS-0.001 || ps.RPS+es.RPS > summary.RPS+0.001 {
		t.Errorf("per-alg RPS sum %v != overall %v", ps.RPS+es.RPS, summary.RPS)
	}

	records := readCSV(t, csvPath)
	assertCSVHeader(t, records)
	if records[1][0] != "MIXED" || records[1][5] != "12" {
		t.Errorf("CSV row = %v", records[1])
	}
	if out := stdout.String(); !strings.Contains(out, "algorithm=MIXED") || !strings.Contains(out, "per-alg:") || !strings.Contains(out, "PS256") || !strings.Contains(out, "ES256") {
		t.Errorf("stdout = %s", out)
	}
}

func TestRunTransportErrorsAndFailures(t *testing.T) {
	t.Run("connection refused counts as transport error", func(t *testing.T) {
		closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := closed.URL + "/whoami"
		closed.Close()

		outDir := t.TempDir()
		jsonPath := filepath.Join(outDir, "dead.json")
		csvPath := filepath.Join(outDir, "dead.csv")
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--alg", "none",
			"--rate", "5",
			"--duration", "100ms",
			"--timeout", "500ms",
			"--concurrency", "2",
			"--url", deadURL,
			"--json-out", jsonPath,
			"--csv-out", csvPath,
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run exit = %d, stderr = %s", code, stderr.String())
		}
		summary, _ := readSummary(t, jsonPath)
		if summary.Totals.Completed != 1 || summary.Totals.Errors != 1 || summary.Totals.TransportErrors != 1 {
			t.Errorf("totals = %+v", summary.Totals)
		}
		if summary.ErrorCount != 1 || summary.ErrorRate != 1 || len(summary.StatusCounts) != 0 {
			t.Errorf("error_count=%d rate=%v status_counts=%v", summary.ErrorCount, summary.ErrorRate, summary.StatusCounts)
		}
		records := readCSV(t, csvPath)
		assertCSVHeader(t, records)
		if records[1][0] != "NONE" || records[1][5] != "1" {
			t.Errorf("CSV row = %v", records[1])
		}
	})

	t.Run("missing signing keys fails before requests", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--alg", "PS256",
			"--rate", "1",
			"--duration", "100ms",
			"--keys-dir", filepath.Join(t.TempDir(), "no-keys"),
			"--url", "http://127.0.0.1:1/whoami",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit = %d, want 1; stderr = %s", code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout not empty on key failure: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "load signing key") {
			t.Errorf("stderr = %q", stderr.String())
		}
	})

	t.Run("invalid algorithm is CLI error", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"--alg", "RS1"}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit = %d, want 2", code)
		}
		if stdout.Len() != 0 || !strings.Contains(stderr.String(), "unsupported algorithm") {
			t.Errorf("stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})

	t.Run("help exits zero", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
			t.Fatalf("--help exit = %d, want 0", code)
		}
		if !strings.Contains(stderr.String(), "Usage: loadgen") {
			t.Errorf("help output = %q", stderr.String())
		}
	})
}
