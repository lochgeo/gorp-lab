// Command loadgen drives a controlled, fixed-rate HTTP load against a target
// (normally Gorp) using a pool of tokens pre-generated before the timed run.
package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gorp-lab/internal/labkeys"
	"gorp-lab/internal/loadcore"
	"gorp-lab/internal/tokens"
)

type config struct {
	plan                *loadcore.Plan
	rate                float64
	duration            time.Duration
	concurrency         int
	url                 string
	method              string
	keysDir             string
	poolSize            int
	payloadPadBytes     int
	tokenTTL            time.Duration
	timeout             time.Duration
	maxConnsPerHost     int
	maxIdleConnsPerHost int
	jsonOut             string
	csvOut              string
}

type flagParseError struct{ err error }

func (e *flagParseError) Error() string { return e.err.Error() }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseConfig(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var fe *flagParseError
		if errors.As(err, &fe) {
			// flag already printed the error and usage to stderr.
			return 2
		}
		fmt.Fprintf(stderr, "loadgen: %v\n", err)
		return 2
	}

	summary, err := runLoad(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "loadgen: %v\n", err)
		return 1
	}

	if cfg.jsonOut != "" {
		if err := writeJSONSummary(cfg.jsonOut, summary); err != nil {
			fmt.Fprintf(stderr, "loadgen: %v\n", err)
			printHumanSummary(stdout, summary)
			return 1
		}
	}
	if cfg.csvOut != "" {
		if err := writeCSVSummary(cfg.csvOut, summary); err != nil {
			fmt.Fprintf(stderr, "loadgen: %v\n", err)
			printHumanSummary(stdout, summary)
			return 1
		}
	}

	printHumanSummary(stdout, summary)
	if cfg.jsonOut != "" {
		fmt.Fprintf(stdout, "json: %s\n", filepath.Clean(cfg.jsonOut))
	}
	if cfg.csvOut != "" {
		fmt.Fprintf(stdout, "csv: %s\n", filepath.Clean(cfg.csvOut))
	}
	return 0
}

func parseConfig(args []string, stderr io.Writer) (*config, error) {
	fs := flag.NewFlagSet("loadgen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	alg := fs.String("alg", "mixed", "none (no Authorization header), mixed, or one of the 9 signing algorithms")
	mix := fs.String("mix", "", "weighted algorithms for --alg mixed, e.g. PS256=2,ML-DSA-65=1 (default: equal weights for all 9)")
	rate := fs.Float64("rate", 1000, "target request rate in requests/second")
	duration := fs.Duration("duration", 10*time.Second, "dispatch window duration")
	concurrency := fs.Int("concurrency", 100, "maximum in-flight requests")
	urlStr := fs.String("url", "http://127.0.0.1:8080/whoami", "target URL")
	method := fs.String("method", "GET", "HTTP method")
	keysDir := fs.String("keys-dir", "keys", "directory containing private/ signing keys")
	poolSize := fs.Int("pool-size", 16, "pre-generated tokens per algorithm")
	payloadPad := fs.Int("payload-pad-bytes", 0, "add a synthetic app_data claim of this many bytes to every pooled token (fat-JWT scenario; 1024 = 1 KiB)")
	tokenTTL := fs.Duration("token-ttl", time.Hour, "requested token lifetime (extended automatically when needed)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
	maxConns := fs.Int("max-conns-per-host", 0, "http.Transport.MaxConnsPerHost (0 = unlimited)")
	maxIdle := fs.Int("max-idle-conns-per-host", 100, "http.Transport.MaxIdleConnsPerHost")
	jsonOut := fs.String("json-out", "", "optional path for the detailed JSON summary")
	csvOut := fs.String("csv-out", "", "optional path for the one-row CSV summary")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: loadgen [flags]\n\n")
		fmt.Fprintf(fs.Output(), "Controlled-rate benchmark. Tokens are pre-generated before the timed run;\n")
		fmt.Fprintf(fs.Output(), "nothing is signed during the timed run.\n\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, flag.ErrHelp
		}
		return nil, &flagParseError{err: err}
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	plan, err := loadcore.BuildPlan(*alg, *mix)
	if err != nil {
		return nil, err
	}
	if math.IsNaN(*rate) || math.IsInf(*rate, 0) || *rate <= 0 {
		return nil, fmt.Errorf("--rate must be a positive finite number, got %v", *rate)
	}
	if *duration <= 0 {
		return nil, fmt.Errorf("--duration must be positive, got %s", *duration)
	}
	if *concurrency <= 0 {
		return nil, fmt.Errorf("--concurrency must be positive, got %d", *concurrency)
	}
	if *poolSize <= 0 {
		return nil, fmt.Errorf("--pool-size must be positive, got %d", *poolSize)
	}
	if *payloadPad < 0 {
		return nil, fmt.Errorf("--payload-pad-bytes must be >= 0, got %d", *payloadPad)
	}
	if *tokenTTL <= 0 {
		return nil, fmt.Errorf("--token-ttl must be positive, got %s", *tokenTTL)
	}
	if *timeout <= 0 {
		return nil, fmt.Errorf("--timeout must be positive, got %s", *timeout)
	}
	if *maxConns < 0 {
		return nil, fmt.Errorf("--max-conns-per-host must be >= 0, got %d", *maxConns)
	}
	if *maxIdle < 0 {
		return nil, fmt.Errorf("--max-idle-conns-per-host must be >= 0, got %d", *maxIdle)
	}
	if *jsonOut != "" && *csvOut != "" && filepath.Clean(*jsonOut) == filepath.Clean(*csvOut) {
		return nil, errors.New("--json-out and --csv-out must not point to the same file")
	}
	if err := validateTarget(*method, *urlStr); err != nil {
		return nil, err
	}
	for _, path := range []string{*jsonOut, *csvOut} {
		if path == "" {
			continue
		}
		if err := ensureParentDir(path); err != nil {
			return nil, err
		}
	}

	return &config{
		plan:                plan,
		rate:                *rate,
		duration:            *duration,
		concurrency:         *concurrency,
		url:                 *urlStr,
		method:              *method,
		keysDir:             *keysDir,
		poolSize:            *poolSize,
		payloadPadBytes:     *payloadPad,
		tokenTTL:            *tokenTTL,
		timeout:             *timeout,
		maxConnsPerHost:     *maxConns,
		maxIdleConnsPerHost: *maxIdle,
		jsonOut:             *jsonOut,
		csvOut:              *csvOut,
	}, nil
}

func validateTarget(method, rawURL string) error {
	if strings.TrimSpace(method) == "" {
		return errors.New("--method must not be empty")
	}
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		return fmt.Errorf("invalid --method/--url: %w", err)
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("invalid --url %q: scheme must be http or https", rawURL)
	}
	if req.URL.Host == "" {
		return fmt.Errorf("invalid --url %q: missing host", rawURL)
	}
	return nil
}

func ensureParentDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory %s: %w", dir, err)
	}
	return nil
}

func generateTokenPool(keysDir string, plan *loadcore.Plan, poolSize int, ttl time.Duration, payloadPadBytes int) (map[string][]string, int, error) {
	out := make(map[string][]string, len(plan.Weights))
	total := 0
	scope := tokens.ParseScope(tokens.DefaultScope)
	for _, w := range plan.Weights {
		key, err := labkeys.LoadPrivate(keysDir, w.Alg)
		if err != nil {
			return nil, 0, fmt.Errorf("load signing key: %w", err)
		}
		list := make([]string, 0, poolSize)
		for i := 0; i < poolSize; i++ {
			tok, err := tokens.Generate(key, tokens.GenerateOptions{
				Alg:       w.Alg,
				Sub:       tokens.DefaultSub,
				Aud:       tokens.DefaultAud,
				Issuer:    tokens.DefaultIssuer,
				ClientID:        tokens.DefaultClientID,
				Scope:           scope,
				ExpiresIn:       ttl,
				PayloadPadBytes: payloadPadBytes,
			})
			if err != nil {
				return nil, 0, fmt.Errorf("pre-generate %s token: %w", w.Alg, err)
			}
			list = append(list, tok)
		}
		out[w.Alg] = list
		total += len(list)
	}
	return out, total, nil
}

func runLoad(cfg *config) (loadcore.Summary, error) {
	plan := cfg.plan
	effectiveTTL := loadcore.EffectiveTokenTTL(cfg.tokenTTL, cfg.duration)
	scheduled := loadcore.TargetRequests(cfg.rate, cfg.duration)

	var (
		pool            *loadcore.TokenPool
		tokensGenerated int
	)
	if plan.Mode != "none" {
		tokensByAlg, count, err := generateTokenPool(cfg.keysDir, plan, cfg.poolSize, effectiveTTL, cfg.payloadPadBytes)
		if err != nil {
			return loadcore.Summary{}, err
		}
		tokensGenerated = count
		pool, err = loadcore.NewTokenPool(plan, tokensByAlg)
		if err != nil {
			return loadcore.Summary{}, fmt.Errorf("build token pool: %w", err)
		}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxConnsPerHost = cfg.maxConnsPerHost
	transport.MaxIdleConnsPerHost = cfg.maxIdleConnsPerHost
	if cfg.maxIdleConnsPerHost > transport.MaxIdleConns {
		transport.MaxIdleConns = cfg.maxIdleConnsPerHost
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()

	agg := loadcore.NewAggregator(plan)
	sem := make(chan struct{}, cfg.concurrency)
	var wg sync.WaitGroup
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()

	var (
		fatalErr error
		start    = time.Now()
		deadline = start.Add(cfg.duration)
	)

dispatch:
	for i := 0; i < scheduled; i++ {
		when := start.Add(loadcore.ScheduledOffset(i, cfg.rate))
		if !when.Before(deadline) {
			break
		}
		// If concurrency backpressure already pushed us past the window, stop
		// launching new requests; in-flight requests still drain below.
		if !time.Now().Before(deadline) {
			break
		}
		if wait := time.Until(when); wait > 0 {
			timer.Reset(wait)
			<-timer.C
		}

		// Acquire a concurrency slot, waiting no later than the dispatch deadline.
		select {
		case sem <- struct{}{}:
		default:
			wait := time.Until(deadline)
			if wait <= 0 {
				break dispatch
			}
			timer.Reset(wait)
			select {
			case sem <- struct{}{}:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if !time.Now().Before(deadline) {
					<-sem
					break dispatch
				}
			case <-timer.C:
				break dispatch
			}
		}

		var (
			token    string
			algLabel string
		)
		if plan.Mode != "none" {
			tok, alg, err := pool.Next()
			if err != nil {
				<-sem
				fatalErr = fmt.Errorf("select pre-generated token: %w", err)
				break dispatch
			}
			token, algLabel = tok, alg
		}

		agg.RecordDispatched(algLabel)
		wg.Add(1)
		go func(token, algLabel string) {
			defer wg.Done()
			defer func() { <-sem }()
			reqStart := time.Now()
			status, err := performRequest(client, cfg.method, cfg.url, token)
			agg.Record(algLabel, status, err, time.Since(reqStart))
		}(token, algLabel)
	}

	wg.Wait()
	elapsed := time.Since(start)
	if fatalErr != nil {
		return loadcore.Summary{}, fatalErr
	}

	summaryCfg := loadcore.SummaryConfig{
		Rate:                cfg.rate,
		Duration:            cfg.duration.String(),
		DurationSeconds:     cfg.duration.Seconds(),
		Concurrency:         cfg.concurrency,
		URL:                 cfg.url,
		Method:              cfg.method,
		PoolSize:            cfg.poolSize,
		PayloadPadBytes:     cfg.payloadPadBytes,
		TokenTTL:            cfg.tokenTTL.String(),
		EffectiveTokenTTL:   effectiveTTL.String(),
		Timeout:             cfg.timeout.String(),
		MaxConnsPerHost:     cfg.maxConnsPerHost,
		MaxIdleConnsPerHost: cfg.maxIdleConnsPerHost,
		KeysDir:             cfg.keysDir,
	}
	summary := loadcore.BuildSummary(plan, summaryCfg, agg, scheduled, tokensGenerated, elapsed)
	return summary, nil
}

func performRequest(client *http.Client, method, rawURL, token string) (int, error) {
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		return 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_, readErr := io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		return 0, fmt.Errorf("read response body: %w", readErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close response body: %w", closeErr)
	}
	return resp.StatusCode, nil
}

func writeJSONSummary(path string, summary loadcore.Summary) error {
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON summary: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write JSON summary %s: %w", path, err)
	}
	return nil
}

func writeCSVSummary(path string, summary loadcore.Summary) error {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(loadcore.CSVHeader()); err != nil {
		return fmt.Errorf("write CSV header: %w", err)
	}
	if err := w.Write(summary.CSVRecord()); err != nil {
		return fmt.Errorf("write CSV row: %w", err)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("flush CSV: %w", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write CSV summary %s: %w", path, err)
	}
	return nil
}

func formatStatusCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	return strings.Join(parts, " ")
}

func printHumanSummary(w io.Writer, s loadcore.Summary) {
	fmt.Fprintf(w, "loadgen: algorithm=%s target=%.2f req/s duration=%s concurrency=%d url=%s method=%s\n",
		s.Algorithm, s.Config.Rate, s.Config.Duration, s.Config.Concurrency, s.Config.URL, s.Config.Method)
	if s.RequestedAlgorithm == "none" {
		fmt.Fprintf(w, "tokens: none (no Authorization header)\n")
	} else {
		if s.Config.PayloadPadBytes > 0 {
			fmt.Fprintf(w, "tokens: %d pre-generated (pool=%d/alg, ttl=%s, effective_ttl=%s, payload_pad_bytes=%d)\n",
				s.TokensGenerated, s.Config.PoolSize, s.Config.TokenTTL, s.Config.EffectiveTokenTTL, s.Config.PayloadPadBytes)
		} else {
			fmt.Fprintf(w, "tokens: %d pre-generated (pool=%d/alg, ttl=%s, effective_ttl=%s)\n",
				s.TokensGenerated, s.Config.PoolSize, s.Config.TokenTTL, s.Config.EffectiveTokenTTL)
		}
	}
	fmt.Fprintf(w, "result: scheduled=%d dispatched=%d completed=%d errors=%d (%.2f%%) elapsed=%s rps=%.2f\n",
		s.Totals.Scheduled, s.Totals.Dispatched, s.Totals.Completed, s.Totals.Errors, s.ErrorRate*100,
		s.Elapsed, s.RPS)
	fmt.Fprintf(w, "status: %s\n", formatStatusCounts(s.StatusCounts))
	fmt.Fprintf(w, "latency: p50=%.3fms p95=%.3fms p99=%.3fms min=%.3fms max=%.3fms mean=%.3fms\n",
		s.LatencyMS.P50, s.LatencyMS.P95, s.LatencyMS.P99, s.LatencyMS.Min, s.LatencyMS.Max, s.LatencyMS.Mean)
	if len(s.PerAlgorithm) > 0 {
		fmt.Fprintf(w, "per-alg:\n")
		for _, a := range s.PerAlgorithm {
			fmt.Fprintf(w, "  %-10s weight=%g (%.1f%%) dispatched=%d completed=%d rps=%.2f p50=%.3fms p95=%.3fms p99=%.3fms errors=%d\n",
				a.Algorithm, a.Weight, a.WeightFraction*100, a.Dispatched, a.Completed, a.RPS,
				a.LatencyMS.P50, a.LatencyMS.P95, a.LatencyMS.P99, a.Errors)
		}
	}
}
