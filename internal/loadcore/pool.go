package loadcore

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"time"
)

// TokenPool supplies pre-generated tokens. For mixed plans it chooses an
// algorithm by weighted random selection and then a token within that
// algorithm round-robin. It is intentionally not safe for concurrent use: the
// single dispatcher goroutine owns it.
type TokenPool struct {
	entries     []tokenPoolEntry
	totalWeight float64
	rng         *rand.Rand
}

type tokenPoolEntry struct {
	alg    string
	weight float64
	tokens []string
	next   int
}

// NewTokenPool creates a pool seeded from the current time.
func NewTokenPool(plan *Plan, tokensByAlg map[string][]string) (*TokenPool, error) {
	return NewTokenPoolWithRand(plan, tokensByAlg, rand.New(rand.NewSource(time.Now().UnixNano())))
}

// NewTokenPoolWithRand creates a pool with a caller-supplied RNG, which makes
// weighted selection deterministic in tests.
func NewTokenPoolWithRand(plan *Plan, tokensByAlg map[string][]string, rng *rand.Rand) (*TokenPool, error) {
	if plan == nil {
		return nil, errors.New("nil plan")
	}
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	if plan.Mode == "none" {
		return &TokenPool{rng: rng}, nil
	}
	if plan.Mode != "single" && plan.Mode != "mixed" {
		return nil, fmt.Errorf("unsupported plan mode %q", plan.Mode)
	}
	if len(plan.Weights) == 0 {
		return nil, errors.New("plan has no algorithms")
	}

	pool := &TokenPool{rng: rng}
	for _, w := range plan.Weights {
		tokens := tokensByAlg[w.Alg]
		if len(tokens) == 0 {
			return nil, fmt.Errorf("no pre-generated tokens for %s", w.Alg)
		}
		copied := make([]string, len(tokens))
		for i, tok := range tokens {
			if tok == "" {
				return nil, fmt.Errorf("empty token in pool for %s", w.Alg)
			}
			copied[i] = tok
		}
		if w.Weight <= 0 || math.IsNaN(w.Weight) || math.IsInf(w.Weight, 0) {
			return nil, fmt.Errorf("invalid weight %v for %s", w.Weight, w.Alg)
		}
		pool.entries = append(pool.entries, tokenPoolEntry{
			alg:    w.Alg,
			weight: w.Weight,
			tokens: copied,
		})
		pool.totalWeight += w.Weight
	}
	if len(pool.entries) == 0 || pool.totalWeight <= 0 || math.IsInf(pool.totalWeight, 0) {
		return nil, errors.New("token pool has no usable weights")
	}
	return pool, nil
}

// Next returns the next pre-generated token and its algorithm.
func (p *TokenPool) Next() (token, alg string, err error) {
	if p == nil || len(p.entries) == 0 {
		return "", "", errors.New("empty token pool")
	}
	idx := 0
	if len(p.entries) > 1 {
		r := p.rng.Float64() * p.totalWeight
		cumulative := 0.0
		idx = len(p.entries) - 1
		for i := range p.entries {
			cumulative += p.entries[i].weight
			if r < cumulative {
				idx = i
				break
			}
		}
	}
	entry := &p.entries[idx]
	if entry.next >= len(entry.tokens) {
		entry.next = 0
	}
	token = entry.tokens[entry.next]
	entry.next++
	return token, entry.alg, nil
}

// TotalTokens returns the number of pre-generated tokens held by the pool.
func (p *TokenPool) TotalTokens() int {
	if p == nil {
		return 0
	}
	total := 0
	for i := range p.entries {
		total += len(p.entries[i].tokens)
	}
	return total
}
