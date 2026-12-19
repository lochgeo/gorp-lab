// Package loadcore contains the testable building blocks of the load
// generator: algorithm/mix parsing, weighted token selection and result
// aggregation with percentiles.
package loadcore

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"gorp-lab/internal/labkeys"
)

// AlgWeight is one selected signing algorithm and its normalized weight.
type AlgWeight struct {
	Alg      string
	Weight   float64
	Fraction float64
}

// Plan describes what the load generator will send. Mode is "none", "single"
// or "mixed"; Label is "NONE", "MIXED" or the single algorithm name.
type Plan struct {
	Mode    string
	Label   string
	Alg     string
	Weights []AlgWeight
}

// BuildPlan validates --alg and --mix and returns the algorithms and weights.
// The --mix flag is accepted only with --alg mixed. Mixed defaults to equal
// weights for all eight signing algorithms.
func BuildPlan(alg, mix string) (*Plan, error) {
	alg = strings.TrimSpace(alg)
	mix = strings.TrimSpace(mix)

	switch alg {
	case "none":
		if mix != "" {
			return nil, errors.New("--mix is not valid with --alg none")
		}
		return &Plan{Mode: "none", Label: "NONE", Alg: "none"}, nil

	case "mixed":
		weights, err := parseMix(mix)
		if err != nil {
			return nil, err
		}
		return &Plan{Mode: "mixed", Label: "MIXED", Alg: "mixed", Weights: weights}, nil

	default:
		if _, ok := labkeys.Lookup(alg); !ok {
			return nil, fmt.Errorf("unsupported algorithm %q (want none, mixed, or one of: %s)",
				alg, strings.Join(labkeys.SupportedAlgorithms(), ", "))
		}
		if mix != "" {
			return nil, fmt.Errorf("--mix requires --alg mixed (got --alg %s)", alg)
		}
		return &Plan{
			Mode:    "single",
			Label:   alg,
			Alg:     alg,
			Weights: []AlgWeight{{Alg: alg, Weight: 1, Fraction: 1}},
		}, nil
	}
}

func parseMix(mix string) ([]AlgWeight, error) {
	if mix == "" {
		weights := make([]AlgWeight, 0, len(labkeys.Specs()))
		specs := labkeys.Specs()
		share := 1 / float64(len(specs))
		for _, spec := range specs {
			weights = append(weights, AlgWeight{Alg: spec.Name, Weight: 1, Fraction: share})
		}
		return weights, nil
	}

	parts := strings.Split(mix, ",")
	entries := make([]AlgWeight, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	total := 0.0
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("invalid --mix %q: empty entry", mix)
		}
		pieces := strings.Split(part, "=")
		if len(pieces) != 2 {
			return nil, fmt.Errorf("invalid --mix entry %q: want ALG=WEIGHT", part)
		}
		name := strings.TrimSpace(pieces[0])
		weightText := strings.TrimSpace(pieces[1])
		if name == "" || weightText == "" {
			return nil, fmt.Errorf("invalid --mix entry %q: want ALG=WEIGHT", part)
		}
		if _, ok := labkeys.Lookup(name); !ok {
			return nil, fmt.Errorf("invalid --mix algorithm %q (want one of: %s)",
				name, strings.Join(labkeys.SupportedAlgorithms(), ", "))
		}
		if seen[name] {
			return nil, fmt.Errorf("invalid --mix: duplicate algorithm %s", name)
		}
		weight, err := strconv.ParseFloat(weightText, 64)
		if err != nil || math.IsNaN(weight) || math.IsInf(weight, 0) || weight <= 0 {
			return nil, fmt.Errorf("invalid --mix weight %q for %s: must be a positive finite number", weightText, name)
		}
		seen[name] = true
		total += weight
		if math.IsInf(total, 0) {
			return nil, errors.New("invalid --mix: total weight overflows")
		}
		entries = append(entries, AlgWeight{Alg: name, Weight: weight})
	}
	for i := range entries {
		entries[i].Fraction = entries[i].Weight / total
	}
	return entries, nil
}

// CloneWeights returns a copy of weights safe for the caller to retain.
func CloneWeights(in []AlgWeight) []AlgWeight {
	out := make([]AlgWeight, len(in))
	copy(out, in)
	return out
}

// EffectiveTokenTTL returns a token lifetime that keeps every generated token
// valid for at least the whole run plus five minutes of margin. A one-second
// cushion covers Unix-second truncation at generation time.
func EffectiveTokenTTL(requested, duration time.Duration) time.Duration {
	minimum := duration + 5*time.Minute + time.Second
	if requested < minimum {
		return minimum
	}
	return requested
}
