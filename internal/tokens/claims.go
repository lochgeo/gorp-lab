// Package tokens creates and verifies the compact JWS access tokens used by
// the local gorp-lab fixtures.
package tokens

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	DefaultAlg       = "ML-DSA-65"
	DefaultSub       = "lochan"
	DefaultAud       = "resource-api"
	DefaultIssuer    = "http://localhost:9001"
	DefaultScope     = "read write"
	DefaultClientID  = "test-client"
	DefaultExpiresIn = 15 * time.Minute

	WrongAudience = "wrong-audience"
	WrongIssuer   = "https://wrong-issuer.invalid"

	// FatPayloadBytes is the app_data padding size used by the benchmark
	// suite's fat-JWT scenario: a 1 KiB synthetic application-data claim.
	FatPayloadBytes = 1024
)

// Claims is the JWT payload emitted by token-gen and loadgen. Scope is always
// serialized as a JSON array (empty rather than null).
type Claims struct {
	Iss      string   `json:"iss"`
	Sub      string   `json:"sub"`
	Aud      string   `json:"aud"`
	Exp      int64    `json:"exp"`
	Nbf      int64    `json:"nbf"`
	Iat      int64    `json:"iat"`
	Scope    []string `json:"scope"`
	ClientID string   `json:"client_id"`
	TenantID string   `json:"tenant_id,omitempty"`

	// AppData is a synthetic application-data claim used by the fat-JWT
	// benchmark scenario. It is omitted unless a payload pad was requested.
	AppData string `json:"app_data,omitempty"`
}

// GenerateOptions controls claim construction and token signing.
type GenerateOptions struct {
	Alg       string
	Sub       string
	Aud       string
	Issuer    string
	ClientID  string
	TenantID  string
	Scope     []string
	ExpiresIn time.Duration

	// PayloadPadBytes, when positive, adds an app_data claim of exactly this
	// many bytes (the fat-JWT scenario). Zero leaves the claim out.
	PayloadPadBytes int

	InvalidSignature bool
	Expired          bool
	WrongAudience    bool
	WrongIssuer      bool
	NotYetValid      bool

	// Now is the token creation time. The zero value means time.Now().
	Now time.Time
}

// ParseScope splits a scope string on commas and any whitespace. It always
// returns a non-nil slice.
func ParseScope(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	if parts == nil {
		return []string{}
	}
	return parts
}

// FatPayload returns a deterministic synthetic application-data value of
// exactly n bytes (the repeating hex alphabet, truncated). n <= 0 yields "".
func FatPayload(n int) string {
	if n <= 0 {
		return ""
	}
	const alphabet = "0123456789abcdef"
	s := strings.Repeat(alphabet, n/len(alphabet)+1)
	return s[:n]
}

// BuildClaims constructs claims for opts at creation time now.
func BuildClaims(opts GenerateOptions, now time.Time) (Claims, error) {
	if opts.ExpiresIn <= 0 {
		return Claims{}, fmt.Errorf("expires-in must be positive, got %s", opts.ExpiresIn)
	}
	if opts.PayloadPadBytes < 0 {
		return Claims{}, fmt.Errorf("payload-pad-bytes must be >= 0, got %d", opts.PayloadPadBytes)
	}
	if opts.Expired && opts.NotYetValid {
		return Claims{}, errors.New("--expired and --not-yet-valid are mutually exclusive")
	}

	scope := make([]string, len(opts.Scope))
	copy(scope, opts.Scope)

	claims := Claims{
		Iss:      opts.Issuer,
		Sub:      opts.Sub,
		Aud:      opts.Aud,
		Iat:      now.Unix(),
		Nbf:      now.Unix(),
		Exp:      now.Add(opts.ExpiresIn).Unix(),
		Scope:    scope,
		ClientID: opts.ClientID,
		TenantID: opts.TenantID,
		AppData:  FatPayload(opts.PayloadPadBytes),
	}

	if opts.Expired {
		// A coherent token that expired five minutes ago: issued and valid
		// from (exp - expires-in), expiring at now-5m.
		expTime := now.Add(-5 * time.Minute)
		claims.Exp = expTime.Unix()
		claims.Iat = expTime.Add(-opts.ExpiresIn).Unix()
		claims.Nbf = claims.Iat
	}
	if opts.NotYetValid {
		// Expiry is still comfortably in the future, but nbf is now+5m and
		// exp is nbf+expires-in.
		nbfTime := now.Add(5 * time.Minute)
		claims.Nbf = nbfTime.Unix()
		claims.Exp = nbfTime.Add(opts.ExpiresIn).Unix()
		claims.Iat = now.Unix()
	}
	if opts.WrongAudience {
		claims.Aud = WrongAudience
	}
	if opts.WrongIssuer {
		claims.Iss = WrongIssuer
	}
	return claims, nil
}
