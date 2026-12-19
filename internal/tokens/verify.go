package tokens

import (
	"encoding/json"
	"errors"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"

	"gorp-lab/internal/labkeys"
)

// Verified is the result of successfully verifying a compact token.
type Verified struct {
	Claims    Claims
	KeyID     string
	Algorithm string
	Header    jose.Header
}

func allowedJOSEAlgorithms() []jose.SignatureAlgorithm {
	names := labkeys.SupportedAlgorithms()
	out := make([]jose.SignatureAlgorithm, len(names))
	for i, name := range names {
		out[i] = jose.SignatureAlgorithm(name)
	}
	return out
}

// VerifyCompact parses, cryptographically verifies and decodes a compact JWS
// against jwks. Only the eight lab algorithms are accepted, the protected kid
// must select a key advertising the same alg, and typ must be JWT.
func VerifyCompact(token string, jwks *jose.JSONWebKeySet) (*Verified, error) {
	if jwks == nil {
		return nil, errors.New("nil JWKS")
	}
	jws, err := jose.ParseSignedCompact(token, allowedJOSEAlgorithms())
	if err != nil {
		return nil, fmt.Errorf("parse compact JWS: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("expected exactly one signature, got %d", len(jws.Signatures))
	}
	hdr := jws.Signatures[0].Protected
	if hdr.Algorithm == "" {
		return nil, errors.New("missing protected alg header")
	}
	if hdr.KeyID == "" {
		return nil, errors.New("missing protected kid header")
	}
	typ, ok := hdr.ExtraHeaders[jose.HeaderKey("typ")].(string)
	if !ok || typ != "JWT" {
		return nil, fmt.Errorf("protected typ header must be JWT, got %v", hdr.ExtraHeaders[jose.HeaderKey("typ")])
	}

	candidates := jwks.Key(hdr.KeyID)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no JWKS key for kid %q", hdr.KeyID)
	}
	var lastErr error
	for _, jwk := range candidates {
		if jwk.Algorithm != hdr.Algorithm {
			lastErr = fmt.Errorf("kid %q advertises alg %q, token uses %q", hdr.KeyID, jwk.Algorithm, hdr.Algorithm)
			continue
		}
		if !jwk.IsPublic() {
			lastErr = fmt.Errorf("JWKS key %q is not public", hdr.KeyID)
			continue
		}
		payload, err := jws.Verify(jwk)
		if err != nil {
			lastErr = err
			continue
		}
		var claims Claims
		if err := json.Unmarshal(payload, &claims); err != nil {
			return nil, fmt.Errorf("decode verified claims: %w", err)
		}
		if claims.Scope == nil {
			claims.Scope = []string{}
		}
		return &Verified{
			Claims:    claims,
			KeyID:     hdr.KeyID,
			Algorithm: hdr.Algorithm,
			Header:    hdr,
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no matching verification key")
	}
	return nil, fmt.Errorf("verify %s token: %w", hdr.Algorithm, lastErr)
}
