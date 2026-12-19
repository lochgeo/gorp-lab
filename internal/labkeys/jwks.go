package labkeys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

// KeyInfo is the public inventory entry returned by the JWKS server's /keys
// endpoint. Crv is present only for EC and OKP (EdDSA) keys.
type KeyInfo struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv,omitempty"`
}

// PublicSet is a validated, canonical public JWKS plus its inventory. JSON
// contains public key material only.
type PublicSet struct {
	JSON  []byte
	Keys  []jose.JSONWebKey
	Infos []KeyInfo
}

// JWKS returns the parsed public key set.
func (p *PublicSet) JWKS() *jose.JSONWebKeySet {
	return &jose.JSONWebKeySet{Keys: p.Keys}
}

// keyTypeForFamily maps a lab key family to its JWK "kty" value.
func keyTypeForFamily(f Family) string {
	switch f {
	case FamilyRSA:
		return "RSA"
	case FamilyEC:
		return "EC"
	case FamilyMLDSA:
		return "AKP"
	case FamilyEdDSA:
		return "OKP"
	default:
		return ""
	}
}

var allowedJWKFields = map[string]map[string]bool{
	"RSA": {"kty": true, "kid": true, "alg": true, "use": true, "n": true, "e": true},
	"EC":  {"kty": true, "kid": true, "alg": true, "use": true, "crv": true, "x": true, "y": true},
	"AKP": {"kty": true, "kid": true, "alg": true, "use": true, "pub": true},
	"OKP": {"kty": true, "kid": true, "alg": true, "use": true, "crv": true, "x": true},
}

// ParsePublicJWKS validates a public JWKS document and returns its canonical
// form. It requires exactly the nine lab algorithms, rejects any private or
// unexpected JWK fields, and verifies that each JWK matches its alg, kid and
// key type.
func ParsePublicJWKS(data []byte) (*PublicSet, error) {
	var env struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("parse JWKS JSON: %w", err)
	}
	if len(env.Keys) != len(specs) {
		return nil, fmt.Errorf("JWKS must contain %d keys, got %d", len(specs), len(env.Keys))
	}

	var (
		canonicalKeys []jose.JSONWebKey
		infos         = make([]KeyInfo, 0, len(env.Keys))
		seenAlg       = make(map[string]bool, len(specs))
		seenKid       = make(map[string]bool, len(specs))
	)

	for i, raw := range env.Keys {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			return nil, fmt.Errorf("JWKS key %d is not a JSON object", i)
		}

		var kty string
		if err := decodeStringField(fields, "kty", &kty); err != nil {
			return nil, fmt.Errorf("JWKS key %d: %w", i, err)
		}
		allowed, ok := allowedJWKFields[kty]
		if !ok {
			return nil, fmt.Errorf("JWKS key %d: unsupported kty %q", i, kty)
		}
		for name := range fields {
			if !allowed[name] {
				if isPrivateJWKField(name) {
					return nil, fmt.Errorf("JWKS key %d: private JWK field %q is not allowed", i, name)
				}
				return nil, fmt.Errorf("JWKS key %d: unexpected JWK field %q for kty %q", i, name, kty)
			}
		}

		var alg, kid, use string
		if err := decodeStringField(fields, "alg", &alg); err != nil {
			return nil, fmt.Errorf("JWKS key %d: %w", i, err)
		}
		if err := decodeStringField(fields, "kid", &kid); err != nil {
			return nil, fmt.Errorf("JWKS key %d: %w", i, err)
		}
		if err := decodeStringField(fields, "use", &use); err != nil {
			return nil, fmt.Errorf("JWKS key %d: %w", i, err)
		}

		spec, ok := Lookup(alg)
		if !ok {
			return nil, fmt.Errorf("JWKS key %d: unsupported alg %q", i, alg)
		}
		if kid != spec.Kid {
			return nil, fmt.Errorf("JWKS key %d: kid %q does not match alg %s (want %q)", i, kid, alg, spec.Kid)
		}
		if use != "sig" {
			return nil, fmt.Errorf("JWKS key %d: use must be \"sig\", got %q", i, use)
		}
		if kty != keyTypeForFamily(spec.Family) {
			return nil, fmt.Errorf("JWKS key %d: kty %q does not match alg %s", i, kty, alg)
		}
		if seenAlg[alg] {
			return nil, fmt.Errorf("JWKS contains duplicate alg %s", alg)
		}
		if seenKid[kid] {
			return nil, fmt.Errorf("JWKS contains duplicate kid %s", kid)
		}
		seenAlg[alg] = true
		seenKid[kid] = true

		var jwk jose.JSONWebKey
		if err := json.Unmarshal(raw, &jwk); err != nil {
			return nil, fmt.Errorf("JWKS key %d (%s): parse JWK: %w", i, alg, err)
		}
		if !jwk.IsPublic() {
			return nil, fmt.Errorf("JWKS key %d (%s): key is not public", i, alg)
		}
		if err := validatePublic(spec, jwk.Key); err != nil {
			return nil, fmt.Errorf("JWKS key %d (%s): %w", i, alg, err)
		}

		info := KeyInfo{Kid: kid, Kty: kty, Alg: alg, Use: use}
		if spec.Family == FamilyEC || spec.Family == FamilyEdDSA {
			var crv string
			if err := decodeStringField(fields, "crv", &crv); err != nil {
				return nil, fmt.Errorf("JWKS key %d (%s): %w", i, alg, err)
			}
			if crv != spec.curveName() {
				return nil, fmt.Errorf("JWKS key %d (%s): crv %q does not match %s", i, alg, crv, spec.curveName())
			}
			info.Crv = crv
		}

		canonicalKeys = append(canonicalKeys, jwk)
		infos = append(infos, info)
	}

	for _, spec := range specs {
		if !seenAlg[spec.Name] {
			return nil, fmt.Errorf("JWKS is missing required alg %s", spec.Name)
		}
	}

	canonical, err := json.MarshalIndent(jose.JSONWebKeySet{Keys: canonicalKeys}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal canonical JWKS: %w", err)
	}
	canonical = append(canonical, '\n')

	return &PublicSet{JSON: canonical, Keys: canonicalKeys, Infos: infos}, nil
}

func decodeStringField(fields map[string]json.RawMessage, name string, dst *string) error {
	raw, ok := fields[name]
	if !ok {
		return fmt.Errorf("missing required field %q", name)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("field %q must be a string", name)
	}
	if strings.TrimSpace(*dst) == "" {
		return fmt.Errorf("field %q must not be empty", name)
	}
	return nil
}

func isPrivateJWKField(name string) bool {
	switch name {
	case "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv":
		return true
	default:
		return false
	}
}

// BuildPublicSet builds a validated public JWKS from the nine lab keys. Only
// the public halves are serialized.
func BuildPublicSet(keys []*Key) (*PublicSet, error) {
	if len(keys) != len(specs) {
		return nil, fmt.Errorf("expected %d keys, got %d", len(specs), len(keys))
	}
	byAlg := make(map[string]*Key, len(keys))
	for _, key := range keys {
		if key == nil {
			return nil, errors.New("nil key")
		}
		spec, ok := Lookup(key.Spec.Name)
		if !ok {
			return nil, fmt.Errorf("unsupported key algorithm %q", key.Spec.Name)
		}
		if _, dup := byAlg[spec.Name]; dup {
			return nil, fmt.Errorf("duplicate key for algorithm %s", spec.Name)
		}
		if err := validatePublic(spec, key.Public); err != nil {
			return nil, fmt.Errorf("public half for %s: %w", spec.Name, err)
		}
		byAlg[spec.Name] = key
	}

	jwks := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(specs))}
	for _, spec := range specs {
		key, ok := byAlg[spec.Name]
		if !ok {
			return nil, fmt.Errorf("missing key for algorithm %s", spec.Name)
		}
		jwks.Keys = append(jwks.Keys, jose.JSONWebKey{
			Key:       key.Public,
			KeyID:     spec.Kid,
			Algorithm: spec.Name,
			Use:       "sig",
		})
	}

	data, err := json.MarshalIndent(jwks, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal JWKS: %w", err)
	}
	data = append(data, '\n')
	return ParsePublicJWKS(data)
}

// LoadPublicJWKS reads, validates and canonicalizes keysDir/public/jwks.json.
func LoadPublicJWKS(keysDir string) (*PublicSet, error) {
	path := PublicJWKSPath(keysDir)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public JWKS %s: %w", path, err)
	}
	ps, err := ParsePublicJWKS(data)
	if err != nil {
		return nil, fmt.Errorf("invalid public JWKS %s: %w", path, err)
	}
	return ps, nil
}

// WritePublicJWKS writes the canonical public JWKS to keysDir/public/jwks.json.
// If the file already has identical bytes it is left untouched.
func WritePublicJWKS(keysDir string, ps *PublicSet) (changed bool, err error) {
	if ps == nil || len(ps.JSON) == 0 {
		return false, errors.New("empty public JWKS")
	}
	path := PublicJWKSPath(keysDir)
	if existing, readErr := os.ReadFile(path); readErr == nil && bytes.Equal(existing, ps.JSON) {
		return false, nil
	}
	dir := PublicDir(keysDir)
	if err := ensureDir(dir, 0o755); err != nil {
		return false, err
	}
	if err := writeFileAtomic(path, ps.JSON, 0o644); err != nil {
		return false, err
	}
	return true, nil
}
