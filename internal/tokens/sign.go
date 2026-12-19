package tokens

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"gorp-lab/internal/labkeys"
)

// SignClaims signs claims as a compact JWS using key. The protected header
// contains alg, kid and typ=JWT.
func SignClaims(key *labkeys.Key, claims Claims) (string, error) {
	if key == nil {
		return "", errors.New("nil signing key")
	}
	if _, ok := labkeys.Lookup(key.Spec.Name); !ok {
		return "", fmt.Errorf("unsupported algorithm %q", key.Spec.Name)
	}
	if key.Private == nil {
		return "", errors.New("signing key has no private half")
	}
	if claims.Scope == nil {
		claims.Scope = []string{}
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal claims: %w", err)
	}

	opts := (&jose.SignerOptions{}).
		WithType(jose.ContentType("JWT")).
		WithHeader(jose.HeaderKey("kid"), key.Spec.Kid)
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(key.Spec.Name),
		Key:       key.Private,
	}, opts)
	if err != nil {
		return "", fmt.Errorf("create %s signer: %w", key.Spec.Name, err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("sign %s token: %w", key.Spec.Name, err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("serialize compact JWS: %w", err)
	}
	return compact, nil
}

// TamperSignature keeps the compact JWS structure, header and payload intact
// and flips one bit in the first signature byte. The tampered signature has
// the same decoded and encoded length and valid base64url, but fails
// cryptographic verification.
func TamperSignature(compact string) (string, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("compact JWS has %d parts, want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("decode JWS signature: %w", err)
	}
	if len(sig) == 0 {
		return "", errors.New("JWS signature is empty")
	}
	sig[0] ^= 0x01
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	return strings.Join(parts, "."), nil
}

// Generate builds claims, signs them and optionally applies the
// --invalid-signature tampering. Negative claim flags do not bypass signing.
func Generate(key *labkeys.Key, opts GenerateOptions) (string, error) {
	if key == nil {
		return "", errors.New("nil signing key")
	}
	if opts.Alg == "" {
		opts.Alg = key.Spec.Name
	}
	if opts.Alg != key.Spec.Name {
		return "", fmt.Errorf("requested alg %s does not match key alg %s", opts.Alg, key.Spec.Name)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	claims, err := BuildClaims(opts, now)
	if err != nil {
		return "", err
	}
	token, err := SignClaims(key, claims)
	if err != nil {
		return "", err
	}
	if opts.InvalidSignature {
		token, err = TamperSignature(token)
		if err != nil {
			return "", fmt.Errorf("tamper signature: %w", err)
		}
	}
	return token, nil
}
