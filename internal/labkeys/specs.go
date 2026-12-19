// Package labkeys owns the local development signing keys and their public
// JWKS representation. Private key material is only ever read from or written
// to keysDir/private; the public JWKS and inventory contain public material.
package labkeys

import (
	"crypto/elliptic"
	"crypto/mldsa"
	"fmt"
)

// Family describes the cryptographic family of a signing key.
type Family string

const (
	FamilyRSA   Family = "RSA"
	FamilyEC    Family = "EC"
	FamilyMLDSA Family = "AKP"
	FamilyEdDSA Family = "OKP"
)

// AlgSpec describes one of the nine lab signing algorithms.
type AlgSpec struct {
	Name        string
	File        string
	Kid         string
	Family      Family
	RSABits     int
	Curve       elliptic.Curve
	MLDSAParams mldsa.Parameters
}

// specs is the single source of truth for algorithm names, key files and kids.
var specs = []AlgSpec{
	{Name: "PS256", File: "rsa-ps256.pem", Kid: "rsa-ps256-001", Family: FamilyRSA, RSABits: 3072},
	{Name: "PS384", File: "rsa-ps384.pem", Kid: "rsa-ps384-001", Family: FamilyRSA, RSABits: 4096},
	{Name: "RS256", File: "rsa-rs256.pem", Kid: "rsa-rs256-001", Family: FamilyRSA, RSABits: 3072},
	{Name: "ES256", File: "ec-es256.pem", Kid: "ec-es256-001", Family: FamilyEC, Curve: elliptic.P256()},
	{Name: "ES384", File: "ec-es384.pem", Kid: "ec-es384-001", Family: FamilyEC, Curve: elliptic.P384()},
	{Name: "ML-DSA-44", File: "mldsa-44.pem", Kid: "mldsa-44-001", Family: FamilyMLDSA, MLDSAParams: mldsa.MLDSA44()},
	{Name: "ML-DSA-65", File: "mldsa-65.pem", Kid: "mldsa-65-001", Family: FamilyMLDSA, MLDSAParams: mldsa.MLDSA65()},
	{Name: "ML-DSA-87", File: "mldsa-87.pem", Kid: "mldsa-87-001", Family: FamilyMLDSA, MLDSAParams: mldsa.MLDSA87()},
	{Name: "EdDSA", File: "ed25519.pem", Kid: "ed25519-001", Family: FamilyEdDSA},
}

// Specs returns the nine algorithm specifications in canonical order.
func Specs() []AlgSpec {
	out := make([]AlgSpec, len(specs))
	copy(out, specs)
	return out
}

// SupportedAlgorithms returns the nine supported JWS algorithms in canonical order.
func SupportedAlgorithms() []string {
	out := make([]string, len(specs))
	for i, s := range specs {
		out[i] = s.Name
	}
	return out
}

// Lookup returns the algorithm specification for an exact JOSE "alg" name.
func Lookup(alg string) (AlgSpec, bool) {
	for _, s := range specs {
		if s.Name == alg {
			return s, true
		}
	}
	return AlgSpec{}, false
}

// curveName returns the JOSE curve name ("P-256", "P-384") for an EC spec
// and "Ed25519" for an OKP (EdDSA) spec.
func (s AlgSpec) curveName() string {
	if s.Family == FamilyEdDSA {
		return "Ed25519"
	}
	if s.Curve == nil {
		return ""
	}
	return s.Curve.Params().Name
}

// Describe returns a short human-readable description of the key type. It
// never contains private material.
func (s AlgSpec) Describe() string {
	switch s.Family {
	case FamilyRSA:
		return fmt.Sprintf("RSA-%d", s.RSABits)
	case FamilyEC:
		return "ECDSA-" + s.curveName()
	case FamilyMLDSA:
		return "ML-DSA"
	case FamilyEdDSA:
		return "Ed25519"
	default:
		return string(s.Family)
	}
}
