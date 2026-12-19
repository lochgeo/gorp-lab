package labkeys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PrivateDir returns the private key directory below keysDir.
func PrivateDir(keysDir string) string {
	return filepath.Join(keysDir, "private")
}

// PublicDir returns the public JWKS directory below keysDir.
func PublicDir(keysDir string) string {
	return filepath.Join(keysDir, "public")
}

// PrivateKeyPath returns the PKCS#8 PEM path for spec below keysDir.
func PrivateKeyPath(keysDir string, spec AlgSpec) string {
	return filepath.Join(PrivateDir(keysDir), spec.File)
}

// PublicJWKSPath returns the public JWKS path below keysDir.
func PublicJWKSPath(keysDir string) string {
	return filepath.Join(PublicDir(keysDir), "jwks.json")
}

// Key bundles an algorithm specification with its private and public halves.
// Formatting or logging a Key never prints private material.
type Key struct {
	Spec    AlgSpec
	Private crypto.PrivateKey
	Public  crypto.PublicKey
}

// GenerateKey creates a fresh private key for spec.
func GenerateKey(spec AlgSpec) (*Key, error) {
	var (
		priv crypto.PrivateKey
		err  error
	)
	switch spec.Family {
	case FamilyRSA:
		if spec.RSABits < 2048 {
			return nil, fmt.Errorf("refusing weak RSA size %d", spec.RSABits)
		}
		priv, err = rsa.GenerateKey(rand.Reader, spec.RSABits)
	case FamilyEC:
		if spec.Curve == nil {
			return nil, errors.New("missing EC curve")
		}
		priv, err = ecdsa.GenerateKey(spec.Curve, rand.Reader)
	case FamilyMLDSA:
		priv, err = mldsa.GenerateKey(spec.MLDSAParams)
	case FamilyEdDSA:
		// ed25519.GenerateKey returns (public, private, err); the public
		// half is also taken from the signer below.
		var edPriv ed25519.PrivateKey
		_, edPriv, err = ed25519.GenerateKey(rand.Reader)
		priv = edPriv
	default:
		return nil, fmt.Errorf("unsupported key family %q", spec.Family)
	}
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", spec.Name, err)
	}
	if err := validatePrivate(spec, priv); err != nil {
		return nil, fmt.Errorf("generated %s key is invalid: %w", spec.Name, err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s private key does not implement crypto.Signer", spec.Name)
	}
	pub := signer.Public()
	if err := validatePublic(spec, pub); err != nil {
		return nil, fmt.Errorf("generated %s public key is invalid: %w", spec.Name, err)
	}
	return &Key{Spec: spec, Private: priv, Public: pub}, nil
}

func validatePrivate(spec AlgSpec, priv crypto.PrivateKey) error {
	switch spec.Family {
	case FamilyRSA:
		k, ok := priv.(*rsa.PrivateKey)
		if !ok || k == nil {
			return fmt.Errorf("expected RSA private key, got %T", priv)
		}
		if err := k.Validate(); err != nil {
			return fmt.Errorf("invalid RSA private key: %w", err)
		}
		if k.N == nil || k.N.BitLen() != spec.RSABits {
			got := 0
			if k.N != nil {
				got = k.N.BitLen()
			}
			return fmt.Errorf("expected RSA-%d, got RSA-%d", spec.RSABits, got)
		}
	case FamilyEC:
		k, ok := priv.(*ecdsa.PrivateKey)
		if !ok || k == nil {
			return fmt.Errorf("expected ECDSA private key, got %T", priv)
		}
		if k.Curve == nil || k.Curve.Params().Name != spec.curveName() {
			return fmt.Errorf("expected ECDSA curve %s", spec.curveName())
		}
		params := k.Curve.Params()
		if k.D == nil || k.D.Sign() <= 0 || k.D.Cmp(params.N) >= 0 {
			return errors.New("invalid ECDSA private scalar")
		}
		if k.X == nil || k.Y == nil || !k.Curve.IsOnCurve(k.X, k.Y) {
			return errors.New("ECDSA public point is not on the expected curve")
		}
		x, y := k.Curve.ScalarBaseMult(k.D.Bytes())
		if x.Cmp(k.X) != 0 || y.Cmp(k.Y) != 0 {
			return errors.New("ECDSA public key does not match private scalar")
		}
	case FamilyMLDSA:
		k, ok := priv.(*mldsa.PrivateKey)
		if !ok || k == nil {
			return fmt.Errorf("expected ML-DSA private key, got %T", priv)
		}
		pub := k.PublicKey()
		if pub == nil {
			return errors.New("ML-DSA private key has no public half")
		}
		if pub.Parameters() != spec.MLDSAParams {
			return fmt.Errorf("ML-DSA parameter set does not match %s", spec.Name)
		}
	case FamilyEdDSA:
		k, ok := priv.(ed25519.PrivateKey)
		if !ok || len(k) != ed25519.PrivateKeySize {
			return fmt.Errorf("expected Ed25519 private key, got %T", priv)
		}
		pub, ok := k.Public().(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return errors.New("Ed25519 private key has no public half")
		}
	default:
		return fmt.Errorf("unsupported key family %q", spec.Family)
	}
	return nil
}

func validatePublic(spec AlgSpec, pub crypto.PublicKey) error {
	switch spec.Family {
	case FamilyRSA:
		k, ok := pub.(*rsa.PublicKey)
		if !ok || k == nil {
			return fmt.Errorf("expected RSA public key, got %T", pub)
		}
		if k.N == nil || k.E < 2 {
			return errors.New("invalid RSA public key")
		}
		if k.N.BitLen() != spec.RSABits {
			return fmt.Errorf("expected RSA-%d, got RSA-%d", spec.RSABits, k.N.BitLen())
		}
	case FamilyEC:
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || k == nil {
			return fmt.Errorf("expected ECDSA public key, got %T", pub)
		}
		if k.Curve == nil || k.Curve.Params().Name != spec.curveName() {
			return fmt.Errorf("expected ECDSA curve %s", spec.curveName())
		}
		if k.X == nil || k.Y == nil || !k.Curve.IsOnCurve(k.X, k.Y) {
			return errors.New("ECDSA public point is not on the expected curve")
		}
	case FamilyMLDSA:
		k, ok := pub.(*mldsa.PublicKey)
		if !ok || k == nil {
			return fmt.Errorf("expected ML-DSA public key, got %T", pub)
		}
		if k.Parameters() != spec.MLDSAParams {
			return fmt.Errorf("ML-DSA parameter set does not match %s", spec.Name)
		}
	case FamilyEdDSA:
		k, ok := pub.(ed25519.PublicKey)
		if !ok || len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("expected Ed25519 public key, got %T", pub)
		}
	default:
		return fmt.Errorf("unsupported key family %q", spec.Family)
	}
	return nil
}

// EncodePrivatePEM encodes a private key as an unencrypted PKCS#8 PEM block.
func EncodePrivatePEM(priv crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS#8 private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivatePEM parses a PKCS#8 PEM private key and checks it matches spec.
func ParsePrivatePEM(data []byte, spec AlgSpec) (*Key, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("unexpected PEM block type %q (want PRIVATE KEY)", block.Type)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("unexpected trailing data after PKCS#8 PEM block")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	if err := validatePrivate(spec, priv); err != nil {
		return nil, err
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key does not implement crypto.Signer")
	}
	pub := signer.Public()
	if err := validatePublic(spec, pub); err != nil {
		return nil, fmt.Errorf("public half: %w", err)
	}
	return &Key{Spec: spec, Private: priv, Public: pub}, nil
}

// LoadPrivate reads and validates one private key from keysDir/private.
func LoadPrivate(keysDir, alg string) (*Key, error) {
	spec, ok := Lookup(alg)
	if !ok {
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
	path := PrivateKeyPath(keysDir, spec)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s key %s: %w", spec.Name, path, err)
	}
	key, err := ParsePrivatePEM(data, spec)
	if err != nil {
		return nil, fmt.Errorf("invalid %s key %s: %w", spec.Name, path, err)
	}
	return key, nil
}

// LoadAll reads and validates all eight private keys from keysDir/private in
// canonical algorithm order.
func LoadAll(keysDir string) ([]*Key, error) {
	out := make([]*Key, 0, len(specs))
	for _, spec := range specs {
		key, err := LoadPrivate(keysDir, spec.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, nil
}

// WritePrivateFile writes key as PKCS#8 PEM below keysDir/private. It applies
// 0700 to the directory and 0600 to the file (best effort on Windows).
func WritePrivateFile(keysDir string, key *Key) error {
	if key == nil {
		return errors.New("nil key")
	}
	data, err := EncodePrivatePEM(key.Private)
	if err != nil {
		return err
	}
	dir := PrivateDir(keysDir)
	if err := ensureDir(dir, 0o700); err != nil {
		return err
	}
	path := PrivateKeyPath(keysDir, key.Spec)
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	return nil
}

// RestrictPrivatePermissions applies 0700/0600 to existing private key files.
// Errors are ignored because Windows only supports a read-only attribute.
func RestrictPrivatePermissions(keysDir string) {
	dir := PrivateDir(keysDir)
	_ = os.Chmod(dir, 0o700)
	for _, spec := range specs {
		_ = os.Chmod(PrivateKeyPath(keysDir, spec), 0o600)
	}
}

func ensureDir(dir string, perm os.FileMode) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	_ = os.Chmod(dir, perm)
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temporary file: %w", err)
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	_ = os.Chmod(path, perm)
	return nil
}
