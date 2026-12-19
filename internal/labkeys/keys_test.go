package labkeys

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

var (
	testKeysOnce sync.Once
	testKeys     []*Key
	testKeysErr  error
)

func generatedTestKeys(t *testing.T) []*Key {
	t.Helper()
	testKeysOnce.Do(func() {
		for _, spec := range Specs() {
			key, err := GenerateKey(spec)
			if err != nil {
				testKeysErr = err
				return
			}
			testKeys = append(testKeys, key)
		}
	})
	if testKeysErr != nil {
		t.Fatalf("generate test keys: %v", testKeysErr)
	}
	return testKeys
}

func TestSpecContract(t *testing.T) {
	want := []struct {
		name, file, kid string
		family          Family
		bits            int
		curve           string
	}{
		{"PS256", "rsa-ps256.pem", "rsa-ps256-001", FamilyRSA, 3072, ""},
		{"PS384", "rsa-ps384.pem", "rsa-ps384-001", FamilyRSA, 4096, ""},
		{"RS256", "rsa-rs256.pem", "rsa-rs256-001", FamilyRSA, 3072, ""},
		{"ES256", "ec-es256.pem", "ec-es256-001", FamilyEC, 0, "P-256"},
		{"ES384", "ec-es384.pem", "ec-es384-001", FamilyEC, 0, "P-384"},
		{"ML-DSA-44", "mldsa-44.pem", "mldsa-44-001", FamilyMLDSA, 0, ""},
		{"ML-DSA-65", "mldsa-65.pem", "mldsa-65-001", FamilyMLDSA, 0, ""},
		{"ML-DSA-87", "mldsa-87.pem", "mldsa-87-001", FamilyMLDSA, 0, ""},
		{"EdDSA", "ed25519.pem", "ed25519-001", FamilyEdDSA, 0, "Ed25519"},
	}
	specs := Specs()
	if len(specs) != len(want) {
		t.Fatalf("got %d specs, want %d", len(specs), len(want))
	}
	for i, w := range want {
		s := specs[i]
		if s.Name != w.name || s.File != w.file || s.Kid != w.kid || s.Family != w.family {
			t.Errorf("spec %d = %+v, want name=%s file=%s kid=%s family=%s", i, s, w.name, w.file, w.kid, w.family)
		}
		if s.RSABits != w.bits {
			t.Errorf("%s RSABits = %d, want %d", s.Name, s.RSABits, w.bits)
		}
		if s.curveName() != w.curve {
			t.Errorf("%s curve = %q, want %q", s.Name, s.curveName(), w.curve)
		}
		got, ok := Lookup(s.Name)
		if !ok || got.Name != s.Name {
			t.Errorf("Lookup(%q) failed", s.Name)
		}
	}
	for _, bad := range []string{"none", "HS256", "RS1", "ps256", "ML-DSA-88", ""} {
		if _, ok := Lookup(bad); ok {
			t.Errorf("Lookup(%q) unexpectedly succeeded", bad)
		}
	}
	algs := SupportedAlgorithms()
	if strings.Join(algs, ",") != "PS256,PS384,RS256,ES256,ES384,ML-DSA-44,ML-DSA-65,ML-DSA-87,EdDSA" {
		t.Errorf("SupportedAlgorithms() = %v", algs)
	}
}

func publicDER(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return der
}

func TestGenerateWriteLoadAndJWKS(t *testing.T) {
	keys := generatedTestKeys(t)
	dir := t.TempDir()

	for _, key := range keys {
		if err := WritePrivateFile(dir, key); err != nil {
			t.Fatalf("WritePrivateFile(%s): %v", key.Spec.Name, err)
		}
		path := PrivateKeyPath(dir, key.Spec)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read private key %s: %v", path, err)
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "PRIVATE KEY" || strings.TrimSpace(string(rest)) != "" {
			t.Fatalf("%s is not a single PRIVATE KEY PEM block", path)
		}
		if bytes.Contains(data, []byte("PUBLIC KEY")) {
			t.Fatalf("%s unexpectedly contains public key PEM", path)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s permissions = %o, want 600", path, info.Mode().Perm())
			}
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(PrivateDir(dir))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("private dir permissions = %o, want 700", info.Mode().Perm())
		}
	}

	loaded, err := LoadAll(dir)
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(loaded) != len(keys) {
		t.Fatalf("LoadAll returned %d keys, want %d", len(loaded), len(keys))
	}
	for i := range loaded {
		if loaded[i].Spec != keys[i].Spec {
			t.Errorf("loaded[%d].Spec = %+v, want %+v", i, loaded[i].Spec, keys[i].Spec)
		}
		if !bytes.Equal(publicDER(t, loaded[i].Public), publicDER(t, keys[i].Public)) {
			t.Errorf("%s public half changed across PEM round trip", keys[i].Spec.Name)
		}
	}

	ps, err := BuildPublicSet(loaded)
	if err != nil {
		t.Fatalf("BuildPublicSet: %v", err)
	}
	if len(ps.Keys) != 9 || len(ps.Infos) != 9 {
		t.Fatalf("public set has %d keys / %d infos, want 9/9", len(ps.Keys), len(ps.Infos))
	}
	if bytes.Contains(ps.JSON, []byte("PRIVATE KEY")) || bytes.Contains(ps.JSON, []byte("priv")) {
		t.Fatalf("public JWKS appears to contain private material")
	}

	changed, err := WritePublicJWKS(dir, ps)
	if err != nil || !changed {
		t.Fatalf("first WritePublicJWKS changed=%v err=%v, want true nil", changed, err)
	}
	changed, err = WritePublicJWKS(dir, ps)
	if err != nil || changed {
		t.Fatalf("second WritePublicJWKS changed=%v err=%v, want false nil", changed, err)
	}
	fromDisk, err := LoadPublicJWKS(dir)
	if err != nil {
		t.Fatalf("LoadPublicJWKS: %v", err)
	}
	if !bytes.Equal(fromDisk.JSON, ps.JSON) {
		t.Fatalf("loaded JWKS differs from built JWKS")
	}

	var doc struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(fromDisk.JSON, &doc); err != nil {
		t.Fatalf("unmarshal JWKS: %v", err)
	}
	if len(doc.Keys) != 9 {
		t.Fatalf("JWKS contains %d keys, want 9", len(doc.Keys))
	}
	privateFields := []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}
	for i, rawKey := range doc.Keys {
		spec := Specs()[i]
		for _, forbidden := range privateFields {
			if _, exists := rawKey[forbidden]; exists {
				t.Errorf("JWKS key %d (%s) contains private field %q", i, spec.Name, forbidden)
			}
		}
		allowed := allowedJWKFields[keyTypeForFamily(spec.Family)]
		for name := range rawKey {
			if !allowed[name] {
				t.Errorf("JWKS key %d (%s) has unexpected field %q", i, spec.Name, name)
			}
		}
		assertStringField(t, rawKey, "kid", spec.Kid)
		assertStringField(t, rawKey, "alg", spec.Name)
		assertStringField(t, rawKey, "use", "sig")
		assertStringField(t, rawKey, "kty", keyTypeForFamily(spec.Family))
		if spec.Family == FamilyEC {
			assertStringField(t, rawKey, "crv", spec.curveName())
			if _, ok := rawKey["x"]; !ok {
				t.Errorf("EC JWK %s missing x", spec.Name)
			}
			if _, ok := rawKey["y"]; !ok {
				t.Errorf("EC JWK %s missing y", spec.Name)
			}
		} else if spec.Family == FamilyEdDSA {
			assertStringField(t, rawKey, "crv", "Ed25519")
			if _, ok := rawKey["x"]; !ok {
				t.Errorf("OKP JWK %s missing x", spec.Name)
			}
			if _, exists := rawKey["y"]; exists {
				t.Errorf("OKP JWK %s unexpectedly has y", spec.Name)
			}
		} else if _, exists := rawKey["crv"]; exists {
			t.Errorf("non-EC JWK %s unexpectedly has crv", spec.Name)
		}
		if spec.Family == FamilyRSA {
			for _, f := range []string{"n", "e"} {
				if _, ok := rawKey[f]; !ok {
					t.Errorf("RSA JWK %s missing %s", spec.Name, f)
				}
			}
		}
		if spec.Family == FamilyMLDSA {
			if _, ok := rawKey["pub"]; !ok {
				t.Errorf("AKP JWK %s missing pub", spec.Name)
			}
		}

		jwk := ps.Keys[i]
		if !jwk.IsPublic() {
			t.Errorf("JWKS key %s is not public", spec.Name)
		}
		if jwk.KeyID != spec.Kid || jwk.Algorithm != spec.Name || jwk.Use != "sig" {
			t.Errorf("JWKS key %s metadata = kid:%q alg:%q use:%q", spec.Name, jwk.KeyID, jwk.Algorithm, jwk.Use)
		}
		if !bytes.Equal(publicDER(t, jwk.Key), publicDER(t, keys[i].Public)) {
			t.Errorf("JWKS key %s public material differs from generated key", spec.Name)
		}

		info := ps.Infos[i]
		wantCrv := ""
		if spec.Family == FamilyEC || spec.Family == FamilyEdDSA {
			wantCrv = spec.curveName()
		}
		wantInfo := KeyInfo{Kid: spec.Kid, Kty: keyTypeForFamily(spec.Family), Alg: spec.Name, Use: "sig", Crv: wantCrv}
		if info != wantInfo {
			t.Errorf("inventory[%d] = %+v, want %+v", i, info, wantInfo)
		}
		rawInfo, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		if wantCrv == "" {
			if bytes.Contains(rawInfo, []byte(`"crv"`)) {
				t.Errorf("inventory for %s unexpectedly includes crv: %s", spec.Name, rawInfo)
			}
		} else if !bytes.Contains(rawInfo, []byte(`"crv":"`+wantCrv+`"`)) {
			t.Errorf("inventory for %s missing crv %s: %s", spec.Name, wantCrv, rawInfo)
		}
	}
}

func assertStringField(t *testing.T, obj map[string]json.RawMessage, field, want string) {
	t.Helper()
	raw, ok := obj[field]
	if !ok {
		t.Errorf("missing field %q", field)
		return
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Errorf("field %q is not a string: %v", field, err)
		return
	}
	if got != want {
		t.Errorf("field %q = %q, want %q", field, got, want)
	}
}

func TestParsePublicJWKSRejectsInvalidDocuments(t *testing.T) {
	base, err := BuildPublicSet(generatedTestKeys(t))
	if err != nil {
		t.Fatalf("BuildPublicSet: %v", err)
	}

	fresh := func(t *testing.T) []map[string]any {
		t.Helper()
		var doc struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := json.Unmarshal(base.JSON, &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Keys
	}
	marshal := func(t *testing.T, keys []map[string]any) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{"keys": keys})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	tests := []struct {
		name   string
		mutate func(t *testing.T, keys []map[string]any) []byte
		want   string
	}{
		{
			name: "rsa private field",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[0]["d"] = "AQAB"
				return marshal(t, keys)
			},
			want: "private JWK field",
		},
		{
			name: "akp priv field",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[5]["priv"] = "AQAB"
				return marshal(t, keys)
			},
			want: "private JWK field",
		},
		{
			name: "unexpected field",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[1]["foo"] = "bar"
				return marshal(t, keys)
			},
			want: "unexpected JWK field",
		},
		{
			name: "missing key",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				return marshal(t, keys[:7])
			},
			want: "must contain 9 keys",
		},
		{
			name: "missing kid",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				delete(keys[0], "kid")
				return marshal(t, keys)
			},
			want: `missing required field "kid"`,
		},
		{
			name: "wrong kid",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[0]["kid"] = "rsa-ps256-999"
				return marshal(t, keys)
			},
			want: "does not match alg PS256",
		},
		{
			name: "wrong use",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[2]["use"] = "enc"
				return marshal(t, keys)
			},
			want: `use must be "sig"`,
		},
		{
			name: "unsupported alg",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[3]["alg"] = "HS256"
				return marshal(t, keys)
			},
			want: "unsupported alg",
		},
		{
			name: "wrong kty for alg",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[0]["kty"] = "EC"
				return marshal(t, keys)
			},
			want: "unexpected JWK field",
		},
		{
			name: "wrong ec curve",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[4]["crv"] = "P-256"
				return marshal(t, keys)
			},
			want: "parse JWK",
		},
		{
			name: "corrupt rsa modulus",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				keys[0]["n"] = "!!!not-base64!!!"
				return marshal(t, keys)
			},
			want: "parse JWK",
		},
		{
			name: "malformed json",
			mutate: func(t *testing.T, keys []map[string]any) []byte {
				return []byte(`{"keys": [`)
			},
			want: "parse JWKS JSON",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.mutate(t, fresh(t))
			_, err := ParsePublicJWKS(data)
			if err == nil {
				t.Fatalf("ParsePublicJWKS succeeded, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParsePrivatePEMValidation(t *testing.T) {
	keys := generatedTestKeys(t)
	ps256 := keys[0]
	data, err := EncodePrivatePEM(ps256.Private)
	if err != nil {
		t.Fatalf("EncodePrivatePEM: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Fatalf("unexpected PEM header")
	}
	parsed, err := ParsePrivatePEM(data, ps256.Spec)
	if err != nil {
		t.Fatalf("ParsePrivatePEM valid key: %v", err)
	}
	if !bytes.Equal(publicDER(t, parsed.Public), publicDER(t, ps256.Public)) {
		t.Fatalf("parsed public half differs")
	}

	ps384, _ := Lookup("PS384")
	if _, err := ParsePrivatePEM(data, ps384); err == nil {
		t.Fatalf("PS256 PEM accepted as PS384")
	}
	if _, err := ParsePrivatePEM([]byte("not a pem"), ps256.Spec); err == nil {
		t.Fatalf("garbage accepted as private PEM")
	}
	if _, err := ParsePrivatePEM([]byte("-----BEGIN PUBLIC KEY-----\nAQAB\n-----END PUBLIC KEY-----\n"), ps256.Spec); err == nil {
		t.Fatalf("public PEM accepted as private key")
	}

	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := LoadAll(missingDir); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadAll missing dir error = %v, want os.ErrNotExist", err)
	}
}
