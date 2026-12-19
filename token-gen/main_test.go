package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"gorp-lab/internal/labkeys"
	"gorp-lab/internal/tokens"
)

var (
	tgOnce sync.Once
	tgKeys map[string]*labkeys.Key
	tgErr  error
)

func testKeys(t *testing.T) (string, map[string]*labkeys.Key) {
	t.Helper()
	tgOnce.Do(func() {
		tgKeys = make(map[string]*labkeys.Key)
		for _, alg := range []string{"PS256", "ML-DSA-65"} {
			spec, _ := labkeys.Lookup(alg)
			key, err := labkeys.GenerateKey(spec)
			if err != nil {
				tgErr = err
				return
			}
			tgKeys[alg] = key
		}
	})
	if tgErr != nil {
		t.Fatalf("generate test keys: %v", tgErr)
	}
	dir := t.TempDir()
	for _, key := range tgKeys {
		if err := labkeys.WritePrivateFile(dir, key); err != nil {
			t.Fatalf("WritePrivateFile: %v", err)
		}
	}
	return dir, tgKeys
}

func singleJWKS(keys map[string]*labkeys.Key) *jose.JSONWebKeySet {
	set := &jose.JSONWebKeySet{}
	for _, key := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key: key.Public, KeyID: key.Spec.Kid, Algorithm: key.Spec.Name, Use: "sig",
		})
	}
	return set
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCLIDefaultsAndCustomFlags(t *testing.T) {
	dir, keys := testKeys(t)
	jwks := singleJWKS(keys)

	code, stdout, stderr := runCLI(t, "--keys-dir", dir)
	if code != 0 {
		t.Fatalf("default run exit=%d stderr=%q", code, stderr)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if len(lines) != 1 || strings.Count(lines[0], ".") != 2 {
		t.Fatalf("stdout = %q, want one compact token line", stdout)
	}
	verified, err := tokens.VerifyCompact(lines[0], jwks)
	if err != nil {
		t.Fatalf("default token verify: %v", err)
	}
	if verified.Algorithm != "ML-DSA-65" || verified.KeyID != "mldsa-65-001" {
		t.Errorf("default alg/kid = %s/%s", verified.Algorithm, verified.KeyID)
	}
	c := verified.Claims
	if c.Sub != "lochan" || c.Aud != "resource-api" || c.Iss != "http://localhost:9001" || c.ClientID != "test-client" {
		t.Errorf("default claims = %+v", c)
	}
	if !reflect.DeepEqual(c.Scope, []string{"read", "write"}) {
		t.Errorf("default scope = %v", c.Scope)
	}
	if c.Exp-c.Iat != int64((15 * time.Minute).Seconds()) {
		t.Errorf("default exp-iat = %d, want 900", c.Exp-c.Iat)
	}

	code, stdout, stderr = runCLI(t,
		"--alg", "PS256",
		"--sub", "alice",
		"--aud", "my-aud",
		"--issuer", "https://issuer.example",
		"--expires-in", "2m",
		"--scope", "read,write admin",
		"--client-id", "cli-9",
		"--keys-dir", dir,
	)
	if code != 0 {
		t.Fatalf("custom run exit=%d stderr=%q", code, stderr)
	}
	token := strings.TrimSuffix(stdout, "\n")
	verified, err = tokens.VerifyCompact(token, jwks)
	if err != nil {
		t.Fatalf("custom token verify: %v", err)
	}
	if verified.Algorithm != "PS256" || verified.KeyID != "rsa-ps256-001" {
		t.Errorf("custom alg/kid = %s/%s", verified.Algorithm, verified.KeyID)
	}
	c = verified.Claims
	if c.Sub != "alice" || c.Aud != "my-aud" || c.Iss != "https://issuer.example" || c.ClientID != "cli-9" {
		t.Errorf("custom claims = %+v", c)
	}
	if !reflect.DeepEqual(c.Scope, []string{"read", "write", "admin"}) {
		t.Errorf("custom scope = %v", c.Scope)
	}
	if c.Exp-c.Iat != 120 {
		t.Errorf("custom exp-iat = %d, want 120", c.Exp-c.Iat)
	}
}

func TestCLINegativeFlags(t *testing.T) {
	dir, keys := testKeys(t)
	jwks := singleJWKS(keys)
	base := func(extra ...string) (int, string, string) {
		args := append([]string{"--alg", "PS256", "--keys-dir", dir}, extra...)
		return runCLI(t, args...)
	}

	t.Run("invalid signature", func(t *testing.T) {
		code, goodOut, _ := base()
		if code != 0 {
			t.Fatal("good token failed")
		}
		code, badOut, stderr := base("--invalid-signature")
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		good, bad := strings.TrimSpace(goodOut), strings.TrimSpace(badOut)
		gp, bp := strings.Split(good, "."), strings.Split(bad, ".")
		if len(bp) != 3 || bp[0] != gp[0] {
			t.Fatalf("header/structure changed")
		}
		// Decode header alg/kid to prove it is still a valid PS256 JWT shape.
		hd, err := base64.RawURLEncoding.DecodeString(bp[0])
		if err != nil {
			t.Fatal(err)
		}
		var hdr map[string]any
		if err := json.Unmarshal(hd, &hdr); err != nil || hdr["alg"] != "PS256" || hdr["kid"] != "rsa-ps256-001" || hdr["typ"] != "JWT" {
			t.Fatalf("tampered header = %s (err=%v)", hd, err)
		}
		gs, _ := base64.RawURLEncoding.DecodeString(gp[2])
		bs, err := base64.RawURLEncoding.DecodeString(bp[2])
		if err != nil {
			t.Fatalf("tampered signature base64url invalid: %v", err)
		}
		if len(gs) != len(bs) || len(gp[2]) != len(bp[2]) {
			t.Errorf("signature length changed: %d/%d -> %d/%d", len(gs), len(gp[2]), len(bs), len(bp[2]))
		}
		if _, err := jose.ParseSignedCompact(bad, []jose.SignatureAlgorithm{"PS256"}); err != nil {
			t.Errorf("tampered token syntax invalid: %v", err)
		}
		if _, err := tokens.VerifyCompact(bad, jwks); err == nil {
			t.Errorf("tampered token verified")
		}
	})

	t.Run("expired", func(t *testing.T) {
		code, out, stderr := base("--expired")
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		v, err := tokens.VerifyCompact(strings.TrimSpace(out), jwks)
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Now().Add(-5 * time.Minute).Unix(); v.Claims.Exp < want-5 || v.Claims.Exp > want+5 {
			t.Errorf("exp = %d, want about %d", v.Claims.Exp, want)
		}
	})

	t.Run("not yet valid", func(t *testing.T) {
		code, out, stderr := base("--not-yet-valid")
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		v, err := tokens.VerifyCompact(strings.TrimSpace(out), jwks)
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Now().Add(5 * time.Minute).Unix(); v.Claims.Nbf < want-5 || v.Claims.Nbf > want+5 {
			t.Errorf("nbf = %d, want about %d", v.Claims.Nbf, want)
		}
		if v.Claims.Exp <= time.Now().Unix() {
			t.Errorf("exp = %d should be in the future", v.Claims.Exp)
		}
		if gap := v.Claims.Exp - v.Claims.Nbf; gap < 895 || gap > 905 {
			t.Errorf("exp-nbf = %d, want about 900", gap)
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		code, out, _ := base("--wrong-audience")
		if code != 0 {
			t.Fatal("run failed")
		}
		v, err := tokens.VerifyCompact(strings.TrimSpace(out), jwks)
		if err != nil {
			t.Fatal(err)
		}
		if v.Claims.Aud != "wrong-audience" {
			t.Errorf("aud = %q", v.Claims.Aud)
		}
	})

	t.Run("wrong issuer", func(t *testing.T) {
		code, out, _ := base("--wrong-issuer")
		if code != 0 {
			t.Fatal("run failed")
		}
		v, err := tokens.VerifyCompact(strings.TrimSpace(out), jwks)
		if err != nil {
			t.Fatal(err)
		}
		if v.Claims.Iss != "https://wrong-issuer.invalid" {
			t.Errorf("iss = %q", v.Claims.Iss)
		}
	})
}

func TestCLIRejections(t *testing.T) {
	dir, _ := testKeys(t)
	for _, alg := range []string{"none", "HS256", "RS1", "unknown", "ml-dsa-65"} {
		code, stdout, stderr := runCLI(t, "--alg", alg, "--keys-dir", dir)
		if code != 1 {
			t.Errorf("alg=%s exit=%d, want 1", alg, code)
		}
		if stdout != "" {
			t.Errorf("alg=%s stdout = %q, want empty", alg, stdout)
		}
		if !strings.Contains(stderr, "unsupported algorithm") {
			t.Errorf("alg=%s stderr = %q", alg, stderr)
		}
	}

	reject := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"expired and not yet valid", []string{"--alg", "PS256", "--keys-dir", dir, "--expired", "--not-yet-valid"}, 1, "mutually exclusive"},
		{"zero expires-in", []string{"--alg", "PS256", "--keys-dir", dir, "--expires-in", "0s"}, 1, "must be positive"},
		{"negative expires-in", []string{"--alg", "PS256", "--keys-dir", dir, "--expires-in", "-1m"}, 1, "must be positive"},
		{"missing keys", []string{"--alg", "PS256", "--keys-dir", filepath.Join(dir, "nope")}, 1, "load PS256 key"},
		{"unexpected positional", []string{"--alg", "PS256", "extra"}, 2, "unexpected arguments"},
	}
	for _, tc := range reject {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, tc.args...)
			if code != tc.code {
				t.Errorf("exit = %d, want %d (stderr=%q)", code, tc.code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr = %q, want substring %q", stderr, tc.want)
			}
		})
	}

	code, stdout, stderr := runCLI(t, "--help")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "Usage: token-gen") {
		t.Errorf("--help exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
