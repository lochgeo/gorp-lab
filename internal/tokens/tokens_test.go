package tokens

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"gorp-lab/internal/labkeys"
)

var (
	fixtureOnce sync.Once
	fixtureKeys []*labkeys.Key
	fixtureSet  *labkeys.PublicSet
	fixtureErr  error
)

func testFixture(t *testing.T) ([]*labkeys.Key, *labkeys.PublicSet) {
	t.Helper()
	fixtureOnce.Do(func() {
		for _, spec := range labkeys.Specs() {
			key, err := labkeys.GenerateKey(spec)
			if err != nil {
				fixtureErr = err
				return
			}
			fixtureKeys = append(fixtureKeys, key)
		}
		fixtureSet, fixtureErr = labkeys.BuildPublicSet(fixtureKeys)
	})
	if fixtureErr != nil {
		t.Fatalf("test fixture: %v", fixtureErr)
	}
	return fixtureKeys, fixtureSet
}

func defaultOpts(alg string) GenerateOptions {
	return GenerateOptions{
		Alg:       alg,
		Sub:       DefaultSub,
		Aud:       DefaultAud,
		Issuer:    DefaultIssuer,
		ClientID:  DefaultClientID,
		Scope:     ParseScope(DefaultScope),
		ExpiresIn: DefaultExpiresIn,
	}
}

func TestParseScope(t *testing.T) {
	tests := []struct {
		raw  string
		want []string
	}{
		{"read write", []string{"read", "write"}},
		{"read,write", []string{"read", "write"}},
		{" read ,, write\tadmin\n, ", []string{"read", "write", "admin"}},
		{"one", []string{"one"}},
		{"", []string{}},
		{" , \t\n", []string{}},
	}
	for _, tc := range tests {
		got := ParseScope(tc.raw)
		if got == nil {
			t.Errorf("ParseScope(%q) returned nil, want non-nil", tc.raw)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseScope(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
}

func TestBuildClaimsDefault(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	opts := defaultOpts("PS256")
	claims, err := BuildClaims(opts, now)
	if err != nil {
		t.Fatalf("BuildClaims: %v", err)
	}
	want := Claims{
		Iss:      "http://localhost:9001",
		Sub:      "lochan",
		Aud:      "resource-api",
		Exp:      now.Add(15 * time.Minute).Unix(),
		Nbf:      now.Unix(),
		Iat:      now.Unix(),
		Scope:    []string{"read", "write"},
		ClientID: "test-client",
	}
	if !reflect.DeepEqual(claims, want) {
		t.Fatalf("claims = %+v, want %+v", claims, want)
	}
}

func TestBuildClaimsFatPayload(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	opts := defaultOpts("PS256")
	opts.PayloadPadBytes = FatPayloadBytes
	claims, err := BuildClaims(opts, now)
	if err != nil {
		t.Fatalf("BuildClaims fat: %v", err)
	}
	if len(claims.AppData) != FatPayloadBytes {
		t.Errorf("app_data len = %d, want %d", len(claims.AppData), FatPayloadBytes)
	}
	if claims.AppData != FatPayload(FatPayloadBytes) {
		t.Error("app_data does not match FatPayload(FatPayloadBytes)")
	}
	if got := FatPayload(5); got != "01234" {
		t.Errorf("FatPayload(5) = %q, want %q", got, "01234")
	}
	if got := FatPayload(0); got != "" {
		t.Errorf("FatPayload(0) = %q, want empty", got)
	}

	opts = defaultOpts("PS256")
	opts.PayloadPadBytes = -1
	if _, err := BuildClaims(opts, now); err == nil {
		t.Error("BuildClaims with negative PayloadPadBytes: want error, got nil")
	}
}

func TestBuildClaimsNegativeModes(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	t.Run("expired", func(t *testing.T) {
		opts := defaultOpts("PS256")
		opts.Expired = true
		claims, err := BuildClaims(opts, now)
		if err != nil {
			t.Fatal(err)
		}
		if want := now.Add(-5 * time.Minute).Unix(); claims.Exp != want {
			t.Errorf("exp = %d, want now-5m (%d)", claims.Exp, want)
		}
		if claims.Exp >= now.Unix() {
			t.Errorf("exp %d is not in the past (now=%d)", claims.Exp, now.Unix())
		}
		if claims.Nbf != claims.Iat || claims.Iat >= claims.Exp {
			t.Errorf("incoherent validity window: iat=%d nbf=%d exp=%d", claims.Iat, claims.Nbf, claims.Exp)
		}
		if wantIat := now.Add(-5*time.Minute - 15*time.Minute).Unix(); claims.Iat != wantIat {
			t.Errorf("iat = %d, want %d", claims.Iat, wantIat)
		}
	})

	t.Run("not yet valid", func(t *testing.T) {
		opts := defaultOpts("PS256")
		opts.NotYetValid = true
		claims, err := BuildClaims(opts, now)
		if err != nil {
			t.Fatal(err)
		}
		wantNbf := now.Add(5 * time.Minute).Unix()
		wantExp := now.Add(5*time.Minute + 15*time.Minute).Unix()
		if claims.Nbf != wantNbf {
			t.Errorf("nbf = %d, want %d", claims.Nbf, wantNbf)
		}
		if claims.Exp != wantExp || claims.Exp <= now.Unix() {
			t.Errorf("exp = %d, want valid future exp %d", claims.Exp, wantExp)
		}
		if claims.Iat != now.Unix() {
			t.Errorf("iat = %d, want %d", claims.Iat, now.Unix())
		}
	})

	t.Run("wrong audience and issuer", func(t *testing.T) {
		opts := defaultOpts("PS256")
		opts.WrongAudience = true
		opts.WrongIssuer = true
		claims, err := BuildClaims(opts, now)
		if err != nil {
			t.Fatal(err)
		}
		if WrongAudience != "wrong-audience" {
			t.Errorf("WrongAudience constant = %q", WrongAudience)
		}
		if claims.Aud != WrongAudience {
			t.Errorf("aud = %q, want %q", claims.Aud, WrongAudience)
		}
		if WrongIssuer != "https://wrong-issuer.invalid" {
			t.Errorf("WrongIssuer constant = %q", WrongIssuer)
		}
		if claims.Iss != WrongIssuer {
			t.Errorf("iss = %q, want %q", claims.Iss, WrongIssuer)
		}
	})

	t.Run("invalid inputs", func(t *testing.T) {
		opts := defaultOpts("PS256")
		opts.Expired = true
		opts.NotYetValid = true
		if _, err := BuildClaims(opts, now); err == nil {
			t.Error("expired + not-yet-valid accepted")
		}
		for _, ttl := range []time.Duration{0, -time.Second} {
			opts := defaultOpts("PS256")
			opts.ExpiresIn = ttl
			if _, err := BuildClaims(opts, now); err == nil {
				t.Errorf("expires-in %s accepted", ttl)
			}
		}
	})
}

func decodeSegment(t *testing.T, seg string) []byte {
	t.Helper()
	data, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		t.Fatalf("decode base64url segment: %v", err)
	}
	return data
}

func TestSignAndVerifyAllAlgorithms(t *testing.T) {
	keys, ps := testFixture(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	jwks := ps.JWKS()

	for _, key := range keys {
		t.Run(key.Spec.Name, func(t *testing.T) {
			opts := defaultOpts(key.Spec.Name)
			opts.Now = now
			token, err := Generate(key, opts)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if strings.Count(token, ".") != 2 {
				t.Fatalf("token does not have 3 compact parts")
			}
			parts := strings.Split(token, ".")
			if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
				t.Fatalf("malformed compact token parts")
			}

			var header map[string]any
			if err := json.Unmarshal(decodeSegment(t, parts[0]), &header); err != nil {
				t.Fatalf("decode protected header: %v", err)
			}
			if header["alg"] != key.Spec.Name || header["kid"] != key.Spec.Kid || header["typ"] != "JWT" {
				t.Errorf("protected header = %#v, want alg=%s kid=%s typ=JWT", header, key.Spec.Name, key.Spec.Kid)
			}
			if len(header) != 3 {
				t.Errorf("protected header has %d fields, want exactly alg,kid,typ: %#v", len(header), header)
			}

			var rawClaims map[string]any
			if err := json.Unmarshal(decodeSegment(t, parts[1]), &rawClaims); err != nil {
				t.Fatalf("decode payload: %v", err)
			}
			wantKeys := []string{"iss", "sub", "aud", "exp", "nbf", "iat", "scope", "client_id"}
			for _, k := range wantKeys {
				if _, ok := rawClaims[k]; !ok {
					t.Errorf("payload missing claim %q", k)
				}
			}
			if len(rawClaims) != len(wantKeys) {
				t.Errorf("payload has %d claims, want %d: %#v", len(rawClaims), len(wantKeys), rawClaims)
			}
			scope, ok := rawClaims["scope"].([]any)
			if !ok || len(scope) != 2 || scope[0] != "read" || scope[1] != "write" {
				t.Errorf("scope claim = %#v, want [read write] JSON array", rawClaims["scope"])
			}

			verified, err := VerifyCompact(token, jwks)
			if err != nil {
				t.Fatalf("VerifyCompact: %v", err)
			}
			if verified.Algorithm != key.Spec.Name || verified.KeyID != key.Spec.Kid {
				t.Errorf("verified alg/kid = %s/%s, want %s/%s", verified.Algorithm, verified.KeyID, key.Spec.Name, key.Spec.Kid)
			}
			wantClaims := Claims{
				Iss:      DefaultIssuer,
				Sub:      DefaultSub,
				Aud:      DefaultAud,
				Exp:      now.Add(DefaultExpiresIn).Unix(),
				Nbf:      now.Unix(),
				Iat:      now.Unix(),
				Scope:    []string{"read", "write"},
				ClientID: DefaultClientID,
			}
			if !reflect.DeepEqual(verified.Claims, wantClaims) {
				t.Errorf("verified claims = %+v, want %+v", verified.Claims, wantClaims)
			}
			if verified.Claims.Exp != now.Add(DefaultExpiresIn).Unix() {
				t.Errorf("exp = %d, want %d", verified.Claims.Exp, now.Add(DefaultExpiresIn).Unix())
			}
			if verified.Header.KeyID != key.Spec.Kid || verified.Header.Algorithm != key.Spec.Name {
				t.Errorf("verified protected header alg/kid mismatch")
			}
		})
	}
}

func TestNegativeClaimTokensStillVerifyCryptographically(t *testing.T) {
	keys, ps := testFixture(t)
	key := keys[0]
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	jwks := ps.JWKS()

	t.Run("expired", func(t *testing.T) {
		opts := defaultOpts(key.Spec.Name)
		opts.Expired = true
		opts.Now = now
		token, err := Generate(key, opts)
		if err != nil {
			t.Fatal(err)
		}
		v, err := VerifyCompact(token, jwks)
		if err != nil {
			t.Fatalf("expired token failed cryptographic verification: %v", err)
		}
		if v.Claims.Exp != now.Add(-5*time.Minute).Unix() || v.Claims.Exp >= now.Unix() {
			t.Errorf("expired token exp = %d, want %d", v.Claims.Exp, now.Add(-5*time.Minute).Unix())
		}
	})

	t.Run("not yet valid", func(t *testing.T) {
		opts := defaultOpts(key.Spec.Name)
		opts.NotYetValid = true
		opts.Now = now
		token, err := Generate(key, opts)
		if err != nil {
			t.Fatal(err)
		}
		v, err := VerifyCompact(token, jwks)
		if err != nil {
			t.Fatalf("not-yet-valid token failed cryptographic verification: %v", err)
		}
		if v.Claims.Nbf != now.Add(5*time.Minute).Unix() || v.Claims.Exp <= now.Unix() {
			t.Errorf("nbf=%d exp=%d, want nbf=%d and future exp", v.Claims.Nbf, v.Claims.Exp, now.Add(5*time.Minute).Unix())
		}
	})

	t.Run("wrong audience and issuer", func(t *testing.T) {
		opts := defaultOpts(key.Spec.Name)
		opts.WrongAudience = true
		opts.WrongIssuer = true
		opts.Now = now
		token, err := Generate(key, opts)
		if err != nil {
			t.Fatal(err)
		}
		v, err := VerifyCompact(token, jwks)
		if err != nil {
			t.Fatalf("wrong-audience/issuer token failed cryptographic verification: %v", err)
		}
		if v.Claims.Aud != WrongAudience {
			t.Errorf("aud = %q, want %q", v.Claims.Aud, WrongAudience)
		}
		if v.Claims.Iss != WrongIssuer {
			t.Errorf("iss = %q, want %q", v.Claims.Iss, WrongIssuer)
		}
	})
}

func TestInvalidSignatureTampering(t *testing.T) {
	keys, ps := testFixture(t)
	jwks := ps.JWKS()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	for i, key := range keys {
		t.Run(key.Spec.Name, func(t *testing.T) {
			opts := defaultOpts(key.Spec.Name)
			opts.Now = now
			good, err := Generate(key, opts)
			if err != nil {
				t.Fatalf("Generate good: %v", err)
			}
			bad := opts
			bad.InvalidSignature = true
			tampered, err := Generate(key, bad)
			if err != nil {
				t.Fatalf("Generate tampered: %v", err)
			}

			gp := strings.Split(good, ".")
			tp := strings.Split(tampered, ".")
			if len(tp) != 3 {
				t.Fatalf("tampered token has %d parts, want 3", len(tp))
			}
			if gp[0] != tp[0] || gp[1] != tp[1] {
				t.Fatalf("tampering changed header or payload")
			}
			if gp[2] == tp[2] {
				t.Fatalf("signature was not tampered")
			}
			if len(gp[2]) != len(tp[2]) {
				t.Errorf("encoded signature length changed: %d -> %d", len(gp[2]), len(tp[2]))
			}
			gs, err := base64.RawURLEncoding.DecodeString(gp[2])
			if err != nil {
				t.Fatal(err)
			}
			ts, err := base64.RawURLEncoding.DecodeString(tp[2])
			if err != nil {
				t.Fatalf("tampered signature is not valid base64url: %v", err)
			}
			if len(gs) != len(ts) {
				t.Fatalf("decoded signature length changed: %d -> %d", len(gs), len(ts))
			}
			if len(ts) == 0 {
				t.Fatalf("tampered signature is empty")
			}

			// TamperSignature on the good token must flip exactly one bit;
			// randomized algorithms (PSS/ECDSA/ML-DSA) produce independent
			// signatures per call, so compare structure for Generate instead.
			exact, err := TamperSignature(good)
			if err != nil {
				t.Fatalf("TamperSignature(good): %v", err)
			}
			ep := strings.Split(exact, ".")
			if ep[0] != gp[0] || ep[1] != gp[1] {
				t.Fatalf("TamperSignature changed header or payload")
			}
			es, err := base64.RawURLEncoding.DecodeString(ep[2])
			if err != nil {
				t.Fatalf("TamperSignature emitted invalid base64url: %v", err)
			}
			if len(es) != len(gs) || es[0] != gs[0]^0x01 || !bytes.Equal(es[1:], gs[1:]) {
				t.Fatalf("TamperSignature did not flip exactly the first signature bit")
			}
			if _, err := VerifyCompact(exact, jwks); err == nil {
				t.Fatalf("exactly tampered signature verified")
			}

			// Still parses as a compact JWS with an allowed algorithm, but
			// cryptographic verification must fail.
			parsed, err := jose.ParseSignedCompact(tampered, allowedJOSEAlgorithms())
			if err != nil {
				t.Fatalf("tampered token is not syntactically valid: %v", err)
			}
			if _, err := parsed.Verify(ps.Keys[i]); err == nil {
				t.Fatalf("tampered token verified with raw JWK")
			}
			if _, err := VerifyCompact(tampered, jwks); err == nil {
				t.Fatalf("VerifyCompact accepted tampered token")
			}
			if _, err := VerifyCompact(good, jwks); err != nil {
				t.Fatalf("VerifyCompact rejected untampered token: %v", err)
			}
		})
	}

	for _, bad := range []string{"", "a.b", "a.b.c.d", "a.b.!!!", "a.b."} {
		if _, err := TamperSignature(bad); err == nil {
			t.Errorf("TamperSignature(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestSigningValidationAndEmptyScope(t *testing.T) {
	keys, ps := testFixture(t)
	key := keys[0]

	if _, err := SignClaims(nil, Claims{}); err == nil {
		t.Error("SignClaims(nil) succeeded")
	}
	opts := defaultOpts(key.Spec.Name)
	opts.Alg = "ES256"
	if _, err := Generate(key, opts); err == nil {
		t.Error("Generate accepted algorithm/key mismatch")
	}
	opts = defaultOpts(key.Spec.Name)
	opts.Alg = ""
	opts.Scope = []string{}
	token, err := Generate(key, opts)
	if err != nil {
		t.Fatalf("Generate with empty alg/scope: %v", err)
	}
	v, err := VerifyCompact(token, ps.JWKS())
	if err != nil {
		t.Fatalf("VerifyCompact: %v", err)
	}
	if v.Algorithm != key.Spec.Name {
		t.Errorf("empty opts.Alg did not default to key alg: got %s", v.Algorithm)
	}
	if v.Claims.Scope == nil || len(v.Claims.Scope) != 0 {
		t.Errorf("empty scope = %#v, want non-nil empty slice", v.Claims.Scope)
	}
	parts := strings.Split(token, ".")
	var raw map[string]any
	if err := json.Unmarshal(decodeSegment(t, parts[1]), &raw); err != nil {
		t.Fatal(err)
	}
	if scope, ok := raw["scope"].([]any); !ok || len(scope) != 0 {
		t.Errorf("empty scope serialized as %#v, want []", raw["scope"])
	}

	// SignClaims directly with nil scope must still emit [].
	claims, err := BuildClaims(opts, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	claims.Scope = nil
	token, err = SignClaims(key, claims)
	if err != nil {
		t.Fatal(err)
	}
	parts = strings.Split(token, ".")
	raw = nil
	if err := json.Unmarshal(decodeSegment(t, parts[1]), &raw); err != nil {
		t.Fatal(err)
	}
	if scope, ok := raw["scope"].([]any); !ok || len(scope) != 0 {
		t.Errorf("nil scope serialized as %#v, want []", raw["scope"])
	}
}

func TestVerifyCompactRejectsInvalidInputs(t *testing.T) {
	keys, ps := testFixture(t)
	key := keys[0]
	jwks := ps.JWKS()

	if _, err := VerifyCompact("not-a-token", jwks); err == nil {
		t.Error("garbage token verified")
	}
	if _, err := VerifyCompact("", jwks); err == nil {
		t.Error("empty token verified")
	}
	opts := defaultOpts(key.Spec.Name)
	token, err := Generate(key, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCompact(token, nil); err == nil {
		t.Error("nil JWKS accepted")
	}
	if _, err := VerifyCompact(token, &jose.JSONWebKeySet{}); err == nil {
		t.Error("empty JWKS verified token")
	}

	parts := strings.Split(token, ".")
	var hdr map[string]any
	if err := json.Unmarshal(decodeSegment(t, parts[0]), &hdr); err != nil {
		t.Fatal(err)
	}
	hdr["kid"] = "unknown-kid"
	modHdr, _ := json.Marshal(hdr)
	bad := base64.RawURLEncoding.EncodeToString(modHdr) + "." + parts[1] + "." + parts[2]
	if _, err := VerifyCompact(bad, jwks); err == nil {
		t.Error("token with unknown kid verified")
	}

	// alg=none must be rejected at parse time.
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	noneTok := noneHdr + "." + parts[1] + "."
	if _, err := VerifyCompact(noneTok, jwks); err == nil {
		t.Error("alg=none token verified")
	}
}
