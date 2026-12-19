package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"gorp-lab/internal/labkeys"
)

var (
	keysOnce sync.Once
	keysList []*labkeys.Key
	keysErr  error
)

func fixtureKeys(t *testing.T) []*labkeys.Key {
	t.Helper()
	keysOnce.Do(func() {
		for _, spec := range labkeys.Specs() {
			key, err := labkeys.GenerateKey(spec)
			if err != nil {
				keysErr = err
				return
			}
			keysList = append(keysList, key)
		}
	})
	if keysErr != nil {
		t.Fatalf("generate keys: %v", keysErr)
	}
	return keysList
}

func writeKeysDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, key := range fixtureKeys(t) {
		if err := labkeys.WritePrivateFile(dir, key); err != nil {
			t.Fatalf("WritePrivateFile: %v", err)
		}
	}
	ps, err := labkeys.BuildPublicSet(fixtureKeys(t))
	if err != nil {
		t.Fatalf("BuildPublicSet: %v", err)
	}
	if _, err := labkeys.WritePublicJWKS(dir, ps); err != nil {
		t.Fatalf("WritePublicJWKS: %v", err)
	}
	return dir
}

func doRequest(t *testing.T, client *http.Client, method, url string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func TestJWKSServerEndpoints(t *testing.T) {
	dir := writeKeysDir(t)
	srv, err := newServer(dir)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	client := ts.Client()

	for _, path := range []string{"/.well-known/jwks.json", "/jwks.json", "/jwks.json?cache=bust"} {
		resp, body := doRequest(t, client, http.MethodGet, ts.URL+path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("GET %s Content-Type = %q, want application/json", path, ct)
		}
		if string(body) != string(srv.jwksJSON) {
			t.Errorf("GET %s body differs from loaded public JWKS", path)
		}
		var doc struct {
			Keys []map[string]json.RawMessage `json:"keys"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("GET %s invalid JSON: %v", path, err)
		}
		if len(doc.Keys) != len(labkeys.Specs()) {
			t.Fatalf("GET %s has %d keys, want %d", path, len(doc.Keys), len(labkeys.Specs()))
		}
		for i, raw := range doc.Keys {
			for _, forbidden := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"} {
				if _, exists := raw[forbidden]; exists {
					t.Errorf("GET %s key %d exposes private field %q", path, i, forbidden)
				}
			}
		}
	}

	resp, body := doRequest(t, client, http.MethodGet, ts.URL+"/health")
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Fatalf("/health = %d %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("/health Content-Type = %q", ct)
	}

	resp, body = doRequest(t, client, http.MethodGet, ts.URL+"/keys")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /keys status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("GET /keys Content-Type = %q", ct)
	}
	var inventory struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &inventory); err != nil {
		t.Fatalf("GET /keys invalid JSON: %v", err)
	}
	specs := labkeys.Specs()
	if len(inventory.Keys) != len(specs) {
		t.Fatalf("GET /keys has %d keys, want %d", len(inventory.Keys), len(specs))
	}
	for i, spec := range specs {
		entry := inventory.Keys[i]
		for _, forbidden := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "n", "e", "x", "y", "pub"} {
			if _, exists := entry[forbidden]; exists {
				t.Errorf("/keys entry %d exposes key material field %q", i, forbidden)
			}
		}
		wantKty := map[labkeys.Family]string{labkeys.FamilyRSA: "RSA", labkeys.FamilyEC: "EC", labkeys.FamilyMLDSA: "AKP", labkeys.FamilyEdDSA: "OKP"}[spec.Family]
		wantFields := []string{"kid", "kty", "alg", "use"}
		wantVals := []string{spec.Kid, wantKty, spec.Name, "sig"}
		if spec.Family == labkeys.FamilyEC {
			wantFields = append(wantFields, "crv")
			wantVals = append(wantVals, spec.Curve.Params().Name)
		}
		if spec.Family == labkeys.FamilyEdDSA {
			wantFields = append(wantFields, "crv")
			wantVals = append(wantVals, "Ed25519")
		}
		if len(entry) != len(wantFields) {
			t.Errorf("/keys entry %d has %d fields, want %d: %v", i, len(entry), len(wantFields), entry)
		}
		for j, field := range wantFields {
			var got string
			if err := json.Unmarshal(entry[field], &got); err != nil {
				t.Errorf("/keys entry %d field %s invalid: %v", i, field, err)
				continue
			}
			if got != wantVals[j] {
				t.Errorf("/keys entry %d field %s = %q, want %q", i, field, got, wantVals[j])
			}
		}
	}

	// Method handling and JSON errors.
	for _, path := range []string{"/health", "/keys", "/jwks.json", "/.well-known/jwks.json"} {
		resp, body = doRequest(t, client, http.MethodPost, ts.URL+path)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST %s status = %d, want 405", path, resp.StatusCode)
		}
		if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
			t.Errorf("POST %s Allow = %q, want GET", path, allow)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("POST %s Content-Type = %q", path, ct)
		}
		var e map[string]string
		if err := json.Unmarshal(body, &e); err != nil || e["error"] == "" {
			t.Errorf("POST %s error body = %q (err=%v)", path, body, err)
		}
	}

	resp, body = doRequest(t, client, http.MethodGet, ts.URL+"/missing")
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /missing status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("GET /missing Content-Type = %q", ct)
	}
	var e map[string]string
	if err := json.Unmarshal(body, &e); err != nil || e["error"] != "not found" {
		t.Errorf("GET /missing body = %q (err=%v)", body, err)
	}
}

func TestNewServerFallbacksAndErrors(t *testing.T) {
	t.Run("build from private keys when public JWKS missing", func(t *testing.T) {
		dir := writeKeysDir(t)
		if err := os.Remove(labkeys.PublicJWKSPath(dir)); err != nil {
			t.Fatal(err)
		}
		srv, err := newServer(dir)
		if err != nil {
			t.Fatalf("newServer: %v", err)
		}
		if !strings.Contains(srv.source, "built from") {
			t.Errorf("source = %q, want built-from-private marker", srv.source)
		}
		if len(srv.infos) != len(labkeys.Specs()) || len(srv.jwksJSON) == 0 {
			t.Fatalf("server has %d infos / %d JWKS bytes", len(srv.infos), len(srv.jwksJSON))
		}
		var doc struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := json.Unmarshal(srv.jwksJSON, &doc); err != nil || len(doc.Keys) != len(labkeys.Specs()) {
			t.Fatalf("built JWKS invalid: len=%d err=%v", len(doc.Keys), err)
		}
	})

	t.Run("invalid public JWKS falls back to private keys", func(t *testing.T) {
		dir := writeKeysDir(t)
		if err := os.WriteFile(labkeys.PublicJWKSPath(dir), []byte(`{"keys":[]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		srv, err := newServer(dir)
		if err != nil {
			t.Fatalf("newServer with invalid public file: %v", err)
		}
		if !strings.Contains(srv.source, "built from") {
			t.Errorf("source = %q", srv.source)
		}
	})

	t.Run("no keys at all", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := newServer(dir); err == nil {
			t.Fatal("newServer on empty directory succeeded")
		} else if !strings.Contains(err.Error(), "no usable public JWKS") {
			t.Errorf("error = %q", err)
		}
	})
}

func TestServerInventoryImmutable(t *testing.T) {
	// Guard against accidental nil inventory when constructing directly.
	s := &server{jwksJSON: []byte(`{"keys":[]}`), infos: []labkeys.KeyInfo{}}
	req := httptest.NewRequest(http.MethodGet, "/keys", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"keys":[]}` {
		t.Errorf("body = %q, want empty keys array", got)
	}
}
