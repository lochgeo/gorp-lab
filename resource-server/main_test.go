package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"gorp-lab/internal/identity"
)

func request(t *testing.T, client *http.Client, method, url string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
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

func TestHealthOpenWhoamiGated(t *testing.T) {
	ts := httptest.NewServer(newServer())
	defer ts.Close()
	client := ts.Client()

	resp, body := request(t, client, http.MethodGet, ts.URL+"/health", nil)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Fatalf("/health = %d %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("/health Content-Type = %q", ct)
	}

	for name, headers := range map[string]map[string]string{
		"absent": nil,
		"false": {
			"X-Gorp-Authenticated": "false",
			"X-Gorp-Subject":       "ignored",
			"X-Gorp-Audience":      "resource-api",
			"X-Gorp-Scope":         "read",
		},
		"empty": {"X-Gorp-Authenticated": ""},
	} {
		t.Run("whoami requires Gorp identity "+name, func(t *testing.T) {
			resp, body := request(t, client, http.MethodGet, ts.URL+"/whoami", headers)
			if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(string(body)) != `{"error":"unauthorized"}` {
				t.Fatalf("status/body = %d %q, want 401 unauthorized", resp.StatusCode, body)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
		})
	}
}

func TestPing(t *testing.T) {
	ts := httptest.NewServer(newServer())
	defer ts.Close()
	client := ts.Client()

	// Direct access without Gorp-resolved identity headers is unauthorized;
	// /ping is meant to be checked through the Gorp proxy with a valid token.
	for name, headers := range map[string]map[string]string{
		"absent": nil,
		"false":  {"X-Gorp-Authenticated": "false", "X-Gorp-Subject": "lochan"},
	} {
		resp, body := request(t, client, http.MethodGet, ts.URL+"/ping", headers)
		if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(string(body)) != `{"error":"unauthorized"}` {
			t.Fatalf("/ping %s = %d %q, want 401 unauthorized", name, resp.StatusCode, body)
		}
	}

	resp, body := request(t, client, http.MethodGet, ts.URL+"/ping", map[string]string{
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Subject":       "lochan",
		"X-Gorp-Issuer":        "http://localhost:9001",
		"X-Gorp-Audience":      "resource-api",
		"X-Gorp-Scope":         "read write",
	})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"ok","service":"resource-server"}` {
		t.Fatalf("/ping authenticated = %d %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("/ping Content-Type = %q", ct)
	}
}

func TestWhoamiAuthenticated(t *testing.T) {
	ts := httptest.NewServer(newServer())
	defer ts.Close()
	client := ts.Client()

	headers := map[string]string{
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Subject":       "lochan",
		"X-Gorp-Issuer":        "http://localhost:9001",
		"X-Gorp-Client-Id":     "test-client",
		"X-Gorp-Audience":      "resource-api extra-aud",
		"X-Gorp-Scope":         "read write",
		"X-Gorp-Token-Expiry":  "2026-12-19T13:00:00Z",
		"X-Gorp-Extra":         "not-part-of-whoami",
	}
	resp, body := request(t, client, http.MethodGet, ts.URL+"/whoami", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	var got whoamiResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Status != "ok" || !got.Gateway.Authenticated {
		t.Errorf("status/gateway = %q/%v", got.Status, got.Gateway.Authenticated)
	}
	want := identity.Identity{
		Subject:     "lochan",
		Issuer:      "http://localhost:9001",
		ClientID:    "test-client",
		Audience:    []string{"resource-api", "extra-aud"},
		Scope:       []string{"read", "write"},
		TokenExpiry: "2026-12-19T13:00:00Z",
	}
	if !reflect.DeepEqual(got.Identity, want) {
		t.Fatalf("identity = %+v, want %+v", got.Identity, want)
	}

	// Authenticated true with empty audience/scope still uses [].
	headers["X-Gorp-Audience"] = ""
	headers["X-Gorp-Scope"] = ""
	resp, body = request(t, client, http.MethodGet, ts.URL+"/whoami", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"audience":[]`) || !strings.Contains(string(body), `"scope":[]`) {
		t.Errorf("empty audience/scope should encode as []: %s", body)
	}
}

func TestEcho(t *testing.T) {
	ts := httptest.NewServer(newServer())
	defer ts.Close()
	client := ts.Client()

	resp, body := request(t, client, http.MethodGet, ts.URL+"/echo?foo=bar&x=1%202", map[string]string{
		"X-Test":               "hello",
		"X-Gorp-Subject":       "lochan",
		"Authorization":        "Bearer not-a-real-token",
		"X-Gorp-Authenticated": "true",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	var got echoResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode echo: %v", err)
	}
	if got.Method != "GET" {
		t.Errorf("method = %q, want GET", got.Method)
	}
	if got.Path != "/echo" {
		t.Errorf("path = %q, want /echo", got.Path)
	}
	if got.Query != "foo=bar&x=1%202" {
		t.Errorf("query = %q, want foo=bar&x=1%%202", got.Query)
	}
	if got.Host != strings.TrimPrefix(ts.URL, "http://") {
		t.Errorf("host = %q, want %q", got.Host, strings.TrimPrefix(ts.URL, "http://"))
	}
	if got.RemoteAddr == "" {
		t.Error("remote_addr is empty")
	}
	if got.Headers.Get("X-Test") != "hello" || got.Headers.Get("X-Gorp-Subject") != "lochan" {
		t.Errorf("headers missing request values: %v", got.Headers)
	}
	if got.Headers.Get("Authorization") != "Bearer not-a-real-token" {
		t.Errorf("Authorization header missing from echo: %v", got.Headers)
	}
	if got.Headers.Get("User-Agent") == "" {
		t.Errorf("User-Agent missing from echo headers: %v", got.Headers)
	}

	// Direct access without Gorp-resolved identity headers is unauthorized.
	resp, body = request(t, client, http.MethodGet, ts.URL+"/echo", nil)
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(string(body)) != `{"error":"unauthorized"}` {
		t.Fatalf("unauthenticated /echo = %d %q, want 401", resp.StatusCode, body)
	}

	// No query string encodes as empty string, not omitted.
	resp, body = request(t, client, http.MethodGet, ts.URL+"/echo", map[string]string{
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Subject":       "lochan",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"method", "path", "query", "headers", "remote_addr", "host"} {
		if _, ok := raw[field]; !ok {
			t.Errorf("echo response missing field %q", field)
		}
	}
	if string(raw["query"]) != `""` {
		t.Errorf("empty query = %s, want \"\"", raw["query"])
	}
}

func TestHeaders(t *testing.T) {
	ts := httptest.NewServer(newServer())
	defer ts.Close()
	client := ts.Client()

	headers := map[string]string{
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Subject":       "lochan",
		"X-Gorp-Issuer":        "http://localhost:9001",
		"X-Gorp-Client-Id":     "test-client",
		"X-Gorp-Audience":      "resource-api",
		"X-Gorp-Scope":         "read write",
		"X-Gorp-Token-Expiry":  "2026-12-19T13:00:00Z",
		"X-Gorp-Custom":        "extra",
		"Authorization":        "Bearer ignored",
		"X-Other":              "ignored",
	}
	resp, body := request(t, client, http.MethodGet, ts.URL+"/headers", headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode /headers: %v", err)
	}
	want := map[string]string{
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Subject":       "lochan",
		"X-Gorp-Issuer":        "http://localhost:9001",
		"X-Gorp-Client-Id":     "test-client",
		"X-Gorp-Audience":      "resource-api",
		"X-Gorp-Scope":         "read write",
		"X-Gorp-Token-Expiry":  "2026-12-19T13:00:00Z",
		"X-Gorp-Custom":        "extra",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("/headers = %#v, want %#v", got, want)
	}

	// Without Gorp-resolved identity headers /headers is unauthorized, even
	// when other X-Gorp-* headers are present.
	resp, body = request(t, client, http.MethodGet, ts.URL+"/headers", nil)
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(string(body)) != `{"error":"unauthorized"}` {
		t.Fatalf("unauthenticated /headers = %d %q, want 401", resp.StatusCode, body)
	}
	resp, body = request(t, client, http.MethodGet, ts.URL+"/headers", map[string]string{"X-Gorp-Foo": "bar"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("raw unauthenticated /headers = %d %q, want 401", resp.StatusCode, body)
	}

	// Authenticated with only the marker header reports just that header.
	resp, body = request(t, client, http.MethodGet, ts.URL+"/headers", map[string]string{
		"X-Gorp-Authenticated": "true",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated-empty /headers = %d %q, want 200", resp.StatusCode, body)
	}
	got = nil
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, map[string]string{"X-Gorp-Authenticated": "true"}) {
		t.Errorf("authenticated-empty /headers = %#v", got)
	}
}

func TestMethodsAndNotFound(t *testing.T) {
	ts := httptest.NewServer(newServer())
	defer ts.Close()
	client := ts.Client()

	for _, path := range []string{"/health", "/ping", "/whoami", "/echo", "/headers"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			resp, body := request(t, client, method, ts.URL+path, nil)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s status = %d, want 405", method, path, resp.StatusCode)
			}
			if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
				t.Errorf("%s %s Allow = %q, want GET", method, path, allow)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("%s %s Content-Type = %q", method, path, ct)
			}
			var e map[string]string
			if err := json.Unmarshal(body, &e); err != nil || e["error"] == "" {
				t.Errorf("%s %s error body = %q (err=%v)", method, path, body, err)
			}
		}
	}

	resp, body := request(t, client, http.MethodGet, ts.URL+"/missing", nil)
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
