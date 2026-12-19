package identity

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

func TestFromHeadersAuthenticated(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderAuthenticated, "true")
	h.Set(HeaderSubject, "lochan")
	h.Set(HeaderIssuer, "http://localhost:9001")
	h.Set(HeaderClientID, "test-client")
	h.Set(HeaderAudience, "resource-api other-aud")
	h.Set(HeaderScope, "read write admin")
	h.Set(HeaderTokenExpiry, "2026-12-19T13:00:00Z")

	id, ok := FromHeaders(h)
	if !ok {
		t.Fatal("authenticated header was not recognized")
	}
	want := Identity{
		Subject:     "lochan",
		Issuer:      "http://localhost:9001",
		ClientID:    "test-client",
		Audience:    []string{"resource-api", "other-aud"},
		Scope:       []string{"read", "write", "admin"},
		TokenExpiry: "2026-12-19T13:00:00Z",
	}
	if !reflect.DeepEqual(id, want) {
		t.Fatalf("identity = %+v, want %+v", id, want)
	}

	// Case-insensitive true with surrounding whitespace is accepted.
	h.Set(HeaderAuthenticated, "  TRUE ")
	if _, ok := FromHeaders(h); !ok {
		t.Fatal("TRUE was not accepted")
	}
}

func TestFromHeadersUnauthenticatedIsEmpty(t *testing.T) {
	for name, h := range map[string]http.Header{
		"absent": {},
		"false":  {HeaderAuthenticated: []string{"false"}},
		"empty":  {HeaderAuthenticated: []string{""}},
		"one":    {HeaderAuthenticated: []string{"1"}},
	} {
		t.Run(name, func(t *testing.T) {
			// Even if other identity headers are present, they are ignored
			// unless authenticated is true.
			h.Set(HeaderSubject, "should-not-leak")
			h.Set(HeaderAudience, "resource-api")
			id, ok := FromHeaders(h)
			if ok {
				t.Fatal("unauthenticated request reported authenticated")
			}
			if !reflect.DeepEqual(id, Empty()) {
				t.Fatalf("identity = %+v, want Empty()", id)
			}
			if id.Audience == nil || id.Scope == nil {
				t.Fatalf("empty identity lists must be non-nil: %+v", id)
			}
		})
	}
}

func TestEmptyAndFromHeadersJSONUsesArrays(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderAuthenticated, "true")
	id, ok := FromHeaders(h)
	if !ok {
		t.Fatal("not authenticated")
	}
	data, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"audience", "scope"} {
		if string(raw[field]) != "[]" {
			t.Errorf("%s = %s, want []", field, raw[field])
		}
	}
}

func TestRawHeaders(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderAuthenticated, "true")
	h.Set(HeaderSubject, "lochan")
	h.Set("X-Gorp-Custom", "custom-value")
	h.Set("Authorization", "Bearer secret-token")
	h.Set("X-Other", "ignored")
	h.Add("X-Gorp-Multi", "one")
	h.Add("X-Gorp-Multi", "two")
	// Simulate a non-canonical map key to confirm canonicalization.
	h["x-gorp-lower"] = []string{"lower-value"}

	got := RawHeaders(h)
	want := map[string]string{
		"X-Gorp-Authenticated": "true",
		"X-Gorp-Subject":       "lochan",
		"X-Gorp-Custom":        "custom-value",
		"X-Gorp-Multi":         "one, two",
		"X-Gorp-Lower":         "lower-value",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RawHeaders = %#v, want %#v", got, want)
	}
	if _, exists := got["Authorization"]; exists {
		t.Error("RawHeaders leaked Authorization")
	}
	if empty := RawHeaders(http.Header{}); empty == nil || len(empty) != 0 {
		t.Errorf("RawHeaders(empty) = %#v, want non-nil empty map", empty)
	}
}
