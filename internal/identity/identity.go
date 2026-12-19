// Package identity parses the trusted identity header contract supplied by a
// Gorp gateway. This lab fixture only reads and reports these headers; it
// never verifies tokens.
package identity

import (
	"net/http"
	"strings"
)

const (
	HeaderAuthenticated = "X-Gorp-Authenticated"
	HeaderSubject       = "X-Gorp-Subject"
	HeaderIssuer        = "X-Gorp-Issuer"
	HeaderClientID      = "X-Gorp-Client-Id"
	HeaderAudience      = "X-Gorp-Audience"
	HeaderScope         = "X-Gorp-Scope"
	HeaderTokenExpiry   = "X-Gorp-Token-Expiry"
)

// Identity is the parsed trusted identity reported by /whoami.
type Identity struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	ClientID    string   `json:"client_id"`
	Audience    []string `json:"audience"`
	Scope       []string `json:"scope"`
	TokenExpiry string   `json:"token_expiry"`
}

// Empty returns an identity whose list fields encode as [] rather than null.
func Empty() Identity {
	return Identity{
		Audience: []string{},
		Scope:    []string{},
	}
}

// FromHeaders parses the identity contract. Only an X-Gorp-Authenticated
// value of "true" (case-insensitive, surrounding whitespace ignored) marks the
// request authenticated; otherwise an empty identity and false are returned.
func FromHeaders(h http.Header) (Identity, bool) {
	if !strings.EqualFold(strings.TrimSpace(h.Get(HeaderAuthenticated)), "true") {
		return Empty(), false
	}
	audience := strings.Fields(h.Get(HeaderAudience))
	if audience == nil {
		audience = []string{}
	}
	scope := strings.Fields(h.Get(HeaderScope))
	if scope == nil {
		scope = []string{}
	}
	return Identity{
		Subject:     h.Get(HeaderSubject),
		Issuer:      h.Get(HeaderIssuer),
		ClientID:    h.Get(HeaderClientID),
		Audience:    audience,
		Scope:       scope,
		TokenExpiry: h.Get(HeaderTokenExpiry),
	}, true
}

// RawHeaders returns every X-Gorp-* request header under its canonical HTTP
// name. Repeated header values are joined with ", ". The map is never nil.
func RawHeaders(h http.Header) map[string]string {
	out := make(map[string]string)
	for name, values := range h {
		if !strings.HasPrefix(strings.ToLower(name), "x-gorp-") {
			continue
		}
		out[http.CanonicalHeaderKey(name)] = strings.Join(values, ", ")
	}
	return out
}
