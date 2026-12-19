// Command jwks-server serves the lab's public JWKS, key inventory and health
// endpoint on loopback. It never opens private key files unless the public
// JWKS file is missing or invalid, and never serves private key material.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"gorp-lab/internal/labkeys"
)

type healthResponse struct {
	Status string `json:"status"`
}

type keysResponse struct {
	Keys []labkeys.KeyInfo `json:"keys"`
}

type errorResponse struct {
	Error string `json:"error"`
}

type server struct {
	jwksJSON []byte
	infos    []labkeys.KeyInfo
	source   string
}

// newServer loads keysDir/public/jwks.json when valid and otherwise builds the
// public JWKS from the eight private keys in keysDir/private.
func newServer(keysDir string) (*server, error) {
	ps, pubErr := labkeys.LoadPublicJWKS(keysDir)
	source := filepath.Clean(labkeys.PublicJWKSPath(keysDir))
	if pubErr != nil {
		keys, keyErr := labkeys.LoadAll(keysDir)
		if keyErr != nil {
			return nil, fmt.Errorf("no usable public JWKS (%v) and could not build one from private keys (%v)", pubErr, keyErr)
		}
		built, err := labkeys.BuildPublicSet(keys)
		if err != nil {
			return nil, fmt.Errorf("build public JWKS from private keys: %w", err)
		}
		ps = built
		source = "built from " + filepath.Clean(labkeys.PrivateDir(keysDir))
	}
	if len(ps.Infos) != len(labkeys.Specs()) {
		return nil, fmt.Errorf("expected %d public keys, got %d", len(labkeys.Specs()), len(ps.Infos))
	}
	return &server{jwksJSON: ps.JSON, infos: ps.Infos, source: source}, nil
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/jwks.json", "/jwks.json":
		if !requireGET(w, r) {
			return
		}
		writeRawJSON(w, http.StatusOK, s.jwksJSON)
	case "/keys":
		if !requireGET(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, keysResponse{Keys: s.infos})
	case "/health":
		if !requireGET(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, healthResponse{Status: "ok"})
	default:
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "not found"})
	}
}

func requireGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet {
		return true
	}
	w.Header().Set("Allow", http.MethodGet)
	writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
	return false
}

func writeRawJSON(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		writeRawJSON(w, http.StatusInternalServerError, []byte(`{"error":"internal server error"}`))
		return
	}
	data = append(data, '\n')
	writeRawJSON(w, status, data)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("jwks-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:9001", "loopback listen address")
	keysDir := fs.String("keys-dir", "keys", "directory containing public/jwks.json (or private/ keys)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: jwks-server [--addr 127.0.0.1:9001] [--keys-dir keys]\n\n")
		fmt.Fprintf(fs.Output(), "Serves GET /.well-known/jwks.json, /jwks.json, /keys and /health.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "jwks-server: unexpected arguments: %v\n", fs.Args())
		return 2
	}

	srv, err := newServer(*keysDir)
	if err != nil {
		fmt.Fprintf(stderr, "jwks-server: %v\n", err)
		return 1
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "jwks-server: listen on %s: %v\n", *addr, err)
		return 1
	}

	logger := log.New(stderr, "jwks-server: ", log.LstdFlags)
	logger.Printf("listening on http://%s (%d public keys from %s)", ln.Addr().String(), len(srv.infos), srv.source)

	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "jwks-server: serve: %v\n", err)
		return 1
	}
	return 0
}
