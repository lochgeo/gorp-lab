// Command resource-server is a local test fixture that reports request
// metadata and the trusted X-Gorp-* identity headers. It never verifies tokens
// and never logs individual requests.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"gorp-lab/internal/identity"
)

type healthResponse struct {
	Status string `json:"status"`
}

// pingResponse is returned by /ping. It is deliberately not named /health:
// /health on this fixture exists only as the startup-script's wait target,
// and borrowing the name invites copying it as if it were Gorp's
// /health/live or /health/ready endpoints. Unlike /health, /ping (like
// every other fixture endpoint) is gated on the Gorp-resolved identity
// headers: checking it means going through the Gorp proxy with a valid token.
type pingResponse struct {
	Status  string `json:"status"`
	Service string `json:"service"`
}

type errorResponse struct {
	Error string `json:"error"`
}

type gatewayInfo struct {
	Authenticated bool `json:"authenticated"`
}

type whoamiResponse struct {
	Status   string            `json:"status"`
	Identity identity.Identity `json:"identity"`
	Gateway  gatewayInfo       `json:"gateway"`
}

type echoResponse struct {
	Method     string      `json:"method"`
	Path       string      `json:"path"`
	Query      string      `json:"query"`
	Headers    http.Header `json:"headers"`
	RemoteAddr string      `json:"remote_addr"`
	Host       string      `json:"host"`
}

type server struct{}

func newServer() *server {
	return &server{}
}

// requireGorpIdentity gates fixture endpoints on the identity Gorp resolved
// and injected after verifying a token. Requests that bypass Gorp (no
// X-Gorp-Authenticated identity) are unauthorized — check them through the
// proxy instead. /health is the one exemption: the startup scripts wait on
// it directly before Gorp (and its tokens) exist.
func requireGorpIdentity(w http.ResponseWriter, r *http.Request) (identity.Identity, bool) {
	id, authenticated := identity.FromHeaders(r.Header)
	if !authenticated {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return id, false
	}
	return id, true
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/health":
		if !requireGET(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, healthResponse{Status: "ok"})
	case "/ping":
		if !requireGET(w, r) {
			return
		}
		if _, ok := requireGorpIdentity(w, r); !ok {
			return
		}
		writeJSON(w, http.StatusOK, pingResponse{Status: "ok", Service: "resource-server"})
	case "/whoami":
		if !requireGET(w, r) {
			return
		}
		id, ok := requireGorpIdentity(w, r)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, whoamiResponse{
			Status:   "ok",
			Identity: id,
			Gateway:  gatewayInfo{Authenticated: true},
		})
	case "/echo", "/echo-auth":
		if !requireGET(w, r) {
			return
		}
		if _, ok := requireGorpIdentity(w, r); !ok {
			return
		}
		headers := r.Header
		if headers == nil {
			headers = http.Header{}
		}
		writeJSON(w, http.StatusOK, echoResponse{
			Method:     r.Method,
			Path:       r.URL.Path,
			Query:      r.URL.RawQuery,
			Headers:    headers,
			RemoteAddr: r.RemoteAddr,
			Host:       r.Host,
		})
	case "/headers":
		if !requireGET(w, r) {
			return
		}
		if _, ok := requireGorpIdentity(w, r); !ok {
			return
		}
		writeJSON(w, http.StatusOK, identity.RawHeaders(r.Header))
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
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		writeRawJSON(w, http.StatusInternalServerError, []byte(`{"error":"internal server error"}`))
		return
	}
	writeRawJSON(w, status, buf.Bytes())
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("resource-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:9002", "loopback listen address")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: resource-server [--addr 127.0.0.1:9002]\n\n")
		fmt.Fprintf(fs.Output(), "Serves GET /ping, /health, /whoami, /echo and /headers using the X-Gorp-* identity headers.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "resource-server: unexpected arguments: %v\n", fs.Args())
		return 2
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "resource-server: listen on %s: %v\n", *addr, err)
		return 1
	}

	logger := log.New(stderr, "resource-server: ", log.LstdFlags)
	logger.Printf("listening on http://%s", ln.Addr().String())

	httpSrv := &http.Server{
		Handler:           newServer(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "resource-server: serve: %v\n", err)
		return 1
	}
	return 0
}
