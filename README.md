# gorp-lab

Local development and benchmarking lab for [Gorp](https://github.com/lochgeo/gorp): eight signing algorithms, a public JWKS server, a token generator, a header-echo resource server, and a controlled-rate load generator. It is a separate repository from Gorp; Gorp does not contain the lab.

- Go 1.27.5 (required for `crypto/mldsa` and ML-DSA support in `github.com/go-jose/go-jose/v4 v4.1.9`).
- GNU Make and a POSIX bash (on Windows: Git Bash / MSYS2) for the one-command workflow.
- All services bind to loopback (`127.0.0.1`) by default.
- Test fixtures only: `resource-server` never verifies tokens and trusts `X-Gorp-*` headers. Do not expose the lab services to untrusted networks.
- Generated key material, binaries, run files and results are ignored by `.gitignore` and never published.

## Quick start (clone Gorp next to the lab)

```bash
# Both repositories side by side in one workspace
git clone https://github.com/lochgeo/gorp.git
git clone https://github.com/lochgeo/gorp-lab.git
cd gorp-lab

make keys        # optional; lab-up generates keys automatically if missing
make lab-up      # builds sibling ../gorp + lab services, starts everything
make e2e         # end-to-end token/header/policy test matrix (52 checks)
make benchmark   # 1,000 RPS default scenarios -> results/benchmark.csv
make lab-down    # stop services
```

How `make lab-up` finds Gorp:

- Default: builds Gorp from the sibling checkout at `../gorp` (override with `GORP_SRC=/path/to/gorp`).
- Or use a prebuilt binary: `GORP_BIN=/path/to/gorp make lab-up` (also `make build`).
- If neither is available, `lab-up` exits with instructions to clone Gorp or set `GORP_BIN`/`GORP_SRC`.

Once running:

- Gorp proxy: `http://127.0.0.1:8080`
- Gorp metrics: `http://127.0.0.1:9090/metrics`
- Gorp admin: `http://127.0.0.1:9091/admin/status` and `/admin/jwks`
- JWKS server: `http://127.0.0.1:9001/.well-known/jwks.json`
- Resource echo server: `http://127.0.0.1:9002/health`

Other common commands:

```bash
make token ARGS="--alg ML-DSA-65 --tenant-id acme"
make load-rsa RATE=1000 DURATION=10s CONCURRENCY=100
make load-ecc
make load-mldsa44
make load-mldsa65
make load-mldsa87
make load-mixed
make lab-status
make test
```

Gorp is started with `test-config/local.yaml`. That config expects Gorp on `:8080` (metrics on `:9090`, admin on `127.0.0.1:9091`), trusts issuer `http://localhost:9001` via `http://127.0.0.1:9001/.well-known/jwks.json` (explicit loopback avoids Windows `localhost` IPv6 ambiguity), allows all eight lab algorithms and audience `resource-api`, and proxies `/` to `http://127.0.0.1:9002` with auth enabled (`/health` is unauthenticated; `/admin` requires the `admin` scope; `/echo` demonstrates route-level issuer/audience/header policies; `/echo-auth` demonstrates `forward_authorization: true`). It also enables a header allowlist (`test-config/headers.allowlist.yaml`), extra claim mapping (`tenant_id` -> `X-Gorp-Tenant`), response header hygiene, request IDs, and admin endpoints. `token-gen` accepts `--tenant-id` to emit the example extra claim.

Logs are written to `.run/<service>.log`; `make lab-down` stops services using the local PID files.

## Manual run (without the Makefile)

If you prefer running services in separate terminals from the repo root:

```bash
go mod tidy
go build ./...
go test ./...

# 1. Generate keys and keys/public/jwks.json
go run ./keys

# 2. Public JWKS on http://127.0.0.1:9001
go run ./jwks-server

# 3. Test upstream resource server on http://127.0.0.1:9002
go run ./resource-server
```

Then run Gorp from your Gorp checkout/build (from this repo's root, the config is `test-config/local.yaml`):

```bash
# If Gorp is checked out at ../gorp:
(cd ../gorp && go run ./cmd/gorp --config ../gorp-lab/test-config/local.yaml)
# Or with a built binary:
gorp --config test-config/local.yaml
```

Generate a token and call the lab resource server directly:

```bash
TOKEN=$(go run ./token-gen --alg ML-DSA-65)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9002/echo

# Simulate the trusted headers Gorp injects (resource-server does not verify tokens):
curl -s http://127.0.0.1:9002/whoami \
  -H 'X-Gorp-Authenticated: true' \
  -H 'X-Gorp-Subject: lochan' \
  -H 'X-Gorp-Issuer: http://localhost:9001' \
  -H 'X-Gorp-Client-Id: test-client' \
  -H 'X-Gorp-Audience: resource-api' \
  -H 'X-Gorp-Scope: read write' \
  -H 'X-Gorp-Token-Expiry: 2026-12-19T13:00:00Z'
```

## Keys (`go run ./keys`)

Flags: `--keys-dir` (default `keys`), `--force`.

| Algorithm | Private key file (under `keys/private/`) | `kid` | Key type |
|---|---|---|---|
| `PS256` | `rsa-ps256.pem` | `rsa-ps256-001` | RSA 3072 |
| `PS384` | `rsa-ps384.pem` | `rsa-ps384-001` | RSA 4096 |
| `RS256` | `rsa-rs256.pem` | `rsa-rs256-001` | RSA 3072 |
| `ES256` | `ec-es256.pem` | `ec-es256-001` | ECDSA P-256 |
| `ES384` | `ec-es384.pem` | `ec-es384-001` | ECDSA P-384 |
| `ML-DSA-44` | `mldsa-44.pem` | `mldsa-44-001` | ML-DSA-44 |
| `ML-DSA-65` | `mldsa-65.pem` | `mldsa-65-001` | ML-DSA-65 |
| `ML-DSA-87` | `mldsa-87.pem` | `mldsa-87-001` | ML-DSA-87 |

- Private keys are unencrypted PKCS#8 PEM (`PRIVATE KEY`) written with 0600 files in a 0700 directory (best-effort `os.Chmod` on Windows).
- If all eight existing private keys parse and match their expected algorithm/key type, they are reused and not rewritten. `--force` regenerates all eight. Missing or invalid sets are regenerated.
- `keys/public/jwks.json` contains all eight public JWKs with `kid`, `alg`, `use: "sig"` and public fields only. RSA keys use `kty: "RSA"`, EC keys use `kty: "EC"` with `crv`, and ML-DSA keys use the RFC 9964 AKP form (`kty: "AKP"`, `alg`, `pub`). No private fields or private material are written to the public file.
- Key generation and the key summary never print private material.

## JWKS server (`go run ./jwks-server`)

Flags: `--addr` (default `127.0.0.1:9001`), `--keys-dir` (default `keys`). Logs startup only.

| Method & path | Response |
|---|---|
| `GET /.well-known/jwks.json` | Public JWKS JSON (`application/json`) |
| `GET /jwks.json` | Same public JWKS JSON |
| `GET /keys` | Inventory `{"keys":[{"kid","kty","alg","use","crv"?}, ...]}`; `crv` is present only for `EC` keys |
| `GET /health` | `{"status":"ok"}` |

On startup the server loads and validates `keys/public/jwks.json`. If that file is missing or invalid, it builds the public JWKS in memory from the eight private keys under `keys/private/`. It never serves private key material; the loader rejects JWKS documents containing private or unexpected JWK fields. Non-GET requests return `405` JSON with `Allow: GET`; unknown paths return `404` JSON.

## Token generator (`go run ./token-gen`)

Prints exactly one compact JWS line on stdout; all errors go to stderr with a non-zero exit code.

| Flag | Default | Meaning |
|---|---|---|
| `--alg` | `ML-DSA-65` | One of the eight supported algorithms; anything else (including `none`, `HS*`, `RS1`) is rejected |
| `--sub` | `lochan` | `sub` claim |
| `--aud` | `resource-api` | `aud` claim |
| `--issuer` | `http://localhost:9001` | `iss` claim |
| `--expires-in` | `15m` | Positive token lifetime; `exp = now + expires-in` |
| `--scope` | `read write` | Split on whitespace and commas into a JSON array claim |
| `--client-id` | `test-client` | `client_id` claim |
| `--keys-dir` | `keys` | Directory containing `private/` keys |

Protected JWS header: `alg`, `kid` matching the key, `typ: "JWT"`. Claims:

```json
{
  "iss": "http://localhost:9001",
  "sub": "lochan",
  "aud": "resource-api",
  "exp": 1790000900,
  "nbf": 1790000000,
  "iat": 1790000000,
  "scope": ["read", "write"],
  "client_id": "test-client"
}
```

Negative-test flags (tokens are still signed unless noted):

- `--invalid-signature`: flips one bit in one signature byte. The token stays a syntactically valid three-part compact JWS with the same decoded and encoded signature length and valid base64url, but cryptographic verification fails. Header and payload are unchanged.
- `--expired`: valid signature, `exp = now - 5m` (issued earlier so `iat = nbf < exp`).
- `--not-yet-valid`: valid signature and future `exp`; `nbf = now + 5m`, `exp = nbf + expires-in`.
- `--wrong-audience`: sets `aud` to `wrong-audience`.
- `--wrong-issuer`: sets `iss` to `https://wrong-issuer.invalid`.

`--expired` and `--not-yet-valid` are mutually exclusive. Negative claim flags produce cryptographically valid tokens so Gorp's own validation rules can be exercised.

## Resource server (`go run ./resource-server`)

Flags: `--addr` (default `127.0.0.1:9002`). Test fixture only: it trusts and reports `X-Gorp-*` headers, never verifies tokens, and logs startup only. Only `GET` is accepted on its endpoints; other methods return `405` JSON with `Allow: GET`. Unknown paths return `404` JSON.

Trusted identity header contract:

| Header | Meaning |
|---|---|
| `X-Gorp-Authenticated` | `true` enables the identity; absent/false means unauthenticated |
| `X-Gorp-Subject` | `subject` |
| `X-Gorp-Issuer` | `issuer` |
| `X-Gorp-Client-Id` | `client_id` |
| `X-Gorp-Audience` | Space-separated list mapped to `audience` array |
| `X-Gorp-Scope` | Space-separated list mapped to `scope` array |
| `X-Gorp-Token-Expiry` | Passed through unchanged as `token_expiry` (RFC 3339 string expected) |

Endpoints:

- `GET /health` -> `200 {"status":"ok"}`.
- `GET /whoami` -> HTTP `200` always:
  - Authenticated:
    `{"status":"ok","identity":{"subject":"...","issuer":"...","client_id":"...","audience":["..."],"scope":["..."],"token_expiry":"..."},"gateway":{"authenticated":true}}`
  - Not authenticated (header absent or not `true`): HTTP `200` with `gateway.authenticated: false` and an empty identity (`""` strings and `[]` arrays, never `null`). Other `X-Gorp-*` headers are ignored in this case.
- `GET /echo` -> request metadata:
  `{"method":"GET","path":"/echo","query":"raw?query=string","headers":{"Header-Name":["value"]},"remote_addr":"127.0.0.1:54321","host":"127.0.0.1:9002"}`
  `query` is the raw query string (empty string when absent); `headers` is `map[string][]string`.
  `/echo-auth` is an alias of `/echo` used by the e2e suite to verify `forward_authorization: true`.
- `GET /headers` -> JSON object containing only the raw `X-Gorp-*` request headers present, keyed by canonical HTTP header name (for example `X-Gorp-Client-Id`). Repeated values are joined with `", "`. This is the raw header map, not the parsed identity; empty is `{}`.

## Load generator (`go run ./loadgen`)

Controlled-rate benchmark. Tokens for the selected algorithms are signed once into a pool before the timed run; nothing is signed per request.

| Flag | Default | Meaning |
|---|---|---|
| `--alg` | `mixed` | `none` (no `Authorization` header baseline), `mixed`, or one of the eight algorithms |
| `--mix` | empty | Only valid with `--alg mixed`; e.g. `PS256=2,ML-DSA-65=1` (positive finite weights). Default is equal weights over all eight algorithms |
| `--rate` | `1000` | Target requests/second |
| `--duration` | `10s` | Dispatch window |
| `--concurrency` | `100` | Maximum in-flight requests |
| `--url` | `http://127.0.0.1:8080/whoami` | HTTP/HTTPS target URL |
| `--method` | `GET` | HTTP method |
| `--keys-dir` | `keys` | Private key directory (not read for `--alg none`) |
| `--pool-size` | `16` | Pre-generated tokens per selected algorithm |
| `--token-ttl` | `1h` | Requested token TTL. Effective TTL is `max(token-ttl, duration + 5m + 1s)`, guaranteeing `exp >= now + duration + 5m` |
| `--timeout` | `5s` | Per-request timeout (including reading the response body) |
| `--max-conns-per-host` | `0` | `http.Transport.MaxConnsPerHost` (`0` = unlimited) |
| `--max-idle-conns-per-host` | `100` | `http.Transport.MaxIdleConnsPerHost` |
| `--json-out` | empty | Optional detailed JSON summary path (parent directories created) |
| `--csv-out` | empty | Optional one-row CSV summary path (parent directories created) |

Scheduling and token selection:

- Requests are dispatched at absolute scheduled offsets (`index / rate`). The dispatcher holds a concurrency semaphore; if all slots are busy it waits for a slot or the dispatch deadline. No new requests are launched at/after the deadline, then in-flight requests drain. `totals.scheduled` is the target count; `totals.dispatched` is what actually launched.
- `none`: no `Authorization` header, no keys read, label `NONE`.
- Single algorithm: `Authorization: Bearer <token>`, round-robin through that algorithm's pool, label is the algorithm name.
- `mixed`: weighted-random algorithm choice, then round-robin through that algorithm's tokens; label `MIXED`; per-algorithm weights are normalized into fractions.
- HTTP redirects are not followed, so any status outside 200-299 (including 3xx) counts as an error. Transport failures/timeouts/body-read failures count as errors without adding a status count (`totals.transport_errors`).
- `rps = completed / elapsed_seconds`, where elapsed is measured from dispatch start through the final in-flight completion. Latency percentiles use the nearest-rank method over all completed attempts in milliseconds.
- JSON summary (`--json-out`):
  - Top level: `algorithm` (label), `requested_algorithm`, `tokens_generated`, `rps`, `elapsed_seconds`, `elapsed`, `totals` (`scheduled`, `dispatched`, `completed`, `errors`, `error_rate`, `transport_errors`), `status_counts` (for example `{"200": 100}`), `error_count`, `error_rate`, `latency_ms` (`p50`, `p95`, `p99`, `min`, `max`, `mean`, `count`), convenience `p50_ms`/`p95_ms`/`p99_ms`, and `config` (rate, durations, concurrency, URL, method, pool size, token TTLs, timeout, connection limits, keys dir).
  - Mixed runs add `per_algorithm`: one entry per selected algorithm with `algorithm`, `weight`, `weight_fraction`, `rps`, `dispatched`, `completed`, `errors`, `error_rate`, `transport_errors`, `status_counts`, `latency_ms`, `p50_ms`, `p95_ms`, `p99_ms`.
- CSV summary (`--csv-out`): header `algorithm,rps,p50_ms,p95_ms,p99_ms,errors` and exactly one data row. `algorithm` is `NONE`, `MIXED`, or the single algorithm name; `errors` is an integer count of non-2xx plus transport failures.
- A concise human summary is printed to stdout. `--json-out` and `--csv-out` must not name the same file.

Examples:

```bash
# Baseline without Authorization header
go run ./loadgen --alg none --rate 1000 --duration 10s --json-out results/none.json --csv-out results/none.csv

# Equal-weight mixed load over all eight algorithms
go run ./loadgen --alg mixed --rate 1000 --duration 10s --json-out results/mixed.json --csv-out results/mixed.csv

# Custom weighted mix against Gorp
go run ./loadgen --alg mixed --mix PS256=2,ML-DSA-65=1 --rate 500 --duration 10s --json-out results/custom.json
```

### Shell wrappers

Both scripts `cd` to `gorp-lab` themselves, default `RATE=1000`, `DURATION=10s`, `CONCURRENCY=100`, and forward extra arguments to `loadgen` (later flags override the script defaults):

```bash
./load.sh PS256
RATE=500 DURATION=5s CONCURRENCY=50 ./load.sh ML-DSA-65 --pool-size 32 --json-out results/mldsa65.json
./load-mixed.sh
RATE=200 DURATION=3s CONCURRENCY=40 ./load-mixed.sh --mix PS256=2,ML-DSA-65=1 --csv-out results/mix.csv
```

They also work from Git Bash on Windows (`bash load.sh PS256`).

## Tests

```bash
cd gorp-lab
go test ./...
```

The tests cover key generation/reuse, PKCS#8 round trips, public-only JWKS validation and inventory, all eight sign/verify paths (including ML-DSA), negative claim modes, invalid-signature structure and verification failure, identity header parsing, mix validation and weighting, token-pool distribution and round-robin, scheduling helpers, percentiles and summary/CSV output, server handlers, and loadgen end-to-end runs against `httptest` servers.
